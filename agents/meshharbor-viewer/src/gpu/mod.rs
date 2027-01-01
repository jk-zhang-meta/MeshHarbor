// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Shared GPU presentation math, YCbCr -> sRGB color matrices (BT.601 / BT.709 /
//! BT.2020 × Full / Limited + 10-bit P010), Lanczos-2 filter weights, persistent
//! `frame_seq`-fenced 64x64 lossless tile state, Kawase blur planning, and
//! platform zero-copy GPU presenter backends (`win_d3d11`, `macos_metal`, `linux_egl`).

#![allow(dead_code)]

pub mod linux_egl;
pub mod macos_metal;
pub mod pacer;
pub mod win_d3d11;

use meshharbor_rc_viewer_core::datachannels::LosslessTileBatch;
use meshharbor_rc_viewer_core::decode::{ColorRange, ColorSpace, PixelLayout};
use meshharbor_rc_viewer_core::{HudRect, HudRenderPacket, ScalingMode};

use crate::presenter::{CursorOverlayState, ViewportMapping};

/// Deep dark letterbox clear color (`#101216`, matching `RgbaCompositor::blit_scaled_xrgb`).
pub const LETTERBOX_BG_RGBA: [f32; 4] = [16.0 / 255.0, 18.0 / 255.0, 22.0 / 255.0, 1.0];

/// Sentinel `present_ms` returned when a GPU presenter temporarily defers presentation
/// (e.g., macOS `CAMetalLayer::nextDrawable` returning nil while occluded, or a transient
/// overlay/tile upload retry) without degrading to CPU. [`pacer::FramePacer`] preserves
/// `dirty = true`, skips latency recording, and returns `None`.
pub const PRESENT_DEFERRED_MS: f64 = f64::NAN;

/// Bounded consecutive transient overlay/tile upload retry count before a GPU presenter
/// escalates to [`meshharbor_rc_viewer_core::PresenterRenderOutcome::FallbackToCpu`].
pub const MAX_OVERLAY_UPLOAD_RETRIES: u32 = 3;

/// Canonical shader pixel format tags shared identically by HLSL, MSL, and GLSL ES.
pub const SHADER_FMT_RGBA: u32 = 0;
pub const SHADER_FMT_BGRA: u32 = 1;
pub const SHADER_FMT_NV12: u32 = 2;
pub const SHADER_FMT_P010: u32 = 3;
pub const SHADER_FMT_YUV420P: u32 = 4;
pub const SHADER_FMT_YUV422P: u32 = 5;
pub const SHADER_FMT_YUV444P: u32 = 6;
/// GLES 2.0/3.0 fallback encoding 10-bit little-endian P010 into `RG8` (luma lo/hi) +
/// `RGBA8` (chroma u_lo/u_hi/v_lo/v_hi) without requiring `GL_EXT_texture_norm16`.
pub const SHADER_FMT_P010_PACKED8: u32 = 7;

/// Map a canonical [`PixelLayout`] to its shader format tag.
#[inline]
pub const fn shader_format_for_layout(layout: PixelLayout, p010_packed8: bool) -> u32 {
    match layout {
        PixelLayout::Rgba => SHADER_FMT_RGBA,
        PixelLayout::Bgra => SHADER_FMT_BGRA,
        PixelLayout::Nv12 => SHADER_FMT_NV12,
        PixelLayout::P010 => {
            if p010_packed8 {
                SHADER_FMT_P010_PACKED8
            } else {
                SHADER_FMT_P010
            }
        }
        PixelLayout::Yuv420p => SHADER_FMT_YUV420P,
        PixelLayout::Yuv422p => SHADER_FMT_YUV422P,
        PixelLayout::Yuv444p => SHADER_FMT_YUV444P,
    }
}

/// 16-byte aligned YCbCr -> sRGB conversion matrix + offsets consumed directly by
/// HLSL (`cbuffer`), MSL (`constant`), and GLSL ES (`uniform vec4`).
///
/// Sampled `UNORM` values `(y_raw, u_raw, v_raw) in [0.0, 1.0]` convert via:
/// ```text
/// y  = is_limited > 0.5 ? max(y_raw - y_offset, 0.0) : y_raw
/// cb = u_raw - uv_offset
/// cr = v_raw - uv_offset
/// r  = clamp(row_r.x * y + row_r.y * cb + row_r.z * cr, 0.0, 1.0)
/// g  = clamp(row_g.x * y + row_g.y * cb + row_g.z * cr, 0.0, 1.0)
/// b  = clamp(row_b.x * y + row_b.y * cb + row_b.z * cr, 0.0, 1.0)
/// ```
///
/// All 8-bit (`128/255`, `16/255`, `255/219`, `255/224`) and 10-bit P010 (`(64<<6)/65535`,
/// `(512<<6)/65535`, `65535/(876*64)`, `65535/(896*64)`, `65535/(1023*64)`) range and
/// bit-shift normalizations are baked directly into the matrix coefficients so shaders
/// perform exact color math with zero extra branches.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct YuvColorMatrix {
    /// `[y_to_r, cb_to_r, cr_to_r, y_offset]`
    pub row_r: [f32; 4],
    /// `[y_to_g, cb_to_g, cr_to_g, uv_offset]`
    pub row_g: [f32; 4],
    /// `[y_to_b, cb_to_b, cr_to_b, is_limited_flag]`
    pub row_b: [f32; 4],
}

const _: () = assert!(std::mem::size_of::<YuvColorMatrix>() == 48);

impl YuvColorMatrix {
    /// Build the exact GPU color-conversion uniform for the given bitstream color space,
    /// dynamic range, `YUVJ*` full-range normalization flag, and bit depth (`P010` vs 8-bit).
    pub fn from_spec(
        color_space: ColorSpace,
        color_range: ColorRange,
        yuvj_normalized: bool,
        is_p010: bool,
    ) -> Self {
        let full_range = color_range == ColorRange::Full || yuvj_normalized;

        // Exact ITU-R NCL full-range base coefficients (derived from Kr, Kb):
        //   r = y + r_cr * cr
        //   g = y + g_cb * cb + g_cr * cr
        //   b = y + b_cb * cb
        let (r_cr, g_cb, g_cr, b_cb): (f64, f64, f64, f64) = match color_space {
            // ITU-R BT.709: Kr = 0.2126, Kb = 0.0722, Kg = 0.7152
            ColorSpace::Bt709 => (1.5748, -0.1873242729, -0.4681242729, 1.8556),
            // ITU-R BT.2020 NCL: Kr = 0.2627, Kb = 0.0593, Kg = 0.6780
            ColorSpace::Bt2020 => (1.4746, -0.1645531268, -0.5713531268, 1.8814),
            // ITU-R BT.601: Kr = 0.299, Kb = 0.114, Kg = 0.587
            ColorSpace::Bt601 | ColorSpace::Unspecified => {
                (1.402, -0.3441362862, -0.7141362862, 1.772)
            }
        };

        let (y_offset, uv_offset, y_scale, uv_scale, is_limited): (f64, f64, f64, f64, f32) =
            if is_p010 {
                // P010 stores 10-bit sample `s10 in [0..1023]` in upper 10 bits (`s10 << 6`),
                // which GPU `R16_UNORM` / `R16G16_UNORM` reads as `(s10 * 64.0) / 65535.0`.
                let uv_off = (512.0 * 64.0) / 65535.0; // 32768 / 65535
                if full_range {
                    // Full 10-bit range [0..1023] -> max u16 = 1023 << 6 = 65472.
                    let s = 65535.0 / (1023.0 * 64.0);
                    (0.0, uv_off, s, s, 0.0)
                } else {
                    // Limited 10-bit range: Y in [64..940] (span 876), Cb/Cr in [64..960] (span 896).
                    let y_off = (64.0 * 64.0) / 65535.0; // 4096 / 65535
                    let ys = 65535.0 / (876.0 * 64.0);
                    let uvs = 65535.0 / (896.0 * 64.0);
                    (y_off, uv_off, ys, uvs, 1.0)
                }
            } else {
                // 8-bit `R8_UNORM` / `R8G8_UNORM`: neutral chroma is integer 128 (`128 / 255`).
                let uv_off = 128.0 / 255.0;
                if full_range {
                    (0.0, uv_off, 1.0, 1.0, 0.0)
                } else {
                    // Limited 8-bit range: Y in [16..235] (span 219), Cb/Cr in [16..240] (span 224).
                    let y_off = 16.0 / 255.0;
                    let ys = 255.0 / 219.0;
                    let uvs = 255.0 / 224.0;
                    (y_off, uv_off, ys, uvs, 1.0)
                }
            };

        Self {
            row_r: [
                y_scale as f32,
                0.0,
                (r_cr * uv_scale) as f32,
                y_offset as f32,
            ],
            row_g: [
                y_scale as f32,
                (g_cb * uv_scale) as f32,
                (g_cr * uv_scale) as f32,
                uv_offset as f32,
            ],
            row_b: [
                y_scale as f32,
                (b_cb * uv_scale) as f32,
                0.0,
                is_limited,
            ],
        }
    }

    /// Apply the exact shader formula to normalized `UNORM` inputs in `[0.0, 1.0]`.
    #[inline]
    pub fn apply_unorm(&self, y_raw: f32, u_raw: f32, v_raw: f32) -> [f32; 3] {
        let y_off = self.row_r[3];
        let uv_off = self.row_g[3];
        let is_limited = self.row_b[3];
        let y = if is_limited > 0.5 {
            (y_raw - y_off).max(0.0)
        } else {
            y_raw
        };
        let cb = u_raw - uv_off;
        let cr = v_raw - uv_off;
        let r = (self.row_r[0] * y + self.row_r[1] * cb + self.row_r[2] * cr).clamp(0.0, 1.0);
        let g = (self.row_g[0] * y + self.row_g[1] * cb + self.row_g[2] * cr).clamp(0.0, 1.0);
        let b = (self.row_b[0] * y + self.row_b[1] * cb + self.row_b[2] * cr).clamp(0.0, 1.0);
        [r, g, b]
    }

    /// Convert an 8-bit `(Y, U, V)` sample using the exact GPU `R8_UNORM` pipeline.
    #[inline]
    pub fn apply_u8(&self, y: u8, u: u8, v: u8) -> [u8; 3] {
        let rgb = self.apply_unorm(y as f32 / 255.0, u as f32 / 255.0, v as f32 / 255.0);
        [
            (rgb[0] * 255.0).round().clamp(0.0, 255.0) as u8,
            (rgb[1] * 255.0).round().clamp(0.0, 255.0) as u8,
            (rgb[2] * 255.0).round().clamp(0.0, 255.0) as u8,
        ]
    }

    /// Convert a 16-bit MSB-aligned P010 `(Y16, U16, V16)` sample using the exact GPU
    /// `R16_UNORM` / `R16G16_UNORM` pipeline.
    #[inline]
    pub fn apply_p010_u16(&self, y16: u16, u16_v: u16, v16_v: u16) -> [u8; 3] {
        let rgb = self.apply_unorm(
            y16 as f32 / 65535.0,
            u16_v as f32 / 65535.0,
            v16_v as f32 / 65535.0,
        );
        [
            (rgb[0] * 255.0).round().clamp(0.0, 255.0) as u8,
            (rgb[1] * 255.0).round().clamp(0.0, 255.0) as u8,
            (rgb[2] * 255.0).round().clamp(0.0, 255.0) as u8,
        ]
    }
}

/// 16-byte aligned primary video pass uniform block (176 bytes total).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VideoUniformBlock {
    pub color: YuvColorMatrix,
    /// `[u_min, v_min, u_max, v_max]` active display aperture inside the coded luma surface.
    pub crop_uv: [f32; 4],
    /// `[1.0 / coded_w, 1.0 / coded_h, coded_w, coded_h]` luma plane coded dimensions.
    pub coded_size_info: [f32; 4],
    /// `[display_w, display_h, 1.0 / display_w, 1.0 / display_h]` display dimensions.
    pub display_size_info: [f32; 4],
    /// `[offset_x / win_w, offset_y / win_h, draw_w / win_w, draw_h / win_h]`
    pub viewport_rect: [f32; 4],
    /// `[cu_min, cv_min, cu_max, cv_max]` continuous chroma plane aperture (handles odd `div_ceil(2)` dims).
    pub chroma_crop_uv: [f32; 4],
    /// `[1.0 / chroma_w, 1.0 / chroma_h, chroma_w, chroma_h]` actual chroma plane coded dimensions.
    pub chroma_size_info: [f32; 4],
    /// `[clamp_u_min, clamp_v_min, clamp_u_max, clamp_v_max]` exact centers of first/last covered
    /// integer chroma texels so odd dimensions never under-clamp onto column `last - 1`!
    pub chroma_clamp_uv: [f32; 4],
    /// `[pixel_format, use_point_sampling, tile_overlay_enabled, uv_in_la_alpha]`
    pub flags: [u32; 4],
}

const _: () = assert!(std::mem::size_of::<VideoUniformBlock>() == 176);

impl VideoUniformBlock {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        color: YuvColorMatrix,
        layout: PixelLayout,
        coded_w: u32,
        coded_h: u32,
        crop_x: u32,
        crop_y: u32,
        display_w: u32,
        display_h: u32,
        mapping: &ViewportMapping,
        scaling_mode: ScalingMode,
        pixel_format: u32,
        tile_overlay_enabled: bool,
        uv_in_la_alpha: bool,
    ) -> Self {
        let cw = coded_w.max(1) as f32;
        let ch = coded_h.max(1) as f32;
        let dw = display_w.max(1) as f32;
        let dh = display_h.max(1) as f32;
        let ww = mapping.window_w.max(1) as f32;
        let wh = mapping.window_h.max(1) as f32;
        let crop_uv = compute_crop_uv(coded_w, coded_h, crop_x, crop_y, display_w, display_h);
        let (chroma_crop_uv, chroma_clamp_uv, chroma_w, chroma_h) = compute_chroma_crop_uv(
            layout,
            coded_w,
            coded_h,
            crop_x,
            crop_y,
            display_w,
            display_h,
        );
        let ch_w = chroma_w.max(1) as f32;
        let ch_h = chroma_h.max(1) as f32;
        let point = mapping.should_use_point_sampling(scaling_mode);
        Self {
            color,
            crop_uv,
            coded_size_info: [1.0 / cw, 1.0 / ch, cw, ch],
            display_size_info: [dw, dh, 1.0 / dw, 1.0 / dh],
            viewport_rect: [
                mapping.offset_x / ww,
                mapping.offset_y / wh,
                mapping.draw_w / ww,
                mapping.draw_h / wh,
            ],
            chroma_crop_uv,
            chroma_size_info: [1.0 / ch_w, 1.0 / ch_h, ch_w, ch_h],
            chroma_clamp_uv,
            flags: [
                pixel_format,
                u32::from(point),
                u32::from(tile_overlay_enabled),
                u32::from(uv_in_la_alpha),
            ],
        }
    }
}

/// 16-byte aligned uniform block for premultiplied screen-space quads (cursor & HUD).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuadUniformBlock {
    /// `[x, y, width, height]` in physical top-left window pixels.
    pub rect_px: [f32; 4],
    /// `[window_w, window_h, opacity, corner_radius]`
    pub win_and_opacity: [f32; 4],
    /// `[u_min, v_min, u_span, v_span]` sub-UV rect (enables viewport clipping without UV stretch).
    pub uv_rect: [f32; 4],
}

const _: () = assert!(std::mem::size_of::<QuadUniformBlock>() == 48);

impl QuadUniformBlock {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window_w: u32,
        window_h: u32,
        opacity: f32,
        corner_radius: f32,
    ) -> Self {
        Self::with_uv_rect(
            [x, y, w, h],
            [0.0, 0.0, 1.0, 1.0],
            window_w,
            window_h,
            opacity,
            corner_radius,
        )
    }

    pub fn with_uv_rect(
        rect_px: [f32; 4],
        uv_rect: [f32; 4],
        window_w: u32,
        window_h: u32,
        opacity: f32,
        corner_radius: f32,
    ) -> Self {
        Self {
            rect_px,
            win_and_opacity: [
                window_w.max(1) as f32,
                window_h.max(1) as f32,
                opacity.clamp(0.0, 1.0),
                corner_radius.max(0.0),
            ],
            uv_rect,
        }
    }
}

/// 16-byte aligned uniform block for 2-pass Kawase blur & Sequoia rounded-rect glass composite.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BlurCompositeUniformBlock {
    /// `[1.0 / src_w, 1.0 / src_h, kawase_offset, hud_opacity]`
    pub texel_and_offset: [f32; 4],
    /// `[x, y, width, height]` of primary capsule in physical window pixels.
    pub capsule_rect: [f32; 4],
    /// `[x, y, width, height]` of optional open popover in physical window pixels.
    pub popover_rect: [f32; 4],
    /// `[window_w, window_h, corner_radius, has_popover]`
    pub params: [f32; 4],
}

const _: () = assert!(std::mem::size_of::<BlurCompositeUniformBlock>() == 64);

impl BlurCompositeUniformBlock {
    pub fn kawase_pass(src_w: u32, src_h: u32, offset: f32) -> Self {
        let sw = src_w.max(1) as f32;
        let sh = src_h.max(1) as f32;
        Self {
            texel_and_offset: [1.0 / sw, 1.0 / sh, offset, 1.0],
            capsule_rect: [0.0; 4],
            popover_rect: [0.0; 4],
            params: [sw, sh, 0.0, 0.0],
        }
    }

    pub fn backdrop_composite(hud: &HudRenderPacket, window_w: u32, window_h: u32) -> Self {
        let ww = window_w.max(1) as f32;
        let wh = window_h.max(1) as f32;
        let (pop, has_pop) = match hud.popover_rect {
            Some(r) if !r.is_empty() => ([r.x, r.y, r.width, r.height], 1.0),
            _ => ([0.0; 4], 0.0),
        };
        Self {
            texel_and_offset: [1.0 / ww, 1.0 / wh, 0.0, hud.opacity.clamp(0.0, 1.0)],
            capsule_rect: [
                hud.capsule_rect.x,
                hud.capsule_rect.y,
                hud.capsule_rect.width,
                hud.capsule_rect.height,
            ],
            popover_rect: pop,
            params: [ww, wh, hud.corner_radius.max(0.0), has_pop],
        }
    }
}

/// Evaluate the unnormalized 2-lobe Lanczos kernel `L_2(x)`.
#[inline]
pub fn lanczos2_weight(x: f32) -> f32 {
    let ax = x.abs();
    if ax < 1e-6 {
        return 1.0;
    }
    if ax >= 2.0 {
        return 0.0;
    }
    let pi_x = std::f32::consts::PI * ax;
    let pi_x_half = 0.5 * pi_x;
    (pi_x.sin() / pi_x) * (pi_x_half.sin() / pi_x_half)
}

/// Compute normalized 4-tap Lanczos-2 weights for fractional texel phase `f in [0, 1)`
/// corresponding to offsets `(-1, 0, +1, +2)`. Guaranteed partition of unity (`sum == 1.0`).
#[inline]
pub fn lanczos2_weights_4(f: f32) -> [f32; 4] {
    let f = f.clamp(0.0, 1.0);
    let w0 = lanczos2_weight(f + 1.0);
    let w1 = lanczos2_weight(f);
    let w2 = lanczos2_weight(1.0 - f);
    let w3 = lanczos2_weight(2.0 - f);
    let sum = w0 + w1 + w2 + w3;
    if sum.abs() < 1e-6 {
        [0.0, 1.0, 0.0, 0.0]
    } else {
        [w0 / sum, w1 / sum, w2 / sum, w3 / sum]
    }
}

/// Compute normalized `[u_min, v_min, u_max, v_max]` crop UVs inside a coded surface
/// (e.g., `1920x1080` active display inside a macroblock-aligned `1920x1088` NV12 surface).
pub fn compute_crop_uv(
    coded_w: u32,
    coded_h: u32,
    crop_x: u32,
    crop_y: u32,
    display_w: u32,
    display_h: u32,
) -> [f32; 4] {
    if coded_w == 0 || coded_h == 0 || display_w == 0 || display_h == 0 {
        return [0.0, 0.0, 1.0, 1.0];
    }
    let cw = coded_w as f32;
    let ch = coded_h as f32;
    let x0 = (crop_x.min(coded_w.saturating_sub(1))) as f32;
    let y0 = (crop_y.min(coded_h.saturating_sub(1))) as f32;
    let x1 = ((crop_x.saturating_add(display_w)).min(coded_w)) as f32;
    let y1 = ((crop_y.saturating_add(display_h)).min(coded_h)) as f32;
    [x0 / cw, y0 / ch, (x1 / cw).max((x0 + 1.0) / cw), (y1 / ch).max((y0 + 1.0) / ch)]
}

/// Compute exact chroma-plane continuous aperture `[cu_min, cv_min, cu_max, cv_max]`,
/// exact integer-texel center clamp bounds `[clamp_u_min, clamp_v_min, clamp_u_max, clamp_v_max]`,
/// and actual chroma plane dimensions `(chroma_coded_w, chroma_coded_h)` matching `decode.rs`'s
/// `div_ceil(2)` subsampled plane geometry (exact on BOTH odd and even dimensions!).
pub fn compute_chroma_crop_uv(
    layout: PixelLayout,
    coded_w: u32,
    coded_h: u32,
    crop_x: u32,
    crop_y: u32,
    display_w: u32,
    display_h: u32,
) -> ([f32; 4], [f32; 4], u32, u32) {
    if coded_w == 0 || coded_h == 0 || display_w == 0 || display_h == 0 {
        return (
            [0.0, 0.0, 1.0, 1.0],
            [0.0, 0.0, 1.0, 1.0],
            coded_w.max(1),
            coded_h.max(1),
        );
    }
    let (sub_x, sub_y) = match layout {
        PixelLayout::Nv12 | PixelLayout::P010 | PixelLayout::Yuv420p => (2u32, 2u32),
        PixelLayout::Yuv422p => (2u32, 1u32),
        PixelLayout::Yuv444p | PixelLayout::Rgba | PixelLayout::Bgra => (1u32, 1u32),
    };
    let chroma_w = coded_w.div_ceil(sub_x).max(1);
    let chroma_h = coded_h.div_ceil(sub_y).max(1);
    let cw = chroma_w as f32;
    let ch = chroma_h as f32;

    let first_luma_x = crop_x.min(coded_w.saturating_sub(1));
    let first_luma_y = crop_y.min(coded_h.saturating_sub(1));
    let end_luma_x = crop_x.saturating_add(display_w).min(coded_w).max(first_luma_x + 1);
    let end_luma_y = crop_y.saturating_add(display_h).min(coded_h).max(first_luma_y + 1);

    // Exact integer first and last covered chroma texels (matches decode.rs `x >> 1` / `y >> 1`!).
    let first_cx = (first_luma_x / sub_x).min(chroma_w - 1);
    let first_cy = (first_luma_y / sub_y).min(chroma_h - 1);
    let last_cx = ((end_luma_x - 1) / sub_x).min(chroma_w - 1);
    let last_cy = ((end_luma_y - 1) / sub_y).min(chroma_h - 1);

    let clamp_uv = [
        (first_cx as f32 + 0.5) / cw,
        (first_cy as f32 + 0.5) / ch,
        (last_cx as f32 + 0.5) / cw,
        (last_cy as f32 + 0.5) / ch,
    ];

    let crop_uv = if sub_x == 1 && sub_y == 1 {
        compute_crop_uv(coded_w, coded_h, crop_x, crop_y, display_w, display_h)
    } else {
        let x0 = first_luma_x as f32 / sub_x as f32;
        let y0 = first_luma_y as f32 / sub_y as f32;
        let x1 = end_luma_x as f32 / sub_x as f32;
        let y1 = end_luma_y as f32 / sub_y as f32;
        [
            (x0 / cw).clamp(0.0, 1.0),
            (y0 / ch).clamp(0.0, 1.0),
            (x1 / cw).clamp((x0 + 0.5) / cw, 1.0),
            (y1 / ch).clamp((y0 + 0.5) / ch, 1.0),
        ]
    };

    (crop_uv, clamp_uv, chroma_w, chroma_h)
}

/// Premultiplied-over composite used by all three GPU shaders for bilinear-filtered
/// persistent lossless tile overlays (avoids double-applying edge alpha coverage!).
#[inline]
pub fn composite_premul_tile_over_video(video_rgb: [f32; 3], tile_rgba: [f32; 4]) -> [f32; 3] {
    let inv = 1.0 - tile_rgba[3].clamp(0.0, 1.0);
    [
        (tile_rgba[0] + video_rgb[0] * inv).clamp(0.0, 1.0),
        (tile_rgba[1] + video_rgb[1] * inv).clamp(0.0, 1.0),
        (tile_rgba[2] + video_rgb[2] * inv).clamp(0.0, 1.0),
    ]
}

/// Project remote software/GPU cursor geometry into physical window pixel rect `[x, y, w, h]`.
pub fn compute_cursor_screen_rect(
    mapping: &ViewportMapping,
    cursor: &CursorOverlayState,
) -> Option<[f32; 4]> {
    if !cursor.visible
        || cursor.w == 0
        || cursor.h == 0
        || cursor.bgra.is_empty()
        || mapping.frame_w == 0
        || mapping.frame_h == 0
        || mapping.draw_w <= 0.0
        || mapping.draw_h <= 0.0
    {
        return None;
    }
    let sx = mapping.draw_w / mapping.frame_w as f32;
    let sy = mapping.draw_h / mapping.frame_h as f32;
    let x = mapping.offset_x + (cursor.x - cursor.hx) as f32 * sx;
    let y = mapping.offset_y + (cursor.y - cursor.hy) as f32 * sy;
    let w = (cursor.w as f32 * sx).max(1.0);
    let h = (cursor.h as f32 * sy).max(1.0);
    Some([x, y, w, h])
}

/// Project remote cursor geometry clipped strictly to the active video viewport (and window
/// bounds), returning `(clipped_rect_px, matching_uv_rect)` so GPU cursor quads never bleed
/// into letterbox bars when the cursor hotspot approaches a video edge!
pub fn compute_clipped_cursor_quad(
    mapping: &ViewportMapping,
    cursor: &CursorOverlayState,
) -> Option<([f32; 4], [f32; 4])> {
    let [x, y, w, h] = compute_cursor_screen_rect(mapping, cursor)?;
    let vp_x0 = mapping.offset_x.max(0.0);
    let vp_y0 = mapping.offset_y.max(0.0);
    let vp_x1 = (mapping.offset_x + mapping.draw_w).min(mapping.window_w as f32);
    let vp_y1 = (mapping.offset_y + mapping.draw_h).min(mapping.window_h as f32);

    let cx0 = x.max(vp_x0);
    let cy0 = y.max(vp_y0);
    let cx1 = (x + w).min(vp_x1);
    let cy1 = (y + h).min(vp_y1);
    let cw = cx1 - cx0;
    let ch = cy1 - cy0;
    if cw <= 0.0 || ch <= 0.0 {
        return None;
    }
    let u0 = ((cx0 - x) / w).clamp(0.0, 1.0);
    let v0 = ((cy0 - y) / h).clamp(0.0, 1.0);
    let du = (cw / w).clamp(0.0, 1.0 - u0);
    let dv = (ch / h).clamp(0.0, 1.0 - v0);
    Some(([cx0, cy0, cw, ch], [u0, v0, du, dv]))
}

/// Determine the physical window rect onto which [`HudRenderPacket::surface`] should be drawn.
///
/// Supports both full-window rasterized HUD surfaces (`surface.dims == window_dims`) and
/// tight capsule/popover bounding-box surfaces.
pub fn compute_hud_target_rect(hud: &HudRenderPacket, window_w: u32, window_h: u32) -> HudRect {
    let Some(surf) = hud.surface.as_ref() else {
        return hud.capsule_rect;
    };
    let mut union = hud.capsule_rect;
    if let Some(pop) = hud.popover_rect
        && !pop.is_empty()
    {
        if union.is_empty() {
            union = pop;
        } else {
            let x0 = union.x.min(pop.x);
            let y0 = union.y.min(pop.y);
            let x1 = (union.x + union.width).max(pop.x + pop.width);
            let y1 = (union.y + union.height).max(pop.y + pop.height);
            union = HudRect::new(x0, y0, x1 - x0, y1 - y0);
        }
    }
    let matches_full_window = (surf.width == window_w && surf.height == window_h)
        || (hud.physical_size.0 > 0
            && hud.physical_size.1 > 0
            && surf.width == hud.physical_size.0
            && surf.height == hud.physical_size.1
            && ((surf.width as f32 - union.width).abs() > 2.0
                || (surf.height as f32 - union.height).abs() > 2.0));
    if matches_full_window || union.is_empty() {
        HudRect::new(0.0, 0.0, window_w as f32, window_h as f32)
    } else {
        union
    }
}

/// Convert straight BGRA cursor pixels (from `CursorMsg::Shape`) into premultiplied RGBA8
/// pixels suitable for hardware premultiplied alpha blending (`ONE, ONE_MINUS_SRC_ALPHA`).
pub fn premultiply_bgra_to_rgba(bgra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bgra.len());
    for px in bgra.chunks_exact(4) {
        let b = px[0] as u16;
        let g = px[1] as u16;
        let r = px[2] as u16;
        let a = px[3] as u16;
        out.push(((r * a + 127) / 255) as u8);
        out.push(((g * a + 127) / 255) as u8);
        out.push(((b * a + 127) / 255) as u8);
        out.push(a as u8);
    }
    out
}

/// Validated clipped dirty tile update ready for GPU subresource upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClippedTileUpload {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    /// Tightly packed opaque RGBA8 pixels (`width * height * 4` bytes, alpha forced to `255`).
    pub rgba: Vec<u8>,
}

/// Staged tile synchronization plan prepared for GPU upload; committed ONLY after GPU
/// texture allocation, optional clear, and all dirty-rect uploads succeed.
///
/// Carries full `(stream_gen, width, height, frame_seq)` identity so stale commits across
/// generation/dimension switches are always rejected, and carries `new_tile_count` separately
/// from `uploads.len()` so full replays after a partial upload failure restore all previously
/// committed refinements without double-counting `tiles_applied`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileSyncPlan {
    pub stream_gen: u64,
    pub width: u32,
    pub height: u32,
    pub frame_seq: u32,
    pub must_clear: bool,
    pub new_tile_count: usize,
    pub uploads: Vec<ClippedTileUpload>,
}

fn tile_rect_covered_by(inner: &ClippedTileUpload, outer: &ClippedTileUpload) -> bool {
    let ix1 = inner.x.saturating_add(inner.width);
    let iy1 = inner.y.saturating_add(inner.height);
    let ox1 = outer.x.saturating_add(outer.width);
    let oy1 = outer.y.saturating_add(outer.height);
    inner.x >= outer.x && inner.y >= outer.y && ix1 <= ox1 && iy1 <= oy1
}

/// Shared `(stream_gen, frame_seq)`-fenced persistent 64x64 lossless still-refinement tile tracker.
///
/// Guarantees:
/// - Zero per-frame clear overhead during moving video (overlay stays disabled until a
///   matching tile batch arrives for the current `(stream_gen, frame_seq)`).
/// - Invalidates overlays on ANY `stream_gen`, dimension, or `frame_seq` change.
/// - Strict `base_frame_seq` fence: stale/mismatched batches are dropped and counted.
/// - Durable bounded per-frame retention (`committed_tiles` + `pending_tiles`): transient GPU alloc
///   or upload failures NEVER discard refinements, `invalidate_after_upload_failure()` preserves
///   previously committed same-frame refinements for full ordered replay, and opaque-coverage
///   pruning + full-frame canvas compaction guarantees O(frame_w * frame_h * 4) bounded memory
///   even under arbitrary overlapping tile sequences!
#[derive(Debug, Default, Clone)]
pub struct PersistentTileState {
    stream_gen: u64,
    width: u32,
    height: u32,
    current_frame_seq: Option<u32>,
    cleared_for: Option<(u64, u32)>,
    has_active_tiles: bool,
    needs_clear_before_upload: bool,
    needs_replay: bool,
    committed_tiles: Vec<ClippedTileUpload>,
    pending_tiles: Vec<ClippedTileUpload>,
    /// Counts accepted individual tile updates currently represented by `pending_tiles`
    /// (decoupled from `pending_tiles.len()` so covered-tile pruning preserves exact counts).
    pending_tile_updates: usize,
    tiles_applied: u64,
    stale_tiles_dropped: u64,
}

impl PersistentTileState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.stream_gen = 0;
        self.width = 0;
        self.height = 0;
        self.current_frame_seq = None;
        self.cleared_for = None;
        self.has_active_tiles = false;
        self.needs_clear_before_upload = false;
        self.needs_replay = false;
        self.committed_tiles.clear();
        self.pending_tiles.clear();
        self.pending_tile_updates = 0;
    }

    /// Full session-boundary reset clearing pending/committed tile state and counters (`P1-7`).
    pub fn reset_for_new_session(&mut self) {
        self.reset();
        self.tiles_applied = 0;
        self.stale_tiles_dropped = 0;
    }

    /// Notify tile tracker that a new base frame has been staged.
    pub fn on_new_frame(
        &mut self,
        stream_gen: u64,
        width: u32,
        height: u32,
        frame_seq: Option<u32>,
    ) {
        let gen_changed = self.stream_gen != stream_gen;
        let dims_changed = self.width != width || self.height != height;
        let seq_changed = self.current_frame_seq != frame_seq || frame_seq.is_none();
        self.stream_gen = stream_gen;
        self.width = width;
        self.height = height;
        self.current_frame_seq = frame_seq;
        if gen_changed || dims_changed || seq_changed {
            self.has_active_tiles = false;
            self.cleared_for = None;
            self.needs_clear_before_upload = true;
            self.needs_replay = false;
            self.committed_tiles.clear();
            self.pending_tiles.clear();
            self.pending_tile_updates = 0;
        }
    }

    fn compact_history_if_oversized(history: &mut Vec<ClippedTileUpload>, width: u32, height: u32) {
        let Some(frame_bytes) = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            return;
        };
        if frame_bytes == 0 || history.len() <= 1 {
            return;
        }
        let total_bytes: usize = history.iter().map(|t| t.rgba.len()).sum();
        if total_bytes <= frame_bytes {
            return;
        }
        // Fold arbitrarily many overlapping tiles into one exact sparse-alpha canvas bounded
        // strictly to `width * height * 4` bytes (only uploaded when `must_clear == true`).
        let mut canvas = vec![0u8; frame_bytes];
        let fw = width as usize;
        let fh = height as usize;
        for up in history.iter() {
            let ux = up.x as usize;
            let uy = up.y as usize;
            let uw = (up.width as usize).min(fw.saturating_sub(ux));
            let uh = (up.height as usize).min(fh.saturating_sub(uy));
            for row in 0..uh {
                let src_off = row * (up.width as usize) * 4;
                let dst_off = ((uy + row) * fw + ux) * 4;
                let src_row = &up.rgba[src_off..src_off + uw * 4];
                let dst_row = &mut canvas[dst_off..dst_off + uw * 4];
                for (d, s) in dst_row.chunks_exact_mut(4).zip(src_row.chunks_exact(4)) {
                    if s[3] != 0 {
                        d.copy_from_slice(s);
                    }
                }
            }
        }
        history.clear();
        history.push(ClippedTileUpload {
            x: 0,
            y: 0,
            width,
            height,
            rgba: canvas,
        });
    }

    /// Phase 1: Validate a [`LosslessTileBatch`] against the active `frame_seq` and bounds,
    /// retaining clipped uploads in `pending_tiles` until GPU upload succeeds via
    /// [`Self::prepare_sync`] + [`Self::commit_sync`].
    ///
    /// Returns `true` iff at least one valid tile was enqueued for GPU upload.
    pub fn enqueue_batch(&mut self, batch: &LosslessTileBatch) -> bool {
        if self.width == 0 || self.height == 0 {
            return false;
        }
        if self.current_frame_seq != Some(batch.base_frame_seq) {
            self.stale_tiles_dropped = self.stale_tiles_dropped.saturating_add(1);
            return false;
        }

        let fw = self.width as usize;
        let fh = self.height as usize;
        let mut added = false;

        for tile in &batch.tiles {
            let tx = tile.x as usize;
            let ty = tile.y as usize;
            let tw = tile.w as usize;
            let th = tile.h as usize;
            if tw == 0 || th == 0 || tx >= fw || ty >= fh {
                continue;
            }
            let expected_len = match tw.checked_mul(th).and_then(|px| px.checked_mul(4)) {
                Some(n) => n,
                None => continue,
            };
            if tile.rgba.len() < expected_len {
                continue;
            }
            let copy_w = tw.min(fw - tx);
            let copy_h = th.min(fh - ty);
            if copy_w == 0 || copy_h == 0 {
                continue;
            }
            let mut rgba = Vec::with_capacity(copy_w * copy_h * 4);
            for row in 0..copy_h {
                let src_off = row * tw * 4;
                let row_slice = &tile.rgba[src_off..src_off + copy_w * 4];
                for px in row_slice.chunks_exact(4) {
                    rgba.push(px[0]);
                    rgba.push(px[1]);
                    rgba.push(px[2]);
                    rgba.push(255); // Guarantee opaque lossless replacement in GPU premul-over.
                }
            }
            let up = ClippedTileUpload {
                x: tx as u32,
                y: ty as u32,
                width: copy_w as u32,
                height: copy_h as u32,
                rgba,
            };
            // Every tile replacement is 100% opaque, so any earlier pending tile fully covered
            // by `up` is completely overwritten regardless of intervening overlaps!
            self.pending_tiles.retain(|e| !tile_rect_covered_by(e, &up));
            self.pending_tiles.push(up);
            self.pending_tile_updates = self.pending_tile_updates.saturating_add(1);
            added = true;
        }

        added
    }

    /// True iff unuploaded pending refinements or invalidated committed refinements still
    /// need synchronization to the GPU tile texture before the frame can be presented.
    #[inline]
    pub fn has_pending_sync(&self) -> bool {
        !self.pending_tiles.is_empty() || (self.needs_replay && !self.committed_tiles.is_empty())
    }

    /// Phase 2: Build the exact GPU upload plan (clear + full replay of committed + pending
    /// tiles when required, or incremental pending delta otherwise).
    pub fn prepare_sync(&self) -> Option<TileSyncPlan> {
        if !self.has_pending_sync() {
            return None;
        }
        let seq = self.current_frame_seq?;
        let must_clear = self.needs_clear_before_upload
            || self.needs_replay
            || self.cleared_for != Some((self.stream_gen, seq));
        let mut uploads = Vec::with_capacity(
            if must_clear {
                self.committed_tiles.len()
            } else {
                0
            } + self.pending_tiles.len(),
        );
        if must_clear {
            uploads.extend(self.committed_tiles.iter().cloned());
        }
        uploads.extend(self.pending_tiles.iter().cloned());
        if uploads.is_empty() {
            return None;
        }
        Some(TileSyncPlan {
            stream_gen: self.stream_gen,
            width: self.width,
            height: self.height,
            frame_seq: seq,
            must_clear,
            new_tile_count: self.pending_tile_updates,
            uploads,
        })
    }

    /// Phase 3: Commit a previously prepared [`TileSyncPlan`] ONLY after GPU texture clear &
    /// all dirty-rect uploads succeeded. Fenced on `(stream_gen, width, height, frame_seq)`.
    pub fn commit_sync(&mut self, plan: &TileSyncPlan) {
        if self.stream_gen != plan.stream_gen
            || self.width != plan.width
            || self.height != plan.height
            || self.current_frame_seq != Some(plan.frame_seq)
        {
            return;
        }
        for up in self.pending_tiles.drain(..) {
            // Because every lossless tile replacement is 100% opaque (alpha=255), any earlier
            // committed tile fully covered by `up` is completely overwritten even when
            // intervening updates overlapped it!
            self.committed_tiles
                .retain(|existing| !tile_rect_covered_by(existing, &up));
            self.committed_tiles.push(up);
        }
        Self::compact_history_if_oversized(&mut self.committed_tiles, self.width, self.height);
        let applied = self.pending_tile_updates.min(plan.new_tile_count);
        self.pending_tile_updates = self.pending_tile_updates.saturating_sub(applied);
        self.needs_clear_before_upload = false;
        self.needs_replay = false;
        self.cleared_for = Some((self.stream_gen, plan.frame_seq));
        self.has_active_tiles = !self.committed_tiles.is_empty();
        self.tiles_applied = self.tiles_applied.saturating_add(applied as u64);
    }

    /// Invalidate active GPU overlay state after a partial or failed GPU tile upload while
    /// preserving ALL previously committed and pending refinements for clean full replay!
    pub fn invalidate_after_upload_failure(&mut self) {
        self.has_active_tiles = false;
        self.cleared_for = None;
        self.needs_clear_before_upload = true;
        self.needs_replay = !self.committed_tiles.is_empty() || !self.pending_tiles.is_empty();
    }

    #[inline]
    pub fn has_active_tiles(&self) -> bool {
        self.has_active_tiles
    }

    #[inline]
    pub fn tiles_applied(&self) -> u64 {
        self.tiles_applied
    }

    #[inline]
    pub fn stale_tiles_dropped(&self) -> u64 {
        self.stale_tiles_dropped
    }
}

/// Execution plan for conditional Kawase backdrop blur + Sequoia HUD overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HudCompositePlan {
    /// True iff the HUD surface should be drawn over the backbuffer.
    pub draw_hud: bool,
    /// True iff the offscreen scene RT + 2-pass Kawase blur RTs should run.
    /// Guaranteed `false` when `hud` is `None`, `!hud.is_visible()`, or `!hud.should_blur()`.
    pub run_kawase_blur: bool,
    /// Half-resolution Kawase blur target dimensions when `run_kawase_blur == true`.
    pub blur_dims: (u32, u32),
}

impl HudCompositePlan {
    pub fn from_packet(hud: Option<&HudRenderPacket>, window_w: u32, window_h: u32) -> Self {
        let Some(pkt) = hud else {
            return Self {
                draw_hud: false,
                run_kawase_blur: false,
                blur_dims: (0, 0),
            };
        };
        if !pkt.is_visible() {
            return Self {
                draw_hud: false,
                run_kawase_blur: false,
                blur_dims: (0, 0),
            };
        }
        let run_blur = pkt.should_blur() && window_w > 0 && window_h > 0;
        let blur_dims = if run_blur {
            ((window_w / 2).max(1), (window_h / 2).max(1))
        } else {
            (0, 0)
        };
        Self {
            draw_hud: true,
            run_kawase_blur: run_blur,
            blur_dims,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_rc_viewer_core::HudTextureSurface;
    use meshharbor_rc_viewer_core::datachannels::LosslessTile;

    #[test]
    fn color_matrix_full_and_limited_8bit_accuracy() {
        for cs in [ColorSpace::Bt601, ColorSpace::Bt709, ColorSpace::Bt2020] {
            // Limited range: Y=16 -> black (0,0,0), Y=235 -> white (255,255,255), Y=0 -> clamped 0.
            let lim = YuvColorMatrix::from_spec(cs, ColorRange::Limited, false, false);
            assert_eq!(lim.apply_u8(16, 128, 128), [0, 0, 0], "cs={cs:?} lim black");
            assert_eq!(lim.apply_u8(0, 128, 128), [0, 0, 0], "cs={cs:?} lim footroom");
            assert_eq!(
                lim.apply_u8(235, 128, 128),
                [255, 255, 255],
                "cs={cs:?} lim white"
            );
            assert_eq!(
                lim.apply_u8(255, 128, 128),
                [255, 255, 255],
                "cs={cs:?} lim headroom"
            );
            assert_eq!(
                lim.apply_u8(128, 128, 128),
                [130, 130, 130],
                "cs={cs:?} lim neutral gray"
            );

            // Full range (including yuvj_normalized with ColorRange::Unspecified):
            // Y=0 -> 0, Y=16 -> 16 (NOT crushed!), Y=128 -> 128, Y=235 -> 235 (NOT clipped!), Y=255 -> 255.
            for (range, yuvj) in [
                (ColorRange::Full, false),
                (ColorRange::Unspecified, true),
                (ColorRange::Limited, true),
            ] {
                let full = YuvColorMatrix::from_spec(cs, range, yuvj, false);
                assert_eq!(full.apply_u8(0, 128, 128), [0, 0, 0]);
                assert_eq!(full.apply_u8(16, 128, 128), [16, 16, 16]);
                assert_eq!(full.apply_u8(128, 128, 128), [128, 128, 128]);
                assert_eq!(full.apply_u8(235, 128, 128), [235, 235, 235]);
                assert_eq!(full.apply_u8(255, 128, 128), [255, 255, 255]);
            }
        }

        // Verify BT.601 vs BT.709 vs BT.2020 pure-color chroma divergence matches ITU-R math.
        // Pure red in BT.709 Limited: Y=63, Cb=102, Cr=240 -> approx (255, 0, 0).
        let bt709_lim =
            YuvColorMatrix::from_spec(ColorSpace::Bt709, ColorRange::Limited, false, false);
        let red_709 = bt709_lim.apply_u8(63, 102, 240);
        assert!(red_709[0] >= 253 && red_709[1] <= 3 && red_709[2] <= 3, "got {red_709:?}");

        // Pure red in BT.601 Full: Y=76, Cb=85, Cr=255 -> approx (255, 0, 0).
        let bt601_full =
            YuvColorMatrix::from_spec(ColorSpace::Bt601, ColorRange::Full, false, false);
        let red_601 = bt601_full.apply_u8(76, 85, 255);
        assert!(red_601[0] >= 253 && red_601[1] <= 3 && red_601[2] <= 3, "got {red_601:?}");

        // Pure blue in BT.2020 Full: Y = round(0.0593 * 255) = 15, Cb = 255, Cr = 128 -> approx (0, 0, 255).
        let bt2020_full =
            YuvColorMatrix::from_spec(ColorSpace::Bt2020, ColorRange::Full, false, false);
        let blue_2020 = bt2020_full.apply_u8(15, 255, 128);
        assert!(
            blue_2020[0] <= 16 && blue_2020[1] <= 3 && blue_2020[2] >= 253,
            "got {blue_2020:?}"
        );
    }

    #[test]
    fn color_matrix_p010_10bit_normalization_accuracy() {
        for cs in [ColorSpace::Bt709, ColorSpace::Bt2020] {
            // P010 Limited: Y10=64 (4096) -> 0, Y10=940 (60160) -> 255, neutral chroma U10=V10=512 (32768).
            let lim = YuvColorMatrix::from_spec(cs, ColorRange::Limited, false, true);
            assert_eq!(lim.apply_p010_u16(64 << 6, 512 << 6, 512 << 6), [0, 0, 0]);
            assert_eq!(lim.apply_p010_u16(0, 512 << 6, 512 << 6), [0, 0, 0]);
            assert_eq!(
                lim.apply_p010_u16(940 << 6, 512 << 6, 512 << 6),
                [255, 255, 255]
            );
            assert_eq!(
                lim.apply_p010_u16(1023 << 6, 512 << 6, 512 << 6),
                [255, 255, 255]
            );

            // P010 Full: Y10=0 -> 0, Y10=512 -> 128, Y10=1023 (65472) -> 255.
            let full = YuvColorMatrix::from_spec(cs, ColorRange::Full, false, true);
            assert_eq!(full.apply_p010_u16(0, 512 << 6, 512 << 6), [0, 0, 0]);
            assert_eq!(
                full.apply_p010_u16(512 << 6, 512 << 6, 512 << 6),
                [128, 128, 128]
            );
            assert_eq!(
                full.apply_p010_u16(1023 << 6, 512 << 6, 512 << 6),
                [255, 255, 255]
            );
        }
    }

    #[test]
    fn lanczos2_weights_maintain_exact_partition_of_unity() {
        for step in 0..=20 {
            let f = step as f32 / 20.0;
            let w = lanczos2_weights_4(f);
            let sum: f32 = w.iter().sum();
            assert!((sum - 1.0).abs() < 1e-5, "f={f} sum={sum}");
        }
        // At exact texel center f = 0.0 -> identity impulse [0, 1, 0, 0].
        let w0 = lanczos2_weights_4(0.0);
        assert!(w0[0].abs() < 1e-6 && (w0[1] - 1.0).abs() < 1e-6 && w0[2].abs() < 1e-6);
    }

    #[test]
    fn hud_composite_plan_direct_flip_bypass() {
        assert_eq!(
            HudCompositePlan::from_packet(None, 1920, 1080),
            HudCompositePlan {
                draw_hud: false,
                run_kawase_blur: false,
                blur_dims: (0, 0),
            }
        );

        let valid_surf = HudTextureSurface {
            rgba8: vec![255; 20 * 10 * 4],
            width: 20,
            height: 10,
            revision: 1,
        };
        let hidden = HudRenderPacket {
            capsule_rect: HudRect::new(100.0, 20.0, 200.0, 44.0),
            opacity: 0.0,
            surface: Some(valid_surf.clone()),
            physical_size: (1920, 1080),
            popover_rect: None,
            blur_enabled: true,
            corner_radius: 16.0,
        };
        assert!(!HudCompositePlan::from_packet(Some(&hidden), 1920, 1080).draw_hud);
        assert!(!HudCompositePlan::from_packet(Some(&hidden), 1920, 1080).run_kawase_blur);

        let visible_no_blur = HudRenderPacket {
            opacity: 0.9,
            blur_enabled: false,
            ..hidden.clone()
        };
        let p_no_blur = HudCompositePlan::from_packet(Some(&visible_no_blur), 1920, 1080);
        assert!(p_no_blur.draw_hud);
        assert!(!p_no_blur.run_kawase_blur);

        let visible_blur = HudRenderPacket {
            opacity: 0.9,
            blur_enabled: true,
            ..hidden
        };
        let p_blur = HudCompositePlan::from_packet(Some(&visible_blur), 1920, 1080);
        assert!(p_blur.draw_hud);
        assert!(p_blur.run_kawase_blur);
        assert_eq!(p_blur.blur_dims, (960, 540));
    }

    #[test]
    fn persistent_tile_state_fences_stream_gen_seq_clips_and_replays_after_failure() {
        let mut tiles = PersistentTileState::new();
        tiles.on_new_frame(1, 16, 16, Some(10));
        assert!(!tiles.has_active_tiles());
        assert!(!tiles.has_pending_sync());

        // Stale seq dropped.
        assert!(!tiles.enqueue_batch(&LosslessTileBatch {
            base_frame_seq: 9,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 4,
                h: 4,
                rgba: [10, 20, 30, 255].repeat(16),
            }],
        }));
        assert_eq!(tiles.stale_tiles_dropped(), 1);
        assert!(!tiles.has_active_tiles());
        assert!(!tiles.has_pending_sync());

        // First matching batch enqueued: if GPU upload fails before commit, pending sync and
        // `must_clear` remain preserved cleanly!
        let batch1 = LosslessTileBatch {
            base_frame_seq: 10,
            tiles: vec![LosslessTile {
                x: 14,
                y: 14,
                w: 4,
                h: 4,
                rgba: [10, 20, 30, 0].repeat(16),
            }],
        };
        assert!(tiles.enqueue_batch(&batch1));
        assert!(tiles.has_pending_sync());
        let plan_uncommitted = tiles.prepare_sync().unwrap();
        assert!(plan_uncommitted.must_clear);
        assert!(!tiles.has_active_tiles());
        assert_eq!(tiles.tiles_applied(), 0);

        // Retry after simulated upload failure STILL requests must_clear == true and preserves tile1!
        let plan1 = tiles.prepare_sync().unwrap();
        assert!(plan1.must_clear);
        assert_eq!(plan1.new_tile_count, 1);
        assert_eq!(plan1.uploads.len(), 1);
        assert_eq!(
            (
                plan1.uploads[0].x,
                plan1.uploads[0].y,
                plan1.uploads[0].width,
                plan1.uploads[0].height
            ),
            (14, 14, 2, 2)
        );
        assert_eq!(plan1.uploads[0].rgba[3], 255);
        tiles.commit_sync(&plan1);
        assert!(tiles.has_active_tiles());
        assert!(!tiles.has_pending_sync());
        assert_eq!(tiles.tiles_applied(), 1);

        // Second matching batch for same (stream_gen=1, seq=10) does NOT clear previous tiles.
        assert!(tiles.enqueue_batch(&LosslessTileBatch {
            base_frame_seq: 10,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 2,
                h: 2,
                rgba: [200, 100, 50, 255].repeat(4),
            }],
        }));
        let plan2 = tiles.prepare_sync().unwrap();
        assert!(!plan2.must_clear);
        assert_eq!(plan2.new_tile_count, 1);
        assert_eq!(plan2.uploads.len(), 1);

        // Simulate partial GPU upload failure on batch 2 -> invalidate_after_upload_failure()!
        // Both previously committed tile 1 AND pending tile 2 MUST be replayed after clear,
        // without double-counting tile 1 in `tiles_applied`!
        tiles.invalidate_after_upload_failure();
        assert!(!tiles.has_active_tiles());
        assert!(tiles.has_pending_sync());
        let replay = tiles.prepare_sync().unwrap();
        assert!(replay.must_clear);
        assert_eq!(replay.uploads.len(), 2);
        assert_eq!(replay.new_tile_count, 1);
        assert_eq!((replay.uploads[0].x, replay.uploads[0].y), (14, 14));
        assert_eq!((replay.uploads[1].x, replay.uploads[1].y), (0, 0));
        tiles.commit_sync(&replay);
        assert!(tiles.has_active_tiles());
        assert!(!tiles.has_pending_sync());
        assert_eq!(tiles.tiles_applied(), 2);

        // Stream-generation change with IDENTICAL dimensions and REUSED frame_seq=10 MUST
        // invalidate previous overlay, reject stale staged commits, and require a fresh clear!
        tiles.on_new_frame(2, 16, 16, Some(10));
        assert!(!tiles.has_active_tiles());
        assert!(!tiles.has_pending_sync());
        // Attempting to commit `replay` from stream_gen=1 MUST be rejected cleanly!
        tiles.commit_sync(&replay);
        assert!(!tiles.has_active_tiles());
        assert_eq!(tiles.tiles_applied(), 2);
        // Alternating overlapping tiles at x=0 and x=1 repeated 200 times MUST stay bounded
        // to 2 retained entries (never growing unboundedly!).
        tiles.on_new_frame(3, 16, 16, Some(20));
        for iter in 0..200u32 {
            let x = (iter % 2) as u16;
            let c = (iter % 250) as u8;
            assert!(tiles.enqueue_batch(&LosslessTileBatch {
                base_frame_seq: 20,
                tiles: vec![LosslessTile {
                    x,
                    y: 0,
                    w: 4,
                    h: 4,
                    rgba: [c, 10, 20, 255].repeat(16),
                }],
            }));
            let plan = tiles.prepare_sync().unwrap();
            tiles.commit_sync(&plan);
        }
        assert_eq!(tiles.committed_tiles.len(), 2);

        // Many distinct overlapping rectangles exceeding frame size MUST fold into a single
        // bounded full-frame replay snapshot (`<= width * height * 4` bytes)!
        tiles.on_new_frame(4, 8, 8, Some(21));
        for x in 0..6u16 {
            for y in 0..6u16 {
                assert!(tiles.enqueue_batch(&LosslessTileBatch {
                    base_frame_seq: 21,
                    tiles: vec![LosslessTile {
                        x,
                        y,
                        w: 3,
                        h: 3,
                        rgba: [x as u8 * 30, y as u8 * 30, 128, 255].repeat(9),
                    }],
                }));
                let plan = tiles.prepare_sync().unwrap();
                tiles.commit_sync(&plan);
            }
        }
        let total_retained: usize = tiles.committed_tiles.iter().map(|t| t.rgba.len()).sum();
        assert!(total_retained <= 8 * 8 * 4, "retained={total_retained}");
    }

    #[test]
    fn clipped_cursor_quad_never_bleeds_into_letterbox_and_preserves_uvs() {
        // 1600x900 video centered inside 1600x1200 window (letterbox bars y in [0..150) & [1050..1200)).
        let map = ViewportMapping::compute_with_mode(1600, 1200, 1600, 900, ScalingMode::Fit);
        let cursor = CursorOverlayState {
            visible: true,
            id: 1,
            w: 20,
            h: 20,
            hx: 10,
            hy: 10,
            x: 100,
            y: 0, // top half of cursor (10px) would extend into top letterbox bar y=140..150!
            bgra: vec![255; 20 * 20 * 4],
        };
        let (rect, uv) = compute_clipped_cursor_quad(&map, &cursor).unwrap();
        assert!((rect[0] - 90.0).abs() < 1e-4);
        assert!((rect[1] - 150.0).abs() < 1e-4); // Clipped cleanly to video top edge y=150!
        assert!((rect[2] - 20.0).abs() < 1e-4);
        assert!((rect[3] - 10.0).abs() < 1e-4); // Bottom half only!
        assert!((uv[0] - 0.0).abs() < 1e-4);
        assert!((uv[1] - 0.5).abs() < 1e-4); // Starts at v=0.5 so cursor is NOT stretched!
        assert!((uv[2] - 1.0).abs() < 1e-4);
        assert!((uv[3] - 0.5).abs() < 1e-4);
    }

    #[test]
    fn premultiplied_tile_composite_avoids_bilinear_dark_seam_and_odd_chroma_crop_aligns() {
        // 50% bilinear edge between opaque white tile (1,1,1,1) and transparent black (0,0,0,0)
        // produces premultiplied sample (0.5, 0.5, 0.5, 0.5).
        // Over black video (0,0,0) -> 0.5 (NOT 0.25!). Over white video (1,1,1) -> 1.0 (NO dark seam!).
        let over_black = composite_premul_tile_over_video([0.0, 0.0, 0.0], [0.5, 0.5, 0.5, 0.5]);
        assert!((over_black[0] - 0.5).abs() < 1e-6);
        let over_white = composite_premul_tile_over_video([1.0, 1.0, 1.0], [0.5, 0.5, 0.5, 0.5]);
        assert!((over_white[0] - 1.0).abs() < 1e-6);

        // Odd 5x5 4:2:0 frame: chroma plane is 3x3 (`div_ceil(2)`), last covered texel is 2 -> center 2.5/3.0!
        let (c_uv, c_clamp, cw, ch) = compute_chroma_crop_uv(PixelLayout::Nv12, 5, 5, 0, 0, 5, 5);
        assert_eq!((cw, ch), (3, 3));
        assert!((c_uv[0] - 0.0).abs() < 1e-6);
        assert!((c_uv[2] - (2.5 / 3.0)).abs() < 1e-5);
        assert!((c_clamp[0] - (0.5 / 3.0)).abs() < 1e-6);
        assert!((c_clamp[2] - (2.5 / 3.0)).abs() < 1e-6);
        // Final pixel x=4 (rel=4.5/5=0.9) maps to chroma texel floor(cuv * 3) == 2 (matching decode.rs `4>>1`)!
        let rel_last = 4.5 / 5.0;
        let cuv_last = (c_uv[0] + (c_uv[2] - c_uv[0]) * rel_last).clamp(c_clamp[0], c_clamp[2]);
        assert_eq!((cuv_last * cw as f32).floor() as u32, 2);

        // Macroblock-aligned 1920x1080 inside 1920x1088: chroma is 960x544, last_cy=539 -> clamp_v_max=539.5/544.
        let (c_hd, clamp_hd, cw_hd, ch_hd) =
            compute_chroma_crop_uv(PixelLayout::Nv12, 1920, 1088, 0, 0, 1920, 1080);
        assert_eq!((cw_hd, ch_hd), (960, 544));
        assert!((c_hd[2] - 1.0).abs() < 1e-6);
        assert!((c_hd[3] - (540.0 / 544.0)).abs() < 1e-6);
        assert!((clamp_hd[3] - (539.5 / 544.0)).abs() < 1e-6);
    }

    #[test]
    fn premultiply_bgra_to_rgba_converts_and_swizzles_accurately() {
        let pm = premultiply_bgra_to_rgba(&[255, 128, 0, 128, 10, 20, 30, 255]);
        assert_eq!(pm.len(), 8);
        // First pixel: BGRA(255, 128, 0, 128) -> RGBA(0, 64, 128, 128)
        assert_eq!(pm[0], 0);
        assert!((pm[1] as i32 - 64).abs() <= 1);
        assert!((pm[2] as i32 - 128).abs() <= 1);
        assert_eq!(pm[3], 128);
        // Second pixel: opaque BGRA(10, 20, 30, 255) -> RGBA(30, 20, 10, 255)
        assert_eq!(&pm[4..8], &[30, 20, 10, 255]);
    }
}
