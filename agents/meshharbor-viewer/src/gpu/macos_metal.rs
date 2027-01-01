// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! macOS Zero-Copy Metal + CoreVideo `CVMetalTextureCache` Presenter.
//!
//! Architecture & invariants:
//! - Zero additional Cargo crates beyond the existing workspace `objc2` 0.6, `objc2-foundation`,
//!   `objc2-quartz-core`, and `objc2-app-kit` dependencies; links system `Metal`, `CoreVideo`,
//!   and `CoreFoundation` frameworks directly.
//! - Attaches `CAMetalLayer` directly to `ns_view` (`wantsLayer = YES`, `BGRA8Unorm`,
//!   `framebufferOnly = YES`, `maximumDrawableCount = 3`, `presentsWithTransaction = NO`,
//!   `displaySyncEnabled = NO`, `contentsScale = scale_factor`).
//! - Zero-copy `DecodedFrameBacking::CvPixelBuffer(surf)`: wraps plane 0 (`R8Unorm`/`R16Unorm`)
//!   and plane 1 (`RG8Unorm`/`RG16Unorm`) via `CVMetalTextureCacheCreateTextureFromImage`.
//! - **Deterministic Triple-Buffered In-Flight Ownership Ring**: retains `MTLCommandBuffer`,
//!   `CvPixelBufferSurface`, BOTH `CVMetalTextureRef` guards, and retained `MTLTexture` refs
//!   until GPU command buffer completion (`status >= Completed` / `waitUntilCompleted`), then
//!   flushes `CVMetalTextureCacheFlush(cache, 0)` on completion and resize (zero UAF, zero
//!   `block2` ABI risk!).
//! - CPU-frame upload into reusable `MTLStorageModeShared` textures (Apple Silicon unified RAM).
//! - Embedded MSL supporting NV12, P010, YUV420P/422P/444P, RGBA/BGRA, BT.601/709/2020 ×
//!   Full/Limited, 1:1 point vs Lanczos-2 scaling, persistent 64x64 lossless tile overlay,
//!   premultiplied GPU cursor quad, and conditional 2-pass Kawase blur + Sequoia HUD overlay
//!   bypassed 100% when `hud.is_none()` or `!hud.is_visible()` / `!hud.should_blur()`.

#![allow(dead_code)]

/// Maximum in-flight Metal drawables and completion fence slots (`CAMetalLayer.maximumDrawableCount`).
pub const METAL_MAX_DRAWABLE_COUNT: usize = 3;

pub const MTL_PIXEL_FORMAT_R8_UNORM: usize = 10;
pub const MTL_PIXEL_FORMAT_R16_UNORM: usize = 20;
pub const MTL_PIXEL_FORMAT_RG8_UNORM: usize = 30;
pub const MTL_PIXEL_FORMAT_RG16_UNORM: usize = 60;
pub const MTL_PIXEL_FORMAT_RGBA8_UNORM: usize = 70;
pub const MTL_PIXEL_FORMAT_BGRA8_UNORM: usize = 80;
pub const MTL_STORAGE_MODE_SHARED: usize = 0;
pub const MTL_STORAGE_MODE_MANAGED: usize = 1;
pub const MTL_STORAGE_MODE_PRIVATE: usize = 2;

/// Select Metal texture storage mode for CPU-uploaded textures.
///
/// CRITICAL (P1-05): Intel integrated GPUs report `hasUnifiedMemory == YES` yet do NOT
/// support `MTLStorageModeShared` for textures — ONLY Apple Silicon GPU families
/// (`MTLGPUFamilyApple1+`) support `MTLStorageModeShared` textures, while Intel and AMD
/// GPUs require `MTLStorageModeManaged`!
#[inline]
pub const fn metal_cpu_upload_storage_mode(supports_apple_gpu_family: bool) -> usize {
    if supports_apple_gpu_family {
        MTL_STORAGE_MODE_SHARED
    } else {
        MTL_STORAGE_MODE_MANAGED
    }
}

pub const K_CV_PIXEL_FORMAT_420V: u32 = 0x3432_3076; // '420v' (NV12 limited)
pub const K_CV_PIXEL_FORMAT_420F: u32 = 0x3432_3066; // '420f' (NV12 full)
pub const K_CV_PIXEL_FORMAT_420_10V: u32 = 0x7834_3230; // 'x420' (P010 limited)
pub const K_CV_PIXEL_FORMAT_420_10F: u32 = 0x7866_3230; // 'xf20' (P010 full)
pub const K_CV_PIXEL_FORMAT_32BGRA: u32 = 0x4247_5241; // 'BGRA'

/// Resolved Metal texture formats for zero-copy `CVPixelBuffer` binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvMetalPlaneFormats {
    BiPlanar {
        plane0: usize,
        plane1: usize,
        is_p010: bool,
    },
    SingleBgra {
        format: usize,
    },
}

/// Map a CoreVideo FourCC pixel format code to exact `MTLPixelFormat` bindings.
pub fn metal_formats_for_cv_pixel_format(pix_fmt: u32) -> Result<CvMetalPlaneFormats, String> {
    match pix_fmt {
        K_CV_PIXEL_FORMAT_420V | K_CV_PIXEL_FORMAT_420F => Ok(CvMetalPlaneFormats::BiPlanar {
            plane0: MTL_PIXEL_FORMAT_R8_UNORM,
            plane1: MTL_PIXEL_FORMAT_RG8_UNORM,
            is_p010: false,
        }),
        K_CV_PIXEL_FORMAT_420_10V | K_CV_PIXEL_FORMAT_420_10F => {
            Ok(CvMetalPlaneFormats::BiPlanar {
                plane0: MTL_PIXEL_FORMAT_R16_UNORM,
                plane1: MTL_PIXEL_FORMAT_RG16_UNORM,
                is_p010: true,
            })
        }
        K_CV_PIXEL_FORMAT_32BGRA => Ok(CvMetalPlaneFormats::SingleBgra {
            format: MTL_PIXEL_FORMAT_BGRA8_UNORM,
        }),
        other => Err(format!(
            "unsupported zero-copy CoreVideo pixel format: 0x{other:08x}"
        )),
    }
}

/// Embedded Metal Shading Language (MSL 2.0) suite compiled once per `MTLDevice`:
/// - `vs_fullscreen` / `fs_video`: single-pass YUV/RGB + 1:1 point / Lanczos-2 + tile overlay
/// - `vs_quad` / `fs_quad`: premultiplied GPU cursor & Sequoia HUD quads
/// - `fs_kawase_blur` / `fs_hud_backdrop_composite`: conditional 2-pass Kawase blur
pub const MSL_VIDEO_SHADER: &str = r#"
#include <metal_stdlib>
using namespace metal;

struct VideoUniforms {
    float4 color_row_r;
    float4 color_row_g;
    float4 color_row_b;
    float4 crop_uv;
    float4 coded_size_info;
    float4 display_size_info;
    float4 viewport_rect;
    float4 chroma_crop_uv;
    float4 chroma_size_info;
    float4 chroma_clamp_uv;
    uint4  flags;
};

struct QuadUniforms {
    float4 rect_px;
    float4 win_and_opacity;
    float4 uv_rect;
};

struct BlurUniforms {
    float4 texel_and_offset;
    float4 capsule_rect;
    float4 popover_rect;
    float4 blur_params;
};

struct VsOut {
    float4 pos [[position]];
    float2 uv;
};

vertex VsOut vs_fullscreen(uint vid [[vertex_id]]) {
    VsOut o;
    float2 uv = float2((vid << 1) & 2, vid & 2);
    o.uv = uv;
    o.pos = float4(uv.x * 2.0 - 1.0, 1.0 - uv.y * 2.0, 0.0, 1.0);
    return o;
}

vertex VsOut vs_quad(uint vid [[vertex_id]], constant QuadUniforms& u [[buffer(0)]]) {
    const float2 corners[6] = {
        float2(0.0, 0.0), float2(1.0, 0.0), float2(0.0, 1.0),
        float2(0.0, 1.0), float2(1.0, 0.0), float2(1.0, 1.0)
    };
    float2 c = corners[vid % 6];
    float2 px = u.rect_px.xy + c * u.rect_px.zw;
    float2 ndc;
    ndc.x = (px.x / max(u.win_and_opacity.x, 1.0)) * 2.0 - 1.0;
    ndc.y = 1.0 - (px.y / max(u.win_and_opacity.y, 1.0)) * 2.0;
    VsOut o;
    o.pos = float4(ndc, 0.0, 1.0);
    o.uv = u.uv_rect.xy + c * u.uv_rect.zw;
    return o;
}

static inline float lanczos2_scalar(float x) {
    float ax = abs(x);
    if (ax < 1e-5) return 1.0;
    if (ax >= 2.0) return 0.0;
    float pix = 3.14159265359 * ax;
    float pix2 = 0.5 * pix;
    return (sin(pix) / pix) * (sin(pix2) / pix2);
}

static inline float4 lanczos2_weights(float f) {
    float4 w = float4(
        lanczos2_scalar(f + 1.0),
        lanczos2_scalar(f),
        lanczos2_scalar(1.0 - f),
        lanczos2_scalar(2.0 - f)
    );
    float s = w.x + w.y + w.z + w.w;
    return (abs(s) < 1e-6) ? float4(0.0, 1.0, 0.0, 0.0) : (w / s);
}

static inline float sample_luma_lanczos2(
    texture2d<float> tex,
    sampler samp_pt,
    float2 uv,
    float2 uv_min,
    float2 uv_max,
    float4 coded_size_info
) {
    float2 texel = uv * coded_size_info.zw - 0.5;
    float2 base = floor(texel);
    float2 frac_p = texel - base;
    float4 wx = lanczos2_weights(frac_p.x);
    float4 wy = lanczos2_weights(frac_p.y);
    float acc = 0.0;
    for (int j = -1; j <= 2; ++j) {
        float row = 0.0;
        float v = clamp((base.y + float(j) + 0.5) * coded_size_info.y, uv_min.y, uv_max.y);
        for (int i = -1; i <= 2; ++i) {
            float u = clamp((base.x + float(i) + 0.5) * coded_size_info.x, uv_min.x, uv_max.x);
            float sample_val = tex.sample(samp_pt, float2(u, v), level(0)).r;
            float wxi = (i == -1) ? wx.x : ((i == 0) ? wx.y : ((i == 1) ? wx.z : wx.w));
            row += sample_val * wxi;
        }
        float wyj = (j == -1) ? wy.x : ((j == 0) ? wy.y : ((j == 1) ? wy.z : wy.w));
        acc += row * wyj;
    }
    return acc;
}

static inline float3 sample_rgb_lanczos2(
    texture2d<float> tex,
    sampler samp_pt,
    float2 uv,
    float2 uv_min,
    float2 uv_max,
    float4 coded_size_info
) {
    float2 texel = uv * coded_size_info.zw - 0.5;
    float2 base = floor(texel);
    float2 frac_p = texel - base;
    float4 wx = lanczos2_weights(frac_p.x);
    float4 wy = lanczos2_weights(frac_p.y);
    float3 acc = float3(0.0);
    for (int j = -1; j <= 2; ++j) {
        float3 row = float3(0.0);
        float v = clamp((base.y + float(j) + 0.5) * coded_size_info.y, uv_min.y, uv_max.y);
        for (int i = -1; i <= 2; ++i) {
            float u = clamp((base.x + float(i) + 0.5) * coded_size_info.x, uv_min.x, uv_max.x);
            float3 sample_val = tex.sample(samp_pt, float2(u, v), level(0)).rgb;
            float wxi = (i == -1) ? wx.x : ((i == 0) ? wx.y : ((i == 1) ? wx.z : wx.w));
            row += sample_val * wxi;
        }
        float wyj = (j == -1) ? wy.x : ((j == 0) ? wy.y : ((j == 1) ? wy.z : wy.w));
        acc += row * wyj;
    }
    return acc;
}

static inline float3 yuv_to_srgb(constant VideoUniforms& u, float y_raw, float u_raw, float v_raw) {
    float y = (u.color_row_b.w > 0.5) ? max(y_raw - u.color_row_r.w, 0.0) : y_raw;
    float cb = u_raw - u.color_row_g.w;
    float cr = v_raw - u.color_row_g.w;
    float3 ycc = float3(y, cb, cr);
    return clamp(float3(
        dot(u.color_row_r.xyz, ycc),
        dot(u.color_row_g.xyz, ycc),
        dot(u.color_row_b.xyz, ycc)
    ), 0.0, 1.0);
}

fragment float4 fs_video(
    VsOut inp [[stage_in]],
    constant VideoUniforms& u [[buffer(0)]],
    texture2d<float> tex_p0 [[texture(0)]],
    texture2d<float> tex_p1 [[texture(1)]],
    texture2d<float> tex_p2 [[texture(2)]],
    texture2d<float> tex_tiles [[texture(3)]],
    sampler samp_pt [[sampler(0)]],
    sampler samp_lin [[sampler(1)]]
) {
    float2 rel = (inp.uv - u.viewport_rect.xy) / max(u.viewport_rect.zw, float2(1e-6));
    if (rel.x < 0.0 || rel.x >= 1.0 || rel.y < 0.0 || rel.y >= 1.0) {
        return float4(16.0 / 255.0, 18.0 / 255.0, 22.0 / 255.0, 1.0);
    }

    float2 tex_uv = mix(u.crop_uv.xy, u.crop_uv.zw, rel);
    float2 half_luma = 0.5 * u.coded_size_info.xy;
    float2 luma_min = u.crop_uv.xy + half_luma;
    float2 luma_max = max(luma_min, u.crop_uv.zw - half_luma);
    float2 clamped_luma_uv = clamp(tex_uv, luma_min, luma_max);

    uint fmt = u.flags.x;
    bool use_point = (u.flags.y != 0u);
    float3 rgb = float3(0.0);

    if (fmt == 0u || fmt == 1u) {
        rgb = use_point
            ? tex_p0.sample(samp_pt, clamped_luma_uv, level(0)).rgb
            : clamp(sample_rgb_lanczos2(tex_p0, samp_pt, clamped_luma_uv, luma_min, luma_max, u.coded_size_info), 0.0, 1.0);
    } else if (fmt == 2u || fmt == 3u) {
        float2 c_uv_raw = mix(u.chroma_crop_uv.xy, u.chroma_crop_uv.zw, rel);
        float2 cuv = clamp(c_uv_raw, u.chroma_clamp_uv.xy, u.chroma_clamp_uv.zw);
        float y_val = use_point
            ? tex_p0.sample(samp_pt, clamped_luma_uv, level(0)).r
            : sample_luma_lanczos2(tex_p0, samp_pt, clamped_luma_uv, luma_min, luma_max, u.coded_size_info);
        float2 uv_val = use_point
            ? tex_p1.sample(samp_pt, cuv, level(0)).rg
            : tex_p1.sample(samp_lin, cuv, level(0)).rg;
        rgb = yuv_to_srgb(u, y_val, uv_val.x, uv_val.y);
    } else {
        float2 c_uv_raw = mix(u.chroma_crop_uv.xy, u.chroma_crop_uv.zw, rel);
        float2 cuv = clamp(c_uv_raw, u.chroma_clamp_uv.xy, u.chroma_clamp_uv.zw);
        float y_val = use_point
            ? tex_p0.sample(samp_pt, clamped_luma_uv, level(0)).r
            : sample_luma_lanczos2(tex_p0, samp_pt, clamped_luma_uv, luma_min, luma_max, u.coded_size_info);
        float u_val;
        float v_val;
        if (fmt == 6u && !use_point) {
            u_val = sample_luma_lanczos2(tex_p1, samp_pt, cuv, u.chroma_clamp_uv.xy, u.chroma_clamp_uv.zw, u.chroma_size_info);
            v_val = sample_luma_lanczos2(tex_p2, samp_pt, cuv, u.chroma_clamp_uv.xy, u.chroma_clamp_uv.zw, u.chroma_size_info);
        } else if (use_point) {
            u_val = tex_p1.sample(samp_pt, cuv, level(0)).r;
            v_val = tex_p2.sample(samp_pt, cuv, level(0)).r;
        } else {
            u_val = tex_p1.sample(samp_lin, cuv, level(0)).r;
            v_val = tex_p2.sample(samp_lin, cuv, level(0)).r;
        }
        rgb = yuv_to_srgb(u, y_val, u_val, v_val);
    }

    if (u.flags.z != 0u) {
        float2 tile_half = 0.5 * u.display_size_info.zw;
        float2 tuv = clamp(rel, tile_half, max(tile_half, 1.0 - tile_half));
        float4 tile = use_point
            ? tex_tiles.sample(samp_pt, tuv, level(0))
            : tex_tiles.sample(samp_lin, tuv, level(0));
        // Persistent tile texture stores opaque tiles over transparent [0,0,0,0] -> premul-over.
        rgb = clamp(tile.rgb + rgb * (1.0 - tile.a), 0.0, 1.0);
    }

    return float4(rgb, 1.0);
}

fragment float4 fs_quad(
    VsOut inp [[stage_in]],
    constant QuadUniforms& u [[buffer(0)]],
    texture2d<float> tex_src [[texture(0)]],
    sampler samp_lin [[sampler(0)]]
) {
    return tex_src.sample(samp_lin, inp.uv, level(0)) * u.win_and_opacity.z;
}

fragment float4 fs_kawase_blur(
    VsOut inp [[stage_in]],
    constant BlurUniforms& u [[buffer(0)]],
    texture2d<float> tex_src [[texture(0)]],
    sampler samp_lin [[sampler(0)]]
) {
    float2 texel = u.texel_and_offset.xy;
    float2 d = texel * (u.texel_and_offset.z + 0.5);
    float2 uv_min = 0.5 * texel;
    float2 uv_max = max(uv_min, 1.0 - uv_min);
    float4 acc = float4(0.0);
    acc += tex_src.sample(samp_lin, clamp(inp.uv + float2(-d.x, -d.y), uv_min, uv_max), level(0));
    acc += tex_src.sample(samp_lin, clamp(inp.uv + float2( d.x, -d.y), uv_min, uv_max), level(0));
    acc += tex_src.sample(samp_lin, clamp(inp.uv + float2(-d.x,  d.y), uv_min, uv_max), level(0));
    acc += tex_src.sample(samp_lin, clamp(inp.uv + float2( d.x,  d.y), uv_min, uv_max), level(0));
    return acc * 0.25;
}

static inline float sd_rounded_box(float2 p, float4 rect, float r) {
    float2 half_ext = max(rect.zw * 0.5, float2(0.0));
    float2 center = rect.xy + half_ext;
    float rad = min(r, min(half_ext.x, half_ext.y));
    float2 q = abs(p - center) - (half_ext - rad);
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - rad;
}

fragment float4 fs_hud_backdrop_composite(
    VsOut inp [[stage_in]],
    constant BlurUniforms& u [[buffer(0)]],
    texture2d<float> tex_scene [[texture(0)]],
    texture2d<float> tex_blur [[texture(1)]],
    sampler samp_pt [[sampler(0)]],
    sampler samp_lin [[sampler(1)]]
) {
    float4 scene = tex_scene.sample(samp_pt, inp.uv, level(0));
    float2 px = inp.uv * u.blur_params.xy;
    float d = sd_rounded_box(px, u.capsule_rect, u.blur_params.z);
    if (u.blur_params.w > 0.5) {
        d = min(d, sd_rounded_box(px, u.popover_rect, min(u.blur_params.z, 12.0)));
    }
    float mask = clamp(0.5 - d, 0.0, 1.0) * u.texel_and_offset.w;
    if (mask <= 0.001) {
        return scene;
    }
    float4 blurred = tex_blur.sample(samp_lin, inp.uv, level(0));
    float3 glass = mix(blurred.rgb, float3(0.09, 0.10, 0.12), 0.28);
    return float4(mix(scene.rgb, glass, mask), 1.0);
}
"#;

#[cfg(target_os = "macos")]
mod native {
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;
    use std::time::Instant;

    use meshharbor_rc_viewer_core::datachannels::{CursorMsg, LosslessTileBatch};
    use meshharbor_rc_viewer_core::decode::{
        CvPixelBufferSurface, DecodedFrameBacking, DecodedVideoFrame, GpuDecodeContext,
        PixelLayout, RawPlaneView, validate_planes,
    };
    use meshharbor_rc_viewer_core::{
        HudRenderPacket, PresentedFrameSummary, PresenterRenderOutcome, PresenterStepOutcome,
        ScalingMode, VideoPresenter,
    };
    use objc2::encode::{Encode, Encoding, RefEncode};
    use objc2::msg_send;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use objc2_foundation::{NSSize, NSString};

    use super::{
        CvMetalPlaneFormats, METAL_MAX_DRAWABLE_COUNT, MSL_VIDEO_SHADER,
        MTL_PIXEL_FORMAT_BGRA8_UNORM, MTL_PIXEL_FORMAT_R8_UNORM, MTL_PIXEL_FORMAT_R16_UNORM,
        MTL_PIXEL_FORMAT_RG8_UNORM, MTL_PIXEL_FORMAT_RG16_UNORM, MTL_PIXEL_FORMAT_RGBA8_UNORM,
        MTL_STORAGE_MODE_PRIVATE, metal_cpu_upload_storage_mode, metal_formats_for_cv_pixel_format,
    };
    use crate::presenter::gpu::{
        BlurCompositeUniformBlock, HudCompositePlan, LETTERBOX_BG_RGBA, MAX_OVERLAY_UPLOAD_RETRIES,
        PRESENT_DEFERRED_MS, PersistentTileState, QuadUniformBlock, VideoUniformBlock,
        YuvColorMatrix, compute_clipped_cursor_quad, compute_hud_target_rect,
        premultiply_bgra_to_rgba, shader_format_for_layout,
    };
    use crate::presenter::{CursorOverlayState, PlatformSurfaceHandles, ViewportMapping};

    type CvReturn = i32;
    const K_CV_RETURN_SUCCESS: CvReturn = 0;

    // Exact Metal SDK enum values (Apple Metal.framework headers).
    const MTL_TEXTURE_USAGE_SHADER_READ: usize = 0x01;
    const MTL_TEXTURE_USAGE_RENDER_TARGET: usize = 0x04;
    const MTL_LOAD_ACTION_LOAD: usize = 1;
    const MTL_LOAD_ACTION_CLEAR: usize = 2;
    const MTL_STORE_ACTION_STORE: usize = 1;
    const MTL_PRIMITIVE_TYPE_TRIANGLE: usize = 3;
    const MTL_SAMPLER_FILTER_NEAREST: usize = 0;
    const MTL_SAMPLER_FILTER_LINEAR: usize = 1;
    const MTL_SAMPLER_ADDRESS_CLAMP_TO_EDGE: usize = 0;
    const MTL_BLEND_FACTOR_ONE: usize = 1;
    const MTL_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA: usize = 5;
    const MTL_BLEND_OP_ADD: usize = 0;
    const MTL_CMD_BUF_STATUS_COMPLETED: usize = 4;
    const MTL_CMD_BUF_STATUS_ERROR: usize = 5;
    /// `MTLGPUFamilyApple1` (`1001`): supported by every Apple Silicon Mac (M1+) and rejected
    /// by Intel integrated and AMD discrete GPUs.
    const MTL_GPU_FAMILY_APPLE1: isize = 1001;
    const MAX_CONSECUTIVE_NIL_DRAWABLES: u32 = 60;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MtlOrigin {
        x: usize,
        y: usize,
        z: usize,
    }
    unsafe impl Encode for MtlOrigin {
        const ENCODING: Encoding =
            Encoding::Struct("?", &[usize::ENCODING, usize::ENCODING, usize::ENCODING]);
    }
    unsafe impl RefEncode for MtlOrigin {
        const ENCODING_REF: Encoding = Encoding::Pointer(&Self::ENCODING);
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MtlSize {
        width: usize,
        height: usize,
        depth: usize,
    }
    unsafe impl Encode for MtlSize {
        const ENCODING: Encoding =
            Encoding::Struct("?", &[usize::ENCODING, usize::ENCODING, usize::ENCODING]);
    }
    unsafe impl RefEncode for MtlSize {
        const ENCODING_REF: Encoding = Encoding::Pointer(&Self::ENCODING);
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MtlRegion {
        origin: MtlOrigin,
        size: MtlSize,
    }
    unsafe impl Encode for MtlRegion {
        const ENCODING: Encoding =
            Encoding::Struct("?", &[MtlOrigin::ENCODING, MtlSize::ENCODING]);
    }
    unsafe impl RefEncode for MtlRegion {
        const ENCODING_REF: Encoding = Encoding::Pointer(&Self::ENCODING);
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MtlViewport {
        origin_x: f64,
        origin_y: f64,
        width: f64,
        height: f64,
        znear: f64,
        zfar: f64,
    }
    unsafe impl Encode for MtlViewport {
        const ENCODING: Encoding = Encoding::Struct(
            "?",
            &[
                f64::ENCODING,
                f64::ENCODING,
                f64::ENCODING,
                f64::ENCODING,
                f64::ENCODING,
                f64::ENCODING,
            ],
        );
    }
    unsafe impl RefEncode for MtlViewport {
        const ENCODING_REF: Encoding = Encoding::Pointer(&Self::ENCODING);
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MtlClearColor {
        red: f64,
        green: f64,
        blue: f64,
        alpha: f64,
    }
    unsafe impl Encode for MtlClearColor {
        const ENCODING: Encoding = Encoding::Struct(
            "?",
            &[f64::ENCODING, f64::ENCODING, f64::ENCODING, f64::ENCODING],
        );
    }
    unsafe impl RefEncode for MtlClearColor {
        const ENCODING_REF: Encoding = Encoding::Pointer(&Self::ENCODING);
    }

    #[link(name = "Metal", kind = "framework")]
    unsafe extern "C" {
        fn MTLCreateSystemDefaultDevice() -> *mut AnyObject;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        fn CVMetalTextureCacheCreate(
            allocator: *const c_void,
            cache_attributes: *const c_void,
            metal_device: *mut AnyObject,
            texture_attributes: *const c_void,
            cache_out: *mut *mut c_void,
        ) -> CvReturn;

        fn CVMetalTextureCacheCreateTextureFromImage(
            allocator: *const c_void,
            texture_cache: *mut c_void,
            source_image: *mut c_void,
            texture_attributes: *const c_void,
            pixel_format: usize,
            width: usize,
            height: usize,
            plane_index: usize,
            texture_out: *mut *mut c_void,
        ) -> CvReturn;

        fn CVMetalTextureGetTexture(image: *mut c_void) -> *mut AnyObject;
        fn CVMetalTextureCacheFlush(texture_cache: *mut c_void, options: u64);
    }

    struct CvMetalCacheGuard(*mut c_void);
    impl Drop for CvMetalCacheGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CVMetalTextureCacheFlush(self.0, 0);
                    CFRelease(self.0 as *const c_void);
                }
                self.0 = ptr::null_mut();
            }
        }
    }

    struct CvMetalTextureGuard(*mut c_void);
    impl Drop for CvMetalTextureGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0 as *const c_void) };
                self.0 = ptr::null_mut();
            }
        }
    }

    struct SharedMtlTex {
        tex: Retained<AnyObject>,
        width: u32,
        height: u32,
        format: usize,
    }

    struct StagedCvSurface {
        surf: CvPixelBufferSurface,
        cv_tex0: Arc<CvMetalTextureGuard>,
        cv_tex1: Option<Arc<CvMetalTextureGuard>>,
        mtl_tex0: Retained<AnyObject>,
        mtl_tex1: Option<Retained<AnyObject>>,
    }

    /// Retains ALL GPU resources referenced by a submitted `MTLCommandBuffer` until
    /// `cmd_buf.status() >= Completed` or `cmd_buf.waitUntilCompleted()` finishes.
    struct InFlightMetalFrame {
        cmd_buf: Retained<AnyObject>,
        cpu_ring_slot: Option<usize>,
        _cv_surf: Option<CvPixelBufferSurface>,
        _cv_tex0: Option<Arc<CvMetalTextureGuard>>,
        _cv_tex1: Option<Arc<CvMetalTextureGuard>>,
        _mtl_tex0: Option<Retained<AnyObject>>,
        _mtl_tex1: Option<Retained<AnyObject>>,
    }

    struct StagedFrameMeta {
        layout: PixelLayout,
        color: YuvColorMatrix,
        coded_w: u32,
        coded_h: u32,
        crop_x: u32,
        crop_y: u32,
        display_w: u32,
        display_h: u32,
    }

    fn create_metal_texture(
        device: &AnyObject,
        width: u32,
        height: u32,
        format: usize,
        usage: usize,
        storage_mode: usize,
    ) -> Result<SharedMtlTex, String> {
        let desc_cls = AnyClass::get(c"MTLTextureDescriptor")
            .ok_or_else(|| "MTLTextureDescriptor class unavailable".to_string())?;
        let desc_ptr: *mut AnyObject = unsafe {
            msg_send![
                desc_cls,
                texture2DDescriptorWithPixelFormat: format,
                width: width.max(1) as usize,
                height: height.max(1) as usize,
                mipmapped: Bool::NO
            ]
        };
        let desc = unsafe { Retained::retain(desc_ptr) }
            .ok_or_else(|| "MTLTextureDescriptor creation failed".to_string())?;
        unsafe {
            let _: () = msg_send![&*desc, setStorageMode: storage_mode];
            let _: () = msg_send![&*desc, setUsage: usage];
        }
        let tex_ptr: *mut AnyObject = unsafe { msg_send![device, newTextureWithDescriptor: &*desc] };
        let tex = unsafe { Retained::from_raw(tex_ptr) }.ok_or_else(|| {
            format!("newTextureWithDescriptor({width}x{height}, fmt={format}, storage={storage_mode}) failed")
        })?;
        Ok(SharedMtlTex {
            tex,
            width,
            height,
            format,
        })
    }

    fn upload_shared_texture_region(
        tex: &AnyObject,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        bytes: &[u8],
        bytes_per_row: usize,
    ) {
        let region = MtlRegion {
            origin: MtlOrigin {
                x: x as usize,
                y: y as usize,
                z: 0,
            },
            size: MtlSize {
                width: width as usize,
                height: height as usize,
                depth: 1,
            },
        };
        unsafe {
            let _: () = msg_send![
                tex,
                replaceRegion: region,
                mipmapLevel: 0usize,
                withBytes: bytes.as_ptr() as *const c_void,
                bytesPerRow: bytes_per_row
            ];
        }
    }

    fn build_pipeline(
        device: &AnyObject,
        library: &AnyObject,
        vs_name: &str,
        fs_name: &str,
        premul_blend: bool,
    ) -> Result<Retained<AnyObject>, String> {
        let vs_ns = NSString::from_str(vs_name);
        let fs_ns = NSString::from_str(fs_name);
        let vs_ptr: *mut AnyObject = unsafe { msg_send![library, newFunctionWithName: &*vs_ns] };
        let vs = unsafe { Retained::from_raw(vs_ptr) }
            .ok_or_else(|| format!("Metal library missing vertex function '{vs_name}'"))?;
        let fs_ptr: *mut AnyObject = unsafe { msg_send![library, newFunctionWithName: &*fs_ns] };
        let fs = unsafe { Retained::from_raw(fs_ptr) }
            .ok_or_else(|| format!("Metal library missing fragment function '{fs_name}'"))?;

        let desc_cls = AnyClass::get(c"MTLRenderPipelineDescriptor")
            .ok_or_else(|| "MTLRenderPipelineDescriptor class unavailable".to_string())?;
        let desc_ptr: *mut AnyObject = unsafe {
            let alloc: *mut AnyObject = msg_send![desc_cls, alloc];
            msg_send![alloc, init]
        };
        let desc = unsafe { Retained::from_raw(desc_ptr) }
            .ok_or_else(|| "MTLRenderPipelineDescriptor init failed".to_string())?;
        unsafe {
            let _: () = msg_send![&*desc, setVertexFunction: &*vs];
            let _: () = msg_send![&*desc, setFragmentFunction: &*fs];
            let attachments: *mut AnyObject = msg_send![&*desc, colorAttachments];
            let att0: *mut AnyObject = msg_send![attachments, objectAtIndexedSubscript: 0usize];
            let _: () = msg_send![att0, setPixelFormat: MTL_PIXEL_FORMAT_BGRA8_UNORM];
            if premul_blend {
                let _: () = msg_send![att0, setBlendingEnabled: Bool::YES];
                let _: () = msg_send![att0, setRgbBlendOperation: MTL_BLEND_OP_ADD];
                let _: () = msg_send![att0, setAlphaBlendOperation: MTL_BLEND_OP_ADD];
                let _: () = msg_send![att0, setSourceRGBBlendFactor: MTL_BLEND_FACTOR_ONE];
                let _: () = msg_send![att0, setSourceAlphaBlendFactor: MTL_BLEND_FACTOR_ONE];
                let _: () = msg_send![att0, setDestinationRGBBlendFactor: MTL_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA];
                let _: () = msg_send![att0, setDestinationAlphaBlendFactor: MTL_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA];
            }
        }
        let mut err: *mut AnyObject = ptr::null_mut();
        let pso_ptr: *mut AnyObject = unsafe {
            msg_send![device, newRenderPipelineStateWithDescriptor: &*desc, error: &mut err]
        };
        unsafe { Retained::from_raw(pso_ptr) }.ok_or_else(|| {
            format!("newRenderPipelineStateWithDescriptor({vs_name}/{fs_name}) failed")
        })
    }

    fn build_sampler(device: &AnyObject, linear: bool) -> Result<Retained<AnyObject>, String> {
        let cls = AnyClass::get(c"MTLSamplerDescriptor")
            .ok_or_else(|| "MTLSamplerDescriptor class unavailable".to_string())?;
        let desc_ptr: *mut AnyObject = unsafe {
            let alloc: *mut AnyObject = msg_send![cls, alloc];
            msg_send![alloc, init]
        };
        let desc = unsafe { Retained::from_raw(desc_ptr) }
            .ok_or_else(|| "MTLSamplerDescriptor init failed".to_string())?;
        let filt = if linear {
            MTL_SAMPLER_FILTER_LINEAR
        } else {
            MTL_SAMPLER_FILTER_NEAREST
        };
        unsafe {
            let _: () = msg_send![&*desc, setMinFilter: filt];
            let _: () = msg_send![&*desc, setMagFilter: filt];
            let _: () = msg_send![&*desc, setSAddressMode: MTL_SAMPLER_ADDRESS_CLAMP_TO_EDGE];
            let _: () = msg_send![&*desc, setTAddressMode: MTL_SAMPLER_ADDRESS_CLAMP_TO_EDGE];
        }
        let ptr: *mut AnyObject = unsafe { msg_send![device, newSamplerStateWithDescriptor: &*desc] };
        unsafe { Retained::from_raw(ptr) }
            .ok_or_else(|| "newSamplerStateWithDescriptor failed".to_string())
    }

    /// macOS zero-copy Metal + CoreVideo presenter implementing [`VideoPresenter`].
    pub struct MacosMetalPresenter {
        device: Retained<AnyObject>,
        cmd_queue: Retained<AnyObject>,
        metal_layer: Retained<AnyObject>,
        tex_cache: CvMetalCacheGuard,
        pso_video: Retained<AnyObject>,
        pso_quad: Retained<AnyObject>,
        pso_kawase: Retained<AnyObject>,
        pso_hud_composite: Retained<AnyObject>,
        samp_point: Retained<AnyObject>,
        samp_linear: Retained<AnyObject>,
        /// Storage mode for CPU-uploaded textures (`Shared` on Apple Silicon, `Managed` on Intel/AMD).
        cpu_upload_storage_mode: usize,
        dummy_tex: SharedMtlTex,
        physical_w: u32,
        physical_h: u32,
        scale_factor: f64,
        scaling_mode: ScalingMode,
        stream_gen: u64,
        staged_cv: Option<StagedCvSurface>,
        /// Triple-buffered CPU upload plane rings so writing a new CPU frame
        /// never races with an in-flight GPU command buffer reading the previous ring slot.
        cpu_plane_rings: [[Option<SharedMtlTex>; 3]; METAL_MAX_DRAWABLE_COUNT],
        cpu_ring_idx: usize,
        staged_meta: Option<StagedFrameMeta>,
        tile_tex: Option<SharedMtlTex>,
        tile_state: PersistentTileState,
        cursor_state: CursorOverlayState,
        cursor_tex: Option<SharedMtlTex>,
        cursor_dirty: bool,
        hud_tex: Option<SharedMtlTex>,
        hud_revision: Option<u64>,
        /// GPU-only `MTLStorageModePrivate` RTs lazily allocated ONLY when `hud.should_blur() == true`.
        scene_rt: Option<SharedMtlTex>,
        blur_rt_a: Option<SharedMtlTex>,
        blur_rt_b: Option<SharedMtlTex>,
        in_flight: VecDeque<InFlightMetalFrame>,
        last_gpu_error: Option<String>,
        consecutive_nil_drawables: u32,
        consecutive_overlay_failures: u32,
        frames_presented: u64,
        zero_copy_frames: u64,
        staged_unpresented: bool,
        staged_zero_copy_pending: bool,
        last_yuvj_normalized: bool,
    }

    impl MacosMetalPresenter {
        /// Construct a Metal + CoreVideo presenter attached to `handles.ns_view`.
        ///
        /// # Safety
        /// `handles.ns_view` MUST be a valid, live `NSView*` owned by the caller on the main
        /// AppKit thread whose lifetime strictly outlives the returned [`MacosMetalPresenter`].
        pub unsafe fn new(handles: PlatformSurfaceHandles) -> Result<Self, String> {
            if handles.ns_view == 0
                || !handles
                    .ns_view
                    .is_multiple_of(std::mem::align_of::<*const c_void>())
            {
                return Err(
                    "MacosMetalPresenter requires a valid non-null aligned NSView".to_string(),
                );
            }
            if let Some(ns_thread_cls) = AnyClass::get(c"NSThread") {
                let is_main: Bool = unsafe { msg_send![ns_thread_cls, isMainThread] };
                if !is_main.as_bool() {
                    return Err(
                        "MacosMetalPresenter::new must be called on the main AppKit thread"
                            .to_string(),
                    );
                }
            }
            let w = handles.physical_w.max(1);
            let h = handles.physical_h.max(1);
            let scale = if handles.scale_factor.is_finite() && handles.scale_factor > 0.0 {
                handles.scale_factor
            } else {
                1.0
            };

            autoreleasepool(|_| {
                let dev_ptr = unsafe { MTLCreateSystemDefaultDevice() };
                let device = unsafe { Retained::from_raw(dev_ptr) }
                    .ok_or_else(|| "MTLCreateSystemDefaultDevice returned null".to_string())?;

                let q_ptr: *mut AnyObject = unsafe { msg_send![&*device, newCommandQueue] };
                let cmd_queue = unsafe { Retained::from_raw(q_ptr) }
                    .ok_or_else(|| "MTLDevice::newCommandQueue returned null".to_string())?;

                let layer_cls = AnyClass::get(c"CAMetalLayer")
                    .ok_or_else(|| "CAMetalLayer class unavailable".to_string())?;
                let layer_ptr: *mut AnyObject = unsafe {
                    let alloc: *mut AnyObject = msg_send![layer_cls, alloc];
                    msg_send![alloc, init]
                };
                let metal_layer = unsafe { Retained::from_raw(layer_ptr) }
                    .ok_or_else(|| "CAMetalLayer init failed".to_string())?;

                unsafe {
                    let _: () = msg_send![&*metal_layer, setDevice: &*device];
                    let _: () = msg_send![&*metal_layer, setPixelFormat: MTL_PIXEL_FORMAT_BGRA8_UNORM];
                    let _: () = msg_send![&*metal_layer, setFramebufferOnly: Bool::YES];
                    let _: () = msg_send![&*metal_layer, setMaximumDrawableCount: METAL_MAX_DRAWABLE_COUNT];
                    let _: () = msg_send![&*metal_layer, setPresentsWithTransaction: Bool::NO];
                    let _: () = msg_send![&*metal_layer, setDisplaySyncEnabled: Bool::NO];
                    let _: () = msg_send![&*metal_layer, setContentsScale: scale];
                    let _: () = msg_send![
                        &*metal_layer,
                        setDrawableSize: NSSize::new(w as f64, h as f64)
                    ];
                    let ns_view = handles.ns_view as *mut AnyObject;
                    let _: () = msg_send![ns_view, setWantsLayer: Bool::YES];
                    let _: () = msg_send![ns_view, setLayer: &*metal_layer];
                }

                let mut cache_raw: *mut c_void = ptr::null_mut();
                let rc = unsafe {
                    CVMetalTextureCacheCreate(
                        ptr::null(),
                        ptr::null(),
                        Retained::as_ptr(&device) as *mut AnyObject,
                        ptr::null(),
                        &mut cache_raw,
                    )
                };
                if rc != K_CV_RETURN_SUCCESS || cache_raw.is_null() {
                    return Err(format!("CVMetalTextureCacheCreate failed: {rc}"));
                }
                let tex_cache = CvMetalCacheGuard(cache_raw);

                let src_ns = NSString::from_str(MSL_VIDEO_SHADER);
                let mut err: *mut AnyObject = ptr::null_mut();
                let lib_ptr: *mut AnyObject = unsafe {
                    msg_send![
                        &*device,
                        newLibraryWithSource: &*src_ns,
                        options: ptr::null::<AnyObject>(),
                        error: &mut err
                    ]
                };
                let library = unsafe { Retained::from_raw(lib_ptr) }
                    .ok_or_else(|| "MSL shader library compilation failed".to_string())?;

                let pso_video = build_pipeline(&device, &library, "vs_fullscreen", "fs_video", false)?;
                let pso_quad = build_pipeline(&device, &library, "vs_quad", "fs_quad", true)?;
                let pso_kawase =
                    build_pipeline(&device, &library, "vs_fullscreen", "fs_kawase_blur", false)?;
                let pso_hud_composite = build_pipeline(
                    &device,
                    &library,
                    "vs_fullscreen",
                    "fs_hud_backdrop_composite",
                    false,
                )?;
                let samp_point = build_sampler(&device, false)?;
                let samp_linear = build_sampler(&device, true)?;

                // CRITICAL (P1-05): Check `MTLGPUFamilyApple1` (NOT `hasUnifiedMemory`), because
                // Intel integrated GPUs have unified memory yet reject `MTLStorageModeShared`
                // textures and require `MTLStorageModeManaged`!
                let supports_apple_gpu = unsafe {
                    let has_sel: Bool = msg_send![
                        &*device,
                        respondsToSelector: objc2::sel!(supportsFamily:)
                    ];
                    if has_sel.as_bool() {
                        let ok: Bool = msg_send![&*device, supportsFamily: MTL_GPU_FAMILY_APPLE1];
                        ok.as_bool()
                    } else {
                        false
                    }
                };
                let cpu_upload_storage_mode = metal_cpu_upload_storage_mode(supports_apple_gpu);
                let dummy_tex = create_metal_texture(
                    &device,
                    1,
                    1,
                    MTL_PIXEL_FORMAT_RGBA8_UNORM,
                    MTL_TEXTURE_USAGE_SHADER_READ,
                    cpu_upload_storage_mode,
                )?;
                upload_shared_texture_region(&dummy_tex.tex, 0, 0, 1, 1, &[0, 0, 0, 0], 4);

                Ok(Self {
                    device,
                    cmd_queue,
                    metal_layer,
                    tex_cache,
                    pso_video,
                    pso_quad,
                    pso_kawase,
                    pso_hud_composite,
                    samp_point,
                    samp_linear,
                    cpu_upload_storage_mode,
                    dummy_tex,
                    physical_w: w,
                    physical_h: h,
                    scale_factor: scale,
                    scaling_mode: ScalingMode::Fit,
                    stream_gen: 0,
                    staged_cv: None,
                    cpu_plane_rings: [
                        [None, None, None],
                        [None, None, None],
                        [None, None, None],
                    ],
                    cpu_ring_idx: 0,
                    staged_meta: None,
                    tile_tex: None,
                    tile_state: PersistentTileState::new(),
                    cursor_state: CursorOverlayState::default(),
                    cursor_tex: None,
                    cursor_dirty: false,
                    hud_tex: None,
                    hud_revision: None,
                    scene_rt: None,
                    blur_rt_a: None,
                    blur_rt_b: None,
                    in_flight: VecDeque::with_capacity(METAL_MAX_DRAWABLE_COUNT),
                    last_gpu_error: None,
                    consecutive_nil_drawables: 0,
                    consecutive_overlay_failures: 0,
                    frames_presented: 0,
                    zero_copy_frames: 0,
                    staged_unpresented: false,
                    staged_zero_copy_pending: false,
                    last_yuvj_normalized: false,
                })
            })
        }

        fn sync_pending_tiles(&mut self) -> Result<(), String> {
            let Some(meta) = self.staged_meta.as_ref() else {
                return Ok(());
            };
            let (fw, fh) = (meta.display_w, meta.display_h);
            let Some(plan) = self.tile_state.prepare_sync() else {
                return Ok(());
            };
            // Wait for any in-flight command buffer referencing the tile texture before mutating.
            if let Err(err) = self.drain_completed_in_flight(true) {
                self.last_gpu_error = Some(err.clone());
                self.tile_state.invalidate_after_upload_failure();
                return Err(err);
            }
            if let Err(err) = Self::ensure_metal_tex(
                &self.device,
                &mut self.tile_tex,
                fw,
                fh,
                MTL_PIXEL_FORMAT_RGBA8_UNORM,
                MTL_TEXTURE_USAGE_SHADER_READ,
                self.cpu_upload_storage_mode,
            ) {
                self.tile_state.invalidate_after_upload_failure();
                return Err(err);
            }
            let Some(tt) = self.tile_tex.as_ref() else {
                self.tile_state.invalidate_after_upload_failure();
                return Err("Metal tile texture unavailable".to_string());
            };
            if plan.must_clear {
                let zeros = vec![0u8; (fw as usize).saturating_mul(fh as usize).saturating_mul(4)];
                upload_shared_texture_region(&tt.tex, 0, 0, fw, fh, &zeros, fw as usize * 4);
            }
            for up in &plan.uploads {
                upload_shared_texture_region(
                    &tt.tex,
                    up.x,
                    up.y,
                    up.width,
                    up.height,
                    &up.rgba,
                    up.width as usize * 4,
                );
            }
            self.tile_state.commit_sync(&plan);
            Ok(())
        }

        fn handle_overlay_upload_failure(&mut self, detail: String) -> PresenterRenderOutcome {
            if let Some(err) = self.last_gpu_error.take() {
                return PresenterRenderOutcome::FallbackToCpu(format!(
                    "Metal GPU command buffer failed during {detail}: {err}"
                ));
            }
            self.consecutive_overlay_failures = self.consecutive_overlay_failures.saturating_add(1);
            if self.consecutive_overlay_failures >= MAX_OVERLAY_UPLOAD_RETRIES {
                return PresenterRenderOutcome::FallbackToCpu(format!(
                    "Metal overlay upload persistently failed ({}x): {detail}",
                    self.consecutive_overlay_failures
                ));
            }
            PresenterRenderOutcome::Presented {
                present_ms: PRESENT_DEFERRED_MS,
            }
        }

        fn record_cmd_buf_status(&mut self, cmd_buf: &AnyObject, status: usize) {
            if status == MTL_CMD_BUF_STATUS_ERROR && self.last_gpu_error.is_none() {
                let err_ptr: *mut AnyObject = unsafe { msg_send![cmd_buf, error] };
                let detail = if !err_ptr.is_null() {
                    let desc_ptr: *mut NSString = unsafe { msg_send![err_ptr, localizedDescription] };
                    if !desc_ptr.is_null() {
                        unsafe { &*desc_ptr }.to_string()
                    } else {
                        "MTLCommandBufferStatusError".to_string()
                    }
                } else {
                    "MTLCommandBufferStatusError".to_string()
                };
                self.last_gpu_error = Some(detail);
            }
        }

        fn drain_completed_in_flight(&mut self, wait_all: bool) -> Result<(), String> {
            let mut freed_any = false;
            while let Some(front) = self.in_flight.front() {
                let status: usize = unsafe { msg_send![&*front.cmd_buf, status] };
                if status >= MTL_CMD_BUF_STATUS_COMPLETED {
                    let popped = self.in_flight.pop_front().unwrap();
                    self.record_cmd_buf_status(&popped.cmd_buf, status);
                    drop(popped);
                    freed_any = true;
                } else if wait_all || self.in_flight.len() >= METAL_MAX_DRAWABLE_COUNT {
                    let popped = self.in_flight.pop_front().unwrap();
                    unsafe {
                        let _: () = msg_send![&*popped.cmd_buf, waitUntilCompleted];
                    }
                    let final_status: usize = unsafe { msg_send![&*popped.cmd_buf, status] };
                    self.record_cmd_buf_status(&popped.cmd_buf, final_status);
                    drop(popped);
                    freed_any = true;
                } else {
                    break;
                }
            }
            if freed_any {
                unsafe { CVMetalTextureCacheFlush(self.tex_cache.0, 0) };
            }
            if let Some(err) = self.last_gpu_error.take() {
                return Err(err);
            }
            Ok(())
        }

        /// Wait in FIFO order until NO in-flight command buffer still samples `slot` (P1-02).
        fn ensure_cpu_ring_slot_free(&mut self, slot: usize) {
            if let Err(err) = self.drain_completed_in_flight(false) {
                self.last_gpu_error = Some(err);
            }
            let mut freed_any = false;
            while self.in_flight.iter().any(|f| f.cpu_ring_slot == Some(slot)) {
                let Some(popped) = self.in_flight.pop_front() else {
                    break;
                };
                unsafe {
                    let _: () = msg_send![&*popped.cmd_buf, waitUntilCompleted];
                }
                let final_status: usize = unsafe { msg_send![&*popped.cmd_buf, status] };
                self.record_cmd_buf_status(&popped.cmd_buf, final_status);
                drop(popped);
                freed_any = true;
            }
            if freed_any {
                unsafe { CVMetalTextureCacheFlush(self.tex_cache.0, 0) };
            }
        }

        fn ensure_metal_tex(
            device: &AnyObject,
            slot: &mut Option<SharedMtlTex>,
            width: u32,
            height: u32,
            format: usize,
            usage: usize,
            storage_mode: usize,
        ) -> Result<(), String> {
            if let Some(existing) = slot.as_ref()
                && existing.width == width
                && existing.height == height
                && existing.format == format
            {
                return Ok(());
            }
            *slot = Some(create_metal_texture(
                device,
                width,
                height,
                format,
                usage,
                storage_mode,
            )?);
            Ok(())
        }

        fn bind_cv_plane(
            cache: *mut c_void,
            pb: *mut c_void,
            format: usize,
            width: u32,
            height: u32,
            plane_idx: usize,
        ) -> Result<(CvMetalTextureGuard, Retained<AnyObject>), String> {
            let mut out_cv: *mut c_void = ptr::null_mut();
            let rc = unsafe {
                CVMetalTextureCacheCreateTextureFromImage(
                    ptr::null(),
                    cache,
                    pb,
                    ptr::null(),
                    format,
                    width.max(1) as usize,
                    height.max(1) as usize,
                    plane_idx,
                    &mut out_cv,
                )
            };
            if rc != K_CV_RETURN_SUCCESS || out_cv.is_null() {
                return Err(format!(
                    "CVMetalTextureCacheCreateTextureFromImage(plane={plane_idx}) failed: {rc}"
                ));
            }
            let guard = CvMetalTextureGuard(out_cv);
            let mtl_ptr = unsafe { CVMetalTextureGetTexture(guard.0) };
            let mtl_tex = unsafe { Retained::retain(mtl_ptr) }
                .ok_or_else(|| "CVMetalTextureGetTexture returned null".to_string())?;
            Ok((guard, mtl_tex))
        }

        /// Reset all per-session media state (`stream_gen`, staged CoreVideo/CPU frames,
        /// pending lossless tiles, cursor overlay, and counters) at a session boundary
        /// after draining in-flight Metal command buffers (`P1-7`).
        pub fn reset_for_new_session(&mut self) {
            if let Err(err) = self.drain_completed_in_flight(true) {
                self.last_gpu_error = Some(err);
            }
            self.stream_gen = 0;
            self.staged_cv = None;
            self.staged_meta = None;
            self.cpu_plane_rings = std::array::from_fn(|_| [None, None, None]);
            self.cpu_ring_idx = 0;
            self.tile_tex = None;
            self.tile_state.reset_for_new_session();
            self.cursor_state = CursorOverlayState::default();
            self.cursor_tex = None;
            self.cursor_dirty = false;
            self.frames_presented = 0;
            self.zero_copy_frames = 0;
            self.staged_unpresented = false;
            self.staged_zero_copy_pending = false;
            self.last_yuvj_normalized = false;
            unsafe { CVMetalTextureCacheFlush(self.tex_cache.0, 0) };
        }
    }

    impl crate::presenter::SessionResettablePresenter for MacosMetalPresenter {
        fn reset_for_new_session(&mut self) {
            MacosMetalPresenter::reset_for_new_session(self);
        }
    }

    impl Drop for MacosMetalPresenter {
        fn drop(&mut self) {
            let _ = self.drain_completed_in_flight(true);
            self.staged_cv = None;
        }
    }

    impl VideoPresenter for MacosMetalPresenter {
        fn gpu_decode_context(&self) -> GpuDecodeContext {
            GpuDecodeContext::Metal
        }

        fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
            if frame.stream_gen < self.stream_gen {
                return PresenterStepOutcome::DroppedStaleGeneration {
                    expected: self.stream_gen,
                    got: frame.stream_gen,
                };
            }
            if frame.width == 0 || frame.height == 0 {
                return PresenterStepOutcome::Error("zero frame dimensions".to_string());
            }

            let is_p010 = frame.layout == PixelLayout::P010;
            let color = YuvColorMatrix::from_spec(
                frame.color_space,
                frame.color_range,
                frame.yuvj_normalized,
                is_p010,
            );

            match &frame.backing {
                DecodedFrameBacking::CvPixelBuffer(surf) => {
                    let fmts = match metal_formats_for_cv_pixel_format(surf.pixel_format_type()) {
                        Ok(f) => f,
                        Err(e) => return PresenterStepOutcome::Error(e),
                    };
                    let (coded_w, coded_h) = surf.coded_dims();
                    let (crop_x, crop_y, display_w, display_h) = surf.crop_rect();
                    let pb = surf.raw_ptr();
                    let staged = match fmts {
                        CvMetalPlaneFormats::BiPlanar {
                            plane0,
                            plane1,
                            is_p010: cv_p010,
                        } => {
                            let (g0, t0) = match Self::bind_cv_plane(
                                self.tex_cache.0,
                                pb,
                                plane0,
                                coded_w,
                                coded_h,
                                0,
                            ) {
                                Ok(v) => v,
                                Err(e) => return PresenterStepOutcome::Error(e),
                            };
                            let (g1, t1) = match Self::bind_cv_plane(
                                self.tex_cache.0,
                                pb,
                                plane1,
                                coded_w.div_ceil(2),
                                coded_h.div_ceil(2),
                                1,
                            ) {
                                Ok(v) => v,
                                Err(e) => return PresenterStepOutcome::Error(e),
                            };
                            let layout = if cv_p010 {
                                PixelLayout::P010
                            } else {
                                PixelLayout::Nv12
                            };
                            (
                                StagedCvSurface {
                                    surf: surf.clone(),
                                    cv_tex0: Arc::new(g0),
                                    cv_tex1: Some(Arc::new(g1)),
                                    mtl_tex0: t0,
                                    mtl_tex1: Some(t1),
                                },
                                layout,
                            )
                        }
                        CvMetalPlaneFormats::SingleBgra { format } => {
                            let (g0, t0) = match Self::bind_cv_plane(
                                self.tex_cache.0,
                                pb,
                                format,
                                coded_w,
                                coded_h,
                                0,
                            ) {
                                Ok(v) => v,
                                Err(e) => return PresenterStepOutcome::Error(e),
                            };
                            (
                                StagedCvSurface {
                                    surf: surf.clone(),
                                    cv_tex0: Arc::new(g0),
                                    cv_tex1: None,
                                    mtl_tex0: t0,
                                    mtl_tex1: None,
                                },
                                PixelLayout::Bgra,
                            )
                        }
                    };
                    self.staged_cv = Some(staged.0);
                    self.staged_meta = Some(StagedFrameMeta {
                        layout: staged.1,
                        color,
                        coded_w,
                        coded_h,
                        crop_x,
                        crop_y,
                        display_w,
                        display_h,
                    });
                    self.stream_gen = frame.stream_gen;
                    self.tile_state
                        .on_new_frame(self.stream_gen, display_w, display_h, frame.frame_seq);
                    self.staged_unpresented = true;
                    self.staged_zero_copy_pending = true;
                    self.last_yuvj_normalized = frame.yuvj_normalized;
                    PresenterStepOutcome::Accepted
                }
                DecodedFrameBacking::Cpu { planes, strides } => {
                    if planes.len() != strides.len() {
                        return PresenterStepOutcome::Error(
                            "CPU planes/strides count mismatch".to_string(),
                        );
                    }
                    let views: Vec<RawPlaneView<'_>> = planes
                        .iter()
                        .zip(strides.iter())
                        .map(|(buf, &stride)| RawPlaneView {
                            data: buf,
                            offset: 0,
                            stride,
                        })
                        .collect();
                    if let Err(e) = validate_planes(frame.layout, frame.width, frame.height, &views)
                    {
                        return PresenterStepOutcome::Error(e.to_string());
                    }
                    let cw = frame.width.div_ceil(2);
                    let ch = frame.height.div_ceil(2);
                    let specs: Vec<(u32, u32, usize)> = match frame.layout {
                        PixelLayout::Rgba => {
                            vec![(frame.width, frame.height, MTL_PIXEL_FORMAT_RGBA8_UNORM)]
                        }
                        PixelLayout::Bgra => {
                            vec![(frame.width, frame.height, MTL_PIXEL_FORMAT_BGRA8_UNORM)]
                        }
                        PixelLayout::Nv12 => vec![
                            (frame.width, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                            (cw, ch, MTL_PIXEL_FORMAT_RG8_UNORM),
                        ],
                        PixelLayout::P010 => vec![
                            (frame.width, frame.height, MTL_PIXEL_FORMAT_R16_UNORM),
                            (cw, ch, MTL_PIXEL_FORMAT_RG16_UNORM),
                        ],
                        PixelLayout::Yuv420p => vec![
                            (frame.width, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                            (cw, ch, MTL_PIXEL_FORMAT_R8_UNORM),
                            (cw, ch, MTL_PIXEL_FORMAT_R8_UNORM),
                        ],
                        PixelLayout::Yuv422p => vec![
                            (frame.width, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                            (cw, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                            (cw, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                        ],
                        PixelLayout::Yuv444p => vec![
                            (frame.width, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                            (frame.width, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                            (frame.width, frame.height, MTL_PIXEL_FORMAT_R8_UNORM),
                        ],
                    };
                    // Wait until NO in-flight command buffer still references `next_slot` (P1-02).
                    let next_slot = (self.cpu_ring_idx + 1) % METAL_MAX_DRAWABLE_COUNT;
                    self.ensure_cpu_ring_slot_free(next_slot);
                    for (idx, &(pw, ph, fmt)) in specs.iter().enumerate() {
                        if let Err(e) = Self::ensure_metal_tex(
                            &self.device,
                            &mut self.cpu_plane_rings[next_slot][idx],
                            pw,
                            ph,
                            fmt,
                            MTL_TEXTURE_USAGE_SHADER_READ,
                            self.cpu_upload_storage_mode,
                        ) {
                            return PresenterStepOutcome::Error(e);
                        }
                        if let Some(st) = self.cpu_plane_rings[next_slot][idx].as_ref() {
                            upload_shared_texture_region(
                                &st.tex,
                                0,
                                0,
                                pw,
                                ph,
                                &planes[idx],
                                strides[idx],
                            );
                        }
                    }
                    self.cpu_ring_idx = next_slot;
                    self.staged_cv = None;
                    self.staged_meta = Some(StagedFrameMeta {
                        layout: frame.layout,
                        color,
                        coded_w: frame.width,
                        coded_h: frame.height,
                        crop_x: 0,
                        crop_y: 0,
                        display_w: frame.width,
                        display_h: frame.height,
                    });
                    self.stream_gen = frame.stream_gen;
                    self.tile_state
                        .on_new_frame(self.stream_gen, frame.width, frame.height, frame.frame_seq);
                    self.staged_unpresented = true;
                    self.staged_zero_copy_pending = false;
                    self.last_yuvj_normalized = frame.yuvj_normalized;
                    PresenterStepOutcome::Accepted
                }
            }
        }

        fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
            if self.staged_meta.is_none() {
                return;
            }
            if self.tile_state.enqueue_batch(batch) {
                let _ = self.sync_pending_tiles();
            }
        }

        fn update_cursor(&mut self, msg: CursorMsg) {
            match msg {
                CursorMsg::Shape {
                    id,
                    w,
                    h,
                    hx,
                    hy,
                    bgra,
                    ..
                } => {
                    self.cursor_state.id = id;
                    self.cursor_state.w = w;
                    self.cursor_state.h = h;
                    self.cursor_state.hx = hx;
                    self.cursor_state.hy = hy;
                    self.cursor_state.bgra = bgra;
                    self.cursor_state.visible = true;
                    self.cursor_dirty = true;
                }
                CursorMsg::Pos { id, x, y } => {
                    self.cursor_state.id = id;
                    self.cursor_state.x = x;
                    self.cursor_state.y = y;
                    self.cursor_state.visible = true;
                }
                CursorMsg::Hide => {
                    self.cursor_state.visible = false;
                }
                CursorMsg::Clip { .. } => {}
            }
        }

        fn set_scaling_mode(&mut self, mode: ScalingMode) {
            self.scaling_mode = mode;
        }

        fn resize(&mut self, physical_w: u32, physical_h: u32, scale_factor: f64) {
            let w = physical_w.max(1);
            let h = physical_h.max(1);
            let scale_changed = scale_factor.is_finite()
                && scale_factor > 0.0
                && (scale_factor - self.scale_factor).abs() > f64::EPSILON;
            if scale_changed {
                self.scale_factor = scale_factor;
            }
            let size_changed = w != self.physical_w || h != self.physical_h;
            if !size_changed && !scale_changed {
                return;
            }
            if size_changed {
                if let Err(err) = self.drain_completed_in_flight(true) {
                    self.last_gpu_error = Some(err);
                }
                self.physical_w = w;
                self.physical_h = h;
                self.scene_rt = None;
                self.blur_rt_a = None;
                self.blur_rt_b = None;
            }
            unsafe {
                let _: () = msg_send![&*self.metal_layer, setContentsScale: self.scale_factor];
                if size_changed {
                    let _: () = msg_send![
                        &*self.metal_layer,
                        setDrawableSize: NSSize::new(w as f64, h as f64)
                    ];
                    CVMetalTextureCacheFlush(self.tex_cache.0, 0);
                }
            }
        }

        fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
            let t0 = Instant::now();
            if let Err(err) = self.drain_completed_in_flight(false) {
                return PresenterRenderOutcome::FallbackToCpu(format!(
                    "Metal GPU command buffer failed: {err}"
                ));
            }

            let hud_plan = HudCompositePlan::from_packet(hud, self.physical_w, self.physical_h);

            // Retry any pending lossless tile uploads BEFORE encoding so refinements are never lost!
            if self.tile_state.has_pending_sync()
                && let Err(err) = self.sync_pending_tiles()
            {
                return self.handle_overlay_upload_failure(format!("tile sync: {err}"));
            }

            if self.cursor_state.visible
                && (self.cursor_dirty || self.cursor_tex.is_none())
                && self.cursor_state.w > 0
                && self.cursor_state.h > 0
                && self.cursor_state.bgra.len()
                    == (self.cursor_state.w as usize)
                        .saturating_mul(self.cursor_state.h as usize)
                        .saturating_mul(4)
            {
                let premul = premultiply_bgra_to_rgba(&self.cursor_state.bgra);
                if let Err(err) = self.drain_completed_in_flight(true) {
                    return PresenterRenderOutcome::FallbackToCpu(format!(
                        "Metal GPU command buffer failed before cursor upload: {err}"
                    ));
                }
                if let Err(err) = Self::ensure_metal_tex(
                    &self.device,
                    &mut self.cursor_tex,
                    self.cursor_state.w,
                    self.cursor_state.h,
                    MTL_PIXEL_FORMAT_RGBA8_UNORM,
                    MTL_TEXTURE_USAGE_SHADER_READ,
                    self.cpu_upload_storage_mode,
                ) {
                    return self.handle_overlay_upload_failure(format!("cursor alloc: {err}"));
                }
                let ct = self.cursor_tex.as_ref().unwrap();
                upload_shared_texture_region(
                    &ct.tex,
                    0,
                    0,
                    self.cursor_state.w,
                    self.cursor_state.h,
                    &premul,
                    self.cursor_state.w as usize * 4,
                );
                self.cursor_dirty = false;
            }

            if hud_plan.draw_hud
                && let Some(pkt) = hud
                && let Some(surf) = pkt.surface.as_ref()
                && surf.is_valid()
                && (self.hud_revision != Some(surf.revision) || self.hud_tex.is_none())
            {
                if let Err(err) = self.drain_completed_in_flight(true) {
                    return PresenterRenderOutcome::FallbackToCpu(format!(
                        "Metal GPU command buffer failed before HUD upload: {err}"
                    ));
                }
                if let Err(err) = Self::ensure_metal_tex(
                    &self.device,
                    &mut self.hud_tex,
                    surf.width,
                    surf.height,
                    MTL_PIXEL_FORMAT_RGBA8_UNORM,
                    MTL_TEXTURE_USAGE_SHADER_READ,
                    self.cpu_upload_storage_mode,
                ) {
                    return self.handle_overlay_upload_failure(format!("HUD alloc: {err}"));
                }
                let ht = self.hud_tex.as_ref().unwrap();
                upload_shared_texture_region(
                    &ht.tex,
                    0,
                    0,
                    surf.width,
                    surf.height,
                    &surf.rgba8,
                    surf.width as usize * 4,
                );
                self.hud_revision = Some(surf.revision);
            }

            if hud_plan.run_kawase_blur {
                let (bw, bh) = hud_plan.blur_dims;
                let rt_usage = MTL_TEXTURE_USAGE_SHADER_READ | MTL_TEXTURE_USAGE_RENDER_TARGET;
                // GPU-only offscreen RTs use MTLStorageModePrivate (works on Apple Silicon, Intel, and AMD!).
                let _ = Self::ensure_metal_tex(
                    &self.device,
                    &mut self.scene_rt,
                    self.physical_w,
                    self.physical_h,
                    MTL_PIXEL_FORMAT_BGRA8_UNORM,
                    rt_usage,
                    MTL_STORAGE_MODE_PRIVATE,
                );
                let _ = Self::ensure_metal_tex(
                    &self.device,
                    &mut self.blur_rt_a,
                    bw,
                    bh,
                    MTL_PIXEL_FORMAT_BGRA8_UNORM,
                    rt_usage,
                    MTL_STORAGE_MODE_PRIVATE,
                );
                let _ = Self::ensure_metal_tex(
                    &self.device,
                    &mut self.blur_rt_b,
                    bw,
                    bh,
                    MTL_PIXEL_FORMAT_BGRA8_UNORM,
                    rt_usage,
                    MTL_STORAGE_MODE_PRIVATE,
                );
            }

            let use_blur_path = hud_plan.run_kawase_blur
                && self.scene_rt.is_some()
                && self.blur_rt_a.is_some()
                && self.blur_rt_b.is_some();

            autoreleasepool(|_| {
                let mut drawable_ptr: *mut AnyObject =
                    unsafe { msg_send![&*self.metal_layer, nextDrawable] };
                if drawable_ptr.is_null() && !self.in_flight.is_empty() {
                    // Release any held in-flight drawables and check GPU errors before retrying (P1-05, P1-06).
                    if let Err(err) = self.drain_completed_in_flight(true) {
                        return PresenterRenderOutcome::FallbackToCpu(format!(
                            "Metal GPU command buffer failed during drawable recovery: {err}"
                        ));
                    }
                    drawable_ptr = unsafe { msg_send![&*self.metal_layer, nextDrawable] };
                }
                let Some(drawable) = (unsafe { Retained::retain(drawable_ptr) }) else {
                    self.consecutive_nil_drawables =
                        self.consecutive_nil_drawables.saturating_add(1);
                    if self.consecutive_nil_drawables >= MAX_CONSECUTIVE_NIL_DRAWABLES {
                        return PresenterRenderOutcome::FallbackToCpu(
                            "CAMetalLayer::nextDrawable persistently returned nil".to_string(),
                        );
                    }
                    // Signal deferred presentation so FramePacer preserves dirty=true and retries!
                    return PresenterRenderOutcome::Presented {
                        present_ms: PRESENT_DEFERRED_MS,
                    };
                };
                self.consecutive_nil_drawables = 0;
                let drawable_tex_ptr: *mut AnyObject = unsafe { msg_send![&*drawable, texture] };
                let Some(drawable_tex) = (unsafe { Retained::retain(drawable_tex_ptr) }) else {
                    return PresenterRenderOutcome::FallbackToCpu(
                        "CAMetalDrawable::texture returned null".to_string(),
                    );
                };

                let cmd_buf_ptr: *mut AnyObject =
                    unsafe { msg_send![&*self.cmd_queue, commandBuffer] };
                let Some(cmd_buf) = (unsafe { Retained::retain(cmd_buf_ptr) }) else {
                    return PresenterRenderOutcome::FallbackToCpu(
                        "MTLCommandQueue::commandBuffer returned null".to_string(),
                    );
                };

                let make_rpd = |target: &AnyObject, clear: bool| -> Option<Retained<AnyObject>> {
                    let cls = AnyClass::get(c"MTLRenderPassDescriptor")?;
                    let rpd_ptr: *mut AnyObject = unsafe { msg_send![cls, renderPassDescriptor] };
                    let rpd = unsafe { Retained::retain(rpd_ptr)? };
                    unsafe {
                        let atts: *mut AnyObject = msg_send![&*rpd, colorAttachments];
                        let att0: *mut AnyObject = msg_send![atts, objectAtIndexedSubscript: 0usize];
                        let _: () = msg_send![att0, setTexture: target];
                        let _: () = msg_send![
                            att0,
                            setLoadAction: if clear { MTL_LOAD_ACTION_CLEAR } else { MTL_LOAD_ACTION_LOAD }
                        ];
                        let _: () = msg_send![att0, setStoreAction: MTL_STORE_ACTION_STORE];
                        if clear {
                            let _: () = msg_send![
                                att0,
                                setClearColor: MtlClearColor {
                                    red: LETTERBOX_BG_RGBA[0] as f64,
                                    green: LETTERBOX_BG_RGBA[1] as f64,
                                    blue: LETTERBOX_BG_RGBA[2] as f64,
                                    alpha: 1.0,
                                }
                            ];
                        }
                    }
                    Some(rpd)
                };

                let primary_target: &AnyObject = if use_blur_path {
                    &self.scene_rt.as_ref().unwrap().tex
                } else {
                    &drawable_tex
                };

                // Primary video + cursor (+ direct HUD) pass MUST encode cleanly (P1-03).
                let Some(rpd) = make_rpd(primary_target, true) else {
                    return PresenterRenderOutcome::FallbackToCpu(
                        "MTLRenderPassDescriptor creation failed for primary pass".to_string(),
                    );
                };
                let enc_ptr: *mut AnyObject = unsafe {
                    msg_send![&*cmd_buf, renderCommandEncoderWithDescriptor: &*rpd]
                };
                let Some(enc) = (unsafe { Retained::retain(enc_ptr) }) else {
                    return PresenterRenderOutcome::FallbackToCpu(
                        "MTLCommandBuffer::renderCommandEncoderWithDescriptor returned null"
                            .to_string(),
                    );
                };
                unsafe {
                    let _: () = msg_send![
                        &*enc,
                        setViewport: MtlViewport {
                            origin_x: 0.0,
                            origin_y: 0.0,
                            width: self.physical_w as f64,
                            height: self.physical_h as f64,
                            znear: 0.0,
                            zfar: 1.0,
                        }
                    ];
                }
                if let Some(meta) = self.staged_meta.as_ref() {
                    let map = ViewportMapping::compute_with_mode(
                        self.physical_w,
                        self.physical_h,
                        meta.display_w,
                        meta.display_h,
                        self.scaling_mode,
                    );
                    let tile_enabled =
                        self.tile_state.has_active_tiles() && self.tile_tex.is_some();
                    let uniform = VideoUniformBlock::build(
                        meta.color,
                        meta.layout,
                        meta.coded_w,
                        meta.coded_h,
                        meta.crop_x,
                        meta.crop_y,
                        meta.display_w,
                        meta.display_h,
                        &map,
                        self.scaling_mode,
                        shader_format_for_layout(meta.layout, false),
                        tile_enabled,
                        false,
                    );
                    let dummy: &AnyObject = &self.dummy_tex.tex;
                    let (t0_ref, t1_ref, t2_ref): (&AnyObject, &AnyObject, &AnyObject) =
                        if let Some(cv) = self.staged_cv.as_ref() {
                            (
                                &cv.mtl_tex0,
                                cv.mtl_tex1.as_deref().unwrap_or(dummy),
                                dummy,
                            )
                        } else {
                            let active_ring = &self.cpu_plane_rings[self.cpu_ring_idx];
                            (
                                active_ring[0].as_ref().map_or(dummy, |t| &*t.tex),
                                active_ring[1].as_ref().map_or(dummy, |t| &*t.tex),
                                active_ring[2].as_ref().map_or(dummy, |t| &*t.tex),
                            )
                        };
                    let t3_ref: &AnyObject = self
                        .tile_tex
                        .as_ref()
                        .filter(|_| tile_enabled)
                        .map_or(dummy, |t| &*t.tex);

                    unsafe {
                        let _: () = msg_send![&*enc, setRenderPipelineState: &*self.pso_video];
                        let _: () = msg_send![
                            &*enc,
                            setFragmentBytes: (&raw const uniform) as *const c_void,
                            length: std::mem::size_of::<VideoUniformBlock>(),
                            atIndex: 0usize
                        ];
                        let _: () = msg_send![&*enc, setFragmentTexture: t0_ref, atIndex: 0usize];
                        let _: () = msg_send![&*enc, setFragmentTexture: t1_ref, atIndex: 1usize];
                        let _: () = msg_send![&*enc, setFragmentTexture: t2_ref, atIndex: 2usize];
                        let _: () = msg_send![&*enc, setFragmentTexture: t3_ref, atIndex: 3usize];
                        let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_point, atIndex: 0usize];
                        let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_linear, atIndex: 1usize];
                        let _: () = msg_send![
                            &*enc,
                            drawPrimitives: MTL_PRIMITIVE_TYPE_TRIANGLE,
                            vertexStart: 0usize,
                            vertexCount: 3usize
                        ];
                    }

                    if !self.cursor_dirty
                        && let Some((rect, uv_rect)) =
                            compute_clipped_cursor_quad(&map, &self.cursor_state)
                        && let Some(ct) = self.cursor_tex.as_ref()
                    {
                        let q = QuadUniformBlock::with_uv_rect(
                            rect,
                            uv_rect,
                            self.physical_w,
                            self.physical_h,
                            1.0,
                            0.0,
                        );
                        unsafe {
                            let _: () = msg_send![&*enc, setRenderPipelineState: &*self.pso_quad];
                            let _: () = msg_send![
                                &*enc,
                                setVertexBytes: (&raw const q) as *const c_void,
                                length: std::mem::size_of::<QuadUniformBlock>(),
                                atIndex: 0usize
                            ];
                            let _: () = msg_send![
                                &*enc,
                                setFragmentBytes: (&raw const q) as *const c_void,
                                length: std::mem::size_of::<QuadUniformBlock>(),
                                atIndex: 0usize
                            ];
                            let _: () = msg_send![&*enc, setFragmentTexture: &*ct.tex, atIndex: 0usize];
                            let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_linear, atIndex: 0usize];
                            let _: () = msg_send![
                                &*enc,
                                drawPrimitives: MTL_PRIMITIVE_TYPE_TRIANGLE,
                                vertexStart: 0usize,
                                vertexCount: 6usize
                            ];
                        }
                    }
                }

                // If no Kawase blur pass, draw visible HUD directly into the same pass!
                if !use_blur_path
                    && hud_plan.draw_hud
                    && let Some(pkt) = hud
                    && let Some(surf) = pkt.surface.as_ref()
                    && self.hud_revision == Some(surf.revision)
                    && let Some(ht) = self.hud_tex.as_ref()
                {
                    let rect =
                        compute_hud_target_rect(pkt, self.physical_w, self.physical_h);
                    if !rect.is_empty() {
                        let q = QuadUniformBlock::new(
                            rect.x,
                            rect.y,
                            rect.width,
                            rect.height,
                            self.physical_w,
                            self.physical_h,
                            pkt.opacity,
                            pkt.corner_radius,
                        );
                        unsafe {
                            let _: () = msg_send![&*enc, setRenderPipelineState: &*self.pso_quad];
                            let _: () = msg_send![
                                &*enc,
                                setVertexBytes: (&raw const q) as *const c_void,
                                length: std::mem::size_of::<QuadUniformBlock>(),
                                atIndex: 0usize
                            ];
                            let _: () = msg_send![
                                &*enc,
                                setFragmentBytes: (&raw const q) as *const c_void,
                                length: std::mem::size_of::<QuadUniformBlock>(),
                                atIndex: 0usize
                            ];
                            let _: () = msg_send![&*enc, setFragmentTexture: &*ht.tex, atIndex: 0usize];
                            let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_linear, atIndex: 0usize];
                            let _: () = msg_send![
                                &*enc,
                                drawPrimitives: MTL_PRIMITIVE_TYPE_TRIANGLE,
                                vertexStart: 0usize,
                                vertexCount: 6usize
                            ];
                        }
                    }
                }

                unsafe {
                    let _: () = msg_send![&*enc, endEncoding];
                }

                // Conditional 2-pass Kawase blur + rounded-rect composite + HUD quad.
                if use_blur_path && let Some(pkt) = hud {
                    let scene = self.scene_rt.as_ref().unwrap();
                    let rt_a = self.blur_rt_a.as_ref().unwrap();
                    let rt_b = self.blur_rt_b.as_ref().unwrap();

                    // Kawase Pass 1: scene -> blur_rt_a
                    let Some(rpd1) = make_rpd(&rt_a.tex, false) else {
                        return PresenterRenderOutcome::FallbackToCpu(
                            "MTLRenderPassDescriptor failed for Kawase pass 1".to_string(),
                        );
                    };
                    let enc1_ptr: *mut AnyObject = unsafe {
                        msg_send![&*cmd_buf, renderCommandEncoderWithDescriptor: &*rpd1]
                    };
                    let Some(enc) = (unsafe { Retained::retain(enc1_ptr) }) else {
                        return PresenterRenderOutcome::FallbackToCpu(
                            "Metal renderCommandEncoder failed for Kawase pass 1".to_string(),
                        );
                    };
                    let u1 = BlurCompositeUniformBlock::kawase_pass(
                        scene.width,
                        scene.height,
                        0.5,
                    );
                    unsafe {
                        let _: () = msg_send![
                            &*enc,
                            setViewport: MtlViewport {
                                origin_x: 0.0,
                                origin_y: 0.0,
                                width: rt_a.width as f64,
                                height: rt_a.height as f64,
                                znear: 0.0,
                                zfar: 1.0,
                            }
                        ];
                        let _: () = msg_send![&*enc, setRenderPipelineState: &*self.pso_kawase];
                        let _: () = msg_send![
                            &*enc,
                            setFragmentBytes: (&raw const u1) as *const c_void,
                            length: std::mem::size_of::<BlurCompositeUniformBlock>(),
                            atIndex: 0usize
                        ];
                        let _: () = msg_send![&*enc, setFragmentTexture: &*scene.tex, atIndex: 0usize];
                        let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_linear, atIndex: 0usize];
                        let _: () = msg_send![
                            &*enc,
                            drawPrimitives: MTL_PRIMITIVE_TYPE_TRIANGLE,
                            vertexStart: 0usize,
                            vertexCount: 3usize
                        ];
                        let _: () = msg_send![&*enc, endEncoding];
                    }

                    // Kawase Pass 2: blur_rt_a -> blur_rt_b
                    let Some(rpd2) = make_rpd(&rt_b.tex, false) else {
                        return PresenterRenderOutcome::FallbackToCpu(
                            "MTLRenderPassDescriptor failed for Kawase pass 2".to_string(),
                        );
                    };
                    let enc2_ptr: *mut AnyObject = unsafe {
                        msg_send![&*cmd_buf, renderCommandEncoderWithDescriptor: &*rpd2]
                    };
                    let Some(enc) = (unsafe { Retained::retain(enc2_ptr) }) else {
                        return PresenterRenderOutcome::FallbackToCpu(
                            "Metal renderCommandEncoder failed for Kawase pass 2".to_string(),
                        );
                    };
                    let u2 = BlurCompositeUniformBlock::kawase_pass(
                        rt_a.width,
                        rt_a.height,
                        1.5,
                    );
                    unsafe {
                        let _: () = msg_send![
                            &*enc,
                            setViewport: MtlViewport {
                                origin_x: 0.0,
                                origin_y: 0.0,
                                width: rt_b.width as f64,
                                height: rt_b.height as f64,
                                znear: 0.0,
                                zfar: 1.0,
                            }
                        ];
                        let _: () = msg_send![&*enc, setRenderPipelineState: &*self.pso_kawase];
                        let _: () = msg_send![
                            &*enc,
                            setFragmentBytes: (&raw const u2) as *const c_void,
                            length: std::mem::size_of::<BlurCompositeUniformBlock>(),
                            atIndex: 0usize
                        ];
                        let _: () = msg_send![&*enc, setFragmentTexture: &*rt_a.tex, atIndex: 0usize];
                        let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_linear, atIndex: 0usize];
                        let _: () = msg_send![
                            &*enc,
                            drawPrimitives: MTL_PRIMITIVE_TYPE_TRIANGLE,
                            vertexStart: 0usize,
                            vertexCount: 3usize
                        ];
                        let _: () = msg_send![&*enc, endEncoding];
                    }

                    // Final composite: scene + blur_rt_b + HUD surface -> drawable_tex
                    let Some(rpd3) = make_rpd(&drawable_tex, false) else {
                        return PresenterRenderOutcome::FallbackToCpu(
                            "MTLRenderPassDescriptor failed for HUD composite pass".to_string(),
                        );
                    };
                    let enc3_ptr: *mut AnyObject = unsafe {
                        msg_send![&*cmd_buf, renderCommandEncoderWithDescriptor: &*rpd3]
                    };
                    let Some(enc) = (unsafe { Retained::retain(enc3_ptr) }) else {
                        return PresenterRenderOutcome::FallbackToCpu(
                            "Metal renderCommandEncoder failed for HUD composite pass".to_string(),
                        );
                    };
                    let comp = BlurCompositeUniformBlock::backdrop_composite(
                        pkt,
                        self.physical_w,
                        self.physical_h,
                    );
                    unsafe {
                        let _: () = msg_send![
                            &*enc,
                            setViewport: MtlViewport {
                                origin_x: 0.0,
                                origin_y: 0.0,
                                width: self.physical_w as f64,
                                height: self.physical_h as f64,
                                znear: 0.0,
                                zfar: 1.0,
                            }
                        ];
                        let _: () = msg_send![&*enc, setRenderPipelineState: &*self.pso_hud_composite];
                        let _: () = msg_send![
                            &*enc,
                            setFragmentBytes: (&raw const comp) as *const c_void,
                            length: std::mem::size_of::<BlurCompositeUniformBlock>(),
                            atIndex: 0usize
                        ];
                        let _: () = msg_send![&*enc, setFragmentTexture: &*scene.tex, atIndex: 0usize];
                        let _: () = msg_send![&*enc, setFragmentTexture: &*rt_b.tex, atIndex: 1usize];
                        let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_point, atIndex: 0usize];
                        let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_linear, atIndex: 1usize];
                        let _: () = msg_send![
                            &*enc,
                            drawPrimitives: MTL_PRIMITIVE_TYPE_TRIANGLE,
                            vertexStart: 0usize,
                            vertexCount: 3usize
                        ];
                    }
                    if let Some(surf) = pkt.surface.as_ref()
                        && self.hud_revision == Some(surf.revision)
                        && let Some(ht) = self.hud_tex.as_ref()
                    {
                        let rect =
                            compute_hud_target_rect(pkt, self.physical_w, self.physical_h);
                        if !rect.is_empty() {
                            let q = QuadUniformBlock::new(
                                rect.x,
                                rect.y,
                                rect.width,
                                rect.height,
                                self.physical_w,
                                self.physical_h,
                                pkt.opacity,
                                pkt.corner_radius,
                            );
                            unsafe {
                                let _: () = msg_send![&*enc, setRenderPipelineState: &*self.pso_quad];
                                let _: () = msg_send![
                                    &*enc,
                                    setVertexBytes: (&raw const q) as *const c_void,
                                    length: std::mem::size_of::<QuadUniformBlock>(),
                                    atIndex: 0usize
                                ];
                                let _: () = msg_send![
                                    &*enc,
                                    setFragmentBytes: (&raw const q) as *const c_void,
                                    length: std::mem::size_of::<QuadUniformBlock>(),
                                    atIndex: 0usize
                                ];
                                let _: () = msg_send![&*enc, setFragmentTexture: &*ht.tex, atIndex: 0usize];
                                let _: () = msg_send![&*enc, setFragmentSamplerState: &*self.samp_linear, atIndex: 0usize];
                                let _: () = msg_send![
                                    &*enc,
                                    drawPrimitives: MTL_PRIMITIVE_TYPE_TRIANGLE,
                                    vertexStart: 0usize,
                                    vertexCount: 6usize
                                ];
                            }
                        }
                    }
                    unsafe {
                        let _: () = msg_send![&*enc, endEncoding];
                    }
                }

                // Retain CvPixelBufferSurface + BOTH CVMetalTextureRefs + MTLTextures across GPU
                // execution, wait for command buffer completion (`displaySyncEnabled = NO`, so
                // waitUntilCompleted waits only for the ~0.2ms 2D shader, NOT display VSync!),
                // inspect `MTLCommandBufferStatusError` immediately (so idle-desktop failures are
                // NEVER missed!), flush CVMetalTextureCache, and advance presentation counters
                // ONLY upon confirmed `MTLCommandBufferStatusCompleted` (P1-06)!
                let _retained_cv = self.staged_cv.as_ref().map(|cv| {
                    (
                        cv.surf.clone(),
                        Arc::clone(&cv.cv_tex0),
                        cv.cv_tex1.as_ref().map(Arc::clone),
                        cv.mtl_tex0.clone(),
                        cv.mtl_tex1.clone(),
                    )
                });
                unsafe {
                    let _: () = msg_send![&*cmd_buf, presentDrawable: &*drawable];
                    let _: () = msg_send![&*cmd_buf, commit];
                    let _: () = msg_send![&*cmd_buf, waitUntilCompleted];
                }
                let final_status: usize = unsafe { msg_send![&*cmd_buf, status] };
                self.record_cmd_buf_status(&cmd_buf, final_status);
                drop(_retained_cv);
                unsafe { CVMetalTextureCacheFlush(self.tex_cache.0, 0) };

                if let Some(err) = self.last_gpu_error.take() {
                    return PresenterRenderOutcome::FallbackToCpu(format!(
                        "Metal GPU command buffer failed: {err}"
                    ));
                }
                if final_status != MTL_CMD_BUF_STATUS_COMPLETED {
                    return PresenterRenderOutcome::FallbackToCpu(format!(
                        "Metal GPU command buffer ended with unexpected status {final_status}"
                    ));
                }

                self.consecutive_overlay_failures = 0;
                if self.staged_unpresented {
                    self.staged_unpresented = false;
                    self.frames_presented = self.frames_presented.saturating_add(1);
                    if self.staged_zero_copy_pending {
                        self.staged_zero_copy_pending = false;
                        self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
                    }
                }
                PresenterRenderOutcome::Presented {
                    present_ms: t0.elapsed().as_secs_f64() * 1000.0,
                }
            })
        }

        fn summary(&self) -> PresentedFrameSummary {
            let (w, h) = self
                .staged_meta
                .as_ref()
                .map_or((0, 0), |m| (m.display_w, m.display_h));
            PresentedFrameSummary {
                width: w,
                height: h,
                frames_presented: self.frames_presented,
                tiles_applied: self.tile_state.tiles_applied(),
                stale_tiles_dropped: self.tile_state.stale_tiles_dropped(),
                yuvj_normalized: self.last_yuvj_normalized,
                stream_gen: self.stream_gen,
                device_gen: 0,
                zero_copy_frames: self.zero_copy_frames,
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub use native::MacosMetalPresenter;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metal_cv_pixel_format_mapping_covers_8bit_10bit_and_bgra() {
        assert_eq!(METAL_MAX_DRAWABLE_COUNT, 3);
        assert_eq!(metal_cpu_upload_storage_mode(true), MTL_STORAGE_MODE_SHARED);
        assert_eq!(metal_cpu_upload_storage_mode(false), MTL_STORAGE_MODE_MANAGED);
        assert_eq!(
            metal_formats_for_cv_pixel_format(K_CV_PIXEL_FORMAT_420V).unwrap(),
            CvMetalPlaneFormats::BiPlanar {
                plane0: MTL_PIXEL_FORMAT_R8_UNORM,
                plane1: MTL_PIXEL_FORMAT_RG8_UNORM,
                is_p010: false,
            }
        );
        assert_eq!(
            metal_formats_for_cv_pixel_format(K_CV_PIXEL_FORMAT_420F).unwrap(),
            CvMetalPlaneFormats::BiPlanar {
                plane0: MTL_PIXEL_FORMAT_R8_UNORM,
                plane1: MTL_PIXEL_FORMAT_RG8_UNORM,
                is_p010: false,
            }
        );
        assert_eq!(
            metal_formats_for_cv_pixel_format(K_CV_PIXEL_FORMAT_420_10V).unwrap(),
            CvMetalPlaneFormats::BiPlanar {
                plane0: MTL_PIXEL_FORMAT_R16_UNORM,
                plane1: MTL_PIXEL_FORMAT_RG16_UNORM,
                is_p010: true,
            }
        );
        assert_eq!(
            metal_formats_for_cv_pixel_format(K_CV_PIXEL_FORMAT_420_10F).unwrap(),
            CvMetalPlaneFormats::BiPlanar {
                plane0: MTL_PIXEL_FORMAT_R16_UNORM,
                plane1: MTL_PIXEL_FORMAT_RG16_UNORM,
                is_p010: true,
            }
        );
        assert_eq!(
            metal_formats_for_cv_pixel_format(K_CV_PIXEL_FORMAT_32BGRA).unwrap(),
            CvMetalPlaneFormats::SingleBgra {
                format: MTL_PIXEL_FORMAT_BGRA8_UNORM,
            }
        );
        assert!(metal_formats_for_cv_pixel_format(0xDEAD_BEEF).is_err());
    }

    #[test]
    fn msl_shader_contains_all_required_kernels_and_passes() {
        for sym in [
            "vs_fullscreen",
            "vs_quad",
            "fs_video",
            "fs_quad",
            "fs_kawase_blur",
            "fs_hud_backdrop_composite",
            "lanczos2_weights",
            "yuv_to_srgb",
            "sd_rounded_box",
            "tex_tiles",
        ] {
            assert!(
                MSL_VIDEO_SHADER.contains(sym),
                "MSL shader missing required symbol: {sym}"
            );
        }
    }
}
