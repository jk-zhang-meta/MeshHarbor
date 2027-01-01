// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Windows Zero-Copy D3D11 + DXGI Flip-Model Presenter.
//!
//! Architecture & invariants:
//! - Zero-dependency dynamic COM/FFI loading `d3d11.dll` + `d3dcompiler_47.dll` matching
//!   `crates/rc-viewer-core/src/decode.rs` (`D3d11DeviceRef`, `D3d11SurfaceLease`, `copy_lock`).
//! - `CreateSwapChainForHwnd`: `BufferCount = 5`, `DXGI_SWAP_EFFECT_FLIP_DISCARD`,
//!   `DXGI_FORMAT_B8G8R8A8_UNORM`, `DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT` +
//!   probed `DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING`.
//! - Calls `IDXGISwapChain2::SetMaximumFrameLatency(2)` (NEVER `1`!) and passes
//!   `DXGI_PRESENT_ALLOW_TEARING` ONLY with `SyncInterval = 0` in windowed/borderless mode.
//! - Zero-copy `DecodedFrameBacking::D3d11Surface(lease)` creates `R8_UNORM`+`R8G8_UNORM`
//!   (NV12) or `R16_UNORM`+`R16G16_UNORM` (P010) SRVs directly over the leased `ID3D11Texture2D`
//!   and attaches a post-draw `D3D11_QUERY_EVENT` (`lease.attach_render_done_query`) so the
//!   decoder's 4-slot `D3d11TexturePool` never overwrites an in-flight VRAM surface.
//! - Single-pass HLSL shader supporting NV12, P010, YUV420P/422P/444P, RGBA/BGRA,
//!   BT.601/709/2020 × Full/Limited, 1:1 point sampling vs normalized 4x4 Lanczos-2 scaling,
//!   `frame_seq`-fenced persistent 64x64 lossless tile overlay (`UpdateSubresource`),
//!   premultiplied GPU cursor quad, and conditional 2-pass Kawase blur + Sequoia HUD overlay
//!   bypassed 100% when `hud.is_none()` or `!hud.is_visible()` / `!hud.should_blur()`.
//! - Clean `DXGI_ERROR_DEVICE_REMOVED` / `DXGI_ERROR_DEVICE_RESET` recovery rebuilding the
//!   device + 5-buffer swapchain, bumping `device_gen`, and returning `DeviceLost { new_ctx }`.

#![allow(dead_code)]

/// Required DXGI flip-model buffer count (provides zero-stall triple+ overlap under DWM).
pub const SWAPCHAIN_BUFFER_COUNT: u32 = 5;
/// Maximum frame latency explicitly passed to `IDXGISwapChain2::SetMaximumFrameLatency`
/// (MUST be `2`, NEVER `1`, to prevent DWM pipeline bubbles).
pub const SWAPCHAIN_MAX_FRAME_LATENCY: u32 = 2;

pub const DXGI_FORMAT_R8G8B8A8_UNORM: u32 = 28;
pub const DXGI_FORMAT_R16G16_UNORM: u32 = 35;
pub const DXGI_FORMAT_R8G8_UNORM: u32 = 49;
pub const DXGI_FORMAT_R16_UNORM: u32 = 56;
pub const DXGI_FORMAT_R8_UNORM: u32 = 61;
pub const DXGI_FORMAT_B8G8R8A8_UNORM: u32 = 87;
pub const DXGI_FORMAT_NV12: u32 = 103;
pub const DXGI_FORMAT_P010: u32 = 104;

pub const DXGI_SWAP_EFFECT_FLIP_DISCARD: u32 = 4;
pub const DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT: u32 = 0x0040;
pub const DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING: u32 = 0x0800;
pub const DXGI_PRESENT_ALLOW_TEARING: u32 = 0x0200;
pub const DXGI_ERROR_DEVICE_REMOVED: i32 = 0x887A_0005u32 as i32;
pub const DXGI_ERROR_DEVICE_HUNG: i32 = 0x887A_0006u32 as i32;
pub const DXGI_ERROR_DEVICE_RESET: i32 = 0x887A_0007u32 as i32;
pub const DXGI_ERROR_DRIVER_INTERNAL_ERROR: i32 = 0x887A_0020u32 as i32;

/// Compute swapchain creation flags (always waitable-object; conditionally tearing-capable).
#[inline]
pub const fn swapchain_flags(allow_tearing: bool) -> u32 {
    if allow_tearing {
        DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT | DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING
    } else {
        DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT
    }
}

/// Compute `(sync_interval, present_flags)` for `IDXGISwapChain::Present`.
///
/// Guarantees `DXGI_PRESENT_ALLOW_TEARING` is ONLY passed when `SyncInterval == 0` AND
/// the swapchain is NOT in exclusive fullscreen mode.
#[inline]
pub const fn present_params(allow_tearing: bool, is_fullscreen_exclusive: bool) -> (u32, u32) {
    if allow_tearing && !is_fullscreen_exclusive {
        (0, DXGI_PRESENT_ALLOW_TEARING)
    } else {
        (1, 0)
    }
}

/// Resolve `(plane0_srv_format, plane1_srv_format)` for zero-copy DXGI video textures.
pub fn srv_formats_for_dxgi_video(dxgi_format: u32) -> Result<(u32, u32), String> {
    match dxgi_format {
        DXGI_FORMAT_NV12 => Ok((DXGI_FORMAT_R8_UNORM, DXGI_FORMAT_R8G8_UNORM)),
        DXGI_FORMAT_P010 => Ok((DXGI_FORMAT_R16_UNORM, DXGI_FORMAT_R16G16_UNORM)),
        other => Err(format!("unsupported zero-copy DXGI video format: {other}")),
    }
}

/// True iff `hr` signals a recoverable D3D11/DXGI device loss (`DEVICE_REMOVED`,
/// `DEVICE_HUNG`, `DEVICE_RESET`, or `DRIVER_INTERNAL_ERROR`).
#[inline]
pub const fn is_device_lost_hr(hr: i32) -> bool {
    hr == DXGI_ERROR_DEVICE_REMOVED
        || hr == DXGI_ERROR_DEVICE_HUNG
        || hr == DXGI_ERROR_DEVICE_RESET
        || hr == DXGI_ERROR_DRIVER_INTERNAL_ERROR
}

/// Complete HLSL SM 4.0/5.0 shader suite compiled once at runtime via `d3dcompiler_47.dll`:
/// - `vs_fullscreen` / `ps_video`: single-pass YUV/RGB + Lanczos-2 / 1:1 point + tile overlay
/// - `vs_quad` / `ps_quad`: premultiplied cursor & Sequoia HUD overlay quads
/// - `ps_kawase_blur` / `ps_hud_backdrop_composite`: conditional 2-pass Kawase glass blur
pub const HLSL_VIDEO_SHADER: &str = r#"
cbuffer VideoUniforms : register(b0) {
    float4 color_row_r;        // [y_to_r, cb_to_r, cr_to_r, y_offset]
    float4 color_row_g;        // [y_to_g, cb_to_g, cr_to_g, uv_offset]
    float4 color_row_b;        // [y_to_b, cb_to_b, cr_to_b, is_limited]
    float4 crop_uv;            // [u_min, v_min, u_max, v_max]
    float4 coded_size_info;    // [1/coded_w, 1/coded_h, coded_w, coded_h]
    float4 display_size_info;  // [display_w, display_h, 1/display_w, 1/display_h]
    float4 viewport_rect;      // [off_x/win_w, off_y/win_h, draw_w/win_w, draw_h/win_h]
    float4 chroma_crop_uv;     // [cu_min, cv_min, cu_max, cv_max]
    float4 chroma_size_info;   // [1/chroma_w, 1/chroma_h, chroma_w, chroma_h]
    float4 chroma_clamp_uv;    // [first_cx+0.5/cw, first_cy+0.5/ch, last_cx+0.5/cw, last_cy+0.5/ch]
    uint4  flags;              // [pixel_format, use_point, tile_overlay_enabled, reserved]
};

cbuffer QuadUniforms : register(b1) {
    float4 rect_px;            // [x, y, width, height]
    float4 win_and_opacity;    // [win_w, win_h, opacity, corner_radius]
    float4 uv_rect;            // [u_min, v_min, u_span, v_span]
};

cbuffer BlurUniforms : register(b2) {
    float4 texel_and_offset;   // [1/src_w, 1/src_h, kawase_offset, hud_opacity]
    float4 capsule_rect;       // [x, y, w, h]
    float4 popover_rect;       // [x, y, w, h]
    float4 blur_params;        // [win_w, win_h, corner_radius, has_popover]
};

Texture2D tex_p0 : register(t0);
Texture2D tex_p1 : register(t1);
Texture2D tex_p2 : register(t2);
Texture2D tex_tiles : register(t3);

SamplerState samp_point : register(s0);
SamplerState samp_linear : register(s1);

struct VsOut {
    float4 pos : SV_Position;
    float2 uv  : TEXCOORD0;
};

VsOut vs_fullscreen(uint vid : SV_VertexID) {
    VsOut o;
    float2 uv = float2((vid << 1) & 2, vid & 2);
    o.uv = uv;
    o.pos = float4(uv.x * 2.0 - 1.0, 1.0 - uv.y * 2.0, 0.0, 1.0);
    return o;
}

VsOut vs_quad(uint vid : SV_VertexID) {
    static const float2 corners[6] = {
        float2(0.0, 0.0), float2(1.0, 0.0), float2(0.0, 1.0),
        float2(0.0, 1.0), float2(1.0, 0.0), float2(1.0, 1.0)
    };
    float2 c = corners[vid % 6];
    float2 px = rect_px.xy + c * rect_px.zw;
    float2 ndc;
    ndc.x = (px.x / max(win_and_opacity.x, 1.0)) * 2.0 - 1.0;
    ndc.y = 1.0 - (px.y / max(win_and_opacity.y, 1.0)) * 2.0;
    VsOut o;
    o.pos = float4(ndc, 0.0, 1.0);
    o.uv = uv_rect.xy + c * uv_rect.zw;
    return o;
}

float lanczos2_scalar(float x) {
    float ax = abs(x);
    if (ax < 1e-5) return 1.0;
    if (ax >= 2.0) return 0.0;
    float pix = 3.14159265359 * ax;
    float pix2 = 0.5 * pix;
    return (sin(pix) / pix) * (sin(pix2) / pix2);
}

float4 lanczos2_weights(float f) {
    float4 w = float4(
        lanczos2_scalar(f + 1.0),
        lanczos2_scalar(f),
        lanczos2_scalar(1.0 - f),
        lanczos2_scalar(2.0 - f)
    );
    float s = w.x + w.y + w.z + w.w;
    return (abs(s) < 1e-6) ? float4(0.0, 1.0, 0.0, 0.0) : (w / s);
}

float sample_luma_lanczos2(Texture2D tex, float2 uv, float2 uv_min, float2 uv_max) {
    float2 texel = uv * coded_size_info.zw - 0.5;
    float2 base = floor(texel);
    float2 frac_p = texel - base;
    float4 wx = lanczos2_weights(frac_p.x);
    float4 wy = lanczos2_weights(frac_p.y);
    float acc = 0.0;
    [unroll]
    for (int j = -1; j <= 2; ++j) {
        float row = 0.0;
        float v = clamp((base.y + (float)j + 0.5) * coded_size_info.y, uv_min.y, uv_max.y);
        [unroll]
        for (int i = -1; i <= 2; ++i) {
            float u = clamp((base.x + (float)i + 0.5) * coded_size_info.x, uv_min.x, uv_max.x);
            float sample_val = tex.SampleLevel(samp_point, float2(u, v), 0).r;
            float wxi = (i == -1) ? wx.x : ((i == 0) ? wx.y : ((i == 1) ? wx.z : wx.w));
            row += sample_val * wxi;
        }
        float wyj = (j == -1) ? wy.x : ((j == 0) ? wy.y : ((j == 1) ? wy.z : wy.w));
        acc += row * wyj;
    }
    return acc;
}

float3 sample_rgb_lanczos2(Texture2D tex, float2 uv, float2 uv_min, float2 uv_max) {
    float2 texel = uv * coded_size_info.zw - 0.5;
    float2 base = floor(texel);
    float2 frac_p = texel - base;
    float4 wx = lanczos2_weights(frac_p.x);
    float4 wy = lanczos2_weights(frac_p.y);
    float3 acc = float3(0.0, 0.0, 0.0);
    [unroll]
    for (int j = -1; j <= 2; ++j) {
        float3 row = float3(0.0, 0.0, 0.0);
        float v = clamp((base.y + (float)j + 0.5) * coded_size_info.y, uv_min.y, uv_max.y);
        [unroll]
        for (int i = -1; i <= 2; ++i) {
            float u = clamp((base.x + (float)i + 0.5) * coded_size_info.x, uv_min.x, uv_max.x);
            float3 sample_val = tex.SampleLevel(samp_point, float2(u, v), 0).rgb;
            float wxi = (i == -1) ? wx.x : ((i == 0) ? wx.y : ((i == 1) ? wx.z : wx.w));
            row += sample_val * wxi;
        }
        float wyj = (j == -1) ? wy.x : ((j == 0) ? wy.y : ((j == 1) ? wy.z : wy.w));
        acc += row * wyj;
    }
    return acc;
}

float3 yuv_to_srgb(float y_raw, float u_raw, float v_raw) {
    float y = (color_row_b.w > 0.5) ? max(y_raw - color_row_r.w, 0.0) : y_raw;
    float cb = u_raw - color_row_g.w;
    float cr = v_raw - color_row_g.w;
    float3 ycc = float3(y, cb, cr);
    float r = dot(color_row_r.xyz, ycc);
    float g = dot(color_row_g.xyz, ycc);
    float b = dot(color_row_b.xyz, ycc);
    return saturate(float3(r, g, b));
}

float4 ps_video(VsOut inp) : SV_Target {
    float2 rel = (inp.uv - viewport_rect.xy) / max(viewport_rect.zw, float2(1e-6, 1e-6));
    if (rel.x < 0.0 || rel.x >= 1.0 || rel.y < 0.0 || rel.y >= 1.0) {
        return float4(16.0 / 255.0, 18.0 / 255.0, 22.0 / 255.0, 1.0);
    }

    float2 tex_uv = lerp(crop_uv.xy, crop_uv.zw, rel);
    float2 half_luma = 0.5 * coded_size_info.xy;
    float2 luma_min = crop_uv.xy + half_luma;
    float2 luma_max = max(luma_min, crop_uv.zw - half_luma);
    float2 clamped_luma_uv = clamp(tex_uv, luma_min, luma_max);

    uint fmt = flags.x;
    bool use_point = (flags.y != 0u);
    float3 rgb = float3(0.0, 0.0, 0.0);

    if (fmt == 0u || fmt == 1u) {
        // RGBA (0) or BGRA (1; DXGI_FORMAT_B8G8R8A8_UNORM swizzles to .rgb automatically)
        rgb = use_point
            ? tex_p0.SampleLevel(samp_point, clamped_luma_uv, 0).rgb
            : saturate(sample_rgb_lanczos2(tex_p0, clamped_luma_uv, luma_min, luma_max));
    } else if (fmt == 2u || fmt == 3u) {
        // NV12 (2) or P010 (3): biplanar 4:2:0 using exact integer-texel chroma clamp bounds
        float2 c_uv_raw = lerp(chroma_crop_uv.xy, chroma_crop_uv.zw, rel);
        float2 cuv = clamp(c_uv_raw, chroma_clamp_uv.xy, chroma_clamp_uv.zw);
        float y_val = use_point
            ? tex_p0.SampleLevel(samp_point, clamped_luma_uv, 0).r
            : sample_luma_lanczos2(tex_p0, clamped_luma_uv, luma_min, luma_max);
        float2 uv_val = use_point
            ? tex_p1.SampleLevel(samp_point, cuv, 0).rg
            : tex_p1.SampleLevel(samp_linear, cuv, 0).rg;
        rgb = yuv_to_srgb(y_val, uv_val.x, uv_val.y);
    } else {
        // Planar YUV420P (4), YUV422P (5), YUV444P (6) using exact integer-texel chroma clamp bounds
        float2 c_uv_raw = lerp(chroma_crop_uv.xy, chroma_crop_uv.zw, rel);
        float2 cuv = clamp(c_uv_raw, chroma_clamp_uv.xy, chroma_clamp_uv.zw);
        float y_val = use_point
            ? tex_p0.SampleLevel(samp_point, clamped_luma_uv, 0).r
            : sample_luma_lanczos2(tex_p0, clamped_luma_uv, luma_min, luma_max);
        float u_val;
        float v_val;
        if (fmt == 6u && !use_point) {
            u_val = sample_luma_lanczos2(tex_p1, cuv, chroma_clamp_uv.xy, chroma_clamp_uv.zw);
            v_val = sample_luma_lanczos2(tex_p2, cuv, chroma_clamp_uv.xy, chroma_clamp_uv.zw);
        } else if (use_point) {
            u_val = tex_p1.SampleLevel(samp_point, cuv, 0).r;
            v_val = tex_p2.SampleLevel(samp_point, cuv, 0).r;
        } else {
            u_val = tex_p1.SampleLevel(samp_linear, cuv, 0).r;
            v_val = tex_p2.SampleLevel(samp_linear, cuv, 0).r;
        }
        rgb = yuv_to_srgb(y_val, u_val, v_val);
    }

    if (flags.z != 0u) {
        float2 tile_half = 0.5 * display_size_info.zw;
        float2 tuv = clamp(rel, tile_half, max(tile_half, 1.0 - tile_half));
        float4 tile = use_point
            ? tex_tiles.SampleLevel(samp_point, tuv, 0)
            : tex_tiles.SampleLevel(samp_linear, tuv, 0);
        // Persistent tile texture stores opaque tiles over transparent [0,0,0,0] -> premul-over.
        rgb = saturate(tile.rgb + rgb * (1.0 - tile.a));
    }

    return float4(rgb, 1.0);
}

float4 ps_quad(VsOut inp) : SV_Target {
    float4 c = tex_p0.SampleLevel(samp_linear, inp.uv, 0);
    return c * win_and_opacity.z;
}

float4 ps_kawase_blur(VsOut inp) : SV_Target {
    float2 texel = texel_and_offset.xy;
    float2 d = texel * (texel_and_offset.z + 0.5);
    float2 uv_min = 0.5 * texel;
    float2 uv_max = max(uv_min, 1.0 - uv_min);
    float4 acc = float4(0.0, 0.0, 0.0, 0.0);
    acc += tex_p0.SampleLevel(samp_linear, clamp(inp.uv + float2(-d.x, -d.y), uv_min, uv_max), 0);
    acc += tex_p0.SampleLevel(samp_linear, clamp(inp.uv + float2( d.x, -d.y), uv_min, uv_max), 0);
    acc += tex_p0.SampleLevel(samp_linear, clamp(inp.uv + float2(-d.x,  d.y), uv_min, uv_max), 0);
    acc += tex_p0.SampleLevel(samp_linear, clamp(inp.uv + float2( d.x,  d.y), uv_min, uv_max), 0);
    return acc * 0.25;
}

float sd_rounded_box(float2 p, float4 rect, float r) {
    float2 half_ext = max(rect.zw * 0.5, float2(0.0, 0.0));
    float2 center = rect.xy + half_ext;
    float rad = min(r, min(half_ext.x, half_ext.y));
    float2 q = abs(p - center) - (half_ext - rad);
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - rad;
}

float4 ps_hud_backdrop_composite(VsOut inp) : SV_Target {
    float4 scene = tex_p0.SampleLevel(samp_point, inp.uv, 0);
    float2 px = inp.uv * blur_params.xy;
    float d = sd_rounded_box(px, capsule_rect, blur_params.z);
    if (blur_params.w > 0.5) {
        d = min(d, sd_rounded_box(px, popover_rect, min(blur_params.z, 12.0)));
    }
    float mask = saturate(0.5 - d) * texel_and_offset.w;
    if (mask <= 0.001) {
        return scene;
    }
    float4 blurred = tex_p1.SampleLevel(samp_linear, inp.uv, 0);
    // Subtle dark Sequoia frosted glass tint over blurred backdrop.
    float3 glass = lerp(blurred.rgb, float3(0.09, 0.10, 0.12), 0.28);
    return float4(lerp(scene.rgb, glass, mask), 1.0);
}
"#;

#[cfg(target_os = "windows")]
mod native {
    use std::ffi::{c_char, c_void};
    use std::ptr;
    use std::sync::Arc;
    use std::time::Instant;

    use meshharbor_rc_viewer_core::datachannels::{CursorMsg, LosslessTileBatch};
    use meshharbor_rc_viewer_core::decode::{
        D3d11DeviceRef, D3d11QueryRef, D3d11SurfaceLease, DecodedFrameBacking, DecodedVideoFrame,
        GpuDecodeContext, PixelLayout, RawPlaneView, validate_planes,
    };
    use meshharbor_rc_viewer_core::{
        HudRenderPacket, PresentedFrameSummary, PresenterRenderOutcome, PresenterStepOutcome,
        ScalingMode, VideoPresenter,
    };
    use parking_lot::Mutex;

    use super::{
        DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_P010, DXGI_FORMAT_R8_UNORM,
        DXGI_FORMAT_R8G8_UNORM, DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_FORMAT_R16_UNORM,
        DXGI_FORMAT_R16G16_UNORM, DXGI_SWAP_EFFECT_FLIP_DISCARD, HLSL_VIDEO_SHADER,
        SWAPCHAIN_BUFFER_COUNT, SWAPCHAIN_MAX_FRAME_LATENCY, is_device_lost_hr, present_params,
        srv_formats_for_dxgi_video, swapchain_flags,
    };
    use crate::presenter::gpu::{
        BlurCompositeUniformBlock, HudCompositePlan, LETTERBOX_BG_RGBA, MAX_OVERLAY_UPLOAD_RETRIES,
        PRESENT_DEFERRED_MS, PersistentTileState, QuadUniformBlock, VideoUniformBlock,
        YuvColorMatrix, compute_clipped_cursor_quad, compute_hud_target_rect,
        premultiply_bgra_to_rgba, shader_format_for_layout,
    };
    use crate::presenter::{CursorOverlayState, PlatformSurfaceHandles, ViewportMapping};

    type HResult = i32;
    type Bool32 = i32;
    type HModule = *mut c_void;
    type Handle = *mut c_void;

    const S_OK: HResult = 0;
    const D3D_DRIVER_TYPE_HARDWARE: i32 = 1;
    const D3D_FEATURE_LEVEL_11_0: i32 = 0xb000;
    const D3D_FEATURE_LEVEL_10_1: i32 = 0xa100;
    const D3D_FEATURE_LEVEL_10_0: i32 = 0xa000;
    const D3D11_SDK_VERSION: u32 = 7;
    const D3D11_CREATE_DEVICE_BGRA_SUPPORT: u32 = 0x20;
    const D3D11_CREATE_DEVICE_VIDEO_SUPPORT: u32 = 0x800;
    const D3D11_USAGE_DEFAULT: u32 = 0;
    const D3D11_USAGE_DYNAMIC: u32 = 2;
    const D3D11_BIND_CONSTANT_BUFFER: u32 = 0x04;
    const D3D11_BIND_SHADER_RESOURCE: u32 = 0x08;
    const D3D11_BIND_RENDER_TARGET: u32 = 0x20;
    const D3D11_CPU_ACCESS_WRITE: u32 = 0x10000;
    const D3D11_MAP_WRITE_DISCARD: u32 = 4;
    const D3D_SRV_DIMENSION_TEXTURE2D: u32 = 4;
    const D3D_SRV_DIMENSION_TEXTURE2DARRAY: u32 = 5;
    const D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST: u32 = 4;
    const D3D11_FILTER_MIN_MAG_MIP_POINT: u32 = 0;
    const D3D11_FILTER_MIN_MAG_MIP_LINEAR: u32 = 21;
    const D3D11_TEXTURE_ADDRESS_CLAMP: u32 = 3;
    const D3D11_COMPARISON_NEVER: u32 = 1;
    const D3D11_FILL_SOLID: u32 = 3;
    const D3D11_CULL_NONE: u32 = 1;
    const D3D11_BLEND_ONE: u32 = 2;
    const D3D11_BLEND_INV_SRC_ALPHA: u32 = 6;
    const D3D11_BLEND_OP_ADD: u32 = 1;
    const D3D11_COLOR_WRITE_ENABLE_ALL: u8 = 0x0F;
    const D3D11_QUERY_EVENT: u32 = 0;
    const DXGI_USAGE_RENDER_TARGET_OUTPUT: u32 = 0x20;
    const DXGI_SCALING_STRETCH: u32 = 0;
    const DXGI_ALPHA_MODE_IGNORE: u32 = 3;
    const DXGI_MWA_NO_ALT_ENTER: u32 = 2;
    const DXGI_FEATURE_PRESENT_ALLOW_TEARING: u32 = 0;
    const D3DCOMPILE_OPTIMIZATION_LEVEL3: u32 = 1 << 15;
    const WAITABLE_OBJECT_TIMEOUT_MS: u32 = 100;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const MAX_CONSECUTIVE_WAIT_TIMEOUTS: u32 = 60;
    const MAX_CONSECUTIVE_WAIT_FAILURES: u32 = 3;

    // Exact verified COM vtable slot indices (cross-checked against Windows SDK & windows-0.61.1).
    const IUNKNOWN_SLOT_QI: usize = 0;
    const IUNKNOWN_SLOT_RELEASE: usize = 2;

    const ID3D11_DEVICE_SLOT_CREATE_BUFFER: usize = 3;
    const ID3D11_DEVICE_SLOT_CREATE_TEXTURE2D: usize = 5;
    const ID3D11_DEVICE_SLOT_CREATE_SRV: usize = 7;
    const ID3D11_DEVICE_SLOT_CREATE_RTV: usize = 9;
    const ID3D11_DEVICE_SLOT_CREATE_VS: usize = 12;
    const ID3D11_DEVICE_SLOT_CREATE_PS: usize = 15;
    const ID3D11_DEVICE_SLOT_CREATE_BLEND_STATE: usize = 20;
    const ID3D11_DEVICE_SLOT_CREATE_RASTERIZER_STATE: usize = 22;
    const ID3D11_DEVICE_SLOT_CREATE_SAMPLER_STATE: usize = 23;
    const ID3D11_DEVICE_SLOT_CREATE_QUERY: usize = 24;
    const ID3D11_DEVICE_SLOT_GET_DEVICE_REMOVED_REASON: usize = 39;

    const ID3D11_CTX_SLOT_VS_SET_CB: usize = 7;
    const ID3D11_CTX_SLOT_PS_SET_SRVS: usize = 8;
    const ID3D11_CTX_SLOT_PS_SET_SHADER: usize = 9;
    const ID3D11_CTX_SLOT_PS_SET_SAMPLERS: usize = 10;
    const ID3D11_CTX_SLOT_VS_SET_SHADER: usize = 11;
    const ID3D11_CTX_SLOT_DRAW: usize = 13;
    const ID3D11_CTX_SLOT_MAP: usize = 14;
    const ID3D11_CTX_SLOT_UNMAP: usize = 15;
    const ID3D11_CTX_SLOT_PS_SET_CB: usize = 16;
    const ID3D11_CTX_SLOT_IA_SET_INPUT_LAYOUT: usize = 17;
    const ID3D11_CTX_SLOT_IA_SET_TOPOLOGY: usize = 24;
    const ID3D11_CTX_SLOT_END: usize = 28;
    const ID3D11_CTX_SLOT_OM_SET_RTVS: usize = 33;
    const ID3D11_CTX_SLOT_OM_SET_BLEND_STATE: usize = 35;
    const ID3D11_CTX_SLOT_RS_SET_STATE: usize = 43;
    const ID3D11_CTX_SLOT_RS_SET_VIEWPORTS: usize = 44;
    const ID3D11_CTX_SLOT_UPDATE_SUBRESOURCE: usize = 48;
    const ID3D11_CTX_SLOT_CLEAR_RTV: usize = 50;
    const ID3D11_CTX_SLOT_CLEAR_STATE: usize = 110;
    const ID3D11_CTX_SLOT_FLUSH: usize = 111;

    const ID3D11_MT_SLOT_SET_PROTECTED: usize = 5;
    const IDXGI_OBJECT_SLOT_GET_PARENT: usize = 6;
    const IDXGI_DEVICE_SLOT_GET_ADAPTER: usize = 7;
    const IDXGI_FACTORY_SLOT_MAKE_WINDOW_ASSOC: usize = 8;
    const IDXGI_FACTORY2_SLOT_CREATE_SWAPCHAIN_FOR_HWND: usize = 15;
    const IDXGI_FACTORY5_SLOT_CHECK_FEATURE_SUPPORT: usize = 28;
    const IDXGI_SWAPCHAIN_SLOT_PRESENT: usize = 8;
    const IDXGI_SWAPCHAIN_SLOT_GET_BUFFER: usize = 9;
    const IDXGI_SWAPCHAIN_SLOT_GET_FULLSCREEN_STATE: usize = 11;
    const IDXGI_SWAPCHAIN_SLOT_RESIZE_BUFFERS: usize = 13;
    const IDXGI_SWAPCHAIN2_SLOT_SET_MAX_FRAME_LATENCY: usize = 31;
    const IDXGI_SWAPCHAIN2_SLOT_GET_WAITABLE_OBJECT: usize = 33;
    const ID3D_BLOB_SLOT_GET_BUFFER_PTR: usize = 3;
    const ID3D_BLOB_SLOT_GET_BUFFER_SIZE: usize = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const IID_ID3D11_TEXTURE2D: Guid = Guid {
        data1: 0x6f15_aaf2,
        data2: 0xd208,
        data3: 0x4e89,
        data4: [0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c],
    };
    const IID_ID3D11_MULTITHREAD: Guid = Guid {
        data1: 0x9b7e_4e00,
        data2: 0x342c,
        data3: 0x4106,
        data4: [0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0],
    };
    const IID_IDXGI_DEVICE: Guid = Guid {
        data1: 0x54ec_77fa,
        data2: 0x1377,
        data3: 0x44e6,
        data4: [0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c],
    };
    const IID_IDXGI_FACTORY2: Guid = Guid {
        data1: 0x50c8_3a1c,
        data2: 0xe072,
        data3: 0x4c48,
        data4: [0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0],
    };
    const IID_IDXGI_FACTORY5: Guid = Guid {
        data1: 0x7632_e1f5,
        data2: 0xee65,
        data3: 0x4dca,
        data4: [0x87, 0xfd, 0x84, 0xcd, 0x75, 0xf8, 0x83, 0x8d],
    };
    const IID_IDXGI_SWAPCHAIN2: Guid = Guid {
        data1: 0xa8be_2ac4,
        data2: 0x199f,
        data3: 0x4946,
        data4: [0xb3, 0x31, 0x79, 0x59, 0x9f, 0xb9, 0x8d, 0xe7],
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct DxgiSampleDesc {
        count: u32,
        quality: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct DxgiSwapChainDesc1 {
        width: u32,
        height: u32,
        format: u32,
        stereo: Bool32,
        sample_desc: DxgiSampleDesc,
        buffer_usage: u32,
        buffer_count: u32,
        scaling: u32,
        swap_effect: u32,
        alpha_mode: u32,
        flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11Texture2DDesc {
        width: u32,
        height: u32,
        mip_levels: u32,
        array_size: u32,
        format: u32,
        sample_desc: DxgiSampleDesc,
        usage: u32,
        bind_flags: u32,
        cpu_access_flags: u32,
        misc_flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11SrvDesc {
        format: u32,
        view_dimension: u32,
        u0: u32,
        u1: u32,
        u2: u32,
        u32_pad: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11BufferDesc {
        byte_width: u32,
        usage: u32,
        bind_flags: u32,
        cpu_access_flags: u32,
        misc_flags: u32,
        structure_byte_stride: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11SubresourceData {
        sys_mem: *const c_void,
        sys_mem_pitch: u32,
        sys_mem_slice_pitch: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11MappedSubresource {
        data: *mut c_void,
        row_pitch: u32,
        depth_pitch: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11Box {
        left: u32,
        top: u32,
        front: u32,
        right: u32,
        bottom: u32,
        back: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11Viewport {
        top_left_x: f32,
        top_left_y: f32,
        width: f32,
        height: f32,
        min_depth: f32,
        max_depth: f32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11SamplerDesc {
        filter: u32,
        address_u: u32,
        address_v: u32,
        address_w: u32,
        mip_lod_bias: f32,
        max_anisotropy: u32,
        comparison_func: u32,
        border_color: [f32; 4],
        min_lod: f32,
        max_lod: f32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11RasterizerDesc {
        fill_mode: u32,
        cull_mode: u32,
        front_counter_clockwise: Bool32,
        depth_bias: i32,
        depth_bias_clamp: f32,
        slope_scaled_depth_bias: f32,
        depth_clip_enable: Bool32,
        scissor_enable: Bool32,
        multisample_enable: Bool32,
        antialiased_line_enable: Bool32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11RtBlendDesc {
        blend_enable: Bool32,
        src_blend: u32,
        dest_blend: u32,
        blend_op: u32,
        src_blend_alpha: u32,
        dest_blend_alpha: u32,
        blend_op_alpha: u32,
        render_target_write_mask: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11BlendDesc {
        alpha_to_coverage_enable: Bool32,
        independent_blend_enable: Bool32,
        render_target: [D3d11RtBlendDesc; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct D3d11QueryDesc {
        query: u32,
        misc_flags: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryA(name: *const c_char) -> HModule;
        fn GetProcAddress(module: HModule, name: *const c_char) -> *const c_void;
        fn WaitForSingleObjectEx(handle: Handle, ms: u32, alertable: Bool32) -> u32;
        fn CloseHandle(handle: Handle) -> Bool32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindow(hwnd: Handle) -> Bool32;
    }

    type FnD3D11CreateDevice = unsafe extern "system" fn(
        *mut c_void,
        i32,
        HModule,
        u32,
        *const i32,
        u32,
        u32,
        *mut *mut c_void,
        *mut i32,
        *mut *mut c_void,
    ) -> HResult;

    type FnD3DCompile = unsafe extern "system" fn(
        *const c_void,
        usize,
        *const c_char,
        *const c_void,
        *const c_void,
        *const c_char,
        *const c_char,
        u32,
        u32,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> HResult;

    /// Process-lifetime pinned `d3d11.dll` & `d3dcompiler_47.dll` function table.
    ///
    /// CRITICAL (P0-01): Never calls `FreeLibrary`, guaranteeing `d3d11.dll` stays loaded across
    /// EVERY COM destructor (`WinD3d11Presenter` fields AND exported `D3d11DeviceRef` /
    /// `D3d11SurfaceLease` references retained by decoder threads that may outlive the presenter)!
    #[derive(Clone, Copy)]
    struct PinnedD3d11Entrypoints {
        d3d11_create_device: FnD3D11CreateDevice,
        d3d_compile: FnD3DCompile,
    }

    static PINNED_D3D11_DLLS: std::sync::OnceLock<Result<PinnedD3d11Entrypoints, String>> =
        std::sync::OnceLock::new();

    fn load_pinned_d3d11_entrypoints() -> Result<PinnedD3d11Entrypoints, String> {
        PINNED_D3D11_DLLS
            .get_or_init(|| unsafe {
                let d3d11 = LoadLibraryA(c"d3d11.dll".as_ptr());
                if d3d11.is_null() {
                    return Err("LoadLibraryA(\"d3d11.dll\") failed".to_string());
                }
                let compiler = LoadLibraryA(c"d3dcompiler_47.dll".as_ptr());
                if compiler.is_null() {
                    return Err("LoadLibraryA(\"d3dcompiler_47.dll\") failed".to_string());
                }
                let p_create = GetProcAddress(d3d11, c"D3D11CreateDevice".as_ptr());
                if p_create.is_null() {
                    return Err("GetProcAddress(\"D3D11CreateDevice\") failed".to_string());
                }
                let p_compile = GetProcAddress(compiler, c"D3DCompile".as_ptr());
                if p_compile.is_null() {
                    return Err("GetProcAddress(\"D3DCompile\") failed".to_string());
                }
                Ok(PinnedD3d11Entrypoints {
                    d3d11_create_device: std::mem::transmute_copy(&p_create),
                    d3d_compile: std::mem::transmute_copy(&p_compile),
                })
            })
            .clone()
    }

    struct WinHandle(Handle);
    impl Drop for WinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct ComPtr(*mut c_void);
    impl ComPtr {
        unsafe fn from_raw(p: *mut c_void) -> Option<Self> {
            if p.is_null() { None } else { Some(Self(p)) }
        }
        #[inline]
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
        unsafe fn query_interface(&self, iid: &Guid) -> Result<Self, HResult> {
            type FnQi = unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult;
            let vtbl = unsafe { *(self.0 as *const *const usize) };
            let f: FnQi = unsafe { std::mem::transmute(*vtbl.add(IUNKNOWN_SLOT_QI)) };
            let mut out: *mut c_void = ptr::null_mut();
            let hr = unsafe { f(self.0, iid, &mut out) };
            if hr >= 0 && !out.is_null() {
                Ok(Self(out))
            } else {
                Err(hr)
            }
        }
    }
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                type FnRel = unsafe extern "system" fn(*mut c_void) -> u32;
                unsafe {
                    let vtbl = *(self.0 as *const *const usize);
                    let f: FnRel = std::mem::transmute(*vtbl.add(IUNKNOWN_SLOT_RELEASE));
                    let _ = f(self.0);
                }
                self.0 = ptr::null_mut();
            }
        }
    }

    unsafe fn vtbl_fn<T>(obj: *mut c_void, slot: usize) -> T {
        let vtbl = unsafe { *(obj as *const *const usize) };
        unsafe { std::mem::transmute_copy(&*vtbl.add(slot)) }
    }

    unsafe fn create_buffer(
        device: *mut c_void,
        byte_width: u32,
        bind_flags: u32,
    ) -> Result<ComPtr, String> {
        type FnCreateBuf = unsafe extern "system" fn(
            *mut c_void,
            *const D3d11BufferDesc,
            *const D3d11SubresourceData,
            *mut *mut c_void,
        ) -> HResult;
        let desc = D3d11BufferDesc {
            byte_width,
            usage: D3D11_USAGE_DYNAMIC,
            bind_flags,
            cpu_access_flags: D3D11_CPU_ACCESS_WRITE,
            misc_flags: 0,
            structure_byte_stride: 0,
        };
        let f: FnCreateBuf = unsafe { vtbl_fn(device, ID3D11_DEVICE_SLOT_CREATE_BUFFER) };
        let mut raw = ptr::null_mut();
        let hr = unsafe { f(device, &desc, ptr::null(), &mut raw) };
        unsafe { ComPtr::from_raw(raw) }
            .filter(|_| hr >= 0)
            .ok_or_else(|| format!("CreateBuffer({byte_width}) failed: 0x{:08x}", hr as u32))
    }

    unsafe fn create_texture2d(
        device: *mut c_void,
        desc: &D3d11Texture2DDesc,
        init: Option<&D3d11SubresourceData>,
    ) -> Result<ComPtr, String> {
        type FnCreateTex = unsafe extern "system" fn(
            *mut c_void,
            *const D3d11Texture2DDesc,
            *const D3d11SubresourceData,
            *mut *mut c_void,
        ) -> HResult;
        let f: FnCreateTex = unsafe { vtbl_fn(device, ID3D11_DEVICE_SLOT_CREATE_TEXTURE2D) };
        let mut raw = ptr::null_mut();
        let hr = unsafe {
            f(
                device,
                desc,
                init.map_or(ptr::null(), |p| p as *const _),
                &mut raw,
            )
        };
        unsafe { ComPtr::from_raw(raw) }
            .filter(|_| hr >= 0)
            .ok_or_else(|| {
                format!(
                    "CreateTexture2D({}x{}, fmt={}) failed: 0x{:08x}",
                    desc.width, desc.height, desc.format, hr as u32
                )
            })
    }

    unsafe fn create_srv(
        device: *mut c_void,
        res: *mut c_void,
        desc: Option<&D3d11SrvDesc>,
    ) -> Result<ComPtr, String> {
        type FnCreateSrv = unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const D3d11SrvDesc,
            *mut *mut c_void,
        ) -> HResult;
        let f: FnCreateSrv = unsafe { vtbl_fn(device, ID3D11_DEVICE_SLOT_CREATE_SRV) };
        let mut raw = ptr::null_mut();
        let hr = unsafe {
            f(
                device,
                res,
                desc.map_or(ptr::null(), |d| d as *const _),
                &mut raw,
            )
        };
        unsafe { ComPtr::from_raw(raw) }
            .filter(|_| hr >= 0)
            .ok_or_else(|| format!("CreateShaderResourceView failed: 0x{:08x}", hr as u32))
    }

    unsafe fn create_rtv(device: *mut c_void, res: *mut c_void) -> Result<ComPtr, String> {
        type FnCreateRtv = unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const c_void,
            *mut *mut c_void,
        ) -> HResult;
        let f: FnCreateRtv = unsafe { vtbl_fn(device, ID3D11_DEVICE_SLOT_CREATE_RTV) };
        let mut raw = ptr::null_mut();
        let hr = unsafe { f(device, res, ptr::null(), &mut raw) };
        unsafe { ComPtr::from_raw(raw) }
            .filter(|_| hr >= 0)
            .ok_or_else(|| format!("CreateRenderTargetView failed: 0x{:08x}", hr as u32))
    }

    unsafe fn create_event_query(device: *mut c_void) -> Result<D3d11QueryRef, HResult> {
        type FnCreateQ = unsafe extern "system" fn(
            *mut c_void,
            *const D3d11QueryDesc,
            *mut *mut c_void,
        ) -> HResult;
        let f: FnCreateQ = unsafe { vtbl_fn(device, ID3D11_DEVICE_SLOT_CREATE_QUERY) };
        let desc = D3d11QueryDesc {
            query: D3D11_QUERY_EVENT,
            misc_flags: 0,
        };
        let mut raw = ptr::null_mut();
        let hr = unsafe { f(device, &desc, &mut raw) };
        unsafe { D3d11QueryRef::from_owned_raw(raw) }
            .filter(|_| hr >= 0)
            .ok_or(hr)
    }

    unsafe fn get_device_removed_reason(device: *mut c_void) -> HResult {
        type FnReason = unsafe extern "system" fn(*mut c_void) -> HResult;
        let f: FnReason = unsafe { vtbl_fn(device, ID3D11_DEVICE_SLOT_GET_DEVICE_REMOVED_REASON) };
        unsafe { f(device) }
    }

    unsafe fn compile_shader(
        d3d_compile: FnD3DCompile,
        entry: &std::ffi::CStr,
        target: &std::ffi::CStr,
    ) -> Result<Vec<u8>, String> {
        let mut blob_raw = ptr::null_mut();
        let mut err_raw = ptr::null_mut();
        let hr = unsafe {
            d3d_compile(
                HLSL_VIDEO_SHADER.as_ptr() as *const c_void,
                HLSL_VIDEO_SHADER.len(),
                c"mh_video.hlsl".as_ptr(),
                ptr::null(),
                ptr::null(),
                entry.as_ptr(),
                target.as_ptr(),
                D3DCOMPILE_OPTIMIZATION_LEVEL3,
                0,
                &mut blob_raw,
                &mut err_raw,
            )
        };
        let err_blob = unsafe { ComPtr::from_raw(err_raw) };
        let blob = unsafe { ComPtr::from_raw(blob_raw) };
        if hr < 0 || blob.is_none() {
            let detail = err_blob
                .as_ref()
                .map(|b| unsafe {
                    type FnPtr = unsafe extern "system" fn(*mut c_void) -> *const u8;
                    type FnLen = unsafe extern "system" fn(*mut c_void) -> usize;
                    let fp: FnPtr = vtbl_fn(b.as_ptr(), ID3D_BLOB_SLOT_GET_BUFFER_PTR);
                    let fl: FnLen = vtbl_fn(b.as_ptr(), ID3D_BLOB_SLOT_GET_BUFFER_SIZE);
                    let ptr = fp(b.as_ptr());
                    let len = fl(b.as_ptr());
                    if ptr.is_null() || len == 0 {
                        String::new()
                    } else {
                        String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
                    }
                })
                .unwrap_or_default();
            return Err(format!(
                "D3DCompile({entry:?}, {target:?}) failed (0x{:08x}): {detail}",
                hr as u32
            ));
        }
        let b = blob.unwrap();
        let bytes = unsafe {
            type FnPtr = unsafe extern "system" fn(*mut c_void) -> *const u8;
            type FnLen = unsafe extern "system" fn(*mut c_void) -> usize;
            let fp: FnPtr = vtbl_fn(b.as_ptr(), ID3D_BLOB_SLOT_GET_BUFFER_PTR);
            let fl: FnLen = vtbl_fn(b.as_ptr(), ID3D_BLOB_SLOT_GET_BUFFER_SIZE);
            let p = fp(b.as_ptr());
            let len = fl(b.as_ptr());
            std::slice::from_raw_parts(p, len).to_vec()
        };
        Ok(bytes)
    }

    unsafe fn upload_cbuffer<T: Copy>(ctx: *mut c_void, buf: *mut c_void, value: &T) -> Result<(), HResult> {
        type FnMap = unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            u32,
            u32,
            u32,
            *mut D3d11MappedSubresource,
        ) -> HResult;
        type FnUnmap = unsafe extern "system" fn(*mut c_void, *mut c_void, u32);
        let f_map: FnMap = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_MAP) };
        let f_unmap: FnUnmap = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_UNMAP) };
        let mut mapped = D3d11MappedSubresource {
            data: ptr::null_mut(),
            row_pitch: 0,
            depth_pitch: 0,
        };
        let hr = unsafe { f_map(ctx, buf, 0, D3D11_MAP_WRITE_DISCARD, 0, &mut mapped) };
        if hr < 0 || mapped.data.is_null() {
            return Err(if hr < 0 { hr } else { -1 });
        }
        unsafe {
            ptr::copy_nonoverlapping(
                (value as *const T) as *const u8,
                mapped.data as *mut u8,
                std::mem::size_of::<T>(),
            );
            f_unmap(ctx, buf, 0);
        }
        Ok(())
    }

    unsafe fn upload_dynamic_plane(
        ctx: *mut c_void,
        tex: *mut c_void,
        src: &[u8],
        src_stride: usize,
        row_bytes: usize,
        rows: usize,
    ) -> Result<(), String> {
        type FnMap = unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            u32,
            u32,
            u32,
            *mut D3d11MappedSubresource,
        ) -> HResult;
        type FnUnmap = unsafe extern "system" fn(*mut c_void, *mut c_void, u32);
        let f_map: FnMap = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_MAP) };
        let f_unmap: FnUnmap = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_UNMAP) };
        let mut mapped = D3d11MappedSubresource {
            data: ptr::null_mut(),
            row_pitch: 0,
            depth_pitch: 0,
        };
        let hr = unsafe { f_map(ctx, tex, 0, D3D11_MAP_WRITE_DISCARD, 0, &mut mapped) };
        if hr < 0 || mapped.data.is_null() {
            return Err(format!("ID3D11DeviceContext::Map failed: 0x{:08x}", hr as u32));
        }
        let dst_pitch = mapped.row_pitch as usize;
        let copy_w = row_bytes.min(dst_pitch);
        for r in 0..rows {
            let src_off = r * src_stride;
            if src_off + copy_w > src.len() {
                break;
            }
            unsafe {
                ptr::copy_nonoverlapping(
                    src.as_ptr().add(src_off),
                    (mapped.data as *mut u8).add(r * dst_pitch),
                    copy_w,
                );
            }
        }
        unsafe { f_unmap(ctx, tex, 0) };
        Ok(())
    }

    struct DynamicTex {
        tex: ComPtr,
        srv: ComPtr,
        width: u32,
        height: u32,
        format: u32,
    }

    struct OffscreenRt {
        _tex: ComPtr,
        srv: ComPtr,
        rtv: ComPtr,
        width: u32,
        height: u32,
    }

    struct StagedZeroCopy {
        lease: D3d11SurfaceLease,
        srv_y: ComPtr,
        srv_uv: ComPtr,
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
        zero_copy: bool,
    }

    struct D3d11CoreState {
        device_ref: D3d11DeviceRef,
        ctx: ComPtr,
        swapchain1: ComPtr,
        swapchain2: ComPtr,
        waitable_obj: WinHandle,
        backbuffer_rtv: Option<ComPtr>,
        allow_tearing: bool,
        sc_flags: u32,
        vs_fullscreen: ComPtr,
        vs_quad: ComPtr,
        ps_video: ComPtr,
        ps_quad: ComPtr,
        ps_kawase: ComPtr,
        ps_hud_composite: ComPtr,
        video_cb: ComPtr,
        quad_cb: ComPtr,
        blur_cb: ComPtr,
        samp_point: ComPtr,
        samp_linear: ComPtr,
        rasterizer: ComPtr,
        blend_premul: ComPtr,
        dummy_srv: ComPtr,
        _dummy_tex: ComPtr,
    }

    /// Windows zero-copy D3D11 + DXGI flip-model presenter implementing [`VideoPresenter`].
    ///
    /// Note on field drop order: all textures, SRVs, RTVs, and leases appear BEFORE `core`
    /// so every child COM resource drops before the swapchain/context/device, and `d3d11.dll`
    /// stays permanently pinned for the process lifetime via `PINNED_D3D11_DLLS`.
    pub struct WinD3d11Presenter {
        hwnd: isize,
        physical_w: u32,
        physical_h: u32,
        scale_factor: f64,
        scaling_mode: ScalingMode,
        d3d11_create_device: FnD3D11CreateDevice,
        d3d_compile: FnD3DCompile,
        copy_lock: Arc<Mutex<()>>,
        device_gen: u64,
        stream_gen: u64,
        /// Double-buffered CPU upload plane banks: incoming frames upload into `1 - cpu_plane_bank`
        /// and flip only after ALL planes succeed, keeping the previous displayed frame intact on error.
        cpu_plane_banks: [[Option<DynamicTex>; 3]; 2],
        cpu_plane_bank: usize,
        staged_zero_copy: Option<StagedZeroCopy>,
        staged_meta: Option<StagedFrameMeta>,
        tile_tex: Option<(ComPtr, ComPtr, ComPtr, u32, u32)>, // (tex, srv, rtv, w, h)
        tile_state: PersistentTileState,
        cursor_state: CursorOverlayState,
        cursor_tex: Option<DynamicTex>,
        cursor_dirty: bool,
        hud_tex: Option<DynamicTex>,
        hud_revision: Option<u64>,
        /// Lazily allocated ONLY when `hud.should_blur() == true` (zero overhead Direct Flip otherwise).
        scene_rt: Option<OffscreenRt>,
        blur_rt_a: Option<OffscreenRt>,
        blur_rt_b: Option<OffscreenRt>,
        /// Wrapped in `Option` and placed AFTER all resource fields so device-loss recovery and
        /// `Drop` release every texture/view before flushing/dropping the swapchain & device!
        core: Option<D3d11CoreState>,
        frames_presented: u64,
        zero_copy_frames: u64,
        staged_unpresented: bool,
        staged_zero_copy_pending: bool,
        last_yuvj_normalized: bool,
        pending_device_lost: bool,
        pending_resize: Option<(u32, u32)>,
        wait_timeouts: u64,
        consecutive_wait_timeouts: u32,
        consecutive_wait_failures: u32,
        consecutive_overlay_failures: u32,
    }

    impl WinD3d11Presenter {
        /// Construct a D3D11 + DXGI flip-model presenter bound to `handles.hwnd`.
        ///
        /// # Safety
        /// `handles.hwnd` MUST refer to a valid Win32 window belonging to this process whose
        /// lifetime outlives the returned [`WinD3d11Presenter`]. Runtime `IsWindow` validation
        /// is also performed before creating any DXGI swapchain.
        pub unsafe fn new(handles: PlatformSurfaceHandles) -> Result<Self, String> {
            if handles.hwnd == 0 || unsafe { IsWindow(handles.hwnd as Handle) } == 0 {
                return Err(
                    "WinD3d11Presenter requires a valid live HWND (IsWindow failed)".to_string(),
                );
            }
            let entry = load_pinned_d3d11_entrypoints()?;
            let d3d11_create_device = entry.d3d11_create_device;
            let d3d_compile = entry.d3d_compile;

            let w = handles.physical_w.max(1);
            let h = handles.physical_h.max(1);
            let core = Self::build_core(d3d11_create_device, d3d_compile, handles.hwnd, w, h)?;

            Ok(Self {
                hwnd: handles.hwnd,
                physical_w: w,
                physical_h: h,
                scale_factor: if handles.scale_factor.is_finite() && handles.scale_factor > 0.0 {
                    handles.scale_factor
                } else {
                    1.0
                },
                scaling_mode: ScalingMode::Fit,
                d3d11_create_device,
                d3d_compile,
                copy_lock: Arc::new(Mutex::new(())),
                device_gen: 1,
                stream_gen: 0,
                cpu_plane_banks: [[None, None, None], [None, None, None]],
                cpu_plane_bank: 0,
                staged_zero_copy: None,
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
                core: Some(core),
                frames_presented: 0,
                zero_copy_frames: 0,
                staged_unpresented: false,
                staged_zero_copy_pending: false,
                last_yuvj_normalized: false,
                pending_device_lost: false,
                pending_resize: None,
                wait_timeouts: 0,
                consecutive_wait_timeouts: 0,
                consecutive_wait_failures: 0,
                consecutive_overlay_failures: 0,
            })
        }

        fn build_core(
            create_device_fn: FnD3D11CreateDevice,
            d3d_compile: FnD3DCompile,
            hwnd: isize,
            width: u32,
            height: u32,
        ) -> Result<D3d11CoreState, String> {
            let feature_levels = [
                D3D_FEATURE_LEVEL_11_0,
                D3D_FEATURE_LEVEL_10_1,
                D3D_FEATURE_LEVEL_10_0,
            ];
            let mut dev_raw = ptr::null_mut();
            let mut ctx_raw = ptr::null_mut();
            let mut chosen_fl = 0i32;

            // Prefer VIDEO_SUPPORT | BGRA_SUPPORT so MF D3D11VA can share this exact ID3D11Device.
            let mut hr = unsafe {
                create_device_fn(
                    ptr::null_mut(),
                    D3D_DRIVER_TYPE_HARDWARE,
                    ptr::null_mut(),
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    feature_levels.as_ptr(),
                    feature_levels.len() as u32,
                    D3D11_SDK_VERSION,
                    &mut dev_raw,
                    &mut chosen_fl,
                    &mut ctx_raw,
                )
            };
            if hr < 0 || dev_raw.is_null() {
                dev_raw = ptr::null_mut();
                ctx_raw = ptr::null_mut();
                hr = unsafe {
                    create_device_fn(
                        ptr::null_mut(),
                        D3D_DRIVER_TYPE_HARDWARE,
                        ptr::null_mut(),
                        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        feature_levels.as_ptr(),
                        feature_levels.len() as u32,
                        D3D11_SDK_VERSION,
                        &mut dev_raw,
                        &mut chosen_fl,
                        &mut ctx_raw,
                    )
                };
            }
            if hr < 0 || dev_raw.is_null() || ctx_raw.is_null() {
                return Err(format!("D3D11CreateDevice failed: HRESULT 0x{:08x}", hr as u32));
            }
            let device_ref = unsafe { D3d11DeviceRef::from_owned_raw(dev_raw) }
                .ok_or_else(|| "D3D11CreateDevice returned null device".to_string())?;
            let ctx = unsafe { ComPtr::from_raw(ctx_raw) }
                .ok_or_else(|| "D3D11CreateDevice returned null context".to_string())?;

            // Enable ID3D11Multithread protection on the shared device/context.
            if let Ok(mt) = unsafe { ctx.query_interface(&IID_ID3D11_MULTITHREAD) } {
                type FnSetMt = unsafe extern "system" fn(*mut c_void, Bool32) -> Bool32;
                let f: FnSetMt = unsafe { vtbl_fn(mt.as_ptr(), ID3D11_MT_SLOT_SET_PROTECTED) };
                unsafe {
                    let _ = f(mt.as_ptr(), 1);
                }
            }

            // Retrieve IDXGIFactory2 from IDXGIDevice -> IDXGIAdapter -> GetParent.
            let dxgi_dev = {
                type FnQi = unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult;
                let f: FnQi = unsafe { vtbl_fn(device_ref.raw_ptr(), IUNKNOWN_SLOT_QI) };
                let mut out = ptr::null_mut();
                let qhr = unsafe { f(device_ref.raw_ptr(), &IID_IDXGI_DEVICE, &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| qhr >= 0)
                    .ok_or_else(|| format!("QI IDXGIDevice failed: 0x{:08x}", qhr as u32))?
            };
            let adapter = {
                type FnGetAdapter = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult;
                let f: FnGetAdapter =
                    unsafe { vtbl_fn(dxgi_dev.as_ptr(), IDXGI_DEVICE_SLOT_GET_ADAPTER) };
                let mut out = ptr::null_mut();
                let ahr = unsafe { f(dxgi_dev.as_ptr(), &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| ahr >= 0)
                    .ok_or_else(|| format!("IDXGIDevice::GetAdapter failed: 0x{:08x}", ahr as u32))?
            };
            let factory2 = {
                type FnGetParent = unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult;
                let f: FnGetParent =
                    unsafe { vtbl_fn(adapter.as_ptr(), IDXGI_OBJECT_SLOT_GET_PARENT) };
                let mut out = ptr::null_mut();
                let phr = unsafe { f(adapter.as_ptr(), &IID_IDXGI_FACTORY2, &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| phr >= 0)
                    .ok_or_else(|| format!("IDXGIAdapter::GetParent(Factory2) failed: 0x{:08x}", phr as u32))?
            };

            // Probe DXGI_FEATURE_PRESENT_ALLOW_TEARING on IDXGIFactory5.
            let mut allow_tearing = false;
            if let Ok(factory5) = unsafe { factory2.query_interface(&IID_IDXGI_FACTORY5) } {
                type FnCheckFeature = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> HResult;
                let f: FnCheckFeature =
                    unsafe { vtbl_fn(factory5.as_ptr(), IDXGI_FACTORY5_SLOT_CHECK_FEATURE_SUPPORT) };
                let mut supported: Bool32 = 0;
                let fhr = unsafe {
                    f(
                        factory5.as_ptr(),
                        DXGI_FEATURE_PRESENT_ALLOW_TEARING,
                        (&raw mut supported) as *mut c_void,
                        std::mem::size_of::<Bool32>() as u32,
                    )
                };
                if fhr >= 0 && supported != 0 {
                    allow_tearing = true;
                }
            }

            let sc_flags = swapchain_flags(allow_tearing);
            let sc_desc = DxgiSwapChainDesc1 {
                width,
                height,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                stereo: 0,
                sample_desc: DxgiSampleDesc {
                    count: 1,
                    quality: 0,
                },
                buffer_usage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                buffer_count: SWAPCHAIN_BUFFER_COUNT,
                scaling: DXGI_SCALING_STRETCH,
                swap_effect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                alpha_mode: DXGI_ALPHA_MODE_IGNORE,
                flags: sc_flags,
            };

            let swapchain1 = {
                type FnCreateSc = unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    isize,
                    *const DxgiSwapChainDesc1,
                    *const c_void,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> HResult;
                let f: FnCreateSc = unsafe {
                    vtbl_fn(
                        factory2.as_ptr(),
                        IDXGI_FACTORY2_SLOT_CREATE_SWAPCHAIN_FOR_HWND,
                    )
                };
                let mut out = ptr::null_mut();
                let shr = unsafe {
                    f(
                        factory2.as_ptr(),
                        device_ref.raw_ptr(),
                        hwnd,
                        &sc_desc,
                        ptr::null(),
                        ptr::null_mut(),
                        &mut out,
                    )
                };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| shr >= 0)
                    .ok_or_else(|| format!("CreateSwapChainForHwnd failed: 0x{:08x}", shr as u32))?
            };

            // Disable DXGI automatic Alt+Enter fullscreen takeover (remote desktop handles Alt+Enter).
            {
                type FnMwa = unsafe extern "system" fn(*mut c_void, isize, u32) -> HResult;
                let f: FnMwa =
                    unsafe { vtbl_fn(factory2.as_ptr(), IDXGI_FACTORY_SLOT_MAKE_WINDOW_ASSOC) };
                unsafe {
                    let _ = f(factory2.as_ptr(), hwnd, DXGI_MWA_NO_ALT_ENTER);
                }
            }

            // CRITICAL: SetMaximumFrameLatency(2) (NEVER 1!) + obtain waitable frame latency object.
            let swapchain2 = unsafe { swapchain1.query_interface(&IID_IDXGI_SWAPCHAIN2) }
                .map_err(|e| format!("QI IDXGISwapChain2 failed: 0x{:08x}", e as u32))?;
            {
                type FnSetLat = unsafe extern "system" fn(*mut c_void, u32) -> HResult;
                let f: FnSetLat = unsafe {
                    vtbl_fn(
                        swapchain2.as_ptr(),
                        IDXGI_SWAPCHAIN2_SLOT_SET_MAX_FRAME_LATENCY,
                    )
                };
                let lhr = unsafe { f(swapchain2.as_ptr(), SWAPCHAIN_MAX_FRAME_LATENCY) };
                if lhr < 0 {
                    return Err(format!("SetMaximumFrameLatency(2) failed: 0x{:08x}", lhr as u32));
                }
            }
            let waitable_obj = {
                type FnGetWait = unsafe extern "system" fn(*mut c_void) -> Handle;
                let f: FnGetWait = unsafe {
                    vtbl_fn(
                        swapchain2.as_ptr(),
                        IDXGI_SWAPCHAIN2_SLOT_GET_WAITABLE_OBJECT,
                    )
                };
                let h = unsafe { f(swapchain2.as_ptr()) };
                if h.is_null() {
                    return Err("GetFrameLatencyWaitableObject returned null".to_string());
                }
                WinHandle(h)
            };

            let backbuffer_rtv = Self::create_backbuffer_rtv(device_ref.raw_ptr(), swapchain1.as_ptr())?;

            // Compile & create vertex/pixel shaders (SM 4.0 works on FL 10_0..11_1).
            let dev = device_ref.raw_ptr();
            let vs_fs_bc = unsafe { compile_shader(d3d_compile, c"vs_fullscreen", c"vs_4_0")? };
            let vs_q_bc = unsafe { compile_shader(d3d_compile, c"vs_quad", c"vs_4_0")? };
            let ps_v_bc = unsafe { compile_shader(d3d_compile, c"ps_video", c"ps_4_0")? };
            let ps_q_bc = unsafe { compile_shader(d3d_compile, c"ps_quad", c"ps_4_0")? };
            let ps_k_bc = unsafe { compile_shader(d3d_compile, c"ps_kawase_blur", c"ps_4_0")? };
            let ps_hc_bc = unsafe {
                compile_shader(d3d_compile, c"ps_hud_backdrop_composite", c"ps_4_0")?
            };

            let create_vs = |bc: &[u8]| -> Result<ComPtr, String> {
                type FnVs = unsafe extern "system" fn(
                    *mut c_void,
                    *const c_void,
                    usize,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> HResult;
                let f: FnVs = unsafe { vtbl_fn(dev, ID3D11_DEVICE_SLOT_CREATE_VS) };
                let mut out = ptr::null_mut();
                let shr = unsafe { f(dev, bc.as_ptr() as *const c_void, bc.len(), ptr::null_mut(), &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| shr >= 0)
                    .ok_or_else(|| format!("CreateVertexShader failed: 0x{:08x}", shr as u32))
            };
            let create_ps = |bc: &[u8]| -> Result<ComPtr, String> {
                type FnPs = unsafe extern "system" fn(
                    *mut c_void,
                    *const c_void,
                    usize,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> HResult;
                let f: FnPs = unsafe { vtbl_fn(dev, ID3D11_DEVICE_SLOT_CREATE_PS) };
                let mut out = ptr::null_mut();
                let shr = unsafe { f(dev, bc.as_ptr() as *const c_void, bc.len(), ptr::null_mut(), &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| shr >= 0)
                    .ok_or_else(|| format!("CreatePixelShader failed: 0x{:08x}", shr as u32))
            };

            let vs_fullscreen = create_vs(&vs_fs_bc)?;
            let vs_quad = create_vs(&vs_q_bc)?;
            let ps_video = create_ps(&ps_v_bc)?;
            let ps_quad = create_ps(&ps_q_bc)?;
            let ps_kawase = create_ps(&ps_k_bc)?;
            let ps_hud_composite = create_ps(&ps_hc_bc)?;

            let video_cb = unsafe {
                create_buffer(
                    dev,
                    std::mem::size_of::<VideoUniformBlock>() as u32,
                    D3D11_BIND_CONSTANT_BUFFER,
                )?
            };
            let quad_cb = unsafe {
                create_buffer(
                    dev,
                    std::mem::size_of::<QuadUniformBlock>() as u32,
                    D3D11_BIND_CONSTANT_BUFFER,
                )?
            };
            let blur_cb = unsafe {
                create_buffer(
                    dev,
                    std::mem::size_of::<BlurCompositeUniformBlock>() as u32,
                    D3D11_BIND_CONSTANT_BUFFER,
                )?
            };

            let make_sampler = |filter: u32| -> Result<ComPtr, String> {
                type FnSamp = unsafe extern "system" fn(
                    *mut c_void,
                    *const D3d11SamplerDesc,
                    *mut *mut c_void,
                ) -> HResult;
                let desc = D3d11SamplerDesc {
                    filter,
                    address_u: D3D11_TEXTURE_ADDRESS_CLAMP,
                    address_v: D3D11_TEXTURE_ADDRESS_CLAMP,
                    address_w: D3D11_TEXTURE_ADDRESS_CLAMP,
                    mip_lod_bias: 0.0,
                    max_anisotropy: 1,
                    comparison_func: D3D11_COMPARISON_NEVER,
                    border_color: [0.0; 4],
                    min_lod: 0.0,
                    max_lod: f32::MAX,
                };
                let f: FnSamp = unsafe { vtbl_fn(dev, ID3D11_DEVICE_SLOT_CREATE_SAMPLER_STATE) };
                let mut out = ptr::null_mut();
                let shr = unsafe { f(dev, &desc, &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| shr >= 0)
                    .ok_or_else(|| format!("CreateSamplerState failed: 0x{:08x}", shr as u32))
            };
            let samp_point = make_sampler(D3D11_FILTER_MIN_MAG_MIP_POINT)?;
            let samp_linear = make_sampler(D3D11_FILTER_MIN_MAG_MIP_LINEAR)?;

            let rasterizer = {
                type FnRast = unsafe extern "system" fn(
                    *mut c_void,
                    *const D3d11RasterizerDesc,
                    *mut *mut c_void,
                ) -> HResult;
                let desc = D3d11RasterizerDesc {
                    fill_mode: D3D11_FILL_SOLID,
                    cull_mode: D3D11_CULL_NONE,
                    front_counter_clockwise: 0,
                    depth_bias: 0,
                    depth_bias_clamp: 0.0,
                    slope_scaled_depth_bias: 0.0,
                    depth_clip_enable: 0,
                    scissor_enable: 0,
                    multisample_enable: 0,
                    antialiased_line_enable: 0,
                };
                let f: FnRast = unsafe { vtbl_fn(dev, ID3D11_DEVICE_SLOT_CREATE_RASTERIZER_STATE) };
                let mut out = ptr::null_mut();
                let rhr = unsafe { f(dev, &desc, &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| rhr >= 0)
                    .ok_or_else(|| format!("CreateRasterizerState failed: 0x{:08x}", rhr as u32))?
            };

            let blend_premul = {
                type FnBlend = unsafe extern "system" fn(
                    *mut c_void,
                    *const D3d11BlendDesc,
                    *mut *mut c_void,
                ) -> HResult;
                let rt0 = D3d11RtBlendDesc {
                    blend_enable: 1,
                    src_blend: D3D11_BLEND_ONE,
                    dest_blend: D3D11_BLEND_INV_SRC_ALPHA,
                    blend_op: D3D11_BLEND_OP_ADD,
                    src_blend_alpha: D3D11_BLEND_ONE,
                    dest_blend_alpha: D3D11_BLEND_INV_SRC_ALPHA,
                    blend_op_alpha: D3D11_BLEND_OP_ADD,
                    render_target_write_mask: D3D11_COLOR_WRITE_ENABLE_ALL,
                };
                let rt_off = D3d11RtBlendDesc {
                    blend_enable: 0,
                    ..rt0
                };
                let desc = D3d11BlendDesc {
                    alpha_to_coverage_enable: 0,
                    independent_blend_enable: 0,
                    render_target: [rt0, rt_off, rt_off, rt_off, rt_off, rt_off, rt_off, rt_off],
                };
                let f: FnBlend = unsafe { vtbl_fn(dev, ID3D11_DEVICE_SLOT_CREATE_BLEND_STATE) };
                let mut out = ptr::null_mut();
                let bhr = unsafe { f(dev, &desc, &mut out) };
                unsafe { ComPtr::from_raw(out) }
                    .filter(|_| bhr >= 0)
                    .ok_or_else(|| format!("CreateBlendState failed: 0x{:08x}", bhr as u32))?
            };

            // 1x1 transparent dummy RGBA8 SRV for unbound shader slots.
            let dummy_px = [0u8; 4];
            let dummy_desc = D3d11Texture2DDesc {
                width: 1,
                height: 1,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_R8G8B8A8_UNORM,
                sample_desc: DxgiSampleDesc {
                    count: 1,
                    quality: 0,
                },
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let dummy_init = D3d11SubresourceData {
                sys_mem: dummy_px.as_ptr() as *const c_void,
                sys_mem_pitch: 4,
                sys_mem_slice_pitch: 4,
            };
            let dummy_tex = unsafe { create_texture2d(dev, &dummy_desc, Some(&dummy_init))? };
            let dummy_srv = unsafe { create_srv(dev, dummy_tex.as_ptr(), None)? };

            Ok(D3d11CoreState {
                device_ref,
                ctx,
                swapchain1,
                swapchain2,
                waitable_obj,
                backbuffer_rtv: Some(backbuffer_rtv),
                allow_tearing,
                sc_flags,
                vs_fullscreen,
                vs_quad,
                ps_video,
                ps_quad,
                ps_kawase,
                ps_hud_composite,
                video_cb,
                quad_cb,
                blur_cb,
                samp_point,
                samp_linear,
                rasterizer,
                blend_premul,
                dummy_srv,
                _dummy_tex: dummy_tex,
            })
        }

        fn create_backbuffer_rtv(device: *mut c_void, swapchain: *mut c_void) -> Result<ComPtr, String> {
            type FnGetBuf = unsafe extern "system" fn(
                *mut c_void,
                u32,
                *const Guid,
                *mut *mut c_void,
            ) -> HResult;
            let f: FnGetBuf = unsafe { vtbl_fn(swapchain, IDXGI_SWAPCHAIN_SLOT_GET_BUFFER) };
            let mut bb_raw = ptr::null_mut();
            let hr = unsafe { f(swapchain, 0, &IID_ID3D11_TEXTURE2D, &mut bb_raw) };
            let bb = unsafe { ComPtr::from_raw(bb_raw) }
                .filter(|_| hr >= 0)
                .ok_or_else(|| format!("IDXGISwapChain::GetBuffer(0) failed: 0x{:08x}", hr as u32))?;
            unsafe { create_rtv(device, bb.as_ptr()) }
        }

        fn ensure_dynamic_tex(
            device: *mut c_void,
            slot: &mut Option<DynamicTex>,
            width: u32,
            height: u32,
            format: u32,
        ) -> Result<(), String> {
            if let Some(existing) = slot.as_ref()
                && existing.width == width
                && existing.height == height
                && existing.format == format
            {
                return Ok(());
            }
            let desc = D3d11Texture2DDesc {
                width: width.max(1),
                height: height.max(1),
                mip_levels: 1,
                array_size: 1,
                format,
                sample_desc: DxgiSampleDesc {
                    count: 1,
                    quality: 0,
                },
                usage: D3D11_USAGE_DYNAMIC,
                bind_flags: D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: D3D11_CPU_ACCESS_WRITE,
                misc_flags: 0,
            };
            let tex = unsafe { create_texture2d(device, &desc, None)? };
            let srv = unsafe { create_srv(device, tex.as_ptr(), None)? };
            *slot = Some(DynamicTex {
                tex,
                srv,
                width,
                height,
                format,
            });
            Ok(())
        }

        fn ensure_offscreen_rt(
            device: *mut c_void,
            slot: &mut Option<OffscreenRt>,
            width: u32,
            height: u32,
        ) -> Result<(), String> {
            let w = width.max(1);
            let h = height.max(1);
            if let Some(existing) = slot.as_ref()
                && existing.width == w
                && existing.height == h
            {
                return Ok(());
            }
            let desc = D3d11Texture2DDesc {
                width: w,
                height: h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_desc: DxgiSampleDesc {
                    count: 1,
                    quality: 0,
                },
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let tex = unsafe { create_texture2d(device, &desc, None)? };
            let srv = unsafe { create_srv(device, tex.as_ptr(), None)? };
            let rtv = unsafe { create_rtv(device, tex.as_ptr())? };
            *slot = Some(OffscreenRt {
                _tex: tex,
                srv,
                rtv,
                width: w,
                height: h,
            });
            Ok(())
        }

        fn ensure_tile_tex(&mut self, width: u32, height: u32) -> Result<(), String> {
            if let Some((_, _, _, tw, th)) = self.tile_tex.as_ref()
                && *tw == width
                && *th == height
            {
                return Ok(());
            }
            let Some(core) = self.core.as_ref() else {
                return Err("D3D11 device unavailable".to_string());
            };
            let desc = D3d11Texture2DDesc {
                width: width.max(1),
                height: height.max(1),
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_R8G8B8A8_UNORM,
                sample_desc: DxgiSampleDesc {
                    count: 1,
                    quality: 0,
                },
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let dev = core.device_ref.raw_ptr();
            let tex = unsafe { create_texture2d(dev, &desc, None)? };
            let srv = unsafe { create_srv(dev, tex.as_ptr(), None)? };
            let rtv = unsafe { create_rtv(dev, tex.as_ptr())? };
            self.tile_tex = Some((tex, srv, rtv, width, height));
            Ok(())
        }

        fn apply_resize_now(&mut self, w: u32, h: u32) -> Result<(), HResult> {
            let Some(core) = self.core.as_mut() else {
                return Err(super::DXGI_ERROR_DEVICE_REMOVED);
            };
            self.scene_rt = None;
            self.blur_rt_a = None;
            self.blur_rt_b = None;
            {
                let _guard = self.copy_lock.lock();
                type FnSetRtv = unsafe extern "system" fn(*mut c_void, u32, *const *mut c_void, *mut c_void);
                let f_rtv: FnSetRtv =
                    unsafe { vtbl_fn(core.ctx.as_ptr(), ID3D11_CTX_SLOT_OM_SET_RTVS) };
                unsafe { f_rtv(core.ctx.as_ptr(), 0, ptr::null(), ptr::null_mut()) };
            }
            core.backbuffer_rtv = None;

            type FnResize = unsafe extern "system" fn(*mut c_void, u32, u32, u32, u32, u32) -> HResult;
            let f_res: FnResize =
                unsafe { vtbl_fn(core.swapchain1.as_ptr(), IDXGI_SWAPCHAIN_SLOT_RESIZE_BUFFERS) };
            let hr = unsafe {
                f_res(
                    core.swapchain1.as_ptr(),
                    SWAPCHAIN_BUFFER_COUNT,
                    w,
                    h,
                    DXGI_FORMAT_B8G8R8A8_UNORM,
                    core.sc_flags,
                )
            };
            if hr < 0 {
                return Err(hr);
            }
            let rtv = Self::create_backbuffer_rtv(core.device_ref.raw_ptr(), core.swapchain1.as_ptr())
                .map_err(|_| super::DXGI_ERROR_DEVICE_RESET)?;
            core.backbuffer_rtv = Some(rtv);
            self.physical_w = w;
            self.physical_h = h;
            self.pending_resize = None;
            Ok(())
        }

        fn rebuild_after_device_loss(&mut self) -> Result<GpuDecodeContext, String> {
            // Drop all textures, SRVs, RTVs, and leases referencing the lost device first.
            self.staged_zero_copy = None;
            self.staged_meta = None;
            self.cpu_plane_banks = [[None, None, None], [None, None, None]];
            self.cpu_plane_bank = 0;
            self.tile_tex = None;
            self.tile_state.reset();
            self.cursor_tex = None;
            self.cursor_dirty = true;
            self.hud_tex = None;
            self.hud_revision = None;
            self.scene_rt = None;
            self.blur_rt_a = None;
            self.blur_rt_b = None;

            // CRITICAL (P1-03): D3D11 deferred destruction requires releasing backbuffer RTV,
            // swapchain interfaces, waitable handle, and all views FIRST, and ONLY THEN calling
            // `ID3D11DeviceContext::Flush()` on the retained immediate context before creating
            // the replacement flip-model swapchain on the same HWND!
            if let Some(old) = self.core.take() {
                let D3d11CoreState {
                    device_ref,
                    ctx,
                    swapchain1,
                    swapchain2,
                    waitable_obj,
                    backbuffer_rtv,
                    vs_fullscreen,
                    vs_quad,
                    ps_video,
                    ps_quad,
                    ps_kawase,
                    ps_hud_composite,
                    video_cb,
                    quad_cb,
                    blur_cb,
                    samp_point,
                    samp_linear,
                    rasterizer,
                    blend_premul,
                    dummy_srv,
                    _dummy_tex,
                    ..
                } = old;
                {
                    let _guard = self.copy_lock.lock();
                    type FnVoid = unsafe extern "system" fn(*mut c_void);
                    let f_clear: FnVoid =
                        unsafe { vtbl_fn(ctx.as_ptr(), ID3D11_CTX_SLOT_CLEAR_STATE) };
                    unsafe { f_clear(ctx.as_ptr()) };
                }
                // 1. Release backbuffer RTV, swapchain interfaces, waitable handle, and views FIRST.
                drop(backbuffer_rtv);
                drop(waitable_obj);
                drop(swapchain2);
                drop(swapchain1);
                drop(vs_fullscreen);
                drop(vs_quad);
                drop(ps_video);
                drop(ps_quad);
                drop(ps_kawase);
                drop(ps_hud_composite);
                drop(video_cb);
                drop(quad_cb);
                drop(blur_cb);
                drop(samp_point);
                drop(samp_linear);
                drop(rasterizer);
                drop(blend_premul);
                drop(dummy_srv);
                drop(_dummy_tex);
                // 2. NOW flush the immediate context to execute deferred destruction of the swapchain!
                {
                    let _guard = self.copy_lock.lock();
                    type FnVoid = unsafe extern "system" fn(*mut c_void);
                    let f_flush: FnVoid = unsafe { vtbl_fn(ctx.as_ptr(), ID3D11_CTX_SLOT_FLUSH) };
                    unsafe { f_flush(ctx.as_ptr()) };
                }
                // 3. Release immediate context and device_ref last.
                drop(ctx);
                drop(device_ref);
            }

            let (target_w, target_h) = self
                .pending_resize
                .take()
                .unwrap_or((self.physical_w, self.physical_h));
            let fresh = Self::build_core(
                self.d3d11_create_device,
                self.d3d_compile,
                self.hwnd,
                target_w,
                target_h,
            )?;
            self.core = Some(fresh);
            self.physical_w = target_w;
            self.physical_h = target_h;
            self.device_gen = self.device_gen.saturating_add(1);
            self.staged_unpresented = false;
            self.staged_zero_copy_pending = false;
            self.consecutive_wait_timeouts = 0;
            self.consecutive_wait_failures = 0;
            self.consecutive_overlay_failures = 0;
            Ok(self.gpu_decode_context())
        }

        fn sync_pending_tiles(&mut self) -> Result<(), String> {
            let Some(meta) = self.staged_meta.as_ref() else {
                return Ok(());
            };
            let (fw, fh) = (meta.display_w, meta.display_h);
            let Some(plan) = self.tile_state.prepare_sync() else {
                return Ok(());
            };
            if let Err(err) = self.ensure_tile_tex(fw, fh) {
                self.tile_state.invalidate_after_upload_failure();
                return Err(err);
            }
            let (Some(core), Some((tex, _srv, rtv, _, _))) =
                (self.core.as_ref(), self.tile_tex.as_ref())
            else {
                self.tile_state.invalidate_after_upload_failure();
                return Err("D3D11 tile texture unavailable".to_string());
            };

            {
                let _guard = self.copy_lock.lock();
                let ctx = core.ctx.as_ptr();
                if plan.must_clear {
                    type FnClear = unsafe extern "system" fn(*mut c_void, *mut c_void, *const [f32; 4]);
                    let f_clr: FnClear = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_CLEAR_RTV) };
                    unsafe { f_clr(ctx, rtv.as_ptr(), &[0.0, 0.0, 0.0, 0.0]) };
                }
                type FnUpdateSub = unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    u32,
                    *const D3d11Box,
                    *const c_void,
                    u32,
                    u32,
                );
                let f_up: FnUpdateSub = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_UPDATE_SUBRESOURCE) };
                for up in &plan.uploads {
                    let dst_box = D3d11Box {
                        left: up.x,
                        top: up.y,
                        front: 0,
                        right: up.x + up.width,
                        bottom: up.y + up.height,
                        back: 1,
                    };
                    unsafe {
                        f_up(
                            ctx,
                            tex.as_ptr(),
                            0,
                            &dst_box,
                            up.rgba.as_ptr() as *const c_void,
                            up.width * 4,
                            up.width * up.height * 4,
                        );
                    }
                }
            }
            // Check ANY failed GetDeviceRemovedReason() (DEVICE_REMOVED, HUNG, RESET, DRIVER_INTERNAL_ERROR, etc.).
            let reason = unsafe { get_device_removed_reason(core.device_ref.raw_ptr()) };
            if reason < S_OK {
                self.tile_state.invalidate_after_upload_failure();
                return Err(format!("D3D11 device removed during tile upload: 0x{:08x}", reason as u32));
            }
            self.tile_state.commit_sync(&plan);
            Ok(())
        }

        fn handle_overlay_upload_failure(
            &mut self,
            dev: *mut c_void,
            detail: String,
        ) -> PresenterRenderOutcome {
            let reason = unsafe { get_device_removed_reason(dev) };
            if reason < S_OK {
                return match self.rebuild_after_device_loss() {
                    Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                    Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                        "D3D11 device-lost rebuild after {detail}: {e}"
                    )),
                };
            }
            self.consecutive_overlay_failures = self.consecutive_overlay_failures.saturating_add(1);
            if self.consecutive_overlay_failures >= MAX_OVERLAY_UPLOAD_RETRIES {
                return PresenterRenderOutcome::FallbackToCpu(format!(
                    "D3D11 overlay upload persistently failed ({}x): {detail}",
                    self.consecutive_overlay_failures
                ));
            }
            PresenterRenderOutcome::Presented {
                present_ms: PRESENT_DEFERRED_MS,
            }
        }

        unsafe fn draw_video_pass(
            &self,
            core: &D3d11CoreState,
            ctx: *mut c_void,
            target_rtv: *mut c_void,
            width: u32,
            height: u32,
            meta: &StagedFrameMeta,
        ) -> Result<(), HResult> {
            type FnSetRtv = unsafe extern "system" fn(*mut c_void, u32, *const *mut c_void, *mut c_void);
            type FnClearRtv = unsafe extern "system" fn(*mut c_void, *mut c_void, *const [f32; 4]);
            type FnSetVp = unsafe extern "system" fn(*mut c_void, u32, *const D3d11Viewport);
            type FnSetRast = unsafe extern "system" fn(*mut c_void, *mut c_void);
            type FnSetBlend = unsafe extern "system" fn(*mut c_void, *mut c_void, *const [f32; 4], u32);
            type FnSetIl = unsafe extern "system" fn(*mut c_void, *mut c_void);
            type FnSetTopo = unsafe extern "system" fn(*mut c_void, u32);
            type FnSetVs = unsafe extern "system" fn(*mut c_void, *mut c_void, *const *mut c_void, u32);
            type FnSetPs = unsafe extern "system" fn(*mut c_void, *mut c_void, *const *mut c_void, u32);
            type FnSetCb = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnSetSrv = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnSetSamp = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnDraw = unsafe extern "system" fn(*mut c_void, u32, u32);

            let mapping = ViewportMapping::compute_with_mode(
                width,
                height,
                meta.display_w,
                meta.display_h,
                self.scaling_mode,
            );
            let tile_enabled = self.tile_state.has_active_tiles() && self.tile_tex.is_some();
            let uniform = VideoUniformBlock::build(
                meta.color,
                meta.layout,
                meta.coded_w,
                meta.coded_h,
                meta.crop_x,
                meta.crop_y,
                meta.display_w,
                meta.display_h,
                &mapping,
                self.scaling_mode,
                shader_format_for_layout(meta.layout, false),
                tile_enabled,
                false,
            );
            unsafe { upload_cbuffer(ctx, core.video_cb.as_ptr(), &uniform)? };

            let vp = D3d11Viewport {
                top_left_x: 0.0,
                top_left_y: 0.0,
                width: width as f32,
                height: height as f32,
                min_depth: 0.0,
                max_depth: 1.0,
            };
            let dummy = core.dummy_srv.as_ptr();
            let (s0, s1, s2) = if let Some(zc) = self.staged_zero_copy.as_ref() {
                (zc.srv_y.as_ptr(), zc.srv_uv.as_ptr(), dummy)
            } else {
                let bank = &self.cpu_plane_banks[self.cpu_plane_bank];
                (
                    bank[0].as_ref().map_or(dummy, |t| t.srv.as_ptr()),
                    bank[1].as_ref().map_or(dummy, |t| t.srv.as_ptr()),
                    bank[2].as_ref().map_or(dummy, |t| t.srv.as_ptr()),
                )
            };
            let s3 = self
                .tile_tex
                .as_ref()
                .filter(|_| tile_enabled)
                .map_or(dummy, |t| t.1.as_ptr());

            let srvs = [s0, s1, s2, s3];
            let samps = [core.samp_point.as_ptr(), core.samp_linear.as_ptr()];
            let cb0 = [core.video_cb.as_ptr()];

            unsafe {
                let f_rtv: FnSetRtv = vtbl_fn(ctx, ID3D11_CTX_SLOT_OM_SET_RTVS);
                let f_clr: FnClearRtv = vtbl_fn(ctx, ID3D11_CTX_SLOT_CLEAR_RTV);
                let f_vp: FnSetVp = vtbl_fn(ctx, ID3D11_CTX_SLOT_RS_SET_VIEWPORTS);
                let f_rs: FnSetRast = vtbl_fn(ctx, ID3D11_CTX_SLOT_RS_SET_STATE);
                let f_bl: FnSetBlend = vtbl_fn(ctx, ID3D11_CTX_SLOT_OM_SET_BLEND_STATE);
                let f_il: FnSetIl = vtbl_fn(ctx, ID3D11_CTX_SLOT_IA_SET_INPUT_LAYOUT);
                let f_tp: FnSetTopo = vtbl_fn(ctx, ID3D11_CTX_SLOT_IA_SET_TOPOLOGY);
                let f_vs: FnSetVs = vtbl_fn(ctx, ID3D11_CTX_SLOT_VS_SET_SHADER);
                let f_ps: FnSetPs = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SHADER);
                let f_cb: FnSetCb = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_CB);
                let f_srv: FnSetSrv = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SRVS);
                let f_smp: FnSetSamp = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SAMPLERS);
                let f_drw: FnDraw = vtbl_fn(ctx, ID3D11_CTX_SLOT_DRAW);

                f_rtv(ctx, 1, &target_rtv, ptr::null_mut());
                f_clr(ctx, target_rtv, &LETTERBOX_BG_RGBA);
                f_vp(ctx, 1, &vp);
                f_rs(ctx, core.rasterizer.as_ptr());
                f_bl(ctx, ptr::null_mut(), ptr::null(), 0xFFFF_FFFF);
                f_il(ctx, ptr::null_mut());
                f_tp(ctx, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
                f_vs(ctx, core.vs_fullscreen.as_ptr(), ptr::null(), 0);
                f_ps(ctx, core.ps_video.as_ptr(), ptr::null(), 0);
                f_cb(ctx, 0, 1, cb0.as_ptr());
                f_srv(ctx, 0, 4, srvs.as_ptr());
                f_smp(ctx, 0, 2, samps.as_ptr());
                f_drw(ctx, 3, 0);

                // Unbind SRVs immediately so D3D11 holds no dangling references on leased textures.
                let nulls = [ptr::null_mut(); 4];
                f_srv(ctx, 0, 4, nulls.as_ptr());
            }
            Ok(())
        }

        unsafe fn draw_premul_quad(
            core: &D3d11CoreState,
            ctx: *mut c_void,
            srv: *mut c_void,
            quad: &QuadUniformBlock,
        ) -> Result<(), HResult> {
            type FnSetBlend = unsafe extern "system" fn(*mut c_void, *mut c_void, *const [f32; 4], u32);
            type FnSetVs = unsafe extern "system" fn(*mut c_void, *mut c_void, *const *mut c_void, u32);
            type FnSetPs = unsafe extern "system" fn(*mut c_void, *mut c_void, *const *mut c_void, u32);
            type FnSetCb = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnSetSrv = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnSetSamp = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnDraw = unsafe extern "system" fn(*mut c_void, u32, u32);

            unsafe { upload_cbuffer(ctx, core.quad_cb.as_ptr(), quad)? };
            let cb1 = [core.quad_cb.as_ptr()];
            let samps = [core.samp_point.as_ptr(), core.samp_linear.as_ptr()];
            unsafe {
                let f_bl: FnSetBlend = vtbl_fn(ctx, ID3D11_CTX_SLOT_OM_SET_BLEND_STATE);
                let f_vs: FnSetVs = vtbl_fn(ctx, ID3D11_CTX_SLOT_VS_SET_SHADER);
                let f_ps: FnSetPs = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SHADER);
                let f_vcb: FnSetCb = vtbl_fn(ctx, ID3D11_CTX_SLOT_VS_SET_CB);
                let f_pcb: FnSetCb = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_CB);
                let f_srv: FnSetSrv = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SRVS);
                let f_smp: FnSetSamp = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SAMPLERS);
                let f_drw: FnDraw = vtbl_fn(ctx, ID3D11_CTX_SLOT_DRAW);

                f_bl(ctx, core.blend_premul.as_ptr(), ptr::null(), 0xFFFF_FFFF);
                f_vs(ctx, core.vs_quad.as_ptr(), ptr::null(), 0);
                f_ps(ctx, core.ps_quad.as_ptr(), ptr::null(), 0);
                f_vcb(ctx, 1, 1, cb1.as_ptr());
                f_pcb(ctx, 1, 1, cb1.as_ptr());
                f_srv(ctx, 0, 1, &srv);
                f_smp(ctx, 0, 2, samps.as_ptr());
                f_drw(ctx, 6, 0);

                let null_srv = ptr::null_mut();
                f_srv(ctx, 0, 1, &null_srv);
            }
            Ok(())
        }

        #[allow(clippy::too_many_arguments)]
        unsafe fn draw_fullscreen_blur_pass(
            core: &D3d11CoreState,
            ctx: *mut c_void,
            ps: *mut c_void,
            target_rtv: *mut c_void,
            target_w: u32,
            target_h: u32,
            srv0: *mut c_void,
            srv1: *mut c_void,
            uniform: &BlurCompositeUniformBlock,
        ) -> Result<(), HResult> {
            type FnSetRtv = unsafe extern "system" fn(*mut c_void, u32, *const *mut c_void, *mut c_void);
            type FnSetVp = unsafe extern "system" fn(*mut c_void, u32, *const D3d11Viewport);
            type FnSetBlend = unsafe extern "system" fn(*mut c_void, *mut c_void, *const [f32; 4], u32);
            type FnSetVs = unsafe extern "system" fn(*mut c_void, *mut c_void, *const *mut c_void, u32);
            type FnSetPs = unsafe extern "system" fn(*mut c_void, *mut c_void, *const *mut c_void, u32);
            type FnSetCb = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnSetSrv = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnSetSamp = unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void);
            type FnDraw = unsafe extern "system" fn(*mut c_void, u32, u32);

            unsafe { upload_cbuffer(ctx, core.blur_cb.as_ptr(), uniform)? };
            let vp = D3d11Viewport {
                top_left_x: 0.0,
                top_left_y: 0.0,
                width: target_w as f32,
                height: target_h as f32,
                min_depth: 0.0,
                max_depth: 1.0,
            };
            let srvs = [srv0, srv1];
            let cb2 = [core.blur_cb.as_ptr()];
            let samps = [core.samp_point.as_ptr(), core.samp_linear.as_ptr()];
            unsafe {
                let f_rtv: FnSetRtv = vtbl_fn(ctx, ID3D11_CTX_SLOT_OM_SET_RTVS);
                let f_vp: FnSetVp = vtbl_fn(ctx, ID3D11_CTX_SLOT_RS_SET_VIEWPORTS);
                let f_bl: FnSetBlend = vtbl_fn(ctx, ID3D11_CTX_SLOT_OM_SET_BLEND_STATE);
                let f_vs: FnSetVs = vtbl_fn(ctx, ID3D11_CTX_SLOT_VS_SET_SHADER);
                let f_ps: FnSetPs = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SHADER);
                let f_cb: FnSetCb = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_CB);
                let f_srv: FnSetSrv = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SRVS);
                let f_smp: FnSetSamp = vtbl_fn(ctx, ID3D11_CTX_SLOT_PS_SET_SAMPLERS);
                let f_drw: FnDraw = vtbl_fn(ctx, ID3D11_CTX_SLOT_DRAW);

                f_rtv(ctx, 1, &target_rtv, ptr::null_mut());
                f_vp(ctx, 1, &vp);
                f_bl(ctx, ptr::null_mut(), ptr::null(), 0xFFFF_FFFF);
                f_vs(ctx, core.vs_fullscreen.as_ptr(), ptr::null(), 0);
                f_ps(ctx, ps, ptr::null(), 0);
                f_cb(ctx, 2, 1, cb2.as_ptr());
                f_srv(ctx, 0, 2, srvs.as_ptr());
                f_smp(ctx, 0, 2, samps.as_ptr());
                f_drw(ctx, 3, 0);

                let nulls = [ptr::null_mut(); 2];
                f_srv(ctx, 0, 2, nulls.as_ptr());
            }
            Ok(())
        }

        /// Reset all per-session media state (`stream_gen`, staged zero-copy/CPU frames,
        /// pending lossless tiles, cursor overlay, and counters) at a session boundary
        /// while retaining the live D3D11 device, `device_gen`, swapchain, and HUD (`P1-7`).
        pub fn reset_for_new_session(&mut self) {
            self.stream_gen = 0;
            self.staged_zero_copy = None;
            self.staged_meta = None;
            self.cpu_plane_banks = [[None, None, None], [None, None, None]];
            self.cpu_plane_bank = 0;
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
        }
    }

    impl crate::presenter::SessionResettablePresenter for WinD3d11Presenter {
        fn reset_for_new_session(&mut self) {
            WinD3d11Presenter::reset_for_new_session(self);
        }
    }

    impl VideoPresenter for WinD3d11Presenter {
        fn gpu_decode_context(&self) -> GpuDecodeContext {
            let Some(core) = self.core.as_ref() else {
                return GpuDecodeContext::None;
            };
            GpuDecodeContext::D3d11 {
                device: core.device_ref.clone(),
                copy_lock: Arc::clone(&self.copy_lock),
                device_gen: self.device_gen,
            }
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
            let Some(core) = self.core.as_ref() else {
                return PresenterStepOutcome::Error("D3D11 device unavailable".to_string());
            };
            let dev = core.device_ref.raw_ptr();
            let ctx = core.ctx.as_ptr();

            let is_p010 = frame.layout == PixelLayout::P010;
            let color = YuvColorMatrix::from_spec(
                frame.color_space,
                frame.color_range,
                frame.yuvj_normalized,
                is_p010,
            );

            match &frame.backing {
                DecodedFrameBacking::D3d11Surface(lease) => {
                    if lease.device_gen() != self.device_gen
                        || (frame.device_gen != 0 && frame.device_gen != self.device_gen)
                    {
                        return PresenterStepOutcome::DeviceMismatch {
                            expected: self.device_gen,
                            got: lease.device_gen(),
                        };
                    }
                    let (fmt_y, fmt_uv) = match srv_formats_for_dxgi_video(lease.dxgi_format()) {
                        Ok(pair) => pair,
                        Err(e) => return PresenterStepOutcome::Error(e),
                    };
                    let sub = lease.subresource_index();
                    let make_desc = |format: u32| {
                        if sub == 0 {
                            D3d11SrvDesc {
                                format,
                                view_dimension: D3D_SRV_DIMENSION_TEXTURE2D,
                                u0: 0,
                                u1: 1,
                                u2: 0,
                                u32_pad: 0,
                            }
                        } else {
                            D3d11SrvDesc {
                                format,
                                view_dimension: D3D_SRV_DIMENSION_TEXTURE2DARRAY,
                                u0: 0,
                                u1: 1,
                                u2: sub,
                                u32_pad: 1,
                            }
                        }
                    };
                    let srv_y = match unsafe { create_srv(dev, lease.texture_ptr(), Some(&make_desc(fmt_y))) } {
                        Ok(s) => s,
                        Err(e) => return PresenterStepOutcome::Error(e),
                    };
                    let srv_uv = match unsafe { create_srv(dev, lease.texture_ptr(), Some(&make_desc(fmt_uv))) } {
                        Ok(s) => s,
                        Err(e) => return PresenterStepOutcome::Error(e),
                    };
                    let (coded_w, coded_h) = lease.coded_dims();
                    let (crop_x, crop_y, display_w, display_h) = lease.crop_rect();

                    self.staged_zero_copy = Some(StagedZeroCopy {
                        lease: lease.clone(),
                        srv_y,
                        srv_uv,
                    });
                    self.staged_meta = Some(StagedFrameMeta {
                        layout: if lease.dxgi_format() == DXGI_FORMAT_P010 {
                            PixelLayout::P010
                        } else {
                            PixelLayout::Nv12
                        },
                        color,
                        coded_w,
                        coded_h,
                        crop_x,
                        crop_y,
                        display_w,
                        display_h,
                        zero_copy: true,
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
                    let geom = match validate_planes(frame.layout, frame.width, frame.height, &views)
                    {
                        Ok(g) => g,
                        Err(e) => return PresenterStepOutcome::Error(e.to_string()),
                    };
                    let cw = frame.width.div_ceil(2);
                    let ch = frame.height.div_ceil(2);
                    let plane_specs: Vec<(u32, u32, u32)> = match frame.layout {
                        PixelLayout::Rgba => vec![(frame.width, frame.height, DXGI_FORMAT_R8G8B8A8_UNORM)],
                        PixelLayout::Bgra => vec![(frame.width, frame.height, DXGI_FORMAT_B8G8R8A8_UNORM)],
                        PixelLayout::Nv12 => vec![
                            (frame.width, frame.height, DXGI_FORMAT_R8_UNORM),
                            (cw, ch, DXGI_FORMAT_R8G8_UNORM),
                        ],
                        PixelLayout::P010 => vec![
                            (frame.width, frame.height, DXGI_FORMAT_R16_UNORM),
                            (cw, ch, DXGI_FORMAT_R16G16_UNORM),
                        ],
                        PixelLayout::Yuv420p => vec![
                            (frame.width, frame.height, DXGI_FORMAT_R8_UNORM),
                            (cw, ch, DXGI_FORMAT_R8_UNORM),
                            (cw, ch, DXGI_FORMAT_R8_UNORM),
                        ],
                        PixelLayout::Yuv422p => vec![
                            (frame.width, frame.height, DXGI_FORMAT_R8_UNORM),
                            (cw, frame.height, DXGI_FORMAT_R8_UNORM),
                            (cw, frame.height, DXGI_FORMAT_R8_UNORM),
                        ],
                        PixelLayout::Yuv444p => vec![
                            (frame.width, frame.height, DXGI_FORMAT_R8_UNORM),
                            (frame.width, frame.height, DXGI_FORMAT_R8_UNORM),
                            (frame.width, frame.height, DXGI_FORMAT_R8_UNORM),
                        ],
                    };

                    // Upload into the inactive bank so a mid-frame failure never corrupts the live bank!
                    let next_bank = 1 - self.cpu_plane_bank;
                    for (idx, &(pw, ph, fmt)) in plane_specs.iter().enumerate() {
                        if let Err(e) = Self::ensure_dynamic_tex(
                            dev,
                            &mut self.cpu_plane_banks[next_bank][idx],
                            pw,
                            ph,
                            fmt,
                        ) {
                            return PresenterStepOutcome::Error(e);
                        }
                    }

                    {
                        let _guard = self.copy_lock.lock();
                        for (idx, &(row_bytes, rows)) in geom.iter().enumerate() {
                            if let Some(dt) = self.cpu_plane_banks[next_bank][idx].as_ref()
                                && let Err(e) = unsafe {
                                    upload_dynamic_plane(
                                        ctx,
                                        dt.tex.as_ptr(),
                                        &planes[idx],
                                        strides[idx],
                                        row_bytes,
                                        rows,
                                    )
                                }
                            {
                                return PresenterStepOutcome::Error(e);
                            }
                        }
                    }

                    self.cpu_plane_bank = next_bank;
                    self.staged_zero_copy = None;
                    self.staged_meta = Some(StagedFrameMeta {
                        layout: frame.layout,
                        color,
                        coded_w: frame.width,
                        coded_h: frame.height,
                        crop_x: 0,
                        crop_y: 0,
                        display_w: frame.width,
                        display_h: frame.height,
                        zero_copy: false,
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
            if scale_factor.is_finite() && scale_factor > 0.0 {
                self.scale_factor = scale_factor;
            }
            if w == self.physical_w && h == self.physical_h && self.pending_resize.is_none() {
                return;
            }
            // Only commit physical_w/physical_h after ResizeBuffers + RTV creation succeed (P1-02).
            self.pending_resize = Some((w, h));
            if let Err(hr) = self.apply_resize_now(w, h)
                && is_device_lost_hr(hr)
            {
                self.pending_device_lost = true;
            }
        }

        fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
            let t0 = Instant::now();

            if self.pending_device_lost || self.core.is_none() {
                self.pending_device_lost = false;
                return match self.rebuild_after_device_loss() {
                    Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                    Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                        "D3D11 device-lost rebuild failed: {e}"
                    )),
                };
            }

            // Retry any deferred resize whose previous ResizeBuffers call failed (P1-02).
            if let Some((pw, ph)) = self.pending_resize
                && let Err(hr) = self.apply_resize_now(pw, ph)
            {
                if is_device_lost_hr(hr) {
                    return match self.rebuild_after_device_loss() {
                        Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                        Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                            "D3D11 resize device-lost rebuild failed: {e}"
                        )),
                    };
                }
                if self.core.as_ref().is_none_or(|c| c.backbuffer_rtv.is_none()) {
                    return PresenterRenderOutcome::FallbackToCpu(format!(
                        "IDXGISwapChain::ResizeBuffers({pw}x{ph}) failed: 0x{:08x}",
                        hr as u32
                    ));
                }
            }

            {
                let Some(core) = self.core.as_mut() else {
                    return PresenterRenderOutcome::FallbackToCpu("D3D11 core unavailable".into());
                };
                if core.backbuffer_rtv.is_none() {
                    match Self::create_backbuffer_rtv(
                        core.device_ref.raw_ptr(),
                        core.swapchain1.as_ptr(),
                    ) {
                        Ok(rtv) => core.backbuffer_rtv = Some(rtv),
                        Err(e) => return PresenterRenderOutcome::FallbackToCpu(e),
                    }
                }
            }

            let hud_plan = HudCompositePlan::from_packet(hud, self.physical_w, self.physical_h);
            let dev = self.core.as_ref().unwrap().device_ref.raw_ptr();
            let ctx_ptr = self.core.as_ref().unwrap().ctx.as_ptr();

            // Retry any pending lossless tile uploads BEFORE waiting on DXGI waitable handle
            // so transient upload deferrals never consume a swapchain latency semaphore token!
            if self.tile_state.has_pending_sync()
                && let Err(err) = self.sync_pending_tiles()
            {
                return self.handle_overlay_upload_failure(dev, format!("tile sync: {err}"));
            }

            // Upload visible custom cursor texture when dirty/missing; defer or escalate on failure
            // so we NEVER report a successful presentation missing a requested cursor!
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
                if let Err(err) = Self::ensure_dynamic_tex(
                    dev,
                    &mut self.cursor_tex,
                    self.cursor_state.w,
                    self.cursor_state.h,
                    DXGI_FORMAT_R8G8B8A8_UNORM,
                ) {
                    return self.handle_overlay_upload_failure(
                        dev,
                        format!("cursor texture alloc: {err}"),
                    );
                }
                let upload_res = {
                    let ct = self.cursor_tex.as_ref().unwrap();
                    let _g = self.copy_lock.lock();
                    unsafe {
                        upload_dynamic_plane(
                            ctx_ptr,
                            ct.tex.as_ptr(),
                            &premul,
                            self.cursor_state.w as usize * 4,
                            self.cursor_state.w as usize * 4,
                            self.cursor_state.h as usize,
                        )
                    }
                };
                if let Err(err) = upload_res {
                    return self.handle_overlay_upload_failure(
                        dev,
                        format!("cursor upload: {err}"),
                    );
                }
                self.cursor_dirty = false;
            }

            // Upload visible HUD texture when revision changed/missing; defer or escalate on failure
            // so blurred backdrop is NEVER presented without its foreground HUD bitmap!
            if hud_plan.draw_hud
                && let Some(pkt) = hud
                && let Some(surf) = pkt.surface.as_ref()
                && surf.is_valid()
                && (self.hud_revision != Some(surf.revision) || self.hud_tex.is_none())
            {
                if let Err(err) = Self::ensure_dynamic_tex(
                    dev,
                    &mut self.hud_tex,
                    surf.width,
                    surf.height,
                    DXGI_FORMAT_R8G8B8A8_UNORM,
                ) {
                    return self.handle_overlay_upload_failure(
                        dev,
                        format!("HUD texture alloc: {err}"),
                    );
                }
                let upload_res = {
                    let ht = self.hud_tex.as_ref().unwrap();
                    let _g = self.copy_lock.lock();
                    unsafe {
                        upload_dynamic_plane(
                            ctx_ptr,
                            ht.tex.as_ptr(),
                            &surf.rgba8,
                            surf.width as usize * 4,
                            surf.width as usize * 4,
                            surf.height as usize,
                        )
                    }
                };
                if let Err(err) = upload_res {
                    return self.handle_overlay_upload_failure(dev, format!("HUD upload: {err}"));
                }
                self.hud_revision = Some(surf.revision);
            }

            // Wait on DXGI frame latency waitable object OUTSIDE copy_lock so decoder never stalls,
            // and AFTER all fallible overlay syncs succeeded so deferrals never leak a waitable token!
            // CRITICAL (P2-07): NEVER draw/Present without acquiring a waitable signal!
            let wait_handle = self.core.as_ref().unwrap().waitable_obj.0;
            let wait_rc = unsafe { WaitForSingleObjectEx(wait_handle, WAITABLE_OBJECT_TIMEOUT_MS, 0) };
            match wait_rc {
                WAIT_OBJECT_0 => {
                    self.consecutive_wait_timeouts = 0;
                    self.consecutive_wait_failures = 0;
                }
                WAIT_TIMEOUT => {
                    self.wait_timeouts = self.wait_timeouts.saturating_add(1);
                    self.consecutive_wait_timeouts =
                        self.consecutive_wait_timeouts.saturating_add(1);
                    tracing::debug!(
                        timeouts = self.wait_timeouts,
                        consecutive = self.consecutive_wait_timeouts,
                        "DXGI frame latency waitable object timed out; deferring present"
                    );
                    if unsafe { get_device_removed_reason(dev) } < S_OK {
                        return match self.rebuild_after_device_loss() {
                            Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                            Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                                "D3D11 device-lost rebuild after wait timeout: {e}"
                            )),
                        };
                    }
                    if self.consecutive_wait_timeouts >= MAX_CONSECUTIVE_WAIT_TIMEOUTS {
                        return PresenterRenderOutcome::FallbackToCpu(format!(
                            "DXGI frame latency waitable object timed out {} consecutive times",
                            self.consecutive_wait_timeouts
                        ));
                    }
                    return PresenterRenderOutcome::Presented {
                        present_ms: PRESENT_DEFERRED_MS,
                    };
                }
                // `WAIT_FAILED` (0xFFFF_FFFF) or unexpected wait error
                _ => {
                    self.consecutive_wait_failures =
                        self.consecutive_wait_failures.saturating_add(1);
                    tracing::warn!(
                        wait_rc,
                        consecutive = self.consecutive_wait_failures,
                        "DXGI frame latency wait failed"
                    );
                    if unsafe { get_device_removed_reason(dev) } < S_OK {
                        return match self.rebuild_after_device_loss() {
                            Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                            Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                                "D3D11 device-lost rebuild after wait failure: {e}"
                            )),
                        };
                    }
                    if self.consecutive_wait_failures >= MAX_CONSECUTIVE_WAIT_FAILURES {
                        return PresenterRenderOutcome::FallbackToCpu(format!(
                            "DXGI WaitForSingleObjectEx persistently failed: 0x{wait_rc:08x}"
                        ));
                    }
                    return PresenterRenderOutcome::Presented {
                        present_ms: PRESENT_DEFERRED_MS,
                    };
                }
            }

            // Lazily allocate offscreen Kawase blur RTs ONLY when hud.should_blur() == true.
            if hud_plan.run_kawase_blur {
                let (bw, bh) = hud_plan.blur_dims;
                let _ = Self::ensure_offscreen_rt(dev, &mut self.scene_rt, self.physical_w, self.physical_h);
                let _ = Self::ensure_offscreen_rt(dev, &mut self.blur_rt_a, bw, bh);
                let _ = Self::ensure_offscreen_rt(dev, &mut self.blur_rt_b, bw, bh);
            }

            let use_blur_path = hud_plan.run_kawase_blur
                && self.scene_rt.is_some()
                && self.blur_rt_a.is_some()
                && self.blur_rt_b.is_some();

            // CRITICAL (P1-09): Zero-copy renders MUST acquire a valid D3D11_QUERY_EVENT fence
            // BEFORE drawing so the decoder's 4-slot pool never overwrites an in-flight VRAM surface!
            let render_done_query = if self.staged_zero_copy.is_some() {
                match unsafe { create_event_query(dev) } {
                    Ok(q) => Some(q),
                    Err(hr) => {
                        let reason = unsafe { get_device_removed_reason(dev) };
                        if is_device_lost_hr(hr) || reason < S_OK {
                            return match self.rebuild_after_device_loss() {
                                Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                                Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                                    "D3D11 device-lost rebuild after CreateQuery failure: {e}"
                                )),
                            };
                        }
                        return PresenterRenderOutcome::FallbackToCpu(format!(
                            "D3D11 CreateQuery(EVENT) failed for zero-copy fence: HRESULT 0x{:08x}",
                            hr as u32
                        ));
                    }
                }
            } else {
                None
            };

            let core = self.core.as_ref().unwrap();
            let draw_res: Result<(), HResult> = {
                let _guard = self.copy_lock.lock();
                let ctx = core.ctx.as_ptr();
                let bb_rtv = core.backbuffer_rtv.as_ref().unwrap().as_ptr();
                let primary_rtv = if use_blur_path {
                    self.scene_rt.as_ref().unwrap().rtv.as_ptr()
                } else {
                    bb_rtv
                };

                let mut res = Ok(());
                if let Some(meta) = self.staged_meta.as_ref() {
                    res = unsafe {
                        self.draw_video_pass(core, ctx, primary_rtv, self.physical_w, self.physical_h, meta)
                    };
                    if res.is_ok() {
                        // Draw viewport-clipped premultiplied GPU custom cursor quad (no letterbox bleed!).
                        let map = ViewportMapping::compute_with_mode(
                            self.physical_w,
                            self.physical_h,
                            meta.display_w,
                            meta.display_h,
                            self.scaling_mode,
                        );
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
                            res = unsafe { Self::draw_premul_quad(core, ctx, ct.srv.as_ptr(), &q) };
                        }
                    }
                } else {
                    type FnSetRtv = unsafe extern "system" fn(*mut c_void, u32, *const *mut c_void, *mut c_void);
                    type FnClear = unsafe extern "system" fn(*mut c_void, *mut c_void, *const [f32; 4]);
                    type FnSetVp = unsafe extern "system" fn(*mut c_void, u32, *const D3d11Viewport);
                    type FnSetRast = unsafe extern "system" fn(*mut c_void, *mut c_void);
                    type FnSetIl = unsafe extern "system" fn(*mut c_void, *mut c_void);
                    type FnSetTopo = unsafe extern "system" fn(*mut c_void, u32);
                    let vp = D3d11Viewport {
                        top_left_x: 0.0,
                        top_left_y: 0.0,
                        width: self.physical_w as f32,
                        height: self.physical_h as f32,
                        min_depth: 0.0,
                        max_depth: 1.0,
                    };
                    unsafe {
                        let f_rtv: FnSetRtv = vtbl_fn(ctx, ID3D11_CTX_SLOT_OM_SET_RTVS);
                        let f_clr: FnClear = vtbl_fn(ctx, ID3D11_CTX_SLOT_CLEAR_RTV);
                        let f_vp: FnSetVp = vtbl_fn(ctx, ID3D11_CTX_SLOT_RS_SET_VIEWPORTS);
                        let f_rs: FnSetRast = vtbl_fn(ctx, ID3D11_CTX_SLOT_RS_SET_STATE);
                        let f_il: FnSetIl = vtbl_fn(ctx, ID3D11_CTX_SLOT_IA_SET_INPUT_LAYOUT);
                        let f_tp: FnSetTopo = vtbl_fn(ctx, ID3D11_CTX_SLOT_IA_SET_TOPOLOGY);
                        f_rtv(ctx, 1, &primary_rtv, ptr::null_mut());
                        f_clr(ctx, primary_rtv, &LETTERBOX_BG_RGBA);
                        f_vp(ctx, 1, &vp);
                        f_rs(ctx, core.rasterizer.as_ptr());
                        f_il(ctx, ptr::null_mut());
                        f_tp(ctx, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
                    }
                }

                // Conditional 2-pass Kawase blur + rounded-rect composite (bypassed 100% when !use_blur_path).
                if res.is_ok() && use_blur_path && let Some(pkt) = hud {
                    let scene = self.scene_rt.as_ref().unwrap();
                    let rt_a = self.blur_rt_a.as_ref().unwrap();
                    let rt_b = self.blur_rt_b.as_ref().unwrap();
                    let dummy = core.dummy_srv.as_ptr();

                    let pass1 = BlurCompositeUniformBlock::kawase_pass(scene.width, scene.height, 0.5);
                    res = unsafe {
                        Self::draw_fullscreen_blur_pass(
                            core,
                            ctx,
                            core.ps_kawase.as_ptr(),
                            rt_a.rtv.as_ptr(),
                            rt_a.width,
                            rt_a.height,
                            scene.srv.as_ptr(),
                            dummy,
                            &pass1,
                        )
                    };
                    if res.is_ok() {
                        let pass2 =
                            BlurCompositeUniformBlock::kawase_pass(rt_a.width, rt_a.height, 1.5);
                        res = unsafe {
                            Self::draw_fullscreen_blur_pass(
                                core,
                                ctx,
                                core.ps_kawase.as_ptr(),
                                rt_b.rtv.as_ptr(),
                                rt_b.width,
                                rt_b.height,
                                rt_a.srv.as_ptr(),
                                dummy,
                                &pass2,
                            )
                        };
                    }
                    if res.is_ok() {
                        let comp = BlurCompositeUniformBlock::backdrop_composite(
                            pkt,
                            self.physical_w,
                            self.physical_h,
                        );
                        res = unsafe {
                            Self::draw_fullscreen_blur_pass(
                                core,
                                ctx,
                                core.ps_hud_composite.as_ptr(),
                                bb_rtv,
                                self.physical_w,
                                self.physical_h,
                                scene.srv.as_ptr(),
                                rt_b.srv.as_ptr(),
                                &comp,
                            )
                        };
                    }
                }

                // Premultiplied HUD surface quad (only when current revision uploaded cleanly).
                if res.is_ok()
                    && hud_plan.draw_hud
                    && let Some(pkt) = hud
                    && let Some(surf) = pkt.surface.as_ref()
                    && self.hud_revision == Some(surf.revision)
                    && let Some(ht) = self.hud_tex.as_ref()
                {
                    let rect = compute_hud_target_rect(pkt, self.physical_w, self.physical_h);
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
                        res = unsafe { Self::draw_premul_quad(core, ctx, ht.srv.as_ptr(), &q) };
                    }
                }

                // Signal render-done D3D11_QUERY_EVENT + Flush so decoder pool never overwrites live VRAM!
                if let (Some(zc), Some(q)) = (self.staged_zero_copy.as_ref(), render_done_query) {
                    type FnEnd = unsafe extern "system" fn(*mut c_void, *mut c_void);
                    type FnFlush = unsafe extern "system" fn(*mut c_void);
                    let f_end: FnEnd = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_END) };
                    let f_flush: FnFlush = unsafe { vtbl_fn(ctx, ID3D11_CTX_SLOT_FLUSH) };
                    unsafe {
                        f_end(ctx, q.raw_ptr());
                        f_flush(ctx);
                    }
                    zc.lease.attach_render_done_query(q);
                }
                res
            };

            if let Err(cb_hr) = draw_res {
                let reason = unsafe { get_device_removed_reason(dev) };
                if is_device_lost_hr(cb_hr) || reason < S_OK {
                    return match self.rebuild_after_device_loss() {
                        Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                        Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                            "D3D11 device-lost rebuild after constant-buffer Map failure: {e}"
                        )),
                    };
                }
                return PresenterRenderOutcome::FallbackToCpu(format!(
                    "D3D11 constant-buffer upload failed: HRESULT 0x{:08x}",
                    cb_hr as u32
                ));
            }

            // CRITICAL (P1-03): Enable DXGI_PRESENT_ALLOW_TEARING ONLY when GetFullscreenState
            // succeeds AND explicitly confirms non-exclusive windowed/borderless presentation!
            let mut is_fullscreen: Bool32 = 1;
            let fs_hr = {
                type FnGetFs = unsafe extern "system" fn(*mut c_void, *mut Bool32, *mut *mut c_void) -> HResult;
                let f_fs: FnGetFs = unsafe {
                    vtbl_fn(
                        core.swapchain1.as_ptr(),
                        IDXGI_SWAPCHAIN_SLOT_GET_FULLSCREEN_STATE,
                    )
                };
                unsafe { f_fs(core.swapchain1.as_ptr(), &mut is_fullscreen, ptr::null_mut()) }
            };
            let confirmed_windowed = fs_hr >= S_OK && is_fullscreen == 0;
            let (sync_interval, present_flags) =
                present_params(core.allow_tearing, !confirmed_windowed);

            type FnPresent = unsafe extern "system" fn(*mut c_void, u32, u32) -> HResult;
            let f_pres: FnPresent =
                unsafe { vtbl_fn(core.swapchain1.as_ptr(), IDXGI_SWAPCHAIN_SLOT_PRESENT) };
            let hr = unsafe { f_pres(core.swapchain1.as_ptr(), sync_interval, present_flags) };

            if hr >= S_OK {
                self.consecutive_overlay_failures = 0;
                if self.staged_unpresented {
                    self.staged_unpresented = false;
                    self.frames_presented = self.frames_presented.saturating_add(1);
                    if self.staged_zero_copy_pending {
                        self.staged_zero_copy_pending = false;
                        self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
                    }
                }
                return PresenterRenderOutcome::Presented {
                    present_ms: t0.elapsed().as_secs_f64() * 1000.0,
                };
            }
            if is_device_lost_hr(hr) {
                return match self.rebuild_after_device_loss() {
                    Ok(new_ctx) => PresenterRenderOutcome::DeviceLost { new_ctx },
                    Err(e) => PresenterRenderOutcome::FallbackToCpu(format!(
                        "D3D11 device-lost rebuild failed: {e}"
                    )),
                };
            }
            PresenterRenderOutcome::FallbackToCpu(format!(
                "IDXGISwapChain::Present failed: HRESULT 0x{:08x}",
                hr as u32
            ))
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
                device_gen: self.device_gen,
                zero_copy_frames: self.zero_copy_frames,
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use native::WinD3d11Presenter;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d3d11_swapchain_invariants_and_present_tearing_contract() {
        assert_eq!(SWAPCHAIN_BUFFER_COUNT, 5);
        assert_eq!(SWAPCHAIN_MAX_FRAME_LATENCY, 2);
        assert_eq!(
            swapchain_flags(true),
            DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT | DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING
        );
        assert_eq!(
            swapchain_flags(false),
            DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT
        );

        // DXGI_PRESENT_ALLOW_TEARING MUST ONLY pair with SyncInterval=0 in windowed/borderless mode.
        assert_eq!(present_params(true, false), (0, DXGI_PRESENT_ALLOW_TEARING));
        assert_eq!(present_params(true, true), (1, 0));
        assert_eq!(present_params(false, false), (1, 0));
        assert_eq!(present_params(false, true), (1, 0));

        // Zero-copy NV12 & P010 SRV view formats.
        assert_eq!(
            srv_formats_for_dxgi_video(DXGI_FORMAT_NV12).unwrap(),
            (DXGI_FORMAT_R8_UNORM, DXGI_FORMAT_R8G8_UNORM)
        );
        assert_eq!(
            srv_formats_for_dxgi_video(DXGI_FORMAT_P010).unwrap(),
            (DXGI_FORMAT_R16_UNORM, DXGI_FORMAT_R16G16_UNORM)
        );
        assert!(srv_formats_for_dxgi_video(999).is_err());

        // Device-lost HRESULT detection.
        assert!(is_device_lost_hr(DXGI_ERROR_DEVICE_REMOVED));
        assert!(is_device_lost_hr(DXGI_ERROR_DEVICE_RESET));
        assert!(!is_device_lost_hr(0));
    }

    #[test]
    fn hlsl_shader_contains_all_required_entry_points_and_passes() {
        for sym in [
            "vs_fullscreen",
            "vs_quad",
            "ps_video",
            "ps_quad",
            "ps_kawase_blur",
            "ps_hud_backdrop_composite",
            "lanczos2_weights",
            "yuv_to_srgb",
            "sd_rounded_box",
            "tex_tiles",
        ] {
            assert!(
                HLSL_VIDEO_SHADER.contains(sym),
                "HLSL shader missing required symbol: {sym}"
            );
        }
    }
}
