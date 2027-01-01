// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Linux Zero-Copy EGL/GLES2+3 + VA-API DMA-BUF Presenter.
//!
//! Architecture & invariants:
//! - Dynamic `dlopen` (`libloading = "0.8"`) of `libEGL.so.1` and `libGLESv2.so.2` with ZERO
//!   compile-time C `-dev` headers.
//! - Refuses software GL renderers (`llvmpipe`, `softpipe`, `swrast`, `swiftshader`) so
//!   headless CI / non-GPU Linux falls back cleanly to the `x11rb` software presenter.
//! - Probes `eglQueryDmaBufFormatsEXT` / `eglQueryDmaBufModifiersEXT` and exposes verified
//!   `(fourcc, modifier)` pairs in `GpuDecodeContext::EglDmaBuf { supported_modifiers }`.
//! - Zero-copy `DecodedFrameBacking::DmaBuf(lease)`: imports separate Y/UV planes via
//!   `eglCreateImageKHR(EGL_LINUX_DMA_BUF_EXT)` with exact fd/offset/pitch/modifier ->
//!   `glEGLImageTargetTexture2DOES` and retains BOTH the `EGLImageKHR` handles AND the
//!   `DmaBufSurfaceLease` (holding `OwnedFd` + pinned VA-API `AVFrame`) until
//!   `glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE)` signals (or `glFinish` on GLES 2.0).
//! - CPU-frame GPU upload (`GL_R8`/`GL_RG8`/`GL_RGBA` or GLES2 `GL_LUMINANCE`/`GL_LUMINANCE_ALPHA`
//!   plus 10-bit `P010Packed8`), single-pass GLSL ES shader (1:1 point vs normalized Lanczos-2,
//!   BT.601/709/2020 × Full/Limited, persistent 64x64 lossless tile overlay), premultiplied
//!   GPU cursor quad, and conditional 2-pass Kawase blur + Sequoia HUD overlay bypassed 100%
//!   when `hud.is_none()` or `!hud.is_visible()` / `!hud.should_blur()`.

#![allow(dead_code)]

pub const DRM_FORMAT_R8: u32 = u32::from_le_bytes(*b"R8  ");
pub const DRM_FORMAT_GR88: u32 = u32::from_le_bytes(*b"GR88");
pub const DRM_FORMAT_R16: u32 = u32::from_le_bytes(*b"R16 ");
pub const DRM_FORMAT_GR1616: u32 = u32::from_le_bytes(*b"GR32");
pub const DRM_FORMAT_NV12: u32 = u32::from_le_bytes(*b"NV12");
pub const DRM_FORMAT_P010: u32 = u32::from_le_bytes(*b"P010");
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;

/// True iff the OpenGL ES renderer/vendor identifies a CPU software rasterizer that must
/// be refused in favor of the pure-Rust `x11rb` software presenter.
pub fn is_software_gl_renderer(renderer: &str, vendor: &str) -> bool {
    let r = renderer.to_ascii_lowercase();
    let v = vendor.to_ascii_lowercase();
    for needle in [
        "llvmpipe",
        "softpipe",
        "swrast",
        "swiftshader",
        "lavapipe",
        "microsoft basic render",
    ] {
        if r.contains(needle) || v.contains(needle) {
            return true;
        }
    }
    false
}

/// Check whether an EGL or GLES space-delimited extension string advertises `ext`.
pub fn has_gl_extension(ext_list: &str, ext: &str) -> bool {
    ext_list.split_ascii_whitespace().any(|e| e == ext)
}

/// Resolve separate-plane DRM FourCCs `(plane0_fourcc, plane1_fourcc)` for DMA-BUF import.
pub fn separate_plane_fourccs(drm_fourcc: u32) -> Result<(u32, u32, bool), String> {
    match drm_fourcc {
        DRM_FORMAT_NV12 => Ok((DRM_FORMAT_R8, DRM_FORMAT_GR88, false)),
        DRM_FORMAT_P010 => Ok((DRM_FORMAT_R16, DRM_FORMAT_GR1616, true)),
        other => Err(format!("unsupported DMA-BUF FourCC: 0x{other:08x}")),
    }
}

/// Shared fullscreen vertex shader (GLSL ES 1.00 — compatible with both GLES 2.0 and 3.0).
///
/// Outputs BOTH `v_uv` (top-left origin for CPU/video textures) and `v_fbo_uv` (bottom-left
/// OpenGL FBO orientation so offscreen Kawase blur targets stay strictly right-side-up!).
pub const GLSL_ES_FULLSCREEN_VS: &str = r#"#version 100
attribute vec2 a_pos;
varying vec2 v_uv;
varying vec2 v_fbo_uv;
void main() {
    gl_Position = vec4(a_pos, 0.0, 1.0);
    v_uv = vec2(a_pos.x * 0.5 + 0.5, 0.5 - a_pos.y * 0.5);
    v_fbo_uv = a_pos * 0.5 + 0.5;
}
"#;

/// Screen-space premultiplied quad vertex shader (cursor & Sequoia HUD).
/// Declares explicit `highp float` matching `GLSL_ES_QUAD_FS` (`u_win_opacity` precision match!).
pub const GLSL_ES_QUAD_VS: &str = r#"#version 100
precision highp float;
attribute vec2 a_pos;
uniform highp vec4 u_rect_px;
uniform highp vec4 u_win_opacity;
uniform highp vec4 u_uv_rect;
varying vec2 v_uv;
void main() {
    vec2 c = vec2(a_pos.x * 0.5 + 0.5, 0.5 - a_pos.y * 0.5);
    vec2 px = u_rect_px.xy + c * u_rect_px.zw;
    vec2 ndc;
    ndc.x = (px.x / max(u_win_opacity.x, 1.0)) * 2.0 - 1.0;
    ndc.y = 1.0 - (px.y / max(u_win_opacity.y, 1.0)) * 2.0;
    gl_Position = vec4(ndc, 0.0, 1.0);
    v_uv = u_uv_rect.xy + c * u_uv_rect.zw;
}
"#;

/// Single-pass video fragment shader (GLSL ES 1.00) supporting NV12, P010, P010Packed8,
/// YUV420P/422P/444P, RGBA/BGRA, BT.601/709/2020 × Full/Limited, 1:1 point vs normalized
/// 4x4 Lanczos-2 scaling (including packed 10-bit P010), exact odd-dimension chroma crop,
/// and premultiplied persistent 64x64 lossless tile overlay.
pub const GLSL_ES_VIDEO_FS: &str = r#"#version 100
precision highp float;
precision highp sampler2D;

varying vec2 v_uv;

uniform vec4 u_color_r;
uniform vec4 u_color_g;
uniform vec4 u_color_b;
uniform vec4 u_crop_uv;
uniform vec4 u_coded_info;
uniform vec4 u_display_info;
uniform vec4 u_viewport_rect;
uniform vec4 u_chroma_crop_uv;
uniform vec4 u_chroma_info;
uniform vec4 u_chroma_clamp_uv;
uniform vec4 u_flags; // [fmt, use_point, tile_overlay, uv_in_la_alpha]

uniform highp sampler2D u_tex0;
uniform highp sampler2D u_tex1;
uniform highp sampler2D u_tex2;
uniform highp sampler2D u_tex_tiles;

float lanczos2_scalar(float x) {
    float ax = abs(x);
    if (ax < 1e-5) return 1.0;
    if (ax >= 2.0) return 0.0;
    float pix = 3.14159265359 * ax;
    float pix2 = 0.5 * pix;
    return (sin(pix) / pix) * (sin(pix2) / pix2);
}

vec4 lanczos2_weights(float f) {
    vec4 w = vec4(
        lanczos2_scalar(f + 1.0),
        lanczos2_scalar(f),
        lanczos2_scalar(1.0 - f),
        lanczos2_scalar(2.0 - f)
    );
    float s = w.x + w.y + w.z + w.w;
    return (abs(s) < 1e-6) ? vec4(0.0, 1.0, 0.0, 0.0) : (w / s);
}

float sample_luma_lanczos2(highp sampler2D tex, vec2 uv, vec2 uv_min, vec2 uv_max, vec4 size_info) {
    vec2 texel = uv * size_info.zw - 0.5;
    vec2 base = floor(texel);
    vec2 frac_p = texel - base;
    vec4 wx = lanczos2_weights(frac_p.x);
    vec4 wy = lanczos2_weights(frac_p.y);
    float acc = 0.0;
    for (int j = -1; j <= 2; ++j) {
        float row = 0.0;
        float v = clamp((base.y + float(j) + 0.5) * size_info.y, uv_min.y, uv_max.y);
        for (int i = -1; i <= 2; ++i) {
            float u = clamp((base.x + float(i) + 0.5) * size_info.x, uv_min.x, uv_max.x);
            float sv = texture2D(tex, vec2(u, v)).r;
            float wxi = (i == -1) ? wx.x : ((i == 0) ? wx.y : ((i == 1) ? wx.z : wx.w));
            row += sv * wxi;
        }
        float wyj = (j == -1) ? wy.x : ((j == 0) ? wy.y : ((j == 1) ? wy.z : wy.w));
        acc += row * wyj;
    }
    return acc;
}

float decode_p010_packed_luma_tap(highp sampler2D tex, vec2 uv, bool uv_in_la) {
    vec4 lh = texture2D(tex, uv);
    float hi = uv_in_la ? lh.a : lh.g;
    return (lh.r + hi * 256.0) * (255.0 / 65535.0);
}

float sample_p010_packed8_luma_lanczos2(highp sampler2D tex, vec2 uv, vec2 uv_min, vec2 uv_max, bool uv_in_la) {
    vec2 texel = uv * u_coded_info.zw - 0.5;
    vec2 base = floor(texel);
    vec2 frac_p = texel - base;
    vec4 wx = lanczos2_weights(frac_p.x);
    vec4 wy = lanczos2_weights(frac_p.y);
    float acc = 0.0;
    for (int j = -1; j <= 2; ++j) {
        float row = 0.0;
        float v = clamp((base.y + float(j) + 0.5) * u_coded_info.y, uv_min.y, uv_max.y);
        for (int i = -1; i <= 2; ++i) {
            float u = clamp((base.x + float(i) + 0.5) * u_coded_info.x, uv_min.x, uv_max.x);
            float sv = decode_p010_packed_luma_tap(tex, vec2(u, v), uv_in_la);
            float wxi = (i == -1) ? wx.x : ((i == 0) ? wx.y : ((i == 1) ? wx.z : wx.w));
            row += sv * wxi;
        }
        float wyj = (j == -1) ? wy.x : ((j == 0) ? wy.y : ((j == 1) ? wy.z : wy.w));
        acc += row * wyj;
    }
    return acc;
}

vec2 decode_p010_packed_chroma_tap(highp sampler2D tex, vec2 uv) {
    vec4 lh = texture2D(tex, uv);
    float u_val = (lh.r + lh.g * 256.0) * (255.0 / 65535.0);
    float v_val = (lh.b + lh.a * 256.0) * (255.0 / 65535.0);
    return vec2(u_val, v_val);
}

vec2 sample_p010_packed8_chroma_linear(highp sampler2D tex, vec2 uv, vec2 uv_min, vec2 uv_max) {
    vec2 texel = uv * u_chroma_info.zw - 0.5;
    vec2 base = floor(texel);
    vec2 f = texel - base;
    vec2 uv00 = clamp((base + vec2(0.5, 0.5)) * u_chroma_info.xy, uv_min, uv_max);
    vec2 uv10 = clamp((base + vec2(1.5, 0.5)) * u_chroma_info.xy, uv_min, uv_max);
    vec2 uv01 = clamp((base + vec2(0.5, 1.5)) * u_chroma_info.xy, uv_min, uv_max);
    vec2 uv11 = clamp((base + vec2(1.5, 1.5)) * u_chroma_info.xy, uv_min, uv_max);
    vec2 c0 = mix(decode_p010_packed_chroma_tap(tex, uv00), decode_p010_packed_chroma_tap(tex, uv10), f.x);
    vec2 c1 = mix(decode_p010_packed_chroma_tap(tex, uv01), decode_p010_packed_chroma_tap(tex, uv11), f.x);
    return mix(c0, c1, f.y);
}

vec3 sample_rgb_lanczos2(highp sampler2D tex, vec2 uv, vec2 uv_min, vec2 uv_max) {
    vec2 texel = uv * u_coded_info.zw - 0.5;
    vec2 base = floor(texel);
    vec2 frac_p = texel - base;
    vec4 wx = lanczos2_weights(frac_p.x);
    vec4 wy = lanczos2_weights(frac_p.y);
    vec3 acc = vec3(0.0);
    for (int j = -1; j <= 2; ++j) {
        vec3 row = vec3(0.0);
        float v = clamp((base.y + float(j) + 0.5) * u_coded_info.y, uv_min.y, uv_max.y);
        for (int i = -1; i <= 2; ++i) {
            float u = clamp((base.x + float(i) + 0.5) * u_coded_info.x, uv_min.x, uv_max.x);
            vec3 sv = texture2D(tex, vec2(u, v)).rgb;
            float wxi = (i == -1) ? wx.x : ((i == 0) ? wx.y : ((i == 1) ? wx.z : wx.w));
            row += sv * wxi;
        }
        float wyj = (j == -1) ? wy.x : ((j == 0) ? wy.y : ((j == 1) ? wy.z : wy.w));
        acc += row * wyj;
    }
    return acc;
}

vec3 yuv_to_srgb(float y_raw, float u_raw, float v_raw) {
    float y = (u_color_b.w > 0.5) ? max(y_raw - u_color_r.w, 0.0) : y_raw;
    float cb = u_raw - u_color_g.w;
    float cr = v_raw - u_color_g.w;
    vec3 ycc = vec3(y, cb, cr);
    return clamp(vec3(
        dot(u_color_r.xyz, ycc),
        dot(u_color_g.xyz, ycc),
        dot(u_color_b.xyz, ycc)
    ), 0.0, 1.0);
}

void main() {
    vec2 rel = (v_uv - u_viewport_rect.xy) / max(u_viewport_rect.zw, vec2(1e-6));
    if (rel.x < 0.0 || rel.x >= 1.0 || rel.y < 0.0 || rel.y >= 1.0) {
        gl_FragColor = vec4(16.0 / 255.0, 18.0 / 255.0, 22.0 / 255.0, 1.0);
        return;
    }

    vec2 tex_uv = mix(u_crop_uv.xy, u_crop_uv.zw, rel);
    vec2 half_luma = 0.5 * u_coded_info.xy;
    vec2 luma_min = u_crop_uv.xy + half_luma;
    vec2 luma_max = max(luma_min, u_crop_uv.zw - half_luma);
    vec2 clamped_luma_uv = clamp(tex_uv, luma_min, luma_max);

    vec2 c_uv_raw = mix(u_chroma_crop_uv.xy, u_chroma_crop_uv.zw, rel);
    vec2 cmin = u_chroma_clamp_uv.xy;
    vec2 cmax = u_chroma_clamp_uv.zw;
    vec2 cuv = clamp(c_uv_raw, cmin, cmax);

    float fmt = u_flags.x;
    bool use_point = (u_flags.y > 0.5);
    bool uv_in_la = (u_flags.w > 0.5);
    vec3 rgb = vec3(0.0);

    if (fmt < 1.5) {
        // RGBA (0) or BGRA (1)
        vec3 s = use_point
            ? texture2D(u_tex0, clamped_luma_uv).rgb
            : clamp(sample_rgb_lanczos2(u_tex0, clamped_luma_uv, luma_min, luma_max), 0.0, 1.0);
        rgb = (fmt > 0.5) ? s.bgr : s;
    } else if (fmt < 3.5) {
        // NV12 (2) or native highp R16/RG16 P010 (3)
        float y_val = use_point
            ? texture2D(u_tex0, clamped_luma_uv).r
            : sample_luma_lanczos2(u_tex0, clamped_luma_uv, luma_min, luma_max, u_coded_info);
        vec4 uv_sample = texture2D(u_tex1, cuv);
        float u_val = uv_sample.r;
        float v_val = uv_in_la ? uv_sample.a : uv_sample.g;
        rgb = yuv_to_srgb(y_val, u_val, v_val);
    } else if (fmt > 6.5) {
        // P010Packed8 (7): reconstructs exact 16-bit taps for BOTH point and Lanczos-2 scaling!
        float y_val = use_point
            ? decode_p010_packed_luma_tap(u_tex0, clamped_luma_uv, uv_in_la)
            : sample_p010_packed8_luma_lanczos2(u_tex0, clamped_luma_uv, luma_min, luma_max, uv_in_la);
        vec2 uv_val = use_point
            ? decode_p010_packed_chroma_tap(u_tex1, cuv)
            : sample_p010_packed8_chroma_linear(u_tex1, cuv, cmin, cmax);
        rgb = yuv_to_srgb(y_val, uv_val.x, uv_val.y);
    } else {
        // Planar YUV420P (4), YUV422P (5), YUV444P (6)
        float y_val = use_point
            ? texture2D(u_tex0, clamped_luma_uv).r
            : sample_luma_lanczos2(u_tex0, clamped_luma_uv, luma_min, luma_max, u_coded_info);
        float u_val = (fmt > 5.5 && !use_point)
            ? sample_luma_lanczos2(u_tex1, cuv, cmin, cmax, u_chroma_info)
            : texture2D(u_tex1, cuv).r;
        float v_val = (fmt > 5.5 && !use_point)
            ? sample_luma_lanczos2(u_tex2, cuv, cmin, cmax, u_chroma_info)
            : texture2D(u_tex2, cuv).r;
        rgb = yuv_to_srgb(y_val, u_val, v_val);
    }

    if (u_flags.z > 0.5) {
        vec2 tile_half = 0.5 * u_display_info.zw;
        vec2 tuv = clamp(rel, tile_half, max(tile_half, 1.0 - tile_half));
        vec4 tile = texture2D(u_tex_tiles, tuv);
        // Persistent tile texture stores opaque tiles over transparent [0,0,0,0] -> premul-over.
        rgb = clamp(tile.rgb + rgb * (1.0 - tile.a), 0.0, 1.0);
    }

    gl_FragColor = vec4(rgb, 1.0);
}
"#;

/// Premultiplied quad fragment shader (cursor & Sequoia HUD surface).
/// Explicitly matches `GLSL_ES_QUAD_VS` `highp` precision on `u_win_opacity`!
pub const GLSL_ES_QUAD_FS: &str = r#"#version 100
precision highp float;
precision highp sampler2D;
varying vec2 v_uv;
uniform highp vec4 u_win_opacity;
uniform highp sampler2D u_tex0;
void main() {
    gl_FragColor = texture2D(u_tex0, v_uv) * u_win_opacity.z;
}
"#;

/// 4-tap clamped Kawase blur pass fragment shader (samples FBO-oriented `v_fbo_uv`).
pub const GLSL_ES_KAWASE_FS: &str = r#"#version 100
precision highp float;
precision highp sampler2D;
varying vec2 v_fbo_uv;
uniform vec4 u_texel_offset;
uniform highp sampler2D u_tex0;
void main() {
    vec2 texel = u_texel_offset.xy;
    vec2 d = texel * (u_texel_offset.z + 0.5);
    vec2 uv_min = 0.5 * texel;
    vec2 uv_max = max(uv_min, 1.0 - uv_min);
    vec4 acc = vec4(0.0);
    acc += texture2D(u_tex0, clamp(v_fbo_uv + vec2(-d.x, -d.y), uv_min, uv_max));
    acc += texture2D(u_tex0, clamp(v_fbo_uv + vec2( d.x, -d.y), uv_min, uv_max));
    acc += texture2D(u_tex0, clamp(v_fbo_uv + vec2(-d.x,  d.y), uv_min, uv_max));
    acc += texture2D(u_tex0, clamp(v_fbo_uv + vec2( d.x,  d.y), uv_min, uv_max));
    gl_FragColor = acc * 0.25;
}
"#;

/// Sequoia rounded-rect frosted-glass backdrop composite fragment shader.
pub const GLSL_ES_HUD_COMPOSITE_FS: &str = r#"#version 100
precision highp float;
precision highp sampler2D;
varying vec2 v_uv;
varying vec2 v_fbo_uv;
uniform vec4 u_texel_offset;
uniform vec4 u_capsule_rect;
uniform vec4 u_popover_rect;
uniform vec4 u_blur_params; // [win_w, win_h, corner_radius, has_popover]
uniform highp sampler2D u_tex_scene;
uniform highp sampler2D u_tex_blur;

float sd_rounded_box(vec2 p, vec4 rect, float r) {
    vec2 half_ext = max(rect.zw * 0.5, vec2(0.0));
    vec2 center = rect.xy + half_ext;
    float rad = min(r, min(half_ext.x, half_ext.y));
    vec2 q = abs(p - center) - (half_ext - rad);
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - rad;
}

void main() {
    vec4 scene = texture2D(u_tex_scene, v_fbo_uv);
    vec2 px = v_uv * u_blur_params.xy;
    float d = sd_rounded_box(px, u_capsule_rect, u_blur_params.z);
    if (u_blur_params.w > 0.5) {
        d = min(d, sd_rounded_box(px, u_popover_rect, min(u_blur_params.z, 12.0)));
    }
    float mask = clamp(0.5 - d, 0.0, 1.0) * u_texel_offset.w;
    if (mask <= 0.001) {
        gl_FragColor = scene;
        return;
    }
    vec4 blurred = texture2D(u_tex_blur, v_fbo_uv);
    vec3 glass = mix(blurred.rgb, vec3(0.09, 0.10, 0.12), 0.28);
    gl_FragColor = vec4(mix(scene.rgb, glass, mask), 1.0);
}
"#;

#[cfg(target_os = "linux")]
mod native {
    use std::collections::VecDeque;
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
    use std::ptr;
    use std::sync::Arc;
    use std::time::Instant;

    use libloading::Library;
    use meshharbor_rc_viewer_core::datachannels::{CursorMsg, LosslessTileBatch};
    use meshharbor_rc_viewer_core::decode::{
        DRM_FORMAT_MOD_INVALID, DecodedFrameBacking, DecodedVideoFrame, DmaBufSurfaceLease,
        GpuDecodeContext, PixelLayout, RawPlaneView, validate_planes,
    };
    use meshharbor_rc_viewer_core::{
        HudRenderPacket, PresentedFrameSummary, PresenterRenderOutcome, PresenterStepOutcome,
        ScalingMode, VideoPresenter,
    };

    use super::{
        DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_NV12, DRM_FORMAT_P010, DRM_FORMAT_R8, DRM_FORMAT_R16,
        DRM_FORMAT_GR88, DRM_FORMAT_GR1616, GLSL_ES_FULLSCREEN_VS, GLSL_ES_HUD_COMPOSITE_FS,
        GLSL_ES_KAWASE_FS, GLSL_ES_QUAD_FS, GLSL_ES_QUAD_VS, GLSL_ES_VIDEO_FS, has_gl_extension,
        is_software_gl_renderer, separate_plane_fourccs,
    };
    use crate::presenter::gpu::{
        BlurCompositeUniformBlock, HudCompositePlan, LETTERBOX_BG_RGBA, MAX_OVERLAY_UPLOAD_RETRIES,
        PRESENT_DEFERRED_MS, PersistentTileState, QuadUniformBlock, VideoUniformBlock,
        YuvColorMatrix, compute_clipped_cursor_quad, compute_hud_target_rect,
        premultiply_bgra_to_rgba, shader_format_for_layout,
    };
    use crate::presenter::{CursorOverlayState, PlatformSurfaceHandles, ViewportMapping};

    type EglDisplay = *mut c_void;
    type EglSurface = *mut c_void;
    type EglContext = *mut c_void;
    type EglConfig = *mut c_void;
    type EglImageKhr = *mut c_void;
    type EglBoolean = c_uint;
    type EglInt = i32;
    type EglEnum = c_uint;
    type GlSync = *mut c_void;

    const EGL_TRUE: EglBoolean = 1;
    const EGL_FALSE: EglBoolean = 0;
    const EGL_NONE: EglInt = 0x3038;
    const EGL_RED_SIZE: EglInt = 0x3024;
    const EGL_GREEN_SIZE: EglInt = 0x3023;
    const EGL_BLUE_SIZE: EglInt = 0x3022;
    const EGL_SURFACE_TYPE: EglInt = 0x3033;
    const EGL_WINDOW_BIT: EglInt = 0x0004;
    const EGL_RENDERABLE_TYPE: EglInt = 0x3040;
    const EGL_OPENGL_ES2_BIT: EglInt = 0x0004;
    const EGL_OPENGL_ES3_BIT: EglInt = 0x0040;
    const EGL_OPENGL_ES_API: EglEnum = 0x30A0;
    const EGL_CONTEXT_CLIENT_VERSION: EglInt = 0x3098;
    const EGL_EXTENSIONS: EglInt = 0x3055;
    const EGL_LINUX_DMA_BUF_EXT: EglEnum = 0x3270;
    const EGL_WIDTH: EglInt = 0x3057;
    const EGL_HEIGHT: EglInt = 0x3056;
    const EGL_LINUX_DRM_FOURCC_EXT: EglInt = 0x3271;
    const EGL_DMA_BUF_PLANE0_FD_EXT: EglInt = 0x3272;
    const EGL_DMA_BUF_PLANE0_OFFSET_EXT: EglInt = 0x3273;
    const EGL_DMA_BUF_PLANE0_PITCH_EXT: EglInt = 0x3274;
    const EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT: EglInt = 0x3443;
    const EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT: EglInt = 0x3444;

    const GL_TEXTURE_2D: u32 = 0x0DE1;
    const GL_TEXTURE0: u32 = 0x84C0;
    const GL_UNSIGNED_BYTE: u32 = 0x1401;
    const GL_UNSIGNED_SHORT: u32 = 0x1403;
    const GL_FLOAT: u32 = 0x1406;
    const GL_TRIANGLES: u32 = 0x0004;
    const GL_BLEND: u32 = 0x0BE2;
    const GL_ONE: u32 = 1;
    const GL_ONE_MINUS_SRC_ALPHA: u32 = 0x0303;
    const GL_COLOR_BUFFER_BIT: u32 = 0x4000;
    const GL_ARRAY_BUFFER: u32 = 0x8892;
    const GL_STATIC_DRAW: u32 = 0x88E4;
    const GL_VERTEX_SHADER: u32 = 0x8B31;
    const GL_FRAGMENT_SHADER: u32 = 0x8B30;
    const GL_COMPILE_STATUS: u32 = 0x8B81;
    const GL_LINK_STATUS: u32 = 0x8B82;
    const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
    const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
    const GL_TEXTURE_WRAP_S: u32 = 0x2802;
    const GL_TEXTURE_WRAP_T: u32 = 0x2803;
    const GL_NEAREST: i32 = 0x2600;
    const GL_LINEAR: i32 = 0x2601;
    const GL_CLAMP_TO_EDGE: i32 = 0x812F;
    const GL_UNPACK_ALIGNMENT: u32 = 0x0CF5;
    const GL_RGBA: u32 = 0x1908;
    const GL_RED: u32 = 0x1903;
    const GL_RG: u32 = 0x8227;
    const GL_R8: u32 = 0x8229;
    const GL_RG8: u32 = 0x822B;
    const GL_R16_EXT: u32 = 0x822A;
    const GL_RG16_EXT: u32 = 0x822C;
    const GL_LUMINANCE: u32 = 0x1909;
    const GL_LUMINANCE_ALPHA: u32 = 0x190A;
    const GL_FRAMEBUFFER: u32 = 0x8D40;
    const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
    const GL_FRAMEBUFFER_COMPLETE: u32 = 0x8CD5;
    const GL_VENDOR: u32 = 0x1F00;
    const GL_RENDERER: u32 = 0x1F01;
    const GL_VERSION: u32 = 0x1F02;
    const GL_EXTENSIONS: u32 = 0x1F03;
    const GL_NO_ERROR: u32 = 0;
    const GL_HIGH_FLOAT: u32 = 0x8DF2;
    const GL_SYNC_GPU_COMMANDS_COMPLETE: u32 = 0x9117;
    const GL_SYNC_FLUSH_COMMANDS_BIT: u32 = 0x0001;
    const GL_ALREADY_SIGNALED: u32 = 0x911A;
    const GL_CONDITION_SATISFIED: u32 = 0x911C;
    const MAX_IN_FLIGHT_DMABUFS: usize = 3;
    const FENCE_WAIT_TIMEOUT_NS: u64 = 50_000_000; // 50 ms bounded wait

    type FnEglGetDisplay = unsafe extern "C" fn(*mut c_void) -> EglDisplay;
    type FnEglInitialize = unsafe extern "C" fn(EglDisplay, *mut EglInt, *mut EglInt) -> EglBoolean;
    type FnEglTerminate = unsafe extern "C" fn(EglDisplay) -> EglBoolean;
    type FnEglBindApi = unsafe extern "C" fn(EglEnum) -> EglBoolean;
    type FnEglChooseConfig = unsafe extern "C" fn(
        EglDisplay,
        *const EglInt,
        *mut EglConfig,
        EglInt,
        *mut EglInt,
    ) -> EglBoolean;
    type FnEglCreateWindowSurface = unsafe extern "C" fn(
        EglDisplay,
        EglConfig,
        usize,
        *const EglInt,
    ) -> EglSurface;
    type FnEglCreateContext = unsafe extern "C" fn(
        EglDisplay,
        EglConfig,
        EglContext,
        *const EglInt,
    ) -> EglContext;
    type FnEglMakeCurrent =
        unsafe extern "C" fn(EglDisplay, EglSurface, EglSurface, EglContext) -> EglBoolean;
    type FnEglSwapBuffers = unsafe extern "C" fn(EglDisplay, EglSurface) -> EglBoolean;
    type FnEglSwapInterval = unsafe extern "C" fn(EglDisplay, EglInt) -> EglBoolean;
    type FnEglDestroySurface = unsafe extern "C" fn(EglDisplay, EglSurface) -> EglBoolean;
    type FnEglDestroyContext = unsafe extern "C" fn(EglDisplay, EglContext) -> EglBoolean;
    type FnEglQueryString = unsafe extern "C" fn(EglDisplay, EglInt) -> *const c_char;
    type FnEglGetProcAddress = unsafe extern "C" fn(*const c_char) -> *const c_void;
    type FnEglQueryDmaBufFormatsExt =
        unsafe extern "C" fn(EglDisplay, EglInt, *mut EglInt, *mut EglInt) -> EglBoolean;
    type FnEglQueryDmaBufModifiersExt = unsafe extern "C" fn(
        EglDisplay,
        EglInt,
        EglInt,
        *mut u64,
        *mut EglBoolean,
        *mut EglInt,
    ) -> EglBoolean;
    type FnEglCreateImageKhr = unsafe extern "C" fn(
        EglDisplay,
        EglContext,
        EglEnum,
        *mut c_void,
        *const EglInt,
    ) -> EglImageKhr;
    type FnEglDestroyImageKhr = unsafe extern "C" fn(EglDisplay, EglImageKhr) -> EglBoolean;
    type FnGlEglImageTargetTex2DOes = unsafe extern "C" fn(u32, EglImageKhr);

    type FnGlGetString = unsafe extern "C" fn(u32) -> *const c_char;
    type FnGlGetError = unsafe extern "C" fn() -> u32;
    type FnGlGetShaderPrecisionFormat = unsafe extern "C" fn(u32, u32, *mut i32, *mut i32);
    type FnGlViewport = unsafe extern "C" fn(i32, i32, i32, i32);
    type FnGlClearColor = unsafe extern "C" fn(f32, f32, f32, f32);
    type FnGlClear = unsafe extern "C" fn(u32);
    type FnGlEnable = unsafe extern "C" fn(u32);
    type FnGlDisable = unsafe extern "C" fn(u32);
    type FnGlBlendFunc = unsafe extern "C" fn(u32, u32);
    type FnGlCreateShader = unsafe extern "C" fn(u32) -> u32;
    type FnGlShaderSource = unsafe extern "C" fn(u32, i32, *const *const c_char, *const i32);
    type FnGlCompileShader = unsafe extern "C" fn(u32);
    type FnGlGetShaderiv = unsafe extern "C" fn(u32, u32, *mut i32);
    type FnGlGetShaderInfoLog = unsafe extern "C" fn(u32, i32, *mut i32, *mut c_char);
    type FnGlDeleteShader = unsafe extern "C" fn(u32);
    type FnGlCreateProgram = unsafe extern "C" fn() -> u32;
    type FnGlAttachShader = unsafe extern "C" fn(u32, u32);
    type FnGlLinkProgram = unsafe extern "C" fn(u32);
    type FnGlGetProgramiv = unsafe extern "C" fn(u32, u32, *mut i32);
    type FnGlGetProgramInfoLog = unsafe extern "C" fn(u32, i32, *mut i32, *mut c_char);
    type FnGlDeleteProgram = unsafe extern "C" fn(u32);
    type FnGlUseProgram = unsafe extern "C" fn(u32);
    type FnGlGetUniformLocation = unsafe extern "C" fn(u32, *const c_char) -> i32;
    type FnGlGetAttribLocation = unsafe extern "C" fn(u32, *const c_char) -> i32;
    type FnGlUniform1i = unsafe extern "C" fn(i32, i32);
    type FnGlUniform4fv = unsafe extern "C" fn(i32, i32, *const f32);
    type FnGlGenTextures = unsafe extern "C" fn(i32, *mut u32);
    type FnGlDeleteTextures = unsafe extern "C" fn(i32, *const u32);
    type FnGlActiveTexture = unsafe extern "C" fn(u32);
    type FnGlBindTexture = unsafe extern "C" fn(u32, u32);
    type FnGlTexParameteri = unsafe extern "C" fn(u32, u32, i32);
    type FnGlTexImage2D = unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
    type FnGlTexSubImage2D =
        unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
    type FnGlPixelStorei = unsafe extern "C" fn(u32, i32);
    type FnGlGenBuffers = unsafe extern "C" fn(i32, *mut u32);
    type FnGlDeleteBuffers = unsafe extern "C" fn(i32, *const u32);
    type FnGlBindBuffer = unsafe extern "C" fn(u32, u32);
    type FnGlBufferData = unsafe extern "C" fn(u32, isize, *const c_void, u32);
    type FnGlEnableVertexAttribArray = unsafe extern "C" fn(u32);
    type FnGlVertexAttribPointer = unsafe extern "C" fn(u32, i32, u32, u8, i32, *const c_void);
    type FnGlDrawArrays = unsafe extern "C" fn(u32, i32, i32);
    type FnGlGenFramebuffers = unsafe extern "C" fn(i32, *mut u32);
    type FnGlDeleteFramebuffers = unsafe extern "C" fn(i32, *const u32);
    type FnGlBindFramebuffer = unsafe extern "C" fn(u32, u32);
    type FnGlFramebufferTexture2D = unsafe extern "C" fn(u32, u32, u32, u32, i32);
    type FnGlCheckFramebufferStatus = unsafe extern "C" fn(u32) -> u32;
    type FnGlFlush = unsafe extern "C" fn();
    type FnGlFinish = unsafe extern "C" fn();
    type FnGlFenceSync = unsafe extern "C" fn(u32, u32) -> GlSync;
    type FnGlClientWaitSync = unsafe extern "C" fn(GlSync, u32, u64) -> u32;
    type FnGlDeleteSync = unsafe extern "C" fn(GlSync);

    struct EglApi {
        _lib: Library,
        get_display: FnEglGetDisplay,
        initialize: FnEglInitialize,
        terminate: FnEglTerminate,
        bind_api: FnEglBindApi,
        choose_config: FnEglChooseConfig,
        create_window_surface: FnEglCreateWindowSurface,
        create_context: FnEglCreateContext,
        make_current: FnEglMakeCurrent,
        swap_buffers: FnEglSwapBuffers,
        swap_interval: FnEglSwapInterval,
        destroy_surface: FnEglDestroySurface,
        destroy_context: FnEglDestroyContext,
        query_string: FnEglQueryString,
        get_proc_address: FnEglGetProcAddress,
        query_dmabuf_formats: Option<FnEglQueryDmaBufFormatsExt>,
        query_dmabuf_modifiers: Option<FnEglQueryDmaBufModifiersExt>,
        create_image_khr: Option<FnEglCreateImageKhr>,
        destroy_image_khr: Option<FnEglDestroyImageKhr>,
        egl_image_target_tex2d: Option<FnGlEglImageTargetTex2DOes>,
    }

    impl EglApi {
        fn load() -> Result<Self, String> {
            let lib = unsafe { Library::new("libEGL.so.1") }
                .map_err(|e| format!("dlopen libEGL.so.1 failed: {e}"))?;
            unsafe {
                let get_proc_address: FnEglGetProcAddress =
                    *lib.get(b"eglGetProcAddress\0").map_err(|e| e.to_string())?;
                let load_opt = |name: &CStr| -> *const c_void { get_proc_address(name.as_ptr()) };
                let p_qfmt = load_opt(c"eglQueryDmaBufFormatsEXT");
                let p_qmod = load_opt(c"eglQueryDmaBufModifiersEXT");
                let p_cimg = load_opt(c"eglCreateImageKHR");
                let p_dimg = load_opt(c"eglDestroyImageKHR");
                let p_targ = load_opt(c"glEGLImageTargetTexture2DOES");

                Ok(Self {
                    get_display: *lib.get(b"eglGetDisplay\0").map_err(|e| e.to_string())?,
                    initialize: *lib.get(b"eglInitialize\0").map_err(|e| e.to_string())?,
                    terminate: *lib.get(b"eglTerminate\0").map_err(|e| e.to_string())?,
                    bind_api: *lib.get(b"eglBindAPI\0").map_err(|e| e.to_string())?,
                    choose_config: *lib.get(b"eglChooseConfig\0").map_err(|e| e.to_string())?,
                    create_window_surface: *lib
                        .get(b"eglCreateWindowSurface\0")
                        .map_err(|e| e.to_string())?,
                    create_context: *lib.get(b"eglCreateContext\0").map_err(|e| e.to_string())?,
                    make_current: *lib.get(b"eglMakeCurrent\0").map_err(|e| e.to_string())?,
                    swap_buffers: *lib.get(b"eglSwapBuffers\0").map_err(|e| e.to_string())?,
                    swap_interval: *lib.get(b"eglSwapInterval\0").map_err(|e| e.to_string())?,
                    destroy_surface: *lib.get(b"eglDestroySurface\0").map_err(|e| e.to_string())?,
                    destroy_context: *lib.get(b"eglDestroyContext\0").map_err(|e| e.to_string())?,
                    query_string: *lib.get(b"eglQueryString\0").map_err(|e| e.to_string())?,
                    get_proc_address,
                    query_dmabuf_formats: (!p_qfmt.is_null())
                        .then(|| std::mem::transmute_copy(&p_qfmt)),
                    query_dmabuf_modifiers: (!p_qmod.is_null())
                        .then(|| std::mem::transmute_copy(&p_qmod)),
                    create_image_khr: (!p_cimg.is_null())
                        .then(|| std::mem::transmute_copy(&p_cimg)),
                    destroy_image_khr: (!p_dimg.is_null())
                        .then(|| std::mem::transmute_copy(&p_dimg)),
                    egl_image_target_tex2d: (!p_targ.is_null())
                        .then(|| std::mem::transmute_copy(&p_targ)),
                    _lib: lib,
                })
            }
        }
    }

    #[derive(Clone, Copy)]
    struct GlSyncFns {
        fence_sync: FnGlFenceSync,
        client_wait_sync: FnGlClientWaitSync,
        delete_sync: FnGlDeleteSync,
    }

    struct GlesApi {
        _lib: Library,
        get_string: FnGlGetString,
        get_error: FnGlGetError,
        get_shader_precision_format: Option<FnGlGetShaderPrecisionFormat>,
        viewport: FnGlViewport,
        clear_color: FnGlClearColor,
        clear: FnGlClear,
        enable: FnGlEnable,
        disable: FnGlDisable,
        blend_func: FnGlBlendFunc,
        create_shader: FnGlCreateShader,
        shader_source: FnGlShaderSource,
        compile_shader: FnGlCompileShader,
        get_shaderiv: FnGlGetShaderiv,
        get_shader_info_log: FnGlGetShaderInfoLog,
        delete_shader: FnGlDeleteShader,
        create_program: FnGlCreateProgram,
        attach_shader: FnGlAttachShader,
        link_program: FnGlLinkProgram,
        get_programiv: FnGlGetProgramiv,
        get_program_info_log: FnGlGetProgramInfoLog,
        delete_program: FnGlDeleteProgram,
        use_program: FnGlUseProgram,
        get_uniform_location: FnGlGetUniformLocation,
        get_attrib_location: FnGlGetAttribLocation,
        uniform1i: FnGlUniform1i,
        uniform4fv: FnGlUniform4fv,
        gen_textures: FnGlGenTextures,
        delete_textures: FnGlDeleteTextures,
        active_texture: FnGlActiveTexture,
        bind_texture: FnGlBindTexture,
        tex_parameteri: FnGlTexParameteri,
        tex_image_2d: FnGlTexImage2D,
        tex_sub_image_2d: FnGlTexSubImage2D,
        pixel_storei: FnGlPixelStorei,
        gen_buffers: FnGlGenBuffers,
        delete_buffers: FnGlDeleteBuffers,
        bind_buffer: FnGlBindBuffer,
        buffer_data: FnGlBufferData,
        enable_vertex_attrib_array: FnGlEnableVertexAttribArray,
        vertex_attrib_pointer: FnGlVertexAttribPointer,
        draw_arrays: FnGlDrawArrays,
        gen_framebuffers: FnGlGenFramebuffers,
        delete_framebuffers: FnGlDeleteFramebuffers,
        bind_framebuffer: FnGlBindFramebuffer,
        framebuffer_texture_2d: FnGlFramebufferTexture2D,
        check_framebuffer_status: FnGlCheckFramebufferStatus,
        flush: FnGlFlush,
        finish: FnGlFinish,
        /// All-or-nothing GLES3 sync triad: `glFenceSync` is ONLY used when `glClientWaitSync`
        /// and `glDeleteSync` also resolved cleanly (P1-01).
        sync_fns: Option<GlSyncFns>,
    }

    impl GlesApi {
        fn load(egl: &EglApi) -> Result<Self, String> {
            let lib = unsafe { Library::new("libGLESv2.so.2") }
                .map_err(|e| format!("dlopen libGLESv2.so.2 failed: {e}"))?;
            unsafe {
                let p_fs = (egl.get_proc_address)(c"glFenceSync".as_ptr());
                let p_cw = (egl.get_proc_address)(c"glClientWaitSync".as_ptr());
                let p_ds = (egl.get_proc_address)(c"glDeleteSync".as_ptr());
                let fence_sync = (!p_fs.is_null())
                    .then(|| std::mem::transmute_copy(&p_fs))
                    .or_else(|| lib.get::<FnGlFenceSync>(b"glFenceSync\0").ok().map(|s| *s));
                let client_wait_sync = (!p_cw.is_null())
                    .then(|| std::mem::transmute_copy(&p_cw))
                    .or_else(|| {
                        lib.get::<FnGlClientWaitSync>(b"glClientWaitSync\0")
                            .ok()
                            .map(|s| *s)
                    });
                let delete_sync = (!p_ds.is_null())
                    .then(|| std::mem::transmute_copy(&p_ds))
                    .or_else(|| lib.get::<FnGlDeleteSync>(b"glDeleteSync\0").ok().map(|s| *s));
                let sync_fns = match (fence_sync, client_wait_sync, delete_sync) {
                    (Some(fence_sync), Some(client_wait_sync), Some(delete_sync)) => Some(GlSyncFns {
                        fence_sync,
                        client_wait_sync,
                        delete_sync,
                    }),
                    _ => None,
                };

                let get_shader_precision_format = lib
                    .get::<FnGlGetShaderPrecisionFormat>(b"glGetShaderPrecisionFormat\0")
                    .ok()
                    .map(|s| *s);

                Ok(Self {
                    get_string: *lib.get(b"glGetString\0").map_err(|e| e.to_string())?,
                    get_error: *lib.get(b"glGetError\0").map_err(|e| e.to_string())?,
                    get_shader_precision_format,
                    viewport: *lib.get(b"glViewport\0").map_err(|e| e.to_string())?,
                    clear_color: *lib.get(b"glClearColor\0").map_err(|e| e.to_string())?,
                    clear: *lib.get(b"glClear\0").map_err(|e| e.to_string())?,
                    enable: *lib.get(b"glEnable\0").map_err(|e| e.to_string())?,
                    disable: *lib.get(b"glDisable\0").map_err(|e| e.to_string())?,
                    blend_func: *lib.get(b"glBlendFunc\0").map_err(|e| e.to_string())?,
                    create_shader: *lib.get(b"glCreateShader\0").map_err(|e| e.to_string())?,
                    shader_source: *lib.get(b"glShaderSource\0").map_err(|e| e.to_string())?,
                    compile_shader: *lib.get(b"glCompileShader\0").map_err(|e| e.to_string())?,
                    get_shaderiv: *lib.get(b"glGetShaderiv\0").map_err(|e| e.to_string())?,
                    get_shader_info_log: *lib
                        .get(b"glGetShaderInfoLog\0")
                        .map_err(|e| e.to_string())?,
                    delete_shader: *lib.get(b"glDeleteShader\0").map_err(|e| e.to_string())?,
                    create_program: *lib.get(b"glCreateProgram\0").map_err(|e| e.to_string())?,
                    attach_shader: *lib.get(b"glAttachShader\0").map_err(|e| e.to_string())?,
                    link_program: *lib.get(b"glLinkProgram\0").map_err(|e| e.to_string())?,
                    get_programiv: *lib.get(b"glGetProgramiv\0").map_err(|e| e.to_string())?,
                    get_program_info_log: *lib
                        .get(b"glGetProgramInfoLog\0")
                        .map_err(|e| e.to_string())?,
                    delete_program: *lib.get(b"glDeleteProgram\0").map_err(|e| e.to_string())?,
                    use_program: *lib.get(b"glUseProgram\0").map_err(|e| e.to_string())?,
                    get_uniform_location: *lib
                        .get(b"glGetUniformLocation\0")
                        .map_err(|e| e.to_string())?,
                    get_attrib_location: *lib
                        .get(b"glGetAttribLocation\0")
                        .map_err(|e| e.to_string())?,
                    uniform1i: *lib.get(b"glUniform1i\0").map_err(|e| e.to_string())?,
                    uniform4fv: *lib.get(b"glUniform4fv\0").map_err(|e| e.to_string())?,
                    gen_textures: *lib.get(b"glGenTextures\0").map_err(|e| e.to_string())?,
                    delete_textures: *lib.get(b"glDeleteTextures\0").map_err(|e| e.to_string())?,
                    active_texture: *lib.get(b"glActiveTexture\0").map_err(|e| e.to_string())?,
                    bind_texture: *lib.get(b"glBindTexture\0").map_err(|e| e.to_string())?,
                    tex_parameteri: *lib.get(b"glTexParameteri\0").map_err(|e| e.to_string())?,
                    tex_image_2d: *lib.get(b"glTexImage2D\0").map_err(|e| e.to_string())?,
                    tex_sub_image_2d: *lib.get(b"glTexSubImage2D\0").map_err(|e| e.to_string())?,
                    pixel_storei: *lib.get(b"glPixelStorei\0").map_err(|e| e.to_string())?,
                    gen_buffers: *lib.get(b"glGenBuffers\0").map_err(|e| e.to_string())?,
                    delete_buffers: *lib.get(b"glDeleteBuffers\0").map_err(|e| e.to_string())?,
                    bind_buffer: *lib.get(b"glBindBuffer\0").map_err(|e| e.to_string())?,
                    buffer_data: *lib.get(b"glBufferData\0").map_err(|e| e.to_string())?,
                    enable_vertex_attrib_array: *lib
                        .get(b"glEnableVertexAttribArray\0")
                        .map_err(|e| e.to_string())?,
                    vertex_attrib_pointer: *lib
                        .get(b"glVertexAttribPointer\0")
                        .map_err(|e| e.to_string())?,
                    draw_arrays: *lib.get(b"glDrawArrays\0").map_err(|e| e.to_string())?,
                    gen_framebuffers: *lib
                        .get(b"glGenFramebuffers\0")
                        .map_err(|e| e.to_string())?,
                    delete_framebuffers: *lib
                        .get(b"glDeleteFramebuffers\0")
                        .map_err(|e| e.to_string())?,
                    bind_framebuffer: *lib
                        .get(b"glBindFramebuffer\0")
                        .map_err(|e| e.to_string())?,
                    framebuffer_texture_2d: *lib
                        .get(b"glFramebufferTexture2D\0")
                        .map_err(|e| e.to_string())?,
                    check_framebuffer_status: *lib
                        .get(b"glCheckFramebufferStatus\0")
                        .map_err(|e| e.to_string())?,
                    flush: *lib.get(b"glFlush\0").map_err(|e| e.to_string())?,
                    finish: *lib.get(b"glFinish\0").map_err(|e| e.to_string())?,
                    sync_fns,
                    _lib: lib,
                })
            }
        }
    }

    unsafe fn cstr_to_string(ptr: *const c_char) -> String {
        if ptr.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
        }
    }

    unsafe fn compile_gl_shader(gl: &GlesApi, kind: u32, src: &str) -> Result<u32, String> {
        let sh = unsafe { (gl.create_shader)(kind) };
        if sh == 0 {
            return Err("glCreateShader returned 0".to_string());
        }
        let ptr = src.as_ptr() as *const c_char;
        let len = src.len() as i32;
        unsafe {
            (gl.shader_source)(sh, 1, &ptr, &len);
            (gl.compile_shader)(sh);
        }
        let mut ok = 0i32;
        unsafe { (gl.get_shaderiv)(sh, GL_COMPILE_STATUS, &mut ok) };
        if ok == 0 {
            let mut buf = [0u8; 1024];
            let mut log_len = 0i32;
            unsafe {
                (gl.get_shader_info_log)(
                    sh,
                    buf.len() as i32,
                    &mut log_len,
                    buf.as_mut_ptr() as *mut c_char,
                );
                (gl.delete_shader)(sh);
            }
            let msg = String::from_utf8_lossy(&buf[..(log_len.max(0) as usize).min(buf.len())]);
            return Err(format!("GLSL shader compile error: {msg}"));
        }
        Ok(sh)
    }

    unsafe fn link_gl_program(gl: &GlesApi, vs_src: &str, fs_src: &str) -> Result<u32, String> {
        let vs = unsafe { compile_gl_shader(gl, GL_VERTEX_SHADER, vs_src)? };
        let fs = match unsafe { compile_gl_shader(gl, GL_FRAGMENT_SHADER, fs_src) } {
            Ok(s) => s,
            Err(e) => {
                unsafe { (gl.delete_shader)(vs) };
                return Err(e);
            }
        };
        let prog = unsafe { (gl.create_program)() };
        if prog == 0 {
            unsafe {
                (gl.delete_shader)(vs);
                (gl.delete_shader)(fs);
            }
            return Err("glCreateProgram returned 0".to_string());
        }
        unsafe {
            (gl.attach_shader)(prog, vs);
            (gl.attach_shader)(prog, fs);
            (gl.link_program)(prog);
            (gl.delete_shader)(vs);
            (gl.delete_shader)(fs);
        }
        let mut ok = 0i32;
        unsafe { (gl.get_programiv)(prog, GL_LINK_STATUS, &mut ok) };
        if ok == 0 {
            let mut buf = [0u8; 1024];
            let mut log_len = 0i32;
            unsafe {
                (gl.get_program_info_log)(
                    prog,
                    buf.len() as i32,
                    &mut log_len,
                    buf.as_mut_ptr() as *mut c_char,
                );
                (gl.delete_program)(prog);
            }
            let msg = String::from_utf8_lossy(&buf[..(log_len.max(0) as usize).min(buf.len())]);
            return Err(format!("GLSL program link error: {msg}"));
        }
        Ok(prog)
    }

    struct GlTex {
        id: u32,
        width: u32,
        height: u32,
        internal_fmt: u32,
        fmt: u32,
        ty: u32,
    }

    struct GlFboRt {
        fbo: u32,
        tex: u32,
        width: u32,
        height: u32,
    }

    struct StagedDmaBuf {
        lease: DmaBufSurfaceLease,
        img0: EglImageKhr,
        img1: EglImageKhr,
        tex0: u32,
        tex1: u32,
        last_sync: Option<GlSync>,
    }

    /// Holds an `EGLImageKHR` pair + `DmaBufSurfaceLease` (and its pinned VA-API `AVFrame`
    /// + `OwnedFd`) alive until `glFenceSync` signals completion on the GPU!
    struct InFlightDmaBuf {
        sync: Option<GlSync>,
        img0: EglImageKhr,
        img1: EglImageKhr,
        tex0: u32,
        tex1: u32,
        _lease: DmaBufSurfaceLease,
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
        p010_packed8: bool,
    }

    /// Linux zero-copy EGL/GLES2+3 + VA-API DMA-BUF presenter implementing [`VideoPresenter`].
    pub struct LinuxEglPresenter {
        egl: EglApi,
        gl: GlesApi,
        display: EglDisplay,
        surface: EglSurface,
        context: EglContext,
        gles_major: i32,
        has_texture_rg: bool,
        has_norm16: bool,
        has_dmabuf_import: bool,
        has_dmabuf_modifiers: bool,
        supported_modifiers: Arc<Vec<(u32, u64)>>,
        prog_video: u32,
        prog_quad: u32,
        prog_kawase: u32,
        prog_hud_comp: u32,
        quad_vbo: u32,
        dummy_tex: u32,
        physical_w: u32,
        physical_h: u32,
        scale_factor: f64,
        scaling_mode: ScalingMode,
        stream_gen: u64,
        /// Double-buffered CPU upload plane banks so a mid-frame failure never corrupts the live frame!
        cpu_plane_banks: [[Option<GlTex>; 3]; 2],
        cpu_plane_bank: usize,
        staged_dmabuf: Option<StagedDmaBuf>,
        in_flight_dmabufs: VecDeque<InFlightDmaBuf>,
        staged_meta: Option<StagedFrameMeta>,
        tile_fbo: Option<GlFboRt>,
        tile_state: PersistentTileState,
        cursor_state: CursorOverlayState,
        cursor_tex: Option<GlTex>,
        cursor_dirty: bool,
        hud_tex: Option<GlTex>,
        hud_revision: Option<u64>,
        /// Lazily allocated ONLY when `hud.should_blur() == true`.
        scene_rt: Option<GlFboRt>,
        blur_rt_a: Option<GlFboRt>,
        blur_rt_b: Option<GlFboRt>,
        frames_presented: u64,
        zero_copy_frames: u64,
        staged_unpresented: bool,
        staged_zero_copy_pending: bool,
        consecutive_overlay_failures: u32,
        last_yuvj_normalized: bool,
    }

    impl LinuxEglPresenter {
        /// Construct a Linux EGL/GLES2+3 + VA-API DMA-BUF presenter attached to an X11 window.
        ///
        /// # Safety
        /// `handles.x11_display` MUST be a valid live `Display*` and `handles.x11_window` a live
        /// X11 `Window` on that display whose lifetime strictly outlives the returned presenter.
        pub unsafe fn new(handles: PlatformSurfaceHandles) -> Result<Self, String> {
            if handles.x11_display == 0
                || !handles
                    .x11_display
                    .is_multiple_of(std::mem::align_of::<*const c_void>())
                || handles.x11_window == 0
            {
                return Err(
                    "LinuxEglPresenter requires valid aligned X11 display and window handles"
                        .to_string(),
                );
            }
            let egl = EglApi::load()?;
            let mut gl = GlesApi::load(&egl)?;

            let display = unsafe { (egl.get_display)(handles.x11_display as *mut c_void) };
            if display.is_null() {
                return Err("eglGetDisplay returned EGL_NO_DISPLAY".to_string());
            }
            let mut major = 0;
            let mut minor = 0;
            if unsafe { (egl.initialize)(display, &mut major, &mut minor) } != EGL_TRUE {
                return Err("eglInitialize failed".to_string());
            }

            let cleanup_display = |dpy: EglDisplay, surf: EglSurface, ctx: EglContext| unsafe {
                let _ = (egl.make_current)(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
                if !surf.is_null() {
                    let _ = (egl.destroy_surface)(dpy, surf);
                }
                if !ctx.is_null() {
                    let _ = (egl.destroy_context)(dpy, ctx);
                }
                let _ = (egl.terminate)(dpy);
            };

            if unsafe { (egl.bind_api)(EGL_OPENGL_ES_API) } != EGL_TRUE {
                cleanup_display(display, ptr::null_mut(), ptr::null_mut());
                return Err("eglBindAPI(EGL_OPENGL_ES_API) failed".to_string());
            }

            // Try GLES 3.0 first, falling back cleanly to GLES 2.0.
            let mut config: EglConfig = ptr::null_mut();
            let mut num_cfg: EglInt = 0;
            let mut gles_major = 3;
            let cfg_attrs_es3 = [
                EGL_SURFACE_TYPE,
                EGL_WINDOW_BIT,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_ES3_BIT,
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_NONE,
            ];
            let ok3 = unsafe {
                (egl.choose_config)(display, cfg_attrs_es3.as_ptr(), &mut config, 1, &mut num_cfg)
            };
            if ok3 != EGL_TRUE || num_cfg == 0 || config.is_null() {
                gles_major = 2;
                let cfg_attrs_es2 = [
                    EGL_SURFACE_TYPE,
                    EGL_WINDOW_BIT,
                    EGL_RENDERABLE_TYPE,
                    EGL_OPENGL_ES2_BIT,
                    EGL_RED_SIZE,
                    8,
                    EGL_GREEN_SIZE,
                    8,
                    EGL_BLUE_SIZE,
                    8,
                    EGL_NONE,
                ];
                let ok2 = unsafe {
                    (egl.choose_config)(
                        display,
                        cfg_attrs_es2.as_ptr(),
                        &mut config,
                        1,
                        &mut num_cfg,
                    )
                };
                if ok2 != EGL_TRUE || num_cfg == 0 || config.is_null() {
                    cleanup_display(display, ptr::null_mut(), ptr::null_mut());
                    return Err("eglChooseConfig found no compatible GLES2/3 X11 config".to_string());
                }
            }

            let surface = unsafe {
                (egl.create_window_surface)(display, config, handles.x11_window as usize, ptr::null())
            };
            if surface.is_null() {
                cleanup_display(display, ptr::null_mut(), ptr::null_mut());
                return Err("eglCreateWindowSurface failed".to_string());
            }

            let ctx_attrs = [EGL_CONTEXT_CLIENT_VERSION, gles_major, EGL_NONE];
            let mut context = unsafe {
                (egl.create_context)(display, config, ptr::null_mut(), ctx_attrs.as_ptr())
            };
            if context.is_null() && gles_major == 3 {
                gles_major = 2;
                let ctx_attrs2 = [EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE];
                context = unsafe {
                    (egl.create_context)(display, config, ptr::null_mut(), ctx_attrs2.as_ptr())
                };
            }
            if context.is_null() {
                cleanup_display(display, surface, ptr::null_mut());
                return Err("eglCreateContext failed".to_string());
            }

            if unsafe { (egl.make_current)(display, surface, surface, context) } != EGL_TRUE {
                cleanup_display(display, surface, context);
                return Err("eglMakeCurrent failed".to_string());
            }

            // Refuse software renderers (llvmpipe/softpipe/swrast/swiftshader) so headless CI
            // and non-GPU Linux fall back cleanly to the pure-Rust x11rb software presenter!
            let renderer = unsafe { cstr_to_string((gl.get_string)(GL_RENDERER)) };
            let vendor = unsafe { cstr_to_string((gl.get_string)(GL_VENDOR)) };
            if is_software_gl_renderer(&renderer, &vendor) {
                cleanup_display(display, surface, context);
                return Err(format!(
                    "refusing software GL renderer (vendor='{vendor}', renderer='{renderer}')"
                ));
            }

            // Refuse GLES 2.0 contexts that lack optional fragment `highp float` precision
            // required for accurate physical-pixel coordinates and P010 sampling (P1-08).
            if gles_major < 3 {
                let mut range = [0i32; 2];
                let mut prec = 0i32;
                if let Some(q_prec) = gl.get_shader_precision_format {
                    unsafe {
                        q_prec(GL_FRAGMENT_SHADER, GL_HIGH_FLOAT, range.as_mut_ptr(), &mut prec);
                    }
                }
                if prec == 0 {
                    cleanup_display(display, surface, context);
                    return Err(
                        "GLES 2.0 device lacks required fragment highp float precision".to_string(),
                    );
                }
            }

            let _ = unsafe { (egl.swap_interval)(display, 0) };

            // CRITICAL (P1-07): Gate core GLES 3.0 sync triad (`glFenceSync`/`glClientWaitSync`/
            // `glDeleteSync`) strictly on an actual GLES 3.0+ context! Symbol resolution from
            // `libGLESv2.so.2` does NOT imply GLES 2.0 context support.
            let gl_version = unsafe { cstr_to_string((gl.get_string)(GL_VERSION)) };
            if gles_major < 3 || !gl_version.starts_with("OpenGL ES 3.") {
                gl.sync_fns = None;
            }

            let egl_exts = unsafe { cstr_to_string((egl.query_string)(display, EGL_EXTENSIONS)) };
            let gl_exts = unsafe { cstr_to_string((gl.get_string)(GL_EXTENSIONS)) };
            let has_texture_rg = gles_major >= 3 || has_gl_extension(&gl_exts, "GL_EXT_texture_rg");
            let has_norm16 = has_gl_extension(&gl_exts, "GL_EXT_texture_norm16");
            let has_oes_egl_image = has_gl_extension(&gl_exts, "GL_OES_EGL_image");
            let has_dmabuf_import = has_gl_extension(&egl_exts, "EGL_EXT_image_dma_buf_import")
                && has_oes_egl_image
                && egl.create_image_khr.is_some()
                && egl.destroy_image_khr.is_some()
                && egl.egl_image_target_tex2d.is_some();
            let has_dmabuf_modifiers =
                has_gl_extension(&egl_exts, "EGL_EXT_image_dma_buf_import_modifiers")
                    && egl.query_dmabuf_formats.is_some()
                    && egl.query_dmabuf_modifiers.is_some();

            let supported_modifiers = Arc::new(Self::probe_dmabuf_modifiers(
                &egl,
                display,
                has_dmabuf_import,
                has_dmabuf_modifiers,
                has_texture_rg,
                has_norm16,
            ));

            let prog_video = match unsafe { link_gl_program(&gl, GLSL_ES_FULLSCREEN_VS, GLSL_ES_VIDEO_FS) } {
                Ok(p) => p,
                Err(e) => {
                    cleanup_display(display, surface, context);
                    return Err(e);
                }
            };
            let prog_quad = match unsafe { link_gl_program(&gl, GLSL_ES_QUAD_VS, GLSL_ES_QUAD_FS) } {
                Ok(p) => p,
                Err(e) => {
                    unsafe { (gl.delete_program)(prog_video) };
                    cleanup_display(display, surface, context);
                    return Err(e);
                }
            };
            let prog_kawase = match unsafe { link_gl_program(&gl, GLSL_ES_FULLSCREEN_VS, GLSL_ES_KAWASE_FS) } {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        (gl.delete_program)(prog_video);
                        (gl.delete_program)(prog_quad);
                    }
                    cleanup_display(display, surface, context);
                    return Err(e);
                }
            };
            let prog_hud_comp = match unsafe {
                link_gl_program(&gl, GLSL_ES_FULLSCREEN_VS, GLSL_ES_HUD_COMPOSITE_FS)
            } {
                Ok(p) => p,
                Err(e) => {
                    unsafe {
                        (gl.delete_program)(prog_video);
                        (gl.delete_program)(prog_quad);
                        (gl.delete_program)(prog_kawase);
                    }
                    cleanup_display(display, surface, context);
                    return Err(e);
                }
            };

            // Static fullscreen quad VBO: 6 vertices covering NDC [-1, 1]^2.
            let verts: [f32; 12] = [
                -1.0, -1.0, 1.0, -1.0, -1.0, 1.0, -1.0, 1.0, 1.0, -1.0, 1.0, 1.0,
            ];
            let mut quad_vbo = 0u32;
            let mut dummy_tex = 0u32;
            let init_err = unsafe {
                while (gl.get_error)() != GL_NO_ERROR {}
                (gl.gen_buffers)(1, &mut quad_vbo);
                (gl.bind_buffer)(GL_ARRAY_BUFFER, quad_vbo);
                (gl.buffer_data)(
                    GL_ARRAY_BUFFER,
                    std::mem::size_of_val(&verts) as isize,
                    verts.as_ptr() as *const c_void,
                    GL_STATIC_DRAW,
                );
                let e1 = (gl.get_error)();
                (gl.gen_textures)(1, &mut dummy_tex);
                (gl.bind_texture)(GL_TEXTURE_2D, dummy_tex);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
                let zero_px = [0u8; 4];
                (gl.tex_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    GL_RGBA as i32,
                    1,
                    1,
                    0,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    zero_px.as_ptr() as *const c_void,
                );
                let e2 = (gl.get_error)();
                if e1 != GL_NO_ERROR { e1 } else { e2 }
            };
            if quad_vbo == 0 || dummy_tex == 0 || init_err != GL_NO_ERROR {
                unsafe {
                    if dummy_tex != 0 {
                        (gl.delete_textures)(1, &dummy_tex);
                    }
                    if quad_vbo != 0 {
                        (gl.delete_buffers)(1, &quad_vbo);
                    }
                    (gl.delete_program)(prog_video);
                    (gl.delete_program)(prog_quad);
                    (gl.delete_program)(prog_kawase);
                    (gl.delete_program)(prog_hud_comp);
                }
                cleanup_display(display, surface, context);
                return Err(format!(
                    "GLES init resource allocation failed (vbo={quad_vbo}, dummy={dummy_tex}, err=0x{init_err:04x})"
                ));
            }

            Ok(Self {
                egl,
                gl,
                display,
                surface,
                context,
                gles_major,
                has_texture_rg,
                has_norm16,
                has_dmabuf_import,
                has_dmabuf_modifiers,
                supported_modifiers,
                prog_video,
                prog_quad,
                prog_kawase,
                prog_hud_comp,
                quad_vbo,
                dummy_tex,
                physical_w: handles.physical_w.max(1),
                physical_h: handles.physical_h.max(1),
                scale_factor: if handles.scale_factor.is_finite() && handles.scale_factor > 0.0 {
                    handles.scale_factor
                } else {
                    1.0
                },
                scaling_mode: ScalingMode::Fit,
                stream_gen: 0,
                cpu_plane_banks: [[None, None, None], [None, None, None]],
                cpu_plane_bank: 0,
                staged_dmabuf: None,
                in_flight_dmabufs: VecDeque::with_capacity(MAX_IN_FLIGHT_DMABUFS),
                staged_meta: None,
                tile_fbo: None,
                tile_state: PersistentTileState::new(),
                cursor_state: CursorOverlayState::default(),
                cursor_tex: None,
                cursor_dirty: false,
                hud_tex: None,
                hud_revision: None,
                scene_rt: None,
                blur_rt_a: None,
                blur_rt_b: None,
                frames_presented: 0,
                zero_copy_frames: 0,
                staged_unpresented: false,
                staged_zero_copy_pending: false,
                consecutive_overlay_failures: 0,
                last_yuvj_normalized: false,
            })
        }

        fn probe_dmabuf_modifiers(
            egl: &EglApi,
            display: EglDisplay,
            has_import: bool,
            has_modifiers: bool,
            has_texture_rg: bool,
            has_norm16: bool,
        ) -> Vec<(u32, u64)> {
            if !has_import || !has_texture_rg {
                return Vec::new();
            }
            // Fail-closed: NEVER call eglQueryDmaBufFormatsEXT / eglQueryDmaBufModifiersEXT
            // unless `EGL_EXT_image_dma_buf_import_modifiers` was explicitly advertised, and
            // NEVER advertise unverified linear NV12 import support without explicit driver confirmation!
            if !has_modifiers {
                return Vec::new();
            }
            let (Some(q_fmts), Some(q_mods)) = (egl.query_dmabuf_formats, egl.query_dmabuf_modifiers)
            else {
                return Vec::new();
            };

            let mut count: EglInt = 0;
            if unsafe { q_fmts(display, 0, ptr::null_mut(), &mut count) } != EGL_TRUE || count <= 0 {
                return Vec::new();
            }
            let mut formats = vec![0i32; count as usize];
            if unsafe { q_fmts(display, count, formats.as_mut_ptr(), &mut count) } != EGL_TRUE {
                return Vec::new();
            }
            let fmt_n = (count.max(0) as usize).min(formats.len());
            let has_fmt = |f: u32| formats[..fmt_n].iter().any(|&x| x as u32 == f);

            let query_non_external_mods = |fourcc: u32| -> Vec<u64> {
                let mut mcount: EglInt = 0;
                if unsafe {
                    q_mods(
                        display,
                        fourcc as EglInt,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut mcount,
                    )
                } != EGL_TRUE
                    || mcount <= 0
                {
                    return Vec::new();
                }
                let mut mods = vec![0u64; mcount as usize];
                let mut ext_only = vec![EGL_FALSE; mcount as usize];
                if unsafe {
                    q_mods(
                        display,
                        fourcc as EglInt,
                        mcount,
                        mods.as_mut_ptr(),
                        ext_only.as_mut_ptr(),
                        &mut mcount,
                    )
                } != EGL_TRUE
                {
                    return Vec::new();
                }
                // Respect the actual returned count from the second query (P2-09), and NEVER
                // propagate wildcard `DRM_FORMAT_MOD_INVALID` (P1-09)!
                let actual = (mcount.max(0) as usize).min(mods.len()).min(ext_only.len());
                mods[..actual]
                    .iter()
                    .copied()
                    .zip(ext_only[..actual].iter().copied())
                    .filter(|&(m, is_ext)| is_ext == EGL_FALSE && m != DRM_FORMAT_MOD_INVALID)
                    .map(|(m, _)| m)
                    .collect()
            };

            let mut out = Vec::new();
            // Restrict advertisement strictly to `DRM_FORMAT_MOD_LINEAR` (guaranteed 2-plane
            // with zero auxiliary CCS/DCC compression planes matching our 2-plane EGLImage import)
            // ONLY when explicitly confirmed non-external for BOTH planes (P1-09)!
            if has_fmt(DRM_FORMAT_R8) && has_fmt(DRM_FORMAT_GR88) {
                let r8_mods = query_non_external_mods(DRM_FORMAT_R8);
                let gr88_mods = query_non_external_mods(DRM_FORMAT_GR88);
                if r8_mods.contains(&DRM_FORMAT_MOD_LINEAR)
                    && gr88_mods.contains(&DRM_FORMAT_MOD_LINEAR)
                {
                    out.push((DRM_FORMAT_NV12, DRM_FORMAT_MOD_LINEAR));
                }
            }
            if has_norm16 && has_fmt(DRM_FORMAT_R16) && has_fmt(DRM_FORMAT_GR1616) {
                let r16_mods = query_non_external_mods(DRM_FORMAT_R16);
                let gr16_mods = query_non_external_mods(DRM_FORMAT_GR1616);
                if r16_mods.contains(&DRM_FORMAT_MOD_LINEAR)
                    && gr16_mods.contains(&DRM_FORMAT_MOD_LINEAR)
                {
                    out.push((DRM_FORMAT_P010, DRM_FORMAT_MOD_LINEAR));
                }
            }
            out
        }

        fn make_current(&self) -> bool {
            (unsafe {
                (self.egl.make_current)(self.display, self.surface, self.surface, self.context)
            }) == EGL_TRUE
        }

        fn sync_pending_tiles(&mut self) -> Result<(), String> {
            let Some(meta) = self.staged_meta.as_ref() else {
                return Ok(());
            };
            let (fw, fh) = (meta.display_w, meta.display_h);
            let Some(plan) = self.tile_state.prepare_sync() else {
                return Ok(());
            };
            if !self.make_current() {
                self.tile_state.invalidate_after_upload_failure();
                return Err("eglMakeCurrent failed during tile sync".to_string());
            }
            if !Self::ensure_fbo_rt(&self.gl, &mut self.tile_fbo, fw, fh) {
                self.tile_state.invalidate_after_upload_failure();
                return Err("GLES tile FBO allocation failed".to_string());
            }
            let Some(tf) = self.tile_fbo.as_ref() else {
                self.tile_state.invalidate_after_upload_failure();
                return Err("GLES tile FBO unavailable".to_string());
            };
            let mut upload_err = GL_NO_ERROR;
            unsafe {
                while (self.gl.get_error)() != GL_NO_ERROR {}
                if plan.must_clear {
                    (self.gl.bind_framebuffer)(GL_FRAMEBUFFER, tf.fbo);
                    (self.gl.clear_color)(0.0, 0.0, 0.0, 0.0);
                    (self.gl.clear)(GL_COLOR_BUFFER_BIT);
                    (self.gl.bind_framebuffer)(GL_FRAMEBUFFER, 0);
                    let e = (self.gl.get_error)();
                    if e != GL_NO_ERROR {
                        upload_err = e;
                    }
                }
                if upload_err == GL_NO_ERROR {
                    (self.gl.bind_texture)(GL_TEXTURE_2D, tf.tex);
                    (self.gl.pixel_storei)(GL_UNPACK_ALIGNMENT, 1);
                    for up in &plan.uploads {
                        (self.gl.tex_sub_image_2d)(
                            GL_TEXTURE_2D,
                            0,
                            up.x as i32,
                            up.y as i32,
                            up.width as i32,
                            up.height as i32,
                            GL_RGBA,
                            GL_UNSIGNED_BYTE,
                            up.rgba.as_ptr() as *const c_void,
                        );
                        let e = (self.gl.get_error)();
                        if e != GL_NO_ERROR {
                            upload_err = e;
                            break;
                        }
                    }
                }
            }
            if upload_err == GL_NO_ERROR {
                self.tile_state.commit_sync(&plan);
                Ok(())
            } else {
                // Preserve ALL committed + pending refinements for full clean replay on retry!
                self.tile_state.invalidate_after_upload_failure();
                Err(format!("GLES tile upload failed: 0x{upload_err:04x}"))
            }
        }

        fn handle_overlay_upload_failure(&mut self, detail: String) -> PresenterRenderOutcome {
            self.consecutive_overlay_failures = self.consecutive_overlay_failures.saturating_add(1);
            if self.consecutive_overlay_failures >= MAX_OVERLAY_UPLOAD_RETRIES {
                return PresenterRenderOutcome::FallbackToCpu(format!(
                    "GLES overlay upload persistently failed ({}x): {detail}",
                    self.consecutive_overlay_failures
                ));
            }
            PresenterRenderOutcome::Presented {
                present_ms: PRESENT_DEFERRED_MS,
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn create_dmabuf_plane_image(
            &self,
            fourcc: u32,
            width: u32,
            height: u32,
            fd: c_int,
            offset: u32,
            pitch: u32,
            modifier: u64,
        ) -> Result<EglImageKhr, String> {
            let Some(create_img) = self.egl.create_image_khr else {
                return Err("eglCreateImageKHR unavailable".to_string());
            };
            let mut attrs = Vec::with_capacity(18);
            attrs.extend_from_slice(&[
                EGL_WIDTH,
                width as EglInt,
                EGL_HEIGHT,
                height as EglInt,
                EGL_LINUX_DRM_FOURCC_EXT,
                fourcc as EglInt,
                EGL_DMA_BUF_PLANE0_FD_EXT,
                fd,
                EGL_DMA_BUF_PLANE0_OFFSET_EXT,
                offset as EglInt,
                EGL_DMA_BUF_PLANE0_PITCH_EXT,
                pitch as EglInt,
            ]);
            if self.has_dmabuf_modifiers && modifier != DRM_FORMAT_MOD_INVALID {
                attrs.extend_from_slice(&[
                    EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT,
                    (modifier & 0xFFFF_FFFF) as u32 as EglInt,
                    EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT,
                    ((modifier >> 32) & 0xFFFF_FFFF) as u32 as EglInt,
                ]);
            }
            attrs.push(EGL_NONE);
            let img = unsafe {
                create_img(
                    self.display,
                    ptr::null_mut(),
                    EGL_LINUX_DMA_BUF_EXT,
                    ptr::null_mut(),
                    attrs.as_ptr(),
                )
            };
            if img.is_null() {
                Err(format!(
                    "eglCreateImageKHR(DMA-BUF fourcc=0x{fourcc:08x}, {width}x{height}) failed"
                ))
            } else {
                Ok(img)
            }
        }

        fn destroy_in_flight_entry(&self, entry: InFlightDmaBuf) {
            if let Some(sync) = entry.sync
                && let Some(sync_fns) = self.gl.sync_fns
            {
                unsafe { (sync_fns.delete_sync)(sync) };
            }
            let texs = [entry.tex0, entry.tex1];
            unsafe { (self.gl.delete_textures)(2, texs.as_ptr()) };
            if let Some(destroy_img) = self.egl.destroy_image_khr {
                unsafe {
                    if !entry.img0.is_null() {
                        let _ = destroy_img(self.display, entry.img0);
                    }
                    if !entry.img1.is_null() {
                        let _ = destroy_img(self.display, entry.img1);
                    }
                }
            }
            // `_lease` drops ONLY AFTER GPU fence completed and EGLImageKHR handles were destroyed!
            drop(entry._lease);
        }

        fn drain_in_flight_dmabufs(&mut self, wait_all: bool) {
            while let Some(front) = self.in_flight_dmabufs.front() {
                let completed = match (front.sync, self.gl.sync_fns) {
                    // `None` means synchronous `glFinish()` already completed before enqueueing.
                    (None, _) => true,
                    (Some(sync), Some(sync_fns)) => {
                        let res = unsafe { (sync_fns.client_wait_sync)(sync, 0, 0) };
                        res == GL_ALREADY_SIGNALED || res == GL_CONDITION_SATISFIED
                    }
                    // Never treat an unverified sync object as completed without glFinish()!
                    (Some(_), None) => false,
                };
                if completed {
                    let popped = self.in_flight_dmabufs.pop_front().unwrap();
                    self.destroy_in_flight_entry(popped);
                } else if wait_all || self.in_flight_dmabufs.len() >= MAX_IN_FLIGHT_DMABUFS {
                    let popped = self.in_flight_dmabufs.pop_front().unwrap();
                    let confirmed = match (popped.sync, self.gl.sync_fns) {
                        (None, _) => true,
                        (Some(sync), Some(sync_fns)) => {
                            let res = unsafe {
                                (sync_fns.client_wait_sync)(
                                    sync,
                                    GL_SYNC_FLUSH_COMMANDS_BIT,
                                    FENCE_WAIT_TIMEOUT_NS,
                                )
                            };
                            res == GL_ALREADY_SIGNALED || res == GL_CONDITION_SATISFIED
                        }
                        (Some(_), None) => false,
                    };
                    // CRITICAL (P1-03): Never destroy EGLImages or drop VA-API DmaBufSurfaceLease
                    // after a timed-out or failed fence wait — synchronously finish GPU work first!
                    if !confirmed {
                        unsafe { (self.gl.finish)() };
                    }
                    self.destroy_in_flight_entry(popped);
                } else {
                    break;
                }
            }
        }

        fn retire_staged_dmabuf(&mut self) {
            if let Some(old) = self.staged_dmabuf.take() {
                if old.last_sync.is_some() {
                    // Defer destruction until GPU finishes reading this DMA-BUF!
                    self.in_flight_dmabufs.push_back(InFlightDmaBuf {
                        sync: old.last_sync,
                        img0: old.img0,
                        img1: old.img1,
                        tex0: old.tex0,
                        tex1: old.tex1,
                        _lease: old.lease,
                    });
                    self.drain_in_flight_dmabufs(false);
                } else {
                    let texs = [old.tex0, old.tex1];
                    unsafe { (self.gl.delete_textures)(2, texs.as_ptr()) };
                    if let Some(destroy_img) = self.egl.destroy_image_khr {
                        unsafe {
                            let _ = destroy_img(self.display, old.img0);
                            let _ = destroy_img(self.display, old.img1);
                        }
                    }
                    drop(old.lease);
                }
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn ensure_gl_tex(
            gl: &GlesApi,
            slot: &mut Option<GlTex>,
            width: u32,
            height: u32,
            internal_fmt: u32,
            fmt: u32,
            ty: u32,
            linear: bool,
        ) -> Result<(), String> {
            let w = width.max(1);
            let h = height.max(1);
            if let Some(existing) = slot.as_ref()
                && existing.width == w
                && existing.height == h
                && existing.internal_fmt == internal_fmt
                && existing.fmt == fmt
                && existing.ty == ty
            {
                return Ok(());
            }
            let mut id = 0u32;
            let filt = if linear { GL_LINEAR } else { GL_NEAREST };
            let err = unsafe {
                while (gl.get_error)() != GL_NO_ERROR {}
                (gl.gen_textures)(1, &mut id);
                (gl.bind_texture)(GL_TEXTURE_2D, id);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, filt);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, filt);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
                (gl.pixel_storei)(GL_UNPACK_ALIGNMENT, 1);
                (gl.tex_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    internal_fmt as i32,
                    w as i32,
                    h as i32,
                    0,
                    fmt,
                    ty,
                    ptr::null(),
                );
                (gl.get_error)()
            };
            if id == 0 || err != GL_NO_ERROR {
                if id != 0 {
                    unsafe { (gl.delete_textures)(1, &id) };
                }
                return Err(format!(
                    "glTexImage2D({w}x{h}, ifmt=0x{internal_fmt:04x}) failed: GL error 0x{err:04x}"
                ));
            }
            if let Some(old) = slot.take() {
                unsafe { (gl.delete_textures)(1, &old.id) };
            }
            *slot = Some(GlTex {
                id,
                width: w,
                height: h,
                internal_fmt,
                fmt,
                ty,
            });
            Ok(())
        }

        fn ensure_fbo_rt(gl: &GlesApi, slot: &mut Option<GlFboRt>, width: u32, height: u32) -> bool {
            let w = width.max(1);
            let h = height.max(1);
            if let Some(existing) = slot.as_ref()
                && existing.width == w
                && existing.height == h
            {
                return true;
            }
            if let Some(old) = slot.take() {
                unsafe {
                    (gl.delete_framebuffers)(1, &old.fbo);
                    (gl.delete_textures)(1, &old.tex);
                }
            }
            let mut tex = 0u32;
            let mut fbo = 0u32;
            unsafe {
                (gl.gen_textures)(1, &mut tex);
                (gl.bind_texture)(GL_TEXTURE_2D, tex);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
                (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
                (gl.tex_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    GL_RGBA as i32,
                    w as i32,
                    h as i32,
                    0,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    ptr::null(),
                );
                (gl.gen_framebuffers)(1, &mut fbo);
                (gl.bind_framebuffer)(GL_FRAMEBUFFER, fbo);
                (gl.framebuffer_texture_2d)(
                    GL_FRAMEBUFFER,
                    GL_COLOR_ATTACHMENT0,
                    GL_TEXTURE_2D,
                    tex,
                    0,
                );
                let status = (gl.check_framebuffer_status)(GL_FRAMEBUFFER);
                (gl.bind_framebuffer)(GL_FRAMEBUFFER, 0);
                if status != GL_FRAMEBUFFER_COMPLETE {
                    (gl.delete_framebuffers)(1, &fbo);
                    (gl.delete_textures)(1, &tex);
                    return false;
                }
            }
            *slot = Some(GlFboRt {
                fbo,
                tex,
                width: w,
                height: h,
            });
            true
        }

        fn upload_gl_plane_tight(
            gl: &GlesApi,
            tex: &GlTex,
            src: &[u8],
            src_stride: usize,
            row_bytes: usize,
            rows: usize,
        ) -> Result<(), String> {
            unsafe {
                while (gl.get_error)() != GL_NO_ERROR {}
                (gl.bind_texture)(GL_TEXTURE_2D, tex.id);
                (gl.pixel_storei)(GL_UNPACK_ALIGNMENT, 1);
            }
            if src_stride == row_bytes {
                let needed = row_bytes
                    .checked_mul(rows)
                    .ok_or_else(|| "plane byte size overflow".to_string())?;
                if src.len() < needed {
                    return Err(format!("plane buffer too short ({} < {needed})", src.len()));
                }
                unsafe {
                    (gl.tex_sub_image_2d)(
                        GL_TEXTURE_2D,
                        0,
                        0,
                        0,
                        tex.width as i32,
                        tex.height as i32,
                        tex.fmt,
                        tex.ty,
                        src.as_ptr() as *const c_void,
                    );
                }
            } else {
                let needed_len = row_bytes
                    .checked_mul(rows)
                    .ok_or_else(|| "plane byte size overflow".to_string())?;
                let mut tight = Vec::with_capacity(needed_len);
                for r in 0..rows {
                    let off = r
                        .checked_mul(src_stride)
                        .ok_or_else(|| "plane row offset overflow".to_string())?;
                    if off + row_bytes > src.len() {
                        return Err(format!(
                            "plane row {r} out of bounds ({} > {})",
                            off + row_bytes,
                            src.len()
                        ));
                    }
                    tight.extend_from_slice(&src[off..off + row_bytes]);
                }
                unsafe {
                    (gl.tex_sub_image_2d)(
                        GL_TEXTURE_2D,
                        0,
                        0,
                        0,
                        tex.width as i32,
                        tex.height as i32,
                        tex.fmt,
                        tex.ty,
                        tight.as_ptr() as *const c_void,
                    );
                }
            }
            let err = unsafe { (gl.get_error)() };
            if err != GL_NO_ERROR {
                return Err(format!("glTexSubImage2D failed: GL error 0x{err:04x}"));
            }
            Ok(())
        }

        unsafe fn bind_quad_vbo(&self, prog: u32) {
            let loc = unsafe { (self.gl.get_attrib_location)(prog, c"a_pos".as_ptr()) };
            if loc >= 0 {
                unsafe {
                    (self.gl.bind_buffer)(GL_ARRAY_BUFFER, self.quad_vbo);
                    (self.gl.enable_vertex_attrib_array)(loc as u32);
                    (self.gl.vertex_attrib_pointer)(loc as u32, 2, GL_FLOAT, 0, 0, ptr::null());
                }
            }
        }

        unsafe fn draw_video(&self, target_fbo: u32, width: u32, height: u32, meta: &StagedFrameMeta) {
            let gl = &self.gl;
            let map = ViewportMapping::compute_with_mode(
                width,
                height,
                meta.display_w,
                meta.display_h,
                self.scaling_mode,
            );
            let tile_enabled = self.tile_state.has_active_tiles() && self.tile_fbo.is_some();
            let u = VideoUniformBlock::build(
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
                shader_format_for_layout(meta.layout, meta.p010_packed8),
                tile_enabled,
                !self.has_texture_rg,
            );
            let flags_f = [
                u.flags[0] as f32,
                u.flags[1] as f32,
                u.flags[2] as f32,
                u.flags[3] as f32,
            ];
            let use_point = u.flags[1] != 0;
            let luma_filt = GL_NEAREST; // Lanczos-2 samples exact texels; point also uses NEAREST.
            // P010Packed8 stores 16-bit LE bytes across RG8/RGBA8 channels — NEVER bilinear-blend bytes!
            let chroma_filt = if use_point || meta.p010_packed8 {
                GL_NEAREST
            } else {
                GL_LINEAR
            };

            let (t0, t1, t2) = if let Some(dma) = self.staged_dmabuf.as_ref() {
                (dma.tex0, dma.tex1, self.dummy_tex)
            } else {
                let bank = &self.cpu_plane_banks[self.cpu_plane_bank];
                (
                    bank[0].as_ref().map_or(self.dummy_tex, |t| t.id),
                    bank[1].as_ref().map_or(self.dummy_tex, |t| t.id),
                    bank[2].as_ref().map_or(self.dummy_tex, |t| t.id),
                )
            };
            let t3 = self
                .tile_fbo
                .as_ref()
                .filter(|_| tile_enabled)
                .map_or(self.dummy_tex, |f| f.tex);

            unsafe {
                (gl.bind_framebuffer)(GL_FRAMEBUFFER, target_fbo);
                (gl.viewport)(0, 0, width as i32, height as i32);
                (gl.disable)(GL_BLEND);
                (gl.clear_color)(
                    LETTERBOX_BG_RGBA[0],
                    LETTERBOX_BG_RGBA[1],
                    LETTERBOX_BG_RGBA[2],
                    1.0,
                );
                (gl.clear)(GL_COLOR_BUFFER_BIT);
                (gl.use_program)(self.prog_video);
                self.bind_quad_vbo(self.prog_video);

                let set4 = |name: &CStr, v: &[f32; 4]| {
                    let loc = (gl.get_uniform_location)(self.prog_video, name.as_ptr());
                    if loc >= 0 {
                        (gl.uniform4fv)(loc, 1, v.as_ptr());
                    }
                };
                set4(c"u_color_r", &u.color.row_r);
                set4(c"u_color_g", &u.color.row_g);
                set4(c"u_color_b", &u.color.row_b);
                set4(c"u_crop_uv", &u.crop_uv);
                set4(c"u_coded_info", &u.coded_size_info);
                set4(c"u_display_info", &u.display_size_info);
                set4(c"u_viewport_rect", &u.viewport_rect);
                set4(c"u_chroma_crop_uv", &u.chroma_crop_uv);
                set4(c"u_chroma_info", &u.chroma_size_info);
                set4(c"u_chroma_clamp_uv", &u.chroma_clamp_uv);
                set4(c"u_flags", &flags_f);

                let bind_tex = |unit: u32, id: u32, name: &CStr, filt: i32| {
                    (gl.active_texture)(GL_TEXTURE0 + unit);
                    (gl.bind_texture)(GL_TEXTURE_2D, id);
                    (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, filt);
                    (gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, filt);
                    let loc = (gl.get_uniform_location)(self.prog_video, name.as_ptr());
                    if loc >= 0 {
                        (gl.uniform1i)(loc, unit as i32);
                    }
                };
                bind_tex(0, t0, c"u_tex0", luma_filt);
                bind_tex(1, t1, c"u_tex1", chroma_filt);
                bind_tex(2, t2, c"u_tex2", chroma_filt);
                bind_tex(
                    3,
                    t3,
                    c"u_tex_tiles",
                    if use_point { GL_NEAREST } else { GL_LINEAR },
                );
                (gl.draw_arrays)(GL_TRIANGLES, 0, 6);
            }
        }

        unsafe fn draw_premul_quad(&self, tex_id: u32, q: &QuadUniformBlock) {
            let gl = &self.gl;
            unsafe {
                (gl.enable)(GL_BLEND);
                (gl.blend_func)(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
                (gl.use_program)(self.prog_quad);
                self.bind_quad_vbo(self.prog_quad);
                let l_rect = (gl.get_uniform_location)(self.prog_quad, c"u_rect_px".as_ptr());
                if l_rect >= 0 {
                    (gl.uniform4fv)(l_rect, 1, q.rect_px.as_ptr());
                }
                let l_wo = (gl.get_uniform_location)(self.prog_quad, c"u_win_opacity".as_ptr());
                if l_wo >= 0 {
                    (gl.uniform4fv)(l_wo, 1, q.win_and_opacity.as_ptr());
                }
                let l_uv = (gl.get_uniform_location)(self.prog_quad, c"u_uv_rect".as_ptr());
                if l_uv >= 0 {
                    (gl.uniform4fv)(l_uv, 1, q.uv_rect.as_ptr());
                }
                (gl.active_texture)(GL_TEXTURE0);
                (gl.bind_texture)(GL_TEXTURE_2D, tex_id);
                let l_tex = (gl.get_uniform_location)(self.prog_quad, c"u_tex0".as_ptr());
                if l_tex >= 0 {
                    (gl.uniform1i)(l_tex, 0);
                }
                (gl.draw_arrays)(GL_TRIANGLES, 0, 6);
                (gl.disable)(GL_BLEND);
            }
        }
    }

    impl Drop for LinuxEglPresenter {
        fn drop(&mut self) {
            // CRITICAL (P1-08): Establish our owning EGL context (windowed or surfaceless)
            // BEFORE executing ANY `gl*` calls! If neither succeeds (e.g. context lost or
            // surface destroyed), NEVER invoke `gl*` on an unrelated current context: destroy
            // EGLImages, tear down the EGL surface/context/display first, and ONLY THEN release
            // DMA-BUF surface leases!
            let context_current = self.make_current()
                || (unsafe {
                    (self.egl.make_current)(
                        self.display,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        self.context,
                    )
                }) == EGL_TRUE;

            if context_current {
                self.retire_staged_dmabuf();
                self.drain_in_flight_dmabufs(true);
                unsafe {
                    for bank in &mut self.cpu_plane_banks {
                        for slot in bank {
                            if let Some(t) = slot.take() {
                                (self.gl.delete_textures)(1, &t.id);
                            }
                        }
                    }
                    if let Some(t) = self.cursor_tex.take() {
                        (self.gl.delete_textures)(1, &t.id);
                    }
                    if let Some(t) = self.hud_tex.take() {
                        (self.gl.delete_textures)(1, &t.id);
                    }
                    for fbo_slot in [
                        &mut self.tile_fbo,
                        &mut self.scene_rt,
                        &mut self.blur_rt_a,
                        &mut self.blur_rt_b,
                    ] {
                        if let Some(f) = fbo_slot.take() {
                            (self.gl.delete_framebuffers)(1, &f.fbo);
                            (self.gl.delete_textures)(1, &f.tex);
                        }
                    }
                    (self.gl.delete_textures)(1, &self.dummy_tex);
                    (self.gl.delete_buffers)(1, &self.quad_vbo);
                    (self.gl.delete_program)(self.prog_video);
                    (self.gl.delete_program)(self.prog_quad);
                    (self.gl.delete_program)(self.prog_kawase);
                    (self.gl.delete_program)(self.prog_hud_comp);
                    let _ = (self.egl.make_current)(
                        self.display,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    );
                    let _ = (self.egl.destroy_surface)(self.display, self.surface);
                    let _ = (self.egl.destroy_context)(self.display, self.context);
                    let _ = (self.egl.terminate)(self.display);
                }
            } else {
                // Owning context could not be made current: ZERO `gl*` calls!
                // Hold DMA-BUF leases until AFTER EGL images, context, and display are torn down.
                let mut held_leases = Vec::new();
                if let Some(staged) = self.staged_dmabuf.take() {
                    if let Some(d) = self.egl.destroy_image_khr {
                        unsafe {
                            let _ = d(self.display, staged.img0);
                            let _ = d(self.display, staged.img1);
                        }
                    }
                    held_leases.push(staged.lease);
                }
                while let Some(entry) = self.in_flight_dmabufs.pop_front() {
                    if let Some(d) = self.egl.destroy_image_khr {
                        unsafe {
                            if !entry.img0.is_null() {
                                let _ = d(self.display, entry.img0);
                            }
                            if !entry.img1.is_null() {
                                let _ = d(self.display, entry.img1);
                            }
                        }
                    }
                    held_leases.push(entry._lease);
                }
                let (destroyed_ctx, terminated) = unsafe {
                    let _ = (self.egl.destroy_surface)(self.display, self.surface);
                    let d_ctx = (self.egl.destroy_context)(self.display, self.context) == EGL_TRUE;
                    let term = (self.egl.terminate)(self.display) == EGL_TRUE;
                    (d_ctx, term)
                };
                if destroyed_ctx && terminated {
                    drop(held_leases);
                } else {
                    tracing::warn!(
                        leases = held_leases.len(),
                        destroyed_ctx,
                        terminated,
                        "EGL teardown could not establish context or confirm display termination; retaining DMA-BUF leases to prevent GPU use-after-free"
                    );
                    // Leak the leases rather than returning surfaces to VA-API while GPU reads
                    // cannot be proven finished (P1-08).
                    std::mem::forget(held_leases);
                }
            }
        }
    }

    impl LinuxEglPresenter {
        /// Reset all per-session media state (`stream_gen`, staged DMA-BUF/CPU frames,
        /// pending lossless tiles, cursor overlay, and counters) at a session boundary
        /// while retaining the live EGL context, shaders, and HUD textures (`P1-7`).
        pub fn reset_for_new_session(&mut self) {
            if self.make_current() {
                self.retire_staged_dmabuf();
                self.drain_in_flight_dmabufs(true);
                unsafe {
                    for bank in &mut self.cpu_plane_banks {
                        for slot in bank {
                            if let Some(t) = slot.take() {
                                (self.gl.delete_textures)(1, &t.id);
                            }
                        }
                    }
                    if let Some(t) = self.cursor_tex.take() {
                        (self.gl.delete_textures)(1, &t.id);
                    }
                    if let Some(f) = self.tile_fbo.take() {
                        (self.gl.delete_framebuffers)(1, &f.fbo);
                        (self.gl.delete_textures)(1, &f.tex);
                    }
                }
            }
            self.stream_gen = 0;
            self.cpu_plane_bank = 0;
            self.staged_meta = None;
            self.tile_state.reset_for_new_session();
            self.cursor_state = CursorOverlayState::default();
            self.cursor_dirty = false;
            self.frames_presented = 0;
            self.zero_copy_frames = 0;
            self.staged_unpresented = false;
            self.staged_zero_copy_pending = false;
            self.last_yuvj_normalized = false;
        }
    }

    impl crate::presenter::SessionResettablePresenter for LinuxEglPresenter {
        fn reset_for_new_session(&mut self) {
            LinuxEglPresenter::reset_for_new_session(self);
        }
    }

    impl VideoPresenter for LinuxEglPresenter {
        fn gpu_decode_context(&self) -> GpuDecodeContext {
            GpuDecodeContext::EglDmaBuf {
                supported_modifiers: Arc::clone(&self.supported_modifiers),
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
            if !self.make_current() {
                return PresenterStepOutcome::Error("eglMakeCurrent failed".to_string());
            }

            match &frame.backing {
                DecodedFrameBacking::DmaBuf(lease) => {
                    if !self.has_dmabuf_import {
                        return PresenterStepOutcome::Error(
                            "EGL_EXT_image_dma_buf_import unavailable".to_string(),
                        );
                    }
                    let (f0, f1, is_p010) = match separate_plane_fourccs(lease.drm_fourcc()) {
                        Ok(v) => v,
                        Err(e) => return PresenterStepOutcome::Error(e),
                    };
                    if is_p010 && !self.has_norm16 {
                        return PresenterStepOutcome::Error(
                            "P010 DMA-BUF requires GL_EXT_texture_norm16".to_string(),
                        );
                    }
                    let planes = lease.planes();
                    let objs = lease.objects();
                    // Strictly require exact 2-plane layout (reject 3+/4-plane auxiliary CCS/DCC
                    // modifiers that our 2-plane separate-EGLImage importer cannot represent, P1-09)!
                    if planes.len() != 2 {
                        return PresenterStepOutcome::Error(format!(
                            "DMA-BUF surface has unsupported plane count {} (expected exact 2 biplanar Y/UV planes)",
                            planes.len()
                        ));
                    }
                    let o0 = match objs.get(planes[0].object_index as usize) {
                        Some(o) => o,
                        None => return PresenterStepOutcome::Error("invalid DMA-BUF plane 0 obj".into()),
                    };
                    let o1 = match objs.get(planes[1].object_index as usize) {
                        Some(o) => o,
                        None => return PresenterStepOutcome::Error("invalid DMA-BUF plane 1 obj".into()),
                    };
                    if !self
                        .supported_modifiers
                        .contains(&(lease.drm_fourcc(), o0.drm_format_modifier))
                        || !self
                            .supported_modifiers
                            .contains(&(lease.drm_fourcc(), o1.drm_format_modifier))
                    {
                        return PresenterStepOutcome::Error(format!(
                            "DMA-BUF modifier unsupported by verified 2-plane EGL import (fourcc=0x{:08x}, mods=0x{:016x}/0x{:016x})",
                            lease.drm_fourcc(),
                            o0.drm_format_modifier,
                            o1.drm_format_modifier
                        ));
                    }
                    let (coded_w, coded_h) = lease.coded_dims();
                    let (crop_x, crop_y, display_w, display_h) = lease.crop_rect();

                    let img0 = match self.create_dmabuf_plane_image(
                        f0,
                        coded_w,
                        coded_h,
                        o0.raw_fd(),
                        planes[0].offset,
                        planes[0].pitch,
                        o0.drm_format_modifier,
                    ) {
                        Ok(i) => i,
                        Err(e) => return PresenterStepOutcome::Error(e),
                    };
                    let img1 = match self.create_dmabuf_plane_image(
                        f1,
                        coded_w.div_ceil(2),
                        coded_h.div_ceil(2),
                        o1.raw_fd(),
                        planes[1].offset,
                        planes[1].pitch,
                        o1.drm_format_modifier,
                    ) {
                        Ok(i) => i,
                        Err(e) => {
                            if let Some(d) = self.egl.destroy_image_khr {
                                unsafe {
                                    let _ = d(self.display, img0);
                                }
                            }
                            return PresenterStepOutcome::Error(e);
                        }
                    };

                    let mut texs = [0u32; 2];
                    let target_fn = self.egl.egl_image_target_tex2d.unwrap();
                    let mut import_gl_err = GL_NO_ERROR;
                    unsafe {
                        // Drain any prior GL error so we accurately attribute EGLImage binding errors (P1-11).
                        while (self.gl.get_error)() != GL_NO_ERROR {}
                        (self.gl.gen_textures)(2, texs.as_mut_ptr());
                        for &(tex, img) in &[(texs[0], img0), (texs[1], img1)] {
                            (self.gl.bind_texture)(GL_TEXTURE_2D, tex);
                            (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
                            (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
                            (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
                            (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
                            target_fn(GL_TEXTURE_2D, img);
                            let err = (self.gl.get_error)();
                            if err != GL_NO_ERROR && import_gl_err == GL_NO_ERROR {
                                import_gl_err = err;
                            }
                        }
                    }
                    if import_gl_err != GL_NO_ERROR {
                        unsafe { (self.gl.delete_textures)(2, texs.as_ptr()) };
                        if let Some(d) = self.egl.destroy_image_khr {
                            unsafe {
                                let _ = d(self.display, img0);
                                let _ = d(self.display, img1);
                            }
                        }
                        return PresenterStepOutcome::Error(format!(
                            "glEGLImageTargetTexture2DOES failed: GL error 0x{import_gl_err:04x}"
                        ));
                    }

                    self.retire_staged_dmabuf();
                    self.staged_dmabuf = Some(StagedDmaBuf {
                        lease: lease.clone(),
                        img0,
                        img1,
                        tex0: texs[0],
                        tex1: texs[1],
                        last_sync: None,
                    });
                    let color = YuvColorMatrix::from_spec(
                        frame.color_space,
                        frame.color_range,
                        frame.yuvj_normalized,
                        is_p010,
                    );
                    self.staged_meta = Some(StagedFrameMeta {
                        layout: if is_p010 {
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
                        p010_packed8: false,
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
                    let (r8_int, r8_fmt) = if self.gles_major >= 3 {
                        (GL_R8, GL_RED)
                    } else if self.has_texture_rg {
                        (GL_RED, GL_RED)
                    } else {
                        (GL_LUMINANCE, GL_LUMINANCE)
                    };
                    let (rg8_int, rg8_fmt) = if self.gles_major >= 3 {
                        (GL_RG8, GL_RG)
                    } else if self.has_texture_rg {
                        (GL_RG, GL_RG)
                    } else {
                        (GL_LUMINANCE_ALPHA, GL_LUMINANCE_ALPHA)
                    };
                    let p010_packed8 = frame.layout == PixelLayout::P010 && !self.has_norm16;

                    let specs: Vec<(u32, u32, u32, u32, u32)> = match frame.layout {
                        PixelLayout::Rgba | PixelLayout::Bgra => {
                            vec![(frame.width, frame.height, GL_RGBA, GL_RGBA, GL_UNSIGNED_BYTE)]
                        }
                        PixelLayout::Nv12 => vec![
                            (frame.width, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                            (cw, ch, rg8_int, rg8_fmt, GL_UNSIGNED_BYTE),
                        ],
                        PixelLayout::P010 if p010_packed8 => vec![
                            // Pack 16-bit LE luma into RG8/LA8 and 32-bit LE UV into RGBA8!
                            (frame.width, frame.height, rg8_int, rg8_fmt, GL_UNSIGNED_BYTE),
                            (cw, ch, GL_RGBA, GL_RGBA, GL_UNSIGNED_BYTE),
                        ],
                        PixelLayout::P010 => vec![
                            (frame.width, frame.height, GL_R16_EXT, GL_RED, GL_UNSIGNED_SHORT),
                            (cw, ch, GL_RG16_EXT, GL_RG, GL_UNSIGNED_SHORT),
                        ],
                        PixelLayout::Yuv420p => vec![
                            (frame.width, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                            (cw, ch, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                            (cw, ch, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                        ],
                        PixelLayout::Yuv422p => vec![
                            (frame.width, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                            (cw, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                            (cw, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                        ],
                        PixelLayout::Yuv444p => vec![
                            (frame.width, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                            (frame.width, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                            (frame.width, frame.height, r8_int, r8_fmt, GL_UNSIGNED_BYTE),
                        ],
                    };

                    // Upload into the inactive bank so a mid-frame failure never corrupts the live bank!
                    let next_bank = 1 - self.cpu_plane_bank;
                    for (idx, (&(pw, ph, ifmt, fmt, ty), &(row_bytes, rows))) in
                        specs.iter().zip(geom.iter()).enumerate()
                    {
                        if let Err(e) = Self::ensure_gl_tex(
                            &self.gl,
                            &mut self.cpu_plane_banks[next_bank][idx],
                            pw,
                            ph,
                            ifmt,
                            fmt,
                            ty,
                            false,
                        ) {
                            return PresenterStepOutcome::Error(e);
                        }
                        if let Some(tex) = self.cpu_plane_banks[next_bank][idx].as_ref()
                            && let Err(e) = Self::upload_gl_plane_tight(
                                &self.gl,
                                tex,
                                &planes[idx],
                                strides[idx],
                                row_bytes,
                                rows,
                            )
                        {
                            return PresenterStepOutcome::Error(e);
                        }
                    }

                    self.cpu_plane_bank = next_bank;
                    self.retire_staged_dmabuf();
                    let is_p010 = frame.layout == PixelLayout::P010;
                    let color = YuvColorMatrix::from_spec(
                        frame.color_space,
                        frame.color_range,
                        frame.yuvj_normalized,
                        is_p010,
                    );
                    self.staged_meta = Some(StagedFrameMeta {
                        layout: frame.layout,
                        color,
                        coded_w: frame.width,
                        coded_h: frame.height,
                        crop_x: 0,
                        crop_y: 0,
                        display_w: frame.width,
                        display_h: frame.height,
                        p010_packed8,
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
            if w == self.physical_w && h == self.physical_h {
                return;
            }
            self.physical_w = w;
            self.physical_h = h;
            if self.make_current() {
                for slot in [&mut self.scene_rt, &mut self.blur_rt_a, &mut self.blur_rt_b] {
                    if let Some(f) = slot.take() {
                        unsafe {
                            (self.gl.delete_framebuffers)(1, &f.fbo);
                            (self.gl.delete_textures)(1, &f.tex);
                        }
                    }
                }
            }
        }

        fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
            let t0 = Instant::now();
            if !self.make_current() {
                return PresenterRenderOutcome::FallbackToCpu(
                    "eglMakeCurrent failed during render".to_string(),
                );
            }
            self.drain_in_flight_dmabufs(false);

            let hud_plan = HudCompositePlan::from_packet(hud, self.physical_w, self.physical_h);

            // Retry any pending/invalidated lossless tile uploads BEFORE drawing so refinements
            // are never silently discarded on a static desktop!
            if self.tile_state.has_pending_sync()
                && let Err(err) = self.sync_pending_tiles()
            {
                return self.handle_overlay_upload_failure(err);
            }

            // Upload visible custom cursor texture when dirty/missing; defer or escalate on GL error
            // so we NEVER report a successful presentation missing the requested cursor!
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
                if let Err(err) = Self::ensure_gl_tex(
                    &self.gl,
                    &mut self.cursor_tex,
                    self.cursor_state.w,
                    self.cursor_state.h,
                    GL_RGBA,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    true,
                ) {
                    return self.handle_overlay_upload_failure(format!("cursor alloc: {err}"));
                }
                let ct = self.cursor_tex.as_ref().unwrap();
                if let Err(err) = Self::upload_gl_plane_tight(
                    &self.gl,
                    ct,
                    &premul,
                    self.cursor_state.w as usize * 4,
                    self.cursor_state.w as usize * 4,
                    self.cursor_state.h as usize,
                ) {
                    return self.handle_overlay_upload_failure(format!("cursor upload: {err}"));
                }
                self.cursor_dirty = false;
            }

            // Upload visible HUD texture when revision changed/missing; defer or escalate on GL error
            // so blurred backdrop is NEVER presented without its foreground HUD bitmap!
            if hud_plan.draw_hud
                && let Some(pkt) = hud
                && let Some(surf) = pkt.surface.as_ref()
                && surf.is_valid()
                && (self.hud_revision != Some(surf.revision) || self.hud_tex.is_none())
            {
                if let Err(err) = Self::ensure_gl_tex(
                    &self.gl,
                    &mut self.hud_tex,
                    surf.width,
                    surf.height,
                    GL_RGBA,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    true,
                ) {
                    return self.handle_overlay_upload_failure(format!("HUD alloc: {err}"));
                }
                let ht = self.hud_tex.as_ref().unwrap();
                if let Err(err) = Self::upload_gl_plane_tight(
                    &self.gl,
                    ht,
                    &surf.rgba8,
                    surf.width as usize * 4,
                    surf.width as usize * 4,
                    surf.height as usize,
                ) {
                    return self.handle_overlay_upload_failure(format!("HUD upload: {err}"));
                }
                self.hud_revision = Some(surf.revision);
            }

            // Lazily allocate offscreen Kawase blur FBOs ONLY when hud.should_blur() == true.
            if hud_plan.run_kawase_blur {
                let (bw, bh) = hud_plan.blur_dims;
                let _ = Self::ensure_fbo_rt(&self.gl, &mut self.scene_rt, self.physical_w, self.physical_h);
                let _ = Self::ensure_fbo_rt(&self.gl, &mut self.blur_rt_a, bw, bh);
                let _ = Self::ensure_fbo_rt(&self.gl, &mut self.blur_rt_b, bw, bh);
            }
            let use_blur_path = hud_plan.run_kawase_blur
                && self.scene_rt.is_some()
                && self.blur_rt_a.is_some()
                && self.blur_rt_b.is_some();

            let primary_fbo = if use_blur_path {
                self.scene_rt.as_ref().unwrap().fbo
            } else {
                0
            };

            // Drain any stale GL error before drawing so draw-pass errors are caught cleanly (P1-10).
            unsafe {
                while (self.gl.get_error)() != GL_NO_ERROR {}
            }

            if let Some(meta) = self.staged_meta.as_ref() {
                unsafe { self.draw_video(primary_fbo, self.physical_w, self.physical_h, meta) };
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
                    unsafe { self.draw_premul_quad(ct.id, &q) };
                }
            } else {
                unsafe {
                    (self.gl.bind_framebuffer)(GL_FRAMEBUFFER, primary_fbo);
                    (self.gl.viewport)(0, 0, self.physical_w as i32, self.physical_h as i32);
                    (self.gl.clear_color)(
                        LETTERBOX_BG_RGBA[0],
                        LETTERBOX_BG_RGBA[1],
                        LETTERBOX_BG_RGBA[2],
                        1.0,
                    );
                    (self.gl.clear)(GL_COLOR_BUFFER_BIT);
                }
            }

            // Conditional 2-pass Kawase blur + Sequoia frosted-glass composite.
            if use_blur_path && let Some(pkt) = hud {
                let scene = self.scene_rt.as_ref().unwrap();
                let rt_a = self.blur_rt_a.as_ref().unwrap();
                let rt_b = self.blur_rt_b.as_ref().unwrap();
                let gl = &self.gl;

                let run_kawase = |dst_fbo: u32, dst_w: u32, dst_h: u32, src_tex: u32, u: &BlurCompositeUniformBlock| unsafe {
                    (gl.bind_framebuffer)(GL_FRAMEBUFFER, dst_fbo);
                    (gl.viewport)(0, 0, dst_w as i32, dst_h as i32);
                    (gl.disable)(GL_BLEND);
                    (gl.use_program)(self.prog_kawase);
                    self.bind_quad_vbo(self.prog_kawase);
                    let l_to = (gl.get_uniform_location)(self.prog_kawase, c"u_texel_offset".as_ptr());
                    if l_to >= 0 {
                        (gl.uniform4fv)(l_to, 1, u.texel_and_offset.as_ptr());
                    }
                    (gl.active_texture)(GL_TEXTURE0);
                    (gl.bind_texture)(GL_TEXTURE_2D, src_tex);
                    let l_t = (gl.get_uniform_location)(self.prog_kawase, c"u_tex0".as_ptr());
                    if l_t >= 0 {
                        (gl.uniform1i)(l_t, 0);
                    }
                    (gl.draw_arrays)(GL_TRIANGLES, 0, 6);
                };

                let u1 = BlurCompositeUniformBlock::kawase_pass(scene.width, scene.height, 0.5);
                run_kawase(rt_a.fbo, rt_a.width, rt_a.height, scene.tex, &u1);
                let u2 = BlurCompositeUniformBlock::kawase_pass(rt_a.width, rt_a.height, 1.5);
                run_kawase(rt_b.fbo, rt_b.width, rt_b.height, rt_a.tex, &u2);

                let comp =
                    BlurCompositeUniformBlock::backdrop_composite(pkt, self.physical_w, self.physical_h);
                unsafe {
                    (gl.bind_framebuffer)(GL_FRAMEBUFFER, 0);
                    (gl.viewport)(0, 0, self.physical_w as i32, self.physical_h as i32);
                    (gl.disable)(GL_BLEND);
                    (gl.use_program)(self.prog_hud_comp);
                    self.bind_quad_vbo(self.prog_hud_comp);
                    let set4 = |name: &CStr, v: &[f32; 4]| {
                        let loc = (gl.get_uniform_location)(self.prog_hud_comp, name.as_ptr());
                        if loc >= 0 {
                            (gl.uniform4fv)(loc, 1, v.as_ptr());
                        }
                    };
                    set4(c"u_texel_offset", &comp.texel_and_offset);
                    set4(c"u_capsule_rect", &comp.capsule_rect);
                    set4(c"u_popover_rect", &comp.popover_rect);
                    set4(c"u_blur_params", &comp.params);
                    (gl.active_texture)(GL_TEXTURE0);
                    (gl.bind_texture)(GL_TEXTURE_2D, scene.tex);
                    let l0 = (gl.get_uniform_location)(self.prog_hud_comp, c"u_tex_scene".as_ptr());
                    if l0 >= 0 {
                        (gl.uniform1i)(l0, 0);
                    }
                    (gl.active_texture)(GL_TEXTURE0 + 1);
                    (gl.bind_texture)(GL_TEXTURE_2D, rt_b.tex);
                    let l1 = (gl.get_uniform_location)(self.prog_hud_comp, c"u_tex_blur".as_ptr());
                    if l1 >= 0 {
                        (gl.uniform1i)(l1, 1);
                    }
                    (gl.draw_arrays)(GL_TRIANGLES, 0, 6);
                }
            }

            // Premultiplied HUD surface quad over backbuffer (only when current revision uploaded).
            if hud_plan.draw_hud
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
                    unsafe {
                        (self.gl.bind_framebuffer)(GL_FRAMEBUFFER, 0);
                        (self.gl.viewport)(0, 0, self.physical_w as i32, self.physical_h as i32);
                        self.draw_premul_quad(ht.id, &q);
                    }
                }
            }

            // Fence zero-copy DMA-BUF lease + EGLImageKHR handles via all-or-nothing glFenceSync!
            if let Some(staged) = self.staged_dmabuf.as_mut() {
                if let Some(old_sync) = staged.last_sync.take()
                    && let Some(sync_fns) = self.gl.sync_fns
                {
                    unsafe { (sync_fns.delete_sync)(old_sync) };
                }
                if let Some(sync_fns) = self.gl.sync_fns {
                    let s = unsafe { (sync_fns.fence_sync)(GL_SYNC_GPU_COMMANDS_COMPLETE, 0) };
                    unsafe { (self.gl.flush)() };
                    if s.is_null() {
                        unsafe { (self.gl.finish)() };
                    } else {
                        staged.last_sync = Some(s);
                    }
                } else {
                    unsafe { (self.gl.finish)() };
                }
            }

            // Check GL error across all draw passes BEFORE swapping or advancing counters (P1-10)!
            let draw_err = unsafe { (self.gl.get_error)() };
            if draw_err != GL_NO_ERROR {
                return PresenterRenderOutcome::FallbackToCpu(format!(
                    "GLES draw pass failed before swap: 0x{draw_err:04x}"
                ));
            }

            if unsafe { (self.egl.swap_buffers)(self.display, self.surface) } != EGL_TRUE {
                return PresenterRenderOutcome::FallbackToCpu("eglSwapBuffers failed".to_string());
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

#[cfg(target_os = "linux")]
pub use native::LinuxEglPresenter;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_gl_renderer_detection_refuses_llvmpipe_and_softpipe_but_allows_hw() {
        assert!(is_software_gl_renderer("llvmpipe (LLVM 17.0.6, 256 bits)", "Mesa"));
        assert!(is_software_gl_renderer("softpipe", "Mesa"));
        assert!(is_software_gl_renderer("Mesa DRI Intel", "swrast"));
        assert!(is_software_gl_renderer("Google SwiftShader", "Google Inc."));
        assert!(!is_software_gl_renderer("Mesa Intel(R) Xe Graphics (ADL GT2)", "Intel"));
        assert!(!is_software_gl_renderer("AMD Radeon RX 7800 XT", "AMD"));
        assert!(!is_software_gl_renderer("NVIDIA GeForce RTX 4080/PCIe/SSE2", "NVIDIA"));
    }

    #[test]
    fn dmabuf_separate_plane_fourcc_mapping_and_extension_parsing() {
        assert_eq!(
            separate_plane_fourccs(DRM_FORMAT_NV12).unwrap(),
            (DRM_FORMAT_R8, DRM_FORMAT_GR88, false)
        );
        assert_eq!(
            separate_plane_fourccs(DRM_FORMAT_P010).unwrap(),
            (DRM_FORMAT_R16, DRM_FORMAT_GR1616, true)
        );
        assert!(separate_plane_fourccs(0x1234_5678).is_err());

        let exts = "EGL_EXT_image_dma_buf_import EGL_EXT_image_dma_buf_import_modifiers";
        assert!(has_gl_extension(exts, "EGL_EXT_image_dma_buf_import"));
        assert!(has_gl_extension(exts, "EGL_EXT_image_dma_buf_import_modifiers"));
        assert!(!has_gl_extension(exts, "EGL_EXT_image_dma_buf"));
    }

    #[test]
    fn glsl_es_shaders_contain_all_required_uniforms_and_fbo_uv_handling() {
        assert!(GLSL_ES_FULLSCREEN_VS.contains("v_uv"));
        assert!(GLSL_ES_FULLSCREEN_VS.contains("v_fbo_uv"));
        for sym in [
            "precision highp sampler2D;",
            "lanczos2_weights",
            "sample_p010_packed8_luma_lanczos2",
            "sample_p010_packed8_chroma_linear",
            "yuv_to_srgb",
            "u_tex_tiles",
            "u_crop_uv",
            "u_chroma_crop_uv",
            "u_chroma_info",
            "u_chroma_clamp_uv",
            "u_flags",
        ] {
            assert!(GLSL_ES_VIDEO_FS.contains(sym), "missing {sym}");
        }
        assert!(GLSL_ES_KAWASE_FS.contains("v_fbo_uv"));
        assert!(GLSL_ES_HUD_COMPOSITE_FS.contains("sd_rounded_box"));
        assert!(GLSL_ES_HUD_COMPOSITE_FS.contains("v_fbo_uv"));
        // Matching precision on u_win_opacity in both quad shader stages (P1-07).
        assert!(GLSL_ES_QUAD_VS.contains("uniform highp vec4 u_win_opacity;"));
        assert!(GLSL_ES_QUAD_FS.contains("uniform highp vec4 u_win_opacity;"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_egl_presenter_gracefully_refuses_headless_null_handles() {
        let res = unsafe {
            LinuxEglPresenter::new(crate::presenter::PlatformSurfaceHandles {
                x11_display: 0,
                x11_window: 0,
                physical_w: 1280,
                physical_h: 720,
                scale_factor: 1.0,
            })
        };
        assert!(res.is_err());
    }
}
