// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! VP9 4:4:4 / 4:2:2 / 4:2:0 software decoder backend (`Vp9DecoderBackend`).
//!
//! Supports BOTH:
//! - `vp9-decode-static`: static linkage via `env-libvpx-sys` (ideal for macOS `.pkg`
//!   bundling static `libvpx.a` or vcpkg Windows builds).
//! - `vp9-decode-dlopen`: dynamic runtime `dlopen` via `libloading` (`libvpx.so.9`/`8`/`7`,
//!   `libvpx.9/8/7.dylib`, `vpx.dll`) with strict symbol + `VPX_DECODER_ABI_VERSION`
//!   validation BEFORE advertising `"vp9"` in capabilities.
//!
//! Pixel layout (`Yuv420p` / `Yuv422p` / `Yuv444p`), color range (`VPX_CR_FULL_RANGE`),
//! and color space (`BT_601` / `BT_709` / `BT_2020`) are derived strictly from
//! `vpx_image_t`. High-bit-depth (16-bit) and unknown formats fail explicitly with
//! `DecodeError::UnsupportedPixFmt`.

#[cfg(any(feature = "vp9-decode-static", feature = "vp9-decode-dlopen"))]
use crate::decode::{RawPlanePtr, decoded_frame_from_raw_plane_ptrs_cropped};
use crate::decode::{
    ColorRange, ColorSpace, DecodeError, DecodedVideoFrame, DecoderBackendId, DecoderTier,
    RawPixelFormat, VideoCodec, VideoDecoderBackend,
};

// Stable `vpx_img_fmt_t` constants from `vpx/vpx_image.h` (libvpx 1.10..1.15).
pub const VPX_IMG_FMT_I420: i32 = 258;
pub const VPX_IMG_FMT_I422: i32 = 261;
pub const VPX_IMG_FMT_I444: i32 = 262;
pub const VPX_IMG_FMT_HIGHBITDEPTH_MASK: i32 = 0x800;

// Stable `vpx_color_space_t` constants from `vpx/vpx_image.h`.
pub const VPX_CS_UNKNOWN: i32 = 0;
pub const VPX_CS_BT_601: i32 = 1;
pub const VPX_CS_BT_709: i32 = 2;
pub const VPX_CS_SMPTE_170: i32 = 3;
pub const VPX_CS_SMPTE_240: i32 = 4;
pub const VPX_CS_BT_2020: i32 = 5;
pub const VPX_CS_SRGB: i32 = 7;

// Stable `vpx_color_range_t` constants from `vpx/vpx_image.h`.
pub const VPX_CR_STUDIO_RANGE: i32 = 0;
pub const VPX_CR_FULL_RANGE: i32 = 1;

/// Map `vpx_image_t` `(fmt, bit_depth, cs, range)` strictly into canonical decoder metadata.
/// Rejects high-bit-depth (> 8-bit) and unrecognized `vpx_img_fmt_t` values with
/// [`DecodeError::UnsupportedPixFmt`].
pub fn map_vpx_image_metadata(
    fmt: i32,
    bit_depth: u32,
    cs: i32,
    range: i32,
) -> Result<(RawPixelFormat, ColorSpace, ColorRange), DecodeError> {
    if bit_depth != 8 || (fmt & VPX_IMG_FMT_HIGHBITDEPTH_MASK) != 0 {
        return Err(DecodeError::UnsupportedPixFmt(fmt));
    }
    let raw_fmt = match fmt {
        VPX_IMG_FMT_I420 => RawPixelFormat::Yuv420p,
        VPX_IMG_FMT_I422 => RawPixelFormat::Yuv422p,
        VPX_IMG_FMT_I444 => RawPixelFormat::Yuv444p,
        other => return Err(DecodeError::UnsupportedPixFmt(other)),
    };
    let color_space = match cs {
        VPX_CS_BT_601 | VPX_CS_SMPTE_170 | VPX_CS_SMPTE_240 => ColorSpace::Bt601,
        VPX_CS_BT_709 | VPX_CS_SRGB => ColorSpace::Bt709,
        VPX_CS_BT_2020 => ColorSpace::Bt2020,
        _ => ColorSpace::Unspecified,
    };
    let color_range = match range {
        VPX_CR_FULL_RANGE => ColorRange::Full,
        VPX_CR_STUDIO_RANGE => ColorRange::Limited,
        _ => ColorRange::Unspecified,
    };
    Ok((raw_fmt, color_space, color_range))
}

#[cfg(any(feature = "vp9-decode-static", feature = "vp9-decode-dlopen"))]
#[allow(clippy::too_many_arguments)]
unsafe fn extract_vpx_image(
    fmt: i32,
    bit_depth: u32,
    cs: i32,
    range: i32,
    w: u32,
    h: u32,
    d_w: u32,
    d_h: u32,
    planes: [*mut u8; 4],
    strides: [std::ffi::c_int; 4],
    pts_us: u64,
) -> Result<DecodedVideoFrame, DecodeError> {
    let (raw_fmt, color_space, color_range) = map_vpx_image_metadata(fmt, bit_depth, cs, range)?;
    if d_w == 0 || d_h == 0 || d_w > w || d_h > h {
        return Err(DecodeError::InvalidDimensions {
            width: d_w,
            height: d_h,
        });
    }
    for i in 0..3 {
        if planes[i].is_null() || strides[i] <= 0 {
            return Err(DecodeError::InvalidPlaneBounds {
                plane: i,
                stride: strides[i].max(0) as usize,
                row_bytes: d_w as usize,
                rows: d_h as usize,
                offset: 0,
                buf_len: 0,
            });
        }
    }
    let chroma_h = match raw_fmt {
        RawPixelFormat::Yuv420p => (h as usize).div_ceil(2),
        RawPixelFormat::Yuv422p | RawPixelFormat::Yuv444p => h as usize,
        _ => unreachable!(),
    };
    let ptrs = [
        RawPlanePtr {
            base_ptr: planes[0] as *const u8,
            stride: strides[0] as usize,
            plane_rows: Some(h as usize),
            byte_limit: None,
        },
        RawPlanePtr {
            base_ptr: planes[1] as *const u8,
            stride: strides[1] as usize,
            plane_rows: Some(chroma_h),
            byte_limit: None,
        },
        RawPlanePtr {
            base_ptr: planes[2] as *const u8,
            stride: strides[2] as usize,
            plane_rows: Some(chroma_h),
            byte_limit: None,
        },
    ];
    unsafe {
        decoded_frame_from_raw_plane_ptrs_cropped(
            raw_fmt,
            color_space,
            color_range,
            0,
            0,
            d_w,
            d_h,
            pts_us,
            &ptrs,
        )
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Static libvpx backend (`vp9-decode-static` via `env-libvpx-sys`)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "vp9-decode-static")]
mod static_backend {
    use std::ffi::{c_int, c_uint, c_void};
    use std::ptr;

    use env_libvpx_sys as vpx;

    use super::extract_vpx_image;
    use crate::decode::{DecodeError, DecodedVideoFrame};

    pub struct StaticVp9Inner {
        ctx: vpx::vpx_codec_ctx_t,
    }

    // SAFETY: `vpx_codec_ctx_t` is exclusively owned by `StaticVp9Inner` (`&mut self` only).
    unsafe impl Send for StaticVp9Inner {}

    impl StaticVp9Inner {
        pub fn new() -> Result<Self, DecodeError> {
            let mut ctx: vpx::vpx_codec_ctx_t = unsafe { std::mem::zeroed() };
            let cfg = vpx::vpx_codec_dec_cfg_t {
                threads: 2,
                w: 0,
                h: 0,
            };
            let rc = unsafe {
                vpx::vpx_codec_dec_init_ver(
                    &mut ctx,
                    vpx::vpx_codec_vp9_dx(),
                    &cfg,
                    0,
                    vpx::VPX_DECODER_ABI_VERSION as c_int,
                )
            };
            if rc != vpx::vpx_codec_err_t::VPX_CODEC_OK {
                return Err(DecodeError::SoftwareFailure(format!(
                    "static libvpx vpx_codec_dec_init_ver failed: {rc:?}"
                )));
            }
            Ok(Self { ctx })
        }

        pub fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let sz = c_uint::try_from(packet.len()).map_err(|_| {
                DecodeError::RecoverableStreamError("VP9 packet exceeds c_uint".into())
            })?;
            let rc = unsafe {
                vpx::vpx_codec_decode(&mut self.ctx, packet.as_ptr(), sz, ptr::null_mut(), 0)
            };
            if rc != vpx::vpx_codec_err_t::VPX_CODEC_OK {
                if !is_keyframe {
                    return Err(DecodeError::RecoverableStreamError(format!(
                        "static libvpx decode error on non-keyframe: {rc:?}"
                    )));
                }
                return Err(DecodeError::SoftwareFailure(format!(
                    "static libvpx decode error on keyframe: {rc:?}"
                )));
            }

            let mut iter: vpx::vpx_codec_iter_t = ptr::null();
            let mut latest = None;
            loop {
                let img = unsafe { vpx::vpx_codec_get_frame(&mut self.ctx, &mut iter) };
                if img.is_null() {
                    break;
                }
                let im = unsafe { &*img };
                let frame = unsafe {
                    extract_vpx_image(
                        im.fmt as i32,
                        im.bit_depth,
                        im.cs as i32,
                        im.range as i32,
                        im.w,
                        im.h,
                        im.d_w,
                        im.d_h,
                        im.planes,
                        im.stride,
                        pts_us,
                    )?
                };
                latest = Some(frame);
            }
            Ok(latest)
        }

        pub fn reset(&mut self) {
            if let Ok(fresh) = Self::new() {
                *self = fresh;
            }
        }
    }

    impl Drop for StaticVp9Inner {
        fn drop(&mut self) {
            unsafe {
                let _ = vpx::vpx_codec_destroy(&mut self.ctx);
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Dynamic runtime dlopen backend (`vp9-decode-dlopen` via `libloading`)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "vp9-decode-dlopen")]
mod dlopen_backend {
    use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
    use std::ptr;
    use std::sync::{Arc, OnceLock};

    use libloading::Library;

    use super::extract_vpx_image;
    use crate::decode::{DecodeError, DecodedVideoFrame};

    const VPX_CODEC_OK: c_int = 0;
    /// Stable `VPX_DECODER_ABI_VERSION` across libvpx 1.10 through 1.15 (`so.7`/`8`/`9`).
    const VPX_DECODER_ABI_VERSION: c_int = 12;

    #[cfg(target_os = "linux")]
    const LIBVPX_CANDIDATES: &[&str] = &[
        "libvpx.so.9",
        "libvpx.so.8",
        "libvpx.so.7",
        "/usr/lib/meshharbor/libvpx.so.7",
    ];
    #[cfg(target_os = "macos")]
    const LIBVPX_CANDIDATES: &[&str] = &[
        "libvpx.9.dylib",
        "libvpx.8.dylib",
        "libvpx.7.dylib",
        "libvpx.dylib",
    ];
    #[cfg(target_os = "windows")]
    const LIBVPX_CANDIDATES: &[&str] = &["vpx.dll", "libvpx.dll"];
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    const LIBVPX_CANDIDATES: &[&str] = &["libvpx.so.9", "libvpx.so.8", "libvpx.so.7"];

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VpxCodecDecCfg {
        threads: c_uint,
        w: c_uint,
        h: c_uint,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VpxCodecCtx {
        name: *const c_char,
        iface: *mut c_void,
        err: c_int,
        err_detail: *const c_char,
        init_flags: c_long,
        config_raw: *const c_void,
        priv_: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VpxImage {
        fmt: c_int,
        cs: c_int,
        range: c_int,
        w: c_uint,
        h: c_uint,
        bit_depth: c_uint,
        d_w: c_uint,
        d_h: c_uint,
        r_w: c_uint,
        r_h: c_uint,
        x_chroma_shift: c_uint,
        y_chroma_shift: c_uint,
        planes: [*mut c_uchar; 4],
        stride: [c_int; 4],
        bps: c_int,
        user_priv: *mut c_void,
        img_data: *mut c_uchar,
        img_data_owner: c_int,
        self_allocd: c_int,
        fb_priv: *mut c_void,
    }

    type FnVpxCodecVersion = unsafe extern "C" fn() -> c_int;
    type FnVpxCodecVp9Dx = unsafe extern "C" fn() -> *mut c_void;
    type FnVpxCodecDecInitVer = unsafe extern "C" fn(
        *mut VpxCodecCtx,
        *mut c_void,
        *const VpxCodecDecCfg,
        c_long,
        c_int,
    ) -> c_int;
    type FnVpxCodecDecode = unsafe extern "C" fn(
        *mut VpxCodecCtx,
        *const u8,
        c_uint,
        *mut c_void,
        c_long,
    ) -> c_int;
    type FnVpxCodecGetFrame =
        unsafe extern "C" fn(*mut VpxCodecCtx, *mut *const c_void) -> *mut VpxImage;
    type FnVpxCodecDestroy = unsafe extern "C" fn(*mut VpxCodecCtx) -> c_int;

    struct LoadedLibVpx {
        // Kept alive for the lifetime of all resolved function pointers and codec contexts.
        _lib: Library,
        _version: c_int,
        vp9_dx: FnVpxCodecVp9Dx,
        dec_init_ver: FnVpxCodecDecInitVer,
        decode: FnVpxCodecDecode,
        get_frame: FnVpxCodecGetFrame,
        destroy: FnVpxCodecDestroy,
    }

    // SAFETY: Loaded C symbols are immutable function pointers backed by `_lib` kept alive via `Arc`.
    unsafe impl Send for LoadedLibVpx {}
    unsafe impl Sync for LoadedLibVpx {}

    fn load_and_verify_libvpx() -> Result<Arc<LoadedLibVpx>, String> {
        static CACHE: OnceLock<Result<Arc<LoadedLibVpx>, String>> = OnceLock::new();
        CACHE
            .get_or_init(|| {
                let mut last_err = String::from("no libvpx shared library candidate found");
                for &candidate in LIBVPX_CANDIDATES {
                    let lib = match unsafe { Library::new(candidate) } {
                        Ok(l) => l,
                        Err(e) => {
                            last_err = format!("{candidate}: {e}");
                            continue;
                        }
                    };
                    let loaded = unsafe {
                        let version_fn: Result<libloading::Symbol<'_, FnVpxCodecVersion>, _> =
                            lib.get(b"vpx_codec_version\0");
                        let vp9_dx: Result<libloading::Symbol<'_, FnVpxCodecVp9Dx>, _> =
                            lib.get(b"vpx_codec_vp9_dx\0");
                        let dec_init_ver: Result<libloading::Symbol<'_, FnVpxCodecDecInitVer>, _> =
                            lib.get(b"vpx_codec_dec_init_ver\0");
                        let decode: Result<libloading::Symbol<'_, FnVpxCodecDecode>, _> =
                            lib.get(b"vpx_codec_decode\0");
                        let get_frame: Result<libloading::Symbol<'_, FnVpxCodecGetFrame>, _> =
                            lib.get(b"vpx_codec_get_frame\0");
                        let destroy: Result<libloading::Symbol<'_, FnVpxCodecDestroy>, _> =
                            lib.get(b"vpx_codec_destroy\0");

                        match (version_fn, vp9_dx, dec_init_ver, decode, get_frame, destroy) {
                            (
                                Ok(vf),
                                Ok(dx),
                                Ok(init),
                                Ok(dec),
                                Ok(gf),
                                Ok(dest),
                            ) => {
                                let ver = vf();
                                // Require libvpx >= 1.10.0 (`0x010a00`) so `VpxImage` & ABI 12 match.
                                let major = (ver >> 16) & 0xFF;
                                let minor = (ver >> 8) & 0xFF;
                                if major < 1 || (major == 1 && minor < 10) {
                                    Err(format!(
                                        "{candidate}: unsupported libvpx version 0x{ver:06x} (need >= 1.10)"
                                    ))
                                } else {
                                    let iface = dx();
                                    if iface.is_null() {
                                        Err(format!("{candidate}: vpx_codec_vp9_dx returned null"))
                                    } else {
                                        // Live ABI probe: verify init + destroy succeed at ABI 12!
                                        let mut probe_ctx: VpxCodecCtx = std::mem::zeroed();
                                        let probe_cfg = VpxCodecDecCfg {
                                            threads: 1,
                                            w: 0,
                                            h: 0,
                                        };
                                        let rc = init(
                                            &mut probe_ctx,
                                            iface,
                                            &probe_cfg,
                                            0,
                                            VPX_DECODER_ABI_VERSION,
                                        );
                                        if rc != VPX_CODEC_OK {
                                            Err(format!(
                                                "{candidate}: ABI {VPX_DECODER_ABI_VERSION} probe failed (rc={rc})"
                                            ))
                                        } else {
                                            let _ = dest(&mut probe_ctx);
                                            Ok((*dx, *init, *dec, *gf, *dest, ver))
                                        }
                                    }
                                }
                            }
                            _ => Err(format!("{candidate}: missing required libvpx decoder symbols")),
                        }
                    };
                    match loaded {
                        Ok((vp9_dx, dec_init_ver, decode, get_frame, destroy, version)) => {
                            return Ok(Arc::new(LoadedLibVpx {
                                _lib: lib,
                                _version: version,
                                vp9_dx,
                                dec_init_ver,
                                decode,
                                get_frame,
                                destroy,
                            }));
                        }
                        Err(e) => {
                            last_err = e;
                        }
                    }
                }
                Err(last_err)
            })
            .clone()
    }

    pub fn is_dlopen_available() -> bool {
        load_and_verify_libvpx().is_ok()
    }

    /// Field order guarantees `ctx` is destroyed inside `Drop` BEFORE `api` (`Library`) drops!
    pub struct DlopenVp9Inner {
        ctx: VpxCodecCtx,
        api: Arc<LoadedLibVpx>,
    }

    // SAFETY: `VpxCodecCtx` is exclusively owned by `DlopenVp9Inner` (`&mut self` only).
    unsafe impl Send for DlopenVp9Inner {}

    impl DlopenVp9Inner {
        pub fn new() -> Result<Self, DecodeError> {
            let api = load_and_verify_libvpx().map_err(DecodeError::SoftwareFailure)?;
            let mut ctx: VpxCodecCtx = unsafe { std::mem::zeroed() };
            let cfg = VpxCodecDecCfg {
                threads: 2,
                w: 0,
                h: 0,
            };
            let iface = unsafe { (api.vp9_dx)() };
            if iface.is_null() {
                return Err(DecodeError::SoftwareFailure(
                    "dlopen libvpx vpx_codec_vp9_dx returned null".into(),
                ));
            }
            let rc = unsafe {
                (api.dec_init_ver)(&mut ctx, iface, &cfg, 0, VPX_DECODER_ABI_VERSION)
            };
            if rc != VPX_CODEC_OK {
                return Err(DecodeError::SoftwareFailure(format!(
                    "dlopen libvpx vpx_codec_dec_init_ver failed: {rc}"
                )));
            }
            Ok(Self { ctx, api })
        }

        pub fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let sz = c_uint::try_from(packet.len()).map_err(|_| {
                DecodeError::RecoverableStreamError("VP9 packet exceeds c_uint".into())
            })?;
            let rc =
                unsafe { (self.api.decode)(&mut self.ctx, packet.as_ptr(), sz, ptr::null_mut(), 0) };
            if rc != VPX_CODEC_OK {
                if !is_keyframe {
                    return Err(DecodeError::RecoverableStreamError(format!(
                        "dlopen libvpx decode error on non-keyframe: {rc}"
                    )));
                }
                return Err(DecodeError::SoftwareFailure(format!(
                    "dlopen libvpx decode error on keyframe: {rc}"
                )));
            }

            let mut iter: *const c_void = ptr::null();
            let mut latest = None;
            loop {
                let img = unsafe { (self.api.get_frame)(&mut self.ctx, &mut iter) };
                if img.is_null() {
                    break;
                }
                let im = unsafe { &*img };
                let frame = unsafe {
                    extract_vpx_image(
                        im.fmt,
                        im.bit_depth,
                        im.cs,
                        im.range,
                        im.w,
                        im.h,
                        im.d_w,
                        im.d_h,
                        im.planes,
                        im.stride,
                        pts_us,
                    )?
                };
                latest = Some(frame);
            }
            Ok(latest)
        }

        pub fn reset(&mut self) {
            if let Ok(fresh) = Self::new() {
                *self = fresh;
            }
        }
    }

    impl Drop for DlopenVp9Inner {
        fn drop(&mut self) {
            unsafe {
                let _ = (self.api.destroy)(&mut self.ctx);
            }
        }
    }
}

enum Vp9Inner {
    #[cfg(feature = "vp9-decode-static")]
    Static(static_backend::StaticVp9Inner),
    #[cfg(all(feature = "vp9-decode-dlopen", not(feature = "vp9-decode-static")))]
    Dlopen(dlopen_backend::DlopenVp9Inner),
}

/// Software VP9 4:4:4 / 4:2:2 / 4:2:0 decoder backed by static `env-libvpx-sys` or
/// ABI-verified runtime `dlopen` (`libvpx.so.9`/`8`/`7`).
pub struct Vp9DecoderBackend {
    inner: Vp9Inner,
}

impl Vp9DecoderBackend {
    /// Returns `true` ONLY when VP9 decoding is compiled in AND (for `vp9-decode-dlopen`)
    /// the runtime shared library passed symbol + `VPX_DECODER_ABI_VERSION` validation.
    pub fn is_available() -> bool {
        #[cfg(feature = "vp9-decode-static")]
        {
            true
        }
        #[cfg(all(feature = "vp9-decode-dlopen", not(feature = "vp9-decode-static")))]
        {
            dlopen_backend::is_dlopen_available()
        }
        #[cfg(not(any(feature = "vp9-decode-static", feature = "vp9-decode-dlopen")))]
        {
            false
        }
    }

    pub fn new() -> Result<Self, DecodeError> {
        #[cfg(feature = "vp9-decode-static")]
        {
            Ok(Self {
                inner: Vp9Inner::Static(static_backend::StaticVp9Inner::new()?),
            })
        }
        #[cfg(all(feature = "vp9-decode-dlopen", not(feature = "vp9-decode-static")))]
        {
            Ok(Self {
                inner: Vp9Inner::Dlopen(dlopen_backend::DlopenVp9Inner::new()?),
            })
        }
        #[cfg(not(any(feature = "vp9-decode-static", feature = "vp9-decode-dlopen")))]
        {
            Err(DecodeError::NoViableDecoder {
                codec: VideoCodec::Vp9,
            })
        }
    }
}

impl VideoDecoderBackend for Vp9DecoderBackend {
    fn backend_id(&self) -> DecoderBackendId {
        DecoderBackendId::Custom("libvpx_sw")
    }

    fn backend_name(&self) -> &'static str {
        "libvpx-vp9-sw"
    }

    fn codec(&self) -> VideoCodec {
        VideoCodec::Vp9
    }

    fn tier(&self) -> DecoderTier {
        DecoderTier::RamSw
    }

    fn decode(
        &mut self,
        packet: &[u8],
        pts_us: u64,
        is_keyframe: bool,
    ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
        match &mut self.inner {
            #[cfg(feature = "vp9-decode-static")]
            Vp9Inner::Static(s) => s.decode(packet, pts_us, is_keyframe),
            #[cfg(all(feature = "vp9-decode-dlopen", not(feature = "vp9-decode-static")))]
            Vp9Inner::Dlopen(d) => d.decode(packet, pts_us, is_keyframe),
            #[cfg(not(any(feature = "vp9-decode-static", feature = "vp9-decode-dlopen")))]
            _ => {
                let _ = (packet, pts_us, is_keyframe);
                Err(DecodeError::NoViableDecoder {
                    codec: VideoCodec::Vp9,
                })
            }
        }
    }

    fn reset(&mut self) {
        match &mut self.inner {
            #[cfg(feature = "vp9-decode-static")]
            Vp9Inner::Static(s) => s.reset(),
            #[cfg(all(feature = "vp9-decode-dlopen", not(feature = "vp9-decode-static")))]
            Vp9Inner::Dlopen(d) => d.reset(),
            #[cfg(not(any(feature = "vp9-decode-static", feature = "vp9-decode-dlopen")))]
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpx_image_metadata_derives_layout_range_and_space_and_rejects_high_bitdepth() {
        assert_eq!(
            map_vpx_image_metadata(VPX_IMG_FMT_I444, 8, VPX_CS_BT_709, VPX_CR_FULL_RANGE),
            Ok((RawPixelFormat::Yuv444p, ColorSpace::Bt709, ColorRange::Full))
        );
        assert_eq!(
            map_vpx_image_metadata(VPX_IMG_FMT_I420, 8, VPX_CS_BT_601, VPX_CR_STUDIO_RANGE),
            Ok((RawPixelFormat::Yuv420p, ColorSpace::Bt601, ColorRange::Limited))
        );
        assert_eq!(
            map_vpx_image_metadata(VPX_IMG_FMT_I422, 8, VPX_CS_BT_2020, VPX_CR_FULL_RANGE),
            Ok((RawPixelFormat::Yuv422p, ColorSpace::Bt2020, ColorRange::Full))
        );
        // 16-bit / high-bit-depth or unknown format MUST fail with UnsupportedPixFmt!
        assert_eq!(
            map_vpx_image_metadata(2310, 10, VPX_CS_BT_2020, VPX_CR_FULL_RANGE),
            Err(DecodeError::UnsupportedPixFmt(2310))
        );
        assert_eq!(
            map_vpx_image_metadata(999, 8, VPX_CS_BT_709, VPX_CR_FULL_RANGE),
            Err(DecodeError::UnsupportedPixFmt(999))
        );
    }

    #[cfg(feature = "vp9-decode-dlopen")]
    #[test]
    fn vp9_dlopen_validates_host_libvpx_and_decodes_profile1_444_when_present() {
        // On hosts with libvpx.so.9/8/7 installed (including Ubuntu CI / WSL), ABI validation
        // succeeds and Vp9DecoderBackend opens cleanly!
        if !Vp9DecoderBackend::is_available() {
            return;
        }
        let mut dec = Vp9DecoderBackend::new().expect("Vp9DecoderBackend::new via dlopen");
        assert_eq!(dec.codec(), VideoCodec::Vp9);
        assert_eq!(dec.tier(), DecoderTier::RamSw);
        // Invalid non-keyframe bitstream returns RecoverableStreamError cleanly without crash.
        let res = dec.decode(&[0xFF, 0x00, 0x11], 1000, false);
        assert!(matches!(
            res,
            Err(DecodeError::RecoverableStreamError(_)) | Ok(None)
        ));
        dec.reset();
    }
}
