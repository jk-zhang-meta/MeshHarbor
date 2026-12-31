// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Clean-room MPL-2.0 Native Video Decoder Pipeline & Display-Local Fallback Ladder.
//!
//! Incorporates battle-tested architectural invariants cleanly in Rust:
//! 1. **Mandatory `YUVJ420P/422P/444P` -> canonical `YUV420P/422P/444P` + forced
//!    `ColorRange::Full` normalization**: prevents software-decoder black screens on
//!    legacy GPUs (e.g., GT 710 without H.265 HW decode) while preserving bitstream
//!    color range (such as BT.601 Limited NV12) on non-`YUVJ*` frames.
//! 2. **Explicit `Err(DecodeError::UnsupportedPixFmt)`** on unknown pixel formats
//!    (never silent `Ok(None)`), plus checked plane strides & SW transfer reset on
//!    format/geometry change.
//! 3. **Display-local progressive fallback ladder** (`VRAM HW -> RAM HW -> RAM SW ->
//!    Codec`): `DisplayDecoderExclusions` is owned strictly per display/session and
//!    NEVER poisons a process-global GPU blacklist.
//! 4. **Sustained zero-frame stall detector**: requests IDR every 8 zero-frame
//!    packets and escalates after 3 zero-frame keyframes OR 30 zero-frame packets
//!    (ignoring intra-refresh and bounded HEVC zero-refs recovery <= 3 rounds),
//!    preserving `awaiting_keyframe` (`wait_for_key`) across decoder resets.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;

pub use crate::decode_hevc::{
    HEVC_NAL_AUD, HEVC_NAL_BLA_W_LP, HEVC_NAL_CRA_NUT, HEVC_NAL_EOB, HEVC_NAL_EOS, HEVC_NAL_FD,
    HEVC_NAL_IDR_N_LP, HEVC_NAL_IDR_W_RADL, HEVC_NAL_PPS, HEVC_NAL_SEI_PREFIX,
    HEVC_NAL_SEI_SUFFIX, HEVC_NAL_SPS, HEVC_NAL_TRAIL_N, HEVC_NAL_TRAIL_R, HEVC_NAL_VPS,
    HevcAnnexBParse, HevcParamSetTracker, HevcParamSetUpdate, HevcSpsMeta, hevc_is_irap,
    hevc_nal_type, inspect_hevc_sps_meta, inspect_hevc_sps_vui_color, parse_hevc_annexb_to_hvcc,
    parse_hevc_sps_meta,
};
pub use crate::decode_vp9::{
    VPX_CR_FULL_RANGE, VPX_CR_STUDIO_RANGE, VPX_CS_BT_601, VPX_CS_BT_709, VPX_CS_BT_2020,
    VPX_CS_SMPTE_170, VPX_CS_SMPTE_240, VPX_CS_SRGB, VPX_CS_UNKNOWN, VPX_IMG_FMT_I420,
    VPX_IMG_FMT_I422, VPX_IMG_FMT_I444, Vp9DecoderBackend, map_vpx_image_metadata,
};

/// Request a coalesced IDR every N consecutive zero-frame packets.
pub const NO_FRAME_KEYFRAME_REQUEST_INTERVAL: u32 = 8;
/// Escalate decoder tier after N consecutive keyframes producing zero frames.
pub const MAX_NO_FRAME_KEYFRAME_COUNTER: u32 = 3;
/// Escalate decoder tier after N consecutive non-empty packets producing zero frames.
pub const MAX_NO_FRAME_COUNTER: u32 = 30;
/// Bounded wall-clock deadline for startup stall recovery after an initial keyframe outputs 0 frames.
pub const MAX_STARTUP_RECOVERY_DEADLINE: Duration = Duration::from_secs(5);
/// Maximum bounded HEVC zero-refs recovery rounds ignored by the stall counter.
pub const MAX_HEVC_ZERO_REFS_RECOVERY_ROUNDS: u32 = 3;

/// Supported remote-desktop video codecs (H.264 baseline + capability-gated H.265/VP9/AV1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoCodec {
    H264,
    H265,
    Vp9,
    Av1,
}

impl VideoCodec {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::H265 => "h265",
            Self::Vp9 => "vp9",
            Self::Av1 => "av1",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "h264" | "avc" => Some(Self::H264),
            "h265" | "hevc" => Some(Self::H265),
            "vp9" => Some(Self::Vp9),
            "av1" => Some(Self::Av1),
            _ => None,
        }
    }

    /// Simpler codec rung used only after `RamSw` fails on the current codec.
    pub const fn fallback_codec(self) -> Option<Self> {
        match self {
            Self::Av1 => Some(Self::Vp9),
            Self::Vp9 => Some(Self::H265),
            Self::H265 => Some(Self::H264),
            Self::H264 => None,
        }
    }
}

/// Progressive decoding execution tier (strict high-performance-first order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecoderTier {
    /// Zero-copy GPU surface decode (D3D11 / Metal CVPixelBuffer).
    VramHw = 0,
    /// Hardware decode with host RAM transfer (D3D11VA / VideoToolbox / VA-API).
    RamHw = 1,
    /// Software CPU decode (FFmpeg SW / OpenH264 / dav1d).
    RamSw = 2,
}

impl DecoderTier {
    pub const ALL_ORDERED: [Self; 3] = [Self::VramHw, Self::RamHw, Self::RamSw];
}

/// Concrete decoder backend identifier reported in telemetry (`wave1_api_contracts.md §3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecoderBackendId {
    VideoToolbox,
    D3d11Va,
    VaApi,
    FfmpegSw,
    OpenH264Sw,
    Custom(&'static str),
}

impl DecoderBackendId {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::VideoToolbox => "videotoolbox",
            Self::D3d11Va => "d3d11va",
            Self::VaApi => "vaapi",
            Self::FfmpegSw => "ffmpeg_sw",
            Self::OpenH264Sw => "openh264_sw",
            Self::Custom(s) => s,
        }
    }

    /// Descriptive active backend telemetry label explicitly distinguishing hardware
    /// GPU decode from software CPU decode (e.g. `"videotoolbox-hw"`, `"mf-d3d11-hw"`,
    /// `"vaapi-hw"`, `"openh264-sw"`).
    pub const fn active_name(self) -> &'static str {
        match self {
            Self::VideoToolbox => "videotoolbox-hw",
            Self::D3d11Va => "mf-d3d11-hw",
            Self::VaApi => "vaapi-hw",
            Self::FfmpegSw => "ffmpeg-sw",
            Self::OpenH264Sw => "openh264-sw",
            Self::Custom(s) => s,
        }
    }
}

/// Raw pixel format emitted by a decoder (including deprecated FFmpeg `AV_PIX_FMT_YUVJ*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawPixelFormat {
    /// `AV_PIX_FMT_YUV420P` (0)
    Yuv420p,
    /// `AV_PIX_FMT_YUV422P` (4)
    Yuv422p,
    /// `AV_PIX_FMT_YUV444P` (5)
    Yuv444p,
    /// `AV_PIX_FMT_YUVJ420P` (12) — deprecated full-range planar 4:2:0
    Yuvj420p,
    /// `AV_PIX_FMT_YUVJ422P` (13) — deprecated full-range planar 4:2:2
    Yuvj422p,
    /// `AV_PIX_FMT_YUVJ444P` (14) — deprecated full-range planar 4:4:4
    Yuvj444p,
    /// `AV_PIX_FMT_NV12` (23)
    Nv12,
    /// `AV_PIX_FMT_P010LE` (161) — 10-bit biplanar 4:2:0 (upper 10 bits of little-endian u16)
    P010,
    /// `AV_PIX_FMT_RGBA` (26)
    Rgba,
    /// `AV_PIX_FMT_BGRA` (28)
    Bgra,
    /// Unrecognized raw FFmpeg / platform pixel format code.
    Unsupported(i32),
}

impl RawPixelFormat {
    /// Map FFmpeg `AVPixelFormat` integer discriminants into [`RawPixelFormat`].
    pub const fn from_ffmpeg_pix_fmt(code: i32) -> Self {
        match code {
            0 => Self::Yuv420p,
            4 => Self::Yuv422p,
            5 => Self::Yuv444p,
            12 => Self::Yuvj420p,
            13 => Self::Yuvj422p,
            14 => Self::Yuvj444p,
            23 => Self::Nv12,
            26 => Self::Rgba,
            28 => Self::Bgra,
            161 => Self::P010,
            other => Self::Unsupported(other),
        }
    }
}

/// Canonical pixel layout consumed by the presentation / GPU upload layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PixelLayout {
    Yuv420p,
    Yuv422p,
    Yuv444p,
    Nv12,
    P010,
    Rgba,
    Bgra,
}

/// Video sample dynamic range (MPEG limited vs JPEG full).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ColorRange {
    #[default]
    Unspecified,
    /// TV / MPEG range: luma `[16, 235]`, chroma `[16, 240]`.
    Limited,
    /// PC / JPEG range: luma & chroma `[0, 255]`.
    Full,
}

/// YCbCr matrix coefficients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ColorSpace {
    #[default]
    Unspecified,
    Bt601,
    Bt709,
    Bt2020,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecodeError {
    #[error("unsupported decoded pixel format: {0}")]
    UnsupportedPixFmt(i32),

    #[error("invalid decoded frame dimensions: {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },

    #[error("invalid plane {plane} bounds: stride={stride}, row_bytes={row_bytes}, rows={rows}, offset={offset}, buf_len={buf_len}")]
    InvalidPlaneBounds {
        plane: usize,
        stride: usize,
        row_bytes: usize,
        rows: usize,
        offset: usize,
        buf_len: usize,
    },

    #[error("hardware decoder failure: {0}")]
    HardwareFailure(String),

    #[error("software decoder failure: {0}")]
    SoftwareFailure(String),

    #[error("recoverable bitstream decode error (IDR re-sync required): {0}")]
    RecoverableStreamError(String),

    #[error("no viable decoder remaining for codec {codec:?}")]
    NoViableDecoder { codec: VideoCodec },
}

/// Result of normalizing a raw pixel format and color range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizedPixelSpec {
    pub layout: PixelLayout,
    pub color_range: ColorRange,
    /// `true` iff the source pixel format was `YUVJ420P/422P/444P` and normalized
    /// to canonical planar layout + forced `ColorRange::Full`.
    pub yuvj_normalized: bool,
}

/// Mandatory `YUVJ*` normalization function:
/// - Maps `YUVJ420P (12)` -> `PixelLayout::Yuv420p` + `ColorRange::Full`
/// - Maps `YUVJ422P (13)` -> `PixelLayout::Yuv422p` + `ColorRange::Full`
/// - Maps `YUVJ444P (14)` -> `PixelLayout::Yuv444p` + `ColorRange::Full`
/// - Preserves bitstream `color_range` on non-`YUVJ*` formats (never clobbering
///   BT.601 Limited NV12 frames).
/// - Fails loudly with [`DecodeError::UnsupportedPixFmt`] on unsupported formats!
pub fn normalize_pixel_format_and_range(
    raw: RawPixelFormat,
    declared_range: ColorRange,
) -> Result<NormalizedPixelSpec, DecodeError> {
    match raw {
        RawPixelFormat::Yuvj420p => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Yuv420p,
            color_range: ColorRange::Full,
            yuvj_normalized: true,
        }),
        RawPixelFormat::Yuvj422p => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Yuv422p,
            color_range: ColorRange::Full,
            yuvj_normalized: true,
        }),
        RawPixelFormat::Yuvj444p => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Yuv444p,
            color_range: ColorRange::Full,
            yuvj_normalized: true,
        }),
        RawPixelFormat::Yuv420p => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Yuv420p,
            color_range: declared_range,
            yuvj_normalized: false,
        }),
        RawPixelFormat::Yuv422p => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Yuv422p,
            color_range: declared_range,
            yuvj_normalized: false,
        }),
        RawPixelFormat::Yuv444p => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Yuv444p,
            color_range: declared_range,
            yuvj_normalized: false,
        }),
        RawPixelFormat::Nv12 => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Nv12,
            color_range: declared_range,
            yuvj_normalized: false,
        }),
        RawPixelFormat::P010 => Ok(NormalizedPixelSpec {
            layout: PixelLayout::P010,
            color_range: declared_range,
            yuvj_normalized: false,
        }),
        RawPixelFormat::Rgba => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Rgba,
            color_range: ColorRange::Full,
            yuvj_normalized: false,
        }),
        RawPixelFormat::Bgra => Ok(NormalizedPixelSpec {
            layout: PixelLayout::Bgra,
            color_range: ColorRange::Full,
            yuvj_normalized: false,
        }),
        RawPixelFormat::Unsupported(code) => Err(DecodeError::UnsupportedPixFmt(code)),
    }
}

/// Plane view used for stride and bounds validation before copying/presenting.
#[derive(Debug, Clone, Copy)]
pub struct RawPlaneView<'a> {
    pub data: &'a [u8],
    pub offset: usize,
    pub stride: usize,
}

/// Compute expected `(row_bytes, rows)` per plane for `layout` at `width x height`.
pub fn expected_plane_geometry(
    layout: PixelLayout,
    width: u32,
    height: u32,
) -> Result<Vec<(usize, usize)>, DecodeError> {
    if width == 0 || height == 0 {
        return Err(DecodeError::InvalidDimensions { width, height });
    }
    let w = width as usize;
    let h = height as usize;
    let cw = w.div_ceil(2);
    let ch = h.div_ceil(2);
    Ok(match layout {
        PixelLayout::Yuv420p => vec![(w, h), (cw, ch), (cw, ch)],
        PixelLayout::Yuv422p => vec![(w, h), (cw, h), (cw, h)],
        PixelLayout::Yuv444p => vec![(w, h), (w, h), (w, h)],
        PixelLayout::Nv12 => vec![(w, h), (cw * 2, ch)],
        PixelLayout::P010 => vec![(w * 2, h), (cw * 4, ch)],
        PixelLayout::Rgba | PixelLayout::Bgra => vec![(w * 4, h)],
    })
}

/// Validate plane count, strides (`stride >= row_bytes`), and overflow-checked buffer
/// bounds (`(rows - 1) * stride + row_bytes <= data.len() - offset`).
pub fn validate_planes(
    layout: PixelLayout,
    width: u32,
    height: u32,
    planes: &[RawPlaneView<'_>],
) -> Result<Vec<(usize, usize)>, DecodeError> {
    let geom = expected_plane_geometry(layout, width, height)?;
    if planes.len() < geom.len() {
        return Err(DecodeError::InvalidPlaneBounds {
            plane: planes.len(),
            stride: 0,
            row_bytes: geom[planes.len()].0,
            rows: geom[planes.len()].1,
            offset: 0,
            buf_len: 0,
        });
    }
    for (idx, (&(row_bytes, rows), view)) in geom.iter().zip(planes.iter()).enumerate() {
        if view.stride < row_bytes || view.offset > view.data.len() {
            return Err(DecodeError::InvalidPlaneBounds {
                plane: idx,
                stride: view.stride,
                row_bytes,
                rows,
                offset: view.offset,
                buf_len: view.data.len(),
            });
        }
        let avail = view.data.len() - view.offset;
        let needed = rows
            .saturating_sub(1)
            .checked_mul(view.stride)
            .and_then(|s| s.checked_add(row_bytes));
        if needed.is_none_or(|n| n > avail) {
            return Err(DecodeError::InvalidPlaneBounds {
                plane: idx,
                stride: view.stride,
                row_bytes,
                rows,
                offset: view.offset,
                buf_len: view.data.len(),
            });
        }
    }
    Ok(geom)
}

/// Reusable SW transfer scratch buffer that automatically resets (`unref` equivalent)
/// whenever `(layout, width, height)` changes — preventing stale stride corruption on
/// dynamic resolution or format switches.
#[derive(Debug, Default)]
pub struct SwTransferBuffer {
    active_spec: Option<(PixelLayout, u32, u32)>,
    planes: Vec<Vec<u8>>,
    reset_count: u64,
}

impl SwTransferBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_count(&self) -> u64 {
        self.reset_count
    }

    /// Reset/reallocate backing planes whenever `(layout, width, height)` changes.
    pub fn prepare_for(
        &mut self,
        layout: PixelLayout,
        width: u32,
        height: u32,
    ) -> Result<&mut [Vec<u8>], DecodeError> {
        let spec = (layout, width, height);
        if self.active_spec != Some(spec) {
            let geom = expected_plane_geometry(layout, width, height)?;
            self.planes.clear();
            for (row_bytes, rows) in geom {
                self.planes.push(vec![0u8; row_bytes * rows]);
            }
            self.active_spec = Some(spec);
            self.reset_count += 1;
        }
        Ok(&mut self.planes)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Cross-Platform Zero-Copy GPU Surface Handles & Decode Contexts (MeshHarbor 9.6.0)
// ────────────────────────────────────────────────────────────────────────────

/// Wildcard DRM format modifier constant (`DRM_FORMAT_MOD_INVALID`).
pub const DRM_FORMAT_MOD_INVALID: u64 = 0x00ff_ffff_ffff_ffff;

/// Check whether a VA-API exported `(fourcc, modifier)` pair is explicitly supported by
/// the presenter's EGL DMA-BUF import table. Fails closed when `supported` is empty so
/// an unverified modifier is never passed into EGL.
pub fn dmabuf_modifier_supported(supported: &[(u32, u64)], fourcc: u32, modifier: u64) -> bool {
    if supported.is_empty() {
        return false;
    }
    supported.iter().any(|&(f, m)| {
        f == fourcc && (m == modifier || m == DRM_FORMAT_MOD_INVALID)
    })
}

#[cfg(target_os = "windows")]
mod win_gpu_handles {
    use std::ffi::c_void;
    use std::fmt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use parking_lot::Mutex;

    #[repr(C)]
    #[allow(dead_code)]
    struct IUnknownVtbl {
        query_interface: unsafe extern "system" fn(
            *mut c_void,
            *const [u8; 16],
            *mut *mut c_void,
        ) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    /// Reference-counted RAII wrapper over a COM `IUnknown*` pointer (`Release` on drop).
    pub(crate) struct D3d11ComHandle(*mut c_void);

    // SAFETY: D3D11 devices/textures/queries used across decode & presentation run with
    // `ID3D11Multithread::SetMultithreadProtected(TRUE)` and external `copy_lock` sync.
    unsafe impl Send for D3d11ComHandle {}
    unsafe impl Sync for D3d11ComHandle {}

    impl D3d11ComHandle {
        /// Adopt an already-owned COM pointer (caller transfers 1 ref to this handle).
        ///
        /// # Safety
        /// `ptr` must be a valid non-null COM interface pointer with an owned reference count.
        pub(crate) unsafe fn from_owned_raw(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        /// Borrow an existing COM pointer and immediately call `IUnknown::AddRef`.
        ///
        /// # Safety
        /// `ptr` must be a valid non-null COM interface pointer.
        pub(crate) unsafe fn from_borrowed_addref(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() {
                return None;
            }
            unsafe {
                let vtbl = *(ptr as *const *const IUnknownVtbl);
                ((*vtbl).add_ref)(ptr);
            }
            Some(Self(ptr))
        }

        #[inline]
        pub(crate) fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for D3d11ComHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const IUnknownVtbl);
                    ((*vtbl).release)(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// Shared COM reference to an `ID3D11Device` (`AddRef`'d on adoption, `Release`'d on final drop).
    #[derive(Clone)]
    pub struct D3d11DeviceRef(pub(crate) Arc<D3d11ComHandle>);

    impl D3d11DeviceRef {
        /// Borrow a raw `ID3D11Device*` and retain our own COM reference via `AddRef`.
        ///
        /// # Safety
        /// `raw` must be a valid non-null `ID3D11Device*` COM pointer.
        pub unsafe fn from_borrowed_raw(raw: *mut c_void) -> Option<Self> {
            unsafe { D3d11ComHandle::from_borrowed_addref(raw) }.map(|h| Self(Arc::new(h)))
        }

        /// Adopt a raw `ID3D11Device*` whose COM refcount is already owned by caller.
        ///
        /// # Safety
        /// `raw` must be a valid non-null `ID3D11Device*` COM pointer with an owned reference.
        pub unsafe fn from_owned_raw(raw: *mut c_void) -> Option<Self> {
            unsafe { D3d11ComHandle::from_owned_raw(raw) }.map(|h| Self(Arc::new(h)))
        }

        #[inline]
        pub fn raw_ptr(&self) -> *mut c_void {
            self.0.as_ptr()
        }
    }

    impl fmt::Debug for D3d11DeviceRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_tuple("D3d11DeviceRef")
                .field(&self.0.as_ptr())
                .finish()
        }
    }

    /// Shared COM reference to an `ID3D11Texture2D`.
    #[derive(Clone)]
    pub struct D3d11TextureRef(pub(crate) Arc<D3d11ComHandle>);

    impl D3d11TextureRef {
        /// # Safety
        /// `raw` must be a valid non-null `ID3D11Texture2D*` COM pointer with an owned ref.
        pub unsafe fn from_owned_raw(raw: *mut c_void) -> Option<Self> {
            unsafe { D3d11ComHandle::from_owned_raw(raw) }.map(|h| Self(Arc::new(h)))
        }

        #[inline]
        pub fn raw_ptr(&self) -> *mut c_void {
            self.0.as_ptr()
        }
    }

    impl fmt::Debug for D3d11TextureRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_tuple("D3d11TextureRef")
                .field(&self.0.as_ptr())
                .finish()
        }
    }

    /// Shared COM reference to an `ID3D11Query` (`D3D11_QUERY_EVENT`).
    #[derive(Clone)]
    pub struct D3d11QueryRef(pub(crate) Arc<D3d11ComHandle>);

    impl D3d11QueryRef {
        /// Borrow an existing `ID3D11Query*` and retain our own COM reference via `AddRef`.
        ///
        /// # Safety
        /// `raw` must be a valid non-null `ID3D11Query*` COM pointer.
        pub unsafe fn from_borrowed_raw(raw: *mut c_void) -> Option<Self> {
            unsafe { D3d11ComHandle::from_borrowed_addref(raw) }.map(|h| Self(Arc::new(h)))
        }

        /// # Safety
        /// `raw` must be a valid non-null `ID3D11Query*` COM pointer with an owned ref.
        pub unsafe fn from_owned_raw(raw: *mut c_void) -> Option<Self> {
            unsafe { D3d11ComHandle::from_owned_raw(raw) }.map(|h| Self(Arc::new(h)))
        }

        #[inline]
        pub fn raw_ptr(&self) -> *mut c_void {
            self.0.as_ptr()
        }
    }

    impl fmt::Debug for D3d11QueryRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_tuple("D3d11QueryRef")
                .field(&self.0.as_ptr())
                .finish()
        }
    }

    /// Shared pool slot release state synchronized between decoder pool and presenter.
    pub(crate) struct D3d11PoolSlotState {
        pub(crate) in_use: AtomicBool,
        pub(crate) render_done_query: Mutex<Option<D3d11QueryRef>>,
    }

    impl D3d11PoolSlotState {
        pub(crate) fn new() -> Self {
            Self {
                in_use: AtomicBool::new(false),
                render_done_query: Mutex::new(None),
            }
        }
    }

    struct D3d11SurfaceLeaseInner {
        texture: D3d11TextureRef,
        subresource_index: u32,
        dxgi_format: u32,
        coded_width: u32,
        coded_height: u32,
        crop_x: u32,
        crop_y: u32,
        display_width: u32,
        display_height: u32,
        device_gen: u64,
        copy_done_query: Option<D3d11QueryRef>,
        slot_state: Option<Arc<D3d11PoolSlotState>>,
    }

    impl Drop for D3d11SurfaceLeaseInner {
        fn drop(&mut self) {
            if let Some(slot) = self.slot_state.as_ref() {
                slot.in_use.store(false, Ordering::Release);
            }
        }
    }

    /// Zero-copy Windows D3D11 VRAM texture lease (`NV12` or `P010`) allocated from the
    /// decoder's 4-slot [`D3d11TexturePool`] on the presenter's shared `ID3D11Device`.
    ///
    /// Cloning bumps the inner `Arc` refcount; the pool slot is returned ONLY after ALL
    /// clones drop AND any presenter-attached `render_done_query` has completed on the GPU.
    #[derive(Clone)]
    pub struct D3d11SurfaceLease(Arc<D3d11SurfaceLeaseInner>);

    impl D3d11SurfaceLease {
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn new(
            texture: D3d11TextureRef,
            subresource_index: u32,
            dxgi_format: u32,
            coded_width: u32,
            coded_height: u32,
            crop_x: u32,
            crop_y: u32,
            display_width: u32,
            display_height: u32,
            device_gen: u64,
            copy_done_query: Option<D3d11QueryRef>,
            slot_state: Option<Arc<D3d11PoolSlotState>>,
        ) -> Self {
            Self(Arc::new(D3d11SurfaceLeaseInner {
                texture,
                subresource_index,
                dxgi_format,
                coded_width,
                coded_height,
                crop_x,
                crop_y,
                display_width,
                display_height,
                device_gen,
                copy_done_query,
                slot_state,
            }))
        }

        #[inline]
        pub fn texture_ptr(&self) -> *mut c_void {
            self.0.texture.raw_ptr()
        }

        #[inline]
        pub fn subresource_index(&self) -> u32 {
            self.0.subresource_index
        }

        /// DXGI format numeric code (`103` = `DXGI_FORMAT_NV12`, `104` = `DXGI_FORMAT_P010`).
        #[inline]
        pub fn dxgi_format(&self) -> u32 {
            self.0.dxgi_format
        }

        #[inline]
        pub fn coded_dims(&self) -> (u32, u32) {
            (self.0.coded_width, self.0.coded_height)
        }

        #[inline]
        pub fn crop_rect(&self) -> (u32, u32, u32, u32) {
            (
                self.0.crop_x,
                self.0.crop_y,
                self.0.display_width,
                self.0.display_height,
            )
        }

        #[inline]
        pub fn device_gen(&self) -> u64 {
            self.0.device_gen
        }

        /// `ID3D11Query*` (`D3D11_QUERY_EVENT`) signaled right after the decoder's
        /// `CopySubresourceRegion` + `Flush()`.
        #[inline]
        pub fn copy_done_query_ptr(&self) -> Option<*mut c_void> {
            self.0.copy_done_query.as_ref().map(D3d11QueryRef::raw_ptr)
        }

        /// Attach the presenter's post-render `D3D11_QUERY_EVENT` so the decoder pool waits
        /// for GPU sampling to complete before overwriting this texture slot.
        pub fn attach_render_done_query(&self, query: D3d11QueryRef) {
            if let Some(slot) = self.0.slot_state.as_ref() {
                *slot.render_done_query.lock() = Some(query);
            }
        }
    }

    impl fmt::Debug for D3d11SurfaceLease {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("D3d11SurfaceLease")
                .field("texture", &self.0.texture)
                .field("dxgi_format", &self.0.dxgi_format)
                .field("coded", &(self.0.coded_width, self.0.coded_height))
                .field("device_gen", &self.0.device_gen)
                .finish()
        }
    }

    impl PartialEq for D3d11SurfaceLease {
        fn eq(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.0, &other.0)
        }
    }
    impl Eq for D3d11SurfaceLease {}
}

#[cfg(target_os = "windows")]
pub use win_gpu_handles::{D3d11DeviceRef, D3d11QueryRef, D3d11SurfaceLease, D3d11TextureRef};

#[cfg(target_os = "macos")]
mod mac_gpu_handles {
    use std::ffi::c_void;
    use std::fmt;
    use std::sync::Arc;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRetain(cf: *const c_void) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    struct CvPixelBufferInner {
        ptr: *mut c_void,
        pixel_format_type: u32,
        coded_width: u32,
        coded_height: u32,
        crop_x: u32,
        crop_y: u32,
        display_width: u32,
        display_height: u32,
        is_10bit: bool,
    }

    // SAFETY: CoreVideo `CVPixelBufferRef` is a thread-safe reference-counted CFType backed
    // by IOSurface; `CFRetain` is taken on construction and `CFRelease` on final `Drop`.
    unsafe impl Send for CvPixelBufferInner {}
    unsafe impl Sync for CvPixelBufferInner {}

    impl Drop for CvPixelBufferInner {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { CFRelease(self.ptr as *const c_void) };
                self.ptr = std::ptr::null_mut();
            }
        }
    }

    /// Zero-copy retained macOS `CVPixelBufferRef` (IOSurface + Metal-compatible).
    /// Safe to clone and retain inside `MTLCommandBuffer::addCompletedHandler`.
    #[derive(Clone)]
    pub struct CvPixelBufferSurface(Arc<CvPixelBufferInner>);

    impl CvPixelBufferSurface {
        /// Retain a borrowed `CVPixelBufferRef` via `CFRetain` and wrap in RAII ownership.
        ///
        /// # Safety
        /// `pb` must be a valid non-null `CVPixelBufferRef`.
        #[allow(clippy::too_many_arguments)]
        pub unsafe fn from_borrowed_retain(
            pb: *mut c_void,
            pixel_format_type: u32,
            coded_width: u32,
            coded_height: u32,
            crop_x: u32,
            crop_y: u32,
            display_width: u32,
            display_height: u32,
            is_10bit: bool,
        ) -> Option<Self> {
            if pb.is_null() {
                return None;
            }
            unsafe {
                let _ = CFRetain(pb as *const c_void);
            }
            Some(Self(Arc::new(CvPixelBufferInner {
                ptr: pb,
                pixel_format_type,
                coded_width,
                coded_height,
                crop_x,
                crop_y,
                display_width,
                display_height,
                is_10bit,
            })))
        }

        #[inline]
        pub fn raw_ptr(&self) -> *mut c_void {
            self.0.ptr
        }

        #[inline]
        pub fn pixel_format_type(&self) -> u32 {
            self.0.pixel_format_type
        }

        #[inline]
        pub fn coded_dims(&self) -> (u32, u32) {
            (self.0.coded_width, self.0.coded_height)
        }

        #[inline]
        pub fn crop_rect(&self) -> (u32, u32, u32, u32) {
            (
                self.0.crop_x,
                self.0.crop_y,
                self.0.display_width,
                self.0.display_height,
            )
        }

        #[inline]
        pub fn is_10bit(&self) -> bool {
            self.0.is_10bit
        }
    }

    impl fmt::Debug for CvPixelBufferSurface {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("CvPixelBufferSurface")
                .field("ptr", &self.0.ptr)
                .field("pixfmt", &format_args!("0x{:08x}", self.0.pixel_format_type))
                .field("coded", &(self.0.coded_width, self.0.coded_height))
                .field("is_10bit", &self.0.is_10bit)
                .finish()
        }
    }

    impl PartialEq for CvPixelBufferSurface {
        fn eq(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.0, &other.0)
        }
    }
    impl Eq for CvPixelBufferSurface {}
}

#[cfg(target_os = "macos")]
pub use mac_gpu_handles::CvPixelBufferSurface;

#[cfg(target_os = "linux")]
mod linux_gpu_handles {
    use std::any::Any;
    use std::fmt;
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::sync::Arc;

    /// Single exported DRM PRIME DMA-BUF memory object with RAII [`OwnedFd`].
    #[derive(Debug)]
    pub struct DmaBufObject {
        pub fd: OwnedFd,
        pub size: u32,
        pub drm_format_modifier: u64,
    }

    impl DmaBufObject {
        #[inline]
        pub fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }
    }

    /// Plane layout descriptor inside an exported VA-API DRM PRIME DMA-BUF surface.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DmaBufPlane {
        pub object_index: u32,
        pub offset: u32,
        pub pitch: u32,
    }

    struct DmaBufSurfaceInner {
        drm_fourcc: u32,
        modifier: u64,
        coded_width: u32,
        coded_height: u32,
        crop_x: u32,
        crop_y: u32,
        display_width: u32,
        display_height: u32,
        objects: Vec<DmaBufObject>,
        planes: Vec<DmaBufPlane>,
        /// Holds the pinned FFmpeg VA-API `AVFrame` + `Arc<DlGuard>` alive until the
        /// EGL/GLES2 presenter completes `glFenceSync` and drops this lease.
        _va_keepalive: Option<Box<dyn Any + Send + Sync>>,
    }

    /// Zero-copy Linux VA-API DRM PRIME DMA-BUF surface lease (`vaSyncSurface`-synchronized,
    /// modifier-validated, RAII `OwnedFd` + pinned VA surface lifetime).
    #[derive(Clone)]
    pub struct DmaBufSurfaceLease(Arc<DmaBufSurfaceInner>);

    impl DmaBufSurfaceLease {
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            drm_fourcc: u32,
            modifier: u64,
            coded_width: u32,
            coded_height: u32,
            crop_x: u32,
            crop_y: u32,
            display_width: u32,
            display_height: u32,
            objects: Vec<DmaBufObject>,
            planes: Vec<DmaBufPlane>,
            va_keepalive: Option<Box<dyn Any + Send + Sync>>,
        ) -> Self {
            Self(Arc::new(DmaBufSurfaceInner {
                drm_fourcc,
                modifier,
                coded_width,
                coded_height,
                crop_x,
                crop_y,
                display_width,
                display_height,
                objects,
                planes,
                _va_keepalive: va_keepalive,
            }))
        }

        #[inline]
        pub fn drm_fourcc(&self) -> u32 {
            self.0.drm_fourcc
        }

        #[inline]
        pub fn modifier(&self) -> u64 {
            self.0.modifier
        }

        #[inline]
        pub fn coded_dims(&self) -> (u32, u32) {
            (self.0.coded_width, self.0.coded_height)
        }

        #[inline]
        pub fn crop_rect(&self) -> (u32, u32, u32, u32) {
            (
                self.0.crop_x,
                self.0.crop_y,
                self.0.display_width,
                self.0.display_height,
            )
        }

        #[inline]
        pub fn objects(&self) -> &[DmaBufObject] {
            &self.0.objects
        }

        #[inline]
        pub fn planes(&self) -> &[DmaBufPlane] {
            &self.0.planes
        }
    }

    impl fmt::Debug for DmaBufSurfaceLease {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("DmaBufSurfaceLease")
                .field("fourcc", &format_args!("0x{:08x}", self.0.drm_fourcc))
                .field("modifier", &format_args!("0x{:016x}", self.0.modifier))
                .field("coded", &(self.0.coded_width, self.0.coded_height))
                .field("objects", &self.0.objects.len())
                .field("planes", &self.0.planes.len())
                .finish()
        }
    }

    impl PartialEq for DmaBufSurfaceLease {
        fn eq(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.0, &other.0)
        }
    }
    impl Eq for DmaBufSurfaceLease {}
}

#[cfg(target_os = "linux")]
pub use linux_gpu_handles::{DmaBufObject, DmaBufPlane, DmaBufSurfaceLease};

/// Zero-copy GPU or packed CPU pixel storage backing a [`DecodedVideoFrame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedFrameBacking {
    /// Tightly packed CPU planes (OpenH264 SW, VP9 SW, RAM-HW fallback, tests).
    Cpu {
        planes: Vec<Vec<u8>>,
        strides: Vec<usize>,
    },
    /// Windows zero-copy VRAM texture lease (NV12 or P010) on shared `ID3D11Device`.
    #[cfg(target_os = "windows")]
    D3d11Surface(D3d11SurfaceLease),
    /// macOS zero-copy retained `CVPixelBufferRef` (IOSurface + Metal-compatible).
    #[cfg(target_os = "macos")]
    CvPixelBuffer(CvPixelBufferSurface),
    /// Linux zero-copy VA-API DRM PRIME DMA-BUF export lease (sync'd + modifier-tagged).
    #[cfg(target_os = "linux")]
    DmaBuf(DmaBufSurfaceLease),
}

/// Platform GPU device context injected by a [`crate::presenter_contract::VideoPresenter`]
/// into [`DefaultDecoderFactory`] to enable zero-copy [`DecoderTier::VramHw`] decode.
#[derive(Clone, Default)]
pub enum GpuDecodeContext {
    #[default]
    None,
    /// Shared COM `ID3D11Device` (`AddRef`'d) + shared immediate-context copy mutex + monotonic `device_gen`.
    #[cfg(target_os = "windows")]
    D3d11 {
        device: D3d11DeviceRef,
        copy_lock: Arc<parking_lot::Mutex<()>>,
        device_gen: u64,
    },
    /// Signals macOS Metal-compatible zero-copy `CVPixelBuffer` output.
    #[cfg(target_os = "macos")]
    Metal,
    /// Signals Linux VA-API DRM PRIME DMA-BUF export filtered against EGL-supported `(fourcc, modifier)` pairs.
    #[cfg(target_os = "linux")]
    EglDmaBuf {
        supported_modifiers: Arc<Vec<(u32, u64)>>,
    },
}

impl GpuDecodeContext {
    #[inline]
    pub fn is_gpu_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }

    #[inline]
    pub fn device_gen(&self) -> u64 {
        match self {
            Self::None => 0,
            #[cfg(target_os = "windows")]
            Self::D3d11 { device_gen, .. } => *device_gen,
            #[cfg(target_os = "macos")]
            Self::Metal => 0,
            #[cfg(target_os = "linux")]
            Self::EglDmaBuf { .. } => 0,
        }
    }
}

impl fmt::Debug for GpuDecodeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("GpuDecodeContext::None"),
            #[cfg(target_os = "windows")]
            Self::D3d11 {
                device, device_gen, ..
            } => f
                .debug_struct("GpuDecodeContext::D3d11")
                .field("device", device)
                .field("device_gen", device_gen)
                .finish(),
            #[cfg(target_os = "macos")]
            Self::Metal => f.write_str("GpuDecodeContext::Metal"),
            #[cfg(target_os = "linux")]
            Self::EglDmaBuf {
                supported_modifiers,
            } => f
                .debug_struct("GpuDecodeContext::EglDmaBuf")
                .field("supported_modifiers_len", &supported_modifiers.len())
                .finish(),
        }
    }
}

/// Canonical, bounds-checked decoded video frame ready for zero-copy GPU or CPU presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub layout: PixelLayout,
    pub color_space: ColorSpace,
    pub color_range: ColorRange,
    pub yuvj_normalized: bool,
    pub pts_us: u64,
    /// Optional wire frame sequence number (used to match lossless still-refinement tiles).
    pub frame_seq: Option<u32>,
    /// Monotonic stream generation fenced against `rc:video-info` monitor/codec switches.
    pub stream_gen: u64,
    /// Monotonic GPU device generation (incremented on Windows `DXGI_ERROR_DEVICE_REMOVED`).
    pub device_gen: u64,
    /// Zero-copy GPU surface lease or tightly packed CPU planes.
    pub backing: DecodedFrameBacking,
}

impl DecodedVideoFrame {
    /// Attach the originating wire `frame_seq` to this decoded frame.
    #[must_use]
    pub fn with_frame_seq(mut self, seq: u32) -> Self {
        self.frame_seq = Some(seq);
        self
    }

    /// Attach the active monotonic `stream_gen` to this decoded frame.
    #[must_use]
    pub fn with_stream_gen(mut self, stream_gen: u64) -> Self {
        self.stream_gen = stream_gen;
        self
    }

    /// Attach the active GPU `device_gen` to this decoded frame.
    #[must_use]
    pub fn with_device_gen(mut self, device_gen: u64) -> Self {
        self.device_gen = device_gen;
        self
    }

    /// True iff this frame is backed by a zero-copy GPU surface rather than CPU planes.
    #[inline]
    pub fn is_zero_copy(&self) -> bool {
        !matches!(self.backing, DecodedFrameBacking::Cpu { .. })
    }

    /// Borrow CPU planes & strides if this frame is CPU-backed.
    #[inline]
    pub fn cpu_planes(&self) -> Option<(&[Vec<u8>], &[usize])> {
        match &self.backing {
            DecodedFrameBacking::Cpu { planes, strides } => Some((planes, strides)),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Construct a zero-copy GPU-backed [`DecodedVideoFrame`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_gpu_backing(
        width: u32,
        height: u32,
        layout: PixelLayout,
        color_space: ColorSpace,
        color_range: ColorRange,
        pts_us: u64,
        device_gen: u64,
        backing: DecodedFrameBacking,
    ) -> Self {
        Self {
            width,
            height,
            layout,
            color_space,
            color_range,
            yuvj_normalized: false,
            pts_us,
            frame_seq: None,
            stream_gen: 0,
            device_gen,
            backing,
        }
    }

    /// Normalize raw pixel format (`YUVJ*` -> canonical + `ColorRange::Full`),
    /// validate every plane stride/offset/length, and copy tightly into a
    /// [`DecodedVideoFrame`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_planes(
        raw_format: RawPixelFormat,
        color_space: ColorSpace,
        declared_range: ColorRange,
        width: u32,
        height: u32,
        pts_us: u64,
        raw_planes: &[RawPlaneView<'_>],
    ) -> Result<Self, DecodeError> {
        let spec = normalize_pixel_format_and_range(raw_format, declared_range)?;
        let geom = validate_planes(spec.layout, width, height, raw_planes)?;

        let mut planes = Vec::with_capacity(geom.len());
        let mut strides = Vec::with_capacity(geom.len());
        for (&(row_bytes, rows), view) in geom.iter().zip(raw_planes.iter()) {
            let mut tight = Vec::with_capacity(row_bytes * rows);
            for r in 0..rows {
                let row_start = view.offset + r * view.stride;
                tight.extend_from_slice(&view.data[row_start..row_start + row_bytes]);
            }
            planes.push(tight);
            strides.push(row_bytes);
        }

        Ok(Self {
            width,
            height,
            layout: spec.layout,
            color_space,
            color_range: spec.color_range,
            yuvj_normalized: spec.yuvj_normalized,
            pts_us,
            frame_seq: None,
            stream_gen: 0,
            device_gen: 0,
            backing: DecodedFrameBacking::Cpu { planes, strides },
        })
    }

    /// Convert this decoded frame into tightly packed 32-bit RGBA (`[R, G, B, A]`),
    /// accurately honoring [`ColorRange::Full`] (including normalized `YUVJ*` frames)
    /// vs [`ColorRange::Limited`] and BT.601 / BT.709 / BT.2020 matrix coefficients.
    pub fn to_rgba(&self) -> Vec<u8> {
        let w = self.width as usize;
        let h = self.height as usize;
        let mut out = vec![0u8; w * h * 4];
        self.write_rgba_into(&mut out);
        out
    }

    /// Convert into `0x00RRGGBB` u32 pixels suitable for `softbuffer` / X11 XRGB presentation.
    pub fn to_xrgb8888(&self) -> Vec<u32> {
        let rgba = self.to_rgba();
        rgba.chunks_exact(4)
            .map(|px| ((px[0] as u32) << 16) | ((px[1] as u32) << 8) | (px[2] as u32))
            .collect()
    }

    pub fn write_rgba_into(&self, dst: &mut [u8]) {
        let w = self.width as usize;
        let h = self.height as usize;
        assert!(dst.len() >= w * h * 4);

        let Some((planes, strides)) = self.cpu_planes() else {
            // Zero-copy GPU-backed frame: CPU callers receive opaque black instead of panicking.
            for px in dst[..w * h * 4].chunks_exact_mut(4) {
                px[0] = 0;
                px[1] = 0;
                px[2] = 0;
                px[3] = 255;
            }
            return;
        };

        match self.layout {
            PixelLayout::Rgba => {
                dst[..w * h * 4].copy_from_slice(&planes[0][..w * h * 4]);
            }
            PixelLayout::Bgra => {
                for (src_px, dst_px) in planes[0][..w * h * 4]
                    .chunks_exact(4)
                    .zip(dst[..w * h * 4].chunks_exact_mut(4))
                {
                    dst_px[0] = src_px[2];
                    dst_px[1] = src_px[1];
                    dst_px[2] = src_px[0];
                    dst_px[3] = 255;
                }
            }
            PixelLayout::Yuv420p | PixelLayout::Yuv422p | PixelLayout::Yuv444p => {
                let y_plane = &planes[0];
                let u_plane = &planes[1];
                let v_plane = &planes[2];
                let y_stride = strides[0];
                let u_stride = strides[1];
                let v_stride = strides[2];
                let full_range = self.color_range == ColorRange::Full;
                let color_space = self.color_space;

                for y in 0..h {
                    let cy = match self.layout {
                        PixelLayout::Yuv420p => y >> 1,
                        PixelLayout::Yuv422p | PixelLayout::Yuv444p => y,
                        _ => unreachable!(),
                    };
                    let y_row = y * y_stride;
                    let u_row = cy * u_stride;
                    let v_row = cy * v_stride;
                    let dst_row = y * w * 4;
                    for x in 0..w {
                        let cx = match self.layout {
                            PixelLayout::Yuv420p | PixelLayout::Yuv422p => x >> 1,
                            PixelLayout::Yuv444p => x,
                            _ => unreachable!(),
                        };
                        let yv = y_plane[y_row + x];
                        let uv = u_plane[u_row + cx];
                        let vv = v_plane[v_row + cx];
                        let (r, g, b) = yuv_to_rgb(yv, uv, vv, full_range, color_space);
                        let o = dst_row + x * 4;
                        dst[o] = r;
                        dst[o + 1] = g;
                        dst[o + 2] = b;
                        dst[o + 3] = 255;
                    }
                }
            }
            PixelLayout::Nv12 => {
                let y_plane = &planes[0];
                let uv_plane = &planes[1];
                let y_stride = strides[0];
                let uv_stride = strides[1];
                let full_range = self.color_range == ColorRange::Full;
                let color_space = self.color_space;

                for y in 0..h {
                    let y_row = y * y_stride;
                    let uv_row = (y >> 1) * uv_stride;
                    let dst_row = y * w * 4;
                    for x in 0..w {
                        let cx = (x >> 1) * 2;
                        let yv = y_plane[y_row + x];
                        let uv = uv_plane[uv_row + cx];
                        let vv = uv_plane[uv_row + cx + 1];
                        let (r, g, b) = yuv_to_rgb(yv, uv, vv, full_range, color_space);
                        let o = dst_row + x * 4;
                        dst[o] = r;
                        dst[o + 1] = g;
                        dst[o + 2] = b;
                        dst[o + 3] = 255;
                    }
                }
            }
            PixelLayout::P010 => {
                let y_plane = &planes[0];
                let uv_plane = &planes[1];
                let y_stride = strides[0];
                let uv_stride = strides[1];
                let full_range = self.color_range == ColorRange::Full;
                let color_space = self.color_space;

                for y in 0..h {
                    let y_row = y * y_stride;
                    let uv_row = (y >> 1) * uv_stride;
                    let dst_row = y * w * 4;
                    for x in 0..w {
                        let yi = y_row + x * 2;
                        let y16 = u16::from_le_bytes([y_plane[yi], y_plane[yi + 1]]);
                        let cxi = uv_row + (x >> 1) * 4;
                        let u16v = u16::from_le_bytes([uv_plane[cxi], uv_plane[cxi + 1]]);
                        let v16v = u16::from_le_bytes([uv_plane[cxi + 2], uv_plane[cxi + 3]]);
                        // P010 places the 10-bit sample in the MSBs of each 16-bit word -> >> 8 yields 8-bit.
                        let (r, g, b) = yuv_to_rgb(
                            (y16 >> 8) as u8,
                            (u16v >> 8) as u8,
                            (v16v >> 8) as u8,
                            full_range,
                            color_space,
                        );
                        let o = dst_row + x * 4;
                        dst[o] = r;
                        dst[o + 1] = g;
                        dst[o + 2] = b;
                        dst[o + 3] = 255;
                    }
                }
            }
        }
    }
}

#[inline]
fn yuv_to_rgb(y: u8, u: u8, v: u8, full_range: bool, color_space: ColorSpace) -> (u8, u8, u8) {
    let cb = (u as f32) - 128.0;
    let cr = (v as f32) - 128.0;
    let (r, g, b) = if full_range {
        let yf = y as f32;
        match color_space {
            ColorSpace::Bt709 => (
                yf + 1.5748 * cr,
                yf - 0.1873 * cb - 0.4681 * cr,
                yf + 1.8556 * cb,
            ),
            // ITU-R BT.2020 NCL: Kr = 0.2627, Kb = 0.0593, Kg = 0.6780
            ColorSpace::Bt2020 => (
                yf + 1.4746 * cr,
                yf - 0.164553 * cb - 0.571353 * cr,
                yf + 1.8814 * cb,
            ),
            ColorSpace::Bt601 | ColorSpace::Unspecified => (
                yf + 1.402 * cr,
                yf - 0.344136 * cb - 0.714136 * cr,
                yf + 1.772 * cb,
            ),
        }
    } else {
        let yf = ((y as f32) - 16.0).max(0.0) * 1.164383;
        match color_space {
            ColorSpace::Bt709 => (
                yf + 1.792741 * cr,
                yf - 0.213249 * cb - 0.532909 * cr,
                yf + 2.112402 * cb,
            ),
            // ITU-R BT.2020 NCL limited range (chroma scaled by 255/224 = 1.138393)
            ColorSpace::Bt2020 => (
                yf + 1.678674 * cr,
                yf - 0.187326 * cb - 0.650424 * cr,
                yf + 2.141772 * cb,
            ),
            ColorSpace::Bt601 | ColorSpace::Unspecified => (
                yf + 1.596027 * cr,
                yf - 0.391762 * cb - 0.812968 * cr,
                yf + 2.017232 * cb,
            ),
        }
    };
    (
        r.round().clamp(0.0, 255.0) as u8,
        g.round().clamp(0.0, 255.0) as u8,
        b.round().clamp(0.0, 255.0) as u8,
    )
}

// ────────────────────────────────────────────────────────────────────────────
// Display-Local Decoder Exclusions & Progressive Fallback Ladder
// ────────────────────────────────────────────────────────────────────────────

/// Strictly display-local / session-local exclusion flags.
///
/// NEVER stored in a process-global static: a hardware quirk on Display B or an
/// older remote codec profile must NEVER poison healthy RTX / Apple Silicon displays.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DisplayDecoderExclusions {
    pub h264_vram: bool,
    pub h264_ram_hw: bool,
    pub h264_ram_sw: bool,
    pub h265_vram: bool,
    pub h265_ram_hw: bool,
    pub h265_ram_sw: bool,
    pub vp9_vram: bool,
    pub vp9_ram_hw: bool,
    pub vp9_ram_sw: bool,
    pub av1_vram: bool,
    pub av1_ram_hw: bool,
    pub av1_ram_sw: bool,
    pub i444_vram: bool,
    pub i444_ram_hw: bool,
}

impl DisplayDecoderExclusions {
    pub fn is_excluded(&self, codec: VideoCodec, tier: DecoderTier) -> bool {
        match (codec, tier) {
            (VideoCodec::H264, DecoderTier::VramHw) => self.h264_vram,
            (VideoCodec::H264, DecoderTier::RamHw) => self.h264_ram_hw,
            (VideoCodec::H264, DecoderTier::RamSw) => self.h264_ram_sw,
            (VideoCodec::H265, DecoderTier::VramHw) => self.h265_vram,
            (VideoCodec::H265, DecoderTier::RamHw) => self.h265_ram_hw,
            (VideoCodec::H265, DecoderTier::RamSw) => self.h265_ram_sw,
            (VideoCodec::Vp9, DecoderTier::VramHw) => self.vp9_vram,
            (VideoCodec::Vp9, DecoderTier::RamHw) => self.vp9_ram_hw,
            (VideoCodec::Vp9, DecoderTier::RamSw) => self.vp9_ram_sw,
            (VideoCodec::Av1, DecoderTier::VramHw) => self.av1_vram,
            (VideoCodec::Av1, DecoderTier::RamHw) => self.av1_ram_hw,
            (VideoCodec::Av1, DecoderTier::RamSw) => self.av1_ram_sw,
        }
    }

    pub fn mark_excluded(&mut self, codec: VideoCodec, tier: DecoderTier) {
        match (codec, tier) {
            (VideoCodec::H264, DecoderTier::VramHw) => self.h264_vram = true,
            (VideoCodec::H264, DecoderTier::RamHw) => self.h264_ram_hw = true,
            (VideoCodec::H264, DecoderTier::RamSw) => self.h264_ram_sw = true,
            (VideoCodec::H265, DecoderTier::VramHw) => self.h265_vram = true,
            (VideoCodec::H265, DecoderTier::RamHw) => self.h265_ram_hw = true,
            (VideoCodec::H265, DecoderTier::RamSw) => self.h265_ram_sw = true,
            (VideoCodec::Vp9, DecoderTier::VramHw) => self.vp9_vram = true,
            (VideoCodec::Vp9, DecoderTier::RamHw) => self.vp9_ram_hw = true,
            (VideoCodec::Vp9, DecoderTier::RamSw) => self.vp9_ram_sw = true,
            (VideoCodec::Av1, DecoderTier::VramHw) => self.av1_vram = true,
            (VideoCodec::Av1, DecoderTier::RamHw) => self.av1_ram_hw = true,
            (VideoCodec::Av1, DecoderTier::RamSw) => self.av1_ram_sw = true,
        }
    }

    pub fn next_tier(&self, codec: VideoCodec) -> Option<DecoderTier> {
        DecoderTier::ALL_ORDERED
            .into_iter()
            .find(|&tier| !self.is_excluded(codec, tier))
    }

    /// Clear exclusions for one specific tier across all codecs (e.g. after Windows
    /// `DXGI_ERROR_DEVICE_REMOVED` when a fresh `GpuDecodeContext` is rebound).
    pub fn clear_tier(&mut self, tier: DecoderTier) {
        match tier {
            DecoderTier::VramHw => {
                self.h264_vram = false;
                self.h265_vram = false;
                self.vp9_vram = false;
                self.av1_vram = false;
                self.i444_vram = false;
            }
            DecoderTier::RamHw => {
                self.h264_ram_hw = false;
                self.h265_ram_hw = false;
                self.vp9_ram_hw = false;
                self.av1_ram_hw = false;
                self.i444_ram_hw = false;
            }
            DecoderTier::RamSw => {
                self.h264_ram_sw = false;
                self.h265_ram_sw = false;
                self.vp9_ram_sw = false;
                self.av1_ram_sw = false;
            }
        }
    }
}

/// Abstract single-codec video decoder backend.
pub trait VideoDecoderBackend: Send {
    fn backend_id(&self) -> DecoderBackendId;
    /// Descriptive active backend name (e.g. `"videotoolbox-hw"`, `"mf-d3d11-hw"`,
    /// `"vaapi-hw"`, `"openh264-sw"`).
    fn backend_name(&self) -> &'static str {
        self.backend_id().active_name()
    }
    fn codec(&self) -> VideoCodec;
    fn tier(&self) -> DecoderTier;
    fn decode(
        &mut self,
        packet: &[u8],
        pts_us: u64,
        is_keyframe: bool,
    ) -> Result<Option<DecodedVideoFrame>, DecodeError>;
    fn reset(&mut self);
}

/// Factory instantiating concrete backends for `(VideoCodec, DecoderTier)`.
pub trait DecoderFactory: Send + Sync {
    fn open(
        &self,
        codec: VideoCodec,
        tier: DecoderTier,
    ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError>;

    /// Rebind the factory's underlying GPU device context (e.g., Windows `DEVICE_REMOVED`).
    fn rebind_gpu_context(&mut self, _new_ctx: GpuDecodeContext) {}
}

/// Bitstream VUI color metadata parsed from an H.264/HEVC SPS NAL unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitstreamColorMeta {
    pub color_space: ColorSpace,
    pub color_range: ColorRange,
}

pub(crate) struct RbspBitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> RbspBitReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    pub(crate) fn read_bit(&mut self) -> Option<u32> {
        let byte_idx = self.bit_pos / 8;
        if byte_idx >= self.data.len() {
            return None;
        }
        let bit_offset = 7 - (self.bit_pos % 8);
        self.bit_pos += 1;
        Some(((self.data[byte_idx] >> bit_offset) & 1) as u32)
    }

    pub(crate) fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n > 32 {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 1) | self.read_bit()?;
        }
        Some(val)
    }

    pub(crate) fn read_ue(&mut self) -> Option<u32> {
        let mut leading_zeros = 0usize;
        while self.read_bit()? == 0 {
            leading_zeros += 1;
            if leading_zeros > 31 {
                return None;
            }
        }
        if leading_zeros == 0 {
            return Some(0);
        }
        let suffix = self.read_bits(leading_zeros)?;
        ((1u32 << leading_zeros) - 1).checked_add(suffix)
    }

    pub(crate) fn read_se(&mut self) -> Option<i32> {
        let code = self.read_ue()?;
        let mag = (code as i64 + 1) / 2;
        let signed = if (code & 1) == 1 { mag } else { -mag };
        i32::try_from(signed).ok()
    }

    fn skip_scaling_list(&mut self, size: usize) -> Option<()> {
        let mut last_scale = 8i32;
        let mut next_scale = 8i32;
        for _ in 0..size {
            if next_scale != 0 {
                let delta = self.read_se()?;
                next_scale = (i64::from(last_scale) + i64::from(delta)).rem_euclid(256) as i32;
            }
            last_scale = if next_scale == 0 { last_scale } else { next_scale };
        }
        Some(())
    }
}

pub(crate) fn nal_to_rbsp(nal_body: &[u8]) -> Vec<u8> {
    let mut rbsp = Vec::with_capacity(nal_body.len());
    let mut zeros = 0u8;
    for &b in nal_body {
        if zeros == 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        rbsp.push(b);
        if b == 0x00 {
            zeros = zeros.saturating_add(1);
        } else {
            zeros = 0;
        }
    }
    rbsp
}

/// Outcome of inspecting an Annex-B packet for H.264 SPS VUI color metadata.
///
/// Explicitly distinguishes absence of an SPS NAL (keep previously cached SPS color)
/// from an active SPS that carries NO VUI color metadata (clear stale cached VUI state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpsColorParseResult {
    NoSpsPresent,
    SpsWithColor(BitstreamColorMeta),
    SpsWithoutColor,
}

/// Inspect any SPS NAL units present in an Annex-B packet and return the last SPS's
/// VUI color state, distinguishing absent SPS from SPS without VUI metadata.
pub fn inspect_h264_sps_vui_color(annexb: &[u8]) -> SpsColorParseResult {
    let mut saw_sps = false;
    let mut last_meta = None;
    for nal in crate::h264_rtp::split_annexb_nals(annexb) {
        if crate::h264_rtp::nal_type(nal) != Some(crate::h264_rtp::NAL_TYPE_SPS) || nal.len() < 4 {
            continue;
        }
        saw_sps = true;
        last_meta = parse_single_sps_vui_color(&nal[1..]);
    }
    if !saw_sps {
        SpsColorParseResult::NoSpsPresent
    } else if let Some(meta) = last_meta {
        SpsColorParseResult::SpsWithColor(meta)
    } else {
        SpsColorParseResult::SpsWithoutColor
    }
}

/// Extract H.264 VUI color metadata (`color_space`, `color_range`) from any SPS NAL
/// present in an Annex-B packet. Returns `None` when no SPS or VUI `video_signal_type`
/// metadata is signaled in the bitstream.
pub fn parse_h264_sps_vui_color(annexb: &[u8]) -> Option<BitstreamColorMeta> {
    match inspect_h264_sps_vui_color(annexb) {
        SpsColorParseResult::SpsWithColor(meta) => Some(meta),
        SpsColorParseResult::NoSpsPresent | SpsColorParseResult::SpsWithoutColor => None,
    }
}

fn parse_single_sps_vui_color(sps_payload: &[u8]) -> Option<BitstreamColorMeta> {
    let rbsp = nal_to_rbsp(sps_payload);
    let mut br = RbspBitReader::new(&rbsp);

    let profile_idc = br.read_bits(8)?;
    let _constraints = br.read_bits(8)?;
    let _level_idc = br.read_bits(8)?;
    let _sps_id = br.read_ue()?;

    let high_profile = matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    );
    if high_profile {
        let chroma_format_idc = br.read_ue()?;
        if chroma_format_idc == 3 {
            let _separate_colour_plane = br.read_bit()?;
        }
        let _bit_depth_luma = br.read_ue()?;
        let _bit_depth_chroma = br.read_ue()?;
        let _qpprime_bypass = br.read_bit()?;
        if br.read_bit()? == 1 {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..count {
                if br.read_bit()? == 1 {
                    br.skip_scaling_list(if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }

    let _log2_max_frame_num = br.read_ue()?;
    let poc_type = br.read_ue()?;
    match poc_type {
        0 => {
            let _log2_max_poc = br.read_ue()?;
        }
        1 => {
            let _delta_pic_order = br.read_bit()?;
            let _off_non_ref = br.read_se()?;
            let _off_top_bot = br.read_se()?;
            let cycle_len = br.read_ue()?;
            if cycle_len > 256 {
                return None;
            }
            for _ in 0..cycle_len {
                let _ = br.read_se()?;
            }
        }
        _ => {}
    }

    let _max_num_ref_frames = br.read_ue()?;
    let _gaps_allowed = br.read_bit()?;
    let _pic_w_mbs = br.read_ue()?;
    let _pic_h_map = br.read_ue()?;
    if br.read_bit()? == 0 {
        let _mb_adaptive_frame_field = br.read_bit()?;
    }
    let _direct_8x8 = br.read_bit()?;
    if br.read_bit()? == 1 {
        let _ = br.read_ue()?;
        let _ = br.read_ue()?;
        let _ = br.read_ue()?;
        let _ = br.read_ue()?;
    }
    if br.read_bit()? == 0 {
        return None;
    }

    // VUI parameters (ITU-T H.264 Annex E.1.1)
    if br.read_bit()? == 1 {
        let aspect_ratio_idc = br.read_bits(8)?;
        if aspect_ratio_idc == 255 {
            let _sar_w = br.read_bits(16)?;
            let _sar_h = br.read_bits(16)?;
        }
    }
    if br.read_bit()? == 1 {
        let _overscan_appropriate = br.read_bit()?;
    }
    if br.read_bit()? == 0 {
        return None;
    }

    let _video_format = br.read_bits(3)?;
    let full_range = br.read_bit()? == 1;
    let color_range = if full_range {
        ColorRange::Full
    } else {
        ColorRange::Limited
    };

    let color_space = if br.read_bit()? == 1 {
        let _colour_primaries = br.read_bits(8)?;
        let _transfer_chars = br.read_bits(8)?;
        let matrix_coeffs = br.read_bits(8)?;
        match matrix_coeffs {
            1 => ColorSpace::Bt709,
            5 | 6 => ColorSpace::Bt601,
            9 | 10 => ColorSpace::Bt2020,
            _ => ColorSpace::Unspecified,
        }
    } else {
        ColorSpace::Unspecified
    };

    Some(BitstreamColorMeta {
        color_space,
        color_range,
    })
}

/// Real software H.264 decoder backed by OpenH264 (compiled from source when
/// `openh264-decode` feature is active).
///
/// Preserves H.264 SPS VUI `video_full_range_flag` and `matrix_coefficients`
/// when signaled in the bitstream; when VUI color metadata is absent (OpenH264's
/// `SBufferInfo` does not carry VUI fields directly), falls back to ITU-T H.264
/// Annex E default `ColorRange::Limited` and `ColorSpace::Bt601`.
#[cfg(feature = "openh264-decode")]
pub struct OpenH264DecoderBackend {
    decoder: openh264::decoder::Decoder,
    vui_color: Option<BitstreamColorMeta>,
}

#[cfg(feature = "openh264-decode")]
impl OpenH264DecoderBackend {
    pub fn new() -> Result<Self, DecodeError> {
        let decoder = openh264::decoder::Decoder::new().map_err(|e| {
            DecodeError::SoftwareFailure(format!("openh264 Decoder::new failed: {e}"))
        })?;
        Ok(Self {
            decoder,
            vui_color: None,
        })
    }
}

#[cfg(feature = "openh264-decode")]
impl VideoDecoderBackend for OpenH264DecoderBackend {
    fn backend_id(&self) -> DecoderBackendId {
        DecoderBackendId::OpenH264Sw
    }

    fn codec(&self) -> VideoCodec {
        VideoCodec::H264
    }

    fn tier(&self) -> DecoderTier {
        DecoderTier::RamSw
    }

    fn decode(
        &mut self,
        packet: &[u8],
        pts_us: u64,
        _is_keyframe: bool,
    ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
        use openh264::formats::YUVSource;

        match inspect_h264_sps_vui_color(packet) {
            SpsColorParseResult::SpsWithColor(meta) => self.vui_color = Some(meta),
            SpsColorParseResult::SpsWithoutColor => self.vui_color = None,
            SpsColorParseResult::NoSpsPresent => {}
        }

        let maybe_yuv = self.decoder.decode(packet).map_err(|e| {
            DecodeError::RecoverableStreamError(format!("openh264 bitstream decode error: {e}"))
        })?;
        let Some(yuv) = maybe_yuv else {
            return Ok(None);
        };
        let (w, h) = yuv.dimensions();
        let (sy, su, sv) = yuv.strides();
        let planes = [
            RawPlaneView {
                data: yuv.y(),
                offset: 0,
                stride: sy,
            },
            RawPlaneView {
                data: yuv.u(),
                offset: 0,
                stride: su,
            },
            RawPlaneView {
                data: yuv.v(),
                offset: 0,
                stride: sv,
            },
        ];
        // Use bitstream SPS VUI color metadata when signaled; otherwise fall back
        // to ITU-T H.264 Annex E default (Limited range, BT.601 matrix).
        let (color_space, color_range) = match self.vui_color {
            Some(meta) => (
                if meta.color_space == ColorSpace::Unspecified {
                    ColorSpace::Bt601
                } else {
                    meta.color_space
                },
                meta.color_range,
            ),
            None => (ColorSpace::Bt601, ColorRange::Limited),
        };
        DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuv420p,
            color_space,
            color_range,
            w as u32,
            h as u32,
            pts_us,
            &planes,
        )
        .map(Some)
    }

    fn reset(&mut self) {
        self.vui_color = None;
        if let Ok(fresh) = openh264::decoder::Decoder::new() {
            self.decoder = fresh;
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Shared H.264 Annex-B -> AVCC Conversion, Parameter Set Tracking & NV12 Crop
// ────────────────────────────────────────────────────────────────────────────

/// Parsed H.264 Annex-B access unit with extracted parameter sets (SPS/PPS) and
/// 4-byte big-endian length-prefixed AVCC sample payload (preserving emulation
/// prevention `0x00 0x00 0x03` bytes verbatim inside NAL payloads).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct H264AnnexBParse {
    pub sps: Vec<Vec<u8>>,
    pub pps: Vec<Vec<u8>>,
    /// 4-byte big-endian length-prefixed VCL / SEI NALUs (excluding SPS/PPS/AUD/Filler).
    pub avcc_sample: Vec<u8>,
    pub has_idr: bool,
    pub has_vcl: bool,
}

/// Strictly scan an Annex-B byte buffer for 3-byte (`00 00 01`) and 4-byte
/// (`00 00 00 01`) start codes, returning raw NAL payloads without start codes.
///
/// Unlike lenient splitters, returns an empty `Vec` when no Annex-B start code is
/// present (safely rejecting malformed/truncated byte sequences without start codes)
/// and never splits inside emulation-prevention sequences (`00 00 03 01`).
pub fn split_annexb_nals_strict(data: &[u8]) -> Vec<&[u8]> {
    let len = data.len();
    if len < 3 {
        return Vec::new();
    }

    let mut markers: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i + 2 < len {
        if data[i] == 0x00 && data[i + 1] == 0x00 {
            if data[i + 2] == 0x01 {
                markers.push((i, i + 3));
                i += 3;
                continue;
            }
            if i + 3 < len && data[i + 2] == 0x00 && data[i + 3] == 0x01 {
                markers.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    if markers.is_empty() {
        return Vec::new();
    }

    let mut nals = Vec::with_capacity(markers.len());
    for idx in 0..markers.len() {
        let body_start = markers[idx].1;
        let mut body_end = if idx + 1 < markers.len() {
            markers[idx + 1].0
        } else {
            len
        };
        if idx + 1 < markers.len() {
            while body_end > body_start && data[body_end - 1] == 0x00 {
                body_end -= 1;
            }
        }
        if body_start < body_end {
            nals.push(&data[body_start..body_end]);
        }
    }
    nals
}

/// Parse an H.264 Annex-B access unit into extracted SPS/PPS NALUs and a 4-byte
/// big-endian length-prefixed AVCC sample buffer (ISO/IEC 14496-15).
///
/// - Rejects NALs with `forbidden_zero_bit != 0` (`nal[0] & 0x80 != 0`) or truncated
///   parameter sets (`SPS.len() < 4`, `PPS.len() < 2`).
/// - Strips AUD (9), End-of-Seq (10), End-of-Stream (11), and Filler (12) NALs.
/// - Preserves every emulation-prevention byte (`0x00 0x00 0x03`) inside NAL payloads.
pub fn parse_h264_annexb_to_avcc(annexb: &[u8]) -> Result<H264AnnexBParse, DecodeError> {
    let nals = split_annexb_nals_strict(annexb);
    let mut parsed = H264AnnexBParse::default();
    if nals.is_empty() {
        return Ok(parsed);
    }

    parsed.avcc_sample.reserve(annexb.len());
    for nal in nals {
        let Some(&hdr) = nal.first() else {
            continue;
        };
        // ISO/IEC 14496-10 §7.3.1: forbidden_zero_bit MUST be 0.
        if (hdr & 0x80) != 0 {
            continue;
        }
        let nal_type = hdr & crate::h264_rtp::NAL_TYPE_MASK;
        match nal_type {
            crate::h264_rtp::NAL_TYPE_SPS
                if nal.len() >= 4
                    && !parsed.sps.iter().any(|existing| existing.as_slice() == nal) =>
            {
                parsed.sps.push(nal.to_vec());
            }
            crate::h264_rtp::NAL_TYPE_PPS
                if nal.len() >= 2
                    && !parsed.pps.iter().any(|existing| existing.as_slice() == nal) =>
            {
                parsed.pps.push(nal.to_vec());
            }
            crate::h264_rtp::NAL_TYPE_AUD
            | 10 // End of sequence
            | 11 // End of stream
            | crate::h264_rtp::NAL_TYPE_FILLER => {}
            1..=5 => {
                let nal_len = u32::try_from(nal.len()).map_err(|_| {
                    DecodeError::RecoverableStreamError("H.264 NAL exceeds 4 GiB AVCC limit".into())
                })?;
                if nal_type == crate::h264_rtp::NAL_TYPE_IDR {
                    parsed.has_idr = true;
                }
                parsed.has_vcl = true;
                parsed.avcc_sample.extend_from_slice(&nal_len.to_be_bytes());
                parsed.avcc_sample.extend_from_slice(nal);
            }
            crate::h264_rtp::NAL_TYPE_SEI => {
                let nal_len = u32::try_from(nal.len()).map_err(|_| {
                    DecodeError::RecoverableStreamError("H.264 SEI exceeds 4 GiB AVCC limit".into())
                })?;
                parsed.avcc_sample.extend_from_slice(&nal_len.to_be_bytes());
                parsed.avcc_sample.extend_from_slice(nal);
            }
            _ => {}
        }
    }

    Ok(parsed)
}

/// Outcome of feeding newly parsed H.264 parameter sets into [`H264ParamSetTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H264ParamSetUpdate {
    /// True iff active SPS or PPS bytes changed (mid-stream resolution/profile change).
    pub changed: bool,
    /// True iff at least one valid SPS and one valid PPS are available.
    pub ready: bool,
}

/// Tracks active H.264 SPS/PPS parameter sets and detects mid-stream parameter changes
/// requiring hardware decompression session recreation (e.g. macOS VideoToolbox).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct H264ParamSetTracker {
    sps: Vec<Vec<u8>>,
    pps: Vec<Vec<u8>>,
}

impl H264ParamSetTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sps_list(&self) -> &[Vec<u8>] {
        &self.sps
    }

    pub fn pps_list(&self) -> &[Vec<u8>] {
        &self.pps
    }

    pub fn is_ready(&self) -> bool {
        !self.sps.is_empty() && !self.pps.is_empty()
    }

    pub fn clear(&mut self) {
        self.sps.clear();
        self.pps.clear();
    }

    pub fn update(&mut self, parsed: &H264AnnexBParse) -> H264ParamSetUpdate {
        let mut changed = false;
        if !parsed.sps.is_empty() && parsed.sps != self.sps {
            self.sps = parsed.sps.clone();
            changed = true;
        }
        if !parsed.pps.is_empty() && parsed.pps != self.pps {
            self.pps = parsed.pps.clone();
            changed = true;
        }
        H264ParamSetUpdate {
            changed,
            ready: self.is_ready(),
        }
    }
}

/// Build a bounds-checked [`DecodedVideoFrame`] from NV12 Y + interleaved UV surfaces,
/// honoring non-trivial GPU row strides and optional display-aperture cropping
/// (e.g. macroblock-aligned `1920x1088` surfaces cropped to `1920x1080`).
#[allow(clippy::too_many_arguments)]
pub fn decoded_frame_from_nv12_planes_cropped(
    y_data: &[u8],
    y_offset: usize,
    y_stride: usize,
    uv_data: &[u8],
    uv_offset: usize,
    uv_stride: usize,
    crop_x: u32,
    crop_y: u32,
    display_width: u32,
    display_height: u32,
    color_space: ColorSpace,
    color_range: ColorRange,
    pts_us: u64,
) -> Result<DecodedVideoFrame, DecodeError> {
    if display_width == 0 || display_height == 0 {
        return Err(DecodeError::InvalidDimensions {
            width: display_width,
            height: display_height,
        });
    }
    // Enforce even crop origin so 4:2:0 chroma subsampling aligns cleanly with luma.
    let cx = (crop_x & !1) as usize;
    let cy = (crop_y & !1) as usize;

    let y_crop_off = cy
        .checked_mul(y_stride)
        .and_then(|v| v.checked_add(cx))
        .and_then(|v| y_offset.checked_add(v))
        .ok_or(DecodeError::InvalidPlaneBounds {
            plane: 0,
            stride: y_stride,
            row_bytes: display_width as usize,
            rows: display_height as usize,
            offset: y_offset,
            buf_len: y_data.len(),
        })?;
    let uv_crop_off = (cy / 2)
        .checked_mul(uv_stride)
        .and_then(|v| v.checked_add(cx))
        .and_then(|v| uv_offset.checked_add(v))
        .ok_or(DecodeError::InvalidPlaneBounds {
            plane: 1,
            stride: uv_stride,
            row_bytes: (display_width as usize).div_ceil(2) * 2,
            rows: (display_height as usize).div_ceil(2),
            offset: uv_offset,
            buf_len: uv_data.len(),
        })?;

    let planes = [
        RawPlaneView {
            data: y_data,
            offset: y_crop_off,
            stride: y_stride,
        },
        RawPlaneView {
            data: uv_data,
            offset: uv_crop_off,
            stride: uv_stride,
        },
    ];
    DecodedVideoFrame::from_raw_planes(
        RawPixelFormat::Nv12,
        color_space,
        color_range,
        display_width,
        display_height,
        pts_us,
        &planes,
    )
}

/// Raw-pointer plane descriptor for native OS GPU/CPU surface extraction without
/// forming a single slice over uninitialized or inaccessible inter-row padding.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawPlanePtr {
    pub(crate) base_ptr: *const u8,
    pub(crate) stride: usize,
    /// Optional total addressable rows in this plane (when known from OS API).
    pub(crate) plane_rows: Option<usize>,
    /// Optional total addressable bytes starting at `base_ptr` (when known from OS API).
    pub(crate) byte_limit: Option<usize>,
}

/// Normalize `raw_format` (`YUVJ*` -> canonical + `ColorRange::Full`), validate every
/// plane pointer, stride, crop offset, and row/byte bound with overflow-checked arithmetic,
/// and copy strictly row-by-row (`from_raw_parts(row_ptr, row_bytes)` per visible row).
///
/// # Safety
/// For every plane `i` in `raw_planes`, each visible cropped row `r in 0..rows` at byte
/// offset `(plane_crop_y + r) * stride + plane_crop_x_bytes` must point to at least
/// `row_bytes` readable, initialized bytes within one allocated object. Inter-row padding
/// bytes (`row_bytes..stride`) and bytes outside the cropped window are NEVER read or
/// materialized into a Rust slice.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn decoded_frame_from_raw_plane_ptrs_cropped(
    raw_format: RawPixelFormat,
    color_space: ColorSpace,
    declared_range: ColorRange,
    crop_x: u32,
    crop_y: u32,
    display_width: u32,
    display_height: u32,
    pts_us: u64,
    raw_planes: &[RawPlanePtr],
) -> Result<DecodedVideoFrame, DecodeError> {
    let spec = normalize_pixel_format_and_range(raw_format, declared_range)?;
    let geom = expected_plane_geometry(spec.layout, display_width, display_height)?;
    if raw_planes.len() < geom.len() {
        let missing = raw_planes.len();
        return Err(DecodeError::InvalidPlaneBounds {
            plane: missing,
            stride: 0,
            row_bytes: geom[missing].0,
            rows: geom[missing].1,
            offset: 0,
            buf_len: 0,
        });
    }

    let (cx, cy) = match spec.layout {
        PixelLayout::Yuv420p | PixelLayout::Nv12 | PixelLayout::P010 => {
            ((crop_x & !1) as usize, (crop_y & !1) as usize)
        }
        PixelLayout::Yuv422p => ((crop_x & !1) as usize, crop_y as usize),
        PixelLayout::Yuv444p | PixelLayout::Rgba | PixelLayout::Bgra => {
            (crop_x as usize, crop_y as usize)
        }
    };

    let mut validated = Vec::with_capacity(geom.len());
    for (idx, (&(row_bytes, rows), plane)) in geom.iter().zip(raw_planes.iter()).enumerate() {
        let make_err = |offset: usize| DecodeError::InvalidPlaneBounds {
            plane: idx,
            stride: plane.stride,
            row_bytes,
            rows,
            offset,
            buf_len: plane.byte_limit.unwrap_or(0),
        };

        let (plane_cx_bytes, plane_cy_rows) = match (spec.layout, idx) {
            (PixelLayout::Yuv420p, 0) => (cx, cy),
            (PixelLayout::Yuv420p, _) => (cx / 2, cy / 2),
            (PixelLayout::Yuv422p, 0) => (cx, cy),
            (PixelLayout::Yuv422p, _) => (cx / 2, cy),
            (PixelLayout::Yuv444p, _) => (cx, cy),
            (PixelLayout::Nv12, 0) => (cx, cy),
            (PixelLayout::Nv12, _) => (cx, cy / 2),
            (PixelLayout::P010, 0) => (cx.checked_mul(2).ok_or_else(|| make_err(0))?, cy),
            (PixelLayout::P010, _) => (cx.checked_mul(2).ok_or_else(|| make_err(0))?, cy / 2),
            (PixelLayout::Rgba | PixelLayout::Bgra, _) => {
                (cx.checked_mul(4).ok_or_else(|| make_err(0))?, cy)
            }
        };

        if plane.base_ptr.is_null() {
            return Err(make_err(0));
        }
        let row_end_in_stride = plane_cx_bytes
            .checked_add(row_bytes)
            .ok_or_else(|| make_err(plane_cx_bytes))?;
        if row_end_in_stride > plane.stride {
            return Err(make_err(plane_cx_bytes));
        }
        let total_rows_needed = plane_cy_rows
            .checked_add(rows)
            .ok_or_else(|| make_err(plane_cx_bytes))?;
        if let Some(plane_rows) = plane.plane_rows
            && total_rows_needed > plane_rows
        {
            return Err(make_err(plane_cx_bytes));
        }
        let last_row_idx = total_rows_needed.saturating_sub(1);
        let last_row_start = last_row_idx
            .checked_mul(plane.stride)
            .and_then(|v| v.checked_add(plane_cx_bytes))
            .ok_or_else(|| make_err(plane_cx_bytes))?;
        let max_byte_end = last_row_start
            .checked_add(row_bytes)
            .ok_or_else(|| make_err(last_row_start))?;
        if max_byte_end > isize::MAX as usize {
            return Err(make_err(last_row_start));
        }
        if let Some(limit) = plane.byte_limit
            && max_byte_end > limit
        {
            return Err(make_err(last_row_start));
        }
        let tight_len = row_bytes
            .checked_mul(rows)
            .ok_or_else(|| make_err(plane_cx_bytes))?;
        validated.push((
            plane.base_ptr,
            plane.stride,
            plane_cx_bytes,
            plane_cy_rows,
            row_bytes,
            rows,
            tight_len,
        ));
    }

    let mut planes = Vec::with_capacity(validated.len());
    let mut strides = Vec::with_capacity(validated.len());
    for (base_ptr, stride, plane_cx_bytes, plane_cy_rows, row_bytes, rows, tight_len) in validated {
        let mut tight = Vec::with_capacity(tight_len);
        for r in 0..rows {
            let row_off = (plane_cy_rows + r) * stride + plane_cx_bytes;
            // SAFETY: Caller guarantees each visible row `[row_off .. row_off + row_bytes)`
            // is readable and initialized; all offsets were overflow- and bounds-checked above.
            let row_slice = unsafe { std::slice::from_raw_parts(base_ptr.add(row_off), row_bytes) };
            tight.extend_from_slice(row_slice);
        }
        planes.push(tight);
        strides.push(row_bytes);
    }

    Ok(DecodedVideoFrame {
        width: display_width,
        height: display_height,
        layout: spec.layout,
        color_space,
        color_range: spec.color_range,
        yuvj_normalized: spec.yuvj_normalized,
        pts_us,
        frame_seq: None,
        stream_gen: 0,
        device_gen: 0,
        backing: DecodedFrameBacking::Cpu { planes, strides },
    })
}

/// Convert a CoreVideo lower-left-origin clean-aperture rectangle
/// `(origin_x, origin_y, rect_w, rect_h)` into top-down memory-row coordinates
/// `(crop_x, crop_y, crop_w, crop_h)` clamped to `(buf_w, buf_h)`.
///
/// When `align_even` is true (4:2:0 NV12), `crop_x` and `crop_y` are snapped downward to even
/// luma/chroma boundaries and `(crop_w, crop_h)` are derived from the final opposite aperture
/// boundaries `(right - crop_x, bottom - crop_y)` so odd origins never clip valid visible pixels.
#[cfg(any(target_os = "macos", test))]
fn compute_clean_aperture_crop(
    buf_w: u32,
    buf_h: u32,
    origin_x: f64,
    origin_y: f64,
    rect_w: f64,
    rect_h: f64,
    align_even: bool,
) -> (u32, u32, u32, u32) {
    if buf_w == 0 || buf_h == 0 {
        return (0, 0, buf_w, buf_h);
    }
    if !origin_x.is_finite()
        || !origin_y.is_finite()
        || !rect_w.is_finite()
        || !rect_h.is_finite()
        || rect_w <= 0.0
        || rect_h <= 0.0
    {
        return (0, 0, buf_w, buf_h);
    }

    let max_x = f64::from(buf_w);
    let max_y = f64::from(buf_h);
    let x0 = origin_x.clamp(0.0, max_x);
    let x1 = (origin_x + rect_w).clamp(0.0, max_x);
    // CVImageBufferGetCleanRect uses a lower-left origin: convert to top-down row indices.
    let top_y0 = (max_y - (origin_y + rect_h)).clamp(0.0, max_y);
    let top_y1 = (max_y - origin_y).clamp(0.0, max_y);
    if x1 <= x0 || top_y1 <= top_y0 {
        return (0, 0, buf_w, buf_h);
    }

    let mut cx = (x0.floor() as u32).min(buf_w);
    let mut cy = (top_y0.floor() as u32).min(buf_h);
    let rx = (x1.ceil() as u32).min(buf_w);
    let ry = (top_y1.ceil() as u32).min(buf_h);
    if align_even {
        cx &= !1;
        cy &= !1;
    }

    let cw = rx.saturating_sub(cx);
    let ch = ry.saturating_sub(cy);
    if cw == 0 || ch == 0 {
        return (0, 0, buf_w, buf_h);
    }
    (cx, cy, cw, ch)
}

/// Verify `AVCodecContext` field offsets across FFmpeg 4..8 (`libavcodec` major 58..=62)
/// and return `(hw_device_ctx_offset, optional_hw_frames_ctx_offset)`.
///
/// - FFmpeg 4.x / 5.x / 6.x (`libavcodec` major `58..=60`):
///   `int64_t max_pixels; AVBufferRef *hw_device_ctx; int hwaccel_flags; int apply_cropping; int extra_hw_frames;`
/// - FFmpeg 7.x / 8.x (`libavcodec` major `61..=62`):
///   `AVBufferRef *hw_frames_ctx; AVBufferRef *hw_device_ctx; int hwaccel_flags; int extra_hw_frames;`
///   and later `int64_t max_pixels; int apply_cropping;` (`apply_cropping == max_pixels + 8`).
#[cfg(any(target_os = "linux", test))]
fn resolve_ffmpeg_hw_device_ctx_offset(
    codec_major: u32,
    off_max_pixels: std::ffi::c_int,
    off_flags: std::ffi::c_int,
    off_crop: std::ffi::c_int,
    off_extra: std::ffi::c_int,
    ptr_size: usize,
) -> Result<(usize, Option<usize>), DecodeError> {
    if ptr_size == 0
        || off_max_pixels < 0
        || off_flags < 0
        || off_crop < 0
        || off_extra < 0
    {
        return Err(DecodeError::HardwareFailure(format!(
            "invalid AVCodecContext option offsets (major={codec_major}, max_pixels={off_max_pixels}, flags={off_flags}, crop={off_crop}, extra={off_extra})"
        )));
    }
    let max_u = off_max_pixels as usize;
    let flags_u = off_flags as usize;
    let crop_u = off_crop as usize;
    let extra_u = off_extra as usize;
    if !flags_u.is_multiple_of(ptr_size) || !max_u.is_multiple_of(8) {
        return Err(DecodeError::HardwareFailure(format!(
            "unaligned AVCodecContext offsets (flags={off_flags}, max_pixels={off_max_pixels}, ptr_size={ptr_size})"
        )));
    }

    match codec_major {
        58..=60 => {
            // FFmpeg 4/5/6: `max_pixels` (i64, 8B) immediately precedes `hw_device_ctx`
            // (ptr_size), followed by `hwaccel_flags` (+0), `apply_cropping` (+4),
            // and `extra_hw_frames` (+8).
            let expected_delta_from_max = 8usize.checked_add(ptr_size);
            let actual_delta_from_max = flags_u.checked_sub(max_u);
            if actual_delta_from_max != expected_delta_from_max
                || crop_u != flags_u.saturating_add(4)
                || extra_u != flags_u.saturating_add(8)
                || flags_u < ptr_size
            {
                return Err(DecodeError::HardwareFailure(format!(
                    "libavcodec {codec_major} AVCodecContext hw_device_ctx layout mismatch \
                     (max_pixels={off_max_pixels}, flags={off_flags}, crop={off_crop}, extra={off_extra})"
                )));
            }
            Ok((flags_u - ptr_size, None))
        }
        61..=62 => {
            // FFmpeg 7/8: `hw_frames_ctx` (-2*ptr) and `hw_device_ctx` (-ptr) immediately
            // precede `hwaccel_flags` (+0) and `extra_hw_frames` (+4), while `max_pixels`
            // (8-byte aligned, strictly after `extra_hw_frames`) immediately precedes
            // `apply_cropping` (`max_pixels + 8`).
            let two_ptrs = ptr_size.saturating_mul(2);
            if flags_u < two_ptrs
                || extra_u != flags_u.saturating_add(4)
                || max_u <= extra_u
                || crop_u != max_u.saturating_add(8)
            {
                return Err(DecodeError::HardwareFailure(format!(
                    "libavcodec {codec_major} AVCodecContext hw_device_ctx layout mismatch \
                     (max_pixels={off_max_pixels}, flags={off_flags}, crop={off_crop}, extra={off_extra})"
                )));
            }
            Ok((flags_u - ptr_size, Some(flags_u - two_ptrs)))
        }
        _ => Err(DecodeError::HardwareFailure(format!(
            "unsupported libavcodec ABI major version {codec_major} for VA-API hw_device_ctx"
        ))),
    }
}

// ────────────────────────────────────────────────────────────────────────────
// macOS Native GPU H.264 Decoder (VideoToolbox Direct Framework FFI)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
mod macos_videotoolbox {
    use std::ffi::{c_int, c_void};
    use std::ptr;

    use parking_lot::Mutex;

    use super::{
        BitstreamColorMeta, ColorRange, ColorSpace, CvPixelBufferSurface, DecodeError,
        DecodedFrameBacking, DecodedVideoFrame, DecoderBackendId, DecoderTier, GpuDecodeContext,
        H264ParamSetTracker, HevcParamSetTracker, PixelLayout, RawPixelFormat, RawPlanePtr,
        SpsColorParseResult, VideoCodec, VideoDecoderBackend, compute_clean_aperture_crop,
        decoded_frame_from_raw_plane_ptrs_cropped, inspect_h264_sps_vui_color,
        inspect_hevc_sps_meta, parse_h264_annexb_to_avcc, parse_hevc_annexb_to_hvcc,
    };

    type CfTypeRef = *const c_void;
    type CfAllocatorRef = *const c_void;
    type CfStringRef = *const c_void;
    type CfDictionaryRef = *const c_void;
    type CfMutableDictionaryRef = *mut c_void;
    type CfNumberRef = *const c_void;
    type CfBooleanRef = *const c_void;
    type CmVideoFormatDescriptionRef = *const c_void;
    type CmBlockBufferRef = *mut c_void;
    type CmSampleBufferRef = *mut c_void;
    type VtDecompressionSessionRef = *mut c_void;
    type CvImageBufferRef = *mut c_void;
    type CvPixelBufferRef = *mut c_void;
    type OsStatus = i32;
    type CvReturn = i32;
    type OsType = u32;

    const K_CM_VIDEO_CODEC_TYPE_H264: OsType = 0x6176_6331; // 'avc1'
    const K_CM_VIDEO_CODEC_TYPE_HEVC: OsType = 0x6876_6331; // 'hvc1'
    const K_CV_PIXEL_FORMAT_420V: OsType = 0x3432_3076; // '420v' (NV12 limited)
    const K_CV_PIXEL_FORMAT_420F: OsType = 0x3432_3066; // '420f' (NV12 full)
    const K_CV_PIXEL_FORMAT_420_10V: OsType = 0x7834_3230; // 'x420' (P010 limited 10-bit biplanar)
    const K_CV_PIXEL_FORMAT_420_10F: OsType = 0x7866_3230; // 'xf20' (P010 full 10-bit biplanar)
    const K_CV_PIXEL_FORMAT_32BGRA: OsType = 0x4247_5241; // 'BGRA'
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 1;
    const K_CM_BLOCK_BUFFER_ASSURE_MEMORY_NOW_FLAG: u32 = 1;
    const K_CM_TIME_FLAGS_VALID: u32 = 1;
    const K_VT_DECODE_INFO_ASYNCHRONOUS: u32 = 1 << 0;
    const K_VT_DECODE_INFO_FRAME_DROPPED: u32 = 1 << 1;
    const K_VT_INVALID_SESSION_ERR: OsStatus = -12903;
    const K_VT_VIDEO_DECODER_BAD_DATA_ERR: OsStatus = -12909;
    const K_VT_VIDEO_DECODER_MALFUNCTION_ERR: OsStatus = -12911;

    #[repr(C)]
    struct CfOpaqueCallbacks {
        _opaque: [u8; 0],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CgPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CgSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CgRect {
        origin: CgPoint,
        size: CgSize,
    }

    // CoreMedia `CMTime.h` uses `#pragma pack(push, 4)` (size 24, align 4 on arm64/x86_64).
    #[repr(C, packed(4))]
    #[derive(Clone, Copy)]
    struct CmTime {
        value: i64,
        timescale: i32,
        flags: u32,
        epoch: i64,
    }

    impl CmTime {
        const INVALID: Self = Self {
            value: 0,
            timescale: 0,
            flags: 0,
            epoch: 0,
        };

        fn from_us(pts_us: u64) -> Self {
            Self {
                value: i64::try_from(pts_us).unwrap_or(i64::MAX),
                timescale: 1_000_000,
                flags: K_CM_TIME_FLAGS_VALID,
                epoch: 0,
            }
        }

        fn to_us(self) -> Option<u64> {
            let flags = self.flags;
            let timescale = self.timescale;
            let value = self.value;
            if (flags & K_CM_TIME_FLAGS_VALID) == 0 || timescale <= 0 || value < 0 {
                return None;
            }
            if timescale == 1_000_000 {
                u64::try_from(value).ok()
            } else {
                let scaled = (i128::from(value) * 1_000_000) / i128::from(timescale);
                u64::try_from(scaled).ok()
            }
        }
    }

    // CoreMedia `CMSampleBuffer.h` uses `#pragma pack(push, 4)` (size 72, align 4).
    #[repr(C, packed(4))]
    #[derive(Clone, Copy)]
    struct CmSampleTimingInfo {
        duration: CmTime,
        presentation_time_stamp: CmTime,
        decode_time_stamp: CmTime,
    }

    type VtDecompressionOutputCallback = unsafe extern "C" fn(
        decompression_output_ref_con: *mut c_void,
        source_frame_ref_con: *mut c_void,
        status: OsStatus,
        info_flags: u32,
        image_buffer: CvImageBufferRef,
        presentation_time_stamp: CmTime,
        presentation_duration: CmTime,
    );

    // VideoToolbox `VTDecompressionSession.h` uses `#pragma pack(push, 4)` (size 16, align 4).
    #[repr(C, packed(4))]
    struct VtDecompressionOutputCallbackRecord {
        decompression_output_callback: Option<VtDecompressionOutputCallback>,
        decompression_output_ref_con: *mut c_void,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(std::mem::size_of::<CmTime>() == 24);
        assert!(std::mem::align_of::<CmTime>() == 4);
        assert!(std::mem::size_of::<CmSampleTimingInfo>() == 72);
        assert!(std::mem::align_of::<CmSampleTimingInfo>() == 4);
        assert!(std::mem::size_of::<VtDecompressionOutputCallbackRecord>() == 16);
        assert!(std::mem::align_of::<VtDecompressionOutputCallbackRecord>() == 4);
    };

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: CfBooleanRef;
        static kCFTypeDictionaryKeyCallBacks: CfOpaqueCallbacks;
        static kCFTypeDictionaryValueCallBacks: CfOpaqueCallbacks;

        fn CFDictionaryCreateMutable(
            allocator: CfAllocatorRef,
            capacity: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CfMutableDictionaryRef;
        fn CFDictionarySetValue(
            the_dict: CfMutableDictionaryRef,
            key: *const c_void,
            value: *const c_void,
        );
        fn CFNumberCreate(
            allocator: CfAllocatorRef,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> CfNumberRef;
        fn CFRelease(cf: CfTypeRef);
    }

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        static kCVPixelBufferPixelFormatTypeKey: CfStringRef;
        static kCVPixelBufferIOSurfacePropertiesKey: CfStringRef;
        static kCVPixelBufferMetalCompatibilityKey: CfStringRef;

        fn CVPixelBufferLockBaseAddress(
            pixel_buffer: CvPixelBufferRef,
            lock_flags: u64,
        ) -> CvReturn;
        fn CVPixelBufferUnlockBaseAddress(
            pixel_buffer: CvPixelBufferRef,
            unlock_flags: u64,
        ) -> CvReturn;
        fn CVPixelBufferGetPixelFormatType(pixel_buffer: CvPixelBufferRef) -> OsType;
        fn CVPixelBufferGetWidth(pixel_buffer: CvPixelBufferRef) -> usize;
        fn CVPixelBufferGetHeight(pixel_buffer: CvPixelBufferRef) -> usize;
        fn CVPixelBufferIsPlanar(pixel_buffer: CvPixelBufferRef) -> u8;
        fn CVPixelBufferGetPlaneCount(pixel_buffer: CvPixelBufferRef) -> usize;
        fn CVPixelBufferGetBaseAddress(pixel_buffer: CvPixelBufferRef) -> *mut c_void;
        fn CVPixelBufferGetBytesPerRow(pixel_buffer: CvPixelBufferRef) -> usize;
        fn CVPixelBufferGetBaseAddressOfPlane(
            pixel_buffer: CvPixelBufferRef,
            plane_index: usize,
        ) -> *mut c_void;
        fn CVPixelBufferGetBytesPerRowOfPlane(
            pixel_buffer: CvPixelBufferRef,
            plane_index: usize,
        ) -> usize;
        fn CVPixelBufferGetHeightOfPlane(
            pixel_buffer: CvPixelBufferRef,
            plane_index: usize,
        ) -> usize;
        fn CVImageBufferGetCleanRect(image_buffer: CvImageBufferRef) -> CgRect;
    }

    #[link(name = "CoreMedia", kind = "framework")]
    unsafe extern "C" {
        fn CMVideoFormatDescriptionCreateFromH264ParameterSets(
            allocator: CfAllocatorRef,
            parameter_set_count: usize,
            parameter_set_pointers: *const *const u8,
            parameter_set_sizes: *const usize,
            nal_unit_header_length: c_int,
            format_description_out: *mut CmVideoFormatDescriptionRef,
        ) -> OsStatus;
        fn CMVideoFormatDescriptionCreateFromHEVCParameterSets(
            allocator: CfAllocatorRef,
            parameter_set_count: usize,
            parameter_set_pointers: *const *const u8,
            parameter_set_sizes: *const usize,
            nal_unit_header_length: c_int,
            extensions: CfDictionaryRef,
            format_description_out: *mut CmVideoFormatDescriptionRef,
        ) -> OsStatus;
        fn CMBlockBufferCreateWithMemoryBlock(
            structure_allocator: CfAllocatorRef,
            memory_block: *mut c_void,
            block_length: usize,
            block_allocator: CfAllocatorRef,
            custom_block_source: *const c_void,
            offset_to_data: usize,
            data_length: usize,
            flags: u32,
            block_buffer_out: *mut CmBlockBufferRef,
        ) -> OsStatus;
        fn CMBlockBufferReplaceDataBytes(
            source_bytes: *const c_void,
            destination_buffer: CmBlockBufferRef,
            offset_into_destination: usize,
            data_length: usize,
        ) -> OsStatus;
        fn CMSampleBufferCreateReady(
            allocator: CfAllocatorRef,
            data_buffer: CmBlockBufferRef,
            format_description: CmVideoFormatDescriptionRef,
            num_samples: isize,
            num_sample_timing_entries: isize,
            sample_timing_array: *const CmSampleTimingInfo,
            num_sample_size_entries: isize,
            sample_size_array: *const usize,
            sample_buffer_out: *mut CmSampleBufferRef,
        ) -> OsStatus;
    }

    #[link(name = "VideoToolbox", kind = "framework")]
    unsafe extern "C" {
        static kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: CfStringRef;
        static kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder: CfStringRef;
        static kVTDecompressionPropertyKey_RealTime: CfStringRef;

        fn VTIsHardwareDecodeSupported(codec_type: OsType) -> u8;
        fn VTDecompressionSessionCreate(
            allocator: CfAllocatorRef,
            video_format_description: CmVideoFormatDescriptionRef,
            video_decoder_specification: CfDictionaryRef,
            destination_image_buffer_attributes: CfDictionaryRef,
            output_callback: *const VtDecompressionOutputCallbackRecord,
            decompression_session_out: *mut VtDecompressionSessionRef,
        ) -> OsStatus;
        fn VTSessionSetProperty(
            session: CfTypeRef,
            property_key: CfStringRef,
            property_value: CfTypeRef,
        ) -> OsStatus;
        fn VTDecompressionSessionDecodeFrame(
            session: VtDecompressionSessionRef,
            sample_buffer: CmSampleBufferRef,
            decode_flags: u32,
            source_frame_ref_con: *mut c_void,
            info_flags_out: *mut u32,
        ) -> OsStatus;
        fn VTDecompressionSessionWaitForAsynchronousFrames(
            session: VtDecompressionSessionRef,
        ) -> OsStatus;
        fn VTDecompressionSessionInvalidate(session: VtDecompressionSessionRef);
    }

    /// RAII CoreFoundation / CoreMedia / CoreVideo reference guard (`CFRelease` on drop).
    struct CfGuard(CfTypeRef);

    impl CfGuard {
        unsafe fn from_raw(ptr: CfTypeRef) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        fn as_ptr(&self) -> CfTypeRef {
            self.0
        }

        fn as_mut_ptr(&self) -> *mut c_void {
            self.0 as *mut c_void
        }
    }

    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    /// RAII lock guard for `CVPixelBufferLockBaseAddress` / `CVPixelBufferUnlockBaseAddress`.
    struct CvPixelBufferLockGuard {
        pb: CvPixelBufferRef,
        flags: u64,
    }

    impl CvPixelBufferLockGuard {
        unsafe fn lock_read_only(pb: CvPixelBufferRef) -> Result<Self, DecodeError> {
            let rc = unsafe { CVPixelBufferLockBaseAddress(pb, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY) };
            if rc != 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "CVPixelBufferLockBaseAddress failed: {rc}"
                )));
            }
            Ok(Self {
                pb,
                flags: K_CV_PIXEL_BUFFER_LOCK_READ_ONLY,
            })
        }
    }

    impl Drop for CvPixelBufferLockGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CVPixelBufferUnlockBaseAddress(self.pb, self.flags);
            }
        }
    }

    struct VtCallbackSlot {
        color_space: ColorSpace,
        pts_us: u64,
        is_keyframe: bool,
        emit_zero_copy: bool,
        result: Option<Result<DecodedVideoFrame, DecodeError>>,
    }

    struct VtCallbackState {
        slot: Mutex<VtCallbackSlot>,
    }

    /// RAII wrapper owning a `VTDecompressionSessionRef`, its `CMVideoFormatDescriptionRef`,
    /// and the heap-allocated `VtCallbackState`.
    ///
    /// Teardown order is strictly:
    /// 1. `VTDecompressionSessionWaitForAsynchronousFrames`
    /// 2. `VTDecompressionSessionInvalidate` (guarantees no further callbacks)
    /// 3. `CFRelease(session)`
    /// 4. Reclaim `Box<VtCallbackState>`
    /// 5. Drop `format_desc` (`CFRelease`)
    struct VtSession {
        session: VtDecompressionSessionRef,
        callback_state: *mut VtCallbackState,
        format_desc: CfGuard,
    }

    impl VtSession {
        fn callback_state(&self) -> &VtCallbackState {
            unsafe { &*self.callback_state }
        }
    }

    impl Drop for VtSession {
        fn drop(&mut self) {
            if !self.session.is_null() {
                unsafe {
                    let _ = VTDecompressionSessionWaitForAsynchronousFrames(self.session);
                    VTDecompressionSessionInvalidate(self.session);
                    CFRelease(self.session as CfTypeRef);
                }
                self.session = ptr::null_mut();
            }
            if !self.callback_state.is_null() {
                unsafe {
                    drop(Box::from_raw(self.callback_state));
                }
                self.callback_state = ptr::null_mut();
            }
        }
    }

    unsafe extern "C" fn vt_output_callback(
        decompression_output_ref_con: *mut c_void,
        _source_frame_ref_con: *mut c_void,
        status: OsStatus,
        info_flags: u32,
        image_buffer: CvImageBufferRef,
        presentation_time_stamp: CmTime,
        _presentation_duration: CmTime,
    ) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if decompression_output_ref_con.is_null() {
                return;
            }
            let state = unsafe { &*(decompression_output_ref_con as *const VtCallbackState) };
            let mut slot = state.slot.lock();
            if status != 0 {
                let err = if !slot.is_keyframe
                    && (status == K_VT_VIDEO_DECODER_BAD_DATA_ERR
                        || status == K_VT_VIDEO_DECODER_MALFUNCTION_ERR)
                {
                    DecodeError::RecoverableStreamError(format!(
                        "VideoToolbox frame decode error: OSStatus {status}"
                    ))
                } else {
                    DecodeError::HardwareFailure(format!(
                        "VideoToolbox output callback failed: OSStatus {status}"
                    ))
                };
                slot.result = Some(Err(err));
                return;
            }
            if image_buffer.is_null() || (info_flags & K_VT_DECODE_INFO_FRAME_DROPPED) != 0 {
                return;
            }
            let out_pts_us = presentation_time_stamp.to_us().unwrap_or(slot.pts_us);
            let frame_res = if slot.emit_zero_copy {
                unsafe { retain_cv_pixel_buffer_zero_copy(image_buffer, slot.color_space, out_pts_us) }
            } else {
                unsafe { extract_cv_pixel_buffer(image_buffer, slot.color_space, out_pts_us) }
            };
            slot.result = Some(frame_res);
        }));
    }

    unsafe fn retain_cv_pixel_buffer_zero_copy(
        pb: CvPixelBufferRef,
        color_space: ColorSpace,
        pts_us: u64,
    ) -> Result<DecodedVideoFrame, DecodeError> {
        let pix_fmt = unsafe { CVPixelBufferGetPixelFormatType(pb) };
        let width = u32::try_from(unsafe { CVPixelBufferGetWidth(pb) }).map_err(|_| {
            DecodeError::InvalidDimensions {
                width: 0,
                height: 0,
            }
        })?;
        let height = u32::try_from(unsafe { CVPixelBufferGetHeight(pb) }).map_err(|_| {
            DecodeError::InvalidDimensions { width, height: 0 }
        })?;
        if width == 0 || height == 0 {
            return Err(DecodeError::InvalidDimensions { width, height });
        }
        let clean_rect = unsafe { CVImageBufferGetCleanRect(pb) };
        let (layout, color_range, is_10bit, align_even) = match pix_fmt {
            K_CV_PIXEL_FORMAT_420V => (PixelLayout::Nv12, ColorRange::Limited, false, true),
            K_CV_PIXEL_FORMAT_420F => (PixelLayout::Nv12, ColorRange::Full, false, true),
            K_CV_PIXEL_FORMAT_420_10V => (PixelLayout::P010, ColorRange::Limited, true, true),
            K_CV_PIXEL_FORMAT_420_10F => (PixelLayout::P010, ColorRange::Full, true, true),
            K_CV_PIXEL_FORMAT_32BGRA => (PixelLayout::Bgra, ColorRange::Full, false, false),
            other => return Err(DecodeError::UnsupportedPixFmt(other as i32)),
        };
        let (crop_x, crop_y, crop_w, crop_h) = compute_clean_aperture_crop(
            width,
            height,
            clean_rect.origin.x,
            clean_rect.origin.y,
            clean_rect.size.width,
            clean_rect.size.height,
            align_even,
        );
        let surf = unsafe {
            CvPixelBufferSurface::from_borrowed_retain(
                pb, pix_fmt, width, height, crop_x, crop_y, crop_w, crop_h, is_10bit,
            )
        }
        .ok_or_else(|| DecodeError::HardwareFailure("null CVPixelBufferRef".into()))?;
        Ok(DecodedVideoFrame::from_gpu_backing(
            crop_w,
            crop_h,
            layout,
            color_space,
            color_range,
            pts_us,
            0,
            DecodedFrameBacking::CvPixelBuffer(surf),
        ))
    }

    unsafe fn extract_cv_pixel_buffer(
        pb: CvPixelBufferRef,
        color_space: ColorSpace,
        pts_us: u64,
    ) -> Result<DecodedVideoFrame, DecodeError> {
        let _lock = unsafe { CvPixelBufferLockGuard::lock_read_only(pb)? };
        let pix_fmt = unsafe { CVPixelBufferGetPixelFormatType(pb) };
        let width_usize = unsafe { CVPixelBufferGetWidth(pb) };
        let height_usize = unsafe { CVPixelBufferGetHeight(pb) };
        let width = u32::try_from(width_usize).map_err(|_| DecodeError::InvalidDimensions {
            width: 0,
            height: 0,
        })?;
        let height = u32::try_from(height_usize).map_err(|_| DecodeError::InvalidDimensions {
            width,
            height: 0,
        })?;
        if width == 0 || height == 0 {
            return Err(DecodeError::InvalidDimensions { width, height });
        }
        let clean_rect = unsafe { CVImageBufferGetCleanRect(pb) };

        match pix_fmt {
            K_CV_PIXEL_FORMAT_420V
            | K_CV_PIXEL_FORMAT_420F
            | K_CV_PIXEL_FORMAT_420_10V
            | K_CV_PIXEL_FORMAT_420_10F => {
                let is_planar = unsafe { CVPixelBufferIsPlanar(pb) } != 0;
                let plane_count = unsafe { CVPixelBufferGetPlaneCount(pb) };
                if !is_planar || plane_count < 2 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "VideoToolbox biplanar pixel buffer invalid (planar={is_planar}, planes={plane_count})"
                    )));
                }
                let y_base = unsafe { CVPixelBufferGetBaseAddressOfPlane(pb, 0) } as *const u8;
                let y_stride = unsafe { CVPixelBufferGetBytesPerRowOfPlane(pb, 0) };
                let y_rows = unsafe { CVPixelBufferGetHeightOfPlane(pb, 0) };
                let uv_base = unsafe { CVPixelBufferGetBaseAddressOfPlane(pb, 1) } as *const u8;
                let uv_stride = unsafe { CVPixelBufferGetBytesPerRowOfPlane(pb, 1) };
                let uv_rows = unsafe { CVPixelBufferGetHeightOfPlane(pb, 1) };

                if y_base.is_null() || uv_base.is_null() {
                    return Err(DecodeError::HardwareFailure(
                        "VideoToolbox biplanar plane base address was null".into(),
                    ));
                }

                let (crop_x, crop_y, crop_w, crop_h) = compute_clean_aperture_crop(
                    width,
                    height,
                    clean_rect.origin.x,
                    clean_rect.origin.y,
                    clean_rect.size.width,
                    clean_rect.size.height,
                    true,
                );
                let (raw_fmt, color_range) = match pix_fmt {
                    K_CV_PIXEL_FORMAT_420F => (RawPixelFormat::Nv12, ColorRange::Full),
                    K_CV_PIXEL_FORMAT_420V => (RawPixelFormat::Nv12, ColorRange::Limited),
                    K_CV_PIXEL_FORMAT_420_10F => (RawPixelFormat::P010, ColorRange::Full),
                    K_CV_PIXEL_FORMAT_420_10V => (RawPixelFormat::P010, ColorRange::Limited),
                    _ => unreachable!(),
                };
                let planes = [
                    RawPlanePtr {
                        base_ptr: y_base,
                        stride: y_stride,
                        plane_rows: Some(y_rows),
                        byte_limit: None,
                    },
                    RawPlanePtr {
                        base_ptr: uv_base,
                        stride: uv_stride,
                        plane_rows: Some(uv_rows),
                        byte_limit: None,
                    },
                ];
                unsafe {
                    decoded_frame_from_raw_plane_ptrs_cropped(
                        raw_fmt,
                        color_space,
                        color_range,
                        crop_x,
                        crop_y,
                        crop_w,
                        crop_h,
                        pts_us,
                        &planes,
                    )
                }
            }
            K_CV_PIXEL_FORMAT_32BGRA => {
                let base = unsafe { CVPixelBufferGetBaseAddress(pb) } as *const u8;
                let stride = unsafe { CVPixelBufferGetBytesPerRow(pb) };
                if base.is_null() {
                    return Err(DecodeError::HardwareFailure(
                        "VideoToolbox BGRA base address was null".into(),
                    ));
                }
                let (crop_x, crop_y, crop_w, crop_h) = compute_clean_aperture_crop(
                    width,
                    height,
                    clean_rect.origin.x,
                    clean_rect.origin.y,
                    clean_rect.size.width,
                    clean_rect.size.height,
                    false,
                );
                let planes = [RawPlanePtr {
                    base_ptr: base,
                    stride,
                    plane_rows: Some(height_usize),
                    byte_limit: None,
                }];
                unsafe {
                    decoded_frame_from_raw_plane_ptrs_cropped(
                        RawPixelFormat::Bgra,
                        color_space,
                        ColorRange::Full,
                        crop_x,
                        crop_y,
                        crop_w,
                        crop_h,
                        pts_us,
                        &planes,
                    )
                }
            }
            other => Err(DecodeError::UnsupportedPixFmt(other as i32)),
        }
    }

    fn create_mutable_cf_dict(capacity: isize) -> Result<CfGuard, DecodeError> {
        let dict = unsafe {
            CFDictionaryCreateMutable(
                ptr::null(),
                capacity,
                (&raw const kCFTypeDictionaryKeyCallBacks) as *const c_void,
                (&raw const kCFTypeDictionaryValueCallBacks) as *const c_void,
            )
        };
        unsafe { CfGuard::from_raw(dict as CfTypeRef) }.ok_or_else(|| {
            DecodeError::HardwareFailure("CFDictionaryCreateMutable returned null".into())
        })
    }

    /// Shared VideoToolbox decompression session creator enforcing hardware acceleration,
    /// `kCVPixelBufferMetalCompatibilityKey = kCFBooleanTrue`, and
    /// `kCVPixelBufferIOSurfacePropertiesKey = {}`.
    fn create_vt_session_for_format(
        format_desc: CfGuard,
        desired_pix_fmt: i32,
        emit_zero_copy: bool,
    ) -> Result<VtSession, DecodeError> {
        let decoder_spec = create_mutable_cf_dict(2)?;
        unsafe {
            CFDictionarySetValue(
                decoder_spec.as_mut_ptr(),
                kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder,
                kCFBooleanTrue,
            );
            CFDictionarySetValue(
                decoder_spec.as_mut_ptr(),
                kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder,
                kCFBooleanTrue,
            );
        }

        let dst_attrs = create_mutable_cf_dict(3)?;
        let pix_fmt_num_raw = unsafe {
            CFNumberCreate(
                ptr::null(),
                K_CF_NUMBER_SINT32_TYPE,
                (&raw const desired_pix_fmt) as *const c_void,
            )
        };
        let pix_fmt_num = unsafe { CfGuard::from_raw(pix_fmt_num_raw) }.ok_or_else(|| {
            DecodeError::HardwareFailure("CFNumberCreate returned null".into())
        })?;
        let iosurface_props = create_mutable_cf_dict(0)?;
        unsafe {
            CFDictionarySetValue(
                dst_attrs.as_mut_ptr(),
                kCVPixelBufferPixelFormatTypeKey,
                pix_fmt_num.as_ptr(),
            );
            CFDictionarySetValue(
                dst_attrs.as_mut_ptr(),
                kCVPixelBufferIOSurfacePropertiesKey,
                iosurface_props.as_ptr(),
            );
            CFDictionarySetValue(
                dst_attrs.as_mut_ptr(),
                kCVPixelBufferMetalCompatibilityKey,
                kCFBooleanTrue,
            );
        }

        let callback_state = Box::into_raw(Box::new(VtCallbackState {
            slot: Mutex::new(VtCallbackSlot {
                color_space: ColorSpace::Bt601,
                pts_us: 0,
                is_keyframe: false,
                emit_zero_copy,
                result: None,
            }),
        }));
        let cb_record = VtDecompressionOutputCallbackRecord {
            decompression_output_callback: Some(vt_output_callback),
            decompression_output_ref_con: callback_state as *mut c_void,
        };

        let mut session_raw: VtDecompressionSessionRef = ptr::null_mut();
        let create_status = unsafe {
            VTDecompressionSessionCreate(
                ptr::null(),
                format_desc.as_ptr(),
                decoder_spec.as_ptr(),
                dst_attrs.as_ptr(),
                &cb_record,
                &mut session_raw,
            )
        };
        if create_status != 0 || session_raw.is_null() {
            unsafe {
                drop(Box::from_raw(callback_state));
            }
            return Err(DecodeError::HardwareFailure(format!(
                "VTDecompressionSessionCreate failed: OSStatus {create_status}"
            )));
        }

        unsafe {
            let _ = VTSessionSetProperty(
                session_raw as CfTypeRef,
                kVTDecompressionPropertyKey_RealTime,
                kCFBooleanTrue,
            );
        }

        Ok(VtSession {
            session: session_raw,
            callback_state,
            format_desc,
        })
    }

    fn decode_length_prefixed_on_vt_session(
        session: &VtSession,
        sample_bytes: &[u8],
        pts_us: u64,
        is_keyframe: bool,
        vui_color: Option<BitstreamColorMeta>,
        emit_zero_copy: bool,
    ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
        let mut block_raw: CmBlockBufferRef = ptr::null_mut();
        let bb_status = unsafe {
            CMBlockBufferCreateWithMemoryBlock(
                ptr::null(),
                ptr::null_mut(),
                sample_bytes.len(),
                ptr::null(),
                ptr::null(),
                0,
                sample_bytes.len(),
                K_CM_BLOCK_BUFFER_ASSURE_MEMORY_NOW_FLAG,
                &mut block_raw,
            )
        };
        if bb_status != 0 || block_raw.is_null() {
            return Err(DecodeError::HardwareFailure(format!(
                "CMBlockBufferCreateWithMemoryBlock failed: OSStatus {bb_status}"
            )));
        }
        let block_buf = unsafe { CfGuard::from_raw(block_raw as CfTypeRef) }
            .ok_or_else(|| DecodeError::HardwareFailure("CMBlockBuffer was null".into()))?;

        let rep_status = unsafe {
            CMBlockBufferReplaceDataBytes(
                sample_bytes.as_ptr() as *const c_void,
                block_buf.as_mut_ptr(),
                0,
                sample_bytes.len(),
            )
        };
        if rep_status != 0 {
            return Err(DecodeError::HardwareFailure(format!(
                "CMBlockBufferReplaceDataBytes failed: OSStatus {rep_status}"
            )));
        }

        let timing = CmSampleTimingInfo {
            duration: CmTime::INVALID,
            presentation_time_stamp: CmTime::from_us(pts_us),
            decode_time_stamp: CmTime::INVALID,
        };
        let sample_size = sample_bytes.len();
        let mut sample_raw: CmSampleBufferRef = ptr::null_mut();
        let sb_status = unsafe {
            CMSampleBufferCreateReady(
                ptr::null(),
                block_buf.as_mut_ptr(),
                session.format_desc.as_ptr(),
                1,
                1,
                &timing,
                1,
                &sample_size,
                &mut sample_raw,
            )
        };
        if sb_status != 0 || sample_raw.is_null() {
            return Err(DecodeError::HardwareFailure(format!(
                "CMSampleBufferCreateReady failed: OSStatus {sb_status}"
            )));
        }
        let sample_buf = unsafe { CfGuard::from_raw(sample_raw as CfTypeRef) }
            .ok_or_else(|| DecodeError::HardwareFailure("CMSampleBuffer was null".into()))?;

        let color_space = match vui_color {
            Some(meta) if meta.color_space != ColorSpace::Unspecified => meta.color_space,
            _ => ColorSpace::Bt601,
        };
        {
            let mut slot = session.callback_state().slot.lock();
            slot.color_space = color_space;
            slot.pts_us = pts_us;
            slot.is_keyframe = is_keyframe;
            slot.emit_zero_copy = emit_zero_copy;
            slot.result = None;
        }

        let mut info_flags: u32 = 0;
        let dec_status = unsafe {
            VTDecompressionSessionDecodeFrame(
                session.session,
                sample_buf.as_mut_ptr(),
                0,
                ptr::null_mut(),
                &mut info_flags,
            )
        };
        if dec_status == K_VT_INVALID_SESSION_ERR {
            return Err(DecodeError::HardwareFailure(format!(
                "VideoToolbox session invalidated (OSStatus {dec_status})"
            )));
        }
        if dec_status != 0 {
            if !is_keyframe
                && (dec_status == K_VT_VIDEO_DECODER_BAD_DATA_ERR
                    || dec_status == K_VT_VIDEO_DECODER_MALFUNCTION_ERR)
            {
                return Err(DecodeError::RecoverableStreamError(format!(
                    "VideoToolbox decode error on non-keyframe: OSStatus {dec_status}"
                )));
            }
            return Err(DecodeError::HardwareFailure(format!(
                "VTDecompressionSessionDecodeFrame failed: OSStatus {dec_status}"
            )));
        }
        if (info_flags & K_VT_DECODE_INFO_ASYNCHRONOUS) != 0 {
            let wait_rc =
                unsafe { VTDecompressionSessionWaitForAsynchronousFrames(session.session) };
            if wait_rc != 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "VTDecompressionSessionWaitForAsynchronousFrames failed: OSStatus {wait_rc}"
                )));
            }
        }

        let out = session.callback_state().slot.lock().result.take();
        match out {
            Some(Ok(frame)) => Ok(Some(frame)),
            Some(Err(err)) => Err(err),
            None => Ok(None),
        }
    }

    /// Native macOS GPU H.264 decoder backed directly by Apple's `VideoToolbox` framework.
    pub struct VideoToolboxH264Decoder {
        param_sets: H264ParamSetTracker,
        vui_color: Option<BitstreamColorMeta>,
        emit_zero_copy: bool,
        session: Option<VtSession>,
    }

    // SAFETY: `VTDecompressionSessionRef` and `CMVideoFormatDescriptionRef` are thread-safe
    // opaque CoreMedia/VideoToolbox handles exclusively owned by `VideoToolboxH264Decoder`
    // (&mut self access only); callback state is synchronized via `parking_lot::Mutex`.
    unsafe impl Send for VideoToolboxH264Decoder {}

    impl VideoToolboxH264Decoder {
        pub fn is_hardware_supported() -> bool {
            unsafe { VTIsHardwareDecodeSupported(K_CM_VIDEO_CODEC_TYPE_H264) != 0 }
        }

        pub fn new() -> Result<Self, DecodeError> {
            Self::new_with_gpu_context(&GpuDecodeContext::None)
        }

        pub fn new_with_gpu_context(gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            if !Self::is_hardware_supported() {
                return Err(DecodeError::HardwareFailure(
                    "macOS VideoToolbox reports H.264 hardware decode unavailable on this host"
                        .into(),
                ));
            }
            Ok(Self {
                param_sets: H264ParamSetTracker::new(),
                vui_color: None,
                emit_zero_copy: matches!(gpu_ctx, GpuDecodeContext::Metal),
                session: None,
            })
        }

        fn build_session(&self) -> Result<VtSession, DecodeError> {
            let sps_list = self.param_sets.sps_list();
            let pps_list = self.param_sets.pps_list();
            if sps_list.is_empty() || pps_list.is_empty() {
                return Err(DecodeError::HardwareFailure(
                    "cannot create VideoToolbox H.264 session without SPS and PPS".into(),
                ));
            }

            let mut ptrs: Vec<*const u8> = Vec::with_capacity(sps_list.len() + pps_list.len());
            let mut sizes: Vec<usize> = Vec::with_capacity(sps_list.len() + pps_list.len());
            for sps in sps_list {
                ptrs.push(sps.as_ptr());
                sizes.push(sps.len());
            }
            for pps in pps_list {
                ptrs.push(pps.as_ptr());
                sizes.push(pps.len());
            }

            let mut fmt_desc_raw: CmVideoFormatDescriptionRef = ptr::null();
            let status = unsafe {
                CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    ptr::null(),
                    ptrs.len(),
                    ptrs.as_ptr(),
                    sizes.as_ptr(),
                    4,
                    &mut fmt_desc_raw,
                )
            };
            if status != 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "CMVideoFormatDescriptionCreateFromH264ParameterSets failed: OSStatus {status}"
                )));
            }
            let format_desc = unsafe { CfGuard::from_raw(fmt_desc_raw) }.ok_or_else(|| {
                DecodeError::HardwareFailure("CMVideoFormatDescription output was null".into())
            })?;

            let desired_pix_fmt: i32 = match self.vui_color {
                Some(meta) if meta.color_range == ColorRange::Full => K_CV_PIXEL_FORMAT_420F as i32,
                _ => K_CV_PIXEL_FORMAT_420V as i32,
            };
            create_vt_session_for_format(format_desc, desired_pix_fmt, self.emit_zero_copy)
        }

        fn decode_avcc_on_active_session(
            &self,
            avcc: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let session = self.session.as_ref().ok_or_else(|| {
                DecodeError::HardwareFailure("VideoToolbox session not initialized".into())
            })?;
            decode_length_prefixed_on_vt_session(
                session,
                avcc,
                pts_us,
                is_keyframe,
                self.vui_color,
                self.emit_zero_copy,
            )
        }
    }

    impl VideoDecoderBackend for VideoToolboxH264Decoder {
        fn backend_id(&self) -> DecoderBackendId {
            DecoderBackendId::VideoToolbox
        }

        fn codec(&self) -> VideoCodec {
            VideoCodec::H264
        }

        fn tier(&self) -> DecoderTier {
            if self.emit_zero_copy {
                DecoderTier::VramHw
            } else {
                DecoderTier::RamHw
            }
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            match inspect_h264_sps_vui_color(packet) {
                SpsColorParseResult::SpsWithColor(meta) => self.vui_color = Some(meta),
                SpsColorParseResult::SpsWithoutColor => self.vui_color = None,
                SpsColorParseResult::NoSpsPresent => {}
            }

            let parsed = parse_h264_annexb_to_avcc(packet)?;
            let ps_update = self.param_sets.update(&parsed);
            if ps_update.ready && (ps_update.changed || self.session.is_none()) {
                self.session = None;
                self.session = Some(self.build_session()?);
            }

            if !parsed.has_vcl || parsed.avcc_sample.is_empty() || self.session.is_none() {
                return Ok(None);
            }

            let effective_kf = is_keyframe || parsed.has_idr;
            match self.decode_avcc_on_active_session(&parsed.avcc_sample, pts_us, effective_kf) {
                Ok(frame) => Ok(frame),
                Err(DecodeError::HardwareFailure(msg))
                    if effective_kf && msg.contains("invalidated") =>
                {
                    self.session = None;
                    self.session = Some(self.build_session()?);
                    self.decode_avcc_on_active_session(&parsed.avcc_sample, pts_us, true)
                }
                Err(err) => Err(err),
            }
        }

        fn reset(&mut self) {
            self.session = None;
            self.vui_color = None;
        }
    }

    /// Native macOS GPU HEVC (H.265) decoder backed by Apple `VideoToolbox` (VPS=32,
    /// SPS=33, PPS=34, HVCC 4-byte length prefix, IDR/CRA detection, 8-bit NV12 &
    /// 10-bit P010, Metal zero-copy `CVPixelBuffer` at `VramHw` + `RamHw` fallback).
    pub struct VideoToolboxHevcDecoder {
        param_sets: HevcParamSetTracker,
        vui_color: Option<BitstreamColorMeta>,
        bit_depth_luma: u8,
        emit_zero_copy: bool,
        session: Option<VtSession>,
    }

    unsafe impl Send for VideoToolboxHevcDecoder {}

    impl VideoToolboxHevcDecoder {
        pub fn is_hardware_supported() -> bool {
            unsafe { VTIsHardwareDecodeSupported(K_CM_VIDEO_CODEC_TYPE_HEVC) != 0 }
        }

        pub fn new() -> Result<Self, DecodeError> {
            Self::new_with_gpu_context(&GpuDecodeContext::None)
        }

        pub fn new_with_gpu_context(gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            if !Self::is_hardware_supported() {
                return Err(DecodeError::HardwareFailure(
                    "macOS VideoToolbox reports HEVC hardware decode unavailable on this host"
                        .into(),
                ));
            }
            Ok(Self {
                param_sets: HevcParamSetTracker::new(),
                vui_color: None,
                bit_depth_luma: 8,
                emit_zero_copy: matches!(gpu_ctx, GpuDecodeContext::Metal),
                session: None,
            })
        }

        fn build_session(&self) -> Result<VtSession, DecodeError> {
            let vps_list = self.param_sets.vps_list();
            let sps_list = self.param_sets.sps_list();
            let pps_list = self.param_sets.pps_list();
            if vps_list.is_empty() || sps_list.is_empty() || pps_list.is_empty() {
                return Err(DecodeError::HardwareFailure(
                    "cannot create VideoToolbox HEVC session without VPS, SPS, and PPS".into(),
                ));
            }

            let total = vps_list.len() + sps_list.len() + pps_list.len();
            let mut ptrs: Vec<*const u8> = Vec::with_capacity(total);
            let mut sizes: Vec<usize> = Vec::with_capacity(total);
            for ps in vps_list.iter().chain(sps_list.iter()).chain(pps_list.iter()) {
                ptrs.push(ps.as_ptr());
                sizes.push(ps.len());
            }

            let mut fmt_desc_raw: CmVideoFormatDescriptionRef = ptr::null();
            let status = unsafe {
                CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                    ptr::null(),
                    ptrs.len(),
                    ptrs.as_ptr(),
                    sizes.as_ptr(),
                    4,
                    ptr::null(),
                    &mut fmt_desc_raw,
                )
            };
            if status != 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "CMVideoFormatDescriptionCreateFromHEVCParameterSets failed: OSStatus {status}"
                )));
            }
            let format_desc = unsafe { CfGuard::from_raw(fmt_desc_raw) }.ok_or_else(|| {
                DecodeError::HardwareFailure("CMVideoFormatDescription(HEVC) output was null".into())
            })?;

            let is_full = self
                .vui_color
                .is_some_and(|m| m.color_range == ColorRange::Full);
            let desired_pix_fmt: i32 = match (self.bit_depth_luma > 8, is_full) {
                (true, true) => K_CV_PIXEL_FORMAT_420_10F as i32,
                (true, false) => K_CV_PIXEL_FORMAT_420_10V as i32,
                (false, true) => K_CV_PIXEL_FORMAT_420F as i32,
                (false, false) => K_CV_PIXEL_FORMAT_420V as i32,
            };
            create_vt_session_for_format(format_desc, desired_pix_fmt, self.emit_zero_copy)
        }
    }

    impl VideoDecoderBackend for VideoToolboxHevcDecoder {
        fn backend_id(&self) -> DecoderBackendId {
            DecoderBackendId::VideoToolbox
        }

        fn codec(&self) -> VideoCodec {
            VideoCodec::H265
        }

        fn tier(&self) -> DecoderTier {
            if self.emit_zero_copy {
                DecoderTier::VramHw
            } else {
                DecoderTier::RamHw
            }
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let mut bit_depth_changed = false;
            if let Some(meta) = inspect_hevc_sps_meta(packet) {
                self.vui_color = meta.vui_color;
                if meta.bit_depth_luma != self.bit_depth_luma {
                    self.bit_depth_luma = meta.bit_depth_luma;
                    bit_depth_changed = true;
                }
            }

            let parsed = parse_hevc_annexb_to_hvcc(packet)?;
            let ps_update = self.param_sets.update(&parsed);
            if ps_update.ready && (ps_update.changed || bit_depth_changed || self.session.is_none())
            {
                self.session = None;
                self.session = Some(self.build_session()?);
            }

            if !parsed.has_vcl || parsed.hvcc_sample.is_empty() || self.session.is_none() {
                return Ok(None);
            }

            let effective_kf = is_keyframe || parsed.has_idr_or_cra;
            let session = self.session.as_ref().expect("session checked above");
            match decode_length_prefixed_on_vt_session(
                session,
                &parsed.hvcc_sample,
                pts_us,
                effective_kf,
                self.vui_color,
                self.emit_zero_copy,
            ) {
                Ok(frame) => Ok(frame),
                Err(DecodeError::HardwareFailure(msg))
                    if effective_kf && msg.contains("invalidated") =>
                {
                    self.session = None;
                    self.session = Some(self.build_session()?);
                    let fresh = self.session.as_ref().expect("rebuilt session");
                    decode_length_prefixed_on_vt_session(
                        fresh,
                        &parsed.hvcc_sample,
                        pts_us,
                        true,
                        self.vui_color,
                        self.emit_zero_copy,
                    )
                }
                Err(err) => Err(err),
            }
        }

        fn reset(&mut self) {
            self.session = None;
            self.vui_color = None;
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_videotoolbox::{VideoToolboxH264Decoder, VideoToolboxHevcDecoder};

// ────────────────────────────────────────────────────────────────────────────
// Windows x64 Native GPU H.264 Decoder (Media Foundation + D3D11/DXVA MFT FFI)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
mod windows_mf {
    use std::ffi::{CStr, c_char, c_void};
    use std::ptr;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::win_gpu_handles::D3d11PoolSlotState;
    use super::{
        BitstreamColorMeta, ColorRange, ColorSpace, D3d11DeviceRef, D3d11QueryRef,
        D3d11SurfaceLease, D3d11TextureRef, DecodeError, DecodedFrameBacking, DecodedVideoFrame,
        DecoderBackendId, DecoderTier, GpuDecodeContext, HevcParamSetTracker, PixelLayout,
        RawPixelFormat, RawPlanePtr, SpsColorParseResult, VideoCodec, VideoDecoderBackend,
        decoded_frame_from_nv12_planes_cropped, decoded_frame_from_raw_plane_ptrs_cropped,
        inspect_h264_sps_vui_color, inspect_hevc_sps_meta, parse_hevc_annexb_to_hvcc,
    };

    type HResult = i32;
    type HModule = *mut c_void;
    type Bool32 = i32;

    const S_OK: HResult = 0;
    const S_FALSE: HResult = 1;
    const RPC_E_CHANGED_MODE: HResult = 0x8001_0106_u32 as i32;
    const MF_E_NO_MORE_TYPES: HResult = 0xC00D_36B9_u32 as i32;
    const MF_E_NOTACCEPTING: HResult = 0xC00D_36B5_u32 as i32;
    const MF_E_NO_SAMPLE_TIMESTAMP: HResult = 0xC00D_36C8_u32 as i32;
    const MF_E_TRANSFORM_STREAM_CHANGE: HResult = 0xC00D_6D61_u32 as i32;
    const MF_E_TRANSFORM_NEED_MORE_INPUT: HResult = 0xC00D_6D72_u32 as i32;

    const COINIT_MULTITHREADED: u32 = 0x0;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const MF_VERSION: u32 = 0x0002_0070; // (MF_API_VERSION=0x0002 << 16) | MF_SDK_VERSION=0x0070
    const MFSTARTUP_FULL: u32 = 0;

    const MFT_MESSAGE_COMMAND_FLUSH: i32 = 0;
    const MFT_MESSAGE_SET_D3D_MANAGER: i32 = 2;
    const MFT_MESSAGE_NOTIFY_BEGIN_STREAMING: i32 = 0x1000_0000;
    const MFT_MESSAGE_NOTIFY_START_OF_STREAM: i32 = 0x1000_0003;

    const MFT_OUTPUT_STREAM_PROVIDES_SAMPLES: u32 = 0x0000_0100;
    const MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES: u32 = 0x0000_0200;
    const MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE: u32 = 0x0000_0100;
    const MFT_OUTPUT_DATA_BUFFER_INCOMPLETE: u32 = 0x0100_0000;
    const MF2DBUFFER_LOCKFLAGS_READ: i32 = 1;

    const D3D_DRIVER_TYPE_HARDWARE: i32 = 1;
    const D3D11_CREATE_DEVICE_BGRA_SUPPORT: u32 = 0x20;
    const D3D11_CREATE_DEVICE_VIDEO_SUPPORT: u32 = 0x800;
    const D3D11_SDK_VERSION: u32 = 7;
    const D3D_FEATURE_LEVEL_11_1: i32 = 0xB100;
    const D3D_FEATURE_LEVEL_11_0: i32 = 0xB000;
    const D3D_FEATURE_LEVEL_10_1: i32 = 0xA100;
    const D3D_FEATURE_LEVEL_10_0: i32 = 0xA000;
    const D3D11_USAGE_DEFAULT: u32 = 0;
    const D3D11_BIND_SHADER_RESOURCE: u32 = 0x8;
    const D3D11_QUERY_EVENT: u32 = 0;
    const D3D11_ASYNC_GETDATA_DONOTFLUSH: u32 = 0x1;
    const DXGI_FORMAT_NV12: u32 = 103;
    const DXGI_FORMAT_P010: u32 = 104;
    const D3D11_TEXTURE_POOL_SLOTS: usize = 4;
    const MFT_ENUM_FLAG_HARDWARE: u32 = 4;
    const MFT_ENUM_FLAG_SORTANDFILTER: u32 = 64;

    const MF_NOMINAL_RANGE_0_255: u32 = 1;
    const MF_NOMINAL_RANGE_16_235: u32 = 2;
    const MF_VIDEO_TRANSFER_MATRIX_BT709: u32 = 1;
    const MF_VIDEO_TRANSFER_MATRIX_BT601: u32 = 2;
    const MF_VIDEO_TRANSFER_MATRIX_BT2020_10: u32 = 4;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    impl Guid {
        const fn from_u128(v: u128) -> Self {
            Self {
                data1: (v >> 96) as u32,
                data2: ((v >> 80) & 0xFFFF) as u16,
                data3: ((v >> 64) & 0xFFFF) as u16,
                data4: (v as u64).to_be_bytes(),
            }
        }
    }

    const CLSID_CMSH264_DECODER_MFT: Guid = Guid::from_u128(0x62ce7e72_4c71_4d20_b15d_452831a87d9d);
    const MFT_CATEGORY_VIDEO_DECODER: Guid =
        Guid::from_u128(0xd6c02d4b_6833_45b4_971a_05a4b04bab91);
    const IID_IMF_TRANSFORM: Guid = Guid::from_u128(0xbf94c121_5b05_4e6f_8000_ba598961414d);
    const IID_IMF_2D_BUFFER: Guid = Guid::from_u128(0x7dc9d5f9_9ed9_44ec_9bbf_0600bb589fbb);
    const IID_IMF_2D_BUFFER2: Guid = Guid::from_u128(0x33ae5ea6_4316_436f_8ddd_d73d22f829ec);
    const IID_IMF_DXGI_BUFFER: Guid = Guid::from_u128(0xe7174cfa_1c9e_48b1_8866_626226bfc258);
    const IID_ID3D11_TEXTURE2D: Guid = Guid::from_u128(0x6f15aaf2_d208_4e89_9ab4_489535d34f9c);
    const IID_ID3D11_MULTITHREAD: Guid = Guid::from_u128(0x9b7e4e00_342c_4106_a19f_4f2704f689f0);

    const MF_MEDIA_TYPE_VIDEO: Guid = Guid::from_u128(0x73646976_0000_0010_8000_00aa00389b71);
    const MF_VIDEO_FORMAT_H264: Guid = Guid::from_u128(0x34363248_0000_0010_8000_00aa00389b71);
    const MF_VIDEO_FORMAT_HEVC: Guid = Guid::from_u128(0x43564548_0000_0010_8000_00aa00389b71);
    const MF_VIDEO_FORMAT_NV12: Guid = Guid::from_u128(0x3231564e_0000_0010_8000_00aa00389b71);
    const MF_VIDEO_FORMAT_P010: Guid = Guid::from_u128(0x30313050_0000_0010_8000_00aa00389b71);
    const MF_MT_MAJOR_TYPE: Guid = Guid::from_u128(0x48eba18e_f8c9_4687_bf11_0a74c9f96a8f);
    const MF_MT_SUBTYPE: Guid = Guid::from_u128(0xf7e34c9a_42e8_4714_b74b_cb29d72c35e5);
    const MF_MT_FRAME_SIZE: Guid = Guid::from_u128(0x1652c33d_d6b2_4012_b834_72030849a37d);
    const MF_MT_DEFAULT_STRIDE: Guid = Guid::from_u128(0x644b4e48_1e02_4516_b0eb_c01ca9d49ac6);
    const MF_MT_VIDEO_NOMINAL_RANGE: Guid = Guid::from_u128(0xc21b8ee5_b956_4071_8daf_325edf5cab11);
    const MF_MT_YUV_MATRIX: Guid = Guid::from_u128(0x3e23d450_2c75_4d25_a00e_b91670d12327);
    const MF_MT_MINIMUM_DISPLAY_APERTURE: Guid =
        Guid::from_u128(0xd7388766_18fe_48c6_a177_ee894867c8c4);
    const MF_SA_D3D11_AWARE: Guid = Guid::from_u128(0x206b4fc8_fcf9_4c51_afe3_9764369e33a0);
    const CODECAPI_AV_LOW_LATENCY_MODE: Guid =
        Guid::from_u128(0x9c27891a_ed7a_40e1_88e8_b22727a024ee);

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MftOutputStreamInfo {
        dw_flags: u32,
        cb_size: u32,
        cb_alignment: u32,
    }

    #[repr(C)]
    struct MftOutputDataBuffer {
        dw_stream_id: u32,
        p_sample: *mut c_void,
        dw_status: u32,
        p_events: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MfOffset {
        fract: u16,
        value: i16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct WinSize {
        cx: i32,
        cy: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MfVideoArea {
        offset_x: MfOffset,
        offset_y: MfOffset,
        area: WinSize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMFAttributesVtbl {
        base: IUnknownVtbl,
        _get_item: usize,
        _get_item_type: usize,
        _compare_item: usize,
        _compare: usize,
        get_uint32: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> HResult,
        get_uint64: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u64) -> HResult,
        _get_double: usize,
        get_guid: unsafe extern "system" fn(*mut c_void, *const Guid, *mut Guid) -> HResult,
        _get_string_length: usize,
        _get_string: usize,
        _get_allocated_string: usize,
        _get_blob_size: usize,
        get_blob: unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            *mut u8,
            u32,
            *mut u32,
        ) -> HResult,
        _get_allocated_blob: usize,
        _get_unknown: usize,
        _set_item: usize,
        _delete_item: usize,
        _delete_all_items: usize,
        set_uint32: unsafe extern "system" fn(*mut c_void, *const Guid, u32) -> HResult,
        set_uint64: unsafe extern "system" fn(*mut c_void, *const Guid, u64) -> HResult,
        _set_double: usize,
        set_guid: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid) -> HResult,
        _set_string: usize,
        _set_blob: usize,
        _set_unknown: usize,
        _lock_store: usize,
        _unlock_store: usize,
        _get_count: usize,
        _get_item_by_index: usize,
        _copy_all_items: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMFTransformVtbl {
        base: IUnknownVtbl,
        _get_stream_limits: usize,
        _get_stream_count: usize,
        _get_stream_ids: usize,
        _get_input_stream_info: usize,
        get_output_stream_info:
            unsafe extern "system" fn(*mut c_void, u32, *mut MftOutputStreamInfo) -> HResult,
        get_attributes: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
        _get_input_stream_attributes: usize,
        _get_output_stream_attributes: usize,
        _delete_input_stream: usize,
        _add_input_streams: usize,
        _get_input_available_type: usize,
        get_output_available_type:
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> HResult,
        set_input_type: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> HResult,
        set_output_type: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> HResult,
        _get_input_current_type: usize,
        _get_output_current_type: usize,
        _get_input_status: usize,
        _get_output_status: usize,
        _set_output_bounds: usize,
        _process_event: usize,
        process_message: unsafe extern "system" fn(*mut c_void, i32, usize) -> HResult,
        process_input: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> HResult,
        process_output: unsafe extern "system" fn(
            *mut c_void,
            u32,
            u32,
            *mut MftOutputDataBuffer,
            *mut u32,
        ) -> HResult,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMFSampleVtbl {
        base: IMFAttributesVtbl,
        _get_sample_flags: usize,
        _set_sample_flags: usize,
        get_sample_time: unsafe extern "system" fn(*mut c_void, *mut i64) -> HResult,
        set_sample_time: unsafe extern "system" fn(*mut c_void, i64) -> HResult,
        _get_sample_duration: usize,
        _set_sample_duration: usize,
        get_buffer_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
        get_buffer_by_index:
            unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult,
        convert_to_contiguous_buffer:
            unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
        add_buffer: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HResult,
        _remove_buffer_by_index: usize,
        _remove_all_buffers: usize,
        _get_total_length: usize,
        _copy_to_buffer: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMFMediaBufferVtbl {
        base: IUnknownVtbl,
        lock: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> HResult,
        unlock: unsafe extern "system" fn(*mut c_void) -> HResult,
        get_current_length: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
        set_current_length: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
        _get_max_length: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMF2DBufferVtbl {
        base: IUnknownVtbl,
        lock_2d: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut i32) -> HResult,
        unlock_2d: unsafe extern "system" fn(*mut c_void) -> HResult,
        _get_scanline0_and_pitch: usize,
        _is_contiguous_format: usize,
        get_contiguous_length: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
        contiguous_copy_to: unsafe extern "system" fn(*mut c_void, *mut u8, u32) -> HResult,
        _contiguous_copy_from: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMF2DBuffer2Vtbl {
        base: IMF2DBufferVtbl,
        lock_2d_size: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *mut *mut u8,
            *mut i32,
            *mut *mut u8,
            *mut u32,
        ) -> HResult,
        _copy_2d_to: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMFDXGIDeviceManagerVtbl {
        base: IUnknownVtbl,
        _close_device_handle: usize,
        _get_video_service: usize,
        _lock_device: usize,
        _open_device_handle: usize,
        reset_device: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) -> HResult,
        _test_device: usize,
        _unlock_device: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MftRegisterTypeInfo {
        guid_major_type: Guid,
        guid_subtype: Guid,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct DxgiSampleDesc {
        count: u32,
        quality: u32,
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
    struct D3d11QueryDesc {
        query: u32,
        misc_flags: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMFDXGIBufferVtbl {
        base: IUnknownVtbl,
        get_resource:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
        get_subresource_index: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
        _get_unknown: usize,
        _set_unknown: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IMFActivateVtbl {
        base: IMFAttributesVtbl,
        activate_object:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
        shutdown_object: unsafe extern "system" fn(*mut c_void) -> HResult,
        _detach_object: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct ID3D11MultithreadVtbl {
        base: IUnknownVtbl,
        _enter: usize,
        _leave: usize,
        set_multithread_protected: unsafe extern "system" fn(*mut c_void, Bool32) -> Bool32,
        _get_multithread_protected: usize,
    }

    type FnCoInitializeEx = unsafe extern "system" fn(*mut c_void, u32) -> HResult;
    type FnCoUninitialize = unsafe extern "system" fn();
    type FnCoTaskMemFree = unsafe extern "system" fn(*mut c_void);
    type FnCoCreateInstance = unsafe extern "system" fn(
        *const Guid,
        *mut c_void,
        u32,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult;
    type FnMfStartup = unsafe extern "system" fn(u32, u32) -> HResult;
    type FnMfShutdown = unsafe extern "system" fn() -> HResult;
    type FnMfCreateMediaType = unsafe extern "system" fn(*mut *mut c_void) -> HResult;
    type FnMfCreateMemoryBuffer = unsafe extern "system" fn(u32, *mut *mut c_void) -> HResult;
    type FnMfCreateSample = unsafe extern "system" fn(*mut *mut c_void) -> HResult;
    type FnMfCreateDxgiDeviceManager =
        unsafe extern "system" fn(*mut u32, *mut *mut c_void) -> HResult;
    type FnMftEnumEx = unsafe extern "system" fn(
        Guid,
        u32,
        *const MftRegisterTypeInfo,
        *const MftRegisterTypeInfo,
        *mut *mut *mut c_void,
        *mut u32,
    ) -> HResult;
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

    // Exact verified ID3D11Device & ID3D11DeviceContext vtable slot call helpers.
    const ID3D11_DEVICE_SLOT_CREATE_TEXTURE2D: usize = 5;
    const ID3D11_DEVICE_SLOT_CREATE_QUERY: usize = 24;
    const ID3D11_DEVICE_SLOT_GET_IMMEDIATE_CONTEXT: usize = 40;
    const ID3D11_CTX_SLOT_END: usize = 28;
    const ID3D11_CTX_SLOT_GET_DATA: usize = 29;
    const ID3D11_CTX_SLOT_COPY_SUBRESOURCE_REGION: usize = 46;
    const ID3D11_CTX_SLOT_FLUSH: usize = 111;

    unsafe fn d3d11_create_texture2d(
        device: *mut c_void,
        desc: &D3d11Texture2DDesc,
    ) -> Result<D3d11TextureRef, DecodeError> {
        type FnCreateTex = unsafe extern "system" fn(
            *mut c_void,
            *const D3d11Texture2DDesc,
            *const c_void,
            *mut *mut c_void,
        ) -> HResult;
        let vtbl = unsafe { *(device as *const *const usize) };
        let f: FnCreateTex =
            unsafe { std::mem::transmute(*vtbl.add(ID3D11_DEVICE_SLOT_CREATE_TEXTURE2D)) };
        let mut raw: *mut c_void = ptr::null_mut();
        let hr = unsafe { f(device, desc, ptr::null(), &mut raw) };
        unsafe { D3d11TextureRef::from_owned_raw(raw) }
            .filter(|_| hr >= 0)
            .ok_or_else(|| {
                DecodeError::HardwareFailure(format!(
                    "ID3D11Device::CreateTexture2D failed: HRESULT 0x{:08x}",
                    hr as u32
                ))
            })
    }

    unsafe fn d3d11_create_event_query(device: *mut c_void) -> Result<D3d11QueryRef, DecodeError> {
        type FnCreateQuery = unsafe extern "system" fn(
            *mut c_void,
            *const D3d11QueryDesc,
            *mut *mut c_void,
        ) -> HResult;
        let vtbl = unsafe { *(device as *const *const usize) };
        let f: FnCreateQuery =
            unsafe { std::mem::transmute(*vtbl.add(ID3D11_DEVICE_SLOT_CREATE_QUERY)) };
        let desc = D3d11QueryDesc {
            query: D3D11_QUERY_EVENT,
            misc_flags: 0,
        };
        let mut raw: *mut c_void = ptr::null_mut();
        let hr = unsafe { f(device, &desc, &mut raw) };
        unsafe { D3d11QueryRef::from_owned_raw(raw) }
            .filter(|_| hr >= 0)
            .ok_or_else(|| {
                DecodeError::HardwareFailure(format!(
                    "ID3D11Device::CreateQuery(EVENT) failed: HRESULT 0x{:08x}",
                    hr as u32
                ))
            })
    }

    unsafe fn d3d11_get_immediate_context(device: *mut c_void) -> Result<ComPtr, DecodeError> {
        type FnGetCtx = unsafe extern "system" fn(*mut c_void, *mut *mut c_void);
        let vtbl = unsafe { *(device as *const *const usize) };
        let f: FnGetCtx =
            unsafe { std::mem::transmute(*vtbl.add(ID3D11_DEVICE_SLOT_GET_IMMEDIATE_CONTEXT)) };
        let mut raw: *mut c_void = ptr::null_mut();
        unsafe { f(device, &mut raw) };
        unsafe { ComPtr::from_raw(raw) }.ok_or_else(|| {
            DecodeError::HardwareFailure("ID3D11Device::GetImmediateContext returned null".into())
        })
    }

    unsafe fn d3d11_ctx_copy_subresource_region(
        ctx: *mut c_void,
        dst_res: *mut c_void,
        dst_sub: u32,
        src_res: *mut c_void,
        src_sub: u32,
    ) {
        type FnCopySub = unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            u32,
            u32,
            u32,
            u32,
            *mut c_void,
            u32,
            *const c_void,
        );
        let vtbl = unsafe { *(ctx as *const *const usize) };
        let f: FnCopySub =
            unsafe { std::mem::transmute(*vtbl.add(ID3D11_CTX_SLOT_COPY_SUBRESOURCE_REGION)) };
        unsafe { f(ctx, dst_res, dst_sub, 0, 0, 0, src_res, src_sub, ptr::null()) };
    }

    unsafe fn d3d11_ctx_end_query(ctx: *mut c_void, query: *mut c_void) {
        type FnEnd = unsafe extern "system" fn(*mut c_void, *mut c_void);
        let vtbl = unsafe { *(ctx as *const *const usize) };
        let f: FnEnd = unsafe { std::mem::transmute(*vtbl.add(ID3D11_CTX_SLOT_END)) };
        unsafe { f(ctx, query) };
    }

    unsafe fn d3d11_ctx_poll_event_query(ctx: *mut c_void, query: *mut c_void) -> bool {
        type FnGetData =
            unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, u32, u32) -> HResult;
        let vtbl = unsafe { *(ctx as *const *const usize) };
        let f: FnGetData = unsafe { std::mem::transmute(*vtbl.add(ID3D11_CTX_SLOT_GET_DATA)) };
        let mut done: Bool32 = 0;
        let hr = unsafe {
            f(
                ctx,
                query,
                (&raw mut done) as *mut c_void,
                std::mem::size_of::<Bool32>() as u32,
                D3D11_ASYNC_GETDATA_DONOTFLUSH,
            )
        };
        hr == S_OK && done != 0
    }

    unsafe fn d3d11_ctx_flush(ctx: *mut c_void) {
        type FnFlush = unsafe extern "system" fn(*mut c_void);
        let vtbl = unsafe { *(ctx as *const *const usize) };
        let f: FnFlush = unsafe { std::mem::transmute(*vtbl.add(ID3D11_CTX_SLOT_FLUSH)) };
        unsafe { f(ctx) };
    }

    struct D3d11PoolSlot {
        texture: D3d11TextureRef,
        copy_done_query: D3d11QueryRef,
        state: Arc<D3d11PoolSlotState>,
    }

    /// 4-slot D3D11 VRAM texture pool (`DXGI_FORMAT_NV12` / `DXGI_FORMAT_P010`,
    /// `D3D11_BIND_SHADER_RESOURCE`, `D3D11_USAGE_DEFAULT`) synchronizing decoder
    /// `CopySubresourceRegion` + `Flush()` and presenter `render_done_query` fences.
    struct D3d11TexturePool {
        spec: Option<(u32, u32, u32)>,
        slots: Vec<D3d11PoolSlot>,
        cursor: usize,
    }

    impl D3d11TexturePool {
        fn new() -> Self {
            Self {
                spec: None,
                slots: Vec::with_capacity(D3D11_TEXTURE_POOL_SLOTS),
                cursor: 0,
            }
        }

        fn ensure_allocated(
            &mut self,
            device: *mut c_void,
            width: u32,
            height: u32,
            dxgi_format: u32,
        ) -> Result<(), DecodeError> {
            let wanted = (width, height, dxgi_format);
            if self.spec == Some(wanted) && self.slots.len() == D3D11_TEXTURE_POOL_SLOTS {
                return Ok(());
            }
            let desc = D3d11Texture2DDesc {
                width,
                height,
                mip_levels: 1,
                array_size: 1,
                format: dxgi_format,
                sample_desc: DxgiSampleDesc {
                    count: 1,
                    quality: 0,
                },
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut fresh = Vec::with_capacity(D3D11_TEXTURE_POOL_SLOTS);
            for _ in 0..D3D11_TEXTURE_POOL_SLOTS {
                let texture = unsafe { d3d11_create_texture2d(device, &desc)? };
                let copy_done_query = unsafe { d3d11_create_event_query(device)? };
                fresh.push(D3d11PoolSlot {
                    texture,
                    copy_done_query,
                    state: Arc::new(D3d11PoolSlotState::new()),
                });
            }
            self.slots = fresh;
            self.spec = Some(wanted);
            self.cursor = 0;
            Ok(())
        }

        /// Acquire a free pool slot whose presenter lease is dropped AND whose optional
        /// GPU `render_done_query` has completed. Caller must hold `copy_lock` while
        /// polling `ctx` and performing `CopySubresourceRegion`.
        fn acquire_slot(
            &mut self,
            ctx: *mut c_void,
            copy_lock: &parking_lot::Mutex<()>,
        ) -> Result<usize, DecodeError> {
            let deadline = Instant::now() + Duration::from_millis(50);
            loop {
                for step in 0..self.slots.len() {
                    let idx = (self.cursor + step) % self.slots.len();
                    let slot = &self.slots[idx];
                    if slot.state.in_use.load(Ordering::Acquire) {
                        continue;
                    }
                    let maybe_render_q = slot.state.render_done_query.lock().clone();
                    if let Some(rq) = maybe_render_q {
                        let ready = {
                            let _g = copy_lock.lock();
                            unsafe { d3d11_ctx_poll_event_query(ctx, rq.raw_ptr()) }
                        };
                        if !ready {
                            continue;
                        }
                        *slot.state.render_done_query.lock() = None;
                    }
                    slot.state.in_use.store(true, Ordering::Release);
                    self.cursor = (idx + 1) % self.slots.len();
                    return Ok(idx);
                }
                if Instant::now() >= deadline {
                    return Err(DecodeError::HardwareFailure(
                        "D3d11TexturePool exhausted (all 4 VRAM slots held by presenter)".into(),
                    ));
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    struct MftActivateListGuard {
        ptr: *mut *mut c_void,
        count: u32,
        co_task_mem_free: FnCoTaskMemFree,
    }

    impl Drop for MftActivateListGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    for i in 0..self.count as usize {
                        let item = *self.ptr.add(i);
                        if !item.is_null() {
                            let vtbl = *(item as *const *const IUnknownVtbl);
                            ((*vtbl).release)(item);
                        }
                    }
                    (self.co_task_mem_free)(self.ptr as *mut c_void);
                }
                self.ptr = ptr::null_mut();
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MfCodecKind {
        H264,
        Hevc,
    }

    #[derive(Clone)]
    struct SharedWinD3d11 {
        device: D3d11DeviceRef,
        copy_lock: Arc<parking_lot::Mutex<()>>,
        device_gen: u64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const c_char) -> HModule;
        fn GetProcAddress(h_module: HModule, lp_proc_name: *const c_char) -> *const c_void;
        fn FreeLibrary(h_lib_module: HModule) -> Bool32;
    }

    /// RAII DLL handle (`FreeLibrary` on drop).
    struct DllGuard(HModule);

    impl DllGuard {
        fn load(name: &CStr) -> Result<Self, DecodeError> {
            let h = unsafe { LoadLibraryA(name.as_ptr()) };
            if h.is_null() {
                return Err(DecodeError::HardwareFailure(format!(
                    "LoadLibraryA({}) failed",
                    name.to_string_lossy()
                )));
            }
            Ok(Self(h))
        }

        fn sym_raw(&self, sym: &CStr) -> Result<*const c_void, DecodeError> {
            let p = unsafe { GetProcAddress(self.0, sym.as_ptr()) };
            if p.is_null() {
                return Err(DecodeError::HardwareFailure(format!(
                    "GetProcAddress({}) failed",
                    sym.to_string_lossy()
                )));
            }
            Ok(p)
        }
    }

    impl Drop for DllGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    /// RAII COM interface pointer (`IUnknown::Release` on drop).
    struct ComPtr(*mut c_void);

    impl ComPtr {
        unsafe fn from_raw(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        fn as_ptr(&self) -> *mut c_void {
            self.0
        }

        unsafe fn query_interface(&self, iid: &Guid) -> Result<Self, HResult> {
            let mut out: *mut c_void = ptr::null_mut();
            let vtbl = unsafe { *(self.0 as *const *const IUnknownVtbl) };
            let hr = unsafe { ((*vtbl).query_interface)(self.0, iid, &mut out) };
            if hr < 0 || out.is_null() {
                Err(hr)
            } else {
                Ok(Self(out))
            }
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const IUnknownVtbl);
                    ((*vtbl).release)(self.0);
                }
            }
        }
    }

    /// RAII guard for balanced `CoInitializeEx` / `CoUninitialize` on the owning thread.
    struct ComInitGuard {
        active: bool,
        uninit: FnCoUninitialize,
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.active {
                unsafe { (self.uninit)() };
            }
        }
    }

    /// RAII guard for balanced `MFStartup` / `MFShutdown` on the owning thread.
    struct MfStartupGuard {
        shutdown: FnMfShutdown,
    }

    impl Drop for MfStartupGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = (self.shutdown)();
            }
        }
    }

    struct Mf2DBufferLockGuard<'a>(&'a ComPtr);

    impl Drop for Mf2DBufferLockGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                let vtbl = *(self.0.as_ptr() as *const *const IMF2DBufferVtbl);
                let _ = ((*vtbl).unlock_2d)(self.0.as_ptr());
            }
        }
    }

    struct MfBufferLockGuard<'a>(&'a ComPtr);

    impl Drop for MfBufferLockGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                let vtbl = *(self.0.as_ptr() as *const *const IMFMediaBufferVtbl);
                let _ = ((*vtbl).unlock)(self.0.as_ptr());
            }
        }
    }

    /// Worker-thread-owned Media Foundation + D3D11/DXVA decoder state (H.264 & HEVC,
    /// supporting both zero-copy `VramHw` 4-slot `D3d11TexturePool` and `RamHw` fallback).
    ///
    /// Field declaration order enforces strict reverse-dependency teardown:
    /// `tex_pool` -> `mft` -> `dxgi_mgr` -> `d3d11_ctx`/`d3d11_dev` -> `MFShutdown` ->
    /// `CoUninitialize` -> `FreeLibrary`.
    struct MfWorkerState {
        tex_pool: D3d11TexturePool,
        mft: ComPtr,
        _dxgi_mgr: ComPtr,
        d3d11_ctx: Option<ComPtr>,
        _owned_d3d11_dev: Option<ComPtr>,
        shared_d3d11: Option<SharedWinD3d11>,
        _mf_guard: MfStartupGuard,
        _com_guard: ComInitGuard,
        _d3d11_dll: DllGuard,
        _mfplat_dll: DllGuard,
        _ole32_dll: DllGuard,

        codec: MfCodecKind,
        mf_create_memory_buffer: FnMfCreateMemoryBuffer,
        mf_create_sample: FnMfCreateSample,

        out_stream_info: MftOutputStreamInfo,
        output_dxgi_format: u32,
        output_is_p010: bool,
        prefer_p010: bool,
        coded_w: u32,
        coded_h: u32,
        crop_x: u32,
        crop_y: u32,
        display_w: u32,
        display_h: u32,
        default_stride: u32,
        mf_color_space: ColorSpace,
        mf_color_range: ColorRange,
        vui_color: Option<BitstreamColorMeta>,
        hevc_param_sets: HevcParamSetTracker,
        last_accepted_pts_us: u64,
        contiguous_scratch: Vec<u8>,
    }

    impl MfWorkerState {
        fn activate_hevc_hw_mft(
            mfplat_dll: &DllGuard,
            ole32_dll: &DllGuard,
        ) -> Result<ComPtr, DecodeError> {
            let mft_enum_ex: FnMftEnumEx =
                unsafe { std::mem::transmute(mfplat_dll.sym_raw(c"MFTEnumEx")?) };
            let co_task_mem_free: FnCoTaskMemFree =
                unsafe { std::mem::transmute(ole32_dll.sym_raw(c"CoTaskMemFree")?) };

            let in_type = MftRegisterTypeInfo {
                guid_major_type: MF_MEDIA_TYPE_VIDEO,
                guid_subtype: MF_VIDEO_FORMAT_HEVC,
            };
            let mut activates: *mut *mut c_void = ptr::null_mut();
            let mut count: u32 = 0;
            let hr = unsafe {
                mft_enum_ex(
                    MFT_CATEGORY_VIDEO_DECODER,
                    MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                    &in_type,
                    ptr::null(),
                    &mut activates,
                    &mut count,
                )
            };
            let _guard = MftActivateListGuard {
                ptr: activates,
                count,
                co_task_mem_free,
            };
            if hr < 0 || activates.is_null() || count == 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "MFTEnumEx found no hardware HEVC video decoder MFT (HRESULT 0x{:08x}, count={count})",
                    hr as u32
                )));
            }

            for i in 0..count as usize {
                let act = unsafe { *activates.add(i) };
                if act.is_null() {
                    continue;
                }
                let mut mft_raw: *mut c_void = ptr::null_mut();
                let avtbl = unsafe { *(act as *const *const IMFActivateVtbl) };
                let hr_act =
                    unsafe { ((*avtbl).activate_object)(act, &IID_IMF_TRANSFORM, &mut mft_raw) };
                if hr_act >= 0
                    && let Some(mft) = unsafe { ComPtr::from_raw(mft_raw) }
                {
                    return Ok(mft);
                }
            }

            Err(DecodeError::HardwareFailure(
                "MFTEnumEx returned hardware HEVC MFTs, but ActivateObject failed for all".into(),
            ))
        }

        fn open(
            codec: MfCodecKind,
            shared_d3d11: Option<SharedWinD3d11>,
        ) -> Result<Self, DecodeError> {
            let ole32_dll = DllGuard::load(c"ole32.dll")?;
            let mfplat_dll = DllGuard::load(c"mfplat.dll")?;
            let d3d11_dll = DllGuard::load(c"d3d11.dll")?;

            let co_init: FnCoInitializeEx =
                unsafe { std::mem::transmute(ole32_dll.sym_raw(c"CoInitializeEx")?) };
            let co_uninit: FnCoUninitialize =
                unsafe { std::mem::transmute(ole32_dll.sym_raw(c"CoUninitialize")?) };
            let co_create: FnCoCreateInstance =
                unsafe { std::mem::transmute(ole32_dll.sym_raw(c"CoCreateInstance")?) };

            let mf_startup: FnMfStartup =
                unsafe { std::mem::transmute(mfplat_dll.sym_raw(c"MFStartup")?) };
            let mf_shutdown: FnMfShutdown =
                unsafe { std::mem::transmute(mfplat_dll.sym_raw(c"MFShutdown")?) };
            let mf_create_media_type: FnMfCreateMediaType =
                unsafe { std::mem::transmute(mfplat_dll.sym_raw(c"MFCreateMediaType")?) };
            let mf_create_memory_buffer: FnMfCreateMemoryBuffer =
                unsafe { std::mem::transmute(mfplat_dll.sym_raw(c"MFCreateMemoryBuffer")?) };
            let mf_create_sample: FnMfCreateSample =
                unsafe { std::mem::transmute(mfplat_dll.sym_raw(c"MFCreateSample")?) };
            let mf_create_dxgi_mgr: FnMfCreateDxgiDeviceManager =
                unsafe { std::mem::transmute(mfplat_dll.sym_raw(c"MFCreateDXGIDeviceManager")?) };

            let d3d11_create_device: FnD3D11CreateDevice =
                unsafe { std::mem::transmute(d3d11_dll.sym_raw(c"D3D11CreateDevice")?) };

            let hr_co = unsafe { co_init(ptr::null_mut(), COINIT_MULTITHREADED) };
            let com_guard = if hr_co == S_OK || hr_co == S_FALSE {
                ComInitGuard {
                    active: true,
                    uninit: co_uninit,
                }
            } else if hr_co == RPC_E_CHANGED_MODE {
                ComInitGuard {
                    active: false,
                    uninit: co_uninit,
                }
            } else {
                return Err(DecodeError::HardwareFailure(format!(
                    "CoInitializeEx failed: HRESULT 0x{:08x}",
                    hr_co as u32
                )));
            };

            let hr_mf = unsafe { mf_startup(MF_VERSION, MFSTARTUP_FULL) };
            if hr_mf < 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "MFStartup failed: HRESULT 0x{:08x}",
                    hr_mf as u32
                )));
            }
            let mf_guard = MfStartupGuard {
                shutdown: mf_shutdown,
            };

            // Bind either the presenter's shared `ID3D11Device` (`VramHw`) or an isolated
            // D3D11 video device (`RamHw`).
            let (active_dev_ptr, owned_d3d11_dev, d3d11_ctx) = if let Some(ref shared) = shared_d3d11
            {
                let dev_ptr = shared.device.raw_ptr();
                let ctx = unsafe { d3d11_get_immediate_context(dev_ptr)? };
                (dev_ptr, None, Some(ctx))
            } else {
                let feature_levels = [
                    D3D_FEATURE_LEVEL_11_1,
                    D3D_FEATURE_LEVEL_11_0,
                    D3D_FEATURE_LEVEL_10_1,
                    D3D_FEATURE_LEVEL_10_0,
                ];
                let mut dev_raw: *mut c_void = ptr::null_mut();
                let mut ctx_raw: *mut c_void = ptr::null_mut();
                let mut actual_level: i32 = 0;
                let hr_d3d = unsafe {
                    d3d11_create_device(
                        ptr::null_mut(),
                        D3D_DRIVER_TYPE_HARDWARE,
                        ptr::null_mut(),
                        D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        feature_levels.as_ptr(),
                        feature_levels.len() as u32,
                        D3D11_SDK_VERSION,
                        &mut dev_raw,
                        &mut actual_level,
                        &mut ctx_raw,
                    )
                };
                let d3d11_dev_opt = unsafe { ComPtr::from_raw(dev_raw) };
                let d3d11_ctx = unsafe { ComPtr::from_raw(ctx_raw) };
                if hr_d3d < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "D3D11CreateDevice(HARDWARE|VIDEO_SUPPORT) failed: HRESULT 0x{:08x}",
                        hr_d3d as u32
                    )));
                }
                let Some(d3d11_dev) = d3d11_dev_opt else {
                    return Err(DecodeError::HardwareFailure(
                        "D3D11CreateDevice(HARDWARE|VIDEO_SUPPORT) returned null device".into(),
                    ));
                };
                let dev_ptr = d3d11_dev.as_ptr();
                (dev_ptr, Some(d3d11_dev), d3d11_ctx)
            };

            // Ensure `ID3D11Multithread` protection is enabled on the active device.
            {
                let mut mt_raw: *mut c_void = ptr::null_mut();
                let vtbl = unsafe { *(active_dev_ptr as *const *const IUnknownVtbl) };
                let hr_mt = unsafe {
                    ((*vtbl).query_interface)(active_dev_ptr, &IID_ID3D11_MULTITHREAD, &mut mt_raw)
                };
                if hr_mt >= 0
                    && let Some(mt) = unsafe { ComPtr::from_raw(mt_raw) }
                {
                    unsafe {
                        let mt_vtbl = *(mt.as_ptr() as *const *const ID3D11MultithreadVtbl);
                        let _ = ((*mt_vtbl).set_multithread_protected)(mt.as_ptr(), 1);
                    }
                }
            }

            let mut reset_token: u32 = 0;
            let mut mgr_raw: *mut c_void = ptr::null_mut();
            let hr_mgr = unsafe { mf_create_dxgi_mgr(&mut reset_token, &mut mgr_raw) };
            let dxgi_mgr = unsafe { ComPtr::from_raw(mgr_raw) }
                .filter(|_| hr_mgr >= 0)
                .ok_or_else(|| {
                    DecodeError::HardwareFailure(format!(
                        "MFCreateDXGIDeviceManager failed: HRESULT 0x{:08x}",
                        hr_mgr as u32
                    ))
                })?;

            let hr_reset = unsafe {
                let mvtbl = *(dxgi_mgr.as_ptr() as *const *const IMFDXGIDeviceManagerVtbl);
                ((*mvtbl).reset_device)(dxgi_mgr.as_ptr(), active_dev_ptr, reset_token)
            };
            if hr_reset < 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "IMFDXGIDeviceManager::ResetDevice failed: HRESULT 0x{:08x}",
                    hr_reset as u32
                )));
            }

            let mft = match codec {
                MfCodecKind::H264 => {
                    let mut mft_raw: *mut c_void = ptr::null_mut();
                    let hr_mft = unsafe {
                        co_create(
                            &CLSID_CMSH264_DECODER_MFT,
                            ptr::null_mut(),
                            CLSCTX_INPROC_SERVER,
                            &IID_IMF_TRANSFORM,
                            &mut mft_raw,
                        )
                    };
                    unsafe { ComPtr::from_raw(mft_raw) }
                        .filter(|_| hr_mft >= 0)
                        .ok_or_else(|| {
                            DecodeError::HardwareFailure(format!(
                                "CoCreateInstance(CMSH264DecoderMFT) failed: HRESULT 0x{:08x}",
                                hr_mft as u32
                            ))
                        })?
                }
                MfCodecKind::Hevc => Self::activate_hevc_hw_mft(&mfplat_dll, &ole32_dll)?,
            };

            {
                let mut attrs_raw: *mut c_void = ptr::null_mut();
                let hr_attrs = unsafe {
                    let vtbl = *(mft.as_ptr() as *const *const IMFTransformVtbl);
                    ((*vtbl).get_attributes)(mft.as_ptr(), &mut attrs_raw)
                };
                let mut d3d11_aware: u32 = 0;
                if hr_attrs >= 0
                    && let Some(attrs) = unsafe { ComPtr::from_raw(attrs_raw) }
                {
                    unsafe {
                        let avtbl = *(attrs.as_ptr() as *const *const IMFAttributesVtbl);
                        let _ = ((*avtbl).set_uint32)(
                            attrs.as_ptr(),
                            &CODECAPI_AV_LOW_LATENCY_MODE,
                            1,
                        );
                        let _ = ((*avtbl).get_uint32)(
                            attrs.as_ptr(),
                            &MF_SA_D3D11_AWARE,
                            &mut d3d11_aware,
                        );
                    }
                }
                if d3d11_aware == 0 {
                    return Err(DecodeError::HardwareFailure(
                        "MF video decoder MFT does not advertise MF_SA_D3D11_AWARE".into(),
                    ));
                }
            }

            let hr_bind = unsafe {
                let tvtbl = *(mft.as_ptr() as *const *const IMFTransformVtbl);
                ((*tvtbl).process_message)(
                    mft.as_ptr(),
                    MFT_MESSAGE_SET_D3D_MANAGER,
                    dxgi_mgr.as_ptr() as usize,
                )
            };
            if hr_bind < 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "IMFTransform::ProcessMessage(SET_D3D_MANAGER) failed: HRESULT 0x{:08x}",
                    hr_bind as u32
                )));
            }

            {
                let mut in_mt_raw: *mut c_void = ptr::null_mut();
                let hr_in_mt = unsafe { mf_create_media_type(&mut in_mt_raw) };
                let in_mt = unsafe { ComPtr::from_raw(in_mt_raw) }
                    .filter(|_| hr_in_mt >= 0)
                    .ok_or_else(|| {
                        DecodeError::HardwareFailure("MFCreateMediaType(input) failed".into())
                    })?;
                let in_subtype = match codec {
                    MfCodecKind::H264 => &MF_VIDEO_FORMAT_H264,
                    MfCodecKind::Hevc => &MF_VIDEO_FORMAT_HEVC,
                };
                unsafe {
                    let avtbl = *(in_mt.as_ptr() as *const *const IMFAttributesVtbl);
                    let hr1 = ((*avtbl).set_guid)(
                        in_mt.as_ptr(),
                        &MF_MT_MAJOR_TYPE,
                        &MF_MEDIA_TYPE_VIDEO,
                    );
                    let hr2 = ((*avtbl).set_guid)(in_mt.as_ptr(), &MF_MT_SUBTYPE, in_subtype);
                    if hr1 < 0 || hr2 < 0 {
                        return Err(DecodeError::HardwareFailure(
                            "failed to configure input IMFMediaType attributes".into(),
                        ));
                    }
                    let tvtbl = *(mft.as_ptr() as *const *const IMFTransformVtbl);
                    let hr_set = ((*tvtbl).set_input_type)(mft.as_ptr(), 0, in_mt.as_ptr(), 0);
                    if hr_set < 0 {
                        return Err(DecodeError::HardwareFailure(format!(
                            "IMFTransform::SetInputType failed: HRESULT 0x{:08x}",
                            hr_set as u32
                        )));
                    }
                }
            }

            let mut state = Self {
                tex_pool: D3d11TexturePool::new(),
                mft,
                _dxgi_mgr: dxgi_mgr,
                d3d11_ctx,
                _owned_d3d11_dev: owned_d3d11_dev,
                shared_d3d11,
                _mf_guard: mf_guard,
                _com_guard: com_guard,
                _d3d11_dll: d3d11_dll,
                _mfplat_dll: mfplat_dll,
                _ole32_dll: ole32_dll,
                codec,
                mf_create_memory_buffer,
                mf_create_sample,
                out_stream_info: MftOutputStreamInfo::default(),
                output_dxgi_format: DXGI_FORMAT_NV12,
                output_is_p010: false,
                prefer_p010: false,
                coded_w: 0,
                coded_h: 0,
                crop_x: 0,
                crop_y: 0,
                display_w: 0,
                display_h: 0,
                default_stride: 0,
                mf_color_space: ColorSpace::Unspecified,
                mf_color_range: ColorRange::Unspecified,
                vui_color: None,
                hevc_param_sets: HevcParamSetTracker::new(),
                last_accepted_pts_us: 0,
                contiguous_scratch: Vec::new(),
            };

            state.configure_output_type()?;
            unsafe {
                let tvtbl = *(state.mft.as_ptr() as *const *const IMFTransformVtbl);
                let _ = ((*tvtbl).process_message)(
                    state.mft.as_ptr(),
                    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
                    0,
                );
                let _ = ((*tvtbl).process_message)(
                    state.mft.as_ptr(),
                    MFT_MESSAGE_NOTIFY_START_OF_STREAM,
                    0,
                );
            }
            Ok(state)
        }

        fn configure_output_type(&mut self) -> Result<(), DecodeError> {
            let tvtbl = unsafe { *(self.mft.as_ptr() as *const *const IMFTransformVtbl) };
            let preferred_order = if self.prefer_p010 {
                [MF_VIDEO_FORMAT_P010, MF_VIDEO_FORMAT_NV12]
            } else {
                [MF_VIDEO_FORMAT_NV12, MF_VIDEO_FORMAT_P010]
            };

            for wanted_subtype in preferred_order {
                for idx in 0..64u32 {
                    let mut mt_raw: *mut c_void = ptr::null_mut();
                    let hr = unsafe {
                        ((*tvtbl).get_output_available_type)(self.mft.as_ptr(), 0, idx, &mut mt_raw)
                    };
                    if hr == MF_E_NO_MORE_TYPES {
                        break;
                    }
                    if hr < 0 {
                        return Err(DecodeError::HardwareFailure(format!(
                            "GetOutputAvailableType({idx}) failed: HRESULT 0x{:08x}",
                            hr as u32
                        )));
                    }
                    let Some(mt) = (unsafe { ComPtr::from_raw(mt_raw) }) else {
                        continue;
                    };
                    let mut subtype = Guid::from_u128(0);
                    let avtbl = unsafe { *(mt.as_ptr() as *const *const IMFAttributesVtbl) };
                    let hr_sub =
                        unsafe { ((*avtbl).get_guid)(mt.as_ptr(), &MF_MT_SUBTYPE, &mut subtype) };
                    if hr_sub < 0 || subtype != wanted_subtype {
                        continue;
                    }

                    let hr_set =
                        unsafe { ((*tvtbl).set_output_type)(self.mft.as_ptr(), 0, mt.as_ptr(), 0) };
                    if hr_set < 0 {
                        continue;
                    }

                    self.output_is_p010 = subtype == MF_VIDEO_FORMAT_P010;
                    self.output_dxgi_format = if self.output_is_p010 {
                        DXGI_FORMAT_P010
                    } else {
                        DXGI_FORMAT_NV12
                    };

                    let mut frame_size: u64 = 0;
                    if unsafe {
                        ((*avtbl).get_uint64)(mt.as_ptr(), &MF_MT_FRAME_SIZE, &mut frame_size)
                    } >= 0
                    {
                        self.coded_w = (frame_size >> 32) as u32;
                        self.coded_h = (frame_size & 0xFFFF_FFFF) as u32;
                    }
                    self.crop_x = 0;
                    self.crop_y = 0;
                    self.display_w = self.coded_w;
                    self.display_h = self.coded_h;

                    let mut area = MfVideoArea::default();
                    let mut blob_read: u32 = 0;
                    let area_bytes = std::mem::size_of::<MfVideoArea>() as u32;
                    if unsafe {
                        ((*avtbl).get_blob)(
                            mt.as_ptr(),
                            &MF_MT_MINIMUM_DISPLAY_APERTURE,
                            (&raw mut area) as *mut u8,
                            area_bytes,
                            &mut blob_read,
                        )
                    } >= 0
                        && blob_read == area_bytes
                        && area.area.cx > 0
                        && area.area.cy > 0
                        && area.offset_x.value >= 0
                        && area.offset_y.value >= 0
                    {
                        let ox = area.offset_x.value as u32;
                        let oy = area.offset_y.value as u32;
                        let dw = area.area.cx as u32;
                        let dh = area.area.cy as u32;
                        if ox.saturating_add(dw) <= self.coded_w
                            && oy.saturating_add(dh) <= self.coded_h
                        {
                            self.crop_x = ox;
                            self.crop_y = oy;
                            self.display_w = dw;
                            self.display_h = dh;
                        }
                    }

                    let min_row_bytes = if self.output_is_p010 {
                        self.coded_w.saturating_mul(2)
                    } else {
                        self.coded_w
                    };
                    let mut raw_stride: u32 = 0;
                    if unsafe {
                        ((*avtbl).get_uint32)(mt.as_ptr(), &MF_MT_DEFAULT_STRIDE, &mut raw_stride)
                    } >= 0
                    {
                        let signed = raw_stride as i32;
                        self.default_stride = signed.unsigned_abs().max(min_row_bytes);
                    } else {
                        self.default_stride = min_row_bytes;
                    }

                    let mut nominal_range: u32 = 0;
                    self.mf_color_range = if unsafe {
                        ((*avtbl).get_uint32)(
                            mt.as_ptr(),
                            &MF_MT_VIDEO_NOMINAL_RANGE,
                            &mut nominal_range,
                        )
                    } >= 0
                    {
                        match nominal_range {
                            MF_NOMINAL_RANGE_0_255 => ColorRange::Full,
                            MF_NOMINAL_RANGE_16_235 => ColorRange::Limited,
                            _ => ColorRange::Unspecified,
                        }
                    } else {
                        ColorRange::Unspecified
                    };

                    let mut matrix: u32 = 0;
                    self.mf_color_space = if unsafe {
                        ((*avtbl).get_uint32)(mt.as_ptr(), &MF_MT_YUV_MATRIX, &mut matrix)
                    } >= 0
                    {
                        match matrix {
                            MF_VIDEO_TRANSFER_MATRIX_BT709 => ColorSpace::Bt709,
                            MF_VIDEO_TRANSFER_MATRIX_BT601 => ColorSpace::Bt601,
                            MF_VIDEO_TRANSFER_MATRIX_BT2020_10 => ColorSpace::Bt2020,
                            _ => ColorSpace::Unspecified,
                        }
                    } else {
                        ColorSpace::Unspecified
                    };

                    let mut info = MftOutputStreamInfo::default();
                    let hr_info = unsafe {
                        ((*tvtbl).get_output_stream_info)(self.mft.as_ptr(), 0, &mut info)
                    };
                    if hr_info < 0 {
                        return Err(DecodeError::HardwareFailure(format!(
                            "GetOutputStreamInfo failed: HRESULT 0x{:08x}",
                            hr_info as u32
                        )));
                    }
                    self.out_stream_info = info;
                    return Ok(());
                }
            }

            Err(DecodeError::HardwareFailure(
                "MF decoder MFT did not expose NV12 or P010 output type".into(),
            ))
        }

        fn create_input_sample(&self, packet: &[u8], pts_us: u64) -> Result<ComPtr, DecodeError> {
            let len = u32::try_from(packet.len()).map_err(|_| {
                DecodeError::RecoverableStreamError("packet exceeds Media Foundation u32 limit".into())
            })?;
            let mut buf_raw: *mut c_void = ptr::null_mut();
            let hr_buf = unsafe { (self.mf_create_memory_buffer)(len, &mut buf_raw) };
            let buf = unsafe { ComPtr::from_raw(buf_raw) }
                .filter(|_| hr_buf >= 0)
                .ok_or_else(|| {
                    DecodeError::HardwareFailure(format!(
                        "MFCreateMemoryBuffer({len}) failed: HRESULT 0x{:08x}",
                        hr_buf as u32
                    ))
                })?;

            {
                let mut dst_ptr: *mut u8 = ptr::null_mut();
                let mut max_len: u32 = 0;
                let mut cur_len: u32 = 0;
                let bvtbl = unsafe { *(buf.as_ptr() as *const *const IMFMediaBufferVtbl) };
                let hr_lock = unsafe {
                    ((*bvtbl).lock)(buf.as_ptr(), &mut dst_ptr, &mut max_len, &mut cur_len)
                };
                if hr_lock < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "IMFMediaBuffer::Lock failed: HRESULT 0x{:08x}",
                        hr_lock as u32
                    )));
                }
                let _lock = MfBufferLockGuard(&buf);
                if dst_ptr.is_null() || max_len < len {
                    return Err(DecodeError::HardwareFailure(format!(
                        "IMFMediaBuffer::Lock returned invalid range (null={}, max_len={max_len}, needed={len})",
                        dst_ptr.is_null()
                    )));
                }
                unsafe {
                    ptr::copy_nonoverlapping(packet.as_ptr(), dst_ptr, packet.len());
                }
            }
            unsafe {
                let bvtbl = *(buf.as_ptr() as *const *const IMFMediaBufferVtbl);
                let hr_len = ((*bvtbl).set_current_length)(buf.as_ptr(), len);
                if hr_len < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "IMFMediaBuffer::SetCurrentLength failed: HRESULT 0x{:08x}",
                        hr_len as u32
                    )));
                }
            }

            let mut sample_raw: *mut c_void = ptr::null_mut();
            let hr_s = unsafe { (self.mf_create_sample)(&mut sample_raw) };
            let sample = unsafe { ComPtr::from_raw(sample_raw) }
                .filter(|_| hr_s >= 0)
                .ok_or_else(|| {
                    DecodeError::HardwareFailure(format!(
                        "MFCreateSample failed: HRESULT 0x{:08x}",
                        hr_s as u32
                    ))
                })?;

            unsafe {
                let svtbl = *(sample.as_ptr() as *const *const IMFSampleVtbl);
                let hr_add = ((*svtbl).add_buffer)(sample.as_ptr(), buf.as_ptr());
                if hr_add < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "IMFSample::AddBuffer failed: HRESULT 0x{:08x}",
                        hr_add as u32
                    )));
                }
                let pts_100ns = i64::try_from(pts_us.saturating_mul(10)).unwrap_or(i64::MAX);
                let _ = ((*svtbl).set_sample_time)(sample.as_ptr(), pts_100ns);
            }
            Ok(sample)
        }

        fn allocate_output_sample(&self) -> Result<ComPtr, DecodeError> {
            let cb_size = self.out_stream_info.cb_size.max(
                self.coded_w
                    .saturating_mul(self.coded_h)
                    .saturating_mul(3)
                    / 2,
            );
            let mut buf_raw: *mut c_void = ptr::null_mut();
            let hr_buf = unsafe { (self.mf_create_memory_buffer)(cb_size.max(4096), &mut buf_raw) };
            let buf = unsafe { ComPtr::from_raw(buf_raw) }
                .filter(|_| hr_buf >= 0)
                .ok_or_else(|| {
                    DecodeError::HardwareFailure("MFCreateMemoryBuffer(output) failed".into())
                })?;
            let mut sample_raw: *mut c_void = ptr::null_mut();
            let hr_s = unsafe { (self.mf_create_sample)(&mut sample_raw) };
            let sample = unsafe { ComPtr::from_raw(sample_raw) }
                .filter(|_| hr_s >= 0)
                .ok_or_else(|| DecodeError::HardwareFailure("MFCreateSample(output) failed".into()))?;
            unsafe {
                let svtbl = *(sample.as_ptr() as *const *const IMFSampleVtbl);
                let hr_add = ((*svtbl).add_buffer)(sample.as_ptr(), buf.as_ptr());
                if hr_add < 0 {
                    return Err(DecodeError::HardwareFailure(
                        "IMFSample::AddBuffer(output) failed".into(),
                    ));
                }
            }
            Ok(sample)
        }

        fn extract_nv12_sample(
            &mut self,
            sample: &ComPtr,
            fallback_pts_us: u64,
        ) -> Result<DecodedVideoFrame, DecodeError> {
            if self.coded_w == 0 || self.coded_h == 0 || self.display_w == 0 || self.display_h == 0
            {
                return Err(DecodeError::InvalidDimensions {
                    width: self.display_w,
                    height: self.display_h,
                });
            }

            let svtbl = unsafe { *(sample.as_ptr() as *const *const IMFSampleVtbl) };
            let mut sample_time_100ns: i64 = 0;
            let hr_ts =
                unsafe { ((*svtbl).get_sample_time)(sample.as_ptr(), &mut sample_time_100ns) };
            let out_pts_us =
                if hr_ts == MF_E_NO_SAMPLE_TIMESTAMP || hr_ts < 0 || sample_time_100ns < 0 {
                    fallback_pts_us
                } else {
                    (sample_time_100ns as u64) / 10
                };

            let mut buf_count: u32 = 0;
            let _ = unsafe { ((*svtbl).get_buffer_count)(sample.as_ptr(), &mut buf_count) };
            let mut buf_raw: *mut c_void = ptr::null_mut();
            let hr_buf = if buf_count == 1 {
                unsafe { ((*svtbl).get_buffer_by_index)(sample.as_ptr(), 0, &mut buf_raw) }
            } else {
                unsafe { ((*svtbl).convert_to_contiguous_buffer)(sample.as_ptr(), &mut buf_raw) }
            };
            let buf = unsafe { ComPtr::from_raw(buf_raw) }
                .filter(|_| hr_buf >= 0)
                .ok_or_else(|| {
                    DecodeError::HardwareFailure(format!(
                        "IMFSample buffer extraction failed: HRESULT 0x{:08x}",
                        hr_buf as u32
                    ))
                })?;

            let color_space = if self.mf_color_space != ColorSpace::Unspecified {
                self.mf_color_space
            } else if let Some(meta) = self.vui_color {
                if meta.color_space != ColorSpace::Unspecified {
                    meta.color_space
                } else {
                    ColorSpace::Bt601
                }
            } else {
                ColorSpace::Bt601
            };
            let color_range = if self.mf_color_range != ColorRange::Unspecified {
                self.mf_color_range
            } else if let Some(meta) = self.vui_color {
                meta.color_range
            } else {
                ColorRange::Limited
            };

            let raw_pix_fmt = if self.output_is_p010 {
                RawPixelFormat::P010
            } else {
                RawPixelFormat::Nv12
            };

            // Zero-copy `VramHw` path when presenter injected a shared `ID3D11Device`:
            // GPU-to-GPU `CopySubresourceRegion` into 4-slot `D3d11TexturePool` under
            // `copy_lock` + `D3D11_QUERY_EVENT` + `Flush()`, releasing `IMFSample` immediately!
            if let (Some(shared), Some(ctx)) = (self.shared_d3d11.as_ref(), self.d3d11_ctx.as_ref())
            {
                let dxgi_buf = unsafe { buf.query_interface(&IID_IMF_DXGI_BUFFER) }.map_err(
                    |hr| {
                        DecodeError::HardwareFailure(format!(
                            "MF output buffer lacks IMFDXGIBuffer for zero-copy VRAM copy: HRESULT 0x{:08x}",
                            hr as u32
                        ))
                    },
                )?;
                let mut src_tex_raw: *mut c_void = ptr::null_mut();
                let mut src_subresource: u32 = 0;
                unsafe {
                    let dvtbl = *(dxgi_buf.as_ptr() as *const *const IMFDXGIBufferVtbl);
                    let hr_res = ((*dvtbl).get_resource)(
                        dxgi_buf.as_ptr(),
                        &IID_ID3D11_TEXTURE2D,
                        &mut src_tex_raw,
                    );
                    if hr_res < 0 || src_tex_raw.is_null() {
                        return Err(DecodeError::HardwareFailure(format!(
                            "IMFDXGIBuffer::GetResource(ID3D11Texture2D) failed: HRESULT 0x{:08x}",
                            hr_res as u32
                        )));
                    }
                    let _ = ((*dvtbl).get_subresource_index)(
                        dxgi_buf.as_ptr(),
                        &mut src_subresource,
                    );
                }
                let src_tex = unsafe { ComPtr::from_raw(src_tex_raw) }.ok_or_else(|| {
                    DecodeError::HardwareFailure("IMFDXGIBuffer returned null texture".into())
                })?;

                self.tex_pool.ensure_allocated(
                    shared.device.raw_ptr(),
                    self.coded_w,
                    self.coded_h,
                    self.output_dxgi_format,
                )?;
                let slot_idx = self
                    .tex_pool
                    .acquire_slot(ctx.as_ptr(), &shared.copy_lock)?;
                let slot = &self.tex_pool.slots[slot_idx];
                {
                    let _guard = shared.copy_lock.lock();
                    unsafe {
                        d3d11_ctx_copy_subresource_region(
                            ctx.as_ptr(),
                            slot.texture.raw_ptr(),
                            0,
                            src_tex.as_ptr(),
                            src_subresource,
                        );
                        d3d11_ctx_end_query(ctx.as_ptr(), slot.copy_done_query.raw_ptr());
                        d3d11_ctx_flush(ctx.as_ptr());
                    }
                }
                // Release MF-owned GPU surface & DXGI buffer immediately BEFORE returning lease!
                drop(src_tex);
                drop(dxgi_buf);

                let layout = if self.output_is_p010 {
                    PixelLayout::P010
                } else {
                    PixelLayout::Nv12
                };
                let lease = D3d11SurfaceLease::new(
                    slot.texture.clone(),
                    0,
                    self.output_dxgi_format,
                    self.coded_w,
                    self.coded_h,
                    self.crop_x,
                    self.crop_y,
                    self.display_w,
                    self.display_h,
                    shared.device_gen,
                    Some(slot.copy_done_query.clone()),
                    Some(slot.state.clone()),
                );
                return Ok(DecodedVideoFrame::from_gpu_backing(
                    self.display_w,
                    self.display_h,
                    layout,
                    color_space,
                    color_range,
                    out_pts_us,
                    shared.device_gen,
                    DecodedFrameBacking::D3d11Surface(lease),
                ));
            }

            let coded_h = self.coded_h as usize;

            // Path 1: IMF2DBuffer2::Lock2DSize provides exact buffer start + byte length + pitch.
            if let Ok(buf2d2) = unsafe { buf.query_interface(&IID_IMF_2D_BUFFER2) } {
                let mut scanline0: *mut u8 = ptr::null_mut();
                let mut pitch: i32 = 0;
                let mut buf_start: *mut u8 = ptr::null_mut();
                let mut buf_len: u32 = 0;
                let vtbl2 = unsafe { *(buf2d2.as_ptr() as *const *const IMF2DBuffer2Vtbl) };
                let hr_lock = unsafe {
                    ((*vtbl2).lock_2d_size)(
                        buf2d2.as_ptr(),
                        MF2DBUFFER_LOCKFLAGS_READ,
                        &mut scanline0,
                        &mut pitch,
                        &mut buf_start,
                        &mut buf_len,
                    )
                };
                if hr_lock >= 0 {
                    // Always construct the unlock guard immediately on S_OK so non-positive
                    // pitch or invalid geometry unconditionally calls `Unlock2D()`.
                    let _lock = Mf2DBufferLockGuard(&buf2d2);
                    if !scanline0.is_null() && !buf_start.is_null() && pitch > 0 {
                        let stride = pitch as usize;
                        let total_len = buf_len as usize;
                        if let Some(y_off) = (scanline0 as usize).checked_sub(buf_start as usize)
                            && let Some(y_avail) = total_len.checked_sub(y_off)
                            && let Some(uv_rel) = coded_h.checked_mul(stride)
                            && uv_rel <= isize::MAX as usize
                            && let Some(uv_avail) = y_avail.checked_sub(uv_rel)
                        {
                            let uv_ptr = unsafe { (scanline0 as *const u8).add(uv_rel) };
                            let planes = [
                                RawPlanePtr {
                                    base_ptr: scanline0 as *const u8,
                                    stride,
                                    plane_rows: Some(coded_h),
                                    byte_limit: Some(y_avail),
                                },
                                RawPlanePtr {
                                    base_ptr: uv_ptr,
                                    stride,
                                    plane_rows: Some(coded_h.div_ceil(2)),
                                    byte_limit: Some(uv_avail),
                                },
                            ];
                            return unsafe {
                                decoded_frame_from_raw_plane_ptrs_cropped(
                                    raw_pix_fmt,
                                    color_space,
                                    color_range,
                                    self.crop_x,
                                    self.crop_y,
                                    self.display_w,
                                    self.display_h,
                                    out_pts_us,
                                    &planes,
                                )
                            };
                        }
                    }
                }
            }

            // Path 2: IMF2DBuffer::ContiguousCopyTo handles DXGI staging + pitch normalization cleanly.
            if !self.output_is_p010
                && let Ok(buf2d) = unsafe { buf.query_interface(&IID_IMF_2D_BUFFER) }
            {
                let vtbl = unsafe { *(buf2d.as_ptr() as *const *const IMF2DBufferVtbl) };
                let mut contig_len: u32 = 0;
                let hr_len =
                    unsafe { ((*vtbl).get_contiguous_length)(buf2d.as_ptr(), &mut contig_len) };
                if hr_len >= 0 && contig_len > 0 {
                    let needed = contig_len as usize;
                    if self.contiguous_scratch.len() < needed {
                        self.contiguous_scratch.resize(needed, 0);
                    }
                    let hr_cp = unsafe {
                        ((*vtbl).contiguous_copy_to)(
                            buf2d.as_ptr(),
                            self.contiguous_scratch.as_mut_ptr(),
                            contig_len,
                        )
                    };
                    if hr_cp >= 0 {
                        let stride = self.coded_w as usize;
                        let uv_off = coded_h.checked_mul(stride).ok_or_else(|| {
                            DecodeError::HardwareFailure("NV12 contiguous UV offset overflow".into())
                        })?;
                        let raw = &self.contiguous_scratch[..needed];
                        return decoded_frame_from_nv12_planes_cropped(
                            raw,
                            0,
                            stride,
                            raw,
                            uv_off,
                            stride,
                            self.crop_x,
                            self.crop_y,
                            self.display_w,
                            self.display_h,
                            color_space,
                            color_range,
                            out_pts_us,
                        );
                    }
                }
            }

            // Path 3: IMFMediaBuffer::Lock fallback (strict row-by-row copy, zero padding slice).
            let bvtbl = unsafe { *(buf.as_ptr() as *const *const IMFMediaBufferVtbl) };
            let mut data_ptr: *mut u8 = ptr::null_mut();
            let mut max_len: u32 = 0;
            let mut cur_len: u32 = 0;
            let hr_lock = unsafe {
                ((*bvtbl).lock)(buf.as_ptr(), &mut data_ptr, &mut max_len, &mut cur_len)
            };
            if hr_lock < 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "IMFMediaBuffer::Lock(output) failed: HRESULT 0x{:08x}",
                    hr_lock as u32
                )));
            }
            let _lock = MfBufferLockGuard(&buf);
            if data_ptr.is_null() {
                return Err(DecodeError::HardwareFailure(
                    "IMFMediaBuffer::Lock(output) returned null pointer".into(),
                ));
            }
            let min_row_bytes = if self.output_is_p010 {
                (self.coded_w as usize) * 2
            } else {
                self.coded_w as usize
            };
            let stride = (self.default_stride as usize).max(min_row_bytes);
            let total_len = cur_len as usize;
            let uv_off = coded_h.checked_mul(stride).ok_or_else(|| {
                DecodeError::HardwareFailure("output UV offset overflow".into())
            })?;
            if uv_off > isize::MAX as usize {
                return Err(DecodeError::InvalidPlaneBounds {
                    plane: 1,
                    stride,
                    row_bytes: (self.display_w as usize).div_ceil(2)
                        * if self.output_is_p010 { 4 } else { 2 },
                    rows: (self.display_h as usize).div_ceil(2),
                    offset: uv_off,
                    buf_len: total_len,
                });
            }
            let uv_avail = total_len.checked_sub(uv_off).ok_or(DecodeError::InvalidPlaneBounds {
                plane: 1,
                stride,
                row_bytes: (self.display_w as usize).div_ceil(2)
                    * if self.output_is_p010 { 4 } else { 2 },
                rows: (self.display_h as usize).div_ceil(2),
                offset: uv_off,
                buf_len: total_len,
            })?;
            let uv_ptr = unsafe { (data_ptr as *const u8).add(uv_off) };
            let planes = [
                RawPlanePtr {
                    base_ptr: data_ptr as *const u8,
                    stride,
                    plane_rows: Some(coded_h),
                    byte_limit: Some(total_len),
                },
                RawPlanePtr {
                    base_ptr: uv_ptr,
                    stride,
                    plane_rows: Some(coded_h.div_ceil(2)),
                    byte_limit: Some(uv_avail),
                },
            ];
            unsafe {
                decoded_frame_from_raw_plane_ptrs_cropped(
                    raw_pix_fmt,
                    color_space,
                    color_range,
                    self.crop_x,
                    self.crop_y,
                    self.display_w,
                    self.display_h,
                    out_pts_us,
                    &planes,
                )
            }
        }

        fn drain_output(
            &mut self,
            fallback_pts_us: u64,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let mut latest_frame: Option<DecodedVideoFrame> = None;
            let tvtbl = unsafe { *(self.mft.as_ptr() as *const *const IMFTransformVtbl) };

            for _ in 0..8 {
                let mft_provides = (self.out_stream_info.dw_flags
                    & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES
                        | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))
                    != 0;
                let caller_sample = if mft_provides {
                    None
                } else {
                    Some(self.allocate_output_sample()?)
                };

                let mut out_buf = MftOutputDataBuffer {
                    dw_stream_id: 0,
                    p_sample: caller_sample
                        .as_ref()
                        .map_or(ptr::null_mut(), ComPtr::as_ptr),
                    dw_status: 0,
                    p_events: ptr::null_mut(),
                };
                let mut status: u32 = 0;
                let hr = unsafe {
                    ((*tvtbl).process_output)(self.mft.as_ptr(), 0, 1, &mut out_buf, &mut status)
                };

                // Always release any MFT-allocated output event collection.
                let _events = unsafe { ComPtr::from_raw(out_buf.p_events) };
                // Take ownership of MFT-provided sample so it is ALWAYS released on drop.
                let owned_sample = if mft_provides {
                    unsafe { ComPtr::from_raw(out_buf.p_sample) }
                } else {
                    caller_sample
                };

                if hr == MF_E_TRANSFORM_STREAM_CHANGE
                    || (out_buf.dw_status & MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE) != 0
                {
                    self.configure_output_type()?;
                    continue;
                }
                if hr == MF_E_TRANSFORM_NEED_MORE_INPUT {
                    break;
                }
                if hr < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "IMFTransform::ProcessOutput failed: HRESULT 0x{:08x}",
                        hr as u32
                    )));
                }
                if let Some(sample) = owned_sample.as_ref() {
                    latest_frame = Some(self.extract_nv12_sample(sample, fallback_pts_us)?);
                }
                // `owned_sample` (`IMFSample`) drops immediately at end of loop iteration!
                if (out_buf.dw_status & MFT_OUTPUT_DATA_BUFFER_INCOMPLETE) == 0 {
                    break;
                }
            }
            Ok(latest_frame)
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let effective_packet_owned: Option<Vec<u8>> = match self.codec {
                MfCodecKind::H264 => {
                    match inspect_h264_sps_vui_color(packet) {
                        SpsColorParseResult::SpsWithColor(meta) => self.vui_color = Some(meta),
                        SpsColorParseResult::SpsWithoutColor => self.vui_color = None,
                        SpsColorParseResult::NoSpsPresent => {}
                    }
                    None
                }
                MfCodecKind::Hevc => {
                    if let Some(meta) = inspect_hevc_sps_meta(packet) {
                        self.vui_color = meta.vui_color;
                        self.prefer_p010 = meta.bit_depth_luma > 8;
                    }
                    let parsed = parse_hevc_annexb_to_hvcc(packet)?;
                    let _ = self.hevc_param_sets.update(&parsed);
                    Some(self.hevc_param_sets.ensure_annexb_param_sets(packet, &parsed))
                }
            };
            let feed = effective_packet_owned.as_deref().unwrap_or(packet);

            let in_sample = self.create_input_sample(feed, pts_us)?;
            let tvtbl = unsafe { *(self.mft.as_ptr() as *const *const IMFTransformVtbl) };
            let mut hr_in =
                unsafe { ((*tvtbl).process_input)(self.mft.as_ptr(), 0, in_sample.as_ptr(), 0) };
            let mut pre_drained = None;
            if hr_in == MF_E_NOTACCEPTING {
                pre_drained = self.drain_output(self.last_accepted_pts_us)?;
                hr_in = unsafe {
                    ((*tvtbl).process_input)(self.mft.as_ptr(), 0, in_sample.as_ptr(), 0)
                };
            }
            if hr_in < 0 {
                if !is_keyframe {
                    return Err(DecodeError::RecoverableStreamError(format!(
                        "IMFTransform::ProcessInput rejected non-keyframe: HRESULT 0x{:08x}",
                        hr_in as u32
                    )));
                }
                return Err(DecodeError::HardwareFailure(format!(
                    "IMFTransform::ProcessInput failed: HRESULT 0x{:08x}",
                    hr_in as u32
                )));
            }
            self.last_accepted_pts_us = pts_us;

            let drained = self.drain_output(pts_us)?;
            Ok(drained.or(pre_drained))
        }

        fn reset(&mut self) {
            self.vui_color = None;
            self.last_accepted_pts_us = 0;
            unsafe {
                let tvtbl = *(self.mft.as_ptr() as *const *const IMFTransformVtbl);
                let _ = ((*tvtbl).process_message)(self.mft.as_ptr(), MFT_MESSAGE_COMMAND_FLUSH, 0);
                let _ = ((*tvtbl).process_message)(
                    self.mft.as_ptr(),
                    MFT_MESSAGE_NOTIFY_START_OF_STREAM,
                    0,
                );
            }
        }
    }

    enum MfWorkerCmd {
        Decode {
            packet: Vec<u8>,
            pts_us: u64,
            is_keyframe: bool,
            reply: mpsc::SyncSender<Result<Option<DecodedVideoFrame>, DecodeError>>,
        },
        Reset {
            reply: mpsc::SyncSender<()>,
        },
    }

    fn extract_shared_d3d11(gpu_ctx: &GpuDecodeContext) -> Option<SharedWinD3d11> {
        match gpu_ctx {
            GpuDecodeContext::D3d11 {
                device,
                copy_lock,
                device_gen,
            } => Some(SharedWinD3d11 {
                device: device.clone(),
                copy_lock: Arc::clone(copy_lock),
                device_gen: *device_gen,
            }),
            GpuDecodeContext::None => None,
        }
    }

    struct MfWorkerClient {
        codec: VideoCodec,
        tier: DecoderTier,
        tx: Option<mpsc::SyncSender<MfWorkerCmd>>,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl MfWorkerClient {
        fn spawn(codec: MfCodecKind, gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            let shared = extract_shared_d3d11(gpu_ctx);
            let tier = if shared.is_some() {
                DecoderTier::VramHw
            } else {
                DecoderTier::RamHw
            };
            let video_codec = match codec {
                MfCodecKind::H264 => VideoCodec::H264,
                MfCodecKind::Hevc => VideoCodec::H265,
            };
            let thread_name = match codec {
                MfCodecKind::H264 => "mh-mf-h264-dec",
                MfCodecKind::Hevc => "mh-mf-hevc-dec",
            };

            let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), DecodeError>>(1);
            let (cmd_tx, cmd_rx) = mpsc::sync_channel::<MfWorkerCmd>(1);
            let worker = thread::Builder::new()
                .name(thread_name.to_string())
                .spawn(move || {
                    let mut state = match MfWorkerState::open(codec, shared) {
                        Ok(s) => {
                            let _ = init_tx.send(Ok(()));
                            s
                        }
                        Err(e) => {
                            let _ = init_tx.send(Err(e));
                            return;
                        }
                    };
                    while let Ok(cmd) = cmd_rx.recv() {
                        match cmd {
                            MfWorkerCmd::Decode {
                                packet,
                                pts_us,
                                is_keyframe,
                                reply,
                            } => {
                                let res = state.decode(&packet, pts_us, is_keyframe);
                                let _ = reply.send(res);
                            }
                            MfWorkerCmd::Reset { reply } => {
                                state.reset();
                                let _ = reply.send(());
                            }
                        }
                    }
                    // `state` drops here on the owning COM/MF thread in strict dependency order.
                })
                .map_err(|e| {
                    DecodeError::HardwareFailure(format!("failed to spawn MF decoder thread: {e}"))
                })?;

            match init_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    codec: video_codec,
                    tier,
                    tx: Some(cmd_tx),
                    worker: Some(worker),
                }),
                Ok(Err(e)) => {
                    let _ = worker.join();
                    Err(e)
                }
                Err(_) => {
                    let _ = worker.join();
                    Err(DecodeError::HardwareFailure(
                        "MF decoder worker exited before initialization completed".into(),
                    ))
                }
            }
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let Some(tx) = self.tx.as_ref() else {
                return Err(DecodeError::HardwareFailure(
                    "MF decoder worker shut down".into(),
                ));
            };
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            tx.send(MfWorkerCmd::Decode {
                packet: packet.to_vec(),
                pts_us,
                is_keyframe,
                reply: reply_tx,
            })
            .map_err(|_| {
                DecodeError::HardwareFailure("MF decoder worker channel disconnected".into())
            })?;
            reply_rx.recv().map_err(|_| {
                DecodeError::HardwareFailure("MF decoder worker terminated during decode".into())
            })?
        }

        fn reset(&mut self) {
            if let Some(tx) = self.tx.as_ref() {
                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                if tx.send(MfWorkerCmd::Reset { reply: reply_tx }).is_ok() {
                    let _ = reply_rx.recv();
                }
            }
        }
    }

    impl Drop for MfWorkerClient {
        fn drop(&mut self) {
            drop(self.tx.take());
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
        }
    }

    /// Native Windows x64 GPU H.264 decoder backed by Media Foundation `CMSH264DecoderMFT`
    /// with D3D11/DXVA hardware acceleration (`VramHw` 4-slot pool + `RamHw` fallback).
    pub struct MediaFoundationH264Decoder {
        inner: MfWorkerClient,
    }

    impl MediaFoundationH264Decoder {
        pub fn new() -> Result<Self, DecodeError> {
            Self::new_with_gpu_context(&GpuDecodeContext::None)
        }

        pub fn new_with_gpu_context(gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            Ok(Self {
                inner: MfWorkerClient::spawn(MfCodecKind::H264, gpu_ctx)?,
            })
        }
    }

    impl VideoDecoderBackend for MediaFoundationH264Decoder {
        fn backend_id(&self) -> DecoderBackendId {
            DecoderBackendId::D3d11Va
        }

        fn codec(&self) -> VideoCodec {
            self.inner.codec
        }

        fn tier(&self) -> DecoderTier {
            self.inner.tier
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            self.inner.decode(packet, pts_us, is_keyframe)
        }

        fn reset(&mut self) {
            self.inner.reset();
        }
    }

    /// Native Windows x64 GPU HEVC (H.265) decoder discovered via `MFTEnumEx` hardware
    /// MFT enumeration with Annex-B VPS/SPS/PPS injection, 8-bit NV12 & 10-bit P010, and
    /// 4-slot `D3d11TexturePool` zero-copy `VramHw` + `RamHw` fallback.
    pub struct MediaFoundationHevcDecoder {
        inner: MfWorkerClient,
    }

    impl MediaFoundationHevcDecoder {
        /// Probe whether a hardware HEVC decoder MFT is installed and activatable on this host.
        pub fn is_hardware_supported() -> bool {
            Self::new_with_gpu_context(&GpuDecodeContext::None).is_ok()
        }

        pub fn new() -> Result<Self, DecodeError> {
            Self::new_with_gpu_context(&GpuDecodeContext::None)
        }

        pub fn new_with_gpu_context(gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            Ok(Self {
                inner: MfWorkerClient::spawn(MfCodecKind::Hevc, gpu_ctx)?,
            })
        }
    }

    impl VideoDecoderBackend for MediaFoundationHevcDecoder {
        fn backend_id(&self) -> DecoderBackendId {
            DecoderBackendId::D3d11Va
        }

        fn codec(&self) -> VideoCodec {
            self.inner.codec
        }

        fn tier(&self) -> DecoderTier {
            self.inner.tier
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            self.inner.decode(packet, pts_us, is_keyframe)
        }

        fn reset(&mut self) {
            self.inner.reset();
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows_mf::{MediaFoundationH264Decoder, MediaFoundationHevcDecoder};

// ────────────────────────────────────────────────────────────────────────────
// Linux Native GPU H.264 & HEVC Decoders (VA-API DRM Probe + Zero-Copy DMA-BUF + libavcodec)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod linux_vaapi {
    use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
    use std::fs::OpenOptions;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr;
    use std::sync::Arc;

    use super::{
        BitstreamColorMeta, ColorRange, ColorSpace, DecodeError, DecodedFrameBacking,
        DecodedVideoFrame, DecoderBackendId, DecoderTier, DmaBufObject, DmaBufPlane,
        DmaBufSurfaceLease, GpuDecodeContext, HevcParamSetTracker, PixelLayout, RawPixelFormat,
        RawPlanePtr, SpsColorParseResult, VideoCodec, VideoDecoderBackend,
        decoded_frame_from_raw_plane_ptrs_cropped, dmabuf_modifier_supported,
        inspect_h264_sps_vui_color, inspect_hevc_sps_meta, parse_hevc_annexb_to_hvcc,
        resolve_ffmpeg_hw_device_ctx_offset,
    };

    const RTLD_NOW: c_int = 0x0002;
    const RTLD_LOCAL: c_int = 0x0000;

    const VA_STATUS_SUCCESS: c_int = 0;
    const VA_PROFILE_H264_MAIN: c_int = 6;
    const VA_PROFILE_H264_HIGH: c_int = 7;
    const VA_PROFILE_H264_CONSTRAINED_BASELINE: c_int = 13;
    const VA_PROFILE_HEVC_MAIN: c_int = 17;
    const VA_PROFILE_HEVC_MAIN10: c_int = 18;
    const VA_ENTRYPOINT_VLD: c_int = 1;
    const VA_MAX_ENTRYPOINTS_LIMIT: c_int = 4096;

    const VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2: u32 = 0x4000_0000;
    const VA_EXPORT_SURFACE_READ_ONLY: u32 = 0x0001;
    const VA_EXPORT_SURFACE_SEPARATE_LAYERS: u32 = 0x0004;

    const DRM_FORMAT_NV12: u32 = u32::from_le_bytes(*b"NV12");
    const DRM_FORMAT_P010: u32 = u32::from_le_bytes(*b"P010");

    const AV_NOPTS_VALUE: i64 = i64::MIN;
    const AV_FRAME_CROP_UNALIGNED: c_int = 1;

    /// `FFERRTAG('I', 'N', 'D', 'A')` = `AVERROR_INVALIDDATA`.
    const AVERROR_INVALIDDATA: c_int =
        -((b'I' as c_int) | ((b'N' as c_int) << 8) | ((b'D' as c_int) << 16) | ((b'A' as c_int) << 24));
    /// `FFERRTAG('E', 'O', 'F', ' ')` = `AVERROR_EOF`.
    const AVERROR_EOF: c_int =
        -((b'E' as c_int) | ((b'O' as c_int) << 8) | ((b'F' as c_int) << 16) | ((b' ' as c_int) << 24));

    /// Version-locked `(libavcodec, libavutil)` soname pairs across FFmpeg 4..8 so
    /// mismatched major ABI libraries are never mixed at runtime.
    const FFMPEG_SONAME_PAIRS: &[(&CStr, &CStr)] = &[
        (c"libavcodec.so.62", c"libavutil.so.60"),
        (c"libavcodec.so.61", c"libavutil.so.59"),
        (c"libavcodec.so.60", c"libavutil.so.58"),
        (c"libavcodec.so.59", c"libavutil.so.57"),
        (c"libavcodec.so.58", c"libavutil.so.56"),
    ];

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    /// RAII POSIX `dlopen` handle (`dlclose` on drop).
    struct DlGuard(*mut c_void);

    // SAFETY: POSIX `dlopen`/`dlclose` handles are process-wide opaque identifiers safe
    // to share across threads behind `Arc<DlGuard>`.
    unsafe impl Send for DlGuard {}
    unsafe impl Sync for DlGuard {}

    impl DlGuard {
        fn open(name: &CStr) -> Result<Self, DecodeError> {
            let h = unsafe { dlopen(name.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
            if h.is_null() {
                return Err(DecodeError::HardwareFailure(format!(
                    "dlopen({}) unavailable",
                    name.to_string_lossy()
                )));
            }
            Ok(Self(h))
        }

        fn sym_raw(&self, sym: &CStr) -> Result<*mut c_void, DecodeError> {
            let p = unsafe { dlsym(self.0, sym.as_ptr()) };
            if p.is_null() {
                return Err(DecodeError::HardwareFailure(format!(
                    "dlsym({}) not found",
                    sym.to_string_lossy()
                )));
            }
            Ok(p)
        }
    }

    impl Drop for DlGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = dlclose(self.0);
                }
            }
        }
    }

    /// ABI-frozen libva 2.x `VADRMPRIMESurfaceDescriptor` (`va/va_drmcommon.h`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VaDrmPrimeObject {
        fd: c_int,
        size: u32,
        drm_format_modifier: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VaDrmPrimeLayer {
        drm_format: u32,
        num_planes: u32,
        object_index: [u32; 4],
        offset: [u32; 4],
        pitch: [u32; 4],
    }

    #[repr(C)]
    struct VaDrmPrimeSurfaceDescriptor {
        fourcc: u32,
        width: u32,
        height: u32,
        num_objects: u32,
        objects: [VaDrmPrimeObject; 4],
        num_layers: u32,
        layers: [VaDrmPrimeLayer; 4],
    }

    impl Default for VaDrmPrimeSurfaceDescriptor {
        fn default() -> Self {
            Self {
                fourcc: 0,
                width: 0,
                height: 0,
                num_objects: 0,
                objects: [VaDrmPrimeObject {
                    fd: -1,
                    size: 0,
                    drm_format_modifier: 0,
                }; 4],
                num_layers: 0,
                layers: [VaDrmPrimeLayer {
                    drm_format: 0,
                    num_planes: 0,
                    object_index: [0; 4],
                    offset: [0; 4],
                    pitch: [0; 4],
                }; 4],
            }
        }
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(std::mem::size_of::<VaDrmPrimeObject>() == 16);
        assert!(std::mem::size_of::<VaDrmPrimeLayer>() == 56);
        assert!(std::mem::size_of::<VaDrmPrimeSurfaceDescriptor>() == 312);
    };

    type FnVaGetDisplayDrm = unsafe extern "C" fn(c_int) -> *mut c_void;
    type FnVaInitialize = unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int) -> c_int;
    type FnVaTerminate = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnVaDisplayIsValid = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnVaMaxNumEntrypoints = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnVaQueryConfigEntrypoints =
        unsafe extern "C" fn(*mut c_void, c_int, *mut c_int, *mut c_int) -> c_int;
    type FnVaQueryVendorString = unsafe extern "C" fn(*mut c_void) -> *const c_char;
    type FnVaSyncSurface = unsafe extern "C" fn(*mut c_void, u32) -> c_int;
    type FnVaExportSurfaceHandle =
        unsafe extern "C" fn(*mut c_void, u32, u32, u32, *mut c_void) -> c_int;

    struct VaDisplayGuard {
        dpy: *mut c_void,
        terminate: FnVaTerminate,
    }

    impl Drop for VaDisplayGuard {
        fn drop(&mut self) {
            if !self.dpy.is_null() {
                unsafe {
                    let _ = (self.terminate)(self.dpy);
                }
            }
        }
    }

    /// Verified VA-API DRM render node capable of hardware VLD decode for a codec.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VaapiProbeInfo {
        pub device_path: String,
        pub major_version: i32,
        pub minor_version: i32,
        pub vendor: String,
    }

    fn probe_vaapi_profiles(
        codec_label: &str,
        profiles: &[c_int],
    ) -> Result<VaapiProbeInfo, DecodeError> {
        let libva = DlGuard::open(c"libva.so.2")?;
        let libva_drm = DlGuard::open(c"libva-drm.so.2")?;

        let va_get_display_drm: FnVaGetDisplayDrm =
            unsafe { std::mem::transmute(libva_drm.sym_raw(c"vaGetDisplayDRM")?) };
        let va_initialize: FnVaInitialize =
            unsafe { std::mem::transmute(libva.sym_raw(c"vaInitialize")?) };
        let va_terminate: FnVaTerminate =
            unsafe { std::mem::transmute(libva.sym_raw(c"vaTerminate")?) };
        let va_query_entrypoints: FnVaQueryConfigEntrypoints =
            unsafe { std::mem::transmute(libva.sym_raw(c"vaQueryConfigEntrypoints")?) };
        let va_max_entrypoints: FnVaMaxNumEntrypoints =
            unsafe { std::mem::transmute(libva.sym_raw(c"vaMaxNumEntrypoints")?) };
        let va_query_vendor: Option<FnVaQueryVendorString> = libva
            .sym_raw(c"vaQueryVendorString")
            .ok()
            .map(|p| unsafe { std::mem::transmute(p) });

        let mut last_reason = String::from("no accessible /dev/dri/renderD128..135 nodes");
        for minor_id in 128..=135 {
            let path = format!("/dev/dri/renderD{minor_id}");
            let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
                continue;
            };
            let dpy = unsafe { va_get_display_drm(file.as_raw_fd()) };
            if dpy.is_null() {
                last_reason = format!("vaGetDisplayDRM({path}) returned null");
                continue;
            }
            let _va_guard = VaDisplayGuard {
                dpy,
                terminate: va_terminate,
            };
            let mut major: c_int = 0;
            let mut minor: c_int = 0;
            let init_rc = unsafe { va_initialize(dpy, &mut major, &mut minor) };
            if init_rc != VA_STATUS_SUCCESS {
                last_reason = format!("vaInitialize({path}) failed: status {init_rc}");
                continue;
            }

            let max_ep = unsafe { va_max_entrypoints(dpy) };
            if max_ep <= 0 || max_ep > VA_MAX_ENTRYPOINTS_LIMIT {
                last_reason = format!(
                    "vaMaxNumEntrypoints({path}) returned out-of-range capacity {max_ep}"
                );
                continue;
            }
            let mut entrypoints = vec![0 as c_int; max_ep as usize];
            let mut supports_vld = false;

            for &profile in profiles {
                let mut count: c_int = 0;
                let rc = unsafe {
                    va_query_entrypoints(dpy, profile, entrypoints.as_mut_ptr(), &mut count)
                };
                if rc == VA_STATUS_SUCCESS && count > 0 {
                    let valid_count = (count as usize).min(entrypoints.len());
                    if entrypoints[..valid_count].contains(&VA_ENTRYPOINT_VLD) {
                        supports_vld = true;
                        break;
                    }
                }
            }

            if supports_vld {
                let vendor = va_query_vendor
                    .and_then(|f| {
                        let ptr = unsafe { f(dpy) };
                        if ptr.is_null() {
                            None
                        } else {
                            Some(
                                unsafe { CStr::from_ptr(ptr) }
                                    .to_string_lossy()
                                    .into_owned(),
                            )
                        }
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                return Ok(VaapiProbeInfo {
                    device_path: path,
                    major_version: major,
                    minor_version: minor,
                    vendor,
                });
            }
            last_reason = format!("{path} does not support VAEntrypointVLD for {codec_label}");
        }

        Err(DecodeError::HardwareFailure(format!(
            "VA-API {codec_label} hardware decode unavailable: {last_reason}"
        )))
    }

    /// Dynamically probe `libva.so.2` + `libva-drm.so.2` across `/dev/dri/renderD128..=135`
    /// for hardware H.264 VLD (`VAEntrypointVLD`) decode support.
    pub fn probe_vaapi_h264_device() -> Result<VaapiProbeInfo, DecodeError> {
        probe_vaapi_profiles(
            "H.264",
            &[
                VA_PROFILE_H264_HIGH,
                VA_PROFILE_H264_MAIN,
                VA_PROFILE_H264_CONSTRAINED_BASELINE,
            ],
        )
    }

    /// Dynamically probe `libva.so.2` + `libva-drm.so.2` across `/dev/dri/renderD128..=135`
    /// for hardware HEVC Main / Main10 VLD (`VAEntrypointVLD`) decode support.
    pub fn probe_vaapi_hevc_device() -> Result<VaapiProbeInfo, DecodeError> {
        probe_vaapi_profiles("HEVC", &[VA_PROFILE_HEVC_MAIN, VA_PROFILE_HEVC_MAIN10])
    }

    #[repr(C)]
    struct AvOptionPrefix {
        _name: *const c_char,
        _help: *const c_char,
        offset: c_int,
        _kind: c_int,
    }

    #[repr(C)]
    struct AvPacketHeader {
        _buf: *mut c_void,
        pts: i64,
        dts: i64,
        data: *mut u8,
        size: c_int,
        _stream_index: c_int,
        _flags: c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AvRational {
        _num: c_int,
        _den: c_int,
    }

    #[repr(C)]
    struct AvFrameHeader {
        data: [*mut u8; 8],
        linesize: [c_int; 8],
        _extended_data: *mut *mut u8,
        width: c_int,
        height: c_int,
        _nb_samples: c_int,
        format: c_int,
    }

    #[repr(C)]
    struct AvFrameHeaderPre8 {
        _base: AvFrameHeader,
        _key_frame: c_int,
        _pict_type: c_int,
        _sample_aspect_ratio: AvRational,
        pts: i64,
    }

    #[repr(C)]
    struct AvFrameHeaderV8 {
        _base: AvFrameHeader,
        _pict_type: c_int,
        _sample_aspect_ratio: AvRational,
        pts: i64,
    }

    /// Stable ABI prefix of `AVBufferRef` (`buffer`, `data`, ...).
    #[repr(C)]
    struct AvBufferRefHeader {
        _buffer: *mut c_void,
        data: *mut u8,
    }

    unsafe fn read_av_frame_pts(frame: *const AvFrameHeader, util_major: u32) -> i64 {
        if util_major >= 60 {
            unsafe { (*(frame as *const AvFrameHeaderV8)).pts }
        } else {
            unsafe { (*(frame as *const AvFrameHeaderPre8)).pts }
        }
    }

    unsafe fn write_av_frame_pts(frame: *mut AvFrameHeader, util_major: u32, pts: i64) {
        if util_major >= 60 {
            unsafe { (*(frame as *mut AvFrameHeaderV8)).pts = pts };
        } else {
            unsafe { (*(frame as *mut AvFrameHeaderPre8)).pts = pts };
        }
    }

    type FnAvVersion = unsafe extern "C" fn() -> c_uint;
    type FnAvCodecFindDecoderByName = unsafe extern "C" fn(*const c_char) -> *const c_void;
    type FnAvCodecAllocContext3 = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type FnAvCodecOpen2 =
        unsafe extern "C" fn(*mut c_void, *const c_void, *mut *mut c_void) -> c_int;
    type FnAvCodecFreeContext = unsafe extern "C" fn(*mut *mut c_void);
    type FnAvCodecFlushBuffers = unsafe extern "C" fn(*mut c_void);
    type FnAvCodecSendPacket = unsafe extern "C" fn(*mut c_void, *const c_void) -> c_int;
    type FnAvCodecReceiveFrame = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
    type FnAvPacketAlloc = unsafe extern "C" fn() -> *mut AvPacketHeader;
    type FnAvNewPacket = unsafe extern "C" fn(*mut AvPacketHeader, c_int) -> c_int;
    type FnAvPacketUnref = unsafe extern "C" fn(*mut AvPacketHeader);
    type FnAvPacketFree = unsafe extern "C" fn(*mut *mut AvPacketHeader);

    type FnAvFrameAlloc = unsafe extern "C" fn() -> *mut AvFrameHeader;
    type FnAvFrameClone = unsafe extern "C" fn(*const AvFrameHeader) -> *mut AvFrameHeader;
    type FnAvFrameUnref = unsafe extern "C" fn(*mut AvFrameHeader);
    type FnAvFrameFree = unsafe extern "C" fn(*mut *mut AvFrameHeader);
    type FnAvFrameCopyProps =
        unsafe extern "C" fn(*mut AvFrameHeader, *const AvFrameHeader) -> c_int;
    type FnAvFrameApplyCropping = unsafe extern "C" fn(*mut AvFrameHeader, c_int) -> c_int;
    type FnAvHwDeviceFindTypeByName = unsafe extern "C" fn(*const c_char) -> c_int;
    type FnAvHwDeviceCtxCreate = unsafe extern "C" fn(
        *mut *mut c_void,
        c_int,
        *const c_char,
        *mut c_void,
        c_int,
    ) -> c_int;
    type FnAvHwFrameTransferData =
        unsafe extern "C" fn(*mut AvFrameHeader, *const AvFrameHeader, c_int) -> c_int;
    type FnAvBufferRef = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type FnAvBufferUnref = unsafe extern "C" fn(*mut *mut c_void);
    type FnAvGetPixFmt = unsafe extern "C" fn(*const c_char) -> c_int;
    type FnAvOptFind = unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *const c_char,
        c_int,
        c_int,
    ) -> *const AvOptionPrefix;
    type FnAvOptSet =
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, c_int) -> c_int;
    type FnAvOptSetInt = unsafe extern "C" fn(*mut c_void, *const c_char, i64, c_int) -> c_int;

    /// Keeps a cloned FFmpeg VA-API `AVFrame` (along with its `VASurfaceID`, `AVHWFramesContext`,
    /// `VADisplay`, `libavutil`, and `libva` shared libraries) alive until the EGL presenter finishes
    /// sampling the exported DMA-BUF and drops the [`DmaBufSurfaceLease`].
    struct DmaBufKeepAlive {
        frame: *mut AvFrameHeader,
        free_fn: FnAvFrameFree,
        _libavutil: Arc<DlGuard>,
        _libva: Arc<DlGuard>,
    }

    // SAFETY: `frame` is an exclusively owned `av_frame_clone` handle only touched in `Drop`;
    // `av_frame_free` releases its internal atomic `AVBufferRef` refcounts safely from any thread.
    unsafe impl Send for DmaBufKeepAlive {}
    unsafe impl Sync for DmaBufKeepAlive {}

    impl Drop for DmaBufKeepAlive {
        fn drop(&mut self) {
            if !self.frame.is_null() {
                unsafe { (self.free_fn)(&mut self.frame) };
            }
        }
    }

    struct AvFrameGuard {
        ptr: *mut AvFrameHeader,
        free_fn: FnAvFrameFree,
    }

    impl Drop for AvFrameGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { (self.free_fn)(&mut self.ptr) };
            }
        }
    }

    struct AvPacketGuard {
        ptr: *mut AvPacketHeader,
        free_fn: FnAvPacketFree,
    }

    impl Drop for AvPacketGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { (self.free_fn)(&mut self.ptr) };
            }
        }
    }

    struct AvCodecCtxGuard {
        ptr: *mut c_void,
        free_fn: FnAvCodecFreeContext,
    }

    impl Drop for AvCodecCtxGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { (self.free_fn)(&mut self.ptr) };
            }
        }
    }

    struct AvBufferRefGuard {
        ptr: *mut c_void,
        unref_fn: FnAvBufferUnref,
    }

    impl Drop for AvBufferRefGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { (self.unref_fn)(&mut self.ptr) };
            }
        }
    }

    struct FrameUnrefGuard {
        frame: *mut AvFrameHeader,
        unref_fn: FnAvFrameUnref,
    }

    impl Drop for FrameUnrefGuard {
        fn drop(&mut self) {
            if !self.frame.is_null() {
                unsafe { (self.unref_fn)(self.frame) };
            }
        }
    }

    #[derive(Clone, Copy)]
    struct RuntimePixFmtIds {
        vaapi: c_int,
        nv12: c_int,
        p010le: c_int,
        yuv420p: c_int,
        yuv422p: c_int,
        yuv444p: c_int,
        yuvj420p: c_int,
        yuvj422p: c_int,
        yuvj444p: c_int,
        rgba: c_int,
        bgra: c_int,
    }

    impl RuntimePixFmtIds {
        fn resolve(get_fmt: FnAvGetPixFmt) -> Self {
            unsafe {
                Self {
                    vaapi: get_fmt(c"vaapi".as_ptr()),
                    nv12: get_fmt(c"nv12".as_ptr()),
                    p010le: get_fmt(c"p010le".as_ptr()),
                    yuv420p: get_fmt(c"yuv420p".as_ptr()),
                    yuv422p: get_fmt(c"yuv422p".as_ptr()),
                    yuv444p: get_fmt(c"yuv444p".as_ptr()),
                    yuvj420p: get_fmt(c"yuvj420p".as_ptr()),
                    yuvj422p: get_fmt(c"yuvj422p".as_ptr()),
                    yuvj444p: get_fmt(c"yuvj444p".as_ptr()),
                    rgba: get_fmt(c"rgba".as_ptr()),
                    bgra: get_fmt(c"bgra".as_ptr()),
                }
            }
        }

        fn to_raw_pixel_format(self, code: c_int) -> RawPixelFormat {
            if code == self.nv12 {
                RawPixelFormat::Nv12
            } else if self.p010le >= 0 && code == self.p010le {
                RawPixelFormat::P010
            } else if code == self.yuv420p {
                RawPixelFormat::Yuv420p
            } else if code == self.yuv422p {
                RawPixelFormat::Yuv422p
            } else if code == self.yuv444p {
                RawPixelFormat::Yuv444p
            } else if code == self.yuvj420p {
                RawPixelFormat::Yuvj420p
            } else if code == self.yuvj422p {
                RawPixelFormat::Yuvj422p
            } else if code == self.yuvj444p {
                RawPixelFormat::Yuvj444p
            } else if code == self.rgba {
                RawPixelFormat::Rgba
            } else if code == self.bgra {
                RawPixelFormat::Bgra
            } else {
                RawPixelFormat::Unsupported(code)
            }
        }
    }

    fn is_eagain(av_err: c_int) -> bool {
        av_err < 0
            && std::io::Error::from_raw_os_error(-av_err).kind()
                == std::io::ErrorKind::WouldBlock
    }

    /// Extract and validate `VADisplay` from FFmpeg's `AVBufferRef*` (`AVHWDeviceContext*` ->
    /// `AVVAAPIDeviceContext*`) across FFmpeg 4..8 (`libavutil` major 56..=60), verified by
    /// `type == vaapi_dev_type` and `vaDisplayIsValid(va_dpy) != 0`.
    unsafe fn extract_va_display_verified(
        hw_dev_buf: *mut c_void,
        vaapi_dev_type: c_int,
        util_major: u32,
        va_display_is_valid: FnVaDisplayIsValid,
    ) -> Result<*mut c_void, DecodeError> {
        if hw_dev_buf.is_null() {
            return Err(DecodeError::HardwareFailure("null AVBufferRef hw_dev".into()));
        }
        let dev_ctx = unsafe { (*(hw_dev_buf as *const AvBufferRefHeader)).data };
        if dev_ctx.is_null() {
            return Err(DecodeError::HardwareFailure(
                "null AVHWDeviceContext inside AVBufferRef".into(),
            ));
        }
        // FFmpeg 7/8 (`libavutil` >= 59) removed `AVHWDeviceInternal *internal` at offset 8,
        // placing `type` at offset 8 and `hwctx` at offset 16.
        // FFmpeg 4..6 (`libavutil` <= 58) place `type` at offset 16 and `hwctx` at offset 24.
        let (type_off, hwctx_off) = if util_major >= 59 {
            (8usize, 16usize)
        } else {
            (16usize, 24usize)
        };
        let actual_type = unsafe { *(dev_ctx.add(type_off) as *const c_int) };
        if actual_type != vaapi_dev_type {
            return Err(DecodeError::HardwareFailure(format!(
                "AVHWDeviceContext::type mismatch for libavutil {util_major}: got {actual_type}, expected {vaapi_dev_type}"
            )));
        }
        let va_hwctx = unsafe { *(dev_ctx.add(hwctx_off) as *const *mut c_void) };
        if va_hwctx.is_null() {
            return Err(DecodeError::HardwareFailure(
                "AVVAAPIDeviceContext hwctx pointer is null".into(),
            ));
        }
        let va_dpy = unsafe { *(va_hwctx as *const *mut c_void) };
        if va_dpy.is_null() || unsafe { va_display_is_valid(va_dpy) } == 0 {
            return Err(DecodeError::HardwareFailure(
                "extracted VADisplay failed vaDisplayIsValid verification".into(),
            ));
        }
        Ok(va_dpy)
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VaapiCodecKind {
        H264,
        Hevc,
    }

    struct VaapiZeroCopyState {
        va_dpy: *mut c_void,
        supported_modifiers: Arc<Vec<(u32, u64)>>,
        va_sync_surface: FnVaSyncSurface,
        va_export_surface_handle: FnVaExportSurfaceHandle,
        av_frame_clone: FnAvFrameClone,
        av_frame_free: FnAvFrameFree,
        libva: Arc<DlGuard>,
    }

    /// Core VA-API decoder shared by H.264 and HEVC (`VramHw` zero-copy DRM PRIME DMA-BUF
    /// export with `vaSyncSurface` + modifier filtering, plus `RamHw` transfer fallback).
    ///
    /// Field declaration order guarantees strict teardown:
    /// `sw_frame`/`hw_frame` -> `pkt` -> `avctx` -> `hw_dev` -> `dlclose(libavcodec, libavutil, libva)`.
    struct VaapiDecoderCore {
        sw_frame: AvFrameGuard,
        hw_frame: AvFrameGuard,
        pkt: AvPacketGuard,
        avctx: AvCodecCtxGuard,
        _hw_dev: AvBufferRefGuard,
        zero_copy: Option<VaapiZeroCopyState>,
        _libavcodec: DlGuard,
        libavutil: Arc<DlGuard>,

        codec: VaapiCodecKind,
        avcodec_flush_buffers: FnAvCodecFlushBuffers,
        avcodec_send_packet: FnAvCodecSendPacket,
        avcodec_receive_frame: FnAvCodecReceiveFrame,
        av_new_packet: FnAvNewPacket,
        av_packet_unref: FnAvPacketUnref,
        av_frame_unref: FnAvFrameUnref,
        av_frame_copy_props: FnAvFrameCopyProps,
        av_frame_apply_cropping: FnAvFrameApplyCropping,
        av_hwframe_transfer_data: FnAvHwFrameTransferData,

        util_major: u32,
        pix_fmts: RuntimePixFmtIds,
        vui_color: Option<BitstreamColorMeta>,
        hevc_param_sets: HevcParamSetTracker,
        last_accepted_pts_us: u64,
    }

    // SAFETY: All FFmpeg/VA-API contexts/frames/packets and `dlopen` handles are owned
    // exclusively by `VaapiDecoderCore` (`&mut self` access only) with strict RAII teardown.
    unsafe impl Send for VaapiDecoderCore {}

    impl VaapiDecoderCore {
        fn open(codec: VaapiCodecKind, gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            let probe = match codec {
                VaapiCodecKind::H264 => probe_vaapi_h264_device()?,
                VaapiCodecKind::Hevc => probe_vaapi_hevc_device()?,
            };
            let (libavcodec, libavutil_raw) = Self::open_ffmpeg_pair()?;
            let libavutil = Arc::new(libavutil_raw);

            let avcodec_version: FnAvVersion =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"avcodec_version")?) };
            let avutil_version: FnAvVersion =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"avutil_version")?) };
            let codec_major = (unsafe { avcodec_version() } >> 16) & 0xFF;
            let util_major = (unsafe { avutil_version() } >> 16) & 0xFF;
            if !matches!(
                (codec_major, util_major),
                (58, 56) | (59, 57) | (60, 58) | (61, 59) | (62, 60)
            ) {
                return Err(DecodeError::HardwareFailure(format!(
                    "unsupported or mismatched FFmpeg ABI pair (libavcodec major={codec_major}, libavutil major={util_major})"
                )));
            }

            let avcodec_find_decoder_by_name: FnAvCodecFindDecoderByName = unsafe {
                std::mem::transmute(libavcodec.sym_raw(c"avcodec_find_decoder_by_name")?)
            };
            let avcodec_alloc_context3: FnAvCodecAllocContext3 =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"avcodec_alloc_context3")?) };
            let avcodec_open2: FnAvCodecOpen2 =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"avcodec_open2")?) };
            let avcodec_free_context: FnAvCodecFreeContext =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"avcodec_free_context")?) };
            let avcodec_flush_buffers: FnAvCodecFlushBuffers =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"avcodec_flush_buffers")?) };
            let avcodec_send_packet: FnAvCodecSendPacket =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"avcodec_send_packet")?) };
            let avcodec_receive_frame: FnAvCodecReceiveFrame =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"avcodec_receive_frame")?) };
            let av_packet_alloc: FnAvPacketAlloc =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"av_packet_alloc")?) };
            let av_new_packet: FnAvNewPacket =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"av_new_packet")?) };
            let av_packet_unref: FnAvPacketUnref =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"av_packet_unref")?) };
            let av_packet_free: FnAvPacketFree =
                unsafe { std::mem::transmute(libavcodec.sym_raw(c"av_packet_free")?) };

            let av_frame_alloc: FnAvFrameAlloc =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_frame_alloc")?) };
            let av_frame_clone: FnAvFrameClone =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_frame_clone")?) };
            let av_frame_unref: FnAvFrameUnref =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_frame_unref")?) };
            let av_frame_free: FnAvFrameFree =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_frame_free")?) };
            let av_frame_copy_props: FnAvFrameCopyProps =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_frame_copy_props")?) };
            let av_frame_apply_cropping: FnAvFrameApplyCropping =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_frame_apply_cropping")?) };
            let av_hwdevice_find_type_by_name: FnAvHwDeviceFindTypeByName = unsafe {
                std::mem::transmute(libavutil.sym_raw(c"av_hwdevice_find_type_by_name")?)
            };
            let av_hwdevice_ctx_create: FnAvHwDeviceCtxCreate =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_hwdevice_ctx_create")?) };
            let av_hwframe_transfer_data: FnAvHwFrameTransferData =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_hwframe_transfer_data")?) };
            let av_buffer_ref: FnAvBufferRef =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_buffer_ref")?) };
            let av_buffer_unref: FnAvBufferUnref =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_buffer_unref")?) };
            let av_get_pix_fmt: FnAvGetPixFmt =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_get_pix_fmt")?) };
            let av_opt_find: FnAvOptFind =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_opt_find")?) };
            let av_opt_set: FnAvOptSet =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_opt_set")?) };
            let av_opt_set_int: FnAvOptSetInt =
                unsafe { std::mem::transmute(libavutil.sym_raw(c"av_opt_set_int")?) };

            let pix_fmts = RuntimePixFmtIds::resolve(av_get_pix_fmt);
            if pix_fmts.vaapi < 0 {
                return Err(DecodeError::HardwareFailure(
                    "loaded libavutil does not support VAAPI pixel format".into(),
                ));
            }
            let vaapi_dev_type = unsafe { av_hwdevice_find_type_by_name(c"vaapi".as_ptr()) };
            if vaapi_dev_type <= 0 {
                return Err(DecodeError::HardwareFailure(
                    "loaded libavutil does not support VAAPI hwdevice type".into(),
                ));
            }

            let device_cstr = CString::new(probe.device_path.as_str()).map_err(|_| {
                DecodeError::HardwareFailure("invalid VA-API DRM device path".into())
            })?;
            let mut hw_dev_raw: *mut c_void = ptr::null_mut();
            let hw_rc = unsafe {
                av_hwdevice_ctx_create(
                    &mut hw_dev_raw,
                    vaapi_dev_type,
                    device_cstr.as_ptr(),
                    ptr::null_mut(),
                    0,
                )
            };
            if hw_rc < 0 || hw_dev_raw.is_null() {
                return Err(DecodeError::HardwareFailure(format!(
                    "av_hwdevice_ctx_create(vaapi, {}) failed: {hw_rc}",
                    probe.device_path
                )));
            }
            let hw_dev = AvBufferRefGuard {
                ptr: hw_dev_raw,
                unref_fn: av_buffer_unref,
            };

            let zero_copy = match gpu_ctx {
                GpuDecodeContext::EglDmaBuf {
                    supported_modifiers,
                } if !supported_modifiers.is_empty() => {
                    let libva = Arc::new(DlGuard::open(c"libva.so.2")?);
                    let va_display_is_valid: FnVaDisplayIsValid =
                        unsafe { std::mem::transmute(libva.sym_raw(c"vaDisplayIsValid")?) };
                    let va_sync_surface: FnVaSyncSurface =
                        unsafe { std::mem::transmute(libva.sym_raw(c"vaSyncSurface")?) };
                    let va_export_surface_handle: FnVaExportSurfaceHandle = unsafe {
                        std::mem::transmute(libva.sym_raw(c"vaExportSurfaceHandle")?)
                    };
                    let va_dpy = unsafe {
                        extract_va_display_verified(
                            hw_dev.ptr,
                            vaapi_dev_type,
                            util_major,
                            va_display_is_valid,
                        )?
                    };
                    Some(VaapiZeroCopyState {
                        va_dpy,
                        supported_modifiers: Arc::clone(supported_modifiers),
                        va_sync_surface,
                        va_export_surface_handle,
                        av_frame_clone,
                        av_frame_free,
                        libva,
                    })
                }
                GpuDecodeContext::EglDmaBuf { .. } => {
                    return Err(DecodeError::HardwareFailure(
                        "EGL DMA-BUF context has empty supported_modifiers table".into(),
                    ));
                }
                GpuDecodeContext::None => None,
            };

            let decoder_name = match codec {
                VaapiCodecKind::H264 => c"h264",
                VaapiCodecKind::Hevc => c"hevc",
            };
            let av_codec = unsafe { avcodec_find_decoder_by_name(decoder_name.as_ptr()) };
            if av_codec.is_null() {
                return Err(DecodeError::HardwareFailure(format!(
                    "libavcodec does not ship {} decoder",
                    decoder_name.to_string_lossy()
                )));
            }
            let ctx_raw = unsafe { avcodec_alloc_context3(av_codec) };
            if ctx_raw.is_null() {
                return Err(DecodeError::HardwareFailure(format!(
                    "avcodec_alloc_context3({}) failed",
                    decoder_name.to_string_lossy()
                )));
            }
            let avctx = AvCodecCtxGuard {
                ptr: ctx_raw,
                free_fn: avcodec_free_context,
            };

            unsafe {
                let _ = av_opt_set(avctx.ptr, c"flags".as_ptr(), c"+low_delay".as_ptr(), 0);
                let _ = av_opt_set_int(avctx.ptr, c"threads".as_ptr(), 1, 0);
            }

            Self::attach_hw_device_ctx_verified(
                avctx.ptr,
                hw_dev.ptr,
                codec_major,
                av_opt_find,
                av_buffer_ref,
            )?;

            let open_rc = unsafe { avcodec_open2(avctx.ptr, av_codec, ptr::null_mut()) };
            if open_rc < 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "avcodec_open2({}+vaapi) failed: {open_rc}",
                    decoder_name.to_string_lossy()
                )));
            }

            let pkt_raw = unsafe { av_packet_alloc() };
            if pkt_raw.is_null() {
                return Err(DecodeError::HardwareFailure("av_packet_alloc failed".into()));
            }
            let pkt = AvPacketGuard {
                ptr: pkt_raw,
                free_fn: av_packet_free,
            };

            let hw_frame_raw = unsafe { av_frame_alloc() };
            let sw_frame_raw = unsafe { av_frame_alloc() };
            if hw_frame_raw.is_null() || sw_frame_raw.is_null() {
                if !hw_frame_raw.is_null() {
                    let mut p = hw_frame_raw;
                    unsafe { av_frame_free(&mut p) };
                }
                if !sw_frame_raw.is_null() {
                    let mut p = sw_frame_raw;
                    unsafe { av_frame_free(&mut p) };
                }
                return Err(DecodeError::HardwareFailure("av_frame_alloc failed".into()));
            }
            let hw_frame = AvFrameGuard {
                ptr: hw_frame_raw,
                free_fn: av_frame_free,
            };
            let sw_frame = AvFrameGuard {
                ptr: sw_frame_raw,
                free_fn: av_frame_free,
            };

            unsafe {
                const PROBE_PTS: i64 = 0x0123_4567_89AB_CDEF;
                let init_ok = (*hw_frame.ptr).format == -1
                    && (*hw_frame.ptr).width == 0
                    && (*hw_frame.ptr).height == 0
                    && read_av_frame_pts(hw_frame.ptr, util_major) == AV_NOPTS_VALUE
                    && read_av_frame_pts(sw_frame.ptr, util_major) == AV_NOPTS_VALUE;
                if !init_ok {
                    return Err(DecodeError::HardwareFailure(
                        "unexpected libavutil AVFrame ABI header layout".into(),
                    ));
                }
                write_av_frame_pts(hw_frame.ptr, util_major, PROBE_PTS);
                let cp_rc = av_frame_copy_props(sw_frame.ptr, hw_frame.ptr);
                let copied_pts = read_av_frame_pts(sw_frame.ptr, util_major);
                av_frame_unref(hw_frame.ptr);
                av_frame_unref(sw_frame.ptr);
                if cp_rc < 0 || copied_pts != PROBE_PTS {
                    return Err(DecodeError::HardwareFailure(format!(
                        "unexpected libavutil AVFrame::pts ABI offset for major {util_major}"
                    )));
                }
            }

            Ok(Self {
                sw_frame,
                hw_frame,
                pkt,
                avctx,
                _hw_dev: hw_dev,
                zero_copy,
                _libavcodec: libavcodec,
                libavutil,
                codec,
                avcodec_flush_buffers,
                avcodec_send_packet,
                avcodec_receive_frame,
                av_new_packet,
                av_packet_unref,
                av_frame_unref,
                av_frame_copy_props,
                av_frame_apply_cropping,
                av_hwframe_transfer_data,
                util_major,
                pix_fmts,
                vui_color: None,
                hevc_param_sets: HevcParamSetTracker::new(),
                last_accepted_pts_us: 0,
            })
        }

        fn tier(&self) -> DecoderTier {
            if self.zero_copy.is_some() {
                DecoderTier::VramHw
            } else {
                DecoderTier::RamHw
            }
        }

        fn video_codec(&self) -> VideoCodec {
            match self.codec {
                VaapiCodecKind::H264 => VideoCodec::H264,
                VaapiCodecKind::Hevc => VideoCodec::H265,
            }
        }

        fn open_ffmpeg_pair() -> Result<(DlGuard, DlGuard), DecodeError> {
            for &(codec_so, util_so) in FFMPEG_SONAME_PAIRS {
                if let (Ok(c), Ok(u)) = (DlGuard::open(codec_so), DlGuard::open(util_so)) {
                    return Ok((c, u));
                }
            }
            Err(DecodeError::HardwareFailure(
                "no compatible version-matched libavcodec/libavutil pair found for VA-API decode"
                    .into(),
            ))
        }

        fn attach_hw_device_ctx_verified(
            avctx: *mut c_void,
            hw_dev: *mut c_void,
            codec_major: u32,
            av_opt_find: FnAvOptFind,
            av_buffer_ref: FnAvBufferRef,
        ) -> Result<(), DecodeError> {
            let opt_flags = unsafe {
                av_opt_find(avctx, c"hwaccel_flags".as_ptr(), ptr::null(), 0, 0)
            };
            let opt_extra = unsafe {
                av_opt_find(avctx, c"extra_hw_frames".as_ptr(), ptr::null(), 0, 0)
            };
            let opt_crop = unsafe {
                av_opt_find(avctx, c"apply_cropping".as_ptr(), ptr::null(), 0, 0)
            };
            let opt_max_pixels = unsafe {
                av_opt_find(avctx, c"max_pixels".as_ptr(), ptr::null(), 0, 0)
            };
            if opt_flags.is_null()
                || opt_extra.is_null()
                || opt_crop.is_null()
                || opt_max_pixels.is_null()
            {
                return Err(DecodeError::HardwareFailure(
                    "libavcodec AVCodecContext missing required hwaccel/cropping AVOptions".into(),
                ));
            }
            let off_flags = unsafe { (*opt_flags).offset };
            let off_extra = unsafe { (*opt_extra).offset };
            let off_crop = unsafe { (*opt_crop).offset };
            let off_max_pixels = unsafe { (*opt_max_pixels).offset };
            let ptr_size = std::mem::size_of::<*mut c_void>();

            let (hw_dev_off, hw_frames_off) = resolve_ffmpeg_hw_device_ctx_offset(
                codec_major,
                off_max_pixels,
                off_flags,
                off_crop,
                off_extra,
                ptr_size,
            )?;

            let hw_dev_slot = unsafe { (avctx as *mut u8).add(hw_dev_off) as *mut *mut c_void };
            unsafe {
                if !(*hw_dev_slot).is_null() {
                    return Err(DecodeError::HardwareFailure(
                        "unexpected non-null hw_device_ctx slot in fresh AVCodecContext".into(),
                    ));
                }
                if let Some(frames_off) = hw_frames_off {
                    let hw_frames_slot = (avctx as *mut u8).add(frames_off) as *mut *mut c_void;
                    if !(*hw_frames_slot).is_null() {
                        return Err(DecodeError::HardwareFailure(
                            "unexpected non-null hw_frames_ctx slot in fresh AVCodecContext".into(),
                        ));
                    }
                }
            }

            let hw_ref = unsafe { av_buffer_ref(hw_dev) };
            if hw_ref.is_null() {
                return Err(DecodeError::HardwareFailure(
                    "av_buffer_ref(hw_device_ctx) returned null".into(),
                ));
            }
            unsafe {
                *hw_dev_slot = hw_ref;
            }
            Ok(())
        }

        fn color_meta(&self) -> (ColorSpace, ColorRange) {
            match self.vui_color {
                Some(meta) => (
                    if meta.color_space == ColorSpace::Unspecified {
                        ColorSpace::Bt601
                    } else {
                        meta.color_space
                    },
                    meta.color_range,
                ),
                None => (ColorSpace::Bt601, ColorRange::Limited),
            }
        }

        fn export_dmabuf_frame(
            &self,
            zc: &VaapiZeroCopyState,
            fallback_pts_us: u64,
        ) -> Result<DecodedVideoFrame, DecodeError> {
            let hw = unsafe { &*self.hw_frame.ptr };
            let surface_id = (hw.data[3] as usize) as u32;
            if surface_id == 0 || surface_id == u32::MAX {
                return Err(DecodeError::HardwareFailure(format!(
                    "invalid VA-API surface id in AVFrame::data[3]: {surface_id:#x}"
                )));
            }

            // CRITICAL: synchronize VA-API decode completion BEFORE exporting DMA-BUF!
            let sync_rc = unsafe { (zc.va_sync_surface)(zc.va_dpy, surface_id) };
            if sync_rc != VA_STATUS_SUCCESS {
                return Err(DecodeError::HardwareFailure(format!(
                    "vaSyncSurface({surface_id}) failed: status {sync_rc}"
                )));
            }

            let mut desc = VaDrmPrimeSurfaceDescriptor::default();
            let exp_rc = unsafe {
                (zc.va_export_surface_handle)(
                    zc.va_dpy,
                    surface_id,
                    VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2,
                    VA_EXPORT_SURFACE_READ_ONLY | VA_EXPORT_SURFACE_SEPARATE_LAYERS,
                    (&raw mut desc) as *mut c_void,
                )
            };
            // IMMEDIATELY wrap ALL exported fds >= 0 in RAII `OwnedFd` BEFORE any validation
            // or early return so ZERO file descriptors can EVER leak on any error path!
            let mut objects = Vec::with_capacity(4);
            for obj in desc.objects.iter().take((desc.num_objects as usize).min(4)) {
                if obj.fd >= 0 {
                    // SAFETY: `vaExportSurfaceHandle` transferred ownership of this freshly dup'd
                    // DRM PRIME file descriptor to the caller.
                    let owned = unsafe { OwnedFd::from_raw_fd(obj.fd) };
                    objects.push(DmaBufObject {
                        fd: owned,
                        size: obj.size,
                        drm_format_modifier: obj.drm_format_modifier,
                    });
                }
            }
            if exp_rc != VA_STATUS_SUCCESS {
                return Err(DecodeError::HardwareFailure(format!(
                    "vaExportSurfaceHandle(DRM_PRIME_2) failed: status {exp_rc}"
                )));
            }
            if desc.num_objects == 0
                || desc.num_objects > 4
                || objects.len() != desc.num_objects as usize
                || desc.num_layers == 0
                || desc.num_layers > 4
            {
                return Err(DecodeError::HardwareFailure(format!(
                    "invalid VA-API DRM PRIME descriptor geometry (objects={}, layers={})",
                    desc.num_objects, desc.num_layers
                )));
            }

            let layout = match desc.fourcc {
                DRM_FORMAT_NV12 => PixelLayout::Nv12,
                DRM_FORMAT_P010 => PixelLayout::P010,
                other => return Err(DecodeError::UnsupportedPixFmt(other as i32)),
            };

            // Filter EVERY exported object's `(fourcc, modifier)` against EGL presenter's
            // supported modifier table BEFORE accepting zero-copy `VramHw`!
            for obj in &objects {
                if !dmabuf_modifier_supported(
                    &zc.supported_modifiers,
                    desc.fourcc,
                    obj.drm_format_modifier,
                ) {
                    return Err(DecodeError::HardwareFailure(format!(
                        "VA-API DMA-BUF (fourcc=0x{:08x}, mod=0x{:016x}) unsupported by EGL presenter",
                        desc.fourcc, obj.drm_format_modifier
                    )));
                }
            }

            let mut planes = Vec::with_capacity(4);
            for layer in &desc.layers[..desc.num_layers as usize] {
                let np = (layer.num_planes as usize).min(4);
                for p in 0..np {
                    let obj_idx = layer.object_index[p];
                    if (obj_idx as usize) >= objects.len() {
                        return Err(DecodeError::HardwareFailure(format!(
                            "VA-API DMA-BUF layer plane references out-of-range object {obj_idx}"
                        )));
                    }
                    planes.push(DmaBufPlane {
                        object_index: obj_idx,
                        offset: layer.offset[p],
                        pitch: layer.pitch[p],
                    });
                }
            }
            if planes.is_empty() {
                return Err(DecodeError::HardwareFailure(
                    "VA-API DMA-BUF export returned zero planes".into(),
                ));
            }

            let coded_w = desc.width;
            let coded_h = desc.height;
            let display_w = u32::try_from(hw.width)
                .ok()
                .filter(|&w| w > 0)
                .unwrap_or(coded_w)
                .min(coded_w);
            let display_h = u32::try_from(hw.height)
                .ok()
                .filter(|&h| h > 0)
                .unwrap_or(coded_h)
                .min(coded_h);
            if coded_w == 0 || coded_h == 0 || display_w == 0 || display_h == 0 {
                return Err(DecodeError::InvalidDimensions {
                    width: display_w,
                    height: display_h,
                });
            }

            // Pin cloned VA-API `AVFrame` inside `DmaBufKeepAlive` so FFmpeg does not recycle
            // this `VASurfaceID` while the EGL presenter is still sampling the DMA-BUF!
            let cloned = unsafe { (zc.av_frame_clone)(self.hw_frame.ptr) };
            if cloned.is_null() {
                return Err(DecodeError::HardwareFailure(
                    "av_frame_clone failed while pinning VA-API DMA-BUF surface".into(),
                ));
            }
            let keepalive = DmaBufKeepAlive {
                frame: cloned,
                free_fn: zc.av_frame_free,
                _libavutil: Arc::clone(&self.libavutil),
                _libva: Arc::clone(&zc.libva),
            };

            let frame_pts = unsafe { read_av_frame_pts(self.hw_frame.ptr, self.util_major) };
            let out_pts_us = if frame_pts != AV_NOPTS_VALUE && frame_pts >= 0 {
                frame_pts as u64
            } else {
                fallback_pts_us
            };
            let primary_mod = objects[0].drm_format_modifier;
            let (color_space, color_range) = self.color_meta();
            let lease = DmaBufSurfaceLease::new(
                desc.fourcc,
                primary_mod,
                coded_w,
                coded_h,
                0,
                0,
                display_w,
                display_h,
                objects,
                planes,
                Some(Box::new(keepalive)),
            );
            Ok(DecodedVideoFrame::from_gpu_backing(
                display_w,
                display_h,
                layout,
                color_space,
                color_range,
                out_pts_us,
                0,
                DecodedFrameBacking::DmaBuf(lease),
            ))
        }

        fn extract_sw_frame(
            &self,
            fallback_pts_us: u64,
        ) -> Result<DecodedVideoFrame, DecodeError> {
            let sw = unsafe { &*self.sw_frame.ptr };
            let width = u32::try_from(sw.width).map_err(|_| DecodeError::InvalidDimensions {
                width: 0,
                height: 0,
            })?;
            let height = u32::try_from(sw.height).map_err(|_| DecodeError::InvalidDimensions {
                width,
                height: 0,
            })?;
            if width == 0 || height == 0 {
                return Err(DecodeError::InvalidDimensions { width, height });
            }

            let frame_pts = unsafe { read_av_frame_pts(self.sw_frame.ptr, self.util_major) };
            let out_pts_us = if frame_pts != AV_NOPTS_VALUE && frame_pts >= 0 {
                frame_pts as u64
            } else {
                fallback_pts_us
            };

            let raw_fmt = self.pix_fmts.to_raw_pixel_format(sw.format);
            let (color_space, declared_range) = self.color_meta();

            let mut ptrs = Vec::with_capacity(3);
            for idx in 0..3 {
                let p = sw.data[idx];
                let ls = sw.linesize[idx];
                if p.is_null() {
                    break;
                }
                if ls < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "invalid negative VA-API transferred plane {idx} linesize={ls}"
                    )));
                }
                ptrs.push(RawPlanePtr {
                    base_ptr: p as *const u8,
                    stride: ls as usize,
                    plane_rows: None,
                    byte_limit: None,
                });
            }

            unsafe {
                decoded_frame_from_raw_plane_ptrs_cropped(
                    raw_fmt,
                    color_space,
                    declared_range,
                    0,
                    0,
                    width,
                    height,
                    out_pts_us,
                    &ptrs,
                )
            }
        }

        fn drain_frames(
            &mut self,
            fallback_pts_us: u64,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let mut latest: Option<DecodedVideoFrame> = None;
            for _ in 0..8 {
                let rc = unsafe {
                    (self.avcodec_receive_frame)(self.avctx.ptr, self.hw_frame.ptr as *mut c_void)
                };
                if is_eagain(rc) || rc == AVERROR_EOF {
                    break;
                }
                if rc < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "avcodec_receive_frame(vaapi) failed: {rc}"
                    )));
                }
                let _hw_unref = FrameUnrefGuard {
                    frame: self.hw_frame.ptr,
                    unref_fn: self.av_frame_unref,
                };
                let hw_fmt = unsafe { (*self.hw_frame.ptr).format };
                if hw_fmt != self.pix_fmts.vaapi {
                    return Err(DecodeError::HardwareFailure(format!(
                        "libavcodec did not output VAAPI hardware surface (got pix_fmt={hw_fmt}, expected={})",
                        self.pix_fmts.vaapi
                    )));
                }

                if let Some(ref zc) = self.zero_copy {
                    latest = Some(self.export_dmabuf_frame(zc, fallback_pts_us)?);
                    continue;
                }

                let _sw_unref = FrameUnrefGuard {
                    frame: self.sw_frame.ptr,
                    unref_fn: self.av_frame_unref,
                };
                let xfer_rc = unsafe {
                    (self.av_hwframe_transfer_data)(self.sw_frame.ptr, self.hw_frame.ptr, 0)
                };
                if xfer_rc < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "av_hwframe_transfer_data(vaapi) failed: {xfer_rc}"
                    )));
                }
                let props_rc =
                    unsafe { (self.av_frame_copy_props)(self.sw_frame.ptr, self.hw_frame.ptr) };
                if props_rc < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "av_frame_copy_props(vaapi) failed: {props_rc}"
                    )));
                }
                let crop_rc = unsafe {
                    (self.av_frame_apply_cropping)(self.sw_frame.ptr, AV_FRAME_CROP_UNALIGNED)
                };
                if crop_rc < 0 {
                    return Err(DecodeError::HardwareFailure(format!(
                        "av_frame_apply_cropping(vaapi) failed: {crop_rc}"
                    )));
                }
                latest = Some(self.extract_sw_frame(fallback_pts_us)?);
            }
            Ok(latest)
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            let effective_packet_owned: Option<Vec<u8>> = match self.codec {
                VaapiCodecKind::H264 => {
                    match inspect_h264_sps_vui_color(packet) {
                        SpsColorParseResult::SpsWithColor(meta) => self.vui_color = Some(meta),
                        SpsColorParseResult::SpsWithoutColor => self.vui_color = None,
                        SpsColorParseResult::NoSpsPresent => {}
                    }
                    None
                }
                VaapiCodecKind::Hevc => {
                    if let Some(meta) = inspect_hevc_sps_meta(packet) {
                        self.vui_color = meta.vui_color;
                    }
                    let parsed = parse_hevc_annexb_to_hvcc(packet)?;
                    let _ = self.hevc_param_sets.update(&parsed);
                    Some(self.hevc_param_sets.ensure_annexb_param_sets(packet, &parsed))
                }
            };
            let feed = effective_packet_owned.as_deref().unwrap_or(packet);

            let len = c_int::try_from(feed.len()).map_err(|_| {
                DecodeError::RecoverableStreamError("packet exceeds FFmpeg c_int limit".into())
            })?;
            unsafe { (self.av_packet_unref)(self.pkt.ptr) };
            let alloc_rc = unsafe { (self.av_new_packet)(self.pkt.ptr, len) };
            if alloc_rc < 0 {
                return Err(DecodeError::HardwareFailure(format!(
                    "av_new_packet({len}) failed: {alloc_rc}"
                )));
            }
            unsafe {
                let pkt = &mut *self.pkt.ptr;
                if pkt.size != len || pkt.data.is_null() {
                    (self.av_packet_unref)(self.pkt.ptr);
                    return Err(DecodeError::HardwareFailure(
                        "unexpected libavcodec AVPacket ABI layout".into(),
                    ));
                }
                ptr::copy_nonoverlapping(feed.as_ptr(), pkt.data, feed.len());
                let ts = i64::try_from(pts_us).unwrap_or(i64::MAX);
                pkt.pts = ts;
                pkt.dts = ts;
            }

            let mut send_rc = unsafe {
                (self.avcodec_send_packet)(self.avctx.ptr, self.pkt.ptr as *const c_void)
            };
            let mut pre_drained = None;
            if is_eagain(send_rc) {
                pre_drained = self.drain_frames(self.last_accepted_pts_us)?;
                send_rc = unsafe {
                    (self.avcodec_send_packet)(self.avctx.ptr, self.pkt.ptr as *const c_void)
                };
            }
            unsafe { (self.av_packet_unref)(self.pkt.ptr) };

            if send_rc < 0 {
                if !is_keyframe && send_rc == AVERROR_INVALIDDATA {
                    return Err(DecodeError::RecoverableStreamError(format!(
                        "VA-API bitstream error on non-keyframe: {send_rc}"
                    )));
                }
                return Err(DecodeError::HardwareFailure(format!(
                    "avcodec_send_packet(vaapi) failed: {send_rc}"
                )));
            }
            self.last_accepted_pts_us = pts_us;

            let drained = self.drain_frames(pts_us)?;
            Ok(drained.or(pre_drained))
        }

        fn reset(&mut self) {
            self.vui_color = None;
            self.last_accepted_pts_us = 0;
            unsafe {
                (self.avcodec_flush_buffers)(self.avctx.ptr);
            }
        }
    }

    /// Native Linux GPU H.264 decoder backed by verified VA-API DRM hardware
    /// (`VramHw` zero-copy DMA-BUF export + `RamHw` fallback).
    pub struct VaapiH264Decoder {
        core: VaapiDecoderCore,
    }

    impl VaapiH264Decoder {
        pub fn new() -> Result<Self, DecodeError> {
            Self::new_with_gpu_context(&GpuDecodeContext::None)
        }

        pub fn new_with_gpu_context(gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            Ok(Self {
                core: VaapiDecoderCore::open(VaapiCodecKind::H264, gpu_ctx)?,
            })
        }
    }

    impl VideoDecoderBackend for VaapiH264Decoder {
        fn backend_id(&self) -> DecoderBackendId {
            DecoderBackendId::VaApi
        }

        fn codec(&self) -> VideoCodec {
            self.core.video_codec()
        }

        fn tier(&self) -> DecoderTier {
            self.core.tier()
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            self.core.decode(packet, pts_us, is_keyframe)
        }

        fn reset(&mut self) {
            self.core.reset();
        }
    }

    /// Native Linux GPU HEVC (H.265 Main / Main10) decoder backed by verified VA-API DRM
    /// hardware (`VramHw` zero-copy DMA-BUF export + `RamHw` NV12/P010 fallback).
    pub struct VaapiHevcDecoder {
        core: VaapiDecoderCore,
    }

    impl VaapiHevcDecoder {
        pub fn new() -> Result<Self, DecodeError> {
            Self::new_with_gpu_context(&GpuDecodeContext::None)
        }

        pub fn new_with_gpu_context(gpu_ctx: &GpuDecodeContext) -> Result<Self, DecodeError> {
            Ok(Self {
                core: VaapiDecoderCore::open(VaapiCodecKind::Hevc, gpu_ctx)?,
            })
        }
    }

    impl VideoDecoderBackend for VaapiHevcDecoder {
        fn backend_id(&self) -> DecoderBackendId {
            DecoderBackendId::VaApi
        }

        fn codec(&self) -> VideoCodec {
            self.core.video_codec()
        }

        fn tier(&self) -> DecoderTier {
            self.core.tier()
        }

        fn decode(
            &mut self,
            packet: &[u8],
            pts_us: u64,
            is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            self.core.decode(packet, pts_us, is_keyframe)
        }

        fn reset(&mut self) {
            self.core.reset();
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_vaapi::{
    VaapiH264Decoder, VaapiHevcDecoder, VaapiProbeInfo, probe_vaapi_h264_device,
    probe_vaapi_hevc_device,
};

/// Probe the exact list of [`VideoCodec`]s supported by this host + build + [`GpuDecodeContext`],
/// in preference order (H.264 baseline always included when decodable; HEVC included only when
/// native hardware HEVC decode is verified available; VP9 included only when static or validated
/// dynamic `libvpx` decode is available).
pub fn probe_supported_codecs(gpu_ctx: &GpuDecodeContext) -> Vec<VideoCodec> {
    let mut out = Vec::with_capacity(3);

    // 1. H.264 baseline (HW or OpenH264 SW).
    #[cfg(feature = "openh264-decode")]
    {
        out.push(VideoCodec::H264);
    }
    #[cfg(not(feature = "openh264-decode"))]
    {
        if DefaultDecoderFactory::open_native_h264_hw(gpu_ctx).is_ok()
            || DefaultDecoderFactory::open_native_h264_hw(&GpuDecodeContext::None).is_ok()
        {
            out.push(VideoCodec::H264);
        }
    }

    // 2. HEVC (H.265) hardware decode probe.
    if DefaultDecoderFactory::is_native_hevc_hw_supported(gpu_ctx) {
        out.push(VideoCodec::H265);
    }

    // 3. VP9 (4:2:0 / 4:2:2 / 4:4:4) software decode probe (validates dlopen/ABI before advertising).
    if Vp9DecoderBackend::is_available() {
        out.push(VideoCodec::Vp9);
    }

    out
}

/// Default cross-platform factory pairing native GPU hardware H.264 & HEVC decode
/// (`VideoToolbox` on macOS, `Media Foundation D3D11/DXVA` on Windows, `VA-API`
/// on Linux) at [`DecoderTier::VramHw`] (when presenter provides [`GpuDecodeContext`])
/// and [`DecoderTier::RamHw`], plus automatic single-display fallback to
/// [`OpenH264DecoderBackend`] (H.264) and [`Vp9DecoderBackend`] (VP9 4:4:4) at
/// [`DecoderTier::RamSw`].
#[derive(Debug)]
pub struct DefaultDecoderFactory {
    gpu_context: parking_lot::Mutex<GpuDecodeContext>,
}

impl Default for DefaultDecoderFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultDecoderFactory {
    pub fn new() -> Self {
        Self {
            gpu_context: parking_lot::Mutex::new(GpuDecodeContext::None),
        }
    }

    pub fn with_gpu_context(gpu_context: GpuDecodeContext) -> Self {
        Self {
            gpu_context: parking_lot::Mutex::new(gpu_context),
        }
    }

    pub fn gpu_context(&self) -> GpuDecodeContext {
        self.gpu_context.lock().clone()
    }

    /// Preferred HW backend identifier on the current host OS.
    pub const fn platform_hw_backend_id() -> DecoderBackendId {
        #[cfg(target_os = "macos")]
        {
            DecoderBackendId::VideoToolbox
        }
        #[cfg(target_os = "windows")]
        {
            DecoderBackendId::D3d11Va
        }
        #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
        {
            DecoderBackendId::VaApi
        }
    }

    fn open_native_h264_hw(
        gpu_ctx: &GpuDecodeContext,
    ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
        #[cfg(target_os = "macos")]
        {
            Ok(Box::new(VideoToolboxH264Decoder::new_with_gpu_context(
                gpu_ctx,
            )?))
        }
        #[cfg(target_os = "windows")]
        {
            Ok(Box::new(MediaFoundationH264Decoder::new_with_gpu_context(
                gpu_ctx,
            )?))
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Box::new(VaapiH264Decoder::new_with_gpu_context(gpu_ctx)?))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = gpu_ctx;
            Err(DecodeError::HardwareFailure(format!(
                "native H.264 hardware backend {:?} unsupported on this target OS",
                Self::platform_hw_backend_id()
            )))
        }
    }

    fn open_native_hevc_hw(
        gpu_ctx: &GpuDecodeContext,
    ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
        #[cfg(target_os = "macos")]
        {
            Ok(Box::new(VideoToolboxHevcDecoder::new_with_gpu_context(
                gpu_ctx,
            )?))
        }
        #[cfg(target_os = "windows")]
        {
            Ok(Box::new(MediaFoundationHevcDecoder::new_with_gpu_context(
                gpu_ctx,
            )?))
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Box::new(VaapiHevcDecoder::new_with_gpu_context(gpu_ctx)?))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = gpu_ctx;
            Err(DecodeError::HardwareFailure(format!(
                "native HEVC hardware backend {:?} unsupported on this target OS",
                Self::platform_hw_backend_id()
            )))
        }
    }

    fn is_native_hevc_hw_supported(_gpu_ctx: &GpuDecodeContext) -> bool {
        #[cfg(target_os = "macos")]
        {
            VideoToolboxHevcDecoder::is_hardware_supported()
        }
        #[cfg(target_os = "windows")]
        {
            MediaFoundationHevcDecoder::is_hardware_supported()
        }
        #[cfg(target_os = "linux")]
        {
            probe_vaapi_hevc_device().is_ok()
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            false
        }
    }

    /// Video codecs actually decodable by [`DefaultDecoderFactory`] in this build.
    pub fn supported_codecs() -> Vec<VideoCodec> {
        probe_supported_codecs(&GpuDecodeContext::None)
    }
}

impl DecoderFactory for DefaultDecoderFactory {
    fn open(
        &self,
        codec: VideoCodec,
        tier: DecoderTier,
    ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
        match (codec, tier) {
            (VideoCodec::H264, DecoderTier::VramHw) => {
                let ctx = self.gpu_context.lock().clone();
                if !ctx.is_gpu_enabled() {
                    return Err(DecodeError::HardwareFailure(
                        "VramHw H.264 requires an active presenter GpuDecodeContext".into(),
                    ));
                }
                Self::open_native_h264_hw(&ctx)
            }
            (VideoCodec::H264, DecoderTier::RamHw) => {
                Self::open_native_h264_hw(&GpuDecodeContext::None)
            }
            #[cfg(feature = "openh264-decode")]
            (VideoCodec::H264, DecoderTier::RamSw) => Ok(Box::new(OpenH264DecoderBackend::new()?)),
            (VideoCodec::H265, DecoderTier::VramHw) => {
                let ctx = self.gpu_context.lock().clone();
                if !ctx.is_gpu_enabled() {
                    return Err(DecodeError::HardwareFailure(
                        "VramHw HEVC requires an active presenter GpuDecodeContext".into(),
                    ));
                }
                Self::open_native_hevc_hw(&ctx)
            }
            (VideoCodec::H265, DecoderTier::RamHw) => {
                Self::open_native_hevc_hw(&GpuDecodeContext::None)
            }
            (VideoCodec::Vp9, DecoderTier::RamSw) => Ok(Box::new(Vp9DecoderBackend::new()?)),
            (c, DecoderTier::VramHw | DecoderTier::RamHw) => Err(DecodeError::HardwareFailure(
                format!(
                    "hardware backend {:?} unavailable for {:?} tier {:?} in this build",
                    Self::platform_hw_backend_id(),
                    c,
                    tier
                ),
            )),
            (c, DecoderTier::RamSw) => Err(DecodeError::NoViableDecoder { codec: c }),
        }
    }

    fn rebind_gpu_context(&mut self, new_ctx: GpuDecodeContext) {
        *self.gpu_context.lock() = new_ctx;
    }
}

/// Input hints passed alongside an encoded packet to [`DisplayDecoderPipeline::decode`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PacketDecodeMeta {
    pub pts_us: u64,
    pub is_keyframe: bool,
    pub intra_refresh: bool,
    pub hevc_zero_refs_recovery: bool,
}

/// Tuple identifying the active decoder rung `(codec, tier, backend_id)`.
pub type ActiveDecoderSpec = (VideoCodec, DecoderTier, DecoderBackendId);

/// Outcome of one [`DisplayDecoderPipeline::decode`] invocation.
#[derive(Debug)]
pub struct PipelineDecodeOutcome {
    pub frame: Option<DecodedVideoFrame>,
    /// True if caller should emit a coalesced PLI + `rc:keyframe` request.
    pub request_keyframe: bool,
    /// True when the pipeline reset the active decoder DPB / re-armed its IDR gate
    /// (e.g. on recoverable bitstream error or backend escalation), so callers MUST
    /// invalidate any previously decoded base-frame tile eligibility (R6-P1-06).
    pub decoder_reset: bool,
    /// Set when the pipeline demoted to a lower tier or simpler codec.
    pub escalated_to: Option<ActiveDecoderSpec>,
    /// Set when all tiers for the current codec failed and caller must renegotiate
    /// a simpler codec with the remote host.
    pub request_codec_fallback: Option<VideoCodec>,
}

/// Per-display progressive decoding pipeline managing `VRAM HW -> RAM HW -> RAM SW -> Codec`
/// fallback, zero-frame stall detection, and `wait_for_key` continuity across resets.
pub struct DisplayDecoderPipeline<F: DecoderFactory = DefaultDecoderFactory> {
    factory: F,
    codec: VideoCodec,
    exclusions: DisplayDecoderExclusions,
    backend: Option<Box<dyn VideoDecoderBackend>>,
    awaiting_keyframe: bool,
    no_frame_count: u32,
    no_frame_keyframe_count: u32,
    /// Delta packets gated while `awaiting_keyframe == true` AFTER at least one
    /// keyframe already produced 0 frames, preventing startup stall deadlock.
    gated_non_keyframe_count: u32,
    startup_stall_since: Option<Instant>,
    hevc_zero_refs_rounds: u32,
    sw_transfer: SwTransferBuffer,
}

impl DisplayDecoderPipeline<DefaultDecoderFactory> {
    pub fn new_default(codec: VideoCodec) -> Result<Self, DecodeError> {
        Self::with_factory(codec, DefaultDecoderFactory::new())
    }

    /// Initialize the default cross-platform decoder pipeline bound to a presenter's
    /// [`GpuDecodeContext`] so `DecoderTier::VramHw` zero-copy decode is attempted first.
    pub fn new_with_gpu_context(
        codec: VideoCodec,
        gpu_context: GpuDecodeContext,
    ) -> Result<Self, DecodeError> {
        Self::with_factory(codec, DefaultDecoderFactory::with_gpu_context(gpu_context))
    }
}

impl<F: DecoderFactory> DisplayDecoderPipeline<F> {
    pub fn with_factory(codec: VideoCodec, factory: F) -> Result<Self, DecodeError> {
        let mut pipe = Self {
            factory,
            codec,
            exclusions: DisplayDecoderExclusions::default(),
            backend: None,
            awaiting_keyframe: true,
            no_frame_count: 0,
            no_frame_keyframe_count: 0,
            gated_non_keyframe_count: 0,
            startup_stall_since: None,
            hevc_zero_refs_rounds: 0,
            sw_transfer: SwTransferBuffer::new(),
        };
        // Exact-codec initialization: NEVER silently substitute a different codec!
        pipe.open_exact_codec(codec)?;
        Ok(pipe)
    }

    pub fn is_exhausted(&self) -> bool {
        self.backend.is_none()
    }

    /// Reconfigure the pipeline for the exact wire codec announced by the host
    /// (preserving per-display exclusions already learned for that codec).
    ///
    /// Fails closed with [`DecodeError::NoViableDecoder`] if no decoder tier supports
    /// `codec` — NEVER silently substitutes a different codec!
    pub fn switch_codec(&mut self, codec: VideoCodec) -> Result<ActiveDecoderSpec, DecodeError> {
        if self.codec == codec
            && let Some(active) = self.backend.as_ref()
        {
            return Ok((self.codec, active.tier(), active.backend_id()));
        }
        self.codec = codec;
        self.backend = None;
        self.open_exact_codec(codec)
    }

    pub fn codec(&self) -> VideoCodec {
        self.codec
    }

    pub fn exclusions(&self) -> &DisplayDecoderExclusions {
        &self.exclusions
    }

    pub fn active_tier(&self) -> Option<DecoderTier> {
        self.backend.as_ref().map(|b| b.tier())
    }

    pub fn active_backend_id(&self) -> Option<DecoderBackendId> {
        self.backend.as_ref().map(|b| b.backend_id())
    }

    /// Accurate active backend name reported for telemetry (`"videotoolbox-hw"`,
    /// `"mf-d3d11-hw"`, `"vaapi-hw"`, `"openh264-sw"`, etc.).
    pub fn active_backend_name(&self) -> Option<&'static str> {
        self.backend.as_ref().map(|b| b.backend_name())
    }

    pub fn is_awaiting_keyframe(&self) -> bool {
        self.awaiting_keyframe
    }

    pub fn no_frame_count(&self) -> u32 {
        self.no_frame_count
    }

    pub fn no_frame_keyframe_count(&self) -> u32 {
        self.no_frame_keyframe_count
    }

    pub fn sw_transfer_mut(&mut self) -> &mut SwTransferBuffer {
        &mut self.sw_transfer
    }

    /// Reset active decoder (e.g., on display geometry change) while preserving
    /// display-local exclusions AND keeping `awaiting_keyframe = true`.
    pub fn reset_decoder(&mut self) {
        if let Some(b) = self.backend.as_mut() {
            b.reset();
        }
        self.awaiting_keyframe = true;
        self.no_frame_count = 0;
        self.no_frame_keyframe_count = 0;
        self.gated_non_keyframe_count = 0;
        self.startup_stall_since = None;
        self.hevc_zero_refs_rounds = 0;
    }

    /// Rebind the underlying GPU device context (e.g., after Windows `DXGI_ERROR_DEVICE_REMOVED`),
    /// dropping the old decoder backend, clearing `VramHw` exclusions, re-arming the IDR gate,
    /// and opening the highest viable decoder tier on the new GPU context.
    pub fn rebind_gpu_context(
        &mut self,
        new_ctx: GpuDecodeContext,
    ) -> Result<ActiveDecoderSpec, DecodeError> {
        self.backend = None;
        self.factory.rebind_gpu_context(new_ctx);
        self.exclusions.clear_tier(DecoderTier::VramHw);
        self.awaiting_keyframe = true;
        self.open_exact_codec(self.codec)
    }

    /// Open the highest non-excluded tier for the EXACT requested `codec` without
    /// falling back to a different wire codec.
    fn open_exact_codec(&mut self, codec: VideoCodec) -> Result<ActiveDecoderSpec, DecodeError> {
        self.codec = codec;
        while let Some(tier) = self.exclusions.next_tier(codec) {
            match self.factory.open(codec, tier) {
                Ok(backend) => {
                    let id = backend.backend_id();
                    self.backend = Some(backend);
                    self.no_frame_count = 0;
                    self.no_frame_keyframe_count = 0;
                    self.gated_non_keyframe_count = 0;
                    self.startup_stall_since = None;
                    self.hevc_zero_refs_rounds = 0;
                    // Always preserve `wait_for_key` across decoder swaps.
                    self.awaiting_keyframe = true;
                    return Ok((codec, tier, id));
                }
                Err(_) => {
                    self.exclusions.mark_excluded(codec, tier);
                }
            }
        }
        self.backend = None;
        Err(DecodeError::NoViableDecoder { codec })
    }

    /// Open the best available tier for `self.codec`, or descend to a simpler
    /// `fallback_codec()` ONLY during runtime escalation when all tiers of the current
    /// codec have failed (caller MUST renegotiate the wire codec before decoding!).
    fn open_with_codec_fallback(&mut self) -> Result<ActiveDecoderSpec, DecodeError> {
        loop {
            match self.open_exact_codec(self.codec) {
                Ok(spec) => return Ok(spec),
                Err(_) => {
                    if let Some(next_codec) = self.codec.fallback_codec() {
                        self.codec = next_codec;
                        continue;
                    }
                    self.backend = None;
                    return Err(DecodeError::NoViableDecoder { codec: self.codec });
                }
            }
        }
    }

    /// Demote the active `(codec, tier)` strictly on THIS display and open the next
    /// rung on the ladder.
    fn escalate(&mut self) -> Result<(ActiveDecoderSpec, Option<VideoCodec>), DecodeError> {
        let prev_codec = self.codec;
        if let Some(active) = self.backend.take() {
            self.exclusions.mark_excluded(active.codec(), active.tier());
        }
        let next = self.open_with_codec_fallback()?;
        let codec_changed = (next.0 != prev_codec).then_some(next.0);
        Ok((next, codec_changed))
    }

    fn record_zero_frame_outcome(
        &mut self,
        meta: PacketDecodeMeta,
    ) -> Result<PipelineDecodeOutcome, DecodeError> {
        // Ignore intra-refresh and bounded HEVC zero-refs recovery (<= 3 rounds).
        if meta.intra_refresh {
            return Ok(PipelineDecodeOutcome {
                frame: None,
                request_keyframe: false,
                decoder_reset: false,
                escalated_to: None,
                request_codec_fallback: None,
            });
        }
        if meta.hevc_zero_refs_recovery
            && self.hevc_zero_refs_rounds < MAX_HEVC_ZERO_REFS_RECOVERY_ROUNDS
        {
            self.hevc_zero_refs_rounds += 1;
            return Ok(PipelineDecodeOutcome {
                frame: None,
                request_keyframe: true,
                decoder_reset: false,
                escalated_to: None,
                request_codec_fallback: None,
            });
        }

        self.no_frame_count = self.no_frame_count.saturating_add(1);
        if meta.is_keyframe {
            self.no_frame_keyframe_count = self.no_frame_keyframe_count.saturating_add(1);
            if self.awaiting_keyframe {
                self.startup_stall_since.get_or_insert_with(Instant::now);
            }
        }

        let should_escalate = self.no_frame_keyframe_count >= MAX_NO_FRAME_KEYFRAME_COUNTER
            || self.no_frame_count >= MAX_NO_FRAME_COUNTER;

        if should_escalate {
            let (next, codec_fallback) = self.escalate()?;
            return Ok(PipelineDecodeOutcome {
                frame: None,
                request_keyframe: true,
                decoder_reset: true,
                escalated_to: Some(next),
                request_codec_fallback: codec_fallback,
            });
        }

        let request_keyframe = self
            .no_frame_count
            .is_multiple_of(NO_FRAME_KEYFRAME_REQUEST_INTERVAL);
        Ok(PipelineDecodeOutcome {
            frame: None,
            request_keyframe,
            decoder_reset: false,
            escalated_to: None,
            request_codec_fallback: None,
        })
    }

    /// Decode one encoded access unit with automatic zero-frame stall detection,
    /// `UnsupportedPixFmt` escalation, and `wait_for_key` gating.
    pub fn decode(
        &mut self,
        packet: &[u8],
        meta: PacketDecodeMeta,
    ) -> Result<PipelineDecodeOutcome, DecodeError> {
        if packet.is_empty() {
            return Ok(PipelineDecodeOutcome {
                frame: None,
                request_keyframe: false,
                decoder_reset: false,
                escalated_to: None,
                request_codec_fallback: None,
            });
        }

        if self.backend.is_none() {
            return Err(DecodeError::NoViableDecoder { codec: self.codec });
        }

        // Gate non-keyframes while waiting for an IDR after init/reset/escalation.
        // If an initial keyframe was already fed to this backend and output 0 frames,
        // track gated delta packets separately (+ bounded startup deadline) so startup
        // stall escalation cannot freeze indefinitely.
        if self.awaiting_keyframe && !meta.is_keyframe {
            if self.no_frame_keyframe_count > 0 {
                let since = *self.startup_stall_since.get_or_insert_with(Instant::now);
                self.gated_non_keyframe_count = self.gated_non_keyframe_count.saturating_add(1);
                let total_stalled = self
                    .no_frame_count
                    .saturating_add(self.gated_non_keyframe_count);
                if total_stalled >= MAX_NO_FRAME_COUNTER
                    || since.elapsed() >= MAX_STARTUP_RECOVERY_DEADLINE
                {
                    let (next, codec_fallback) = self.escalate()?;
                    return Ok(PipelineDecodeOutcome {
                        frame: None,
                        request_keyframe: true,
                        decoder_reset: true,
                        escalated_to: Some(next),
                        request_codec_fallback: codec_fallback,
                    });
                }
                let req_kf = self.gated_non_keyframe_count == 1
                    || total_stalled.is_multiple_of(NO_FRAME_KEYFRAME_REQUEST_INTERVAL);
                return Ok(PipelineDecodeOutcome {
                    frame: None,
                    request_keyframe: req_kf,
                    decoder_reset: false,
                    escalated_to: None,
                    request_codec_fallback: None,
                });
            }
            return Ok(PipelineDecodeOutcome {
                frame: None,
                request_keyframe: true,
                decoder_reset: false,
                escalated_to: None,
                request_codec_fallback: None,
            });
        }

        let Some(backend) = self.backend.as_mut() else {
            return Err(DecodeError::NoViableDecoder { codec: self.codec });
        };
        let is_hw_tier = matches!(backend.tier(), DecoderTier::VramHw | DecoderTier::RamHw);

        match backend.decode(packet, meta.pts_us, meta.is_keyframe) {
            Ok(Some(frame)) => {
                self.awaiting_keyframe = false;
                self.no_frame_count = 0;
                self.no_frame_keyframe_count = 0;
                self.gated_non_keyframe_count = 0;
                self.startup_stall_since = None;
                self.hevc_zero_refs_rounds = 0;
                Ok(PipelineDecodeOutcome {
                    frame: Some(frame),
                    request_keyframe: false,
                    decoder_reset: false,
                    escalated_to: None,
                    request_codec_fallback: None,
                })
            }
            Ok(None) => self.record_zero_frame_outcome(meta),
            Err(DecodeError::RecoverableStreamError(_)) => {
                // Transient packet loss / missing reference frame: reset decoder DPB,
                // re-arm IDR gate, surface `decoder_reset = true` so callers invalidate
                // stale decoded base-frame tile eligibility (R6-P1-06), and request a
                // keyframe WITHOUT permanently blacklisting the active software backend!
                if let Some(b) = self.backend.as_mut() {
                    b.reset();
                }
                self.awaiting_keyframe = true;
                let mut out = self.record_zero_frame_outcome(meta)?;
                out.request_keyframe = true;
                out.decoder_reset = true;
                Ok(out)
            }
            Err(err)
                if matches!(
                    err,
                    DecodeError::UnsupportedPixFmt(_)
                        | DecodeError::HardwareFailure(_)
                        | DecodeError::SoftwareFailure(_)
                ) || (is_hw_tier
                    && matches!(
                        err,
                        DecodeError::InvalidDimensions { .. }
                            | DecodeError::InvalidPlaneBounds { .. }
                    )) =>
            {
                let (next, codec_fallback) = self.escalate()?;
                // If this was a keyframe and the codec didn't change, immediately retry
                // on the new rung so recovery is single-frame fast, routing `Ok(None)`
                // through the normal zero-frame stall accounting!
                let mut retried_frame = None;
                let mut extra_request_kf = false;
                if meta.is_keyframe && codec_fallback.is_none() {
                    let retry_res = self
                        .backend
                        .as_mut()
                        .map(|b| b.decode(packet, meta.pts_us, true));
                    match retry_res {
                        Some(Ok(Some(f))) => {
                            self.awaiting_keyframe = false;
                            self.no_frame_count = 0;
                            self.no_frame_keyframe_count = 0;
                            self.gated_non_keyframe_count = 0;
                            self.startup_stall_since = None;
                            self.hevc_zero_refs_rounds = 0;
                            retried_frame = Some(f);
                        }
                        Some(Ok(None)) => {
                            let zero_out = self.record_zero_frame_outcome(meta)?;
                            extra_request_kf = zero_out.request_keyframe;
                            if let Some(next2) = zero_out.escalated_to {
                                return Ok(PipelineDecodeOutcome {
                                    frame: None,
                                    request_keyframe: true,
                                    decoder_reset: true,
                                    escalated_to: Some(next2),
                                    request_codec_fallback: zero_out.request_codec_fallback,
                                });
                            }
                        }
                        Some(Err(_)) | None => {}
                    }
                }
                Ok(PipelineDecodeOutcome {
                    frame: retried_frame,
                    request_keyframe: self.awaiting_keyframe || extra_request_kf,
                    decoder_reset: true,
                    escalated_to: Some(next),
                    request_codec_fallback: codec_fallback,
                })
            }
            Err(other) => Err(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yuvj420p_422p_444p_normalize_to_canonical_layout_and_force_full_range() {
        for (code, raw, expected_layout) in [
            (12, RawPixelFormat::Yuvj420p, PixelLayout::Yuv420p),
            (13, RawPixelFormat::Yuvj422p, PixelLayout::Yuv422p),
            (14, RawPixelFormat::Yuvj444p, PixelLayout::Yuv444p),
        ] {
            assert_eq!(RawPixelFormat::from_ffmpeg_pix_fmt(code), raw);
            // Even when declared_range is Unspecified or Limited, YUVJ* MUST force Full!
            for declared in [ColorRange::Unspecified, ColorRange::Limited, ColorRange::Full] {
                let spec = normalize_pixel_format_and_range(raw, declared).unwrap();
                assert_eq!(spec.layout, expected_layout);
                assert_eq!(spec.color_range, ColorRange::Full);
                assert!(spec.yuvj_normalized);
            }
        }

        // Non-YUVJ NV12 preserves Limited range (e.g. BT.601 TV range).
        let nv12 = normalize_pixel_format_and_range(RawPixelFormat::Nv12, ColorRange::Limited).unwrap();
        assert_eq!(nv12.layout, PixelLayout::Nv12);
        assert_eq!(nv12.color_range, ColorRange::Limited);
        assert!(!nv12.yuvj_normalized);

        // Unsupported pixfmt MUST return explicit Err, never silent Ok.
        let err = normalize_pixel_format_and_range(RawPixelFormat::from_ffmpeg_pix_fmt(999), ColorRange::Unspecified)
            .unwrap_err();
        assert_eq!(err, DecodeError::UnsupportedPixFmt(999));
    }

    #[test]
    fn yuvj420p_full_range_conversion_preserves_pure_black_and_white_without_crush() {
        let y_black = vec![0u8; 4 * 4];
        let uv_neutral = vec![128u8; 2 * 2];
        let planes = [
            RawPlaneView { data: &y_black, offset: 0, stride: 4 },
            RawPlaneView { data: &uv_neutral, offset: 0, stride: 2 },
            RawPlaneView { data: &uv_neutral, offset: 0, stride: 2 },
        ];
        let frame = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuvj420p,
            ColorSpace::Bt601,
            ColorRange::Unspecified,
            4,
            4,
            1000,
            &planes,
        )
        .unwrap();
        assert!(frame.yuvj_normalized);
        assert_eq!(frame.color_range, ColorRange::Full);
        let rgba = frame.to_rgba();
        assert_eq!(&rgba[0..4], &[0, 0, 0, 255]);

        let y_white = vec![255u8; 4 * 4];
        let planes_w = [
            RawPlaneView { data: &y_white, offset: 0, stride: 4 },
            RawPlaneView { data: &uv_neutral, offset: 0, stride: 2 },
            RawPlaneView { data: &uv_neutral, offset: 0, stride: 2 },
        ];
        let frame_w = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuvj420p,
            ColorSpace::Bt601,
            ColorRange::Unspecified,
            4,
            4,
            2000,
            &planes_w,
        )
        .unwrap();
        let rgba_w = frame_w.to_rgba();
        assert_eq!(&rgba_w[0..4], &[255, 255, 255, 255]);
    }

    #[test]
    fn plane_validation_rejects_short_buffer_and_sw_transfer_resets_on_size_change() {
        let short_y = vec![0u8; 10];
        let uv = vec![128u8; 4];
        let planes = [
            RawPlaneView { data: &short_y, offset: 0, stride: 4 },
            RawPlaneView { data: &uv, offset: 0, stride: 2 },
            RawPlaneView { data: &uv, offset: 0, stride: 2 },
        ];
        assert!(matches!(
            validate_planes(PixelLayout::Yuv420p, 4, 4, &planes),
            Err(DecodeError::InvalidPlaneBounds { plane: 0, .. })
        ));

        let mut sw = SwTransferBuffer::new();
        sw.prepare_for(PixelLayout::Yuv420p, 640, 360).unwrap();
        assert_eq!(sw.reset_count(), 1);
        sw.prepare_for(PixelLayout::Yuv420p, 640, 360).unwrap();
        assert_eq!(sw.reset_count(), 1);
        sw.prepare_for(PixelLayout::Yuv420p, 1280, 720).unwrap();
        assert_eq!(sw.reset_count(), 2);
    }

    enum MockBehavior {
        AlwaysZeroFrames,
        UnsupportedPixFmt,
        DeliverYuvj420p,
    }

    struct MockBackend {
        id: DecoderBackendId,
        codec: VideoCodec,
        tier: DecoderTier,
        behavior: MockBehavior,
    }

    impl VideoDecoderBackend for MockBackend {
        fn backend_id(&self) -> DecoderBackendId {
            self.id
        }
        fn codec(&self) -> VideoCodec {
            self.codec
        }
        fn tier(&self) -> DecoderTier {
            self.tier
        }
        fn decode(
            &mut self,
            _packet: &[u8],
            pts_us: u64,
            _is_keyframe: bool,
        ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
            match self.behavior {
                MockBehavior::AlwaysZeroFrames => Ok(None),
                MockBehavior::UnsupportedPixFmt => Err(DecodeError::UnsupportedPixFmt(777)),
                MockBehavior::DeliverYuvj420p => {
                    let y = vec![200u8; 16];
                    let uv = vec![128u8; 4];
                    let planes = [
                        RawPlaneView { data: &y, offset: 0, stride: 4 },
                        RawPlaneView { data: &uv, offset: 0, stride: 2 },
                        RawPlaneView { data: &uv, offset: 0, stride: 2 },
                    ];
                    DecodedVideoFrame::from_raw_planes(
                        RawPixelFormat::Yuvj420p,
                        ColorSpace::Bt601,
                        ColorRange::Unspecified,
                        4,
                        4,
                        pts_us,
                        &planes,
                    )
                    .map(Some)
                }
            }
        }
        fn reset(&mut self) {}
    }

    struct LadderFactory {
        vram_mode: fn() -> MockBehavior,
        ram_hw_mode: fn() -> MockBehavior,
        ram_sw_mode: fn() -> MockBehavior,
    }

    impl DecoderFactory for LadderFactory {
        fn open(
            &self,
            codec: VideoCodec,
            tier: DecoderTier,
        ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
            let (id, behavior) = match tier {
                DecoderTier::VramHw => (DecoderBackendId::D3d11Va, (self.vram_mode)()),
                DecoderTier::RamHw => (DecoderBackendId::VaApi, (self.ram_hw_mode)()),
                DecoderTier::RamSw => (DecoderBackendId::FfmpegSw, (self.ram_sw_mode)()),
            };
            Ok(Box::new(MockBackend {
                id,
                codec,
                tier,
                behavior,
            }))
        }
    }

    #[test]
    fn display_local_fallback_escalates_on_3_zero_frame_kfs_and_30_zero_frame_pkts_without_global_poison() {
        let make_factory = || LadderFactory {
            vram_mode: || MockBehavior::AlwaysZeroFrames,
            ram_hw_mode: || MockBehavior::AlwaysZeroFrames,
            ram_sw_mode: || MockBehavior::DeliverYuvj420p,
        };

        // Display A starts at VRAM HW and stalls on 3 zero-frame keyframes -> escalates to RAM HW.
        let mut display_a =
            DisplayDecoderPipeline::with_factory(VideoCodec::H264, make_factory()).unwrap();
        let display_b =
            DisplayDecoderPipeline::with_factory(VideoCodec::H264, make_factory()).unwrap();
        assert_eq!(display_a.active_tier(), Some(DecoderTier::VramHw));
        assert_eq!(display_b.active_tier(), Some(DecoderTier::VramHw));

        for kf in 1..=2 {
            let out = display_a
                .decode(
                    &[1, 2, 3],
                    PacketDecodeMeta {
                        pts_us: kf * 1000,
                        is_keyframe: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            assert!(out.frame.is_none());
            assert!(out.escalated_to.is_none());
        }
        // 3rd zero-frame KF triggers VRAM HW -> RAM HW escalation and preserves awaiting_keyframe!
        let esc1 = display_a
            .decode(
                &[1, 2, 3],
                PacketDecodeMeta {
                    pts_us: 3000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            esc1.escalated_to,
            Some((VideoCodec::H264, DecoderTier::RamHw, DecoderBackendId::VaApi))
        );
        assert!(esc1.request_keyframe);
        assert!(display_a.is_awaiting_keyframe());
        // Display B MUST remain completely untouched at VRAM HW (display-local invariant)!
        assert_eq!(display_b.active_tier(), Some(DecoderTier::VramHw));
        assert!(!display_b.exclusions().h264_vram);

        // Now test 30 zero-frame packets on RAM HW (with periodic IDR requests every 8 packets):
        // Feed 1 keyframe (still zero-frame) + 29 more packets -> wait: awaiting_keyframe gates
        // non-keyframes, so test 30 packets when backend already decoded 1 frame or via 2 KFs + deltas:
        // Actually simulate a decoder that starts yielding zero frames after an initial frame, or
        // test 30 zero-frame packets directly by verifying interval-8 + 30-packet threshold:
        struct StallAfterFirst {
            delivered_first: bool,
        }
        impl VideoDecoderBackend for StallAfterFirst {
            fn backend_id(&self) -> DecoderBackendId {
                DecoderBackendId::D3d11Va
            }
            fn codec(&self) -> VideoCodec {
                VideoCodec::H264
            }
            fn tier(&self) -> DecoderTier {
                DecoderTier::RamHw
            }
            fn decode(
                &mut self,
                _p: &[u8],
                pts_us: u64,
                _kf: bool,
            ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
                if !self.delivered_first {
                    self.delivered_first = true;
                    let y = vec![128u8; 16];
                    let uv = vec![128u8; 4];
                    let planes = [
                        RawPlaneView { data: &y, offset: 0, stride: 4 },
                        RawPlaneView { data: &uv, offset: 0, stride: 2 },
                        RawPlaneView { data: &uv, offset: 0, stride: 2 },
                    ];
                    return DecodedVideoFrame::from_raw_planes(
                        RawPixelFormat::Yuv420p,
                        ColorSpace::Bt601,
                        ColorRange::Limited,
                        4,
                        4,
                        pts_us,
                        &planes,
                    )
                    .map(Some);
                }
                Ok(None)
            }
            fn reset(&mut self) {}
        }

        struct Stall30Factory;
        impl DecoderFactory for Stall30Factory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match tier {
                    DecoderTier::VramHw => Err(DecodeError::HardwareFailure("skip vram".into())),
                    DecoderTier::RamHw => Ok(Box::new(StallAfterFirst {
                        delivered_first: false,
                    })),
                    DecoderTier::RamSw => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::FfmpegSw,
                        codec,
                        tier,
                        behavior: MockBehavior::DeliverYuvj420p,
                    })),
                }
            }
        }

        let mut pipe30 = DisplayDecoderPipeline::with_factory(VideoCodec::H264, Stall30Factory).unwrap();
        assert_eq!(pipe30.active_tier(), Some(DecoderTier::RamHw));
        // Initial keyframe succeeds and clears awaiting_keyframe.
        let first = pipe30
            .decode(
                &[1],
                PacketDecodeMeta {
                    pts_us: 0,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(first.frame.is_some());
        assert!(!pipe30.is_awaiting_keyframe());

        let mut idr_reqs_at = Vec::new();
        let mut escalated_at = None;
        for i in 1..=30 {
            let out = pipe30
                .decode(
                    &[2],
                    PacketDecodeMeta {
                        pts_us: i * 1000,
                        is_keyframe: false,
                        ..Default::default()
                    },
                )
                .unwrap();
            if out.request_keyframe {
                idr_reqs_at.push(i);
            }
            if out.escalated_to.is_some() {
                escalated_at = Some(i);
            }
        }
        assert_eq!(idr_reqs_at, vec![8, 16, 24, 30]);
        assert_eq!(escalated_at, Some(30));
        assert_eq!(pipe30.active_tier(), Some(DecoderTier::RamSw));
        assert!(pipe30.is_awaiting_keyframe());

        // First keyframe on RAM SW yields normalized YUVJ420P full-range frame!
        let recovered = pipe30
            .decode(
                &[3],
                PacketDecodeMeta {
                    pts_us: 31_000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let frame = recovered.frame.expect("RAM SW decoded frame");
        assert!(frame.yuvj_normalized);
        assert_eq!(frame.color_range, ColorRange::Full);
    }

    #[test]
    fn unsupported_pixfmt_immediately_escalates_and_retries_keyframe() {
        let factory = LadderFactory {
            vram_mode: || MockBehavior::UnsupportedPixFmt,
            ram_hw_mode: || MockBehavior::UnsupportedPixFmt,
            ram_sw_mode: || MockBehavior::DeliverYuvj420p,
        };
        let mut pipe = DisplayDecoderPipeline::with_factory(VideoCodec::H264, factory).unwrap();
        // First KF fails VRAM HW -> escalates to RAM HW.
        let r1 = pipe
            .decode(
                &[9],
                PacketDecodeMeta {
                    pts_us: 100,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(pipe.active_tier(), Some(DecoderTier::RamHw));
        assert!(r1.frame.is_none());

        // Second KF fails RAM HW -> escalates to RAM SW and immediately decodes on retry!
        let r2 = pipe
            .decode(
                &[9],
                PacketDecodeMeta {
                    pts_us: 200,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(pipe.active_tier(), Some(DecoderTier::RamSw));
        assert!(r2.frame.is_some());
    }

    #[cfg(feature = "openh264-decode")]
    #[test]
    fn openh264_default_pipeline_decodes_real_encoded_h264_keyframe() {
        use openh264::encoder::Encoder;
        use openh264::formats::YUVBuffer;

        // Encode a real 64x64 H.264 keyframe via OpenH264 encoder and decode it
        // back through `DisplayDecoderPipeline::new_default(VideoCodec::H264)`.
        let mut enc = Encoder::new().expect("openh264 encoder");
        let rgb = vec![180u8; 64 * 64 * 3];
        let yuv = YUVBuffer::from_rgb8_source(openh264::formats::RgbSliceU8::new(&rgb, (64, 64)));
        let bs = enc.encode(&yuv).expect("encode");
        let annexb = bs.to_vec();
        assert!(!annexb.is_empty());

        let mut pipe = DisplayDecoderPipeline::new_default(VideoCodec::H264).unwrap();
        let active_tier = pipe.active_tier().expect("active tier");
        match active_tier {
            DecoderTier::RamHw => {
                assert_eq!(
                    pipe.active_backend_id(),
                    Some(DefaultDecoderFactory::platform_hw_backend_id())
                );
            }
            DecoderTier::RamSw => {
                assert_eq!(pipe.active_backend_id(), Some(DecoderBackendId::OpenH264Sw));
                assert_eq!(pipe.active_backend_name(), Some("openh264-sw"));
            }
            DecoderTier::VramHw => panic!("unexpected VramHw in DefaultDecoderFactory"),
        }

        let out = pipe
            .decode(
                &annexb,
                PacketDecodeMeta {
                    pts_us: 33_333,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let frame = out.frame.expect("default pipeline decoded real H.264 IDR");
        assert_eq!((frame.width, frame.height), (64, 64));
        if pipe.active_tier() == Some(DecoderTier::RamSw) {
            assert_eq!(frame.layout, PixelLayout::Yuv420p);
        }
        assert_eq!(frame.pts_us, 33_333);
        let rgba = frame.to_rgba();
        assert_eq!(rgba.len(), 64 * 64 * 4);
    }

    #[test]
    fn codec_fallback_and_bounded_hevc_zero_refs_recovery_work_cleanly() {
        struct H265AlwaysFailsSwFactory;
        impl DecoderFactory for H265AlwaysFailsSwFactory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match (codec, tier) {
                    (VideoCodec::H265, DecoderTier::RamSw) => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::FfmpegSw,
                        codec: VideoCodec::H265,
                        tier: DecoderTier::RamSw,
                        behavior: MockBehavior::AlwaysZeroFrames,
                    })),
                    (VideoCodec::H265, _) => Err(DecodeError::HardwareFailure("no hevc hw".into())),
                    (VideoCodec::H264, DecoderTier::RamSw) => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::OpenH264Sw,
                        codec: VideoCodec::H264,
                        tier: DecoderTier::RamSw,
                        behavior: MockBehavior::DeliverYuvj420p,
                    })),
                    (VideoCodec::H264, _) => Err(DecodeError::HardwareFailure("no h264 hw".into())),
                    (c, _) => Err(DecodeError::NoViableDecoder { codec: c }),
                }
            }
        }

        let mut pipe =
            DisplayDecoderPipeline::with_factory(VideoCodec::H265, H265AlwaysFailsSwFactory)
                .unwrap();
        assert_eq!(pipe.codec(), VideoCodec::H265);
        assert_eq!(pipe.active_tier(), Some(DecoderTier::RamSw));

        // 3 bounded HEVC zero-refs recovery rounds do NOT increment stall counter.
        for r in 0..MAX_HEVC_ZERO_REFS_RECOVERY_ROUNDS {
            let out = pipe
                .decode(
                    &[1],
                    PacketDecodeMeta {
                        pts_us: r as u64 * 1000,
                        is_keyframe: true,
                        hevc_zero_refs_recovery: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            assert!(out.request_keyframe);
            assert_eq!(pipe.no_frame_keyframe_count(), 0);
        }

        // Next 3 zero-frame KFs exhaust H.265 RAM SW and demote codec H.265 -> H.264!
        let mut codec_fallback = None;
        for k in 0..MAX_NO_FRAME_KEYFRAME_COUNTER {
            let out = pipe
                .decode(
                    &[2],
                    PacketDecodeMeta {
                        pts_us: 10_000 + k as u64 * 1000,
                        is_keyframe: true,
                        hevc_zero_refs_recovery: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            if out.request_codec_fallback.is_some() {
                codec_fallback = out.request_codec_fallback;
            }
        }
        assert_eq!(codec_fallback, Some(VideoCodec::H264));
        assert_eq!(pipe.codec(), VideoCodec::H264);
        assert!(pipe.is_awaiting_keyframe());
    }

    #[test]
    fn startup_stall_after_zero_output_initial_keyframe_progresses_on_gated_deltas() {
        let factory = LadderFactory {
            vram_mode: || MockBehavior::AlwaysZeroFrames,
            ram_hw_mode: || MockBehavior::DeliverYuvj420p,
            ram_sw_mode: || MockBehavior::DeliverYuvj420p,
        };
        let mut pipe = DisplayDecoderPipeline::with_factory(VideoCodec::H264, factory).unwrap();
        assert_eq!(pipe.active_tier(), Some(DecoderTier::VramHw));

        // 1 initial keyframe outputs 0 frames -> `awaiting_keyframe` remains true.
        let kf_out = pipe
            .decode(
                &[1, 2, 3],
                PacketDecodeMeta {
                    pts_us: 1000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(kf_out.frame.is_none());
        assert!(pipe.is_awaiting_keyframe());

        // Subsequent 29 gated delta packets must progress startup stall accounting and
        // trigger escalation on packet #30 total (1 KF + 29 gated deltas) instead of stalling forever!
        let mut escalated = None;
        for i in 1..MAX_NO_FRAME_COUNTER {
            let out = pipe
                .decode(
                    &[4, 5, 6],
                    PacketDecodeMeta {
                        pts_us: 1000 + i as u64 * 1000,
                        is_keyframe: false,
                        ..Default::default()
                    },
                )
                .unwrap();
            if out.escalated_to.is_some() {
                escalated = out.escalated_to;
                break;
            }
        }
        assert_eq!(
            escalated,
            Some((VideoCodec::H264, DecoderTier::RamHw, DecoderBackendId::VaApi))
        );
        assert_eq!(pipe.active_tier(), Some(DecoderTier::RamHw));
    }

    #[test]
    fn h264_sps_vui_color_parser_preserves_bt709_full_and_handles_absent_vui() {
        // Helper bit writer to build a minimal valid Baseline H.264 SPS NAL with VUI color metadata.
        struct BitWriter {
            bytes: Vec<u8>,
            cur: u8,
            bits: u8,
        }
        impl BitWriter {
            fn new() -> Self {
                Self {
                    bytes: Vec::new(),
                    cur: 0,
                    bits: 0,
                }
            }
            fn push_bit(&mut self, b: u32) {
                self.cur = (self.cur << 1) | ((b & 1) as u8);
                self.bits += 1;
                if self.bits == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.bits = 0;
                }
            }
            fn push_bits(&mut self, val: u32, n: usize) {
                for i in (0..n).rev() {
                    self.push_bit((val >> i) & 1);
                }
            }
            fn push_ue(&mut self, v: u32) {
                let code = v + 1;
                let leading = 31 - code.leading_zeros() as usize;
                for _ in 0..leading {
                    self.push_bit(0);
                }
                self.push_bits(code, leading + 1);
            }
            fn finish(mut self) -> Vec<u8> {
                if self.bits > 0 {
                    self.cur <<= 8 - self.bits;
                    self.bytes.push(self.cur);
                }
                self.bytes
            }
        }

        let build_sps = |with_vui: bool, full_range: bool, matrix_coeffs: u32| -> Vec<u8> {
            let mut bw = BitWriter::new();
            bw.push_bits(66, 8); // Baseline profile_idc
            bw.push_bits(0xC0, 8); // constraint flags
            bw.push_bits(31, 8); // level 3.1
            bw.push_ue(0); // sps_id
            bw.push_ue(0); // log2_max_frame_num_minus4
            bw.push_ue(0); // pic_order_cnt_type
            bw.push_ue(0); // log2_max_pic_order_cnt_lsb_minus4
            bw.push_ue(1); // max_num_ref_frames
            bw.push_bit(0); // gaps_in_frame_num_value_allowed_flag
            bw.push_ue(3); // pic_width_in_mbs_minus1
            bw.push_ue(3); // pic_height_in_map_units_minus1
            bw.push_bit(1); // frame_mbs_only_flag
            bw.push_bit(1); // direct_8x8_inference_flag
            bw.push_bit(0); // frame_cropping_flag
            bw.push_bit(u32::from(with_vui)); // vui_parameters_present_flag
            if with_vui {
                bw.push_bit(0); // aspect_ratio_info_present_flag
                bw.push_bit(0); // overscan_info_present_flag
                bw.push_bit(1); // video_signal_type_present_flag
                bw.push_bits(5, 3); // video_format = unspecified
                bw.push_bit(u32::from(full_range)); // video_full_range_flag
                bw.push_bit(1); // colour_description_present_flag
                bw.push_bits(1, 8); // colour_primaries = BT.709
                bw.push_bits(1, 8); // transfer_characteristics = BT.709
                bw.push_bits(matrix_coeffs, 8); // matrix_coefficients
            }
            let mut nal = vec![0x00, 0x00, 0x00, 0x01, 0x67]; // Annex-B + SPS NAL header
            nal.extend_from_slice(&bw.finish());
            nal
        };

        let bt709_full = build_sps(true, true, 1);
        assert_eq!(
            parse_h264_sps_vui_color(&bt709_full),
            Some(BitstreamColorMeta {
                color_space: ColorSpace::Bt709,
                color_range: ColorRange::Full,
            })
        );

        let bt601_limited = build_sps(true, false, 6);
        assert_eq!(
            parse_h264_sps_vui_color(&bt601_limited),
            Some(BitstreamColorMeta {
                color_space: ColorSpace::Bt601,
                color_range: ColorRange::Limited,
            })
        );

        let no_vui = build_sps(false, false, 0);
        assert_eq!(parse_h264_sps_vui_color(&no_vui), None);
        assert_eq!(
            inspect_h264_sps_vui_color(&no_vui),
            SpsColorParseResult::SpsWithoutColor
        );
        // Packet containing only an IDR slice (no SPS NAL) reports NoSpsPresent.
        let idr_only = vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84];
        assert_eq!(
            inspect_h264_sps_vui_color(&idr_only),
            SpsColorParseResult::NoSpsPresent
        );
        // Replacement SPS without VUI after a BT.709 SPS clears stale metadata!
        let mut replaced = bt709_full.clone();
        replaced.extend_from_slice(&no_vui);
        assert_eq!(
            inspect_h264_sps_vui_color(&replaced),
            SpsColorParseResult::SpsWithoutColor
        );
    }

    #[test]
    fn bt2020_matrix_conversion_exact_codec_switch_and_retry_stall_accounting() {
        // 1. BT.2020 YCbCr->RGB uses distinct ITU-R BT.2020 coefficients (not BT.601!).
        let y = vec![128u8; 4];
        let u = vec![64u8; 1];
        let v = vec![220u8; 1];
        let planes = [
            RawPlaneView { data: &y, offset: 0, stride: 2 },
            RawPlaneView { data: &u, offset: 0, stride: 1 },
            RawPlaneView { data: &v, offset: 0, stride: 1 },
        ];
        let f_601 = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuv420p,
            ColorSpace::Bt601,
            ColorRange::Full,
            2,
            2,
            0,
            &planes,
        )
        .unwrap()
        .to_rgba();
        let f_709 = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuv420p,
            ColorSpace::Bt709,
            ColorRange::Full,
            2,
            2,
            0,
            &planes,
        )
        .unwrap()
        .to_rgba();
        let f_2020 = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuv420p,
            ColorSpace::Bt2020,
            ColorRange::Full,
            2,
            2,
            0,
            &planes,
        )
        .unwrap()
        .to_rgba();
        assert_ne!(f_2020[0..3], f_601[0..3], "BT.2020 must not render as BT.601");
        assert_ne!(f_2020[0..3], f_709[0..3], "BT.2020 must not render as BT.709");

        // 2. Exact-codec `switch_codec(Av1)` on `DefaultDecoderFactory` MUST fail closed
        // instead of silently returning an H.264 decoder!
        #[cfg(feature = "openh264-decode")]
        {
            let mut pipe = DisplayDecoderPipeline::new_default(VideoCodec::H264).unwrap();
            assert!(matches!(
                pipe.switch_codec(VideoCodec::Av1),
                Err(DecodeError::NoViableDecoder {
                    codec: VideoCodec::Av1
                })
            ));
            assert!(matches!(
                DisplayDecoderPipeline::new_default(VideoCodec::Av1),
                Err(DecodeError::NoViableDecoder {
                    codec: VideoCodec::Av1
                })
            ));
        }

        // 3. Immediate keyframe retry returning Ok(None) MUST increment zero-frame counters!
        let factory = LadderFactory {
            vram_mode: || MockBehavior::UnsupportedPixFmt,
            ram_hw_mode: || MockBehavior::AlwaysZeroFrames,
            ram_sw_mode: || MockBehavior::DeliverYuvj420p,
        };
        let mut pipe = DisplayDecoderPipeline::with_factory(VideoCodec::H264, factory).unwrap();
        let out = pipe
            .decode(
                &[9],
                PacketDecodeMeta {
                    pts_us: 100,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(pipe.active_tier(), Some(DecoderTier::RamHw));
        assert!(out.frame.is_none());
        assert_eq!(
            pipe.no_frame_count(),
            1,
            "retried keyframe returning Ok(None) must be accounted in no_frame_count"
        );
        assert_eq!(pipe.no_frame_keyframe_count(), 1);
    }

    #[cfg(feature = "openh264-decode")]
    #[test]
    fn openh264_recoverable_bitstream_corruption_resyncs_on_idr_without_blacklisting_backend() {
        use openh264::encoder::Encoder;
        use openh264::formats::YUVBuffer;

        struct SwOnlyFactory;
        impl DecoderFactory for SwOnlyFactory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match (codec, tier) {
                    (VideoCodec::H264, DecoderTier::RamSw) => {
                        Ok(Box::new(OpenH264DecoderBackend::new()?))
                    }
                    (_, DecoderTier::VramHw | DecoderTier::RamHw) => {
                        Err(DecodeError::HardwareFailure("force sw for test".into()))
                    }
                    (c, DecoderTier::RamSw) => Err(DecodeError::NoViableDecoder { codec: c }),
                }
            }
        }

        let mut enc = Encoder::new().expect("openh264 encoder");
        let rgb = vec![140u8; 64 * 64 * 3];
        let yuv = YUVBuffer::from_rgb8_source(openh264::formats::RgbSliceU8::new(&rgb, (64, 64)));
        let idr = enc.encode(&yuv).expect("encode idr").to_vec();

        let mut pipe = DisplayDecoderPipeline::with_factory(VideoCodec::H264, SwOnlyFactory).unwrap();
        let first = pipe
            .decode(
                &idr,
                PacketDecodeMeta {
                    pts_us: 1_000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(first.frame.is_some());
        assert!(!pipe.is_awaiting_keyframe());

        // Feed a corrupted non-IDR packet -> MUST NOT blacklist OpenH264!
        let corrupt_p = vec![0x00, 0x00, 0x00, 0x01, 0x41, 0xFF, 0xFF, 0x00, 0xAA, 0x55];
        let corrupted = pipe
            .decode(
                &corrupt_p,
                PacketDecodeMeta {
                    pts_us: 2_000,
                    is_keyframe: false,
                    ..Default::default()
                },
            )
            .expect("transient bitstream corruption must be recoverable");
        assert!(corrupted.frame.is_none());
        assert!(!pipe.is_exhausted());
        assert_eq!(pipe.active_backend_id(), Some(DecoderBackendId::OpenH264Sw));
        if corrupted.request_keyframe {
            assert!(pipe.is_awaiting_keyframe());
        }

        // Next valid IDR recovers cleanly on the same OpenH264 backend!
        let recovered = pipe
            .decode(
                &idr,
                PacketDecodeMeta {
                    pts_us: 3_000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(recovered.frame.is_some());
        assert!(!pipe.is_awaiting_keyframe());
        assert_eq!(pipe.active_backend_id(), Some(DecoderBackendId::OpenH264Sw));
    }

    #[test]
    fn annexb_to_avcc_handles_multi_nal_emulation_prevention_and_malformed_inputs() {
        // 1. Valid multi-NAL Annex-B mixing 3-byte & 4-byte start codes, AUD, SPS, PPS,
        //    SEI, and IDR containing emulation-prevention bytes `00 00 03 00/01/03`.
        let sps = [0x67u8, 0x64, 0x00, 0x1F, 0xAC, 0xD9];
        let pps = [0x68u8, 0xEE, 0x3C, 0xB0];
        let sei = [0x06u8, 0x05, 0x02, 0x00, 0x00, 0x03, 0x01];
        let idr = [
            0x65u8, 0x88, 0x84, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x03,
            0x03, 0xAB,
        ];

        let mut annexb = Vec::new();
        annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0x10]); // AUD (stripped)
        annexb.extend_from_slice(&[0x00, 0x00, 0x01]); // 3-byte start code
        annexb.extend_from_slice(&sps);
        annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01]); // zero padding + start code
        annexb.extend_from_slice(&pps);
        annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x0C, 0xFF, 0x80]); // Filler (stripped)
        annexb.extend_from_slice(&[0x00, 0x00, 0x01]);
        annexb.extend_from_slice(&sei);
        annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        annexb.extend_from_slice(&idr);

        let parsed = parse_h264_annexb_to_avcc(&annexb).unwrap();
        assert_eq!(parsed.sps, vec![sps.to_vec()]);
        assert_eq!(parsed.pps, vec![pps.to_vec()]);
        assert!(parsed.has_idr);
        assert!(parsed.has_vcl);

        // Verify exact 4-byte big-endian AVCC framing and verbatim emulation-prevention bytes.
        let mut expected_avcc = Vec::new();
        expected_avcc.extend_from_slice(&(sei.len() as u32).to_be_bytes());
        expected_avcc.extend_from_slice(&sei);
        expected_avcc.extend_from_slice(&(idr.len() as u32).to_be_bytes());
        expected_avcc.extend_from_slice(&idr);
        assert_eq!(parsed.avcc_sample, expected_avcc);

        // 2. SPS/PPS parameter-set change detection (mid-stream resolution switch).
        let mut tracker = H264ParamSetTracker::new();
        let u1 = tracker.update(&parsed);
        assert!(u1.changed && u1.ready);
        let u2 = tracker.update(&parsed);
        assert!(!u2.changed && u2.ready);

        let sps_new = [0x67u8, 0x64, 0x00, 0x28, 0xAC, 0xB2];
        let mut annexb_new = vec![0x00, 0x00, 0x00, 0x01];
        annexb_new.extend_from_slice(&sps_new);
        let parsed_new = parse_h264_annexb_to_avcc(&annexb_new).unwrap();
        assert!(!parsed_new.has_vcl);
        assert!(parsed_new.avcc_sample.is_empty());
        let u3 = tracker.update(&parsed_new);
        assert!(u3.changed && u3.ready);
        assert_eq!(tracker.sps_list(), &[sps_new.to_vec()]);

        // 3. Malformed / truncated / forbidden_zero_bit inputs fail safely with empty output.
        for bad in [
            &[][..],
            &[0x00][..],
            &[0x00, 0x00][..],
            &[0x00, 0x00, 0x00][..],
            &[0x00, 0x00, 0x00, 0x01][..],            // trailing start code only
            &[0xFF, 0xEE, 0xDD, 0xCC][..],            // no start code
            &[0x00, 0x00, 0x00, 0x01, 0xE5, 0x11][..], // forbidden_zero_bit == 1
            &[0x00, 0x00, 0x00, 0x01, 0x67, 0x42][..], // truncated SPS (< 4 bytes)
            &[0x00, 0x00, 0x00, 0x01, 0x68][..],       // truncated PPS (< 2 bytes)
        ] {
            let p = parse_h264_annexb_to_avcc(bad).unwrap();
            assert!(p.sps.is_empty(), "bad input should not yield SPS: {bad:?}");
            assert!(p.pps.is_empty(), "bad input should not yield PPS: {bad:?}");
            assert!(p.avcc_sample.is_empty(), "bad input should not yield AVCC: {bad:?}");
            assert!(!p.has_vcl);
        }
    }

    #[test]
    fn nv12_limited_and_full_range_with_padded_stride_and_aperture_crop_converts_accurately() {
        // Simulate a 64-byte-aligned GPU surface (coded 16x16, stride 64) cropped to 8x6
        // starting at offset (2, 2), with sentinel poison bytes in all padding/outside areas.
        let stride = 64usize;
        let coded_h = 16usize;
        let mut surface = vec![0xEEu8; stride * (coded_h + coded_h / 2)];

        // Fill cropped region (x in 2..10, y in 2..8):
        // Left half (x in 2..6): black (Y=16 limited / Y=0 full, UV=128)
        // Right half (x in 6..10): white (Y=235 limited / Y=255 full, UV=128)
        let fill_nv12 = |buf: &mut [u8], y_black: u8, y_white: u8| {
            buf.fill(0xEE);
            for y in 2..8 {
                for x in 2..10 {
                    buf[y * stride + x] = if x < 6 { y_black } else { y_white };
                }
            }
            let uv_base = coded_h * stride;
            for cy in 1..4 {
                for cx in (2..10).step_by(2) {
                    buf[uv_base + cy * stride + cx] = 128;
                    buf[uv_base + cy * stride + cx + 1] = 128;
                }
            }
        };

        // 1. BT.709 Limited range: Y=16 -> RGB(0,0,0), Y=235 -> RGB(255,255,255).
        fill_nv12(&mut surface, 16, 235);
        let limited = decoded_frame_from_nv12_planes_cropped(
            &surface,
            0,
            stride,
            &surface,
            coded_h * stride,
            stride,
            2,
            2,
            8,
            6,
            ColorSpace::Bt709,
            ColorRange::Limited,
            42_000,
        )
        .unwrap();
        assert_eq!((limited.width, limited.height), (8, 6));
        assert_eq!(limited.layout, PixelLayout::Nv12);
        assert_eq!(limited.color_range, ColorRange::Limited);
        assert_eq!(limited.color_space, ColorSpace::Bt709);
        let rgba_lim = limited.to_rgba();
        assert_eq!(&rgba_lim[0..4], &[0, 0, 0, 255]);
        assert_eq!(&rgba_lim[4 * 4..4 * 4 + 4], &[255, 255, 255, 255]);

        // 2. BT.601 Full range (YUVJ-equivalent): Y=0 -> RGB(0,0,0), Y=255 -> RGB(255,255,255),
        //    and Y=16 stays dark gray (~16) instead of crushing to pure black!
        fill_nv12(&mut surface, 16, 255);
        let full = decoded_frame_from_nv12_planes_cropped(
            &surface,
            0,
            stride,
            &surface,
            coded_h * stride,
            stride,
            2,
            2,
            8,
            6,
            ColorSpace::Bt601,
            ColorRange::Full,
            84_000,
        )
        .unwrap();
        assert_eq!(full.color_range, ColorRange::Full);
        let rgba_full = full.to_rgba();
        assert_eq!(&rgba_full[0..4], &[16, 16, 16, 255]);
        assert_eq!(&rgba_full[4 * 4..4 * 4 + 4], &[255, 255, 255, 255]);

        // 3. BT.709 vs BT.601 chromaticity difference on non-neutral NV12 chroma.
        let y_mid = vec![128u8; 4 * 4];
        let uv_red = [64u8, 220u8].repeat(2 * 2);
        let f601 = decoded_frame_from_nv12_planes_cropped(
            &y_mid, 0, 4, &uv_red, 0, 4, 0, 0, 4, 4, ColorSpace::Bt601, ColorRange::Full, 0,
        )
        .unwrap()
        .to_rgba();
        let f709 = decoded_frame_from_nv12_planes_cropped(
            &y_mid, 0, 4, &uv_red, 0, 4, 0, 0, 4, 4, ColorSpace::Bt709, ColorRange::Full, 0,
        )
        .unwrap()
        .to_rgba();
        assert_ne!(f601[0..3], f709[0..3]);
    }

    #[test]
    fn backend_names_and_wire_names_report_accurate_hw_and_sw_identities() {
        assert_eq!(DecoderBackendId::VideoToolbox.wire_name(), "videotoolbox");
        assert_eq!(DecoderBackendId::VideoToolbox.active_name(), "videotoolbox-hw");
        assert_eq!(DecoderBackendId::D3d11Va.wire_name(), "d3d11va");
        assert_eq!(DecoderBackendId::D3d11Va.active_name(), "mf-d3d11-hw");
        assert_eq!(DecoderBackendId::VaApi.wire_name(), "vaapi");
        assert_eq!(DecoderBackendId::VaApi.active_name(), "vaapi-hw");
        assert_eq!(DecoderBackendId::OpenH264Sw.wire_name(), "openh264_sw");
        assert_eq!(DecoderBackendId::OpenH264Sw.active_name(), "openh264-sw");
        assert_eq!(DecoderBackendId::FfmpegSw.wire_name(), "ffmpeg_sw");
        assert_eq!(DecoderBackendId::FfmpegSw.active_name(), "ffmpeg-sw");
    }

    #[cfg(feature = "openh264-decode")]
    #[test]
    fn hw_init_failure_and_runtime_hw_error_fallback_to_openh264_preserving_decoder_reset() {
        use openh264::encoder::Encoder;
        use openh264::formats::YUVBuffer;

        let mut enc = Encoder::new().expect("openh264 encoder");
        let rgb = vec![160u8; 64 * 64 * 3];
        let yuv = YUVBuffer::from_rgb8_source(openh264::formats::RgbSliceU8::new(&rgb, (64, 64)));
        let idr = enc.encode(&yuv).expect("encode idr").to_vec();

        // 1. HW-init-failure -> immediate seamless fallback to OpenH264 SW.
        struct HwInitFailsFactory;
        impl DecoderFactory for HwInitFailsFactory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match (codec, tier) {
                    (VideoCodec::H264, DecoderTier::RamSw) => {
                        Ok(Box::new(OpenH264DecoderBackend::new()?))
                    }
                    (_, DecoderTier::VramHw | DecoderTier::RamHw) => {
                        Err(DecodeError::HardwareFailure("simulated GPU absent".into()))
                    }
                    (c, _) => Err(DecodeError::NoViableDecoder { codec: c }),
                }
            }
        }

        let mut pipe_init =
            DisplayDecoderPipeline::with_factory(VideoCodec::H264, HwInitFailsFactory).unwrap();
        assert_eq!(pipe_init.active_tier(), Some(DecoderTier::RamSw));
        assert_eq!(pipe_init.active_backend_id(), Some(DecoderBackendId::OpenH264Sw));
        assert_eq!(pipe_init.active_backend_name(), Some("openh264-sw"));
        let decoded = pipe_init
            .decode(
                &idr,
                PacketDecodeMeta {
                    pts_us: 10_000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(decoded.frame.is_some());
        assert!(!decoded.decoder_reset);

        // 2. Runtime HW-decode-error -> escalates to OpenH264 SW, sets `decoder_reset = true`,
        //    and immediately decodes the keyframe on retry!
        struct RuntimeFailingHwBackend;
        impl VideoDecoderBackend for RuntimeFailingHwBackend {
            fn backend_id(&self) -> DecoderBackendId {
                DefaultDecoderFactory::platform_hw_backend_id()
            }
            fn codec(&self) -> VideoCodec {
                VideoCodec::H264
            }
            fn tier(&self) -> DecoderTier {
                DecoderTier::RamHw
            }
            fn decode(
                &mut self,
                _packet: &[u8],
                _pts_us: u64,
                _is_keyframe: bool,
            ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
                Err(DecodeError::HardwareFailure("simulated GPU decode fault".into()))
            }
            fn reset(&mut self) {}
        }

        struct RuntimeHwFaultFactory;
        impl DecoderFactory for RuntimeHwFaultFactory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match (codec, tier) {
                    (VideoCodec::H264, DecoderTier::RamHw) => Ok(Box::new(RuntimeFailingHwBackend)),
                    (VideoCodec::H264, DecoderTier::RamSw) => {
                        Ok(Box::new(OpenH264DecoderBackend::new()?))
                    }
                    (_, DecoderTier::VramHw) => {
                        Err(DecodeError::HardwareFailure("no vram hw".into()))
                    }
                    (c, _) => Err(DecodeError::NoViableDecoder { codec: c }),
                }
            }
        }

        let mut pipe_rt =
            DisplayDecoderPipeline::with_factory(VideoCodec::H264, RuntimeHwFaultFactory).unwrap();
        assert_eq!(pipe_rt.active_tier(), Some(DecoderTier::RamHw));
        assert_eq!(
            pipe_rt.active_backend_name(),
            Some(DefaultDecoderFactory::platform_hw_backend_id().active_name())
        );

        let esc = pipe_rt
            .decode(
                &idr,
                PacketDecodeMeta {
                    pts_us: 20_000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(esc.decoder_reset, "HW->SW fallback MUST surface decoder_reset = true");
        assert_eq!(
            esc.escalated_to,
            Some((VideoCodec::H264, DecoderTier::RamSw, DecoderBackendId::OpenH264Sw))
        );
        assert_eq!(pipe_rt.active_tier(), Some(DecoderTier::RamSw));
        assert_eq!(pipe_rt.active_backend_name(), Some("openh264-sw"));
        let recovered = esc
            .frame
            .expect("single-frame IDR retry on OpenH264 SW should succeed");
        assert_eq!((recovered.width, recovered.height), (64, 64));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_vaapi_probe_handles_headless_environment_gracefully_with_openh264_fallback() {
        let probe = probe_vaapi_h264_device();
        let has_drm_render = (128..=135).any(|n| {
            std::path::Path::new(&format!("/dev/dri/renderD{n}")).exists()
        });
        if !has_drm_render {
            assert!(
                matches!(probe, Err(DecodeError::HardwareFailure(_))),
                "headless Linux without /dev/dri/renderD* must fail VA-API probe cleanly"
            );
            assert!(matches!(
                VaapiH264Decoder::new(),
                Err(DecodeError::HardwareFailure(_))
            ));
            #[cfg(feature = "openh264-decode")]
            {
                let pipe = DisplayDecoderPipeline::new_default(VideoCodec::H264).unwrap();
                assert_eq!(pipe.active_tier(), Some(DecoderTier::RamSw));
                assert_eq!(pipe.active_backend_id(), Some(DecoderBackendId::OpenH264Sw));
                assert_eq!(pipe.active_backend_name(), Some("openh264-sw"));
                assert!(pipe.exclusions().h264_ram_hw);
            }
        } else if let Ok(info) = probe {
            assert!(info.device_path.starts_with("/dev/dri/renderD"));
            assert!(info.major_version >= 0);
        }
    }

    #[test]
    fn raw_plane_ptr_row_by_row_extraction_never_reads_uninit_padding_and_honors_crop() {
        use std::mem::MaybeUninit;

        // 1. NV12 with non-trivial stride (64), non-zero crop (2, 2) -> display 8x6, and
        //    allocation ending immediately after the last visible pixel of the last row
        //    (so forming a full `rows * stride` slice would overrun the allocation AND
        //    cover genuinely uninitialized inter-row padding!).
        let stride = 64usize;
        let crop_x = 2u32;
        let crop_y = 2u32;
        let disp_w = 8u32;
        let disp_h = 6u32;
        // Exact tight allocation for Y: rows 0..8, last row ends at offset `7*64 + 2 + 8 = 458` (< 8*64 = 512).
        let y_alloc_len = (crop_y as usize + disp_h as usize - 1) * stride
            + crop_x as usize
            + disp_w as usize;
        let mut y_buf: Vec<MaybeUninit<u8>> = vec![MaybeUninit::uninit(); y_alloc_len];
        for r in 0..disp_h as usize {
            for x in 0..disp_w as usize {
                let val = if x < 4 { 0u8 } else { 255u8 };
                y_buf[(crop_y as usize + r) * stride + crop_x as usize + x].write(val);
            }
        }
        // Exact tight allocation for UV: rows 0..4, last row ends at `3*64 + 2 + 8 = 202` (< 4*64 = 256).
        let uv_rows_needed = (crop_y as usize / 2) + (disp_h as usize).div_ceil(2);
        let uv_alloc_len = (uv_rows_needed - 1) * stride + crop_x as usize + disp_w as usize;
        let mut uv_buf: Vec<MaybeUninit<u8>> = vec![MaybeUninit::uninit(); uv_alloc_len];
        for r in 0..(disp_h as usize).div_ceil(2) {
            for x in 0..disp_w as usize {
                uv_buf[(crop_y as usize / 2 + r) * stride + crop_x as usize + x].write(128u8);
            }
        }

        let nv12_ptrs = [
            RawPlanePtr {
                base_ptr: y_buf.as_ptr() as *const u8,
                stride,
                plane_rows: Some(crop_y as usize + disp_h as usize),
                byte_limit: Some(y_alloc_len),
            },
            RawPlanePtr {
                base_ptr: uv_buf.as_ptr() as *const u8,
                stride,
                plane_rows: Some(uv_rows_needed),
                byte_limit: Some(uv_alloc_len),
            },
        ];
        let frame = unsafe {
            decoded_frame_from_raw_plane_ptrs_cropped(
                RawPixelFormat::Nv12,
                ColorSpace::Bt709,
                ColorRange::Full,
                crop_x,
                crop_y,
                disp_w,
                disp_h,
                77_000,
                &nv12_ptrs,
            )
        }
        .expect("tight row-by-row NV12 copy with uninit padding must succeed");
        assert_eq!((frame.width, frame.height), (disp_w, disp_h));
        assert_eq!(frame.pts_us, 77_000);
        let rgba = frame.to_rgba();
        assert_eq!(&rgba[0..4], &[0, 0, 0, 255]);
        assert_eq!(&rgba[4 * 4..4 * 4 + 4], &[255, 255, 255, 255]);

        // 2. Truncated byte_limit (1 byte shy of last visible pixel) MUST fail closed with InvalidPlaneBounds.
        let short_ptrs = [
            RawPlanePtr {
                base_ptr: y_buf.as_ptr() as *const u8,
                stride,
                plane_rows: Some(crop_y as usize + disp_h as usize),
                byte_limit: Some(y_alloc_len - 1),
            },
            nv12_ptrs[1],
        ];
        assert!(matches!(
            unsafe {
                decoded_frame_from_raw_plane_ptrs_cropped(
                    RawPixelFormat::Nv12,
                    ColorSpace::Bt709,
                    ColorRange::Full,
                    crop_x,
                    crop_y,
                    disp_w,
                    disp_h,
                    77_000,
                    &short_ptrs,
                )
            },
            Err(DecodeError::InvalidPlaneBounds { plane: 0, .. })
        ));

        // 3. BGRA with uninitialized padding and non-zero odd crop origin `(1, 1)` -> 3x2.
        let bgra_stride = 32usize;
        let bgra_len = (1 + 2 - 1) * bgra_stride + (1 + 3) * 4;
        let mut bgra_buf: Vec<MaybeUninit<u8>> = vec![MaybeUninit::uninit(); bgra_len];
        for r in 0..2 {
            for x in 0..3 {
                let off = (1 + r) * bgra_stride + (1 + x) * 4;
                bgra_buf[off].write(10); // B
                bgra_buf[off + 1].write(20); // G
                bgra_buf[off + 2].write(30); // R
                bgra_buf[off + 3].write(255); // A
            }
        }
        let bgra_frame = unsafe {
            decoded_frame_from_raw_plane_ptrs_cropped(
                RawPixelFormat::Bgra,
                ColorSpace::Bt709,
                ColorRange::Full,
                1,
                1,
                3,
                2,
                99_000,
                &[RawPlanePtr {
                    base_ptr: bgra_buf.as_ptr() as *const u8,
                    stride: bgra_stride,
                    plane_rows: Some(3),
                    byte_limit: Some(bgra_len),
                }],
            )
        }
        .expect("BGRA cropped row-by-row copy must succeed");
        assert_eq!((bgra_frame.width, bgra_frame.height), (3, 2));
        let bgra_rgba = bgra_frame.to_rgba();
        assert_eq!(&bgra_rgba[0..4], &[30, 20, 10, 255]);

        // 4. Clean-aperture lower-left -> top-down conversion, clamping, and boundary-preserving
        //    even-alignment helper (P1-02).
        //    1920x1088 with 8 bottom padding rows has lower-left clean rect (0, 8, 1920, 1080)
        //    which maps to top-down rows 0..1080 (NOT 8..1088!).
        assert_eq!(
            compute_clean_aperture_crop(1920, 1088, 0.0, 8.0, 1920.0, 1080.0, true),
            (0, 0, 1920, 1080)
        );
        //    1920x1088 with 8 top padding rows has lower-left clean rect (0, 0, 1920, 1080)
        //    which maps to top-down rows 8..1088.
        assert_eq!(
            compute_clean_aperture_crop(1920, 1088, 0.0, 0.0, 1920.0, 1080.0, true),
            (0, 8, 1920, 1080)
        );
        //    Odd origins snapped downward for NV12 preserve the opposite aperture boundary:
        //    x in [3, 67), top_y in [128 - 53 = 75, 128 - 5 = 123) -> aligned cx=2, cy=74,
        //    cw = 67 - 2 = 65, ch = 123 - 74 = 49 (ZERO visible pixels clipped!).
        assert_eq!(
            compute_clean_aperture_crop(128, 128, 3.0, 5.0, 64.0, 48.0, true),
            (2, 74, 65, 49)
        );
        //    BGRA (align_even=false) preserves exact odd origins & dimensions.
        assert_eq!(
            compute_clean_aperture_crop(128, 128, 3.0, 5.0, 64.0, 48.0, false),
            (3, 75, 64, 48)
        );
        assert_eq!(
            compute_clean_aperture_crop(64, 64, f64::NAN, 0.0, 32.0, 32.0, true),
            (0, 0, 64, 64)
        );
        //    Lower-left (-4, 2, 20, 100) clamped to 64x64: x in [0, 16), top_y in [0, 62).
        assert_eq!(
            compute_clean_aperture_crop(64, 64, -4.0, 2.0, 20.0, 100.0, true),
            (0, 0, 16, 62)
        );
    }

    #[test]
    fn ffmpeg_hw_device_ctx_offset_resolver_covers_ffmpeg_4_through_8_and_rejects_unknown() {
        // FFmpeg 4/5/6 (libavcodec major 58/59/60): `max_pixels` (+0, 8B) -> `hw_device_ctx`
        // (+8, 8B) -> `hwaccel_flags` (+16) -> `apply_cropping` (+20) -> `extra_hw_frames` (+24).
        for major in [58u32, 59, 60] {
            let resolved =
                resolve_ffmpeg_hw_device_ctx_offset(major, 800, 816, 820, 824, 8).unwrap();
            assert_eq!(resolved, (808, None));
            // Reject if `apply_cropping` is missing/shifted.
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, 800, 816, 900, 824, 8).is_err());
            // Reject if `max_pixels` gap disagrees or is negative.
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, 792, 816, 820, 824, 8).is_err());
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, -1, 816, 820, 824, 8).is_err());
        }

        // FFmpeg 7/8 (libavcodec major 61/62): `hw_frames_ctx` (-16) -> `hw_device_ctx` (-8)
        // -> `hwaccel_flags` (+0) -> `extra_hw_frames` (+4), and `max_pixels` (> extra, 8B-aligned)
        // -> `apply_cropping` (`max_pixels + 8`).
        for major in [61u32, 62] {
            let resolved =
                resolve_ffmpeg_hw_device_ctx_offset(major, 792, 568, 800, 572, 8).unwrap();
            assert_eq!(resolved, (560, Some(552)));
            // Reject if `extra_hw_frames` delta isn't +4.
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, 792, 568, 800, 576, 8).is_err());
            // Reject negative / missing `max_pixels` or `apply_cropping` (R2 P1-09).
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, -1, 568, -1, 572, 8).is_err());
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, -1, 568, 800, 572, 8).is_err());
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, 792, 568, -1, 572, 8).is_err());
            // Reject misaligned `max_pixels`, `max_pixels <= extra`, or `crop != max_pixels + 8`.
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, 796, 568, 804, 572, 8).is_err());
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, 560, 568, 568, 572, 8).is_err());
            assert!(resolve_ffmpeg_hw_device_ctx_offset(major, 792, 568, 804, 572, 8).is_err());
        }

        // Unknown ABI major versions fail closed cleanly.
        assert!(resolve_ffmpeg_hw_device_ctx_offset(57, 800, 816, 820, 824, 8).is_err());
        assert!(resolve_ffmpeg_hw_device_ctx_offset(63, 792, 568, 800, 572, 8).is_err());
    }

    #[test]
    fn sps_scaling_list_extreme_se_values_never_overflow_and_preserve_vui_parsing() {
        struct BitWriter {
            bytes: Vec<u8>,
            cur: u8,
            bits: u8,
        }
        impl BitWriter {
            fn new() -> Self {
                Self {
                    bytes: Vec::new(),
                    cur: 0,
                    bits: 0,
                }
            }
            fn push_bit(&mut self, b: u32) {
                self.cur = (self.cur << 1) | ((b & 1) as u8);
                self.bits += 1;
                if self.bits == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.bits = 0;
                }
            }
            fn push_bits(&mut self, val: u32, n: usize) {
                for i in (0..n).rev() {
                    self.push_bit((val >> i) & 1);
                }
            }
            fn push_ue(&mut self, v: u32) {
                let code = u64::from(v) + 1;
                let leading = 63 - code.leading_zeros() as usize;
                for _ in 0..leading {
                    self.push_bit(0);
                }
                for i in (0..=leading).rev() {
                    self.push_bit(((code >> i) & 1) as u32);
                }
            }
            fn push_se(&mut self, v: i32) {
                let ue: u32 = if v > 0 {
                    (u64::try_from(v).unwrap() * 2 - 1) as u32
                } else {
                    (u64::try_from(-i64::from(v)).unwrap() * 2) as u32
                };
                self.push_ue(ue);
            }
            fn finish(mut self) -> Vec<u8> {
                if self.bits > 0 {
                    self.cur <<= 8 - self.bits;
                    self.bytes.push(self.cur);
                }
                self.bytes
            }
        }

        // Construct a High-profile (profile_idc=100) SPS with `seq_scaling_matrix_present_flag=1`
        // whose first 4x4 scaling list contains extreme `se()` values (`i32::MAX`, `i32::MIN + 1`,
        // `-300`, and large positive/negative deltas) followed by valid BT.709 Full VUI metadata.
        let mut bw = BitWriter::new();
        bw.push_bits(100, 8); // High profile
        bw.push_bits(0x00, 8);
        bw.push_bits(41, 8);
        bw.push_ue(0); // sps_id
        bw.push_ue(1); // chroma_format_idc = 4:2:0
        bw.push_ue(0); // bit_depth_luma_minus8
        bw.push_ue(0); // bit_depth_chroma_minus8
        bw.push_bit(0); // qpprime_y_zero_transform_bypass_flag
        bw.push_bit(1); // seq_scaling_matrix_present_flag
        // List 0 present with 16 extreme delta_scale entries.
        bw.push_bit(1);
        let extreme_deltas: [i32; 16] = [
            i32::MAX,
            i32::MIN + 1,
            -300,
            i32::MAX - 7,
            -1_000_000,
            1_000_000,
            i32::MAX,
            i32::MIN + 2,
            255,
            -255,
            512,
            -512,
            i32::MAX,
            i32::MIN + 1,
            12,
            -5,
        ];
        for d in extreme_deltas {
            bw.push_se(d);
        }
        // Remaining 7 scaling lists not present.
        for _ in 1..8 {
            bw.push_bit(0);
        }
        bw.push_ue(0); // log2_max_frame_num_minus4
        bw.push_ue(0); // pic_order_cnt_type
        bw.push_ue(0); // log2_max_pic_order_cnt_lsb_minus4
        bw.push_ue(1); // max_num_ref_frames
        bw.push_bit(0); // gaps_in_frame_num_value_allowed_flag
        bw.push_ue(3); // pic_width_in_mbs_minus1
        bw.push_ue(3); // pic_height_in_map_units_minus1
        bw.push_bit(1); // frame_mbs_only_flag
        bw.push_bit(1); // direct_8x8_inference_flag
        bw.push_bit(0); // frame_cropping_flag
        bw.push_bit(1); // vui_parameters_present_flag
        bw.push_bit(0); // aspect_ratio_info_present_flag
        bw.push_bit(0); // overscan_info_present_flag
        bw.push_bit(1); // video_signal_type_present_flag
        bw.push_bits(5, 3);
        bw.push_bit(1); // video_full_range_flag = Full
        bw.push_bit(1); // colour_description_present_flag
        bw.push_bits(1, 8);
        bw.push_bits(1, 8);
        bw.push_bits(1, 8); // BT.709

        // Escape any `0x00 0x00 0x00..=0x03` sequences into Annex-B NAL payload.
        let rbsp = bw.finish();
        let mut nal = vec![0x00, 0x00, 0x00, 0x01, 0x67];
        let mut zeros = 0u8;
        for b in rbsp {
            if zeros == 2 && b <= 0x03 {
                nal.push(0x03);
                zeros = 0;
            }
            nal.push(b);
            zeros = if b == 0 { zeros.saturating_add(1) } else { 0 };
        }

        // Must NOT panic under overflow-checked debug builds AND must reach VUI cleanly!
        assert_eq!(
            parse_h264_sps_vui_color(&nal),
            Some(BitstreamColorMeta {
                color_space: ColorSpace::Bt709,
                color_range: ColorRange::Full,
            })
        );
    }

    #[test]
    fn hardware_invalid_dimensions_and_plane_bounds_fallback_to_sw_with_decoder_reset() {
        enum GeometryFault {
            InvalidDimensions,
            InvalidPlaneBounds,
        }

        struct GeometryFaultHwBackend(GeometryFault);
        impl VideoDecoderBackend for GeometryFaultHwBackend {
            fn backend_id(&self) -> DecoderBackendId {
                DefaultDecoderFactory::platform_hw_backend_id()
            }
            fn codec(&self) -> VideoCodec {
                VideoCodec::H264
            }
            fn tier(&self) -> DecoderTier {
                DecoderTier::RamHw
            }
            fn decode(
                &mut self,
                _packet: &[u8],
                _pts_us: u64,
                _is_keyframe: bool,
            ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
                match self.0 {
                    GeometryFault::InvalidDimensions => Err(DecodeError::InvalidDimensions {
                        width: 0,
                        height: 0,
                    }),
                    GeometryFault::InvalidPlaneBounds => Err(DecodeError::InvalidPlaneBounds {
                        plane: 1,
                        stride: 64,
                        row_bytes: 128,
                        rows: 32,
                        offset: 0,
                        buf_len: 1024,
                    }),
                }
            }
            fn reset(&mut self) {}
        }

        struct GeometryFaultFactory(fn() -> GeometryFault);
        impl DecoderFactory for GeometryFaultFactory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match tier {
                    DecoderTier::VramHw => {
                        Err(DecodeError::HardwareFailure("no vram hw in mock".into()))
                    }
                    DecoderTier::RamHw => Ok(Box::new(GeometryFaultHwBackend((self.0)()))),
                    DecoderTier::RamSw => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::OpenH264Sw,
                        codec,
                        tier,
                        behavior: MockBehavior::DeliverYuvj420p,
                    })),
                }
            }
        }

        for fault_fn in [
            (|| GeometryFault::InvalidDimensions) as fn() -> GeometryFault,
            (|| GeometryFault::InvalidPlaneBounds) as fn() -> GeometryFault,
        ] {
            let mut pipe =
                DisplayDecoderPipeline::with_factory(VideoCodec::H264, GeometryFaultFactory(fault_fn))
                    .unwrap();
            assert_eq!(pipe.active_tier(), Some(DecoderTier::RamHw));

            let out = pipe
                .decode(
                    &[0x00, 0x00, 0x00, 0x01, 0x65],
                    PacketDecodeMeta {
                        pts_us: 55_000,
                        is_keyframe: true,
                        ..Default::default()
                    },
                )
                .expect("HW geometry error must escalate to SW instead of escaping");
            assert!(
                out.decoder_reset,
                "HW geometry fallback MUST surface decoder_reset = true"
            );
            assert_eq!(
                out.escalated_to,
                Some((VideoCodec::H264, DecoderTier::RamSw, DecoderBackendId::OpenH264Sw))
            );
            assert_eq!(pipe.active_tier(), Some(DecoderTier::RamSw));
            assert!(pipe.exclusions().h264_ram_hw);
            let recovered = out.frame.expect("IDR retry on SW backend must succeed");
            assert_eq!(recovered.pts_us, 55_000);
        }

        // Also verify mid-stream non-IDR hardware geometry fault arms IDR gate and sets
        // `decoder_reset = true` without dropping to an error.
        struct MidStreamGeomFaultHw {
            decoded_first: bool,
        }
        impl VideoDecoderBackend for MidStreamGeomFaultHw {
            fn backend_id(&self) -> DecoderBackendId {
                DefaultDecoderFactory::platform_hw_backend_id()
            }
            fn codec(&self) -> VideoCodec {
                VideoCodec::H264
            }
            fn tier(&self) -> DecoderTier {
                DecoderTier::RamHw
            }
            fn decode(
                &mut self,
                _packet: &[u8],
                pts_us: u64,
                _is_keyframe: bool,
            ) -> Result<Option<DecodedVideoFrame>, DecodeError> {
                if !self.decoded_first {
                    self.decoded_first = true;
                    let y = vec![128u8; 16];
                    let uv = vec![128u8; 4];
                    let planes = [
                        RawPlaneView { data: &y, offset: 0, stride: 4 },
                        RawPlaneView { data: &uv, offset: 0, stride: 2 },
                        RawPlaneView { data: &uv, offset: 0, stride: 2 },
                    ];
                    return DecodedVideoFrame::from_raw_planes(
                        RawPixelFormat::Yuv420p,
                        ColorSpace::Bt601,
                        ColorRange::Limited,
                        4,
                        4,
                        pts_us,
                        &planes,
                    )
                    .map(Some);
                }
                Err(DecodeError::InvalidPlaneBounds {
                    plane: 0,
                    stride: 4,
                    row_bytes: 8,
                    rows: 4,
                    offset: 0,
                    buf_len: 16,
                })
            }
            fn reset(&mut self) {}
        }
        struct MidStreamGeomFactory;
        impl DecoderFactory for MidStreamGeomFactory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match tier {
                    DecoderTier::VramHw => Err(DecodeError::HardwareFailure("skip vram".into())),
                    DecoderTier::RamHw => {
                        Ok(Box::new(MidStreamGeomFaultHw { decoded_first: false }))
                    }
                    DecoderTier::RamSw => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::OpenH264Sw,
                        codec,
                        tier,
                        behavior: MockBehavior::DeliverYuvj420p,
                    })),
                }
            }
        }
        let mut mid =
            DisplayDecoderPipeline::with_factory(VideoCodec::H264, MidStreamGeomFactory).unwrap();
        let first = mid
            .decode(
                &[0x00, 0x00, 0x00, 0x01, 0x65],
                PacketDecodeMeta {
                    pts_us: 1_000,
                    is_keyframe: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(first.frame.is_some());
        let p_fault = mid
            .decode(
                &[0x00, 0x00, 0x00, 0x01, 0x41],
                PacketDecodeMeta {
                    pts_us: 2_000,
                    is_keyframe: false,
                    ..Default::default()
                },
            )
            .expect("mid-stream HW InvalidPlaneBounds must escalate cleanly");
        assert!(p_fault.frame.is_none());
        assert!(p_fault.decoder_reset);
        assert!(p_fault.request_keyframe);
        assert!(mid.is_awaiting_keyframe());
        assert_eq!(mid.active_tier(), Some(DecoderTier::RamSw));
    }

    #[test]
    fn p010_10bit_frame_bounds_and_rgba_conversion_work_cleanly() {
        // 4x4 P010 full-range frame: Y = 0xFFFF (10-bit max), UV = (0x8000, 0x8000) neutral -> white RGBA.
        let mut y = Vec::with_capacity(4 * 4 * 2);
        for _ in 0..(4 * 4) {
            y.extend_from_slice(&0xFFFFu16.to_le_bytes());
        }
        let mut uv = Vec::with_capacity(2 * 2 * 4);
        for _ in 0..(2 * 2) {
            uv.extend_from_slice(&0x8000u16.to_le_bytes());
            uv.extend_from_slice(&0x8000u16.to_le_bytes());
        }
        let planes = [
            RawPlaneView {
                data: &y,
                offset: 0,
                stride: 8,
            },
            RawPlaneView {
                data: &uv,
                offset: 0,
                stride: 8,
            },
        ];
        let frame = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::P010,
            ColorSpace::Bt2020,
            ColorRange::Full,
            4,
            4,
            42_000,
            &planes,
        )
        .expect("P010 frame builds cleanly");
        assert_eq!(frame.layout, PixelLayout::P010);
        assert!(matches!(frame.backing, DecodedFrameBacking::Cpu { .. }));
        let rgba = frame.to_rgba();
        assert_eq!(rgba.len(), 4 * 4 * 4);
        assert_eq!(&rgba[0..4], &[255, 255, 255, 255]);
    }

    #[test]
    fn dmabuf_modifier_filter_fails_closed_on_empty_or_mismatched_pairs() {
        let nv12 = u32::from_le_bytes(*b"NV12");
        let p010 = u32::from_le_bytes(*b"P010");
        assert!(!dmabuf_modifier_supported(&[], nv12, 0));
        let table = vec![(nv12, 0u64), (p010, DRM_FORMAT_MOD_INVALID)];
        assert!(dmabuf_modifier_supported(&table, nv12, 0));
        assert!(!dmabuf_modifier_supported(&table, nv12, 0x0100_0000_0000_0001));
        assert!(dmabuf_modifier_supported(&table, p010, 0x0100_0000_0000_0002));
    }

    #[test]
    fn rebind_gpu_context_clears_vram_exclusion_and_rearms_idr_gate() {
        struct RebindableFactory {
            vram_ready: bool,
        }
        impl DecoderFactory for RebindableFactory {
            fn open(
                &self,
                codec: VideoCodec,
                tier: DecoderTier,
            ) -> Result<Box<dyn VideoDecoderBackend>, DecodeError> {
                match tier {
                    DecoderTier::VramHw if self.vram_ready => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::D3d11Va,
                        codec,
                        tier: DecoderTier::VramHw,
                        behavior: MockBehavior::DeliverYuvj420p,
                    })),
                    DecoderTier::VramHw => Err(DecodeError::HardwareFailure("device lost".into())),
                    DecoderTier::RamHw => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::D3d11Va,
                        codec,
                        tier: DecoderTier::RamHw,
                        behavior: MockBehavior::DeliverYuvj420p,
                    })),
                    DecoderTier::RamSw => Ok(Box::new(MockBackend {
                        id: DecoderBackendId::OpenH264Sw,
                        codec,
                        tier: DecoderTier::RamSw,
                        behavior: MockBehavior::DeliverYuvj420p,
                    })),
                }
            }

            fn rebind_gpu_context(&mut self, _new_ctx: GpuDecodeContext) {
                self.vram_ready = true;
            }
        }

        let mut pipe = DisplayDecoderPipeline::with_factory(
            VideoCodec::H264,
            RebindableFactory { vram_ready: false },
        )
        .unwrap();
        assert_eq!(pipe.active_tier(), Some(DecoderTier::RamHw));
        assert!(pipe.exclusions().is_excluded(VideoCodec::H264, DecoderTier::VramHw));

        let spec = pipe.rebind_gpu_context(GpuDecodeContext::None).unwrap();
        assert_eq!(spec.1, DecoderTier::VramHw);
        assert_eq!(pipe.active_tier(), Some(DecoderTier::VramHw));
        assert!(pipe.is_awaiting_keyframe());
    }
}
