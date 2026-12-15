// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD

//! FR-77 P4 / FR-78 P1 — the hardware device and frame contexts the
//! `*_vaapi`, `*_d3d12va` and `*_vulkan` encoders need, which nothing else
//! in the cascade does.
//!
//! NVENC, QSV and AMF open their own device behind the encoder; these three
//! take hardware frames (`AV_PIX_FMT_VAAPI` / `AV_PIX_FMT_D3D12` /
//! `AV_PIX_FMT_VULKAN`) from an `AVHWFramesContext` bound to an
//! `AVHWDeviceContext`, so the pump has to (1) open a device, (2) allocate
//! a frame pool in the encoder's software format (NV12, or the 4:4:4 form),
//! and (3) upload every software frame into that pool before `send_frame`.
//! ffmpeg-next 9 wraps none of this, hence the raw `ffmpeg_sys_next` calls,
//! each one bounded to this file. The sequence is the SAME for all three
//! device types — only the device candidates differ:
//!
//! | kind | opens | candidates, in order |
//! |---|---|---|
//! | VAAPI (Linux) | a DRM render node | pinned `vaapi_device`, then `/dev/dri/renderD128`…`135` that exist |
//! | D3D12 (Windows) | a DXGI adapter by index | pinned `d3d12_adapter`, then `0`…`3` |
//! | Vulkan (Linux, Windows) | a physical device by index or name | pinned `vulkan_device`, then `0`…`3` |
//!
//! Each candidate device is opened lazily and ONCE per process and kept;
//! which device an encoder lands on is decided by its OPEN
//! (`open_on_some_device`: the preferred device first, then the rest), because
//! that is a per-codec, per-driver fact — on a two-GPU laptop device 0 is the
//! iGPU, which may lack the codec (no AV1 on an RDNA2 iGPU) or the video-encode
//! queue altogether (measured: the dev box's Vulkan device 0 had no
//! `VK_KHR_video_encode_queue`, the RTX did). The winner is remembered, so a
//! session lands where the probe proved. A kind with no usable device says so
//! once and every name of that kind fails in one line; the cascade moves on.
//! Both D3D12 and Vulkan are dlopen'd by FFmpeg itself (`d3d12.dll` /
//! `vulkan-1.dll` / `libvulkan.so.1`), so a host without them loses cells,
//! never the daemon.
//!
//! `/dev/dxg` (WSL2's GPU device) is deliberately NOT a VAAPI candidate,
//! measured 2026-09-08: a WSL2 distro has no `/dev/dri` at all, `/dev/dxg` is
//! a misc-major node (10:125), and libva's DRM display refuses anything that
//! is not a DRM-major character device with nothing but an `fstat`.

use anyhow::{Result, anyhow};
use ffmpeg_next::frame;
use ffmpeg_next::sys as ff;

/// The three hardware-frame backends, keyed by the FFmpeg encoder name's
/// suffix. `None` = a software-frame encoder (NVENC, QSV, AMF, VideoToolbox
/// take NV12 / planar / packed frames straight from the pump).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HwKind {
    Vaapi,
    D3d12,
    Vulkan,
}

impl HwKind {
    pub(crate) fn of(name: &str) -> Option<Self> {
        if name.ends_with("_vaapi") {
            Some(Self::Vaapi)
        } else if name.ends_with("_d3d12va") {
            Some(Self::D3d12)
        } else if name.ends_with("_vulkan") {
            Some(Self::Vulkan)
        } else {
            None
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Vaapi => "vaapi",
            Self::D3d12 => "d3d12",
            Self::Vulkan => "vulkan",
        }
    }

    // The stub (macOS) never opens a device, so these are dead there.
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    fn hw_type(self) -> ff::AVHWDeviceType {
        match self {
            Self::Vaapi => ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI,
            Self::D3d12 => ff::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D12VA,
            Self::Vulkan => ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VULKAN,
        }
    }

    /// The hardware pixel format the encoder is opened with (the pool's
    /// `format`); the pool's `sw_format` carries the real layout.
    pub(crate) fn pixel(self) -> ff::AVPixelFormat {
        match self {
            Self::Vaapi => ff::AVPixelFormat::AV_PIX_FMT_VAAPI,
            Self::D3d12 => ff::AVPixelFormat::AV_PIX_FMT_D3D12,
            Self::Vulkan => ff::AVPixelFormat::AV_PIX_FMT_VULKAN,
        }
    }

    /// The frame pool's software format: what the pump uploads. 4:4:4 is
    /// packed VUYX on VAAPI (FFmpeg n9's VAAPI encoders list VUYX, never
    /// planar) and planar `yuv444p` on Vulkan (the driver's format list is
    /// consulted at open); D3D12 video encode is 4:2:0 only (NV12 / P010),
    /// so it is never asked for 4:4:4 and takes NV12 regardless.
    pub(crate) fn sw_format(self, chroma444: bool) -> ff::AVPixelFormat {
        match (self, chroma444) {
            (Self::Vaapi, true) => ff::AVPixelFormat::AV_PIX_FMT_VUYX,
            (Self::Vulkan, true) => ff::AVPixelFormat::AV_PIX_FMT_YUV444P,
            _ => ff::AVPixelFormat::AV_PIX_FMT_NV12,
        }
    }

    /// Whether this backend's 4:4:4 input is the packed VUYX layout (the
    /// pump then interleaves the planes) rather than planar `yuv444p`.
    pub(crate) fn packed444(self) -> bool {
        matches!(self, Self::Vaapi)
    }

    /// The device strings to try, in order. `pinned` is the kind's config
    /// key; `exists` answers for a path so the VAAPI order is testable
    /// without a `/dev`. A `None` entry = "let FFmpeg pick" (Vulkan's
    /// default device).
    // The stub (macOS) never opens a device, so these are dead there.
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    pub(crate) fn candidates(
        self,
        pinned: Option<&str>,
        exists: &dyn Fn(&str) -> bool,
    ) -> Vec<Option<String>> {
        if let Some(p) = pinned.map(str::trim).filter(|p| !p.is_empty()) {
            return vec![Some(p.to_string())];
        }
        match self {
            Self::Vaapi => (128..=135)
                .map(|n| format!("/dev/dri/renderD{n}"))
                .filter(|p| exists(p))
                .map(Some)
                .collect(),
            // Both by index, 0..3: on a two-GPU laptop device 0 is the iGPU
            // and the dGPU is 1 — the open decides which one can encode
            // (`open_on_some_device`), so every index is a candidate.
            Self::D3d12 | Self::Vulkan => (0..=3).map(|n| Some(n.to_string())).collect(),
        }
    }

    /// The config key (as the `MESHHARBORD_*` suffix) that pins this kind's
    /// device.
    // The stub (macOS) never opens a device, so these are dead there.
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    pub(crate) fn pin_key(self) -> &'static str {
        match self {
            Self::Vaapi => "VAAPI_DEVICE",
            Self::D3d12 => "D3D12_ADAPTER",
            Self::Vulkan => "VULKAN_DEVICE",
        }
    }

    /// Which kinds this OS can open at all. The other kinds' names fail in
    /// one line before any FFI: VAAPI is Linux's, D3D12 is Windows's, Vulkan
    /// is both (macOS is VideoToolbox's, and its FFmpeg tree carries none).
    // The stub (macOS) never opens a device, so these are dead there.
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    pub(crate) fn supported_here(self) -> bool {
        match self {
            Self::Vaapi => cfg!(target_os = "linux"),
            Self::D3d12 => cfg!(target_os = "windows"),
            Self::Vulkan => cfg!(any(target_os = "linux", target_os = "windows")),
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
pub(crate) fn pinned_device(kind: HwKind) -> Option<String> {
    tunnel_core::env::node_env(kind.pin_key()).filter(|v| !v.trim().is_empty())
}

/// FFmpeg's error text for a negative return.
#[allow(dead_code)]
fn ff_err(rc: i32) -> String {
    let mut buf = [0u8; 128];
    // SAFETY: fixed-size buffer, FFmpeg NUL-terminates within it.
    unsafe {
        ff::av_strerror(rc, buf.as_mut_ptr() as *mut std::os::raw::c_char, buf.len());
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    format!("{} ({})", String::from_utf8_lossy(&buf[..end]), rc)
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
mod real {
    use super::*;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, Weak};

    /// A shared hardware device: an `AVBufferRef` to the `AVHWDeviceContext`.
    /// Held via `Arc<Device>` by live [`Frames`] pools and weakly cached in
    /// [`SlotState::Open`] so dropping the last active encoder frees the
    /// underlying GPU device context and VRAM instead of pinning it forever.
    pub(crate) struct Device {
        buf: *mut ff::AVBufferRef,
    }
    // SAFETY: the device context is reference-counted and thread-safe to
    // share by FFmpeg's contract (every hwframes ctx takes its own ref); the
    // pointer is never mutated after creation except in `Drop` when the last
    // `Arc<Device>` is released.
    unsafe impl Send for Device {}
    unsafe impl Sync for Device {}

    impl Drop for Device {
        fn drop(&mut self) {
            // SAFETY: `Device` owns one reference from `av_hwdevice_ctx_create`;
            // `av_buffer_unref` decrements it and sets `self.buf` to null.
            unsafe { ff::av_buffer_unref(&mut self.buf) };
        }
    }

    /// One candidate device of a kind: opened lazily when a session needs it,
    /// shared across concurrent encoders via `Weak<Device>`, and reopened
    /// cleanly once all encoders drop and release VRAM. A device that failed
    /// its initial open stays failed.
    struct Slot {
        cand: Option<String>,
        state: SlotState,
    }

    enum SlotState {
        Untried,
        Failed,
        Open(Weak<Device>),
    }

    struct Kind {
        slots: Mutex<Vec<Slot>>,
        /// The index of the device the last successful open used: tried
        /// first next time, so a session lands on the device the probe
        /// proved without re-walking the failures.
        preferred: AtomicUsize,
    }

    static VAAPI: OnceLock<Kind> = OnceLock::new();
    static D3D12: OnceLock<Kind> = OnceLock::new();
    static VULKAN: OnceLock<Kind> = OnceLock::new();

    fn kind_state(kind: HwKind) -> &'static Kind {
        let slot = match kind {
            HwKind::Vaapi => &VAAPI,
            HwKind::D3d12 => &D3D12,
            HwKind::Vulkan => &VULKAN,
        };
        slot.get_or_init(|| {
            let exists = |p: &str| std::path::Path::new(p).exists();
            let cands = if kind.supported_here() {
                kind.candidates(pinned_device(kind).as_deref(), &exists)
            } else {
                Vec::new()
            };
            if cands.is_empty() {
                tracing::info!(
                    backend = kind.label(),
                    "hwframes: no device candidate on this host — no cells for this backend"
                );
            }
            Kind {
                slots: Mutex::new(
                    cands
                        .into_iter()
                        .map(|cand| Slot {
                            cand,
                            state: SlotState::Untried,
                        })
                        .collect(),
                ),
                preferred: AtomicUsize::new(0),
            }
        })
    }

    /// Run `open` against the kind's candidate devices — the preferred one
    /// first, then the rest in order — until it succeeds. Each device is
    /// opened lazily and once; each failure (of the device, or of `open` on
    /// it) is logged and the next candidate tried. The error of the last
    /// attempt comes back when none worked.
    ///
    /// Why the OPEN decides and not the device: which physical device can
    /// run a given encoder is a per-codec, per-driver fact (an RDNA2 iGPU
    /// has HEVC but no AV1; a Vulkan device may lack the video-encode
    /// queue entirely), and the only honest probe of it is the encoder's
    /// own open.
    pub(crate) fn open_on_some_device<T>(
        kind: HwKind,
        mut open: impl FnMut(Arc<Device>) -> Result<T>,
    ) -> Result<T> {
        let state = kind_state(kind);
        let n = state.slots.lock().unwrap_or_else(|e| e.into_inner()).len();
        if n == 0 {
            return Err(anyhow!("no {} device on this host", kind.label()));
        }
        let start = state.preferred.load(Ordering::Relaxed) % n;
        let mut last_err: Option<anyhow::Error> = None;
        for step in 0..n {
            let idx = (start + step) % n;
            let (cand, dev) = {
                let mut slots = state.slots.lock().unwrap_or_else(|e| e.into_inner());
                let slot = &mut slots[idx];
                match &slot.state {
                    SlotState::Failed => continue,
                    SlotState::Open(weak) => {
                        if let Some(dev) = weak.upgrade() {
                            (slot.cand.clone(), dev)
                        } else {
                            match open_device(kind, slot.cand.as_deref()) {
                                Ok(buf) => {
                                    tracing::debug!(
                                        backend = kind.label(),
                                        device = slot.cand.as_deref().unwrap_or("(default)"),
                                        "hwframes: device reopened after idle release"
                                    );
                                    let dev = Arc::new(Device { buf });
                                    slot.state = SlotState::Open(Arc::downgrade(&dev));
                                    (slot.cand.clone(), dev)
                                }
                                Err(e) => {
                                    tracing::info!(
                                        backend = kind.label(),
                                        device = slot.cand.as_deref().unwrap_or("(default)"),
                                        %e,
                                        "hwframes: device reopen failed"
                                    );
                                    // Previously opened once: leave Untried so a transient
                                    // driver reset can recover on the next session.
                                    slot.state = SlotState::Untried;
                                    last_err = Some(e);
                                    continue;
                                }
                            }
                        }
                    }
                    SlotState::Untried => match open_device(kind, slot.cand.as_deref()) {
                        Ok(buf) => {
                            tracing::info!(
                                backend = kind.label(),
                                device = slot.cand.as_deref().unwrap_or("(default)"),
                                "hwframes: device opened"
                            );
                            let dev = Arc::new(Device { buf });
                            slot.state = SlotState::Open(Arc::downgrade(&dev));
                            (slot.cand.clone(), dev)
                        }
                        Err(e) => {
                            tracing::info!(
                                backend = kind.label(),
                                device = slot.cand.as_deref().unwrap_or("(default)"),
                                %e,
                                "hwframes: device did not open"
                            );
                            slot.state = SlotState::Failed;
                            continue;
                        }
                    },
                }
            };
            match open(dev) {
                Ok(v) => {
                    if state.preferred.swap(idx, Ordering::Relaxed) != idx {
                        tracing::info!(
                            backend = kind.label(),
                            device = cand.as_deref().unwrap_or("(default)"),
                            "hwframes: encoder opened on this device — preferred from now on"
                        );
                    }
                    return Ok(v);
                }
                Err(e) => {
                    tracing::debug!(
                        backend = kind.label(),
                        device = cand.as_deref().unwrap_or("(default)"),
                        %e,
                        "hwframes: open failed on this device — trying the next"
                    );
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("no {} device opened on this host", kind.label())))
    }

    fn open_device(kind: HwKind, device: Option<&str>) -> Result<*mut ff::AVBufferRef> {
        let c = device
            .map(|d| CString::new(d).map_err(|_| anyhow!("device string has a NUL")))
            .transpose()?;
        let mut buf: *mut ff::AVBufferRef = std::ptr::null_mut();
        // SAFETY: `buf` is a valid out-pointer, `c` outlives the call (a
        // null device string means "default"), no options dict, no flags.
        // On failure FFmpeg leaves `buf` null.
        let rc = unsafe {
            ff::av_hwdevice_ctx_create(
                &mut buf,
                kind.hw_type(),
                c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                std::ptr::null_mut(),
                0,
            )
        };
        if rc < 0 || buf.is_null() {
            return Err(anyhow!(
                "av_hwdevice_ctx_create({}, {}) failed: {}",
                kind.label(),
                device.unwrap_or("default"),
                ff_err(rc)
            ));
        }
        Ok(buf)
    }

    /// One encoder's frame pool on a shared device.
    ///
    /// Field order is load-bearing: `Frames::drop` unrefs `buf` BEFORE `_device`
    /// drops so the frames context releases ahead of the device context.
    pub(crate) struct Frames {
        buf: *mut ff::AVBufferRef,
        _device: Arc<Device>,
    }
    // SAFETY: the frames context is reference-counted; the encoder that
    // owns this handle is the only user of the pool from the media thread.
    unsafe impl Send for Frames {}

    impl Frames {
        pub(crate) fn new(
            dev: Arc<Device>,
            kind: HwKind,
            sw_format: ff::AVPixelFormat,
            width: u32,
            height: u32,
        ) -> Result<Self> {
            // SAFETY: `dev.buf` is a live device ref; the returned buffer's
            // data IS an AVHWFramesContext by FFmpeg's contract.
            let buf = unsafe { ff::av_hwframe_ctx_alloc(dev.buf) };
            if buf.is_null() {
                return Err(anyhow!("av_hwframe_ctx_alloc failed"));
            }
            // SAFETY: as above; the fields are plain ints/enums set before
            // init, exactly as `ffmpeg -init_hw_device` does.
            let rc = unsafe {
                let ctx = (*buf).data as *mut ff::AVHWFramesContext;
                (*ctx).format = kind.pixel();
                (*ctx).sw_format = sw_format;
                (*ctx).width = width as i32;
                (*ctx).height = height as i32;
                // A generous pool: the pump holds at most a handful in
                // flight (async_depth=1), the rest is headroom for the
                // driver's own reordering.
                (*ctx).initial_pool_size = 20;
                ff::av_hwframe_ctx_init(buf)
            };
            if rc < 0 {
                let mut b = buf;
                // SAFETY: unref the buffer we own; sets it null.
                unsafe { ff::av_buffer_unref(&mut b) };
                return Err(anyhow!(
                    "av_hwframe_ctx_init({}) failed: {}",
                    kind.label(),
                    ff_err(rc)
                ));
            }
            Ok(Self { buf, _device: dev })
        }

        /// A NEW reference for an encoder's `hw_frames_ctx` (the codec
        /// context unrefs it when it is freed).
        pub(crate) fn new_ref(&self) -> *mut ff::AVBufferRef {
            // SAFETY: `self.buf` is live for as long as `self`.
            let r = unsafe { ff::av_buffer_ref(self.buf) };
            assert!(
                !r.is_null(),
                "av_buffer_ref(hw_frames_ctx) returned null (out of memory)"
            );
            r
        }

        /// Upload one software frame (NV12 / VUYX / yuv444p, pts + pict_type
        /// set) into a pool frame the encoder accepts. `copy_props` carries
        /// the pts and the forced-I picture type across.
        pub(crate) fn upload(&self, sw: &frame::Video) -> Result<frame::Video> {
            let mut hw = frame::Video::empty();
            // SAFETY: `hw` is an empty AVFrame we own; the pool hands it a
            // hardware surface; `sw` is a fully populated software frame.
            unsafe {
                let rc = ff::av_hwframe_get_buffer(self.buf, hw.as_mut_ptr(), 0);
                if rc < 0 {
                    return Err(anyhow!("av_hwframe_get_buffer failed: {}", ff_err(rc)));
                }
                let rc = ff::av_hwframe_transfer_data(hw.as_mut_ptr(), sw.as_ptr(), 0);
                if rc < 0 {
                    return Err(anyhow!("av_hwframe_transfer_data failed: {}", ff_err(rc)));
                }
                let rc = ff::av_frame_copy_props(hw.as_mut_ptr(), sw.as_ptr());
                if rc < 0 {
                    return Err(anyhow!("av_frame_copy_props failed: {}", ff_err(rc)));
                }
            }
            Ok(hw)
        }

        /// Query the underlying `AVHWDeviceType` bound to this frames pool.
        pub(crate) fn device_type(&self) -> Option<ff::AVHWDeviceType> {
            // SAFETY: `self.buf` holds a valid initialized `AVHWFramesContext`.
            unsafe {
                if self.buf.is_null() {
                    return None;
                }
                let frames_ctx = (*self.buf).data as *const ff::AVHWFramesContext;
                if frames_ctx.is_null() || (*frames_ctx).device_ctx.is_null() {
                    return None;
                }
                Some((*(*frames_ctx).device_ctx).type_)
            }
        }

        /// Attempt zero-copy GPU surface import when `surface` matches this pool's
        /// `AVHWDeviceType` and dimensions; returns `None` on mismatch or unsupported
        /// surface format so the caller falls back seamlessly to CPU upload.
        pub(crate) fn try_import_gpu_surface(
            &self,
            surface: crate::capture::GpuSurfaceHandle,
            encoder_name: &str,
            width: u32,
            height: u32,
            pts: i64,
            force_keyframe: bool,
        ) -> Option<frame::Video> {
            let pool_type = self.device_type()?;
            if encoder_hw_device_type(encoder_name) != Some(pool_type)
                || !surface_matches_hw_type(surface, pool_type)
            {
                return None;
            }
            // Pool dimensions must match the encoder's frame dimensions cleanly.
            // SAFETY: `self.buf` was verified non-null above.
            let (pool_w, pool_h) = unsafe {
                let ctx = (*self.buf).data as *const ff::AVHWFramesContext;
                ((*ctx).width as u32, (*ctx).height as u32)
            };
            if pool_w != width || pool_h != height {
                return None;
            }
            let _ = (pts, force_keyframe);
            // Cross-adapter / explicit external-texture zero-copy requires a shared
            // device binding with matching adapter LUID / DRM modifier. Return `None`
            // until adapter-pinned pool wrapping is enabled, falling back cleanly to CPU upload.
            None
        }
    }

    impl Drop for Frames {
        fn drop(&mut self) {
            // SAFETY: we own exactly one ref; unref sets the pointer null.
            unsafe { ff::av_buffer_unref(&mut self.buf) };
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[allow(unused_imports)]
pub(crate) use real::{Device, Frames, open_on_some_device};

/// macOS: no hardware-frame backend at all (its FFmpeg tree carries only
/// VideoToolbox, which takes software frames). The types exist so the
/// encoder's code has ONE shape everywhere.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod stub {
    use super::*;
    use std::sync::Arc;

    pub(crate) struct Device;

    pub(crate) fn open_on_some_device<T>(
        kind: HwKind,
        _open: impl FnMut(Arc<Device>) -> Result<T>,
    ) -> Result<T> {
        Err(anyhow!(
            "no {} device on this host (hardware frames are Linux/Windows-only)",
            kind.label()
        ))
    }

    pub(crate) struct Frames;

    impl Frames {
        pub(crate) fn new(
            _dev: Arc<Device>,
            _kind: HwKind,
            _sw: ff::AVPixelFormat,
            _w: u32,
            _h: u32,
        ) -> Result<Self> {
            Err(anyhow!("hardware frames are Linux/Windows-only"))
        }
        pub(crate) fn new_ref(&self) -> *mut ff::AVBufferRef {
            std::ptr::null_mut()
        }
        pub(crate) fn upload(&self, _sw: &frame::Video) -> Result<frame::Video> {
            Err(anyhow!("hardware frames are Linux/Windows-only"))
        }
        pub(crate) fn device_type(&self) -> Option<ff::AVHWDeviceType> {
            None
        }
        pub(crate) fn try_import_gpu_surface(
            &self,
            _surface: crate::capture::GpuSurfaceHandle,
            _encoder_name: &str,
            _width: u32,
            _height: u32,
            _pts: i64,
            _force_keyframe: bool,
        ) -> Option<frame::Video> {
            None
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[allow(unused_imports)]
pub(crate) use stub::{Device, Frames, open_on_some_device};

/// Expected `AVHWDeviceType` for a given FFmpeg encoder backend when importing
/// external capture surfaces (`GpuSurfaceHandle`).
pub(crate) fn encoder_hw_device_type(encoder_name: &str) -> Option<ff::AVHWDeviceType> {
    if encoder_name.ends_with("_vaapi") {
        Some(ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI)
    } else if encoder_name.ends_with("_d3d12va") {
        Some(ff::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D12VA)
    } else if encoder_name.ends_with("_vulkan") {
        Some(ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VULKAN)
    } else if encoder_name.ends_with("_videotoolbox") {
        Some(ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VIDEOTOOLBOX)
    } else if cfg!(target_os = "windows")
        && (encoder_name.contains("nvenc")
            || encoder_name.contains("qsv")
            || encoder_name.contains("amf"))
    {
        Some(ff::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D11VA)
    } else {
        None
    }
}

/// Whether `surface` carries a non-null native handle compatible with `hw_type`.
pub(crate) fn surface_matches_hw_type(
    surface: crate::capture::GpuSurfaceHandle,
    hw_type: ff::AVHWDeviceType,
) -> bool {
    match surface {
        crate::capture::GpuSurfaceHandle::D3D11SharedHandle(handle) => {
            handle != 0
                && matches!(
                    hw_type,
                    ff::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D11VA
                        | ff::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D12VA
                )
        }
        crate::capture::GpuSurfaceHandle::CvPixelBuffer(ptr) => {
            ptr != 0 && hw_type == ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VIDEOTOOLBOX
        }
        crate::capture::GpuSurfaceHandle::DmaBuf { fd, .. } => {
            fd >= 0
                && matches!(
                    hw_type,
                    ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI
                        | ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VULKAN
                )
        }
        crate::capture::GpuSurfaceHandle::None => false,
    }
}

/// Zero-copy GPU surface import hook for encoders without a pool-bound `hw_frames_ctx`
/// (macOS VideoToolbox `CVPixelBuffer`, or Windows D3D11VA `D3D11SharedHandle` when supported).
///
/// Returns `None` whenever the surface is absent, null, or belongs to a mismatched
/// device/adapter type so the caller transparently falls back to CPU conversion + upload.
pub(crate) fn try_import_standalone_gpu_surface(
    encoder_name: &str,
    surface: crate::capture::GpuSurfaceHandle,
    width: u32,
    height: u32,
    pts: i64,
    force_keyframe: bool,
) -> Option<frame::Video> {
    let hw_type = encoder_hw_device_type(encoder_name)?;
    if !surface_matches_hw_type(surface, hw_type) {
        return None;
    }

    #[cfg(target_os = "macos")]
    if let crate::capture::GpuSurfaceHandle::CvPixelBuffer(ptr) = surface
        && hw_type == ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VIDEOTOOLBOX
    {
        return import_videotoolbox_cv_pixel_buffer(ptr, width, height, pts, force_keyframe);
    }

    #[cfg(target_os = "windows")]
    if let crate::capture::GpuSurfaceHandle::D3D11SharedHandle(_handle) = surface
        && hw_type == ff::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D11VA
    {
        // Windows DXGI shared HANDLE zero-copy requires matching D3D11 adapter
        // LUID and encoder `AV_PIX_FMT_D3D11` context binding. Fall back cleanly
        // to CPU `par_convert` when no D3D11 `hw_frames_ctx` is attached.
        let _ = (width, height, pts, force_keyframe);
        return None;
    }

    let _ = (width, height, pts, force_keyframe);
    None
}

#[cfg(target_os = "macos")]
fn import_videotoolbox_cv_pixel_buffer(
    ptr: usize,
    width: u32,
    height: u32,
    pts: i64,
    force_keyframe: bool,
) -> Option<frame::Video> {
    use std::ffi::c_void;

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        fn CVPixelBufferRetain(pixelBuffer: *mut c_void) -> *mut c_void;
        fn CVPixelBufferRelease(pixelBuffer: *mut c_void);
    }

    unsafe extern "C" fn release_cv_pixel_buffer(opaque: *mut c_void, _data: *mut u8) {
        if !opaque.is_null() {
            unsafe { CVPixelBufferRelease(opaque) };
        }
    }

    let cv_ptr = ptr as *mut c_void;
    if cv_ptr.is_null() {
        return None;
    }
    // SAFETY: Caller passes a valid `CVPixelBufferRef` whose retain count we bump
    // and pair with `av_buffer_create`'s release destructor on frame teardown.
    unsafe {
        let retained = CVPixelBufferRetain(cv_ptr);
        if retained.is_null() {
            return None;
        }
        let buf_ref = ff::av_buffer_create(
            retained as *mut u8,
            std::mem::size_of::<*mut c_void>(),
            Some(release_cv_pixel_buffer),
            retained,
            0,
        );
        if buf_ref.is_null() {
            CVPixelBufferRelease(retained);
            return None;
        }
        let mut av = frame::Video::empty();
        let raw = av.as_mut_ptr();
        (*raw).format = ff::AVPixelFormat::AV_PIX_FMT_VIDEOTOOLBOX as std::os::raw::c_int;
        (*raw).width = width as i32;
        (*raw).height = height as i32;
        (*raw).pts = pts;
        if force_keyframe {
            av.set_kind(ffmpeg_next::util::picture::Type::I);
        }
        (*raw).data[3] = retained as *mut u8;
        (*raw).buf[0] = buf_ref;
        Some(av)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_follow_the_name_suffix() {
        assert_eq!(HwKind::of("hevc_vaapi"), Some(HwKind::Vaapi));
        assert_eq!(HwKind::of("h264_d3d12va"), Some(HwKind::D3d12));
        assert_eq!(HwKind::of("av1_vulkan"), Some(HwKind::Vulkan));
        assert_eq!(HwKind::of("hevc_nvenc"), None);
        assert_eq!(HwKind::of("hevc_videotoolbox"), None);
        assert_eq!(HwKind::of("vp9_qsv"), None);
    }

    /// The pin wins outright; otherwise VAAPI walks the render nodes in
    /// numeric order (only the ones that exist, never `/dev/dxg`), D3D12
    /// walks adapter indices 0–3, and Vulkan hands FFmpeg the default.
    #[test]
    fn candidates_per_kind() {
        let all = |_: &str| true;
        assert_eq!(
            HwKind::Vaapi.candidates(Some(" /dev/dri/renderD129 "), &all),
            vec![Some("/dev/dri/renderD129".to_string())]
        );
        assert_eq!(
            HwKind::Vaapi
                .candidates(Some("  "), &all)
                .first()
                .cloned()
                .flatten(),
            Some("/dev/dri/renderD128".to_string()),
            "a blank pin is no pin"
        );
        let v = HwKind::Vaapi.candidates(None, &all);
        assert_eq!(v.len(), 8);
        assert_eq!(v[7].as_deref(), Some("/dev/dri/renderD135"));
        assert!(!v.iter().flatten().any(|p| p.contains("dxg")));
        let wsl = |p: &str| p == "/dev/dxg";
        assert!(HwKind::Vaapi.candidates(None, &wsl).is_empty());

        let d = HwKind::D3d12.candidates(None, &all);
        assert_eq!(d.len(), 4);
        assert_eq!(d[0].as_deref(), Some("0"));
        assert_eq!(
            HwKind::D3d12.candidates(Some("1"), &all),
            vec![Some("1".to_string())]
        );

        assert_eq!(HwKind::Vulkan.candidates(None, &all).len(), 4);
        assert_eq!(
            HwKind::Vulkan.candidates(Some("NVIDIA GeForce RTX 5090"), &all),
            vec![Some("NVIDIA GeForce RTX 5090".to_string())]
        );
    }

    #[test]
    fn the_pool_format_follows_the_kind_and_the_chroma() {
        assert_eq!(
            HwKind::Vaapi.sw_format(false),
            ff::AVPixelFormat::AV_PIX_FMT_NV12
        );
        assert_eq!(
            HwKind::Vaapi.sw_format(true),
            ff::AVPixelFormat::AV_PIX_FMT_VUYX
        );
        assert_eq!(
            HwKind::Vulkan.sw_format(true),
            ff::AVPixelFormat::AV_PIX_FMT_YUV444P
        );
        assert_eq!(
            HwKind::D3d12.sw_format(true),
            ff::AVPixelFormat::AV_PIX_FMT_NV12,
            "D3D12 video encode is 4:2:0 only — never asked, never packed"
        );
        assert!(HwKind::Vaapi.packed444());
        assert!(!HwKind::Vulkan.packed444());
        assert!(!HwKind::D3d12.packed444());
    }

    #[test]
    fn each_kind_has_its_os() {
        assert_eq!(HwKind::Vaapi.supported_here(), cfg!(target_os = "linux"));
        assert_eq!(HwKind::D3d12.supported_here(), cfg!(target_os = "windows"));
        assert_eq!(
            HwKind::Vulkan.supported_here(),
            cfg!(any(target_os = "linux", target_os = "windows"))
        );
        assert_eq!(HwKind::Vaapi.pin_key(), "VAAPI_DEVICE");
        assert_eq!(HwKind::D3d12.pin_key(), "D3D12_ADAPTER");
        assert_eq!(HwKind::Vulkan.pin_key(), "VULKAN_DEVICE");
    }

    #[test]
    fn gpu_surface_matching_guards_adapter_and_device_type() {
        use crate::capture::GpuSurfaceHandle;

        assert_eq!(
            encoder_hw_device_type("hevc_vaapi"),
            Some(ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI)
        );
        assert_eq!(
            encoder_hw_device_type("h264_videotoolbox"),
            Some(ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VIDEOTOOLBOX)
        );
        assert!(surface_matches_hw_type(
            GpuSurfaceHandle::DmaBuf {
                fd: 7,
                stride: 1920 * 4,
                fourcc: 0x3432_5241,
            },
            ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI
        ));
        // Null/zero handle or mismatched device type fails closed for CPU fallback.
        assert!(!surface_matches_hw_type(
            GpuSurfaceHandle::D3D11SharedHandle(0),
            ff::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D11VA
        ));
        assert!(!surface_matches_hw_type(
            GpuSurfaceHandle::CvPixelBuffer(1234),
            ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI
        ));
        assert!(
            try_import_standalone_gpu_surface(
                "hevc_vaapi",
                GpuSurfaceHandle::D3D11SharedHandle(99),
                1920,
                1080,
                0,
                false
            )
            .is_none()
        );
    }
}
