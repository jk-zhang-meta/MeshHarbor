// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Frozen shared Presenter & Floating HUD boundary contract for MeshHarbor 9.6.0.
//!
//! Exported from `meshharbor-rc-viewer-core` so GPU presenter backends (Track V2:
//! Windows D3D11/DXGI, macOS Metal, Linux EGL/DMA-BUF) and the native input/IME/HUD
//! layer (Track V3) compile 100% in parallel against a single immutable trait & DTO seam.

use crate::datachannels::{CursorMsg, LosslessTileBatch};
use crate::decode::{DecodedVideoFrame, GpuDecodeContext};

/// Viewport scaling mode selected by the controller HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScalingMode {
    /// Aspect-ratio-preserving letterbox fit inside the local window.
    #[default]
    Fit,
    /// Exact 1:1 physical pixel mapping (point sampling, zero blur).
    OneToOne,
    /// Request remote host display resolution to match local viewport (`rc:display-match`).
    MatchDisplay,
}

impl ScalingMode {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Fit => "fit",
            Self::OneToOne => "one_to_one",
            Self::MatchDisplay => "match_display",
        }
    }
}

/// Axis-aligned rectangle in physical window pixels (top-left origin).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct HudRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl HudRect {
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.width.is_finite()
            || !self.height.is_finite()
            || self.width <= 0.0
            || self.height <= 0.0
    }

    #[inline]
    pub fn contains(&self, px: f32, py: f32) -> bool {
        !self.is_empty()
            && px >= self.x
            && py >= self.y
            && px < self.x + self.width
            && py < self.y + self.height
    }
}

/// Dirty RGBA8 texture rasterized by the Sequoia HUD renderer (CoreText / DirectWrite /
/// PangoCairo) and uploaded by the GPU presenter only when [`Self::revision`] changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HudTextureSurface {
    /// Tightly packed premultiplied RGBA8 pixels (`width * height * 4` bytes).
    pub rgba8: Vec<u8>,
    /// Physical surface width in pixels.
    pub width: u32,
    /// Physical surface height in pixels.
    pub height: u32,
    /// Monotonic revision bumped whenever `rgba8` is re-rasterized.
    pub revision: u64,
}

impl HudTextureSurface {
    /// Validate that `rgba8` has exact `width * height * 4` bytes with non-zero dimensions.
    pub fn is_valid(&self) -> bool {
        if self.width == 0 || self.height == 0 {
            return false;
        }
        (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|px| px.checked_mul(4))
            == Some(self.rgba8.len())
    }
}

/// Per-frame floating HUD composition packet handed to [`VideoPresenter::render`].
///
/// Direct Flip zero-overhead invariant: whenever `opacity <= 0.0` (or `surface.is_none()`),
/// GPU presenters MUST completely bypass offscreen Kawase blur render targets and HUD
/// composition passes.
#[derive(Debug, Clone, PartialEq)]
pub struct HudRenderPacket {
    /// Primary floating capsule bounds in physical window pixels.
    pub capsule_rect: HudRect,
    /// Opacity in `0.0..=1.0`. `0.0` signals complete Direct Flip bypass (no blur RT).
    pub opacity: f32,
    /// Rasterized RGBA8 HUD bitmap covering the capsule and optional open popover.
    pub surface: Option<HudTextureSurface>,
    /// Physical window dimensions `(width, height)` for which this packet was laid out.
    pub physical_size: (u32, u32),
    /// Optional open popover rectangle in physical window pixels.
    pub popover_rect: Option<HudRect>,
    /// Whether 2-pass Kawase backdrop blur should run over capsule/popover rects when visible.
    pub blur_enabled: bool,
    /// Capsule corner radius in physical pixels for GPU rounded-rect masking.
    pub corner_radius: f32,
}

impl Default for HudRenderPacket {
    fn default() -> Self {
        Self {
            capsule_rect: HudRect::default(),
            opacity: 0.0,
            surface: None,
            physical_size: (0, 0),
            popover_rect: None,
            blur_enabled: false,
            corner_radius: 16.0,
        }
    }
}

impl HudRenderPacket {
    /// True iff the HUD should be composited onto the swapchain this frame.
    #[inline]
    pub fn is_visible(&self) -> bool {
        self.opacity.is_finite()
            && self.opacity > 0.0
            && self
                .surface
                .as_ref()
                .is_some_and(HudTextureSurface::is_valid)
    }

    /// True iff the GPU presenter should allocate/run the offscreen Kawase blur pass.
    /// Guaranteed `false` when `opacity == 0.0` so Direct Flip incurs zero overhead!
    #[inline]
    pub fn should_blur(&self) -> bool {
        self.is_visible() && self.blur_enabled
    }

    /// True iff pointer coordinate `(px, py)` in physical pixels hits either the visible
    /// capsule or an open popover (used to suspend remote pointer forwarding).
    #[inline]
    pub fn hit_test(&self, px: f32, py: f32) -> bool {
        if !self.is_visible() {
            return false;
        }
        self.capsule_rect.contains(px, py)
            || self
                .popover_rect
                .as_ref()
                .is_some_and(|r| r.contains(px, py))
    }
}

/// Summary of the most recently presented frame and presenter counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PresentedFrameSummary {
    pub width: u32,
    pub height: u32,
    pub frames_presented: u64,
    pub tiles_applied: u64,
    pub stale_tiles_dropped: u64,
    pub yuvj_normalized: bool,
    pub stream_gen: u64,
    pub device_gen: u64,
    pub zero_copy_frames: u64,
}

/// Result of submitting a decoded video frame to [`VideoPresenter::present_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenterStepOutcome {
    Accepted,
    DroppedStaleGeneration { expected: u64, got: u64 },
    DeviceMismatch { expected: u64, got: u64 },
    Error(String),
}

/// Result of executing one swapchain/drawable present pass in [`VideoPresenter::render`].
#[derive(Debug)]
pub enum PresenterRenderOutcome {
    /// Frame presented cleanly; `present_ms` is the real measured GPU/CPU present duration.
    Presented { present_ms: f64 },
    /// Windows `DXGI_ERROR_DEVICE_REMOVED` / `DXGI_ERROR_DEVICE_RESET`: presenter has
    /// rebuilt its GPU device and swapchain; caller MUST call
    /// `session_handle.rebind_gpu_context(new_ctx)` and request an IDR keyframe.
    DeviceLost { new_ctx: GpuDecodeContext },
    /// Unrecoverable GPU presentation failure: caller degrades cleanly to CPU/softbuffer/X11.
    FallbackToCpu(String),
}

/// Frozen presentation contract implemented by Windows D3D11/DXGI, macOS Metal, Linux
/// EGL/GLES2 DMA-BUF, software `softbuffer`/`x11rb`, and headless presenters.
pub trait VideoPresenter {
    /// Return the GPU decode context to inject into [`crate::decode::DefaultDecoderFactory`]
    /// so hardware decoders emit zero-copy surfaces on the presenter's GPU device.
    fn gpu_decode_context(&self) -> GpuDecodeContext {
        GpuDecodeContext::None
    }

    /// Stage/upload the latest decoded frame (zero-copy GPU surface lease or CPU planes).
    fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome;

    /// Overlay `frame_seq`-fenced persistent 64x64 lossless still-refinement RGBA tiles.
    fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch);

    /// Update remote software/GPU cursor bitmap or coordinates.
    fn update_cursor(&mut self, msg: CursorMsg);

    /// Change viewport scaling mode (`Fit`, `OneToOne`, `MatchDisplay`).
    fn set_scaling_mode(&mut self, mode: ScalingMode);

    /// Notify presenter of physical window dimensions and HiDPI scale factor changes.
    fn resize(&mut self, physical_w: u32, physical_h: u32, scale_factor: f64);

    /// Render the staged video frame + persistent lossless tiles + GPU cursor + optional
    /// floating HUD pass. Presenters MUST bypass offscreen blur RTs when `hud` is `None`
    /// or `hud.opacity == 0.0`.
    fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome;

    /// Return current presenter statistics snapshot.
    fn summary(&self) -> PresentedFrameSummary;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hud_packet_opacity_zero_bypasses_visibility_blur_and_hittest() {
        let surf = HudTextureSurface {
            rgba8: vec![255; 10 * 4 * 4],
            width: 10,
            height: 4,
            revision: 1,
        };
        assert!(surf.is_valid());

        let hidden = HudRenderPacket {
            capsule_rect: HudRect::new(100.0, 20.0, 320.0, 44.0),
            opacity: 0.0,
            surface: Some(surf.clone()),
            physical_size: (1920, 1080),
            popover_rect: Some(HudRect::new(120.0, 72.0, 240.0, 180.0)),
            blur_enabled: true,
            corner_radius: 16.0,
        };
        assert!(!hidden.is_visible());
        assert!(!hidden.should_blur());
        assert!(!hidden.hit_test(150.0, 30.0));

        let visible = HudRenderPacket {
            opacity: 0.92,
            ..hidden
        };
        assert!(visible.is_visible());
        assert!(visible.should_blur());
        assert!(visible.hit_test(150.0, 30.0));
        assert!(visible.hit_test(200.0, 150.0));
        assert!(!visible.hit_test(10.0, 10.0));

        let bad_surf = HudTextureSurface {
            rgba8: vec![0; 3],
            width: 10,
            height: 4,
            revision: 2,
        };
        assert!(!bad_surf.is_valid());
        let visible_bad = HudRenderPacket {
            surface: Some(bad_surf),
            ..visible
        };
        assert!(!visible_bad.is_visible());
        assert!(!visible_bad.should_blur());
    }
}
