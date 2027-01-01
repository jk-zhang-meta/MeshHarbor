// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Cross-platform video frame compositor, aspect-fit / 1:1 / match-display viewport
//! mapping, lossless 64x64 tile overlay, software cursor blending, offscreen/headless &
//! software presenters, and zero-copy platform GPU presenter factory seam.

#[path = "gpu/mod.rs"]
pub mod gpu;

use std::time::Instant;

use meshharbor_rc_viewer_core::datachannels::{CursorMsg, LosslessTileBatch};
use meshharbor_rc_viewer_core::decode::DecodedVideoFrame;
#[allow(unused_imports)]
pub use meshharbor_rc_viewer_core::{
    HudRect, HudRenderPacket, HudTextureSurface, PresentedFrameSummary, PresenterRenderOutcome,
    PresenterStepOutcome, ScalingMode, VideoPresenter,
};

/// Viewer-local presenter extension adding session-boundary media state reset (`P1-7`)
/// while preserving the frozen `meshharbor_rc_viewer_core::VideoPresenter` trait seam.
#[allow(dead_code)]
pub trait SessionResettablePresenter: VideoPresenter {
    /// Reset monotonic `stream_gen` back to `0`, clear staged frame/framebuffer, pending
    /// lossless tiles, and remote cursor overlay before installing a replacement session.
    fn reset_for_new_session(&mut self);
}

/// Transform between local window pixels and normalized remote desktop coordinates (`0.0..=1.0`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewportMapping {
    pub window_w: u32,
    pub window_h: u32,
    pub frame_w: u32,
    pub frame_h: u32,
    pub offset_x: f32,
    pub offset_y: f32,
    pub draw_w: f32,
    pub draw_h: f32,
}

impl ViewportMapping {
    /// Compute aspect-ratio-preserving letterbox fit (`ScalingMode::Fit`).
    pub fn compute(window_w: u32, window_h: u32, frame_w: u32, frame_h: u32) -> Self {
        Self::compute_with_mode(window_w, window_h, frame_w, frame_h, ScalingMode::Fit)
    }

    /// Compute viewport transform honoring [`ScalingMode`]:
    /// - [`ScalingMode::Fit`]: aspect-ratio-preserving centered letterbox.
    /// - [`ScalingMode::OneToOne`]: exact centered 1:1 physical pixels snapped to integer origin.
    /// - [`ScalingMode::MatchDisplay`]: aspect-preserving fill (1:1 exact when host matches display).
    #[allow(dead_code)]
    pub fn compute_with_mode(
        window_w: u32,
        window_h: u32,
        frame_w: u32,
        frame_h: u32,
        mode: ScalingMode,
    ) -> Self {
        if window_w == 0 || window_h == 0 || frame_w == 0 || frame_h == 0 {
            return Self {
                window_w,
                window_h,
                frame_w,
                frame_h,
                offset_x: 0.0,
                offset_y: 0.0,
                draw_w: window_w as f32,
                draw_h: window_h as f32,
            };
        }
        let ww = window_w as f32;
        let wh = window_h as f32;
        let fw = frame_w as f32;
        let fh = frame_h as f32;
        match mode {
            ScalingMode::OneToOne => {
                let offset_x = ((ww - fw) * 0.5).floor();
                let offset_y = ((wh - fh) * 0.5).floor();
                Self {
                    window_w,
                    window_h,
                    frame_w,
                    frame_h,
                    offset_x,
                    offset_y,
                    draw_w: fw,
                    draw_h: fh,
                }
            }
            ScalingMode::Fit | ScalingMode::MatchDisplay => {
                if mode == ScalingMode::MatchDisplay && window_w == frame_w && window_h == frame_h {
                    return Self {
                        window_w,
                        window_h,
                        frame_w,
                        frame_h,
                        offset_x: 0.0,
                        offset_y: 0.0,
                        draw_w: ww,
                        draw_h: wh,
                    };
                }
                let scale = (ww / fw).min(wh / fh);
                let mut draw_w = fw * scale;
                let mut draw_h = fh * scale;
                // Snap exact positive integer magnification origins and extents to physical pixel
                // boundaries so 1:1 / integer Fit viewports hit exact texel centers with zero edge
                // column/row duplication under half-open `[0, 1)` shader coverage.
                let rx = (draw_w as f64 / frame_w as f64).round();
                let ry = (draw_h as f64 / frame_h as f64).round();
                let is_exact_int = rx >= 1.0
                    && ry >= 1.0
                    && (draw_w as f64 - (frame_w as f64) * rx).abs() < 1e-3
                    && (draw_h as f64 - (frame_h as f64) * ry).abs() < 1e-3;
                let (offset_x, offset_y) = if is_exact_int {
                    draw_w = ((frame_w as f64) * rx) as f32;
                    draw_h = ((frame_h as f64) * ry) as f32;
                    (((ww - draw_w) * 0.5).floor(), ((wh - draw_h) * 0.5).floor())
                } else {
                    ((ww - draw_w) * 0.5, (wh - draw_h) * 0.5)
                };
                Self {
                    window_w,
                    window_h,
                    frame_w,
                    frame_h,
                    offset_x,
                    offset_y,
                    draw_w,
                    draw_h,
                }
            }
        }
    }

    /// True iff GPU shaders should select crisp point sampling instead of Lanczos-2 scaling
    /// (`OneToOne`, exact 1:1 physical pixel match, or exact positive integer magnification).
    #[allow(dead_code)]
    pub fn should_use_point_sampling(&self, mode: ScalingMode) -> bool {
        if mode == ScalingMode::OneToOne {
            return true;
        }
        if self.frame_w == 0 || self.frame_h == 0 || self.draw_w <= 0.0 || self.draw_h <= 0.0 {
            return true;
        }
        let rx = (self.draw_w as f64 / self.frame_w as f64).round();
        let ry = (self.draw_h as f64 / self.frame_h as f64).round();
        if rx < 1.0 || ry < 1.0 {
            return false;
        }
        let expected_w = (self.frame_w as f64) * rx;
        let expected_h = (self.frame_h as f64) * ry;
        (self.draw_w as f64 - expected_w).abs() < 1e-3
            && (self.draw_h as f64 - expected_h).abs() < 1e-3
    }

    /// Map a local window pointer pixel `(px, py)` into normalized remote `(0..=1, 0..=1)`.
    pub fn window_to_remote_norm(&self, px: f32, py: f32) -> Option<(f32, f32)> {
        if self.draw_w <= 0.0 || self.draw_h <= 0.0 {
            return None;
        }
        let nx = ((px - self.offset_x) / self.draw_w).clamp(0.0, 1.0);
        let ny = ((py - self.offset_y) / self.draw_h).clamp(0.0, 1.0);
        Some((nx, ny))
    }
}

/// Active remote software cursor state.
#[derive(Debug, Default, Clone)]
pub struct CursorOverlayState {
    pub visible: bool,
    pub id: u64,
    pub w: u32,
    pub h: u32,
    pub hx: i32,
    pub hy: i32,
    pub x: i32,
    pub y: i32,
    pub bgra: Vec<u8>,
}

/// Canonical RGBA + `0x00RRGGBB` framebuffer compositor preserving `YUVJ*` full-range
/// output, 64x64 lossless still-tile overlays, and remote cursor alpha blending.
#[derive(Debug, Default)]
pub struct RgbaCompositor {
    width: u32,
    height: u32,
    /// Wire sequence number of the currently presented base frame (used to validate
    /// `LosslessTileBatch::base_frame_seq` before compositing still refinement tiles).
    current_frame_seq: Option<u32>,
    /// Base RGBA pixels (decoded video + lossless still tiles, without cursor).
    base_rgba: Vec<u8>,
    /// Final composited `0x00RRGGBB` pixels (with optional software cursor).
    xrgb: Vec<u32>,
    cursor: CursorOverlayState,
    frames_presented: u64,
    tiles_applied: u64,
    stale_tiles_dropped: u64,
    last_yuvj_normalized: bool,
    stream_gen: u64,
    device_gen: u64,
    scaling_mode: ScalingMode,
    viewport_w: u32,
    viewport_h: u32,
    scale_factor: f64,
}

impl RgbaCompositor {
    pub fn new() -> Self {
        Self {
            scale_factor: 1.0,
            ..Self::default()
        }
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Reset all per-session media state (`stream_gen`, framebuffer, frame sequence,
    /// cursor overlay, and counters) while preserving window viewport & scaling mode (`P1-7`).
    pub fn reset_for_new_session(&mut self) {
        self.width = 0;
        self.height = 0;
        self.current_frame_seq = None;
        self.base_rgba.clear();
        self.xrgb.clear();
        self.cursor = CursorOverlayState::default();
        self.frames_presented = 0;
        self.tiles_applied = 0;
        self.stale_tiles_dropped = 0;
        self.last_yuvj_normalized = false;
        self.stream_gen = 0;
        self.device_gen = 0;
    }

    #[cfg(test)]
    pub fn xrgb_pixels(&self) -> &[u32] {
        &self.xrgb
    }

    /// Blit the composited frame into a target window surface `(dst_w x dst_h)` with
    /// aspect-ratio-preserving nearest scaling and dark letterboxing.
    pub fn blit_scaled_xrgb(&self, dst: &mut [u32], dst_w: u32, dst_h: u32) {
        self.blit_scaled_xrgb_with_mode(dst, dst_w, dst_h, self.scaling_mode);
    }

    /// Blit the composited frame into `(dst_w x dst_h)` honoring [`ScalingMode`].
    pub fn blit_scaled_xrgb_with_mode(
        &self,
        dst: &mut [u32],
        dst_w: u32,
        dst_h: u32,
        mode: ScalingMode,
    ) {
        dst.fill(0x0010_1216); // deep dark letterbox background
        if self.width == 0 || self.height == 0 || dst_w == 0 || dst_h == 0 {
            return;
        }
        let map = ViewportMapping::compute_with_mode(dst_w, dst_h, self.width, self.height, mode);
        let sw = self.width as usize;
        let sh = self.height as usize;
        let dw = dst_w as usize;
        let dh = dst_h as usize;

        // Exact pixel-center half-open coverage `[offset, offset + draw)`:
        // pixel center `p + 0.5` is covered iff `offset <= p + 0.5 < offset + draw`.
        let x_start = ((map.offset_x - 0.5).ceil() as i64).max(0).min(dw as i64) as usize;
        let y_start = ((map.offset_y - 0.5).ceil() as i64).max(0).min(dh as i64) as usize;
        let x_end = ((map.offset_x + map.draw_w - 0.5).ceil() as i64)
            .max(0)
            .min(dw as i64) as usize;
        let y_end = ((map.offset_y + map.draw_h - 0.5).ceil() as i64)
            .max(0)
            .min(dh as i64) as usize;
        if x_start >= x_end || y_start >= y_end || map.draw_w <= 0.0 || map.draw_h <= 0.0 {
            return;
        }

        for py in y_start..y_end {
            let fy = ((py as f32 + 0.5 - map.offset_y) / map.draw_h).clamp(0.0, 1.0);
            let sy = ((fy * sh as f32).floor() as usize).min(sh - 1);
            let src_row = sy * sw;
            let dst_row = py * dw;
            for px in x_start..x_end {
                let fx = ((px as f32 + 0.5 - map.offset_x) / map.draw_w).clamp(0.0, 1.0);
                let sx = ((fx * sw as f32).floor() as usize).min(sw - 1);
                dst[dst_row + px] = self.xrgb[src_row + sx];
            }
        }
    }

    fn rebuild_xrgb_with_cursor(&mut self) {
        let px_count = (self.width as usize) * (self.height as usize);
        self.xrgb.resize(px_count, 0);
        for (dst, rgba) in self.xrgb.iter_mut().zip(self.base_rgba.chunks_exact(4)) {
            *dst = ((rgba[0] as u32) << 16) | ((rgba[1] as u32) << 8) | (rgba[2] as u32);
        }

        if !self.cursor.visible
            || self.cursor.w == 0
            || self.cursor.h == 0
            || self.cursor.bgra.is_empty()
        {
            return;
        }
        let fw = self.width as i32;
        let fh = self.height as i32;
        let origin_x = self.cursor.x - self.cursor.hx;
        let origin_y = self.cursor.y - self.cursor.hy;

        for cy in 0..self.cursor.h as i32 {
            let py = origin_y + cy;
            if py < 0 || py >= fh {
                continue;
            }
            for cx in 0..self.cursor.w as i32 {
                let px = origin_x + cx;
                if px < 0 || px >= fw {
                    continue;
                }
                let ci = ((cy as usize) * (self.cursor.w as usize) + (cx as usize)) * 4;
                if ci + 4 > self.cursor.bgra.len() {
                    continue;
                }
                let sb = self.cursor.bgra[ci] as u32;
                let sg = self.cursor.bgra[ci + 1] as u32;
                let sr = self.cursor.bgra[ci + 2] as u32;
                let sa = self.cursor.bgra[ci + 3] as u32;
                if sa == 0 {
                    continue;
                }
                let di = (py as usize) * (self.width as usize) + (px as usize);
                if sa == 255 {
                    self.xrgb[di] = (sr << 16) | (sg << 8) | sb;
                } else {
                    let bg = self.xrgb[di];
                    let br = (bg >> 16) & 0xFF;
                    let bg_g = (bg >> 8) & 0xFF;
                    let bb = bg & 0xFF;
                    let inv = 255 - sa;
                    let r = (sr * sa + br * inv) / 255;
                    let g = (sg * sa + bg_g * inv) / 255;
                    let b = (sb * sa + bb * inv) / 255;
                    self.xrgb[di] = (r << 16) | (g << 8) | b;
                }
            }
        }
    }
}

impl VideoPresenter for RgbaCompositor {
    fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
        if frame.stream_gen < self.stream_gen {
            return PresenterStepOutcome::DroppedStaleGeneration {
                expected: self.stream_gen,
                got: frame.stream_gen,
            };
        }
        // Reject zero-copy GPU-only frames BEFORE mutating the previously displayed software
        // framebuffer so a queued GPU surface reaching software fallback never flashes black (P1-10)!
        if frame.cpu_planes().is_none() {
            return PresenterStepOutcome::Error(
                "software presenter requires CPU-backed frame (received zero-copy GPU backing)"
                    .to_string(),
            );
        }
        self.stream_gen = frame.stream_gen;
        self.device_gen = frame.device_gen;
        self.width = frame.width;
        self.height = frame.height;
        self.current_frame_seq = frame.frame_seq;
        let needed = (frame.width as usize) * (frame.height as usize) * 4;
        self.base_rgba.resize(needed, 0);
        frame.write_rgba_into(&mut self.base_rgba);
        self.frames_presented += 1;
        self.last_yuvj_normalized = frame.yuvj_normalized;
        self.rebuild_xrgb_with_cursor();
        PresenterStepOutcome::Accepted
    }

    fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
        if self.width == 0 || self.height == 0 {
            return;
        }
        // Apply refinement tiles ONLY when `base_frame_seq` matches the currently
        // presented base frame sequence (drop stale or mismatched batches cleanly).
        if self.current_frame_seq != Some(batch.base_frame_seq) {
            self.stale_tiles_dropped = self.stale_tiles_dropped.saturating_add(1);
            return;
        }
        let fw = self.width as usize;
        let fh = self.height as usize;
        for tile in &batch.tiles {
            let tx = tile.x as usize;
            let ty = tile.y as usize;
            let tw = tile.w as usize;
            let th = tile.h as usize;
            if tw == 0 || th == 0 {
                continue;
            }
            let expected = match tw.checked_mul(th).and_then(|px| px.checked_mul(4)) {
                Some(n) => n,
                None => continue,
            };
            if tile.rgba.len() < expected {
                continue;
            }
            let mut applied_any_row = false;
            for row in 0..th {
                let py = ty + row;
                if py >= fh {
                    break;
                }
                let copy_w = tw.min(fw.saturating_sub(tx));
                if copy_w == 0 {
                    continue;
                }
                let src_off = row * tw * 4;
                let dst_off = (py * fw + tx) * 4;
                self.base_rgba[dst_off..dst_off + copy_w * 4]
                    .copy_from_slice(&tile.rgba[src_off..src_off + copy_w * 4]);
                applied_any_row = true;
            }
            if applied_any_row {
                self.tiles_applied += 1;
            }
        }
        self.rebuild_xrgb_with_cursor();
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
                self.cursor.id = id;
                self.cursor.w = w;
                self.cursor.h = h;
                self.cursor.hx = hx;
                self.cursor.hy = hy;
                self.cursor.bgra = bgra;
                self.cursor.visible = true;
            }
            CursorMsg::Pos { id, x, y } => {
                self.cursor.id = id;
                self.cursor.x = x;
                self.cursor.y = y;
                self.cursor.visible = true;
            }
            CursorMsg::Hide => {
                self.cursor.visible = false;
            }
            CursorMsg::Clip { .. } => {}
        }
        if self.width > 0 && self.height > 0 {
            self.rebuild_xrgb_with_cursor();
        }
    }

    fn set_scaling_mode(&mut self, mode: ScalingMode) {
        self.scaling_mode = mode;
    }

    fn resize(&mut self, physical_w: u32, physical_h: u32, scale_factor: f64) {
        self.viewport_w = physical_w;
        self.viewport_h = physical_h;
        if scale_factor.is_finite() && scale_factor > 0.0 {
            self.scale_factor = scale_factor;
        }
    }

    fn render(&mut self, _hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
        PresenterRenderOutcome::Presented { present_ms: 0.0 }
    }

    fn summary(&self) -> PresentedFrameSummary {
        PresentedFrameSummary {
            width: self.width,
            height: self.height,
            frames_presented: self.frames_presented,
            tiles_applied: self.tiles_applied,
            stale_tiles_dropped: self.stale_tiles_dropped,
            yuvj_normalized: self.last_yuvj_normalized,
            stream_gen: self.stream_gen,
            device_gen: self.device_gen,
            zero_copy_frames: 0,
        }
    }
}

impl SessionResettablePresenter for RgbaCompositor {
    fn reset_for_new_session(&mut self) {
        RgbaCompositor::reset_for_new_session(self);
    }
}

/// Offscreen / CI presenter requiring zero display server (`--headless-test`).
#[derive(Debug, Default)]
pub struct HeadlessPresenter {
    pub compositor: RgbaCompositor,
}

impl HeadlessPresenter {
    pub fn new() -> Self {
        Self {
            compositor: RgbaCompositor::new(),
        }
    }
}

impl VideoPresenter for HeadlessPresenter {
    fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
        self.compositor.present_frame(frame)
    }

    fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
        self.compositor.apply_lossless_tiles(batch);
    }

    fn update_cursor(&mut self, msg: CursorMsg) {
        self.compositor.update_cursor(msg);
    }

    fn set_scaling_mode(&mut self, mode: ScalingMode) {
        self.compositor.set_scaling_mode(mode);
    }

    fn resize(&mut self, physical_w: u32, physical_h: u32, scale_factor: f64) {
        self.compositor.resize(physical_w, physical_h, scale_factor);
    }

    fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
        self.compositor.render(hud)
    }

    fn summary(&self) -> PresentedFrameSummary {
        self.compositor.summary()
    }
}

impl SessionResettablePresenter for HeadlessPresenter {
    fn reset_for_new_session(&mut self) {
        self.compositor.reset_for_new_session();
    }
}

/// CPU/software fallback [`VideoPresenter`] backing `softbuffer` / `x11rb` when no hardware
/// GPU presenter is available (e.g., headless CI, virtual displays, software GL refusal).
///
/// Renders scaled XRGB8888 frames honoring [`ScalingMode`] and alpha-blends premultiplied
/// [`HudRenderPacket`] overlays cleanly (bypassing HUD work completely when `opacity == 0`).
#[allow(dead_code)]
#[derive(Debug)]
pub struct SoftwareVideoPresenter {
    compositor: RgbaCompositor,
    physical_w: u32,
    physical_h: u32,
    scale_factor: f64,
    scaling_mode: ScalingMode,
    output_xrgb: Vec<u32>,
    staged_unpresented: bool,
    frames_presented: u64,
}

#[allow(dead_code)]
impl SoftwareVideoPresenter {
    pub fn new(physical_w: u32, physical_h: u32, scale_factor: f64) -> Self {
        let mut compositor = RgbaCompositor::new();
        compositor.resize(physical_w, physical_h, scale_factor);
        Self {
            compositor,
            physical_w,
            physical_h,
            scale_factor: if scale_factor.is_finite() && scale_factor > 0.0 {
                scale_factor
            } else {
                1.0
            },
            scaling_mode: ScalingMode::Fit,
            output_xrgb: vec![0x0010_1216; (physical_w as usize).saturating_mul(physical_h as usize)],
            staged_unpresented: false,
            frames_presented: 0,
        }
    }

    pub fn output_xrgb(&self) -> &[u32] {
        &self.output_xrgb
    }

    pub fn viewport_dimensions(&self) -> (u32, u32) {
        (self.physical_w, self.physical_h)
    }

    pub fn frame_dimensions(&self) -> (u32, u32) {
        self.compositor.dimensions()
    }

    pub fn scaling_mode(&self) -> ScalingMode {
        self.scaling_mode
    }

    pub fn compositor(&self) -> &RgbaCompositor {
        &self.compositor
    }

    pub fn compositor_mut(&mut self) -> &mut RgbaCompositor {
        &mut self.compositor
    }

    /// Reset all per-session media state (`stream_gen`, framebuffer, output buffer, tiles,
    /// cursor overlay, and counters) while preserving window viewport & scaling mode (`P1-7`).
    pub fn reset_for_new_session(&mut self) {
        self.compositor.reset_for_new_session();
        self.output_xrgb.fill(0x0010_1216);
        self.staged_unpresented = false;
        self.frames_presented = 0;
    }

    fn composite_hud_over_xrgb(&mut self, hud: &HudRenderPacket) {
        let Some(surf) = hud.surface.as_ref() else {
            return;
        };
        if !hud.is_visible() || self.physical_w == 0 || self.physical_h == 0 {
            return;
        }
        let target = gpu::compute_hud_target_rect(hud, self.physical_w, self.physical_h);
        if target.is_empty() {
            return;
        }
        let opacity = hud.opacity.clamp(0.0, 1.0);
        let dw = self.physical_w as usize;
        let dh = self.physical_h as usize;
        let sw = surf.width as usize;
        let sh = surf.height as usize;

        let x0 = (target.x.floor() as i64).max(0).min(dw as i64) as usize;
        let y0 = (target.y.floor() as i64).max(0).min(dh as i64) as usize;
        let x1 = ((target.x + target.width).ceil() as i64)
            .max(0)
            .min(dw as i64) as usize;
        let y1 = ((target.y + target.height).ceil() as i64)
            .max(0)
            .min(dh as i64) as usize;
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        for py in y0..y1 {
            let v = ((py as f32 + 0.5 - target.y) / target.height).clamp(0.0, 1.0);
            let sy = ((v * sh as f32).floor() as usize).min(sh - 1);
            let dst_row = py * dw;
            for px in x0..x1 {
                let u = ((px as f32 + 0.5 - target.x) / target.width).clamp(0.0, 1.0);
                let sx = ((u * sw as f32).floor() as usize).min(sw - 1);
                let si = (sy * sw + sx) * 4;
                // `HudTextureSurface::rgba8` is premultiplied RGBA8.
                let sr = surf.rgba8[si] as f32 * opacity;
                let sg = surf.rgba8[si + 1] as f32 * opacity;
                let sb = surf.rgba8[si + 2] as f32 * opacity;
                let sa = (surf.rgba8[si + 3] as f32 / 255.0) * opacity;
                if sa <= 0.0 {
                    continue;
                }
                let inv = 1.0 - sa;
                let bg = self.output_xrgb[dst_row + px];
                let br = ((bg >> 16) & 0xFF) as f32;
                let bg_g = ((bg >> 8) & 0xFF) as f32;
                let bb = (bg & 0xFF) as f32;
                let r = (sr + br * inv).round().clamp(0.0, 255.0) as u32;
                let g = (sg + bg_g * inv).round().clamp(0.0, 255.0) as u32;
                let b = (sb + bb * inv).round().clamp(0.0, 255.0) as u32;
                self.output_xrgb[dst_row + px] = (r << 16) | (g << 8) | b;
            }
        }
    }
}

impl VideoPresenter for SoftwareVideoPresenter {
    fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
        let out = self.compositor.present_frame(frame);
        if out == PresenterStepOutcome::Accepted {
            self.staged_unpresented = true;
        }
        out
    }

    fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
        self.compositor.apply_lossless_tiles(batch);
    }

    fn update_cursor(&mut self, msg: CursorMsg) {
        self.compositor.update_cursor(msg);
    }

    fn set_scaling_mode(&mut self, mode: ScalingMode) {
        self.scaling_mode = mode;
        self.compositor.set_scaling_mode(mode);
    }

    fn resize(&mut self, physical_w: u32, physical_h: u32, scale_factor: f64) {
        self.physical_w = physical_w;
        self.physical_h = physical_h;
        if scale_factor.is_finite() && scale_factor > 0.0 {
            self.scale_factor = scale_factor;
        }
        self.compositor.resize(physical_w, physical_h, scale_factor);
        let needed = (physical_w as usize).saturating_mul(physical_h as usize);
        self.output_xrgb.resize(needed, 0x0010_1216);
    }

    fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
        let t0 = Instant::now();
        let needed = (self.physical_w as usize).saturating_mul(self.physical_h as usize);
        if self.output_xrgb.len() != needed {
            self.output_xrgb.resize(needed, 0x0010_1216);
        }
        self.compositor.blit_scaled_xrgb_with_mode(
            &mut self.output_xrgb,
            self.physical_w,
            self.physical_h,
            self.scaling_mode,
        );
        if let Some(pkt) = hud
            && pkt.is_visible()
        {
            self.composite_hud_over_xrgb(pkt);
        }
        if self.staged_unpresented {
            self.staged_unpresented = false;
            self.frames_presented = self.frames_presented.saturating_add(1);
        }
        PresenterRenderOutcome::Presented {
            present_ms: t0.elapsed().as_secs_f64() * 1000.0,
        }
    }

    fn summary(&self) -> PresentedFrameSummary {
        let mut s = self.compositor.summary();
        s.frames_presented = self.frames_presented;
        s
    }
}

impl SessionResettablePresenter for SoftwareVideoPresenter {
    fn reset_for_new_session(&mut self) {
        SoftwareVideoPresenter::reset_for_new_session(self);
    }
}

/// Platform-native window handles passed to [`try_create_platform_gpu_presenter`].
/// Frozen shared seam between Track V2 (GPU presenters) and Track V3 (window/HUD).
///
/// # Native Handle Contract
/// Callers MUST populate these handles strictly from a live OS window/display whose lifetime
/// strictly outlives the constructed [`VideoPresenter`] (and on macOS, call on the main AppKit
/// thread). Platform backend constructors (`gpu::*::new`) enforce `unsafe` directly.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct PlatformSurfaceHandles {
    #[cfg(target_os = "windows")]
    pub hwnd: isize,
    #[cfg(target_os = "macos")]
    pub ns_view: usize,
    #[cfg(target_os = "linux")]
    pub x11_display: usize,
    #[cfg(target_os = "linux")]
    pub x11_window: u32,
    pub physical_w: u32,
    pub physical_h: u32,
    pub scale_factor: f64,
}

/// Construct the platform-native zero-copy GPU [`meshharbor_rc_viewer_core::VideoPresenter`].
/// Implemented by Track V2 (`gpu/{win_d3d11,macos_metal,linux_egl}.rs`); falls back cleanly
/// to the software presenter when `Err` is returned (e.g., headless CI or no HW GPU).
///
/// Signature is frozen as the Track V2/V3 seam; callers MUST pass live window/display handles
/// from the active window owner that outlive the returned presenter (main thread on macOS).
#[allow(dead_code)]
pub fn try_create_platform_gpu_presenter(
    handles: PlatformSurfaceHandles,
) -> Result<Box<dyn meshharbor_rc_viewer_core::VideoPresenter>, String> {
    #[cfg(target_os = "windows")]
    {
        // SAFETY: Frozen V2/V3 seam requires live HWND outliving the presenter;
        // `WinD3d11Presenter::new` additionally validates `IsWindow(hwnd)` at runtime.
        unsafe { gpu::win_d3d11::WinD3d11Presenter::new(handles) }
            .map(|p| Box::new(p) as Box<dyn meshharbor_rc_viewer_core::VideoPresenter>)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Frozen V2/V3 seam requires live main-thread NSView outliving the presenter;
        // `MacosMetalPresenter::new` verifies `[NSThread isMainThread]` and pointer alignment.
        unsafe { gpu::macos_metal::MacosMetalPresenter::new(handles) }
            .map(|p| Box::new(p) as Box<dyn meshharbor_rc_viewer_core::VideoPresenter>)
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Frozen V2/V3 seam requires live X11 Display* and Window outliving the presenter;
        // `LinuxEglPresenter::new` validates non-zero aligned pointers before EGL initialization.
        unsafe { gpu::linux_egl::LinuxEglPresenter::new(handles) }
            .map(|p| Box::new(p) as Box<dyn meshharbor_rc_viewer_core::VideoPresenter>)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = handles;
        Err("native GPU presenter backend not available on this target".to_string())
    }
}

/// Construct the platform-native zero-copy GPU presenter supporting session-boundary
/// reset (`P1-7`) for interactive window loops (`ActivePresenter`).
#[allow(dead_code)]
pub fn try_create_platform_gpu_session_presenter(
    handles: PlatformSurfaceHandles,
) -> Result<Box<dyn SessionResettablePresenter>, String> {
    #[cfg(target_os = "windows")]
    {
        unsafe { gpu::win_d3d11::WinD3d11Presenter::new(handles) }
            .map(|p| Box::new(p) as Box<dyn SessionResettablePresenter>)
    }
    #[cfg(target_os = "macos")]
    {
        unsafe { gpu::macos_metal::MacosMetalPresenter::new(handles) }
            .map(|p| Box::new(p) as Box<dyn SessionResettablePresenter>)
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { gpu::linux_egl::LinuxEglPresenter::new(handles) }
            .map(|p| Box::new(p) as Box<dyn SessionResettablePresenter>)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = handles;
        Err("native GPU presenter backend not available on this target".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_rc_viewer_core::datachannels::LosslessTile;
    use meshharbor_rc_viewer_core::decode::{ColorRange, ColorSpace, RawPixelFormat, RawPlaneView};

    #[test]
    fn headless_presenter_composites_yuvj420p_frame_lossless_tile_and_cursor() {
        let y = vec![0u8; 8 * 8];
        let uv = vec![128u8; 4 * 4];
        let planes = [
            RawPlaneView {
                data: &y,
                offset: 0,
                stride: 8,
            },
            RawPlaneView {
                data: &uv,
                offset: 0,
                stride: 4,
            },
            RawPlaneView {
                data: &uv,
                offset: 0,
                stride: 4,
            },
        ];
        let frame = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuvj420p,
            ColorSpace::Bt601,
            ColorRange::Unspecified,
            8,
            8,
            1000,
            &planes,
        )
        .unwrap()
        .with_frame_seq(1)
        .with_stream_gen(1);

        let mut pres = HeadlessPresenter::new();
        assert_eq!(pres.present_frame(&frame), PresenterStepOutcome::Accepted);
        let s = pres.summary();
        assert_eq!((s.width, s.height), (8, 8));
        assert_eq!(s.frames_presented, 1);
        assert_eq!(s.stream_gen, 1);
        assert!(s.yuvj_normalized);
        assert_eq!(pres.compositor.xrgb_pixels()[0], 0x0000_0000);

        // Stale stream_gen=0 frame must be dropped cleanly.
        let stale = frame.clone().with_stream_gen(0);
        assert_eq!(
            pres.present_frame(&stale),
            PresenterStepOutcome::DroppedStaleGeneration {
                expected: 1,
                got: 0
            }
        );

        // Mismatched `base_frame_seq` MUST be dropped without altering pixels!
        let wrong_seq_tile = LosslessTileBatch {
            base_frame_seq: 99,
            tiles: vec![LosslessTile {
                x: 2,
                y: 2,
                w: 2,
                h: 2,
                rgba: [255, 0, 0, 255].repeat(4),
            }],
        };
        pres.apply_lossless_tiles(&wrong_seq_tile);
        assert_eq!(pres.summary().tiles_applied, 0);
        assert_eq!(pres.summary().stale_tiles_dropped, 1);
        assert_eq!(pres.compositor.xrgb_pixels()[2 * 8 + 2], 0x0000_0000);

        // Apply a bright green 2x2 lossless tile matching `base_frame_seq == 1`.
        let tile = LosslessTileBatch {
            base_frame_seq: 1,
            tiles: vec![LosslessTile {
                x: 2,
                y: 2,
                w: 2,
                h: 2,
                rgba: [0, 255, 0, 255].repeat(4),
            }],
        };
        pres.apply_lossless_tiles(&tile);
        assert_eq!(pres.summary().tiles_applied, 1);
        assert_eq!(pres.compositor.xrgb_pixels()[2 * 8 + 2], 0x0000_FF00);

        // Out-of-bounds tile matching base_frame_seq must NOT count as applied!
        let oob_tile = LosslessTileBatch {
            base_frame_seq: 1,
            tiles: vec![LosslessTile {
                x: 99,
                y: 99,
                w: 2,
                h: 2,
                rgba: [0, 0, 255, 255].repeat(4),
            }],
        };
        pres.apply_lossless_tiles(&oob_tile);
        assert_eq!(pres.summary().tiles_applied, 1);

        // Presenting a newer base frame (seq=2) must reject late tiles for seq=1!
        let frame2 = frame.clone().with_frame_seq(2);
        assert_eq!(pres.present_frame(&frame2), PresenterStepOutcome::Accepted);
        pres.apply_lossless_tiles(&tile);
        assert_eq!(pres.summary().tiles_applied, 1);
        assert_eq!(pres.summary().stale_tiles_dropped, 2);
        assert_eq!(pres.compositor.xrgb_pixels()[2 * 8 + 2], 0x0000_0000);

        // Composite a 1x1 red opaque cursor at (0, 0).
        pres.update_cursor(CursorMsg::Shape {
            id: 1,
            w: 1,
            h: 1,
            hx: 0,
            hy: 0,
            bgra: vec![0, 0, 255, 255],
            css: None,
        });
        pres.update_cursor(CursorMsg::Pos { id: 1, x: 0, y: 0 });
        assert_eq!(pres.compositor.xrgb_pixels()[0], 0x00FF_0000);

        // Viewport letterboxing maps center accurately.
        let map = ViewportMapping::compute(1600, 1200, 1920, 1080);
        let (nx, ny) = map.window_to_remote_norm(800.0, 600.0).unwrap();
        assert!((nx - 0.5).abs() < 0.01);
        assert!((ny - 0.5).abs() < 0.01);

        // Render returns Presented cleanly.
        assert!(matches!(
            pres.render(None),
            PresenterRenderOutcome::Presented { .. }
        ));
    }

    #[test]
    fn viewport_mapping_supports_fit_one_to_one_and_match_display() {
        // Fit: 1920x1080 inside 1600x1200 -> width-limited (1600x900) centered at y=150.
        let fit = ViewportMapping::compute_with_mode(1600, 1200, 1920, 1080, ScalingMode::Fit);
        assert!((fit.draw_w - 1600.0).abs() < 0.5);
        assert!((fit.draw_h - 900.0).abs() < 0.5);
        assert!((fit.offset_x - 0.0).abs() < 0.5);
        assert!((fit.offset_y - 150.0).abs() < 0.5);
        assert!(!fit.should_use_point_sampling(ScalingMode::Fit));

        // OneToOne: smaller frame 640x480 inside 1000x800 -> centered integer offset (180, 160).
        let one = ViewportMapping::compute_with_mode(1000, 800, 640, 480, ScalingMode::OneToOne);
        assert_eq!((one.draw_w, one.draw_h), (640.0, 480.0));
        assert_eq!((one.offset_x, one.offset_y), (180.0, 160.0));
        assert!(one.should_use_point_sampling(ScalingMode::OneToOne));
        let (nx, ny) = one.window_to_remote_norm(180.0 + 320.0, 160.0 + 240.0).unwrap();
        assert!((nx - 0.5).abs() < 1e-4 && (ny - 0.5).abs() < 1e-4);

        // OneToOne: larger frame 1920x1080 inside 1280x720 -> negative centered crop offset.
        let crop =
            ViewportMapping::compute_with_mode(1280, 720, 1920, 1080, ScalingMode::OneToOne);
        assert_eq!((crop.draw_w, crop.draw_h), (1920.0, 1080.0));
        assert_eq!((crop.offset_x, crop.offset_y), (-320.0, -180.0));
        assert!(crop.should_use_point_sampling(ScalingMode::OneToOne));

        // MatchDisplay: exact display resolution triggers 1:1 point sampling with zero offset.
        let matched = ViewportMapping::compute_with_mode(
            1920,
            1080,
            1920,
            1080,
            ScalingMode::MatchDisplay,
        );
        assert_eq!((matched.offset_x, matched.offset_y), (0.0, 0.0));
        assert_eq!((matched.draw_w, matched.draw_h), (1920.0, 1080.0));
        assert!(matched.should_use_point_sampling(ScalingMode::MatchDisplay));

        // Fractional downscale close to 1.0 (e.g. 3840x2160 in 3837x2160 dropping 3 columns)
        // MUST select Lanczos-2, NOT point sampling!
        let near_one = ViewportMapping::compute_with_mode(3837, 2160, 3840, 2160, ScalingMode::Fit);
        assert!(!near_one.should_use_point_sampling(ScalingMode::Fit));

        // Exact 2x integer magnification MUST select point sampling and integer pixel origin.
        let two_x = ViewportMapping::compute_with_mode(3840, 2160, 1920, 1080, ScalingMode::Fit);
        assert_eq!((two_x.offset_x, two_x.offset_y), (0.0, 0.0));
        assert_eq!((two_x.draw_w, two_x.draw_h), (3840.0, 2160.0));
        assert!(two_x.should_use_point_sampling(ScalingMode::Fit));

        // Odd-difference Fit (3x2 inside 4x2): snaps origin to physical pixel boundary (x=0, w=3)
        // and covers EXACTLY 3 columns under half-open `[0.0, 1.0)` shader bounds (never 4!).
        let odd_fit = ViewportMapping::compute_with_mode(4, 2, 3, 2, ScalingMode::Fit);
        assert_eq!((odd_fit.offset_x, odd_fit.offset_y), (0.0, 0.0));
        assert_eq!((odd_fit.draw_w, odd_fit.draw_h), (3.0, 2.0));
        assert!(odd_fit.should_use_point_sampling(ScalingMode::Fit));
        let vx = odd_fit.offset_x / 4.0;
        let vw = odd_fit.draw_w / 4.0;
        let covered_cols: Vec<u32> = (0..4u32)
            .filter(|&col| {
                let uv_x = (col as f32 + 0.5) / 4.0;
                let rel_x = (uv_x - vx) / vw;
                (0.0..1.0).contains(&rel_x)
            })
            .collect();
        assert_eq!(covered_cols, vec![0, 1, 2]);
    }

    #[test]
    fn software_video_presenter_renders_and_composites_visible_hud_only() {
        let mut sw = SoftwareVideoPresenter::new(16, 16, 1.0);
        let rgba = [0u8, 0, 0, 255].repeat(16 * 16);
        let frame = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Rgba,
            ColorSpace::Bt709,
            ColorRange::Full,
            16,
            16,
            0,
            &[RawPlaneView {
                data: &rgba,
                offset: 0,
                stride: 16 * 4,
            }],
        )
        .unwrap();
        assert_eq!(sw.present_frame(&frame), PresenterStepOutcome::Accepted);

        // Hidden HUD (opacity == 0) must leave framebuffer pure black.
        let hud_surf = HudTextureSurface {
            rgba8: [255, 0, 0, 255].repeat(4 * 4),
            width: 4,
            height: 4,
            revision: 1,
        };
        let hidden = HudRenderPacket {
            capsule_rect: HudRect::new(2.0, 2.0, 4.0, 4.0),
            opacity: 0.0,
            surface: Some(hud_surf),
            physical_size: (16, 16),
            popover_rect: None,
            blur_enabled: true,
            corner_radius: 4.0,
        };
        assert!(matches!(
            sw.render(Some(&hidden)),
            PresenterRenderOutcome::Presented { .. }
        ));
        assert_eq!(sw.output_xrgb()[2 * 16 + 2], 0x0000_0000);

        // Visible HUD composites red premultiplied surface inside capsule_rect only.
        let visible = HudRenderPacket {
            opacity: 1.0,
            ..hidden
        };
        assert!(matches!(
            sw.render(Some(&visible)),
            PresenterRenderOutcome::Presented { .. }
        ));
        assert_eq!(sw.output_xrgb()[2 * 16 + 2], 0x00FF_0000);
        assert_eq!(sw.output_xrgb()[0], 0x0000_0000);
        // Only 1 frame was staged, so 2 renders MUST still count frames_presented == 1!
        assert_eq!(sw.summary().frames_presented, 1);

        // Staging 2 frames followed by 1 render counts 1 confirmed presentation (not 2).
        assert_eq!(sw.present_frame(&frame), PresenterStepOutcome::Accepted);
        assert_eq!(sw.present_frame(&frame), PresenterStepOutcome::Accepted);
        assert_eq!(sw.summary().frames_presented, 1);
        assert!(matches!(
            sw.render(None),
            PresenterRenderOutcome::Presented { .. }
        ));
        assert_eq!(sw.summary().frames_presented, 2);

        // Software rasterizer half-open pixel-center coverage: 1920x1080 in 1280x721 ->
        // offset_y=0.5, draw_h=720.0 -> covers EXACTLY 720 rows (0..720), row 720 stays letterbox!
        let mut sw_half = SoftwareVideoPresenter::new(16, 10, 1.0);
        let white = [255u8, 255, 255, 255].repeat(16 * 9);
        let f16x9 = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Rgba,
            ColorSpace::Bt709,
            ColorRange::Full,
            16,
            9,
            0,
            &[RawPlaneView {
                data: &white,
                offset: 0,
                stride: 16 * 4,
            }],
        )
        .unwrap();
        // Fit 16x9 into 16x10 -> exact 1:1 snapped to y=0..9 (row 9 is letterbox).
        assert_eq!(sw_half.present_frame(&f16x9), PresenterStepOutcome::Accepted);
        let _ = sw_half.render(None);
        let white_rows = (0..10usize)
            .filter(|&row| sw_half.output_xrgb()[row * 16] == 0x00FF_FFFF)
            .count();
        assert_eq!(white_rows, 9);

        // Fractional non-integer Fit with 0.5 boundary: 32x18 into 16x10 -> scale=0.5, draw_h=9.0,
        // offset_y=0.5, end=9.5 -> half-open covers rows 0..9 (exact 9 rows, row 9 stays letterbox!).
        let mut sw_frac = SoftwareVideoPresenter::new(16, 10, 1.0);
        let white32 = [255u8, 255, 255, 255].repeat(32 * 18);
        let f32x18 = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Rgba,
            ColorSpace::Bt709,
            ColorRange::Full,
            32,
            18,
            0,
            &[RawPlaneView {
                data: &white32,
                offset: 0,
                stride: 32 * 4,
            }],
        )
        .unwrap();
        assert_eq!(sw_frac.present_frame(&f32x18), PresenterStepOutcome::Accepted);
        let _ = sw_frac.render(None);
        let frac_white_rows = (0..10usize)
            .filter(|&row| sw_frac.output_xrgb()[row * 16] == 0x00FF_FFFF)
            .count();
        assert_eq!(frac_white_rows, 9);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn software_presenter_rejects_gpu_only_dmabuf_frame_without_overwriting_pixels() {
        use meshharbor_rc_viewer_core::decode::{
            DecodedFrameBacking, DmaBufSurfaceLease, PixelLayout,
        };
        let mut sw = SoftwareVideoPresenter::new(4, 4, 1.0);
        let green = [0u8, 255, 0, 255].repeat(4 * 4);
        let cpu_frame = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Rgba,
            ColorSpace::Bt709,
            ColorRange::Full,
            4,
            4,
            0,
            &[RawPlaneView {
                data: &green,
                offset: 0,
                stride: 16,
            }],
        )
        .unwrap();
        assert_eq!(sw.present_frame(&cpu_frame), PresenterStepOutcome::Accepted);
        assert!(matches!(
            sw.render(None),
            PresenterRenderOutcome::Presented { .. }
        ));
        assert_eq!(sw.output_xrgb()[0], 0x0000_FF00);

        let lease = DmaBufSurfaceLease::new(
            u32::from_le_bytes(*b"NV12"),
            0,
            4,
            4,
            0,
            0,
            4,
            4,
            Vec::new(),
            Vec::new(),
            None,
        );
        let gpu_frame = DecodedVideoFrame::from_gpu_backing(
            4,
            4,
            PixelLayout::Nv12,
            ColorSpace::Bt709,
            ColorRange::Limited,
            16_666,
            0,
            DecodedFrameBacking::DmaBuf(lease),
        );
        assert!(matches!(
            sw.present_frame(&gpu_frame),
            PresenterStepOutcome::Error(_)
        ));
        assert_eq!(sw.summary().frames_presented, 1);
        assert!(matches!(
            sw.render(None),
            PresenterRenderOutcome::Presented { .. }
        ));
        // Previous green frame remains completely intact (never replaced with black)!
        assert_eq!(sw.output_xrgb()[0], 0x0000_FF00);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn platform_gpu_factory_refuses_null_headless_handles_gracefully() {
        let res = try_create_platform_gpu_presenter(PlatformSurfaceHandles {
            x11_display: 0,
            x11_window: 0,
            physical_w: 1280,
            physical_h: 720,
            scale_factor: 1.0,
        });
        assert!(res.is_err());
    }

    #[test]
    fn p1_7_reset_for_new_session_clears_stream_gen_fence_tiles_framebuffer_and_cursor() {
        let mut sw = SoftwareVideoPresenter::new(8, 8, 1.0);
        let red = [255u8, 0, 0, 255].repeat(8 * 8);
        let gen3_frame = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Rgba,
            ColorSpace::Bt709,
            ColorRange::Full,
            8,
            8,
            1000,
            &[RawPlaneView {
                data: &red,
                offset: 0,
                stride: 8 * 4,
            }],
        )
        .unwrap()
        .with_frame_seq(42)
        .with_stream_gen(3);

        // Previous session advanced past a monitor switch (`stream_gen == 3`), applied a
        // tile, and drew a custom cursor.
        assert_eq!(sw.present_frame(&gen3_frame), PresenterStepOutcome::Accepted);
        sw.apply_lossless_tiles(&LosslessTileBatch {
            base_frame_seq: 42,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 2,
                h: 2,
                rgba: [0, 0, 255, 255].repeat(4),
            }],
        });
        sw.update_cursor(CursorMsg::Shape {
            id: 9,
            w: 1,
            h: 1,
            hx: 0,
            hy: 0,
            bgra: vec![255, 255, 255, 255],
            css: None,
        });
        sw.update_cursor(CursorMsg::Pos { id: 9, x: 4, y: 4 });
        assert!(matches!(sw.render(None), PresenterRenderOutcome::Presented { .. }));
        assert_eq!(sw.summary().stream_gen, 3);
        assert_eq!(sw.summary().tiles_applied, 1);
        assert_eq!(sw.output_xrgb()[0], 0x0000_00FF);

        // Before reset, a fresh session's `stream_gen == 1` frame is rejected!
        let green = [0u8, 255, 0, 255].repeat(8 * 8);
        let gen1_frame = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Rgba,
            ColorSpace::Bt709,
            ColorRange::Full,
            8,
            8,
            2000,
            &[RawPlaneView {
                data: &green,
                offset: 0,
                stride: 8 * 4,
            }],
        )
        .unwrap()
        .with_frame_seq(1)
        .with_stream_gen(1);
        assert_eq!(
            sw.present_frame(&gen1_frame),
            PresenterStepOutcome::DroppedStaleGeneration {
                expected: 3,
                got: 1,
            }
        );

        // After session-boundary reset, stream_gen/framebuffer/tiles/cursor are cleared
        // and the replacement session's `stream_gen == 1` frame is accepted cleanly!
        sw.reset_for_new_session();
        assert_eq!(sw.summary().stream_gen, 0);
        assert_eq!(sw.frame_dimensions(), (0, 0));
        assert_eq!(sw.summary().tiles_applied, 0);
        assert_eq!(sw.output_xrgb()[0], 0x0010_1216);

        assert_eq!(sw.present_frame(&gen1_frame), PresenterStepOutcome::Accepted);
        assert!(matches!(sw.render(None), PresenterRenderOutcome::Presented { .. }));
        assert_eq!(sw.summary().stream_gen, 1);
        assert_eq!(sw.summary().frames_presented, 1);
        // Pixel (4,4) must be pure green (no stale white cursor left over from old session!).
        assert_eq!(sw.output_xrgb()[4 * 8 + 4], 0x0000_FF00);
        assert_eq!(sw.output_xrgb()[0], 0x0000_FF00);
    }
}
