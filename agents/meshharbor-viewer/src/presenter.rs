// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Cross-platform video frame compositor, aspect-fit viewport mapping, lossless
//! 64x64 tile overlay, software cursor blending, and offscreen/headless presenter.

use meshharbor_rc_viewer_core::datachannels::{CursorMsg, LosslessTileBatch};
use meshharbor_rc_viewer_core::decode::DecodedVideoFrame;

/// Aspect-ratio-preserving letterbox transform between local window pixels and
/// normalized remote desktop coordinates (`0.0..=1.0`).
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
    pub fn compute(window_w: u32, window_h: u32, frame_w: u32, frame_h: u32) -> Self {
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
        let scale = (ww / fw).min(wh / fh);
        let draw_w = fw * scale;
        let draw_h = fh * scale;
        let offset_x = (ww - draw_w) * 0.5;
        let offset_y = (wh - draw_h) * 0.5;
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

/// Summary of the most recently presented frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentedFrameSummary {
    pub width: u32,
    pub height: u32,
    pub frames_presented: u64,
    pub tiles_applied: u64,
    pub stale_tiles_dropped: u64,
    pub yuvj_normalized: bool,
}

/// CPU/GPU presentation surface contract implemented by both [`HeadlessPresenter`]
/// and platform native window backends.
pub trait VideoPresenter {
    fn present_frame(&mut self, frame: &DecodedVideoFrame);
    fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch);
    fn update_cursor(&mut self, msg: CursorMsg);
    fn summary(&self) -> PresentedFrameSummary;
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
}

impl RgbaCompositor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    #[cfg(test)]
    pub fn xrgb_pixels(&self) -> &[u32] {
        &self.xrgb
    }

    /// Blit the composited frame into a target window surface `(dst_w x dst_h)` with
    /// aspect-ratio-preserving nearest scaling and black letterboxing.
    pub fn blit_scaled_xrgb(&self, dst: &mut [u32], dst_w: u32, dst_h: u32) {
        dst.fill(0x0010_1216); // deep dark letterbox background
        if self.width == 0 || self.height == 0 || dst_w == 0 || dst_h == 0 {
            return;
        }
        let map = ViewportMapping::compute(dst_w, dst_h, self.width, self.height);
        let x0 = (map.offset_x.floor().max(0.0) as u32).min(dst_w);
        let y0 = (map.offset_y.floor().max(0.0) as u32).min(dst_h);
        let draw_w = (map.draw_w.round().max(1.0) as u32).min(dst_w.saturating_sub(x0));
        let draw_h = (map.draw_h.round().max(1.0) as u32).min(dst_h.saturating_sub(y0));
        let sw = self.width as usize;
        let sh = self.height as usize;
        let dw = dst_w as usize;

        for dy in 0..draw_h {
            let sy = ((dy as u64 * sh as u64) / draw_h as u64).min((sh - 1) as u64) as usize;
            let src_row = sy * sw;
            let dst_row = (y0 + dy) as usize * dw + x0 as usize;
            for dx in 0..draw_w {
                let sx = ((dx as u64 * sw as u64) / draw_w as u64).min((sw - 1) as u64) as usize;
                dst[dst_row + dx as usize] = self.xrgb[src_row + sx];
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
    fn present_frame(&mut self, frame: &DecodedVideoFrame) {
        self.width = frame.width;
        self.height = frame.height;
        self.current_frame_seq = frame.frame_seq;
        let needed = (frame.width as usize) * (frame.height as usize) * 4;
        self.base_rgba.resize(needed, 0);
        frame.write_rgba_into(&mut self.base_rgba);
        self.frames_presented += 1;
        self.last_yuvj_normalized = frame.yuvj_normalized;
        self.rebuild_xrgb_with_cursor();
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

    fn summary(&self) -> PresentedFrameSummary {
        PresentedFrameSummary {
            width: self.width,
            height: self.height,
            frames_presented: self.frames_presented,
            tiles_applied: self.tiles_applied,
            stale_tiles_dropped: self.stale_tiles_dropped,
            yuvj_normalized: self.last_yuvj_normalized,
        }
    }
}

/// Offscreen / CI presenter requiring zero display server (`--headless-test`).
#[derive(Debug, Default)]
pub struct HeadlessPresenter {
    pub compositor: RgbaCompositor,
}

impl HeadlessPresenter {
    pub fn new() -> Self {
        Self::default()
    }
}

impl VideoPresenter for HeadlessPresenter {
    fn present_frame(&mut self, frame: &DecodedVideoFrame) {
        self.compositor.present_frame(frame);
    }

    fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
        self.compositor.apply_lossless_tiles(batch);
    }

    fn update_cursor(&mut self, msg: CursorMsg) {
        self.compositor.update_cursor(msg);
    }

    fn summary(&self) -> PresentedFrameSummary {
        self.compositor.summary()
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
            RawPlaneView { data: &y, offset: 0, stride: 8 },
            RawPlaneView { data: &uv, offset: 0, stride: 4 },
            RawPlaneView { data: &uv, offset: 0, stride: 4 },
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
        .with_frame_seq(1);

        let mut pres = HeadlessPresenter::new();
        pres.present_frame(&frame);
        let s = pres.summary();
        assert_eq!((s.width, s.height), (8, 8));
        assert_eq!(s.frames_presented, 1);
        assert!(s.yuvj_normalized);
        assert_eq!(pres.compositor.xrgb_pixels()[0], 0x0000_0000);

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
        pres.present_frame(&frame2);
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
    }
}
/// Platform-native window handles passed to [`try_create_platform_gpu_presenter`].
/// Frozen shared seam between Track V2 (GPU presenters) and Track V3 (window/HUD).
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
#[allow(unused_variables)]
pub fn try_create_platform_gpu_presenter(
    handles: PlatformSurfaceHandles,
) -> Result<Box<dyn meshharbor_rc_viewer_core::VideoPresenter>, String> {
    Err("native GPU presenter backend not linked".to_string())
}
