// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Display-fresh latest-frame presentation pacer with strict ordered 64x64 lossless
//! tile preservation, `stream_gen` monotonicity fencing, EWMA `present_ms` tracking,
//! and zero-copy frame accounting.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use meshharbor_rc_viewer_core::datachannels::{CursorMsg, LosslessTileBatch};
use meshharbor_rc_viewer_core::decode::DecodedVideoFrame;
use meshharbor_rc_viewer_core::{
    HudRenderPacket, PresenterRenderOutcome, PresenterStepOutcome, VideoPresenter,
};

const EWMA_ALPHA: f64 = 0.2;

/// Cumulative pacing and presentation telemetry tracked by [`FramePacer`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PacerStats {
    pub frames_submitted: u64,
    /// Number of frames accepted by `VideoPresenter::present_frame` (staged for render).
    pub frames_staged: u64,
    /// Number of staged frames that reached confirmed finite presentation via `render()`.
    pub frames_presented: u64,
    pub frames_coalesced: u64,
    pub stale_gen_dropped: u64,
    pub tile_batches_submitted: u64,
    pub tile_batches_applied: u64,
    pub stale_tiles_dropped: u64,
    pub zero_copy_frames: u64,
    pub last_present_ms: Option<f64>,
    pub ewma_present_ms: Option<f64>,
}

/// Outcome of draining queued pacer operations into a [`VideoPresenter`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DrainReport {
    pub frames_applied: u64,
    pub tile_batches_applied: u64,
    pub cursor_updates_applied: u64,
    pub device_mismatch: Option<(u64, u64)>,
    pub last_error: Option<String>,
}

enum PacerOp {
    Frame(DecodedVideoFrame),
    Tiles {
        batch: LosslessTileBatch,
        stream_gen: Option<u64>,
    },
}

/// Display-fresh latest-frame pacer preventing multi-frame queue latency buildup while
/// **strictly preserving and applying ordered 64x64 lossless tile batches before any
/// subsequent frame coalescing** so zero lossless tiles are ever lost!
pub struct FramePacer {
    /// Strictly ordered frame/tile operations committed because a lossless tile batch
    /// established an ordering barrier.
    committed_ops: VecDeque<PacerOp>,
    /// Display-fresh coalescing slot holding the latest decoded frame that has NOT yet
    /// been followed by a lossless tile barrier. Replaced immediately when a newer
    /// decoded frame arrives so old GPU surface leases are released without stalling.
    pending_frame: Option<DecodedVideoFrame>,
    /// Independent cursor overlay updates drained alongside the latest frame so high-rate
    /// pointer updates never disrupt display-fresh video frame coalescing.
    pending_cursors: VecDeque<CursorMsg>,
    highest_stream_gen: Option<u64>,
    /// Tracks the `(stream_gen, frame_seq)` of a base frame whose staging failed so
    /// subsequent refinement tiles intended for it are NEVER applied onto a retained earlier frame!
    failed_base_frame: Option<(u64, Option<u32>)>,
    /// Tracks whether at least one staged frame is awaiting confirmed presentation in `render()`.
    pending_present_has_frame: bool,
    pending_present_zero_copy: bool,
    /// Number of tile batches queued inside the presenter pending deferred GPU sync on `render()`.
    pending_tile_batches: u64,
    dirty: bool,
    /// Tracks whether the most recently presented frame actually displayed a visible HUD,
    /// guaranteeing a visible -> hidden transition always schedules one clean final redraw!
    last_presented_hud_visible: bool,
    min_present_interval: Duration,
    last_render_at: Option<Instant>,
    stats: PacerStats,
}

impl Default for FramePacer {
    fn default() -> Self {
        Self::new()
    }
}

impl FramePacer {
    pub fn new() -> Self {
        Self {
            committed_ops: VecDeque::new(),
            pending_frame: None,
            pending_cursors: VecDeque::new(),
            highest_stream_gen: None,
            failed_base_frame: None,
            pending_present_has_frame: false,
            pending_present_zero_copy: false,
            pending_tile_batches: 0,
            dirty: false,
            last_presented_hud_visible: false,
            min_present_interval: Duration::ZERO,
            last_render_at: None,
            stats: PacerStats::default(),
        }
    }

    /// Optionally enforce a minimum wall-clock interval between non-forced renders
    /// (defaults to `Duration::ZERO` for display-fresh lowest-latency presentation).
    #[must_use]
    pub fn with_min_present_interval(mut self, interval: Duration) -> Self {
        self.min_present_interval = interval;
        self
    }

    /// Enqueue a newly decoded frame.
    ///
    /// - Drops frames with stale `stream_gen < highest_stream_gen` without disturbing
    ///   newer queued frames.
    /// - Immediately coalesces any uncommitted earlier frame in `pending_frame`
    ///   (dropping its GPU surface lease right away so the decoder pool never stalls).
    pub fn enqueue_frame(&mut self, frame: DecodedVideoFrame) -> bool {
        if let Some(highest) = self.highest_stream_gen
            && frame.stream_gen < highest
        {
            self.stats.stale_gen_dropped = self.stats.stale_gen_dropped.saturating_add(1);
            return false;
        }
        self.highest_stream_gen = Some(frame.stream_gen);
        self.stats.frames_submitted = self.stats.frames_submitted.saturating_add(1);
        if self.pending_frame.replace(frame).is_some() {
            self.stats.frames_coalesced = self.stats.frames_coalesced.saturating_add(1);
        }
        self.dirty = true;
        true
    }

    /// Enqueue a 64x64 lossless still-refinement tile batch.
    ///
    /// Commits any currently buffered `pending_frame` BEFORE pushing the tile batch so
    /// the tiles are guaranteed to apply against their matching `(stream_gen, base_frame_seq)`
    /// in exact arrival order and can NEVER be orphaned by later frame coalescing!
    pub fn enqueue_lossless_tiles(&mut self, batch: LosslessTileBatch) {
        let intended_gen = if let Some(base_frame) = self.pending_frame.take() {
            let g = base_frame.stream_gen;
            self.committed_ops.push_back(PacerOp::Frame(base_frame));
            Some(g)
        } else {
            self.highest_stream_gen
        };
        self.committed_ops.push_back(PacerOp::Tiles {
            batch,
            stream_gen: intended_gen,
        });
        self.stats.tile_batches_submitted = self.stats.tile_batches_submitted.saturating_add(1);
        self.dirty = true;
    }

    /// Enqueue an independent remote cursor update applied in arrival order after staged
    /// frames/tiles so high-frequency cursor movement never defeats video frame coalescing.
    pub fn enqueue_cursor(&mut self, msg: CursorMsg) {
        self.pending_cursors.push_back(msg);
        self.dirty = true;
    }

    fn batch_has_in_bounds_valid_tile(batch: &LosslessTileBatch, fw: u32, fh: u32) -> bool {
        if fw == 0 || fh == 0 {
            return false;
        }
        batch.tiles.iter().any(|t| {
            let tx = t.x as u32;
            let ty = t.y as u32;
            let tw = t.w as usize;
            let th = t.h as usize;
            tw > 0
                && th > 0
                && tx < fw
                && ty < fh
                && tw
                    .checked_mul(th)
                    .and_then(|px| px.checked_mul(4))
                    .is_some_and(|needed| t.rgba.len() >= needed)
        })
    }

    /// Drain all committed ordered frame/tile ops, the latest coalesced frame, and pending
    /// independent cursor updates into `presenter`.
    ///
    /// Strict ordering barrier: if a tile batch's immediate GPU upload fails transiently
    /// (retained inside the presenter for retry during `render()`), draining HALTS before any
    /// later `PacerOp::Frame` or `pending_frame` so the next frame can NEVER clear or bypass
    /// the current frame's pending tile retry!
    pub fn drain_into(&mut self, presenter: &mut dyn VideoPresenter) -> DrainReport {
        let mut report = DrainReport::default();
        while self.pending_tile_batches == 0 {
            let Some(op) = self.committed_ops.pop_front() else {
                break;
            };
            match op {
                PacerOp::Frame(frame) => {
                    self.apply_frame(presenter, &frame, &mut report);
                }
                PacerOp::Tiles { batch, stream_gen } => {
                    let summary_before = presenter.summary();
                    // Fence against applying tiles onto a retained earlier frame when their
                    // matching base frame (different generation or failed staging) did NOT land!
                    if let Some(expected_gen) = stream_gen {
                        let mismatched_gen = summary_before.stream_gen != expected_gen;
                        let matches_failed_base = self.failed_base_frame
                            == Some((expected_gen, Some(batch.base_frame_seq)));
                        if mismatched_gen || matches_failed_base {
                            self.stats.stale_tiles_dropped =
                                self.stats.stale_tiles_dropped.saturating_add(1);
                            continue;
                        }
                    }

                    presenter.apply_lossless_tiles(&batch);
                    let summary_after = presenter.summary();
                    if summary_after.tiles_applied > summary_before.tiles_applied {
                        let credited = 1u64.saturating_add(self.pending_tile_batches);
                        self.pending_tile_batches = 0;
                        self.stats.tile_batches_applied =
                            self.stats.tile_batches_applied.saturating_add(credited);
                        report.tile_batches_applied =
                            report.tile_batches_applied.saturating_add(credited);
                        self.dirty = true;
                    } else if summary_after.stale_tiles_dropped > summary_before.stale_tiles_dropped
                    {
                        self.stats.stale_tiles_dropped =
                            self.stats.stale_tiles_dropped.saturating_add(1);
                    } else if Self::batch_has_in_bounds_valid_tile(
                        &batch,
                        summary_before.width,
                        summary_before.height,
                    ) {
                        // Presenter retained the batch pending deferred GPU upload during render().
                        // Halt before any newer frame so render() retries/escalates first!
                        self.pending_tile_batches = self.pending_tile_batches.saturating_add(1);
                        self.dirty = true;
                        break;
                    }
                }
            }
        }
        // Only drain a newer `pending_frame` once no tile sync barrier is pending!
        if self.pending_tile_batches == 0
            && let Some(latest) = self.pending_frame.take()
        {
            self.apply_frame(presenter, &latest, &mut report);
        }
        while let Some(msg) = self.pending_cursors.pop_front() {
            presenter.update_cursor(msg);
            report.cursor_updates_applied = report.cursor_updates_applied.saturating_add(1);
            self.dirty = true;
        }
        report
    }

    fn apply_frame(
        &mut self,
        presenter: &mut dyn VideoPresenter,
        frame: &DecodedVideoFrame,
        report: &mut DrainReport,
    ) {
        match presenter.present_frame(frame) {
            PresenterStepOutcome::Accepted => {
                self.failed_base_frame = None;
                self.pending_tile_batches = 0;
                self.stats.frames_staged = self.stats.frames_staged.saturating_add(1);
                self.pending_present_has_frame = true;
                self.pending_present_zero_copy = frame.is_zero_copy();
                report.frames_applied = report.frames_applied.saturating_add(1);
                self.dirty = true;
            }
            PresenterStepOutcome::DroppedStaleGeneration { .. } => {
                self.stats.stale_gen_dropped = self.stats.stale_gen_dropped.saturating_add(1);
            }
            PresenterStepOutcome::DeviceMismatch { expected, got } => {
                self.failed_base_frame = Some((frame.stream_gen, frame.frame_seq));
                report.device_mismatch = Some((expected, got));
            }
            PresenterStepOutcome::Error(msg) => {
                self.failed_base_frame = Some((frame.stream_gen, frame.frame_seq));
                report.last_error = Some(msg);
            }
        }
    }

    /// Drain queued frames/tiles/cursor into `presenter` and execute `presenter.render(hud)`
    /// whenever dirty, forced (e.g. resize/animation), HUD is visible, or HUD just transitioned
    /// from visible to hidden (ensuring the last clean non-HUD frame is always presented!).
    pub fn drain_and_render(
        &mut self,
        presenter: &mut dyn VideoPresenter,
        hud: Option<&HudRenderPacket>,
        force_render: bool,
    ) -> (DrainReport, Option<PresenterRenderOutcome>) {
        let mut report = self.drain_into(presenter);
        let hud_visible = hud.is_some_and(HudRenderPacket::is_visible);
        if !hud_visible && self.last_presented_hud_visible {
            // Visible -> hidden transition MUST schedule one final clean frame (retained across pacing delays).
            self.dirty = true;
        }
        if !self.dirty && !force_render && !hud_visible {
            return (report, None);
        }
        if !force_render
            && !self.min_present_interval.is_zero()
            && let Some(prev) = self.last_render_at
            && prev.elapsed() < self.min_present_interval
        {
            return (report, None);
        }

        let tiles_before_render = presenter.summary().tiles_applied;
        let outcome = presenter.render(hud);
        let tiles_after_render = presenter.summary().tiles_applied;
        if tiles_after_render > tiles_before_render && self.pending_tile_batches > 0 {
            let credited = self.pending_tile_batches;
            self.pending_tile_batches = 0;
            self.stats.tile_batches_applied =
                self.stats.tile_batches_applied.saturating_add(credited);
            report.tile_batches_applied = report.tile_batches_applied.saturating_add(credited);
        }

        if let PresenterRenderOutcome::Presented { present_ms } = &outcome {
            // Non-finite `present_ms` (e.g., `PRESENT_DEFERRED_MS` on nil Metal drawable or
            // transient overlay/tile upload retry) MUST explicitly set `dirty = true`, skip
            // latency & presentation counters, and return `None` so callers never observe a
            // synthetic success!
            if present_ms.is_finite() && *present_ms >= 0.0 {
                self.record_present_ms(*present_ms);
                if self.pending_present_has_frame {
                    self.pending_present_has_frame = false;
                    self.stats.frames_presented = self.stats.frames_presented.saturating_add(1);
                    if self.pending_present_zero_copy {
                        self.pending_present_zero_copy = false;
                        self.stats.zero_copy_frames =
                            self.stats.zero_copy_frames.saturating_add(1);
                    }
                }
                // Remain dirty if newer ops were held back behind a resolved tile sync barrier!
                self.dirty = !self.committed_ops.is_empty()
                    || self.pending_frame.is_some()
                    || !self.pending_cursors.is_empty()
                    || self.pending_tile_batches > 0;
                self.last_presented_hud_visible = hud_visible;
            } else {
                self.dirty = true;
                return (report, None);
            }
        } else {
            // `DeviceLost` or `FallbackToCpu` discarded the presenter's staged frame/tiles;
            // clear pending presentation/tile credits so a subsequent blank redraw before the
            // next IDR never falsely credits the discarded frame!
            self.pending_present_has_frame = false;
            self.pending_present_zero_copy = false;
            self.pending_tile_batches = 0;
            self.failed_base_frame = None;
            self.dirty = true;
        }
        (report, Some(outcome))
    }

    /// Record a measured present latency sample into last & EWMA telemetry.
    pub fn record_present_ms(&mut self, present_ms: f64) {
        if !present_ms.is_finite() || present_ms < 0.0 {
            return;
        }
        self.stats.last_present_ms = Some(present_ms);
        self.stats.ewma_present_ms = Some(match self.stats.ewma_present_ms {
            Some(prev) => prev * (1.0 - EWMA_ALPHA) + present_ms * EWMA_ALPHA,
            None => present_ms,
        });
        self.last_render_at = Some(Instant::now());
    }

    /// Clear queued operations (e.g., on GPU device-loss rebuild or stream reset) while
    /// preserving monotonic counters.
    pub fn reset_pending(&mut self) {
        self.committed_ops.clear();
        self.pending_frame = None;
        self.pending_cursors.clear();
        self.failed_base_frame = None;
        self.pending_present_has_frame = false;
        self.pending_present_zero_copy = false;
        self.pending_tile_batches = 0;
        self.dirty = false;
    }

    #[inline]
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[inline]
    pub fn stats(&self) -> PacerStats {
        self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presenter::HeadlessPresenter;
    use meshharbor_rc_viewer_core::datachannels::LosslessTile;
    use meshharbor_rc_viewer_core::decode::{ColorRange, ColorSpace, RawPixelFormat, RawPlaneView};

    fn make_solid_frame(luma: u8, seq: u32, stream_gen: u64) -> DecodedVideoFrame {
        let y = vec![luma; 8 * 8];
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
        DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Yuvj420p,
            ColorSpace::Bt601,
            ColorRange::Full,
            8,
            8,
            seq as u64 * 16_666,
            &planes,
        )
        .unwrap()
        .with_frame_seq(seq)
        .with_stream_gen(stream_gen)
    }

    #[test]
    fn coalesces_back_to_back_frames_while_strictly_preserving_ordered_lossless_tiles() {
        let mut pacer = FramePacer::new();
        let mut presenter = HeadlessPresenter::new();

        // Burst: Frame 1 -> Frame 2 (coalesces Frame 1) -> TilesA(2) -> TilesB(2)
        assert!(pacer.enqueue_frame(make_solid_frame(10, 1, 1)));
        assert!(pacer.enqueue_frame(make_solid_frame(20, 2, 1)));
        pacer.enqueue_lossless_tiles(LosslessTileBatch {
            base_frame_seq: 2,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 2,
                h: 2,
                rgba: [255, 0, 0, 255].repeat(4),
            }],
        });
        pacer.enqueue_lossless_tiles(LosslessTileBatch {
            base_frame_seq: 2,
            tiles: vec![
                // Second batch overwrites pixel (0,0) to green and adds (2,0) blue.
                LosslessTile {
                    x: 0,
                    y: 0,
                    w: 1,
                    h: 1,
                    rgba: vec![0, 255, 0, 255],
                },
                LosslessTile {
                    x: 2,
                    y: 0,
                    w: 1,
                    h: 1,
                    rgba: vec![0, 0, 255, 255],
                },
            ],
        });

        let (report, outcome) = pacer.drain_and_render(&mut presenter, None, false);
        assert_eq!(report.frames_applied, 1);
        assert_eq!(report.tile_batches_applied, 2);
        assert!(matches!(outcome, Some(PresenterRenderOutcome::Presented { .. })));

        let pstats = pacer.stats();
        assert_eq!(pstats.frames_submitted, 2);
        assert_eq!(pstats.frames_coalesced, 1);
        assert_eq!(pstats.frames_presented, 1);
        assert_eq!(pstats.tile_batches_submitted, 2);
        assert_eq!(pstats.tile_batches_applied, 2);
        assert!(pstats.last_present_ms.is_some());
        assert!(pstats.ewma_present_ms.is_some());

        // Exact ordered application check: (0,0)=green, (1,0)=red, (2,0)=blue!
        let px = presenter.compositor.xrgb_pixels();
        assert_eq!(px[0], 0x0000_FF00);
        assert_eq!(px[1], 0x00FF_0000);
        assert_eq!(px[2], 0x0000_00FF);
        assert_eq!(presenter.summary().tiles_applied, 3);
        assert_eq!(presenter.summary().stale_tiles_dropped, 0);
    }

    #[test]
    fn preserves_tile_barrier_before_later_coalescing_and_fences_stale_stream_gen() {
        let mut pacer = FramePacer::new();
        let mut presenter = HeadlessPresenter::new();

        // Frame 10 -> Tiles(10) -> Frame 11 -> Frame 12 (coalesces 11, NOT 10!).
        assert!(pacer.enqueue_frame(make_solid_frame(0, 10, 2)));
        pacer.enqueue_lossless_tiles(LosslessTileBatch {
            base_frame_seq: 10,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 2,
                h: 2,
                rgba: [0, 255, 0, 255].repeat(4),
            }],
        });
        assert!(pacer.enqueue_frame(make_solid_frame(50, 11, 2)));
        // Stale stream_gen=1 frame must be dropped without coalescing Frame 11!
        assert!(!pacer.enqueue_frame(make_solid_frame(99, 12, 1)));
        assert!(pacer.enqueue_frame(make_solid_frame(200, 13, 2)));

        let report = pacer.drain_into(&mut presenter);
        assert_eq!(report.frames_applied, 2); // Frame 10 + Frame 13
        assert_eq!(report.tile_batches_applied, 1);
        assert_eq!(pacer.stats().frames_coalesced, 1); // Frame 11 coalesced by 13
        assert_eq!(pacer.stats().stale_gen_dropped, 1);
        assert_eq!(presenter.summary().tiles_applied, 1);
        assert_eq!(presenter.summary().stale_tiles_dropped, 0);
        // Final screen shows Frame 13 (luma=200), NOT stale tiles from Frame 10!
        assert_eq!(presenter.compositor.xrgb_pixels()[0], 0x00C8_C8C8);
    }

    #[test]
    fn hud_visible_to_hidden_transition_schedules_final_clean_frame_and_deferred_present_keeps_dirty()
    {
        use meshharbor_rc_viewer_core::{HudRect, HudTextureSurface};

        struct DeferredOncePresenter {
            inner: HeadlessPresenter,
            defer_next: bool,
            renders: u32,
        }
        impl VideoPresenter for DeferredOncePresenter {
            fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
                self.inner.present_frame(frame)
            }
            fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
                self.inner.apply_lossless_tiles(batch);
            }
            fn update_cursor(&mut self, msg: CursorMsg) {
                self.inner.update_cursor(msg);
            }
            fn set_scaling_mode(&mut self, mode: meshharbor_rc_viewer_core::ScalingMode) {
                self.inner.set_scaling_mode(mode);
            }
            fn resize(&mut self, w: u32, h: u32, s: f64) {
                self.inner.resize(w, h, s);
            }
            fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
                self.renders += 1;
                if self.defer_next {
                    self.defer_next = false;
                    return PresenterRenderOutcome::Presented {
                        present_ms: crate::presenter::gpu::PRESENT_DEFERRED_MS,
                    };
                }
                self.inner.render(hud)
            }
            fn summary(&self) -> meshharbor_rc_viewer_core::PresentedFrameSummary {
                self.inner.summary()
            }
        }

        let mut pacer = FramePacer::new();
        let mut pres = DeferredOncePresenter {
            inner: HeadlessPresenter::new(),
            defer_next: true,
            renders: 0,
        };
        let hud_visible = HudRenderPacket {
            capsule_rect: HudRect::new(0.0, 0.0, 8.0, 8.0),
            opacity: 1.0,
            surface: Some(HudTextureSurface {
                rgba8: vec![255; 8 * 8 * 4],
                width: 8,
                height: 8,
                revision: 1,
            }),
            physical_size: (8, 8),
            popover_rect: None,
            blur_enabled: false,
            corner_radius: 4.0,
        };

        // Deferred present MUST set dirty=true, skip latency/presentation counters, and return None!
        pacer.enqueue_frame(make_solid_frame(100, 1, 1));
        let (_, out1) = pacer.drain_and_render(&mut pres, Some(&hud_visible), false);
        assert!(out1.is_none());
        assert!(pacer.is_dirty());
        assert!(pacer.stats().last_present_ms.is_none());
        assert_eq!(pacer.stats().frames_staged, 1);
        assert_eq!(pacer.stats().frames_presented, 0);

        // Retry succeeds cleanly with visible HUD -> dirty clears & frames_presented advances to 1.
        let (_, out2) = pacer.drain_and_render(&mut pres, Some(&hud_visible), false);
        assert!(out2.is_some());
        assert!(!pacer.is_dirty());
        assert!(pacer.stats().last_present_ms.is_some());
        assert_eq!(pacer.stats().frames_presented, 1);

        // Static desktop (no new frames) + HUD disappears (None / opacity=0): MUST schedule ONE clean render
        // WITHOUT inflating frames_presented!
        let (_, out3) = pacer.drain_and_render(&mut pres, None, false);
        assert!(out3.is_some(), "HUD disappearance must render one clean frame");
        assert!(!pacer.is_dirty());
        assert_eq!(pacer.stats().frames_presented, 1);

        // Next idle tick with HUD still hidden must NOT render redundantly!
        let (_, out4) = pacer.drain_and_render(&mut pres, None, false);
        assert!(out4.is_none());
        assert_eq!(pres.renders, 3);

        // Clean pacer + force_render=true returning deferred MUST set dirty=true so next non-forced tick retries!
        pres.defer_next = true;
        let (_, out5) = pacer.drain_and_render(&mut pres, None, true);
        assert!(out5.is_none());
        assert!(pacer.is_dirty());
        let (_, out6) = pacer.drain_and_render(&mut pres, None, false);
        assert!(out6.is_some());
        assert!(!pacer.is_dirty());
        assert_eq!(pacer.stats().frames_presented, 1);
    }

    #[test]
    fn failed_base_frame_staging_never_applies_queued_tiles_to_wrong_generation() {
        struct FailGen2Presenter {
            inner: HeadlessPresenter,
        }
        impl VideoPresenter for FailGen2Presenter {
            fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
                if frame.stream_gen == 2 {
                    return PresenterStepOutcome::Error("simulated gen2 staging error".to_string());
                }
                self.inner.present_frame(frame)
            }
            fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
                self.inner.apply_lossless_tiles(batch);
            }
            fn update_cursor(&mut self, msg: CursorMsg) {
                self.inner.update_cursor(msg);
            }
            fn set_scaling_mode(&mut self, mode: meshharbor_rc_viewer_core::ScalingMode) {
                self.inner.set_scaling_mode(mode);
            }
            fn resize(&mut self, w: u32, h: u32, s: f64) {
                self.inner.resize(w, h, s);
            }
            fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
                self.inner.render(hud)
            }
            fn summary(&self) -> meshharbor_rc_viewer_core::PresentedFrameSummary {
                self.inner.summary()
            }
        }

        let mut pacer = FramePacer::new();
        let mut pres = FailGen2Presenter {
            inner: HeadlessPresenter::new(),
        };

        // 1. Generation 1, seq 10 lands cleanly (black frame).
        assert!(pacer.enqueue_frame(make_solid_frame(0, 10, 1)));
        let (_, out1) = pacer.drain_and_render(&mut pres, None, false);
        assert!(out1.is_some());
        assert_eq!(pres.inner.compositor.xrgb_pixels()[0], 0x0000_0000);

        // 2. Generation 2, seq 10 fails staging, followed by gen 2 refinement batch for seq 10.
        assert!(pacer.enqueue_frame(make_solid_frame(200, 10, 2)));
        pacer.enqueue_lossless_tiles(LosslessTileBatch {
            base_frame_seq: 10,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 2,
                h: 2,
                rgba: [255, 0, 0, 255].repeat(4),
            }],
        });

        let (report, _) = pacer.drain_and_render(&mut pres, None, false);
        assert!(report.last_error.is_some());
        assert_eq!(report.tile_batches_applied, 0);
        assert_eq!(pacer.stats().stale_tiles_dropped, 1);
        assert_eq!(pres.summary().tiles_applied, 0);
        // Retained generation 1 frame MUST remain completely untouched (pure black, NOT red)!
        assert_eq!(pres.inner.compositor.xrgb_pixels()[0], 0x0000_0000);
    }

    #[test]
    fn staging_two_frames_followed_by_one_render_counts_two_staged_and_one_presented() {
        let mut pacer = FramePacer::new();
        let mut presenter = HeadlessPresenter::new();

        // Frame 1 + tiles barrier + Frame 2 -> both frames staged in one drain, one render!
        assert!(pacer.enqueue_frame(make_solid_frame(10, 1, 1)));
        pacer.enqueue_lossless_tiles(LosslessTileBatch {
            base_frame_seq: 1,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
                rgba: vec![0, 255, 0, 255],
            }],
        });
        assert!(pacer.enqueue_frame(make_solid_frame(50, 2, 1)));

        let (report, out) = pacer.drain_and_render(&mut presenter, None, false);
        assert_eq!(report.frames_applied, 2);
        assert!(out.is_some());
        assert_eq!(pacer.stats().frames_staged, 2);
        assert_eq!(pacer.stats().frames_presented, 1);
    }

    #[test]
    fn failed_tile_upload_holds_later_frame_until_render_retries_and_device_lost_clears_credits() {
        use meshharbor_rc_viewer_core::decode::GpuDecodeContext;

        struct DeferredTileAndLossPresenter {
            inner: HeadlessPresenter,
            pending_batch: Option<LosslessTileBatch>,
            fail_immediate_tile_once: bool,
            fail_render_device_lost_once: bool,
        }
        impl VideoPresenter for DeferredTileAndLossPresenter {
            fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
                self.pending_batch = None;
                self.inner.present_frame(frame)
            }
            fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
                if self.fail_immediate_tile_once {
                    self.fail_immediate_tile_once = false;
                    self.pending_batch = Some(batch.clone());
                    return;
                }
                self.inner.apply_lossless_tiles(batch);
            }
            fn update_cursor(&mut self, msg: CursorMsg) {
                self.inner.update_cursor(msg);
            }
            fn set_scaling_mode(&mut self, mode: meshharbor_rc_viewer_core::ScalingMode) {
                self.inner.set_scaling_mode(mode);
            }
            fn resize(&mut self, w: u32, h: u32, s: f64) {
                self.inner.resize(w, h, s);
            }
            fn render(&mut self, hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
                if self.fail_render_device_lost_once {
                    self.fail_render_device_lost_once = false;
                    return PresenterRenderOutcome::DeviceLost {
                        new_ctx: GpuDecodeContext::None,
                    };
                }
                if let Some(b) = self.pending_batch.take() {
                    self.inner.apply_lossless_tiles(&b);
                }
                self.inner.render(hud)
            }
            fn summary(&self) -> meshharbor_rc_viewer_core::PresentedFrameSummary {
                self.inner.summary()
            }
        }

        let mut pacer = FramePacer::new();
        let mut pres = DeferredTileAndLossPresenter {
            inner: HeadlessPresenter::new(),
            pending_batch: None,
            fail_immediate_tile_once: true,
            fail_render_device_lost_once: false,
        };

        // Enqueue Frame A -> Tiles(A) (immediate upload fails!) -> Frame B.
        assert!(pacer.enqueue_frame(make_solid_frame(0, 1, 1)));
        pacer.enqueue_lossless_tiles(LosslessTileBatch {
            base_frame_seq: 1,
            tiles: vec![LosslessTile {
                x: 0,
                y: 0,
                w: 2,
                h: 2,
                rgba: [0, 255, 0, 255].repeat(4),
            }],
        });
        assert!(pacer.enqueue_frame(make_solid_frame(120, 2, 1)));

        // First tick MUST hold Frame B back until render() retries & applies Tiles(A)!
        let (rep1, out1) = pacer.drain_and_render(&mut pres, None, false);
        assert_eq!(rep1.frames_applied, 1); // Only Frame A staged so far!
        assert_eq!(rep1.tile_batches_applied, 1); // Credited when render() applied deferred tile!
        assert!(matches!(out1, Some(PresenterRenderOutcome::Presented { .. })));
        assert_eq!(pres.inner.compositor.xrgb_pixels()[0], 0x0000_FF00); // Green tile rendered!
        assert!(pacer.is_dirty(), "Frame B held back must keep pacer dirty");

        // Second tick now drains & presents Frame B cleanly!
        let (rep2, out2) = pacer.drain_and_render(&mut pres, None, false);
        assert_eq!(rep2.frames_applied, 1);
        assert!(matches!(out2, Some(PresenterRenderOutcome::Presented { .. })));
        assert_eq!(pres.inner.compositor.xrgb_pixels()[0], 0x0078_7878);
        assert_eq!(pacer.stats().frames_presented, 2);

        // DeviceLost MUST clear pending presentation credits so a blank redraw never credits
        // the discarded frame!
        pres.fail_render_device_lost_once = true;
        assert!(pacer.enqueue_frame(make_solid_frame(200, 3, 1)));
        let (_, out3) = pacer.drain_and_render(&mut pres, None, false);
        assert!(matches!(out3, Some(PresenterRenderOutcome::DeviceLost { .. })));
        assert_eq!(pacer.stats().frames_presented, 2);
        // Blank redraw after DeviceLost before next IDR must NOT credit discarded frame 3!
        let (_, out4) = pacer.drain_and_render(&mut pres, None, true);
        assert!(matches!(out4, Some(PresenterRenderOutcome::Presented { .. })));
        assert_eq!(pacer.stats().frames_presented, 2);
    }
}
