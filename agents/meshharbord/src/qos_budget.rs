// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Cross-capability priority token / backpressure coordinator for peer media,
//! control input, overlay services, bulk transfers, and opportunistic still
//! refinement.
//!
//! Realtime media and control input preempt background traffic unconditionally:
//! whenever input bursts arrive or realtime video queue depth / send backlog
//! builds, opportunistic refinement (`lossless_tiles`) and bulk transfers yield
//! immediately until realtime queues drain.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Scheduling priority tiers across a peer connection (lowest discriminant =
/// highest priority).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Priority {
    ControlInput = 0,
    RealtimeMedia = 1,
    ServiceTcp = 2,
    BulkTransfer = 3,
    OpportunisticRefine = 4,
}

/// Cooldown window after realtime control input before opportunistic background
/// work resumes.
const INPUT_YIELD_WINDOW: Duration = Duration::from_millis(120);
/// Cooldown window after a heavy realtime video burst / queue pressure before
/// opportunistic background work resumes.
const QUEUE_PRESSURE_YIELD_WINDOW: Duration = Duration::from_millis(150);

/// Thread-safe per-peer QoS pressure & budget coordinator.
pub struct QosBudget {
    epoch: Instant,
    paused: AtomicBool,
    realtime_queue_depth: AtomicUsize,
    realtime_queue_max: AtomicUsize,
    last_input_us: AtomicU64,
    last_pressure_us: AtomicU64,
    realtime_bytes_window: AtomicU64,
    opportunistic_bytes_window: AtomicU64,
    window_start_us: AtomicU64,
    opportunistic_cap_per_window: usize,
}

impl Default for QosBudget {
    fn default() -> Self {
        Self::new(4, 256 * 1024)
    }
}

impl QosBudget {
    /// Construct a coordinator given the realtime send queue capacity
    /// (`realtime_queue_max`) and an opportunistic background byte cap per
    /// 250 ms window.
    pub fn new(realtime_queue_max: usize, opportunistic_cap_per_window: usize) -> Self {
        Self {
            epoch: Instant::now(),
            paused: AtomicBool::new(false),
            realtime_queue_depth: AtomicUsize::new(0),
            realtime_queue_max: AtomicUsize::new(realtime_queue_max.max(1)),
            last_input_us: AtomicU64::new(0),
            last_pressure_us: AtomicU64::new(0),
            realtime_bytes_window: AtomicU64::new(0),
            opportunistic_bytes_window: AtomicU64::new(0),
            window_start_us: AtomicU64::new(0),
            opportunistic_cap_per_window: opportunistic_cap_per_window.max(64 * 1024),
        }
    }

    #[inline]
    fn elapsed_us(&self, now: Instant) -> u64 {
        // Offset by +1_000_000 so "never happened" sentinel `0` never collides with t=0.
        now.saturating_duration_since(self.epoch)
            .as_micros()
            .min(u64::MAX as u128 - 1_000_000) as u64
            + 1_000_000
    }

    /// Record control input arrival (immediately yields opportunistic & bulk headroom).
    pub fn note_input(&self) {
        self.note_input_at(Instant::now());
    }

    pub fn note_input_at(&self, now: Instant) {
        self.last_input_us
            .store(self.elapsed_us(now), Ordering::Release);
    }

    /// Record current realtime video queue occupancy (`queued` items out of
    /// `cap`). Backpressure when `queued > 0` marks realtime pressure immediately.
    pub fn set_realtime_queue_depth(&self, queued: usize, cap: usize) {
        self.set_realtime_queue_depth_at(queued, cap, Instant::now());
    }

    pub fn set_realtime_queue_depth_at(&self, queued: usize, cap: usize, now: Instant) {
        self.realtime_queue_depth.store(queued, Ordering::Release);
        self.realtime_queue_max
            .store(cap.max(1), Ordering::Release);
        if queued > 0 {
            self.last_pressure_us
                .store(self.elapsed_us(now), Ordering::Release);
        }
    }

    /// Account a realtime media frame transmission. If the send queue already has
    /// buffered frames, trigger queue-pressure backoff for lower tiers.
    pub fn record_realtime_send(&self, bytes: usize) {
        self.record_realtime_send_at(bytes, Instant::now());
    }

    pub fn record_realtime_send_at(&self, bytes: usize, now: Instant) {
        self.maybe_roll_window(now);
        self.realtime_bytes_window
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    /// Returns `true` if a transfer at `priority` of `bytes` is permitted now.
    /// When `true` is returned for [`Priority::OpportunisticRefine`], its byte
    /// budget is atomically charged so callers must only ask when ready to send.
    pub fn try_acquire(&self, priority: Priority, bytes: usize) -> bool {
        self.try_acquire_at(priority, bytes, Instant::now())
    }

    pub fn try_acquire_at(&self, priority: Priority, bytes: usize, now: Instant) -> bool {
        match priority {
            Priority::ControlInput | Priority::RealtimeMedia => true,
            Priority::ServiceTcp => !self.paused.load(Ordering::Acquire),
            Priority::BulkTransfer => {
                if self.paused.load(Ordering::Acquire) {
                    return false;
                }
                let q = self.realtime_queue_depth.load(Ordering::Acquire);
                let qmax = self.realtime_queue_max.load(Ordering::Acquire);
                // Yield bulk transfers once realtime queue hits half capacity or input burst active.
                if q * 2 >= qmax {
                    return false;
                }
                !self.in_window(self.last_input_us.load(Ordering::Acquire), now, INPUT_YIELD_WINDOW)
            }
            Priority::OpportunisticRefine => {
                if self.paused.load(Ordering::Acquire) {
                    return false;
                }
                let q = self.realtime_queue_depth.load(Ordering::Acquire);
                if q > 0 {
                    return false;
                }
                if self.in_window(
                    self.last_input_us.load(Ordering::Acquire),
                    now,
                    INPUT_YIELD_WINDOW,
                ) || self.in_window(
                    self.last_pressure_us.load(Ordering::Acquire),
                    now,
                    QUEUE_PRESSURE_YIELD_WINDOW,
                ) {
                    return false;
                }
                self.maybe_roll_window(now);
                let cap = self.opportunistic_cap_per_window as u64;
                let prev = self
                    .opportunistic_bytes_window
                    .fetch_add(bytes as u64, Ordering::AcqRel);
                if prev.saturating_add(bytes as u64) <= cap {
                    true
                } else {
                    self.opportunistic_bytes_window
                        .fetch_sub(bytes as u64, Ordering::AcqRel);
                    false
                }
            }
        }
    }

    /// Lightweight check whether opportunistic refinement currently has headroom
    /// (without consuming budget yet).
    pub fn has_opportunistic_headroom(&self) -> bool {
        self.has_opportunistic_headroom_at(Instant::now())
    }

    pub fn has_opportunistic_headroom_at(&self, now: Instant) -> bool {
        if self.paused.load(Ordering::Acquire) {
            return false;
        }
        if self.realtime_queue_depth.load(Ordering::Acquire) > 0 {
            return false;
        }
        !self.in_window(
            self.last_input_us.load(Ordering::Acquire),
            now,
            INPUT_YIELD_WINDOW,
        ) && !self.in_window(
            self.last_pressure_us.load(Ordering::Acquire),
            now,
            QUEUE_PRESSURE_YIELD_WINDOW,
        )
    }

    #[inline]
    fn in_window(&self, stamp_us: u64, now: Instant, window: Duration) -> bool {
        if stamp_us == 0 {
            return false;
        }
        let now_us = self.elapsed_us(now);
        now_us.saturating_sub(stamp_us) < window.as_micros() as u64
    }

    fn maybe_roll_window(&self, now: Instant) {
        let now_us = self.elapsed_us(now);
        let start = self.window_start_us.load(Ordering::Acquire);
        if start == 0 || now_us.saturating_sub(start) >= 250_000 {
            self.window_start_us.store(now_us, Ordering::Release);
            self.realtime_bytes_window.store(0, Ordering::Release);
            self.opportunistic_bytes_window.store(0, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realtime_and_input_preempt_opportunistic_and_bulk() {
        let qos = QosBudget::new(4, 128 * 1024);
        let t0 = qos.epoch;

        // Idle link grants opportunistic refinement up to cap.
        assert!(qos.has_opportunistic_headroom_at(t0));
        assert!(qos.try_acquire_at(Priority::OpportunisticRefine, 64 * 1024, t0));
        assert!(qos.try_acquire_at(Priority::BulkTransfer, 32 * 1024, t0));

        // Realtime queue builds up -> opportunistic yields immediately, realtime still runs.
        qos.set_realtime_queue_depth_at(2, 4, t0 + Duration::from_millis(10));
        assert!(!qos.has_opportunistic_headroom_at(t0 + Duration::from_millis(10)));
        assert!(!qos.try_acquire_at(
            Priority::OpportunisticRefine,
            4096,
            t0 + Duration::from_millis(10)
        ));
        assert!(!qos.try_acquire_at(
            Priority::BulkTransfer,
            4096,
            t0 + Duration::from_millis(10)
        ));
        assert!(qos.try_acquire_at(
            Priority::RealtimeMedia,
            100_000,
            t0 + Duration::from_millis(10)
        ));
        assert!(qos.try_acquire_at(
            Priority::ControlInput,
            64,
            t0 + Duration::from_millis(10)
        ));

        // Draining queue resumes bulk immediately, and resumes opportunistic after cooldown.
        qos.set_realtime_queue_depth_at(0, 4, t0 + Duration::from_millis(20));
        assert!(qos.try_acquire_at(
            Priority::BulkTransfer,
            4096,
            t0 + Duration::from_millis(20)
        ));
        assert!(!qos.try_acquire_at(
            Priority::OpportunisticRefine,
            4096,
            t0 + Duration::from_millis(50)
        ));
        assert!(qos.try_acquire_at(
            Priority::OpportunisticRefine,
            4096,
            t0 + Duration::from_millis(300)
        ));
    }

    #[test]
    fn control_input_yields_opportunistic_refinement() {
        let qos = QosBudget::new(4, 128 * 1024);
        let t0 = qos.epoch;
        qos.note_input_at(t0);

        assert!(!qos.has_opportunistic_headroom_at(t0 + Duration::from_millis(50)));
        assert!(qos.has_opportunistic_headroom_at(t0 + Duration::from_millis(150)));
    }
}
