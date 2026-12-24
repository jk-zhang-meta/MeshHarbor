// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! TTL-decaying half-open circuit breaker for fast-lane bulk carriers (`V3`, `V2`, `V1`).
//!
//! Replaces sticky permanent `AtomicBool` latches that disabled fast lanes for the
//! entire lifetime of a CLI transfer after a single transient dial/network blip.
//! Uses deterministic cooldown steps (`30s -> 60s -> 120s`) and transitions cleanly
//! to `HalfOpen` for a single probe once cooldown expires, resetting back to `Closed`
//! on the first successful carrier transfer.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

/// Exponential cooldown steps in milliseconds: 30s -> 60s -> 120s (capped).
pub const CARRIER_BREAKER_COOLDOWN_MS: &[u64] = &[30_000, 60_000, 120_000];

/// Injectable monotonic millisecond clock for fast, sleep-free deterministic unit tests.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

fn default_clock() -> ClockFn {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = *EPOCH.get_or_init(Instant::now);
    Arc::new(move || epoch.elapsed().as_millis().min(u64::MAX as u128) as u64)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open { open_until_ms: u64, trips: u32 },
    HalfOpen { trips: u32, probe_in_flight: bool },
}

/// TTL-decaying carrier circuit breaker with half-open probe semantics.
#[derive(Clone)]
pub struct CarrierCircuitBreaker {
    inner: Arc<Mutex<BreakerState>>,
    clock: ClockFn,
}

impl fmt::Debug for CarrierCircuitBreaker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = *self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("CarrierCircuitBreaker")
            .field("state", &state)
            .finish()
    }
}

impl Default for CarrierCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl CarrierCircuitBreaker {
    pub fn new() -> Self {
        Self::with_clock(default_clock())
    }

    /// Create a breaker with an explicit monotonic millisecond clock (for deterministic tests).
    pub fn with_clock(clock: ClockFn) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BreakerState::Closed)),
            clock,
        }
    }

    /// Create a breaker seeded with an initial tripped state (mirrors `AtomicBool::new(flag)`).
    pub fn new_bool(initially_open: bool) -> Self {
        let b = Self::new();
        if initially_open {
            b.trip();
        }
        b
    }

    pub fn state(&self) -> BreakerState {
        let now = (self.clock)();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let BreakerState::Open {
            open_until_ms,
            trips,
        } = *g
            && now >= open_until_ms
        {
            *g = BreakerState::HalfOpen {
                trips,
                probe_in_flight: false,
            };
        }
        *g
    }

    /// Returns `true` when the carrier is currently suppressed (either still inside its
    /// cooldown window or another half-open probe is already in flight).
    /// Returns `false` when `Closed` OR when cooldown has elapsed so a half-open probe
    /// can test recovery!
    pub fn is_open(&self) -> bool {
        let now = (self.clock)();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match *g {
            BreakerState::Closed => false,
            BreakerState::Open {
                open_until_ms,
                trips,
            } => {
                if now >= open_until_ms {
                    *g = BreakerState::HalfOpen {
                        trips,
                        probe_in_flight: false,
                    };
                    false
                } else {
                    true
                }
            }
            BreakerState::HalfOpen {
                probe_in_flight, ..
            } => probe_in_flight,
        }
    }

    /// Attempt to allow a carrier use or acquire the exclusive half-open probe slot.
    /// Returns `true` if caller may proceed (`Closed` or granted `HalfOpen` probe),
    /// `false` if suppressed.
    pub fn try_acquire(&self) -> bool {
        let now = (self.clock)();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match *g {
            BreakerState::Closed => true,
            BreakerState::Open {
                open_until_ms,
                trips,
            } => {
                if now >= open_until_ms {
                    *g = BreakerState::HalfOpen {
                        trips,
                        probe_in_flight: true,
                    };
                    true
                } else {
                    false
                }
            }
            BreakerState::HalfOpen {
                trips,
                probe_in_flight,
            } => {
                if probe_in_flight {
                    false
                } else {
                    *g = BreakerState::HalfOpen {
                        trips,
                        probe_in_flight: true,
                    };
                    true
                }
            }
        }
    }

    /// Record a carrier failure, opening the breaker with escalating TTL cooldown
    /// (`30s -> 60s -> 120s`).
    pub fn trip(&self) {
        let now = (self.clock)();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prev_trips = match *g {
            BreakerState::Closed => 0,
            BreakerState::Open { trips, .. } | BreakerState::HalfOpen { trips, .. } => trips,
        };
        let next_trips = prev_trips.saturating_add(1);
        let idx = (next_trips as usize)
            .saturating_sub(1)
            .min(CARRIER_BREAKER_COOLDOWN_MS.len() - 1);
        let cooldown = CARRIER_BREAKER_COOLDOWN_MS[idx];
        *g = BreakerState::Open {
            open_until_ms: now.saturating_add(cooldown),
            trips: next_trips,
        };
    }

    /// Record a successful carrier transfer, closing the breaker and resetting cooldown.
    pub fn record_success(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *g = BreakerState::Closed;
    }

    /// Compatibility shim matching `AtomicBool::load` (`true` = carrier suppressed / open).
    pub fn load(&self, _order: Ordering) -> bool {
        self.is_open()
    }

    /// Compatibility shim matching `AtomicBool::store` (`true` = trip with TTL; `false` = heal).
    pub fn store(&self, tripped: bool, _order: Ordering) {
        if tripped {
            self.trip();
        } else {
            self.record_success();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    #[test]
    fn ttl_decaying_carrier_breaker_escalates_cooldown_and_recovers_on_half_open_success() {
        let now = Arc::new(AtomicU64::new(1_000));
        let now_c = Arc::clone(&now);
        let breaker = CarrierCircuitBreaker::with_clock(Arc::new(move || {
            now_c.load(Ordering::SeqCst)
        }));

        // Initially Closed.
        assert!(!breaker.is_open());
        assert!(breaker.try_acquire());

        // Trip #1 -> Open for 30s (until 31_000).
        breaker.trip();
        assert!(breaker.is_open());
        assert!(!breaker.try_acquire());
        now.store(30_999, Ordering::SeqCst);
        assert!(breaker.is_open());

        // At 31_000 -> HalfOpen allows ONE probe!
        now.store(31_000, Ordering::SeqCst);
        assert!(!breaker.is_open());
        assert!(breaker.try_acquire(), "first half-open probe must be allowed");
        assert!(
            !breaker.try_acquire(),
            "concurrent second probe while first is in flight must wait"
        );
        assert!(breaker.is_open());

        // Probe fails -> Trip #2 -> Open for 60s (until 91_000).
        breaker.trip();
        now.store(90_999, Ordering::SeqCst);
        assert!(breaker.is_open());
        now.store(91_000, Ordering::SeqCst);
        assert!(breaker.try_acquire());

        // Probe fails again -> Trip #3 -> Open for 120s (until 211_000).
        breaker.trip();
        now.store(210_999, Ordering::SeqCst);
        assert!(breaker.is_open());
        now.store(211_000, Ordering::SeqCst);
        assert!(breaker.try_acquire());

        // Subsequent trips stay capped at 120s.
        breaker.trip();
        now.store(331_000, Ordering::SeqCst);
        assert!(breaker.try_acquire());

        // Half-open probe SUCCEEDS -> returns to Closed and resets cooldown back to 30s!
        breaker.record_success();
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert!(!breaker.is_open());

        // Next failure starts fresh at 30s (not 120s).
        breaker.trip();
        now.store(361_000, Ordering::SeqCst);
        assert!(!breaker.is_open());
    }
}
