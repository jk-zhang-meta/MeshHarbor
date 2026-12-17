use crate::socket::PollAt;
use crate::time::Instant;

use super::RttEstimator;

pub(super) mod no_control;

#[cfg(feature = "socket-tcp-cubic")]
pub(super) mod cubic;

#[cfg(feature = "socket-tcp-reno")]
pub(super) mod reno;

#[cfg(feature = "socket-tcp-bbr")]
pub(super) mod bbr;

#[allow(unused_variables)]
pub(super) trait Controller {
    /// Returns the number of bytes that can be sent.
    fn window(&self) -> usize;

    /// Set the remote window size.
    fn set_remote_window(&mut self, remote_window: usize) {}

    fn on_ack(&mut self, now: Instant, len: usize, rtt: &RttEstimator) {}

    fn on_retransmit(&mut self, now: Instant) {}

    fn on_duplicate_ack(&mut self, now: Instant) {}

    /// MESHHARBOR PATCH: SACK recovery (`tcp.rs`) found a loss, possibly before
    /// three duplicate ACKs arrived; react as to a fast retransmit.
    fn on_fast_retransmit(&mut self, now: Instant) {
        self.on_retransmit(now)
    }

    fn pre_transmit(&mut self, now: Instant) {}

    fn post_transmit(&mut self, now: Instant, len: usize) {}

    /// Set the maximum segment size.
    fn set_mss(&mut self, mss: usize) {}

    /// MESHHARBOR PATCH: whether the window is in slow start, which sets the
    /// pacing gain (the window doubles per round trip there).
    fn in_slow_start(&self) -> bool {
        false
    }

    /// MESHHARBOR PATCH: optional controller-owned pacing rate (bytes/sec).
    /// When `Some(rate)`, `tcp.rs` feeds this exact rate into the pacer without
    /// multiplying by CUBIC/Reno's slow-start/CA gain.
    fn pacing_rate_bytes_per_sec(&self) -> Option<u64> {
        None
    }

    /// MESHHARBOR PATCH: feed a delivery-rate sample to rate-based controllers (e.g. BBR).
    #[cfg(feature = "socket-tcp-delivery-rate")]
    fn on_rate_sample(
        &mut self,
        sample: &super::delivery_rate::RateSample,
        now: Instant,
        in_flight: usize,
        in_recovery: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// MESHHARBOR PATCH: notify controller when exiting loss recovery.
    fn on_exit_recovery(&mut self, now: Instant) {}

    /// MESHHARBOR PATCH: notify controller when restarting transmission from idle (`in_flight == 0`).
    fn on_idle_restart(&mut self, now: Instant) {}

    /// MESHHARBOR PATCH: seed deterministic pseudo-random state (e.g. BBR initial cycle phase).
    fn set_seed(&mut self, seed: u32) {}

    /// MESHHARBOR PATCH: pre-transmit hook with current bytes in flight.
    fn pre_transmit_with_flight(&mut self, now: Instant, in_flight: usize) {
        self.pre_transmit(now);
    }

    /// MESHHARBOR PATCH: optional controller timer deadline (e.g. BBR ProbeRTT exit).
    fn poll_at(&self, now: Instant, in_flight: usize) -> PollAt {
        PollAt::Ingress
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum AnyController {
    None(no_control::NoControl),

    #[cfg(feature = "socket-tcp-reno")]
    Reno(reno::Reno),

    #[cfg(feature = "socket-tcp-cubic")]
    Cubic(cubic::Cubic),

    #[cfg(feature = "socket-tcp-bbr")]
    Bbr(bbr::Bbr),
}

impl AnyController {
    /// Create a new congestion controller.
    /// `AnyController::new()` selects the best congestion controller based on the features.
    ///
    /// - If `socket-tcp-cubic` feature is enabled, it will use `Cubic`.
    /// - If `socket-tcp-reno` feature is enabled, it will use `Reno`.
    /// - If both `socket-tcp-cubic` and `socket-tcp-reno` features are enabled, it will use `Cubic`.
    ///    - `Cubic` is more efficient regarding throughput.
    ///    - `Reno` is more conservative and is suitable for low-power devices.
    /// - If only `socket-tcp-bbr` is enabled, it will use `Bbr`.
    /// - If no congestion controller is available, it will use `NoControl`.
    ///
    /// Users can also select a congestion controller manually by [`super::Socket::set_congestion_control()`]
    /// method at run-time.
    #[allow(unreachable_code)]
    #[inline]
    pub fn new() -> Self {
        #[cfg(feature = "socket-tcp-cubic")]
        {
            return AnyController::Cubic(cubic::Cubic::new());
        }

        #[cfg(feature = "socket-tcp-reno")]
        {
            return AnyController::Reno(reno::Reno::new());
        }

        #[cfg(feature = "socket-tcp-bbr")]
        {
            return AnyController::Bbr(bbr::Bbr::new());
        }

        AnyController::None(no_control::NoControl)
    }

    /// Reset the active congestion controller's per-connection state while preserving its type.
    pub fn reset(&mut self) {
        match self {
            AnyController::None(_) => {}

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => *r = reno::Reno::new(),

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => *c = cubic::Cubic::new(),

            #[cfg(feature = "socket-tcp-bbr")]
            AnyController::Bbr(b) => b.reset(),
        }
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut dyn Controller {
        match self {
            AnyController::None(n) => n,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => c,

            #[cfg(feature = "socket-tcp-bbr")]
            AnyController::Bbr(b) => b,
        }
    }

    #[inline]
    pub fn inner(&self) -> &dyn Controller {
        match self {
            AnyController::None(n) => n,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => c,

            #[cfg(feature = "socket-tcp-bbr")]
            AnyController::Bbr(b) => b,
        }
    }
}
