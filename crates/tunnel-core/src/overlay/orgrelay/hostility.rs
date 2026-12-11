// SPDX-License-Identifier: MPL-2.0
//! FR-142 — "this node's network cuts its UDP flows to org relays".
//!
//! Field case (2026-12-11): a campus-type network let the first packets of
//! every UDP flow through and then dropped the flow for good, whatever it
//! carried — a probe-only flow lasted 5 s, one carrying traffic under 1 s.
//! Each org-relay carrier there bound, came up, and died a few seconds later
//! by the liveness rule; the pair asked again, got another session, and the
//! loop ran thousands of times. Across `router_only` zones there is no DERP
//! floor under that loop, so the pair was simply `blocked`.
//!
//! This is the member's memory of that pattern. A UDP carrier that dies soon
//! after it bound is an EARLY death, and so is a UDP bind that no endpoint
//! answered (a network that drops UDP from the first packet never lets a
//! carrier bind at all). [`EARLY_DEATHS`] of them inside [`EARLY_WINDOW`] mark
//! UDP hostile for a backoff. While marked, new binds to a relay that bridges
//! `/derp` ride the node's `/derp` socket first. When the mark lapses the next
//! bind tries UDP again (never ratchet), and a repeat doubles the backoff up
//! to [`MAX_BACKOFF`]. A UDP carrier that holds for [`HEALTHY_AGE`]
//! contradicts the mark — it clears it and resets the backoff; a network
//! change clears it all.
//!
//! Pure state, no clocks of its own: every method takes `now`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// A UDP carrier that died within this long of its bind died EARLY.
pub const EARLY_AGE: Duration = Duration::from_secs(30);
/// Early deaths that mark UDP hostile...
pub const EARLY_DEATHS: usize = 2;
/// ...within this window.
pub const EARLY_WINDOW: Duration = Duration::from_secs(120);
/// The first mark's length; each re-confirmation doubles it.
pub const FIRST_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// The longest mark.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);
/// A UDP carrier alive this long proves UDP works again here.
pub const HEALTHY_AGE: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub struct UdpHostility {
    early: VecDeque<Instant>,
    until: Option<Instant>,
    backoff: Duration,
}

impl Default for UdpHostility {
    fn default() -> Self {
        Self {
            early: VecDeque::new(),
            until: None,
            backoff: FIRST_BACKOFF,
        }
    }
}

impl UdpHostility {
    /// Is UDP to org relays marked hostile now?
    pub fn active(&self, now: Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    /// A UDP carrier died `age` after its bind. Returns `Some(backoff)` when
    /// this death MARKED UDP hostile (for the caller to log once).
    pub fn note_udp_death(&mut self, age: Duration, now: Instant) -> Option<Duration> {
        if age >= EARLY_AGE {
            return None;
        }
        while self
            .early
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= EARLY_WINDOW)
        {
            self.early.pop_front();
        }
        self.early.push_back(now);
        if self.early.len() < EARLY_DEATHS || self.active(now) {
            return None;
        }
        self.early.clear();
        let backoff = self.backoff;
        self.until = Some(now + backoff);
        self.backoff = (backoff * 2).min(MAX_BACKOFF);
        Some(backoff)
    }

    /// A UDP bind to an org relay found no endpoint that answered. Counts as
    /// an early death: from here a flow cut at its first packet and one cut
    /// at its fifth look the same, and a relay that is really down costs only
    /// a `/derp` try before the UDP bind (which still runs).
    pub fn note_udp_bind_failed(&mut self, now: Instant) -> Option<Duration> {
        self.note_udp_death(Duration::ZERO, now)
    }

    /// A UDP carrier's relay last spoke `age` after the bind. At
    /// [`HEALTHY_AGE`] it contradicts the mark — the network is not cutting
    /// UDP soon after a bind — so the mark clears and the backoff starts over.
    /// The caller passes when the relay was last HEARD, never the bare age:
    /// an idle leg on a cut flow grows old without proving anything.
    pub fn note_udp_alive(&mut self, age: Duration) {
        if age >= HEALTHY_AGE {
            self.until = None;
            self.backoff = FIRST_BACKOFF;
            self.early.clear();
        }
    }

    /// The node moved to another network: what was true of the old one is not
    /// evidence about this one.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn two_early_deaths_mark_one_does_not() {
        let t0 = Instant::now();
        let mut h = UdpHostility::default();
        assert_eq!(h.note_udp_death(3 * S, t0), None);
        assert!(!h.active(t0));
        assert_eq!(h.note_udp_death(4 * S, t0 + 10 * S), Some(FIRST_BACKOFF));
        assert!(h.active(t0 + 11 * S));
        assert!(!h.active(t0 + 10 * S + FIRST_BACKOFF));
    }

    #[test]
    fn late_deaths_and_spread_out_deaths_never_mark() {
        let t0 = Instant::now();
        let mut h = UdpHostility::default();
        for i in 0..10 {
            assert_eq!(h.note_udp_death(EARLY_AGE, t0 + i * 10 * S), None);
        }
        assert_eq!(h.note_udp_death(S, t0), None);
        assert_eq!(
            h.note_udp_death(S, t0 + EARLY_WINDOW),
            None,
            "outside the window"
        );
        assert!(!h.active(t0 + EARLY_WINDOW));
    }

    #[test]
    fn a_repeat_doubles_the_backoff_up_to_the_cap() {
        let t0 = Instant::now();
        let mut h = UdpHostility::default();
        let mut now = t0;
        let mut seen = Vec::new();
        for _ in 0..6 {
            h.note_udp_death(S, now);
            let b = h.note_udp_death(S, now + S).expect("marks");
            seen.push(b);
            now += S + b;
            assert!(!h.active(now), "the mark lapses: never ratchet");
        }
        assert_eq!(seen[0], FIRST_BACKOFF);
        assert_eq!(seen[1], FIRST_BACKOFF * 2);
        assert_eq!(seen[2], FIRST_BACKOFF * 4);
        assert_eq!(*seen.last().unwrap(), MAX_BACKOFF);
    }

    #[test]
    fn failed_udp_binds_count_as_early_deaths() {
        let t0 = Instant::now();
        let mut h = UdpHostility::default();
        assert_eq!(h.note_udp_bind_failed(t0), None);
        assert_eq!(h.note_udp_bind_failed(t0 + 20 * S), Some(FIRST_BACKOFF));
        assert!(h.active(t0 + 21 * S));
    }

    #[test]
    fn deaths_while_marked_do_not_extend_the_mark() {
        let t0 = Instant::now();
        let mut h = UdpHostility::default();
        h.note_udp_death(S, t0);
        h.note_udp_death(S, t0 + S);
        assert_eq!(h.note_udp_death(S, t0 + 2 * S), None);
        assert_eq!(h.note_udp_death(S, t0 + 3 * S), None);
        assert!(!h.active(t0 + S + FIRST_BACKOFF));
    }

    #[test]
    fn a_healthy_udp_carrier_resets_the_backoff_and_a_move_clears_all() {
        let t0 = Instant::now();
        let mut h = UdpHostility::default();
        h.note_udp_death(S, t0);
        h.note_udp_death(S, t0 + S);
        let later = t0 + S + FIRST_BACKOFF;
        h.note_udp_alive(HEALTHY_AGE - S);
        h.note_udp_death(S, later);
        assert_eq!(h.note_udp_death(S, later + S), Some(FIRST_BACKOFF * 2));
        assert!(h.active(later + 2 * S));
        h.note_udp_alive(HEALTHY_AGE);
        assert!(
            !h.active(later + 2 * S),
            "a healthy UDP carrier clears the mark"
        );
        let later = later + 3 * S;
        h.note_udp_death(S, later);
        assert_eq!(h.note_udp_death(S, later + S), Some(FIRST_BACKOFF));
        h.reset();
        assert!(!h.active(later + 2 * S));
    }
}
