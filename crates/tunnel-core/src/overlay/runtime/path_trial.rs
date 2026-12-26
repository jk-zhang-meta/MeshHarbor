// SPDX-License-Identifier: MPL-2.0
//! Bilateral path trials: identical authenticated echo metrics on the incumbent
//! and shadow; the server's two-member Commit is the only promotion authority.
use super::*;
use crate::overlay::{
    disco,
    orgrelay::{client::OrgRelayConn, member::OrgSession},
};
use crate::transport::relay::RelayConn;
use meshharbor_remote_control::signaling::{OrgRelayCandidateWire, ServerMsg};
use std::collections::VecDeque;

mod observation;
pub(super) use observation::{
    ViewGuard as ObservationViewGuard, clear_view as clear_observation_view,
    publish_view as publish_observation_view,
};
const ROUND_GAP: Duration = Duration::from_millis(500);
const ROUND_GAP_CAP: Duration = Duration::from_millis(2_000);
const ROUND_TIMEOUT: Duration = Duration::from_millis(900);
const ROUND_TIMEOUT_CAP: Duration = Duration::from_millis(6_000);
const PREPARE_TIMEOUT: Duration = Duration::from_secs(30);
const SAMPLE_FRESH: Duration = Duration::from_secs(10);
const MAX_TRIALS: usize = 4;

/// Fast sequenced probe pacing during loss-aware evaluation (~13–15 probes/s,
/// dispatched at most one pair per trial per 75 ms runtime tick without inline
/// catch-up sleeps, completing 64–128 paired probes well inside the 30 s prepare deadline).
const LOSS_PROBE_GAP: Duration = Duration::from_millis(65);
/// Strictly below `wg.rs`'s 32-slot `path_trial` pong channel capacity.
const MAX_IN_FLIGHT: usize = 16;
/// Minimum and rolling-window maximum paired sequenced probes for loss promotion.
const MIN_LOSS_PROBES: usize = 64;
const MAX_LOSS_PROBES: usize = 128;
const LOSS_SAMPLE_WINDOW_MAX_AGE: Duration = Duration::from_secs(25);

const LOSS_PROMOTE_MIN_DIRECT_PCT: f64 = 3.0;
const LOSS_PROMOTE_MAX_RELAY_PCT: f64 = 1.5;
const LOSS_PROMOTE_MIN_ABS_IMPROVEMENT_PCT: f64 = 2.0;
const LOSS_PROMOTE_MIN_REL_IMPROVEMENT: f64 = 0.50;
const LOSS_PROMOTE_MAX_EFF_RTT_RATIO: f64 = 1.75;
const LOSS_PROMOTE_MAX_EFF_RTT_DELTA_MS: f64 = 50.0;

/// Anti-flap hysteresis, minimum residence, and return-to-direct thresholds.
const MIN_RESIDENCE: Duration = Duration::from_secs(120);
const RELAY_SERIOUS_LOSS_PCT: f64 = 5.0;
const RELAY_DEGRADED_MIN_PROBES: usize = 20;
const RETURN_PROBE_CADENCE: Duration = Duration::from_secs(10);
const RETURN_WINDOW_MIN_PROBES: usize = 20;
const RETURN_WINDOW_MAX_PROBES: usize = 100;
const RETURN_HEALTHY_MAX_LOSS_PCT: f64 = 1.0;
const RETURN_HEALTHY_MAX_RTT_RATIO: f64 = 1.10;
const RETURN_REQUIRED_HEALTHY_WINDOWS: u8 = 3;
const RETURN_WINDOW_FRESH: Duration = Duration::from_secs(25);
const BACKOFF_SCHEDULE_SECS: [u64; 4] = [60, 120, 240, 480];

/// Bilateral path trials are enabled by default in v7.2+; set
/// `MESHHARBORD_PATH_TRIAL=0|false|no|off` to disable cleanly.
pub(super) fn enabled() -> bool {
    crate::env::flag("PATH_TRIAL", true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PromotionReason {
    Rtt,
    Loss,
}

/// Wilson score interval `(lower, upper)` at critical value `z`, as proportions in `[0.0, 1.0]`.
fn wilson_interval(failures: u64, total: u64, z: f64) -> (f64, f64) {
    if total == 0 {
        return (0.0, 1.0);
    }
    let n = total as f64;
    let p = failures.min(total) as f64 / n;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (z * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt()) / denom;
    ((center - half).max(0.0), (center + half).min(1.0))
}

/// Two-sided 95% Wilson score interval `(lower, upper)` (`z = 1.95996...`).
fn wilson_95_interval(failures: u64, total: u64) -> (f64, f64) {
    wilson_interval(failures, total, 1.959_963_984_540_054)
}

/// Newcombe-Wilson one-sided 95% lower bound (`z = 1.64485...`) on `p_direct - p_relay`.
/// Strictly positive iff direct loss exceeds relay loss at >= 95% statistical confidence.
fn newcombe_wilson_diff_lower_95(
    direct_lost: u64,
    direct_total: u64,
    relay_lost: u64,
    relay_total: u64,
) -> f64 {
    if direct_total == 0 || relay_total == 0 {
        return -1.0;
    }
    const Z_95_ONE_SIDED: f64 = 1.644_853_626_951_472_2;
    let p_d = direct_lost.min(direct_total) as f64 / direct_total as f64;
    let p_r = relay_lost.min(relay_total) as f64 / relay_total as f64;
    let (l_d, _) = wilson_interval(direct_lost, direct_total, Z_95_ONE_SIDED);
    let (_, u_r) = wilson_interval(relay_lost, relay_total, Z_95_ONE_SIDED);
    let margin = ((p_d - l_d).powi(2) + (u_r - p_r).powi(2)).sqrt();
    (p_d - p_r) - margin
}

fn median_of(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values
        .iter()
        .copied()
        .filter(|n| n.is_finite() && *n >= 0.0)
        .collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    Some(v[v.len() / 2])
}

/// Effective RTT (ms): `median + 0.25 * max(0, p95 - median)`.
fn effective_rtt_ms(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values
        .iter()
        .copied()
        .filter(|n| n.is_finite() && *n >= 0.0)
        .collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let len = v.len();
    let median = v[len / 2];
    let p95_idx = ((len as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(len - 1);
    let p95 = v[p95_idx];
    Some(median + 0.25 * (p95 - median).max(0.0))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Binding,
    Measuring,
    Ready,
    Committed,
    Finalized,
    ReturnPreparing,
    ReturnReady,
    Returned,
}
#[derive(Clone, Copy)]
enum ProbePath {
    Direct,
    Relay,
}
#[derive(Clone, Copy)]
struct Attempt {
    nonce: [u8; 8],
    at: Instant,
    dst: Option<SocketAddr>,
    result: Option<Option<f64>>,
}
struct Round {
    round_id: u64,
    direct: Attempt,
    relay: Attempt,
}
#[derive(Default)]
struct ReturnWindow {
    started_at: Option<Instant>,
    probes: usize,
    direct_rtts: Vec<f64>,
    relay_rtts: Vec<f64>,
}
#[derive(Default)]
struct Measurements {
    in_flight: VecDeque<Round>,
    next_round_id: u64,
    windows: Vec<(Option<f64>, Option<f64>, Instant)>,
    samples: VecDeque<(Option<f64>, Option<f64>, Instant)>,
    good: u8,
    direct_good: u8,
    fresh_good: Option<Instant>,
    last_round: Option<Instant>,
    seq: u64,
    /// RFC 6298 EWMA RTT estimate (ms) across direct/relay echoes so high-RTT
    /// weak links (500–1500 ms) scale round timeout/gap instead of shattering
    /// at hardcoded 500 ms / 900 ms ceilings.
    srtt_ms: Option<f64>,
    rttvar_ms: f64,
    return_window: ReturnWindow,
    healthy_return_windows: u8,
    last_return_window_at: Option<Instant>,
}
impl Measurements {
    fn seed_rtt_ms(&mut self, rtt_ms: Option<u32>) {
        if let Some(rtt) = rtt_ms {
            let r = f64::from(rtt);
            self.srtt_ms = Some(r);
            self.rttvar_ms = r * 0.25;
        }
    }

    fn record_rtt_ms(&mut self, rtt_ms: f64) {
        if !rtt_ms.is_finite() || rtt_ms < 0.0 {
            return;
        }
        match self.srtt_ms {
            None => {
                self.srtt_ms = Some(rtt_ms);
                self.rttvar_ms = rtt_ms * 0.25;
            }
            Some(srtt) => {
                let err = (rtt_ms - srtt).abs();
                self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * err;
                self.srtt_ms = Some(0.875 * srtt + 0.125 * rtt_ms);
            }
        }
    }

    fn round_timeout(&self) -> Duration {
        match self.srtt_ms {
            Some(srtt) => crate::overlay::lifecycle::adaptive_deadline(
                srtt.round() as u64,
                self.rttvar_ms.round() as u64,
                ROUND_GAP.as_millis() as u64,
                ROUND_TIMEOUT.as_millis() as u64,
                ROUND_TIMEOUT_CAP.as_millis() as u64,
            ),
            None => ROUND_TIMEOUT,
        }
    }

    fn round_gap(&self) -> Duration {
        match self.srtt_ms {
            Some(srtt) => crate::overlay::lifecycle::adaptive_deadline(
                (srtt * 0.5).round() as u64,
                (self.rttvar_ms * 0.5).round() as u64,
                250,
                ROUND_GAP.as_millis() as u64,
                ROUND_GAP_CAP.as_millis() as u64,
            ),
            None => ROUND_GAP,
        }
    }

    fn reset_for_post_commit(&mut self) {
        self.in_flight.clear();
        self.next_round_id = 0;
        self.windows.clear();
        self.samples.clear();
        self.good = 0;
        self.direct_good = 0;
        self.fresh_good = None;
        self.last_round = None;
        self.return_window = ReturnWindow::default();
        self.healthy_return_windows = 0;
        self.last_return_window_at = None;
    }

    fn push_round(&mut self, direct: Attempt, relay: Attempt) -> u64 {
        let round_id = self.next_round_id;
        self.next_round_id = self.next_round_id.wrapping_add(1);
        self.in_flight.push_back(Round {
            round_id,
            direct,
            relay,
        });
        round_id
    }

    fn frame(&mut self, key: &WgKeypair, peer: &[u8; 32], now: Instant) -> (Attempt, Vec<u8>) {
        // Distinct, monotonically increasing nonces within this trial. Seeded
        // randomly below so trials/engines cannot credit one another's pongs.
        self.seq = self
            .seq
            .checked_add(1)
            .expect("trial nonce space exhausted");
        let nonce = self.seq.to_be_bytes();
        (
            Attempt {
                nonce,
                at: now,
                dst: None,
                result: None,
            },
            disco::build(
                disco::KIND_PING,
                nonce,
                key.public.as_bytes(),
                None,
                &disco::shared_secret(&key.secret, &boringtun::x25519::PublicKey::from(*peer)),
            ),
        )
    }

    fn match_pong(
        round: &mut Round,
        path: ProbePath,
        expected: &[u8; 32],
        p: &disco::DiscoInbound,
        timeout: Duration,
    ) -> Option<f64> {
        let a = match path {
            ProbePath::Direct => &mut round.direct,
            ProbePath::Relay => &mut round.relay,
        };
        if a.result.is_none()
            && p.sender == *expected
            && p.nonce == a.nonce
            && Some(p.src) == a.dst
            && p.at.saturating_duration_since(a.at) <= timeout
        {
            let rtt_ms = p.at.saturating_duration_since(a.at).as_secs_f64() * 1000.0;
            a.result = Some(Some(rtt_ms));
            Some(rtt_ms)
        } else {
            None
        }
    }

    fn pong(&mut self, path: ProbePath, expected: &[u8; 32], p: &disco::DiscoInbound) {
        let timeout = self.round_timeout();
        for round in &mut self.in_flight {
            if let Some(rtt_ms) = Self::match_pong(round, path, expected, p, timeout) {
                self.record_rtt_ms(rtt_ms);
                return;
            }
        }
    }

    fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    #[cfg(test)]
    fn finish(&mut self, now: Instant) {
        self.finish_with_return(now, false);
    }

    fn finish_with_return(&mut self, now: Instant, collect_return_window: bool) {
        let timeout = self.round_timeout();
        for r in &mut self.in_flight {
            for a in [&mut r.direct, &mut r.relay] {
                if a.result.is_none() && now.saturating_duration_since(a.at) >= timeout {
                    a.result = Some(None);
                }
            }
        }
        // Advance only the contiguous resolved prefix in strict send-sequence
        // (`round_id`) order: any still-unresolved earlier round holds later
        // completed rounds behind it until it responds or expires past
        // `ROUND_TIMEOUT`, so lost earlier probes always enter the denominator
        // before any promotion decision.
        let mut completed = Vec::new();
        while let Some(front) = self.in_flight.front() {
            if front.direct.result.is_some() && front.relay.result.is_some() {
                completed.push(self.in_flight.pop_front().unwrap());
            } else {
                break;
            }
        }

        if completed.is_empty() {
            return;
        }

        let mut prev_round_id: Option<u64> = None;
        for r in completed {
            debug_assert!(prev_round_id.is_none_or(|p| r.round_id > p));
            prev_round_id = Some(r.round_id);
            let entry = (
                r.direct.result.unwrap(),
                r.relay.result.unwrap(),
                r.direct.at.min(r.relay.at),
            );
            self.windows.push(entry);
            if self.windows.len() > 9 {
                self.windows.remove(0);
            }
            self.samples.push_back(entry);
            if self.samples.len() > MAX_LOSS_PROBES {
                self.samples.pop_front();
            }
            if collect_return_window {
                self.record_return_probe(entry, now);
            }
        }
        self.recompute_window_verdicts();
    }

    fn record_return_probe(
        &mut self,
        (d_res, r_res, sent_at): (Option<f64>, Option<f64>, Instant),
        now: Instant,
    ) {
        let rw = &mut self.return_window;
        if rw.started_at.is_none() {
            rw.started_at = Some(sent_at);
        }
        rw.probes += 1;
        if let Some(d) = d_res {
            rw.direct_rtts.push(d);
        }
        if let Some(r) = r_res {
            rw.relay_rtts.push(r);
        }
        let elapsed = now.saturating_duration_since(rw.started_at.unwrap_or(sent_at));
        if (elapsed >= RETURN_PROBE_CADENCE && rw.probes >= RETURN_WINDOW_MIN_PROBES)
            || rw.probes >= RETURN_WINDOW_MAX_PROBES
        {
            let total = rw.probes as u64;
            let d_ok = rw.direct_rtts.len() as u64;
            let d_lost = total.saturating_sub(d_ok);
            let d_loss_pct = d_lost as f64 * 100.0 / total.max(1) as f64;
            let rtt_ok = match (median_of(&rw.direct_rtts), median_of(&rw.relay_rtts)) {
                (None, _) => false,
                (Some(_), None) => true,
                (Some(d_med), Some(r_med)) => d_med <= r_med * RETURN_HEALTHY_MAX_RTT_RATIO,
            };
            let healthy = d_ok >= 2 && d_loss_pct <= RETURN_HEALTHY_MAX_LOSS_PCT && rtt_ok;
            if healthy {
                self.healthy_return_windows = self.healthy_return_windows.saturating_add(1);
                self.last_return_window_at = Some(now);
            } else {
                self.healthy_return_windows = 0;
                self.last_return_window_at = None;
            }
            self.return_window = ReturnWindow::default();
        }
    }

    fn recompute_window_verdicts(&mut self) {
        let median = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        };
        // Rule (A): Three consecutive paired RTT-win windows with healthy relay loss.
        // Each failed write/timeout stays in the denominator; freshness is actual send time.
        let extended_relay_healthy = if !self.samples.is_empty() {
            let r_lost = self.samples.iter().filter(|p| p.1.is_none()).count() as f64;
            (r_lost * 100.0 / self.samples.len() as f64) <= LOSS_PROMOTE_MAX_RELAY_PCT
        } else {
            true
        };
        let good = extended_relay_healthy
            && self.windows.len() == 9
            && self.windows.chunks(3).all(|w| {
                let d: Vec<_> = w.iter().filter_map(|p| p.0).collect();
                let c: Vec<_> = w.iter().filter_map(|p| p.1).collect();
                d.len() >= 2 && c.len() == 3 && {
                    let (d, c) = (median(d), median(c));
                    c <= d * 0.75 && d - c >= 20.0
                }
            });
        let direct_good = self.windows.len() == 9
            && self.windows.chunks(3).all(|w| {
                let d: Vec<_> = w.iter().filter_map(|p| p.0).collect();
                let r: Vec<_> = w.iter().filter_map(|p| p.1).collect();
                d.len() >= 2
                    && d.len() >= r.len()
                    && (r.is_empty() || median(d) <= median(r) * RETURN_HEALTHY_MAX_RTT_RATIO)
            });
        self.direct_good = if direct_good { 3 } else { 0 };
        self.good = if good { 3 } else { 0 };
        self.fresh_good = (good || direct_good).then(|| self.windows[0].2);
    }

    /// Rule (B): Loss-aware promotion evaluator using paired sequenced probes
    /// (up to 64–128 probes), optional corroborated passive [`rx_loss::DirectLossSnapshot`],
    /// effective RTT bounds, and 95% Wilson score confidence intervals.
    fn loss_ready(
        &self,
        now: Instant,
        passive_direct: Option<rx_loss::DirectLossSnapshot>,
        trial_started: Instant,
    ) -> bool {
        let n_probes = self.samples.len();
        if n_probes < MIN_LOSS_PROBES {
            return false;
        }
        let newest_at = self.samples.back().unwrap().2;
        let oldest_at = self.samples.front().unwrap().2;
        if now.saturating_duration_since(newest_at) > SAMPLE_FRESH
            || now.saturating_duration_since(oldest_at) > LOSS_SAMPLE_WINDOW_MAX_AGE
        {
            return false;
        }
        let d_rtts: Vec<f64> = self.samples.iter().filter_map(|p| p.0).collect();
        let r_rtts: Vec<f64> = self.samples.iter().filter_map(|p| p.1).collect();
        if d_rtts.len() < 3 || r_rtts.len() < 3 {
            return false;
        }
        let Some(d_eff) = effective_rtt_ms(&d_rtts) else {
            return false;
        };
        let Some(r_eff) = effective_rtt_ms(&r_rtts) else {
            return false;
        };
        let max_eff_delta = LOSS_PROMOTE_MAX_EFF_RTT_DELTA_MS.max(d_eff * 0.35);
        if r_eff > d_eff * LOSS_PROMOTE_MAX_EFF_RTT_RATIO || r_eff > d_eff + max_eff_delta {
            return false;
        }
        let n_u64 = n_probes as u64;
        let d_probe_lost = n_u64 - d_rtts.len() as u64;
        let r_probe_lost = n_u64 - r_rtts.len() as u64;
        let r_loss_pct = r_probe_lost as f64 * 100.0 / n_u64 as f64;
        if r_loss_pct > LOSS_PROMOTE_MAX_RELAY_PCT {
            return false;
        }
        let (_, r_upper_95) = wilson_95_interval(r_probe_lost, n_u64);
        let r_upper_95_pct = r_upper_95 * 100.0;

        let passes = |d_lost: u64, d_total: u64| -> bool {
            if d_total == 0 {
                return false;
            }
            let d_loss_pct = d_lost as f64 * 100.0 / d_total as f64;
            if d_loss_pct < LOSS_PROMOTE_MIN_DIRECT_PCT {
                return false;
            }
            let abs_imp = d_loss_pct - r_loss_pct;
            let rel_imp = abs_imp / d_loss_pct;
            abs_imp >= LOSS_PROMOTE_MIN_ABS_IMPROVEMENT_PCT
                && rel_imp >= LOSS_PROMOTE_MIN_REL_IMPROVEMENT
                && r_upper_95_pct < d_loss_pct
                && newcombe_wilson_diff_lower_95(d_lost, d_total, r_probe_lost, n_u64) > 0.0
        };

        if passes(d_probe_lost, n_u64) {
            return true;
        }
        let d_probe_pct = d_probe_lost as f64 * 100.0 / n_u64 as f64;
        if let Some(snap) = passive_direct
            && snap.packets >= 200
            && snap.loss_pct >= LOSS_PROMOTE_MIN_DIRECT_PCT
            && now.saturating_duration_since(snap.updated_at) <= LOSS_SAMPLE_WINDOW_MAX_AGE
            && (snap.updated_at >= trial_started || d_probe_pct >= 1.5)
        {
            return passes(snap.lost, snap.packets);
        }
        false
    }

    fn rtt_ready(&self, now: Instant) -> bool {
        self.good >= 3
            && self
                .fresh_good
                .is_some_and(|at| now.saturating_duration_since(at) <= SAMPLE_FRESH)
    }

    fn promotion_reason(
        &self,
        now: Instant,
        passive_direct: Option<rx_loss::DirectLossSnapshot>,
        trial_started: Instant,
    ) -> Option<PromotionReason> {
        if self.rtt_ready(now) {
            Some(PromotionReason::Rtt)
        } else if self.loss_ready(now, passive_direct, trial_started) {
            Some(PromotionReason::Loss)
        } else {
            None
        }
    }

    /// True if active post-commit relay probes show serious degradation (>= 5% loss)
    /// or relay death (e.g. >= 3 of last 9 probes failed while direct answered).
    fn relay_probes_degraded(&self) -> bool {
        if self.windows.len() >= 3 {
            let r_fail = self.windows.iter().filter(|w| w.1.is_none()).count();
            if r_fail >= 3 && r_fail * 2 >= self.windows.len() {
                return true;
            }
        }
        if self.samples.len() >= RELAY_DEGRADED_MIN_PROBES {
            let r_fail = self.samples.iter().filter(|w| w.1.is_none()).count();
            let loss_pct = r_fail as f64 * 100.0 / self.samples.len() as f64;
            if loss_pct >= RELAY_SERIOUS_LOSS_PCT {
                return true;
            }
        }
        false
    }

    /// Median RTT (ms) of the direct and relay echoes over the open windows,
    /// for the trial's log lines.
    fn medians(&self) -> (Option<f64>, Option<f64>) {
        let med = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            v.get(v.len() / 2).copied()
        };
        (
            med(self.windows.iter().filter_map(|w| w.0).collect()),
            med(self.windows.iter().filter_map(|w| w.1).collect()),
        )
    }
    fn return_ready(&self, now: Instant) -> bool {
        self.direct_good >= 3
            && self
                .fresh_good
                .is_some_and(|at| now.saturating_duration_since(at) <= SAMPLE_FRESH)
    }
    fn loss_return_ready(&self, now: Instant) -> bool {
        self.healthy_return_windows >= RETURN_REQUIRED_HEALTHY_WINDOWS
            && self
                .last_return_window_at
                .is_some_and(|at| now.saturating_duration_since(at) <= RETURN_WINDOW_FRESH)
            && self.return_ready(now)
    }
    #[cfg(test)]
    fn ready(&self, now: Instant) -> bool {
        self.rtt_ready(now) || self.loss_ready(now, None, now)
    }
}
#[derive(Clone, Copy, Debug)]
struct PeerBackoff {
    failures: u32,
    recorded_at: Instant,
    until: Instant,
    had_loss_suspect: bool,
}
impl PeerBackoff {
    fn next_delay(failures: u32) -> Duration {
        let idx = (failures.saturating_sub(1) as usize).min(BACKOFF_SCHEDULE_SECS.len() - 1);
        Duration::from_secs(BACKOFF_SCHEDULE_SECS[idx])
    }
}
#[derive(Clone)]
struct RequestedCandidate {
    peer_id: ObjectId,
    request_id: u64,
    identity: (String, String),
    candidate: OrgRelayCandidateWire,
    at: Instant,
    had_loss_suspect: bool,
}
struct Trial {
    peer_id: ObjectId,
    peer: PeerConfig,
    original: Installed,
    started: Instant,
    phase: Phase,
    conn: Option<Arc<OrgRelayConn>>,
    measurements: Measurements,
    committed_since: Option<Instant>,
    promoted_at: Option<Instant>,
    promotion_reason: Option<PromotionReason>,
    last_control: Instant,
    return_id: Option<ObjectId>,
    return_retired: Vec<ObjectId>,
    return_started: Option<Instant>,
    next_return: Instant,
    // One retained-shadow attempt at a time, paced by the existing tier's
    // handshake deadline. This does not renew the relay session/grant.
    direct_refreshed: Option<Instant>,
    /// True when the trial started over a bound OrgRelay incumbent rather than direct.
    incumbent_is_relay: bool,
    /// True once `backbone_only` (or a relay incumbent) retired the retained shadow:
    /// no direct rebuild, post-commit direct probe, or return-to-direct may run.
    direct_shadow_retired: bool,
    requested: Option<RequestedCandidate>,
}
impl Trial {
    fn relay_degraded(&self, ctx: &OverlayRuntime, now: Instant) -> bool {
        if self.conn.as_ref().is_some_and(|c| !c.is_alive()) {
            return true;
        }
        if self.measurements.relay_probes_degraded() {
            return true;
        }
        if let Some(promoted_at) = self.promoted_at
            && ctx
                .shadow(|s| {
                    s.rx_loss
                        .org_degraded_since(&self.peer_id, promoted_at, now)
                })
                .flatten()
                .is_some()
        {
            return true;
        }
        false
    }

    fn return_allowed(&self, ctx: &OverlayRuntime, now: Instant) -> bool {
        if self.relay_degraded(ctx, now) {
            return self.measurements.return_ready(now);
        }
        if now < self.next_return {
            return false;
        }
        match self.promotion_reason {
            Some(PromotionReason::Loss) => self.measurements.loss_return_ready(now),
            _ => self.measurements.return_ready(now),
        }
    }

    fn uses_fast_loss_probing(&self, ctx: &OverlayRuntime, now: Instant) -> bool {
        if self.incumbent_is_relay || self.phase != Phase::Measuring {
            return false;
        }
        if ctx
            .shadow(|s| s.rx_loss.direct_loss_suspect_at(&self.peer_id, now))
            .flatten()
            .is_some()
        {
            return true;
        }
        // On a responder without passive RX loss, automatically shift into fast
        // sequenced probing after the first 3 probes if RTT-win isn't already clean
        // (or if any direct probe dropped), so bilateral trials converge in ~6–10 s.
        self.measurements.samples.len() >= 3
            && (self.measurements.good < 3
                || self.measurements.samples.iter().any(|p| p.0.is_none()))
    }
}
pub(super) struct Bound {
    id: ObjectId,
    conn: Option<Arc<OrgRelayConn>>,
}
struct PromotedCarrier {
    conn: Arc<OrgRelayConn>,
    pubkey: [u8; 32],
    overlay_ip: Ipv4Addr,
    since: Instant,
}

pub(super) struct Engine {
    observation: observation::Observation,
    trials: HashMap<ObjectId, Trial>,
    /// Active relay connections promoted out of superseded `Phase::Finalized`
    /// trials while a newer `R1 -> R2` upgrade trial is evaluated. Kept alive
    /// if the new trial aborts before commit; closed once a replacement trial
    /// finalizes or the peer's trial-managed carrier is torn down.
    promoted_conns: HashMap<ObjectId, PromotedCarrier>,
    retired: Vec<ObjectId>,
    tx: mpsc::Sender<Bound>,
    rx: mpsc::Receiver<Bound>,
    serial: u64,
    next_request: Instant,
    pending_request: Option<RequestedCandidate>,
    failed_requests: Vec<RequestedCandidate>,
    /// Per-peer exponential backoff after failed trials (`60 -> 120 -> 240 -> 480 s`).
    peer_backoff: HashMap<ObjectId, PeerBackoff>,
}
impl Engine {
    pub(super) fn new() -> Self {
        let (tx, rx) = mpsc::channel(MAX_TRIALS * 2);
        Self {
            observation: observation::Observation::new(),
            trials: HashMap::new(),
            promoted_conns: HashMap::new(),
            retired: Vec::new(),
            tx,
            rx,
            serial: rand::random::<u64>() / 2,
            next_request: Instant::now(),
            pending_request: None,
            failed_requests: Vec::new(),
            peer_backoff: HashMap::new(),
        }
    }

    /// Runtime hint: true when at least one direct-incumbent trial is actively
    /// measuring sequenced probes and needs the 75 ms measurement tick.
    pub(super) fn has_active_measuring(&self) -> bool {
        self.trials
            .values()
            .any(|t| !t.incumbent_is_relay && t.phase == Phase::Measuring)
    }

    fn record_trial_failure(&mut self, peer_id: ObjectId, had_loss_suspect: bool, now: Instant) {
        let failures = self
            .peer_backoff
            .get(&peer_id)
            .map_or(1, |b| b.failures.saturating_add(1));
        let delay = PeerBackoff::next_delay(failures);
        self.peer_backoff.insert(
            peer_id,
            PeerBackoff {
                failures,
                recorded_at: now,
                until: now + delay,
                had_loss_suspect,
            },
        );
    }

    fn clear_peer_backoff(&mut self, peer_id: ObjectId) {
        self.peer_backoff.remove(&peer_id);
    }

    fn peer_in_backoff(&self, peer_id: &ObjectId, now: Instant) -> bool {
        self.peer_backoff
            .get(peer_id)
            .is_some_and(|b| now < b.until)
    }

    fn reconcile_healthy_backoffs(&mut self, ctx: &OverlayRuntime, now: Instant) {
        let reset_peers: Vec<ObjectId> = self
            .peer_backoff
            .iter()
            .filter(|(_, b)| b.had_loss_suspect)
            .filter(|(peer_id, b)| {
                ctx.shadow(|s| {
                    s.rx_loss
                        .direct_sustained_healthy_since(peer_id, b.recorded_at, now)
                })
                .unwrap_or(false)
            })
            .map(|(peer_id, _)| *peer_id)
            .collect();
        for peer_id in reset_peers {
            self.peer_backoff.remove(&peer_id);
        }
    }
    fn peer_is_backbone_only(peer_id: ObjectId, peers: &HashMap<ObjectId, NetmapPeer>) -> bool {
        peers.get(&peer_id).is_some_and(|p| p.backbone_only)
    }

    fn promoted_current(
        peer_id: ObjectId,
        pc: &PromotedCarrier,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &HashMap<ObjectId, Installed>,
    ) -> bool {
        peers
            .get(&peer_id)
            .and_then(peer_config_from_netmap)
            .is_some_and(|p| p.public_key == pc.pubkey && p.overlay_ip == pc.overlay_ip)
            && installed.get(&peer_id).is_some_and(|p| {
                !p.is_direct
                    && p.pubkey == pc.pubkey
                    && p.overlay_ip == pc.overlay_ip
                    && p.since == pc.since
            })
    }

    /// Release any promoted connection and orphaned `path_trial_managed`
    /// ownership immediately when `peer_id` is evicted from the netmap.
    pub(super) fn on_peer_evicted(&mut self, peer_id: ObjectId, ctx: &OverlayRuntime) {
        self.peer_backoff.remove(&peer_id);
        if self
            .pending_request
            .as_ref()
            .is_some_and(|r| r.peer_id == peer_id)
        {
            self.pending_request = None;
        }
        if let Some(pc) = self.promoted_conns.remove(&peer_id) {
            pc.conn.close();
        }
        if !self
            .trials
            .values()
            .any(|t| t.peer_id == peer_id && t.committed_since.is_some())
        {
            ctx.path_trial_managed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&peer_id);
        }
    }

    fn current(
        t: &Trial,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &HashMap<ObjectId, Installed>,
    ) -> bool {
        let backbone_only = Self::peer_is_backbone_only(t.peer_id, peers);
        if backbone_only
            && (!t.incumbent_is_relay
                && matches!(t.phase, Phase::Binding | Phase::Measuring | Phase::Ready)
                || t.phase == Phase::Returned)
        {
            return false;
        }
        peers
            .get(&t.peer_id)
            .and_then(peer_config_from_netmap)
            .is_some_and(|p| p.public_key == t.peer.public_key && p.overlay_ip == t.peer.overlay_ip)
            && installed.get(&t.peer_id).is_some_and(|p| {
                p.pubkey == t.peer.public_key
                    && p.overlay_ip == t.peer.overlay_ip
                    && p.since == t.committed_since.unwrap_or(t.original.since)
            })
    }

    /// Immediately retire any trial-held direct state for peers that flipped to
    /// `backbone_only = true`, without restoring the direct shadow.
    pub(super) async fn retire_forbidden_direct_shadows(
        &mut self,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
    ) {
        if let Some(pending) = &self.pending_request
            && Self::peer_is_backbone_only(pending.peer_id, peers)
        {
            self.pending_request = None;
        }
        let ids: Vec<ObjectId> = self
            .trials
            .iter()
            .filter(|(_, t)| !t.incumbent_is_relay && Self::peer_is_backbone_only(t.peer_id, peers))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let phase = self.trials.get(&id).map(|t| t.phase);
            match phase {
                Some(Phase::Binding | Phase::Measuring | Phase::Ready | Phase::Returned) => {
                    self.cancel(id, ctx, wg, peers, installed, true).await;
                }
                Some(
                    Phase::Committed
                    | Phase::Finalized
                    | Phase::ReturnPreparing
                    | Phase::ReturnReady,
                ) => {
                    let abort_return = {
                        let t = self.trials.get_mut(&id).unwrap();
                        let abort_id =
                            matches!(t.phase, Phase::ReturnPreparing | Phase::ReturnReady)
                                .then_some(t.return_id)
                                .flatten();
                        if let Some(rid) = t.return_id.take() {
                            t.return_retired.push(rid);
                            if t.return_retired.len() > 64 {
                                t.return_retired.remove(0);
                            }
                        }
                        t.return_started = None;
                        if matches!(t.phase, Phase::ReturnPreparing | Phase::ReturnReady) {
                            t.phase = Phase::Finalized;
                        }
                        t.direct_shadow_retired = true;
                        t.measurements = Measurements {
                            seq: rand::random::<u64>() / 2,
                            ..Default::default()
                        };
                        abort_id
                    };
                    wg.retire_path_trial_direct_shadow(id).await;
                    if let Some(return_id) = abort_return
                        && enabled()
                        && ctx.org_primary
                    {
                        Self::send(
                            &ctx.outbound,
                            ClientMsg::OverlayPathTrialReturnAbort {
                                trial_id: id,
                                return_id,
                            },
                        )
                        .await;
                    }
                }
                None => {}
            }
        }
    }
    async fn send(out: &ControlTx, msg: ClientMsg) -> bool {
        matches!(
            tokio::time::timeout(Duration::from_millis(10), out.send(msg)).await,
            Ok(Ok(()))
        )
    }
    pub(super) fn active_pong(&mut self, p: &disco::DiscoInbound) {
        for t in self.trials.values_mut() {
            t.measurements
                .pong(ProbePath::Direct, &t.peer.public_key, p);
        }
    }
    fn retired(&mut self, id: ObjectId) {
        self.retired.push(id);
        if self.retired.len() > 128 {
            self.retired.remove(0);
        }
    }
    async fn cancel(
        &mut self,
        id: ObjectId,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
        notify: bool,
    ) {
        let Some(t) = self.trials.remove(&id) else {
            return;
        };
        info!(trial = %id, peer = %t.peer_id, notify, "overlay path-trial: cancelled");
        let current = Self::current(&t, peers, installed);
        if matches!(t.phase, Phase::Binding | Phase::Measuring | Phase::Ready)
            && let Some(requested) = t.requested.clone()
        {
            if current {
                self.record_trial_failure(t.peer_id, requested.had_loss_suspect, Instant::now());
            }
            if self.failed_requests.len() >= MAX_TRIALS {
                self.failed_requests.remove(0);
            }
            self.failed_requests.push(requested);
        }
        // A revoked/removed/rekeyed trial may never restore the captured peer.
        // Retire only the exact owned Tunn; never remove an unrelated newer peer.
        let removed_active = wg.retire_path_trial(id).await;
        if current && removed_active {
            installed.remove(&t.peer_id);
        }
        if let Some(c) = t.conn {
            c.close();
        }
        let preserve_promoted = current
            && !removed_active
            && self
                .promoted_conns
                .get(&t.peer_id)
                .is_some_and(|pc| Self::promoted_current(t.peer_id, pc, peers, installed));
        if !preserve_promoted {
            if let Some(pc) = self.promoted_conns.remove(&t.peer_id) {
                pc.conn.close();
            }
            ctx.path_trial_managed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&t.peer_id);
        }
        self.retired(id);
        if notify && enabled() && ctx.org_primary {
            Self::send(
                &ctx.outbound,
                ClientMsg::OverlayPathTrialAbort { trial_id: id },
            )
            .await;
        }
    }
    pub(super) async fn control(
        &mut self,
        msg: ServerMsg,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
        supported: bool,
    ) {
        self.control_enabled(msg, ctx, wg, peers, installed, supported, enabled())
            .await;
    }
    #[allow(clippy::too_many_arguments)] // Preserve the runtime owners and explicit local gate.
    async fn control_enabled(
        &mut self,
        msg: ServerMsg,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
        supported: bool,
        local_enabled: bool,
    ) {
        let before = self.observation_phases();
        let event = observation::event(&msg);
        self.control_enabled_inner(msg, ctx, wg, peers, installed, supported, local_enabled)
            .await;
        if local_enabled && supported && ctx.org_primary {
            let after = self.observation_phases();
            self.observation.record(before, after, event);
        } else {
            self.observation.reset(if !local_enabled {
                crate::localapi::PathTrialResetReason::HandleLocalDisabled
            } else if !supported {
                crate::localapi::PathTrialResetReason::HandleServerUnsupported
            } else {
                crate::localapi::PathTrialResetReason::HandleNonPrimary
            });
        }
    }
    #[allow(clippy::too_many_arguments)] // Same runtime-owner seam as control_enabled.
    async fn control_enabled_inner(
        &mut self,
        msg: ServerMsg,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
        supported: bool,
        local_enabled: bool,
    ) {
        match msg {
            ServerMsg::OverlayPathTrialStart {
                trial_id,
                request_id,
                peer_node_id,
                peer_wg_public_key,
                path,
                requester_at_exit,
                vni,
                generation,
                relay_node_id,
                relay_endpoints,
                bind_secret,
                bind_secs,
                max_lifetime_secs,
                ..
            } => {
                if !local_enabled || !ctx.org_primary || !supported {
                    return;
                }
                if self.trials.contains_key(&trial_id) || self.retired.contains(&trial_id) {
                    return;
                }
                info!(trial = %trial_id, peer = %peer_node_id, relay = %relay_node_id,
                    "overlay path-trial: started by the server — binding the relay, then measuring it against direct");
                let config = peers.get(&peer_node_id).and_then(peer_config_from_netmap);
                let backbone_only = Self::peer_is_backbone_only(peer_node_id, peers);
                let original = installed
                    .get(&peer_node_id)
                    .filter(|p| {
                        !p.stalled
                            && ((p.is_direct && !backbone_only)
                                || (!p.is_direct && p.relay_kind == Some(RelayKind::Org)))
                    })
                    .cloned();
                let session = OrgSession::from_wire(
                    vni,
                    generation,
                    relay_node_id,
                    &relay_endpoints,
                    &bind_secret,
                    bind_secs,
                    max_lifetime_secs,
                );
                let Some((peer, original, session)) = config
                    .zip(original)
                    .zip(session)
                    .map(|((p, o), s)| (p, o, s))
                else {
                    Self::send(&ctx.outbound, ClientMsg::OverlayPathTrialAbort { trial_id }).await;
                    return;
                };
                let incumbent_is_relay = !original.is_direct;
                let superseded_ids: Vec<ObjectId> = self
                    .trials
                    .iter()
                    .filter(|(_, t)| t.peer_id == peer_node_id)
                    .map(|(id, _)| *id)
                    .collect();
                let peer_slot_free = if superseded_ids.is_empty() {
                    true
                } else {
                    incumbent_is_relay
                        && superseded_ids.iter().all(|id| {
                            self.trials.get(id).is_some_and(|t| {
                                t.phase == Phase::Finalized
                                    && t.return_started.is_none()
                                    && Self::current(t, peers, installed)
                            })
                        })
                };
                let allowed = local_enabled
                    && ctx.org_primary
                    && supported
                    && self.trials.len().saturating_sub(superseded_ids.len()) < MAX_TRIALS
                    && peer_slot_free;
                let path_nodes = path.relay_node_ids();
                if !allowed
                    || (path_nodes.len() == 1 && requester_at_exit)
                    || (relay_node_id != path_nodes[0]
                        && relay_node_id != path_nodes[path_nodes.len() - 1])
                    || super::super::decode_public(&peer_wg_public_key) != Some(peer.public_key)
                    || original.pubkey != peer.public_key
                    || original.overlay_ip != peer.overlay_ip
                {
                    Self::send(&ctx.outbound, ClientMsg::OverlayPathTrialAbort { trial_id }).await;
                    return;
                }
                let now = Instant::now();
                let pending = self
                    .pending_request
                    .as_ref()
                    .filter(|r| r.request_id == request_id && r.peer_id == peer_node_id);
                if pending.is_some_and(|r| {
                    r.candidate.path != path
                        || r.candidate.requester_at_exit != requester_at_exit
                        || r.candidate.requester_relay_node_id() != relay_node_id
                }) {
                    Self::send(&ctx.outbound, ClientMsg::OverlayPathTrialAbort { trial_id }).await;
                    return;
                }
                let requested = pending
                    .filter(|r| {
                        now.saturating_duration_since(r.at) < PREPARE_TIMEOUT
                            && peers.get(&peer_node_id).is_some_and(|p| {
                                (p.wg_public_key.clone(), p.overlay_ip.clone()) == r.identity
                            })
                    })
                    .cloned();
                if requested.is_some() {
                    self.pending_request = None;
                }
                for old_id in superseded_ids {
                    if let Some(mut old_t) = self.trials.remove(&old_id) {
                        if let Some(conn) = old_t.conn.take() {
                            let promoted = PromotedCarrier {
                                conn,
                                pubkey: old_t.peer.public_key,
                                overlay_ip: old_t.peer.overlay_ip,
                                since: old_t.committed_since.unwrap_or(old_t.original.since),
                            };
                            if let Some(prev) = self.promoted_conns.insert(peer_node_id, promoted) {
                                prev.conn.close();
                            }
                        }
                        let _ = wg.promote_finalized_path_trial(old_id).await;
                        self.retired(old_id);
                    }
                }
                let mut measurements = Measurements {
                    seq: rand::random::<u64>() / 2,
                    ..Default::default()
                };
                measurements.seed_rtt_ms(original.last_rtt_ms);
                self.trials.insert(
                    trial_id,
                    Trial {
                        peer_id: peer_node_id,
                        peer,
                        original,
                        started: now,
                        phase: Phase::Binding,
                        conn: None,
                        measurements,
                        committed_since: None,
                        promoted_at: None,
                        promotion_reason: None,
                        last_control: now,
                        return_id: None,
                        return_retired: Vec::new(),
                        return_started: None,
                        next_return: now + MIN_RESIDENCE,
                        direct_refreshed: None,
                        incumbent_is_relay,
                        direct_shadow_retired: incumbent_is_relay,
                        requested,
                    },
                );
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    use crate::overlay::orgrelay::client::{BindError, bind_any};
                    let conn = match bind_any(
                        &session.endpoints,
                        session.vni,
                        session.generation,
                        &session.secret,
                        crate::overlay::orgrelay::member::per_endpoint_budget(
                            session.bind_budget,
                            session.endpoints.len(),
                        ),
                    )
                    .await
                    {
                        Ok((sock, relay, _)) => Some(Arc::new(
                            OrgRelayConn::new(
                                Arc::new(sock),
                                relay,
                                session.vni,
                                "path-trial".into(),
                            )
                            .with_rebind(session.generation, session.secret.clone()),
                        )),
                        Err((error, _)) => {
                            // Log typed metadata only, never error/credential context.
                            let (failure_class, io_error) = match &error {
                                BindError::Timeout => ("timeout", None),
                                BindError::Unreachable(error) => ("unreachable", Some(error)),
                                BindError::NoEndpoint => ("no_endpoint", None),
                                BindError::Io(error) => ("io", Some(error)),
                            };
                            tracing::warn!(
                                %trial_id,
                                stage = "bind_any",
                                failure_class,
                                io_kind = ?io_error.map(std::io::Error::kind),
                                os_code = ?io_error.and_then(std::io::Error::raw_os_error),
                                "path-trial candidate bind failed"
                            );
                            None
                        }
                    };
                    if let Err(e) = tx.send(Bound { id: trial_id, conn }).await
                        && let Some(c) = e.0.conn
                    {
                        c.close();
                    }
                });
            }
            ServerMsg::OverlayPathTrialCommit { trial_id } => {
                let Some(t) = self.trials.get_mut(&trial_id) else {
                    return;
                };
                if !local_enabled || !ctx.org_primary || !supported {
                    return;
                }
                if !Self::current(t, peers, installed) {
                    self.cancel(trial_id, ctx, wg, peers, installed, true).await;
                    return;
                }
                if matches!(
                    t.phase,
                    Phase::ReturnPreparing | Phase::ReturnReady | Phase::Returned
                ) {
                    return;
                }
                if matches!(t.phase, Phase::Committed | Phase::Finalized) {
                    Self::send(
                        &ctx.outbound,
                        ClientMsg::OverlayPathTrialCommitted { trial_id },
                    )
                    .await;
                    return;
                }
                let now = Instant::now();
                let passive = ctx
                    .shadow(|s| s.rx_loss.direct_loss_suspect_at(&t.peer_id, now))
                    .flatten();
                let reason = t.measurements.promotion_reason(now, passive, t.started);
                if t.phase != Phase::Ready
                    || !Self::current(t, peers, installed)
                    || reason.is_none()
                    || !wg.commit_path_trial(trial_id)
                {
                    self.cancel(trial_id, ctx, wg, peers, installed, true).await;
                    return;
                }
                installed.insert(
                    t.peer_id,
                    Installed {
                        hs_done: true,
                        initiated: true,
                        relay_kind: Some(RelayKind::Org),
                        carrier_local: t.conn.as_ref().and_then(|c| c.local_addr().ok()),
                        carrier_dst: t.conn.as_ref().map(|c| c.synth_peer()),
                        ..Installed::base(
                            t.peer.public_key,
                            t.peer.overlay_ip,
                            DirectTier::Relay,
                            now,
                        )
                    },
                );
                let (d, r) = t.measurements.medians();
                let committed_peer = t.peer_id;
                let final_reason = t.promotion_reason.or(reason);
                t.promotion_reason = final_reason;
                t.committed_since = Some(now);
                t.promoted_at = Some(now);
                t.next_return = now + MIN_RESIDENCE;
                t.phase = Phase::Committed;
                t.measurements.reset_for_post_commit();
                info!(trial = %trial_id, peer = %committed_peer, reason = ?final_reason, direct_ms = ?d, relay_ms = ?r,
                    "overlay path-trial: committed — the pair rides the org relay, direct kept warm to return to");
                t.last_control = now;
                self.clear_peer_backoff(committed_peer);
                ctx.path_trial_managed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(committed_peer);
                Self::send(
                    &ctx.outbound,
                    ClientMsg::OverlayPathTrialCommitted { trial_id },
                )
                .await;
            }
            ServerMsg::OverlayPathTrialFinalize { trial_id } => {
                let mut finalized_peer = None;
                let retire_shadow = if let Some(t) = self.trials.get_mut(&trial_id)
                    && t.phase == Phase::Committed
                    && Self::current(t, peers, installed)
                    && wg.finalize_path_trial(trial_id)
                {
                    t.phase = Phase::Finalized;
                    finalized_peer = Some(t.peer_id);
                    if Self::peer_is_backbone_only(t.peer_id, peers) || t.direct_shadow_retired {
                        t.direct_shadow_retired = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if retire_shadow {
                    wg.retire_path_trial_direct_shadow(trial_id).await;
                }
                if let Some(peer_id) = finalized_peer
                    && let Some(prev) = self.promoted_conns.remove(&peer_id)
                {
                    prev.conn.close();
                }
            }
            ServerMsg::OverlayPathTrialReturnPrepare {
                trial_id,
                return_id,
            } => {
                if !local_enabled || !ctx.org_primary || !supported {
                    return;
                }
                let Some(t) = self.trials.get_mut(&trial_id) else {
                    return;
                };
                if Self::peer_is_backbone_only(t.peer_id, peers) || t.direct_shadow_retired {
                    t.direct_shadow_retired = true;
                    wg.retire_path_trial_direct_shadow(trial_id).await;
                    Self::send(
                        &ctx.outbound,
                        ClientMsg::OverlayPathTrialReturnAbort {
                            trial_id,
                            return_id,
                        },
                    )
                    .await;
                    return;
                }
                if !Self::current(t, peers, installed) || t.return_retired.contains(&return_id) {
                    return;
                }
                if let Some(current) = t.return_id {
                    if current != return_id {
                        // A local request is only a proposal. The server's
                        // authenticated Prepare chooses the winning attempt
                        // when both members request simultaneously. Once we
                        // prepared/returned, never accept another attempt id.
                        if t.phase != Phase::Finalized {
                            return;
                        }
                        t.return_retired.push(current);
                        if t.return_retired.len() > 64 {
                            t.return_retired.remove(0);
                        }
                        t.return_id = Some(return_id);
                        t.return_started = Some(Instant::now());
                    }
                } else if !matches!(t.phase, Phase::Finalized | Phase::Committed) {
                    return;
                }
                if t.phase == Phase::Committed {
                    if !wg.finalize_path_trial(trial_id) {
                        return;
                    }
                    t.phase = Phase::Finalized;
                }
                if t.return_id.is_none() {
                    t.return_id = Some(return_id);
                    t.return_started = Some(Instant::now());
                }
                if t.phase == Phase::Returned {
                    Self::send(
                        &ctx.outbound,
                        ClientMsg::OverlayPathTrialReturned {
                            trial_id,
                            return_id,
                        },
                    )
                    .await;
                } else {
                    t.phase = Phase::ReturnPreparing;
                }
            }
            ServerMsg::OverlayPathTrialReturnCommit {
                trial_id,
                return_id,
            } => {
                if !local_enabled || !ctx.org_primary || !supported {
                    return;
                }
                let Some(t) = self.trials.get_mut(&trial_id) else {
                    return;
                };
                if Self::peer_is_backbone_only(t.peer_id, peers) || t.direct_shadow_retired {
                    t.direct_shadow_retired = true;
                    wg.retire_path_trial_direct_shadow(trial_id).await;
                    Self::send(
                        &ctx.outbound,
                        ClientMsg::OverlayPathTrialReturnAbort {
                            trial_id,
                            return_id,
                        },
                    )
                    .await;
                    return;
                }
                if t.return_id != Some(return_id) || !Self::current(t, peers, installed) {
                    return;
                }
                if t.phase != Phase::Returned {
                    let now = Instant::now();
                    if t.phase != Phase::ReturnReady
                        || !t.return_allowed(ctx, now)
                        || !wg.path_trial_direct_ready(trial_id)
                        || !wg.commit_path_trial_return(trial_id)
                    {
                        Self::send(
                            &ctx.outbound,
                            ClientMsg::OverlayPathTrialReturnAbort {
                                trial_id,
                                return_id,
                            },
                        )
                        .await;
                        return;
                    }
                    let now = Instant::now();
                    let mut direct = t.original.clone();
                    direct.since = now;
                    installed.insert(t.peer_id, direct);
                    t.committed_since = Some(now);
                    t.phase = Phase::Returned;
                    let (d, r) = t.measurements.medians();
                    info!(trial = %trial_id, peer = %t.peer_id, direct_ms = ?d, relay_ms = ?r,
                        "overlay path-trial: returned to direct — it is no slower than the relay again");
                }
                t.last_control = Instant::now();
                Self::send(
                    &ctx.outbound,
                    ClientMsg::OverlayPathTrialReturned {
                        trial_id,
                        return_id,
                    },
                )
                .await;
            }
            ServerMsg::OverlayPathTrialReturnFinalize {
                trial_id,
                return_id,
            } => {
                let ok = self.trials.get(&trial_id).is_some_and(|t| {
                    t.return_id == Some(return_id)
                        && t.phase == Phase::Returned
                        && !t.direct_shadow_retired
                        && !Self::peer_is_backbone_only(t.peer_id, peers)
                        && Self::current(t, peers, installed)
                });
                if ok && wg.finalize_path_trial_return(trial_id) {
                    let t = self.trials.remove(&trial_id).unwrap();
                    if let Some(c) = t.conn {
                        c.close();
                    }
                    ctx.path_trial_managed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&t.peer_id);
                    self.retired(trial_id);
                }
            }
            ServerMsg::OverlayPathTrialReturnAbort {
                trial_id,
                return_id,
            } => {
                let Some(t) = self.trials.get_mut(&trial_id) else {
                    return;
                };
                if Self::peer_is_backbone_only(t.peer_id, peers) || t.direct_shadow_retired {
                    if t.phase == Phase::Returned {
                        if wg.abort_path_trial_return(trial_id) {
                            let now = Instant::now();
                            installed.insert(
                                t.peer_id,
                                Installed {
                                    hs_done: true,
                                    initiated: true,
                                    relay_kind: Some(RelayKind::Org),
                                    carrier_local: t
                                        .conn
                                        .as_ref()
                                        .and_then(|c| c.local_addr().ok()),
                                    carrier_dst: t.conn.as_ref().map(|c| c.synth_peer()),
                                    ..Installed::base(
                                        t.peer.public_key,
                                        t.peer.overlay_ip,
                                        DirectTier::Relay,
                                        now,
                                    )
                                },
                            );
                            t.committed_since = Some(now);
                        } else {
                            self.cancel(trial_id, ctx, wg, peers, installed, false)
                                .await;
                            return;
                        }
                    }
                    t.direct_shadow_retired = true;
                    wg.retire_path_trial_direct_shadow(trial_id).await;
                    t.return_retired.push(return_id);
                    if t.return_retired.len() > 64 {
                        t.return_retired.remove(0);
                    }
                    t.return_id = None;
                    t.return_started = None;
                    if matches!(
                        t.phase,
                        Phase::ReturnPreparing | Phase::ReturnReady | Phase::Returned
                    ) {
                        t.phase = Phase::Finalized;
                    }
                    return;
                }
                if t.return_id != Some(return_id) || !Self::current(t, peers, installed) {
                    return;
                }
                if t.phase == Phase::Returned {
                    if !wg.abort_path_trial_return(trial_id) {
                        return;
                    }
                    let now = Instant::now();
                    installed.insert(
                        t.peer_id,
                        Installed {
                            hs_done: true,
                            initiated: true,
                            relay_kind: Some(RelayKind::Org),
                            carrier_local: t.conn.as_ref().and_then(|c| c.local_addr().ok()),
                            carrier_dst: t.conn.as_ref().map(|c| c.synth_peer()),
                            ..Installed::base(
                                t.peer.public_key,
                                t.peer.overlay_ip,
                                DirectTier::Relay,
                                now,
                            )
                        },
                    );
                    t.committed_since = Some(now);
                }
                t.return_retired.push(return_id);
                if t.return_retired.len() > 64 {
                    t.return_retired.remove(0);
                }
                t.return_id = None;
                t.return_started = None;
                t.phase = Phase::Finalized;
                t.next_return = t.next_return.max(Instant::now() + Duration::from_secs(30));
            }
            ServerMsg::OverlayPathTrialAbort { trial_id } => {
                self.cancel(trial_id, ctx, wg, peers, installed, false)
                    .await
            }
            _ => {}
        }
    }
    pub(super) async fn tick(
        &mut self,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
        discovery: &mut super::super::orgrelay::discovery::Discovery,
        supported: bool,
    ) {
        self.tick_enabled(ctx, wg, peers, installed, discovery, supported, enabled())
            .await;
    }
    #[allow(clippy::too_many_arguments)] // Runtime owners and explicit gate are independently borrowed.
    async fn tick_enabled(
        &mut self,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
        discovery: &mut super::super::orgrelay::discovery::Discovery,
        supported: bool,
        local_enabled: bool,
    ) {
        let before = self.observation_phases();
        let event = crate::localapi::PathTrialEvent::Tick;
        self.tick_enabled_inner(
            ctx,
            wg,
            peers,
            installed,
            discovery,
            supported,
            local_enabled,
        )
        .await;
        if local_enabled && supported && ctx.org_primary {
            let after = self.observation_phases();
            self.observation.record(before, after, event);
        } else {
            self.observation.reset(if !local_enabled {
                crate::localapi::PathTrialResetReason::TickLocalDisabled
            } else if !supported {
                crate::localapi::PathTrialResetReason::TickServerUnsupported
            } else {
                crate::localapi::PathTrialResetReason::TickNonPrimary
            });
        }
    }
    #[allow(clippy::too_many_arguments)] // Same runtime-owner seam as tick_enabled.
    async fn tick_enabled_inner(
        &mut self,
        ctx: &OverlayRuntime,
        wg: &mut WgDevice,
        peers: &HashMap<ObjectId, NetmapPeer>,
        installed: &mut HashMap<ObjectId, Installed>,
        discovery: &mut super::super::orgrelay::discovery::Discovery,
        supported: bool,
        local_enabled: bool,
    ) {
        let now = Instant::now();
        wg.reap_path_trial_drains(now);
        let mut released_promoted = Vec::new();
        self.promoted_conns.retain(|peer_id, pc| {
            let keep = Self::promoted_current(*peer_id, pc, peers, installed);
            if !keep {
                pc.conn.close();
                released_promoted.push(*peer_id);
            }
            keep
        });
        if !released_promoted.is_empty() {
            let mut managed = ctx
                .path_trial_managed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for peer_id in released_promoted {
                if !self
                    .trials
                    .values()
                    .any(|t| t.peer_id == peer_id && t.committed_since.is_some())
                {
                    managed.remove(&peer_id);
                }
            }
        }
        for failed in self.failed_requests.drain(..) {
            discovery.note_failure(
                peers,
                failed.peer_id,
                &failed.identity,
                &failed.candidate,
                now,
            );
        }
        if let Some(pending) = self.pending_request.as_ref()
            && now.saturating_duration_since(pending.at) >= PREPARE_TIMEOUT
        {
            let expired = self.pending_request.take().unwrap();
            self.record_trial_failure(expired.peer_id, expired.had_loss_suspect, now);
        }
        self.reconcile_healthy_backoffs(ctx, now);
        while let Ok(done) = self.rx.try_recv() {
            let valid = self.trials.get(&done.id).is_some_and(|t| {
                local_enabled
                    && ctx.org_primary
                    && supported
                    && t.phase == Phase::Binding
                    && Self::current(t, peers, installed)
            });
            if valid {
                if let Some(conn) = done.conn {
                    let t = self.trials.get_mut(&done.id).unwrap();
                    if wg.start_path_trial(
                        done.id,
                        t.peer.public_key,
                        t.peer.overlay_ip,
                        Carrier::relay(conn.clone(), conn.synth_peer()),
                    ) {
                        t.conn = Some(conn);
                        t.phase = Phase::Measuring;
                    } else {
                        conn.close();
                        self.cancel(done.id, ctx, wg, peers, installed, supported)
                            .await;
                    }
                } else {
                    self.cancel(done.id, ctx, wg, peers, installed, supported)
                        .await;
                }
            } else {
                if let Some(c) = done.conn {
                    c.close();
                }
            }
        }
        let ids: Vec<_> = self.trials.keys().copied().collect();
        let mut due_trial_ids = Vec::with_capacity(ids.len());
        for id in ids {
            // Membership/key/IP/generation reconciliation is unconditional.
            // Reconnect/legacy fallback may preserve a CURRENT carrier, never
            // stale ownership that could fence a newly installed identity.
            if !Self::current(&self.trials[&id], peers, installed) {
                self.cancel(
                    id,
                    ctx,
                    wg,
                    peers,
                    installed,
                    supported && local_enabled && ctx.org_primary,
                )
                .await;
                continue;
            }
            if !supported || !local_enabled || !ctx.org_primary {
                if matches!(
                    self.trials[&id].phase,
                    Phase::Binding | Phase::Measuring | Phase::Ready
                ) {
                    self.cancel(id, ctx, wg, peers, installed, false).await;
                }
                continue;
            }
            let stale = {
                let t = &self.trials[&id];
                !Self::current(t, peers, installed)
                    || (matches!(t.phase, Phase::Binding | Phase::Measuring | Phase::Ready)
                        && now.duration_since(t.started) >= PREPARE_TIMEOUT)
            };
            if stale {
                self.cancel(id, ctx, wg, peers, installed, true).await;
                continue;
            }
            let direct_forbidden = Self::peer_is_backbone_only(self.trials[&id].peer_id, peers)
                || self.trials[&id].direct_shadow_retired;
            if direct_forbidden {
                self.trials.get_mut(&id).unwrap().direct_shadow_retired = true;
                wg.retire_path_trial_direct_shadow(id).await;
            }
            let t = self.trials.get_mut(&id).unwrap();
            // A dead retained Tunn cannot be resurrected by stateless echo.
            // Repair only the non-active shadow and only before a Ready vote;
            // Returned/Committed decisions must keep both receivers unchanged.
            if !direct_forbidden
                && matches!(t.phase, Phase::Finalized | Phase::ReturnPreparing)
                && !wg.path_trial_direct_ready(id)
                && t.direct_refreshed.is_none_or(|at| {
                    now.saturating_duration_since(at) >= t.original.tier.handshake_deadline()
                })
            {
                t.direct_refreshed = Some(now);
                if wg.rebuild_path_trial_direct(id).await {
                    // Old endpoint/nonce/timing samples may not authorize this
                    // independent crypto session. Require nine actual new rounds.
                    t.measurements = Measurements {
                        seq: rand::random::<u64>() / 2,
                        ..Default::default()
                    };
                    t.original.carrier_dst = wg.path_trial_direct_endpoint(id);
                    t.original.public_direct_dst =
                        matches!(t.original.tier, DirectTier::Public | DirectTier::Srflx)
                            .then_some(t.original.carrier_dst)
                            .flatten();
                }
            }
            for p in wg.drain_path_trial_disco(id) {
                t.measurements
                    .pong(ProbePath::Relay, &t.peer.public_key, &p);
            }
            let collect_return_window = !direct_forbidden
                && matches!(
                    t.phase,
                    Phase::Finalized | Phase::ReturnPreparing | Phase::ReturnReady
                )
                && now >= t.next_return;
            t.measurements
                .finish_with_return(now, collect_return_window);
            if t.phase == Phase::Committed {
                if now.duration_since(t.last_control) >= Duration::from_secs(5) {
                    t.last_control = now;
                    Self::send(
                        &ctx.outbound,
                        ClientMsg::OverlayPathTrialCommitted { trial_id: id },
                    )
                    .await;
                }
                continue;
            }
            if t.phase == Phase::Binding {
                continue;
            }
            if matches!(t.phase, Phase::Measuring | Phase::Ready) {
                let passive = ctx
                    .shadow(|s| s.rx_loss.direct_loss_suspect_at(&t.peer_id, now))
                    .flatten();
                let reason = t.measurements.promotion_reason(now, passive, t.started);
                if let Some(reason) = reason
                    && wg.path_trial_handshake_done(id)
                {
                    if t.phase != Phase::Ready
                        && Self::send(
                            &ctx.outbound,
                            ClientMsg::OverlayPathTrialReady { trial_id: id },
                        )
                        .await
                    {
                        t.phase = Phase::Ready;
                        t.promotion_reason = Some(reason);
                        let (d, r) = t.measurements.medians();
                        info!(trial = %id, peer = %t.peer_id, ?reason, direct_ms = ?d, relay_ms = ?r,
                            "overlay path-trial: candidate relay qualified — ready to commit");
                    }
                } else if t.phase == Phase::Ready {
                    self.cancel(id, ctx, wg, peers, installed, true).await;
                    continue;
                }
            } else if !direct_forbidden
                && t.phase == Phase::Finalized
                && t.return_allowed(ctx, now)
                && wg.path_trial_direct_ready(id)
            {
                let return_id = t.return_id.unwrap_or_default();
                if now.duration_since(t.last_control) < Duration::from_secs(5) {
                    continue;
                }
                if Self::send(
                    &ctx.outbound,
                    ClientMsg::OverlayPathTrialReturnRequest {
                        trial_id: id,
                        return_id,
                    },
                )
                .await
                {
                    t.return_id = Some(return_id);
                    t.return_started = Some(now);
                    t.last_control = now;
                }
            } else if matches!(t.phase, Phase::ReturnPreparing | Phase::ReturnReady) {
                let return_id = t.return_id.unwrap();
                if t.return_allowed(ctx, now) && wg.path_trial_direct_ready(id) {
                    if (t.phase != Phase::ReturnReady
                        || now.duration_since(t.last_control) >= Duration::from_secs(5))
                        && Self::send(
                            &ctx.outbound,
                            ClientMsg::OverlayPathTrialReturnReady {
                                trial_id: id,
                                return_id,
                            },
                        )
                        .await
                    {
                        t.phase = Phase::ReturnReady;
                        t.last_control = now;
                    }
                } else if t.phase == Phase::ReturnReady
                    || t.return_started
                        .is_some_and(|at| now.duration_since(at) >= PREPARE_TIMEOUT)
                {
                    Self::send(
                        &ctx.outbound,
                        ClientMsg::OverlayPathTrialReturnAbort {
                            trial_id: id,
                            return_id,
                        },
                    )
                    .await;
                    // Do not discard the id until the server acknowledges Abort;
                    // a Commit decision may already be in flight.
                    t.last_control = now;
                }
            } else if t.phase == Phase::Returned
                && now.duration_since(t.last_control) >= Duration::from_secs(5)
            {
                t.last_control = now;
                Self::send(
                    &ctx.outbound,
                    ClientMsg::OverlayPathTrialReturned {
                        trial_id: id,
                        return_id: t.return_id.unwrap(),
                    },
                )
                .await;
            }
            let t = self.trials.get_mut(&id).unwrap();
            let measure_allowed = !direct_forbidden
                || (t.incumbent_is_relay && matches!(t.phase, Phase::Measuring | Phase::Ready));
            if measure_allowed {
                let fast_loss = t.uses_fast_loss_probing(ctx, now);
                // Dispatch at most ONE due probe pair per trial per tick with
                // zero inline catch-up sleeps so the overlay runtime select loop
                // never stalls even after a delayed tick.
                let round_gap = t.measurements.round_gap();
                let probe_due = if fast_loss {
                    t.measurements.in_flight_count() < MAX_IN_FLIGHT
                        && t.measurements
                            .last_round
                            .is_none_or(|at| now.saturating_duration_since(at) >= LOSS_PROBE_GAP)
                } else {
                    t.measurements.in_flight.is_empty()
                        && t.measurements
                            .last_round
                            .is_none_or(|at| now.saturating_duration_since(at) >= round_gap)
                };
                if probe_due {
                    due_trial_ids.push(id);
                }
            }
        }
        if !due_trial_ids.is_empty() {
            let send_at = Instant::now();
            let mut due_probes = Vec::with_capacity(due_trial_ids.len());
            for id in due_trial_ids {
                if let Some(t) = self.trials.get_mut(&id) {
                    let (d, df) =
                        t.measurements
                            .frame(&ctx.keypair, &t.peer.public_key, send_at);
                    let (r, rf) =
                        t.measurements
                            .frame(&ctx.keypair, &t.peer.public_key, send_at);
                    due_probes.push((id, d, df, r, rf));
                }
            }
            let sends = due_probes.iter().map(|(id, _, df, _, rf)| async {
                tokio::join!(
                    wg.send_path_trial_direct_disco(*id, df),
                    wg.send_path_trial_disco(*id, rf),
                )
            });
            let results = futures::future::join_all(sends).await;
            for ((id, mut d, _, mut r, _), (d_dst, r_dst)) in due_probes.into_iter().zip(results) {
                d.dst = d_dst;
                if d_dst.is_none() {
                    d.result = Some(None);
                }
                r.dst = r_dst;
                if r_dst.is_none() {
                    r.result = Some(None);
                }
                if let Some(t) = self.trials.get_mut(&id) {
                    t.measurements.push_round(d, r);
                    t.measurements.last_round = Some(send_at);
                }
            }
        }
        if !local_enabled
            || !ctx.org_primary
            || !supported
            || now < self.next_request
            || self.trials.len() >= MAX_TRIALS
        {
            return;
        }
        let choice = installed
            .iter()
            .filter(|(id, p)| {
                p.is_direct
                    && !p.stalled
                    && !Self::peer_is_backbone_only(**id, peers)
                    && !self.peer_in_backoff(id, now)
            })
            .filter(|(id, _)| !self.trials.values().any(|t| &t.peer_id == *id))
            .filter_map(|(id, p)| {
                let candidate = discovery.candidate_for(peers, *id, now)?;
                let loss_suspect = ctx
                    .shadow(|s| s.rx_loss.direct_loss_suspect_at(id, now))
                    .flatten()
                    .is_some();
                Some((*id, p, candidate, loss_suspect))
            })
            .min_by_key(|(id, _, _, loss_suspect)| (!*loss_suspect, *id));
        if let Some((peer, _, candidate, had_loss_suspect)) = choice {
            if candidate.path.relay_node_ids().len() > 1
                && !(crate::overlay::orgrelay::backbone::path_enabled() || ctx.backbone_enabled)
            {
                return;
            }
            let Some(np) = peers.get(&peer) else { return };
            let identity = (np.wg_public_key.clone(), np.overlay_ip.clone());
            let Some(serial) = self.serial.checked_add(1) else {
                return;
            };
            self.serial = serial;
            self.next_request = now + Duration::from_secs(60);
            if Self::send(
                &ctx.outbound,
                ClientMsg::OverlayPathTrialRequest {
                    peer_node_id: peer,
                    request_id: serial,
                    path: candidate.path.clone(),
                    requester_at_exit: candidate.requester_at_exit,
                },
            )
            .await
            {
                discovery.note_attempt(peers, peer, &candidate, now);
                info!(%peer, path = ?candidate.path.relay_node_ids(), requester_at_exit = candidate.requester_at_exit, loss_suspect = had_loss_suspect,
                    "overlay path-trial: requested a relay trial for a direct peer");
                self.pending_request = Some(RequestedCandidate {
                    peer_id: peer,
                    request_id: serial,
                    identity,
                    candidate,
                    at: now,
                    had_loss_suspect,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn feed(m: &mut Measurements, at: Instant, d: Option<f64>, c: Option<f64>, now: Instant) {
        let a = |result| Attempt {
            nonce: [0; 8],
            at,
            dst: None,
            result: Some(result),
        };
        m.push_round(a(d), a(c));
        m.finish(now);
    }
    #[test]
    fn path_trial_three_fresh_windows_and_material_threshold() {
        let now = Instant::now();
        let mut m = Measurements::default();
        for i in 0..8 {
            feed(
                &mut m,
                now + Duration::from_millis(i * 500),
                Some(100.0),
                Some(60.0),
                now + Duration::from_millis(i * 500),
            );
            assert!(!m.ready(now + Duration::from_millis(i * 500)));
        }
        feed(
            &mut m,
            now + Duration::from_secs(4),
            Some(100.0),
            Some(60.0),
            now + Duration::from_secs(4),
        );
        assert!(m.ready(now + Duration::from_secs(4)));
        assert!(!m.ready(now + Duration::from_secs(11)));
        feed(
            &mut m,
            now + Duration::from_secs(5),
            Some(100.0),
            Some(90.0),
            now + Duration::from_secs(5),
        );
        feed(
            &mut m,
            now + Duration::from_secs(6),
            Some(100.0),
            Some(90.0),
            now + Duration::from_secs(6),
        );
        assert!(!m.ready(now + Duration::from_secs(6)));
    }
    #[test]
    fn path_trial_failure_timeout_and_delayed_processing_never_improve_score() {
        let now = Instant::now();
        let mut m = Measurements::default();
        for _ in 0..9 {
            feed(&mut m, now, Some(100.0), None, now);
        }
        assert!(!m.ready(now));
        let mut m = Measurements::default();
        for _ in 0..9 {
            feed(
                &mut m,
                now,
                Some(100.0),
                Some(50.0),
                now + Duration::from_secs(20),
            );
        }
        assert!(!m.ready(now + Duration::from_secs(20)));
        let mut m = Measurements::default();
        for _ in 0..9 {
            feed(&mut m, now, None, Some(10.0), now);
        }
        assert!(!m.ready(now));
    }

    #[test]
    fn high_rtt_path_trial_scales_round_timeout_and_allows_clean_relay_promotion() {
        let now = Instant::now();
        let mut m = Measurements::default();
        // Seed 1200 ms RTT: round_timeout scales well past hardcoded 900 ms.
        m.seed_rtt_ms(Some(1_200));
        assert!(
            m.round_timeout() >= Duration::from_millis(2_400),
            "1200 ms RTT round_timeout={:?} must clear 900 ms",
            m.round_timeout()
        );
        assert!(
            m.round_gap() >= Duration::from_millis(600),
            "1200 ms RTT round_gap={:?}",
            m.round_gap()
        );

        // 64 paired probes on a 1000 ms direct link with 20% packet loss vs a
        // clean 1150 ms relay (+150 ms > old 50 ms flat cap, well inside 35%):
        // loss_ready MUST promote the clean relay!
        for i in 0..MIN_LOSS_PROBES {
            let at = now + Duration::from_millis((i as u64) * 50);
            let direct = (i % 5 != 0).then_some(1_000.0);
            let relay = Some(1_150.0);
            feed(&mut m, at, direct, relay, at);
        }
        let end = now + Duration::from_millis((MIN_LOSS_PROBES as u64) * 50);
        assert!(
            m.loss_ready(end, None, now),
            "clean 1150 ms relay must beat 20%-loss 1000 ms direct link"
        );
    }
}

#[cfg(test)]
mod return_tests {
    use super::*;
    fn feed(m: &mut Measurements, now: Instant, d: Option<f64>, r: Option<f64>) {
        let a = |result| Attempt {
            nonce: [1; 8],
            at: now,
            dst: None,
            result: Some(result),
        };
        m.push_round(a(d), a(r));
        m.finish(now);
    }
    #[test]
    fn path_trial_return_prefers_healthy_p2p_with_loss_and_hysteresis() {
        let now = Instant::now();
        let mut m = Measurements::default();
        for _ in 0..8 {
            feed(&mut m, now, Some(55.0), Some(50.0));
            assert!(!m.return_ready(now));
        }
        feed(&mut m, now, Some(55.0), Some(50.0));
        assert!(m.return_ready(now));
        assert!(!m.ready(now));
        assert!(!m.return_ready(now + Duration::from_secs(11)));
        let mut m = Measurements::default();
        for _ in 0..9 {
            feed(&mut m, now, None, Some(50.0));
        }
        assert!(!m.return_ready(now));
        let mut m = Measurements::default();
        for _ in 0..9 {
            feed(&mut m, now, Some(60.0), None);
        }
        assert!(m.return_ready(now));
    }
}

#[cfg(test)]
mod ownership_regression {
    use super::*;
    // The actual tick state machine runs under explicit local capability values,
    // avoiding global env mutation and permitting both cases in parallel tests.
    async fn stale_identity_is_retired(supported: bool, local_enabled: bool) {
        for change in 0..3 {
            let own = WgKeypair::generate();
            let key = WgKeypair::generate();
            let replacement = WgKeypair::generate();
            let id = ObjectId::new();
            let trial = ObjectId::new();
            let np:NetmapPeer=serde_json::from_value(serde_json::json!({"node_id":id.to_hex(),"overlay_ip":"100.64.0.2","wg_public_key":key.public_base64(),"reachable":true})).unwrap();
            let peer = peer_config_from_netmap(&np).unwrap();
            let original = Installed::base(
                peer.public_key,
                peer.overlay_ip,
                DirectTier::Public,
                Instant::now(),
            );
            let (out, mut rx) = mpsc::channel(16);
            let ctx = OverlayRuntime::new_relay(
                own.clone(),
                out,
                Box::new(|_, _, _| Err(std::io::Error::other("TUN must never open in this test"))),
                1280,
            )
            .with_org_primary(true);
            ctx.path_trial_managed.lock().unwrap().insert(id);
            let mut engine = Engine::new();
            let now = Instant::now();
            engine.trials.insert(
                trial,
                Trial {
                    peer_id: id,
                    peer,
                    original: original.clone(),
                    started: now,
                    phase: Phase::Finalized,
                    conn: None,
                    measurements: Measurements::default(),
                    committed_since: Some(original.since),
                    promoted_at: Some(original.since),
                    promotion_reason: None,
                    last_control: now,
                    return_id: None,
                    return_retired: Vec::new(),
                    return_started: None,
                    next_return: now,
                    direct_refreshed: None,
                    incumbent_is_relay: false,
                    direct_shadow_retired: false,
                    requested: None,
                },
            );
            let mut peers = HashMap::new();
            let mut installed = HashMap::new();
            if change != 0 {
                let mut changed = np.clone();
                if change == 1 {
                    changed.wg_public_key = replacement.public_base64();
                } else {
                    changed.overlay_ip = "100.64.0.3".into();
                }
                let cfg = peer_config_from_netmap(&changed).unwrap();
                peers.insert(id, changed);
                installed.insert(
                    id,
                    Installed::base(
                        cfg.public_key,
                        cfg.overlay_ip,
                        DirectTier::Public,
                        Instant::now(),
                    ),
                );
            }
            let expected = installed
                .get(&id)
                .map(|p| (p.pubkey, p.overlay_ip, p.since));
            let (mut wg, _) = WgDevice::new(own.secret.clone());
            engine
                .tick_enabled(
                    &ctx,
                    &mut wg,
                    &peers,
                    &mut installed,
                    &mut super::super::super::orgrelay::discovery::Discovery::default(),
                    supported,
                    local_enabled,
                )
                .await;
            assert!(engine.trials.is_empty());
            assert!(!ctx.path_trial_managed.lock().unwrap().contains(&id));
            assert_eq!(wg.peer_count(), 0);
            assert_eq!(
                installed
                    .get(&id)
                    .map(|p| (p.pubkey, p.overlay_ip, p.since)),
                expected,
                "stale trial must not remove a newer same-id installation"
            );
            assert!(
                rx.try_recv().is_err(),
                "legacy/default-off reconciliation emits no new protocol"
            );
        }
    }
    #[tokio::test]
    async fn path_trial_legacy_server_still_reconciles_removed_rekeyed_and_reip_peer() {
        stale_identity_is_retired(false, true).await;
    }
    #[tokio::test]
    async fn path_trial_default_off_still_reconciles_removed_rekeyed_and_reip_peer() {
        stale_identity_is_retired(true, false).await;
    }
}

#[cfg(test)]
mod simultaneous_return_regression {
    use super::*;
    #[tokio::test]
    async fn path_trial_simultaneous_return_requests_follow_one_server_prepare_and_reject_old_ids()
    {
        let winner = ObjectId::new();
        let loser = ObjectId::new();
        // Both clients have independently queued different proposals. Replay
        // the SAME real server Prepare through each actual control handler.
        for proposed in [winner, loser] {
            let own = WgKeypair::generate();
            let key = WgKeypair::generate();
            let id = ObjectId::new();
            let trial = ObjectId::new();
            let now = Instant::now();
            let np:NetmapPeer=serde_json::from_value(serde_json::json!({"node_id":id.to_hex(),"overlay_ip":"100.64.0.2","wg_public_key":key.public_base64(),"reachable":true})).unwrap();
            let peer = peer_config_from_netmap(&np).unwrap();
            let original =
                Installed::base(peer.public_key, peer.overlay_ip, DirectTier::Relay, now);
            let (out, mut rx) = mpsc::channel(16);
            let ctx = OverlayRuntime::new_relay(
                own.clone(),
                out,
                Box::new(|_, _, _| Err(std::io::Error::other("TUN must never open"))),
                1280,
            )
            .with_org_primary(true);
            let mut installed = HashMap::from([(id, original.clone())]);
            let peers = HashMap::from([(id, np)]);
            let (mut wg, _) = WgDevice::new(own.secret.clone());
            let mut engine = Engine::new();
            engine.trials.insert(
                trial,
                Trial {
                    peer_id: id,
                    peer,
                    original,
                    started: now,
                    phase: Phase::Finalized,
                    conn: None,
                    measurements: Measurements::default(),
                    committed_since: Some(now),
                    promoted_at: Some(now),
                    promotion_reason: None,
                    last_control: now,
                    return_id: Some(proposed),
                    return_retired: Vec::new(),
                    return_started: Some(now),
                    next_return: now,
                    direct_refreshed: None,
                    incumbent_is_relay: false,
                    direct_shadow_retired: false,
                    requested: None,
                },
            );
            engine
                .control_enabled(
                    ServerMsg::OverlayPathTrialReturnPrepare {
                        trial_id: trial,
                        return_id: winner,
                    },
                    &ctx,
                    &mut wg,
                    &peers,
                    &mut installed,
                    true,
                    true,
                )
                .await;
            assert_eq!(engine.trials[&trial].return_id, Some(winner));
            assert!(engine.trials[&trial].phase == Phase::ReturnPreparing);
            let observed = engine.observation(&peers, &installed, true).unwrap();
            assert_eq!(observed.transitions.len(), 1);
            assert_eq!(
                observed.transitions[0].event,
                crate::localapi::PathTrialEvent::ReturnPrepare
            );
            assert_eq!(observed.active.len(), 1);
            assert_eq!(observed.active[0].return_id, Some(winner.to_hex()));
            assert_eq!(observed.transitions[0].return_id, Some(winner.to_hex()));
            let sequence = observed.transitions[0].sequence;
            let _read_again = engine.observation(&peers, &installed, true).unwrap();
            assert_eq!(
                engine
                    .observation(&peers, &installed, true)
                    .unwrap()
                    .transitions[0]
                    .sequence,
                sequence,
                "read-only projection must not mutate Engine"
            );
            // A different id is forbidden after Prepare, including a delayed
            // proposal, its Commit, and its Abort. No sender may be changed.
            for msg in [
                ServerMsg::OverlayPathTrialReturnPrepare {
                    trial_id: trial,
                    return_id: loser,
                },
                ServerMsg::OverlayPathTrialReturnCommit {
                    trial_id: trial,
                    return_id: loser,
                },
                ServerMsg::OverlayPathTrialReturnAbort {
                    trial_id: trial,
                    return_id: loser,
                },
            ] {
                engine
                    .control_enabled(msg, &ctx, &mut wg, &peers, &mut installed, true, true)
                    .await;
                assert_eq!(engine.trials[&trial].return_id, Some(winner));
                assert!(engine.trials[&trial].phase == Phase::ReturnPreparing);
                assert_eq!(
                    engine
                        .observation(&peers, &installed, true)
                        .unwrap()
                        .transitions
                        .len(),
                    1,
                    "rejected/late return controls cannot forge accepted transitions"
                );
            }
            assert_eq!(wg.peer_count(), 0);
            assert!(rx.try_recv().is_err());
        }
    }
}

#[cfg(test)]
mod failure_feedback_regression {
    use super::*;
    #[tokio::test]
    async fn path_trial_actual_cancel_tick_feedback_cools_only_correlated_local_candidate() {
        let own = WgKeypair::generate();
        let key = WgKeypair::generate();
        let peer_id = ObjectId::new();
        let trial = ObjectId::new();
        let now = Instant::now();
        let np:NetmapPeer=serde_json::from_value(serde_json::json!({"node_id":peer_id.to_hex(),"overlay_ip":"100.64.0.2","wg_public_key":key.public_base64(),"reachable":true,"supports_org_relay":true})).unwrap();
        let peers = HashMap::from([(peer_id, np.clone())]);
        let peer = peer_config_from_netmap(&np).unwrap();
        let original = Installed::base(peer.public_key, peer.overlay_ip, DirectTier::Public, now);
        let (out, mut rx) = mpsc::channel(16);
        let ctx = OverlayRuntime::new_relay(
            own.clone(),
            out,
            Box::new(|_, _, _| Err(std::io::Error::other("TUN must never open"))),
            1280,
        )
        .with_org_primary(true);
        let mut discovery = super::super::super::orgrelay::discovery::Discovery::default();
        discovery
            .request(true, true, &peers, &ctx.outbound, now)
            .await;
        let ClientMsg::OverlayOrgRelayDiscover { request_id, .. } = rx.recv().await.unwrap() else {
            panic!("actual discovery")
        };
        let first = OrgRelayCandidateWire {
            path: meshharbor_remote_control::signaling::RelayPathWire::new(vec![
                ObjectId::new(),
                ObjectId::new(),
            ])
            .unwrap(),
            requester_at_exit: false,
            endpoints: vec!["8.8.8.8:3478".into()],
        };
        let second = OrgRelayCandidateWire {
            path: meshharbor_remote_control::signaling::RelayPathWire::new(vec![ObjectId::new()])
                .unwrap(),
            requester_at_exit: false,
            endpoints: vec!["1.1.1.1:3478".into()],
        };
        assert_eq!(
            discovery.receive(
                &peers,
                peer_id,
                request_id,
                vec![first.clone(), second.clone()],
                30,
                now
            ),
            2
        );
        discovery.note_attempt(&peers, peer_id, &first, now);
        let mut engine = Engine::new();
        let mut installed = HashMap::from([(peer_id, original.clone())]);
        let (mut wg, _) = WgDevice::new(own.secret.clone());
        engine.trials.insert(
            trial,
            Trial {
                peer_id,
                peer: peer.clone(),
                original: original.clone(),
                started: now,
                phase: Phase::Measuring,
                conn: None,
                measurements: Measurements::default(),
                committed_since: None,
                promoted_at: None,
                promotion_reason: None,
                last_control: now,
                return_id: None,
                return_retired: Vec::new(),
                return_started: None,
                next_return: now,
                direct_refreshed: None,
                incumbent_is_relay: false,
                direct_shadow_retired: false,
                requested: Some(RequestedCandidate {
                    peer_id,
                    request_id: 71,
                    identity: (np.wg_public_key.clone(), np.overlay_ip.clone()),
                    candidate: first.clone(),
                    at: now,
                    had_loss_suspect: false,
                }),
            },
        );
        engine
            .cancel(trial, &ctx, &mut wg, &peers, &mut installed, false)
            .await;
        assert_eq!(engine.failed_requests.len(), 1);
        engine
            .tick_enabled(
                &ctx,
                &mut wg,
                &peers,
                &mut installed,
                &mut discovery,
                false,
                false,
            )
            .await;
        assert!(engine.failed_requests.is_empty());
        assert_eq!(
            discovery
                .candidate_for(&peers, peer_id, now)
                .unwrap()
                .requester_relay_node_id(),
            second.requester_relay_node_id()
        );
        // Rotate around to prove the first candidate is excluded by actual
        // negative feedback, not merely skipped by the next-after cursor.
        discovery.note_attempt(&peers, peer_id, &second, now);
        assert_eq!(
            discovery
                .candidate_for(&peers, peer_id, now)
                .unwrap()
                .requester_relay_node_id(),
            second.requester_relay_node_id()
        );
        assert_eq!(wg.peer_count(), 0);
        assert!(installed[&peer_id].is_direct);
        assert!(rx.try_recv().is_err());
        // An unsolicited/responding trial does not possess a local correlation
        // and cannot poison a candidate inferred only from its relay node id.
        engine.trials.insert(
            ObjectId::new(),
            Trial {
                peer_id,
                peer,
                original,
                started: now,
                phase: Phase::Measuring,
                conn: None,
                measurements: Measurements::default(),
                committed_since: None,
                promoted_at: None,
                promotion_reason: None,
                last_control: now,
                return_id: None,
                return_retired: Vec::new(),
                return_started: None,
                next_return: now,
                direct_refreshed: None,
                incumbent_is_relay: false,
                direct_shadow_retired: false,
                requested: None,
            },
        );
        let foreign = *engine.trials.keys().next().unwrap();
        engine
            .cancel(foreign, &ctx, &mut wg, &peers, &mut installed, false)
            .await;
        assert!(engine.failed_requests.is_empty());
    }
}

/// Thin test-only owner around the REAL Engine/WgDevice. No score injection,
/// time scaling, alternate protocol, OS TUN, or system-route installation.
#[cfg(feature = "path-trial-test-support")]
#[doc(hidden)]
pub mod test_support {
    use super::*;
    #[derive(Clone, Debug)]
    pub struct Snapshot {
        pub phase: &'static str,
        pub direct_sender: bool,
        pub direct_ready: bool,
        pub managed: bool,
        pub windows: Vec<(Option<f64>, Option<f64>, Instant)>,
    }
    pub struct Harness {
        engine: Engine,
        ctx: OverlayRuntime,
        wg: WgDevice,
        peers: HashMap<ObjectId, NetmapPeer>,
        installed: HashMap<ObjectId, Installed>,
        discovery: super::super::super::orgrelay::discovery::Discovery,
        disco: mpsc::Receiver<disco::DiscoInbound>,
        inbox: mpsc::Receiver<Vec<u8>>,
        peer_id: ObjectId,
        peer_key: [u8; 32],
        observation_rx: watch::Receiver<crate::localapi::OverlayView>,
    }
    /// Holds an ACTUAL successful bind completion before the Engine consumes
    /// it. This only controls asynchronous delivery in a race regression; no
    /// connection, authentication result, clock, or quality score is fabricated.
    pub struct HeldBind {
        done: Option<Bound>,
        conn: Arc<OrgRelayConn>,
    }
    impl HeldBind {
        pub fn trial_id(&self) -> ObjectId {
            self.done.as_ref().expect("not yet released").id
        }
        pub fn is_alive(&self) -> bool {
            self.conn.is_alive()
        }
    }
    impl Drop for HeldBind {
        fn drop(&mut self) {
            self.conn.close();
        }
    }
    impl Harness {
        pub async fn request_discovery(&mut self) {
            self.discovery
                .request(true, true, &self.peers, &self.ctx.outbound, Instant::now())
                .await;
        }
        /// Drive the production limiter with an explicit monotonic test clock.
        pub async fn request_discovery_at(&mut self, now: Instant) {
            self.discovery
                .request(true, true, &self.peers, &self.ctx.outbound, now)
                .await;
        }
        pub fn receive_discovery(&mut self, msg: ServerMsg) -> usize {
            let ServerMsg::OverlayOrgRelayCandidates {
                peer_node_id,
                request_id,
                candidates,
                ttl_secs,
                next_cursor,
                scan,
            } = msg
            else {
                panic!("expected actual server discovery metadata");
            };
            self.discovery.receive_wire_page(
                &self.peers,
                peer_node_id,
                request_id,
                candidates,
                ttl_secs,
                next_cursor,
                scan,
                Instant::now(),
            )
        }
        pub async fn hold_completed_bind(&mut self) -> HeldBind {
            let done = tokio::time::timeout(Duration::from_secs(4), self.engine.rx.recv())
                .await
                .expect("real local bind completion deadline")
                .expect("live completion receiver");
            let conn = done
                .conn
                .as_ref()
                .expect("must hold a real successful authenticated bind")
                .clone();
            HeldBind {
                done: Some(done),
                conn,
            }
        }
        pub async fn release_completed_bind(&self, held: &mut HeldBind) {
            self.engine
                .tx
                .send(held.done.take().expect("release once"))
                .await
                .unwrap_or_else(|_| panic!("live original Engine completion channel"));
        }
        /// Whitelisted diagnostic counters only; never peer IDs, keys, endpoints,
        /// secrets, packet contents, or protocol credentials.
        /// Real measurement/handshake predicates and aggregate RTTs only.
        /// Diagnostics cannot change samples, readiness, identity, or routing.
        pub fn diagnostic_quality(
            &self,
            id: ObjectId,
        ) -> (bool, bool, usize, usize, usize, Option<f64>, Option<f64>) {
            let Some(t) = self.engine.trials.get(&id) else {
                return (false, false, 0, 0, 0, None, None);
            };
            let median = |mut values: Vec<f64>| {
                values.sort_by(f64::total_cmp);
                (!values.is_empty()).then(|| values[values.len() / 2])
            };
            let d: Vec<_> = t.measurements.windows.iter().filter_map(|w| w.0).collect();
            let r: Vec<_> = t.measurements.windows.iter().filter_map(|w| w.1).collect();
            (
                t.measurements.rtt_ready(Instant::now()),
                self.wg.path_trial_handshake_done(id),
                t.measurements.windows.len(),
                d.len(),
                r.len(),
                median(d),
                median(r),
            )
        }
        pub fn diagnostic_counters(&self) -> (usize, bool, u64, bool, usize, usize) {
            let now = Instant::now();
            (
                self.engine.trials.len(),
                self.engine.pending_request.is_some(),
                self.engine
                    .next_request
                    .saturating_duration_since(now)
                    .as_millis()
                    .min(u64::MAX as u128) as u64,
                self.discovery
                    .candidate_for(&self.peers, self.peer_id, now)
                    .is_some(),
                self.engine.failed_requests.len(),
                self.engine
                    .trials
                    .values()
                    .filter(|t| Engine::current(t, &self.peers, &self.installed))
                    .count(),
            )
        }
        /// Same bounded production watch publisher, never a hand-built status.
        fn publish_local_observation(&self) {
            let before = self.observation_rx.borrow().clone();
            observation::publish_view(
                &self.ctx.peer_view,
                &self.engine,
                &self.peers,
                &self.installed,
                true,
            );
            let after = self.observation_rx.borrow();
            assert_eq!(
                after.peers, before.peers,
                "diagnostic publication cannot rewrite peer fields"
            );
            assert_eq!(after.self_ip, before.self_ip);
            assert_eq!(after.self_ip6, before.self_ip6);
        }
        pub fn local_observation(&self) -> crate::localapi::PathTrialStatus {
            self.observation_rx
                .borrow()
                .path_trials
                .clone()
                .expect("live actual Engine observation was published")
        }
        pub fn trial_count(&self) -> usize {
            self.engine.trials.len()
        }
        pub fn active_trial_observation(&self) -> Option<(ObjectId, Instant)> {
            self.engine
                .trials
                .iter()
                .next()
                .map(|(id, t)| (*id, t.started))
        }
        pub fn installed_identity(&self) -> Option<([u8; 32], Ipv4Addr, Instant)> {
            self.installed
                .get(&self.peer_id)
                .map(|p| (p.pubkey, p.overlay_ip, p.since))
        }
        pub async fn new(
            own: WgKeypair,
            peer: NetmapPeer,
            sock: Arc<tokio::net::UdpSocket>,
            dst: SocketAddr,
            initiator: bool,
        ) -> (Self, mpsc::Receiver<ClientMsg>) {
            let peer_id = peer.node_id;
            let config = peer_config_from_netmap(&peer).expect("valid authenticated fixture peer");
            let (out, rx) = mpsc::channel(128);
            let ctx = OverlayRuntime::new_relay(
                own.clone(),
                out,
                Box::new(|_, _, _| {
                    Err(std::io::Error::other(
                        "composite oracle must never open TUN",
                    ))
                }),
                1280,
            )
            .with_org_primary(true);
            let (mut wg, inbox) = WgDevice::new(own.secret.clone());
            let disco = wg.take_disco_events().unwrap();
            wg.ensure_direct_demux(sock.clone());
            wg.add_direct_peer(sock, config.public_key, config.overlay_ip, dst, initiator)
                .await;
            let installed = HashMap::from([(
                peer_id,
                Installed::base(
                    config.public_key,
                    config.overlay_ip,
                    DirectTier::Public,
                    Instant::now(),
                ),
            )]);
            let peers = HashMap::from([(peer_id, peer)]);
            let initial_view = build_overlay_view(
                "",
                &installed,
                &peers,
                &HashMap::new(),
                Instant::now(),
                0,
                &HashMap::new(),
            );
            let (view_tx, observation_rx) = watch::channel(initial_view);
            let ctx = ctx.with_peer_view(view_tx);
            (
                Self {
                    engine: Engine::new(),
                    ctx,
                    wg,
                    peers,
                    installed,
                    discovery: Default::default(),
                    disco,
                    inbox,
                    peer_id,
                    peer_key: config.public_key,
                    observation_rx,
                },
                rx,
            )
        }
        pub fn with_backbone_enabled(mut self, enabled: bool) -> Self {
            self.ctx = self.ctx.with_backbone_enabled(enabled);
            self
        }
        pub fn handshake_done(&self) -> bool {
            self.wg.peer_handshake_done(&self.peer_key) == Some(true)
        }
        pub async fn control(&mut self, msg: ServerMsg) {
            self.engine
                .control_enabled(
                    msg,
                    &self.ctx,
                    &mut self.wg,
                    &self.peers,
                    &mut self.installed,
                    true,
                    true,
                )
                .await;
            self.publish_local_observation();
        }
        pub async fn tick(&mut self) {
            while let Ok(p) = self.disco.try_recv() {
                self.engine.active_pong(&p);
            }
            self.engine
                .tick_enabled(
                    &self.ctx,
                    &mut self.wg,
                    &self.peers,
                    &mut self.installed,
                    &mut self.discovery,
                    true,
                    true,
                )
                .await;
            self.publish_local_observation();
        }
        pub fn snapshot(&self, id: ObjectId) -> Snapshot {
            let trial = self.engine.trials.get(&id);
            let phase = trial
                .map(|t| match t.phase {
                    Phase::Binding => "binding",
                    Phase::Measuring => "measuring",
                    Phase::Ready => "ready",
                    Phase::Committed => "committed",
                    Phase::Finalized => "finalized",
                    Phase::ReturnPreparing => "return_preparing",
                    Phase::ReturnReady => "return_ready",
                    Phase::Returned => "returned",
                })
                .unwrap_or("retired");
            Snapshot {
                phase,
                direct_sender: self.wg.direct_src_of(&self.peer_key).is_some(),
                direct_ready: self.wg.path_trial_direct_ready(id),
                managed: self
                    .ctx
                    .path_trial_managed
                    .lock()
                    .unwrap()
                    .contains(&self.peer_id),
                windows: trial
                    .map(|t| t.measurements.windows.clone())
                    .unwrap_or_default(),
            }
        }
        pub fn fail_retained_direct(&self, id: ObjectId) {
            assert!(self.wg.fail_retained_path_trial_direct(id));
            assert!(!self.wg.path_trial_direct_ready(id));
        }
        pub async fn send_packet(&self, packet: &[u8]) -> bool {
            self.wg.send_ip_packet(packet).await
        }
        pub async fn receive_packet(&mut self) -> Option<Vec<u8>> {
            tokio::time::timeout(Duration::from_secs(2), self.inbox.recv())
                .await
                .ok()
                .flatten()
        }
    }
}

#[cfg(test)]
mod retained_repair_pacing {
    use super::*;
    #[tokio::test]
    async fn path_trial_failed_retained_repair_is_paced_and_identity_loss_cancels() {
        let own = WgKeypair::generate();
        let remote = WgKeypair::generate();
        let peer_id = ObjectId::new();
        let id = ObjectId::new();
        let np: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id":peer_id.to_hex(),"overlay_ip":"100.64.0.2",
            "wg_public_key":remote.public_base64(),"reachable":true
        }))
        .unwrap();
        let peer = peer_config_from_netmap(&np).unwrap();
        let now = Instant::now();
        let original = Installed::base(peer.public_key, peer.overlay_ip, DirectTier::Public, now);
        let (out, mut rx) = mpsc::channel(16);
        let ctx = OverlayRuntime::new_relay(
            own.clone(),
            out,
            Box::new(|_, _, _| Err(std::io::Error::other("never open TUN"))),
            1280,
        )
        .with_org_primary(true);
        ctx.path_trial_managed.lock().unwrap().insert(peer_id);
        let mut installed = HashMap::from([(peer_id, original.clone())]);
        let mut peers = HashMap::from([(peer_id, np)]);
        let mut engine = Engine::new();
        engine.trials.insert(
            id,
            Trial {
                peer_id,
                peer,
                original,
                started: now,
                phase: Phase::Finalized,
                conn: None,
                measurements: Measurements::default(),
                committed_since: Some(now),
                promoted_at: Some(now),
                promotion_reason: None,
                last_control: now,
                return_id: None,
                return_retired: Vec::new(),
                return_started: None,
                next_return: now,
                direct_refreshed: None,
                incumbent_is_relay: false,
                direct_shadow_retired: false,
                requested: None,
            },
        );
        let (mut wg, _) = WgDevice::new(own.secret.clone());
        let mut discovery = super::super::super::orgrelay::discovery::Discovery::default();
        // No owned native trial to rebuild: failure must still be paced by
        // the existing Public-tier deadline instead of retried every tick.
        engine
            .tick_enabled(
                &ctx,
                &mut wg,
                &peers,
                &mut installed,
                &mut discovery,
                true,
                true,
            )
            .await;
        let first = engine.trials[&id].direct_refreshed.unwrap();
        for _ in 0..8 {
            engine
                .tick_enabled(
                    &ctx,
                    &mut wg,
                    &peers,
                    &mut installed,
                    &mut discovery,
                    true,
                    true,
                )
                .await;
            assert_eq!(engine.trials[&id].direct_refreshed, Some(first));
        }
        assert!(rx.try_recv().is_err());
        // Removed/rekeyed identity is checked BEFORE any repair, even with
        // newer repair metadata present; it cannot reinsert managed ownership.
        peers.clear();
        engine
            .tick_enabled(
                &ctx,
                &mut wg,
                &peers,
                &mut installed,
                &mut discovery,
                true,
                true,
            )
            .await;
        assert!(!engine.trials.contains_key(&id));
        assert!(!ctx.path_trial_managed.lock().unwrap().contains(&peer_id));
        assert_eq!(wg.peer_count(), 0);
    }
}

#[cfg(test)]
mod reset_gate_cause_tests {
    use super::*;
    #[tokio::test]
    async fn path_trial_reset_unavailable_handle_and_tick_account_exact_gate_without_protocol() {
        use crate::localapi::PathTrialResetReason as R;
        // The all-false case verifies fixed local -> server -> primary priority.
        for (local, supported, primary, handle_reason, tick_reason) in [
            (
                false,
                false,
                false,
                R::HandleLocalDisabled,
                R::TickLocalDisabled,
            ),
            (
                true,
                false,
                false,
                R::HandleServerUnsupported,
                R::TickServerUnsupported,
            ),
            (true, true, false, R::HandleNonPrimary, R::TickNonPrimary),
        ] {
            let key = WgKeypair::generate();
            let (out, mut rx) = mpsc::channel(4);
            let ctx = OverlayRuntime::new_relay(
                key.clone(),
                out,
                Box::new(|_, _, _| Err(std::io::Error::other("TUN must not open"))),
                1280,
            )
            .with_org_primary(primary);
            let (mut wg, _) = WgDevice::new(key.secret.clone());
            let peers = HashMap::new();
            let mut installed = HashMap::new();
            let mut engine = Engine::new();
            engine
                .control_enabled(
                    ServerMsg::OverlayPathTrialAbort {
                        trial_id: ObjectId::new(),
                    },
                    &ctx,
                    &mut wg,
                    &peers,
                    &mut installed,
                    supported,
                    local,
                )
                .await;
            assert_eq!(
                engine
                    .observation(&peers, &installed, true)
                    .unwrap()
                    .reset_diagnostics
                    .unwrap()
                    .last_reason,
                Some(handle_reason)
            );
            engine
                .tick_enabled(
                    &ctx,
                    &mut wg,
                    &peers,
                    &mut installed,
                    &mut super::super::super::orgrelay::discovery::Discovery::default(),
                    supported,
                    local,
                )
                .await;
            let d = engine
                .observation(&peers, &installed, true)
                .unwrap()
                .reset_diagnostics
                .unwrap();
            assert_eq!(d.last_reason, Some(tick_reason));
            let encoded = serde_json::to_value(d).unwrap();
            let total: u64 = encoded
                .as_object()
                .unwrap()
                .iter()
                .filter(|(key, _)| key.as_str() != "last_reason")
                .map(|(_, value)| value.as_u64().unwrap())
                .sum();
            assert_eq!(total, 2);
            assert_eq!(wg.peer_count(), 0);
            assert!(installed.is_empty() && engine.trials.is_empty());
            assert!(
                rx.try_recv().is_err(),
                "unavailable diagnostic must emit no control traffic"
            );
        }
    }
}

#[cfg(test)]
mod sequential_relay_upgrade_tests {
    use super::*;
    use crate::overlay::orgrelay::bind::{BindSecret, CookieKey};
    use crate::overlay::orgrelay::client::bind_any;
    use crate::overlay::orgrelay::server::{RelayServer, RelayStats};
    use crate::overlay::orgrelay::session::{Member, Session};
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use meshharbor_remote_control::signaling::RelayPathWire;

    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut p = Vec::with_capacity(total as usize);
        p.push(0x45);
        p.push(0);
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(payload);
        p
    }

    async fn spawn_relay_session(
        vni: u32,
        generation: u64,
        pub_a: [u8; 32],
        pub_b: [u8; 32],
        sec_a: [u8; 32],
        sec_b: [u8; 32],
    ) -> (SocketAddr, Arc<RelayStats>, tokio::task::JoinHandle<()>) {
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let stats = Arc::new(RelayStats::default());
        let (server, handle) = RelayServer::new(CookieKey::from_bytes([0x42; 32]), stats.clone());
        let now = Instant::now();
        assert!(handle.install(Session {
            vni,
            generation,
            members: [
                Member {
                    wg_public: pub_a,
                    secret: BindSecret::from_bytes(sec_a),
                },
                Member {
                    wg_public: pub_b,
                    secret: BindSecret::from_bytes(sec_b),
                },
            ],
            bound: [None, None],
            max_lifetime: now + Duration::from_secs(120),
            idle_deadline: now + Duration::from_secs(120),
            bind_deadline: now + Duration::from_secs(60),
        }));
        let task = tokio::spawn(async move {
            let _keep_handle = handle;
            server.serve(sock).await;
        });
        (addr, stats, task)
    }

    fn seed_ready_windows(t: &mut Trial, now: Instant, inc_ms: f64, cand_ms: f64) {
        t.measurements = Measurements {
            seq: t.measurements.seq,
            ..Default::default()
        };
        for i in 0..9 {
            let at = now - Duration::from_millis((9 - i) * 100);
            let a = |result| Attempt {
                nonce: [0; 8],
                at,
                dst: None,
                result: Some(result),
            };
            t.measurements.push_round(a(Some(inc_ms)), a(Some(cand_ms)));
            t.measurements.finish(at);
        }
    }

    #[tokio::test]
    async fn sequential_relay_upgrade_r0_to_r1_to_r2_preserves_r1_on_abort_and_switches_to_r2_on_commit()
     {
        let (kp_a, kp_b) = (WgKeypair::generate(), WgKeypair::generate());
        let (id_a, id_b) = (ObjectId::new(), ObjectId::new());
        let (ip_a, ip_b) = (Ipv4Addr::new(100, 64, 0, 10), Ipv4Addr::new(100, 64, 0, 11));
        let (_r0_id, r1_id, r2_id) = (ObjectId::new(), ObjectId::new(), ObjectId::new());

        let np_b: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": id_b.to_hex(),
            "overlay_ip": ip_b.to_string(),
            "wg_public_key": kp_b.public_base64(),
            "reachable": true,
        }))
        .unwrap();
        let np_a: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": id_a.to_hex(),
            "overlay_ip": ip_a.to_string(),
            "wg_public_key": kp_a.public_base64(),
            "reachable": true,
        }))
        .unwrap();

        // Start with an active bound OrgRelay R0 carrier between A and B.
        let (s0_a, s0_b) = ([0x10; 32], [0x11; 32]);
        let (r0_addr, _, r0_task) = spawn_relay_session(
            100,
            1,
            kp_a.public.to_bytes(),
            kp_b.public.to_bytes(),
            s0_a,
            s0_b,
        )
        .await;
        let (sock0_a, _, _) = bind_any(
            &[r0_addr],
            100,
            1,
            &BindSecret::from_bytes(s0_a),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let (sock0_b, _, _) = bind_any(
            &[r0_addr],
            100,
            1,
            &BindSecret::from_bytes(s0_b),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let conn0_a = Arc::new(OrgRelayConn::new(
            Arc::new(sock0_a),
            r0_addr,
            100,
            "r0".into(),
        ));
        let conn0_b = Arc::new(OrgRelayConn::new(
            Arc::new(sock0_b),
            r0_addr,
            100,
            "r0".into(),
        ));

        let (out_a, mut rx_a) = mpsc::channel(64);
        let (out_b, mut rx_b) = mpsc::channel(64);
        let ctx_a = OverlayRuntime::new_relay(
            kp_a.clone(),
            out_a,
            Box::new(|_, _, _| Err(std::io::Error::other("no TUN"))),
            1280,
        )
        .with_org_primary(true);
        let ctx_b = OverlayRuntime::new_relay(
            kp_b.clone(),
            out_b,
            Box::new(|_, _, _| Err(std::io::Error::other("no TUN"))),
            1280,
        )
        .with_org_primary(true);

        let (mut wg_a, mut inbox_a) = WgDevice::new(kp_a.secret.clone());
        let (mut wg_b, mut inbox_b) = WgDevice::new(kp_b.secret.clone());
        wg_a.add_peer(
            kp_b.public.to_bytes(),
            ip_b,
            Carrier::relay(conn0_a.clone(), conn0_a.synth_peer()),
            true,
        );
        wg_b.add_peer(
            kp_a.public.to_bytes(),
            ip_a,
            Carrier::relay(conn0_b.clone(), conn0_b.synth_peer()),
            false,
        );
        let pkt0 = ipv4_packet(ip_a, ip_b, b"over-r0");
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                wg_a.send_ip_packet(&pkt0).await;
                if let Ok(Some(got)) =
                    tokio::time::timeout(Duration::from_millis(80), inbox_b.recv()).await
                {
                    assert_eq!(got, pkt0);
                    break;
                }
            }
        })
        .await
        .expect("initial R0 carrier delivers traffic");

        let now0 = Instant::now();
        let mut installed_a = HashMap::from([(
            id_b,
            Installed {
                hs_done: true,
                initiated: true,
                relay_kind: Some(RelayKind::Org),
                carrier_dst: Some(conn0_a.synth_peer()),
                ..Installed::base(kp_b.public.to_bytes(), ip_b, DirectTier::Relay, now0)
            },
        )]);
        let mut installed_b = HashMap::from([(
            id_a,
            Installed {
                hs_done: true,
                initiated: false,
                relay_kind: Some(RelayKind::Org),
                carrier_dst: Some(conn0_b.synth_peer()),
                ..Installed::base(kp_a.public.to_bytes(), ip_a, DirectTier::Relay, now0)
            },
        )]);
        let peers_a = HashMap::from([(id_b, np_b)]);
        let peers_b = HashMap::from([(id_a, np_a)]);
        let mut eng_a = Engine::new();
        let mut eng_b = Engine::new();
        let mut disc_a = super::super::super::orgrelay::discovery::Discovery::default();
        let mut disc_b = super::super::super::orgrelay::discovery::Discovery::default();

        // ---- Phase 1: R0 -> R1 upgrade trial commits and finalizes ----
        let t1 = ObjectId::new();
        let (s1_a, s1_b) = ([0x20; 32], [0x21; 32]);
        let (r1_addr, r1_stats, r1_task) = spawn_relay_session(
            101,
            2,
            kp_a.public.to_bytes(),
            kp_b.public.to_bytes(),
            s1_a,
            s1_b,
        )
        .await;
        eng_a
            .control_enabled(
                ServerMsg::OverlayPathTrialStart {
                    trial_id: t1,
                    request_id: 1,
                    path: RelayPathWire::new(vec![r1_id]).unwrap(),
                    requester_at_exit: false,
                    peer_node_id: id_b,
                    peer_wg_public_key: kp_b.public_base64(),
                    vni: 101,
                    generation: 2,
                    relay_node_id: r1_id,
                    relay_endpoints: vec![r1_addr.to_string()],
                    bind_secret: BASE64.encode(s1_a),
                    bind_secs: 30,
                    max_lifetime_secs: 120,
                },
                &ctx_a,
                &mut wg_a,
                &peers_a,
                &mut installed_a,
                true,
                true,
            )
            .await;
        eng_b
            .control_enabled(
                ServerMsg::OverlayPathTrialStart {
                    trial_id: t1,
                    request_id: 1,
                    path: RelayPathWire::new(vec![r1_id]).unwrap(),
                    requester_at_exit: false,
                    peer_node_id: id_a,
                    peer_wg_public_key: kp_a.public_base64(),
                    vni: 101,
                    generation: 2,
                    relay_node_id: r1_id,
                    relay_endpoints: vec![r1_addr.to_string()],
                    bind_secret: BASE64.encode(s1_b),
                    bind_secs: 30,
                    max_lifetime_secs: 120,
                },
                &ctx_b,
                &mut wg_b,
                &peers_b,
                &mut installed_b,
                true,
                true,
            )
            .await;

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                eng_a
                    .tick_enabled(
                        &ctx_a,
                        &mut wg_a,
                        &peers_a,
                        &mut installed_a,
                        &mut disc_a,
                        true,
                        true,
                    )
                    .await;
                eng_b
                    .tick_enabled(
                        &ctx_b,
                        &mut wg_b,
                        &peers_b,
                        &mut installed_b,
                        &mut disc_b,
                        true,
                        true,
                    )
                    .await;
                if wg_a.path_trial_handshake_done(t1) && wg_b.path_trial_handshake_done(t1) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("R1 trial handshake completes");

        let now1 = Instant::now();
        seed_ready_windows(eng_a.trials.get_mut(&t1).unwrap(), now1, 120.0, 60.0);
        seed_ready_windows(eng_b.trials.get_mut(&t1).unwrap(), now1, 120.0, 60.0);
        eng_a.trials.get_mut(&t1).unwrap().phase = Phase::Ready;
        eng_b.trials.get_mut(&t1).unwrap().phase = Phase::Ready;
        let conn1_a = eng_a.trials[&t1].conn.clone().unwrap();

        for msg in [
            ServerMsg::OverlayPathTrialCommit { trial_id: t1 },
            ServerMsg::OverlayPathTrialFinalize { trial_id: t1 },
        ] {
            eng_a
                .control_enabled(
                    msg.clone(),
                    &ctx_a,
                    &mut wg_a,
                    &peers_a,
                    &mut installed_a,
                    true,
                    true,
                )
                .await;
            eng_b
                .control_enabled(
                    msg,
                    &ctx_b,
                    &mut wg_b,
                    &peers_b,
                    &mut installed_b,
                    true,
                    true,
                )
                .await;
        }
        while rx_a.try_recv().is_ok() {}
        while rx_b.try_recv().is_ok() {}
        assert!(eng_a.trials[&t1].phase == Phase::Finalized);
        assert!(eng_b.trials[&t1].phase == Phase::Finalized);
        conn0_a.close();
        conn0_b.close();

        // ---- Phase 2: R1 -> R2_bad starts over Finalized R1, then aborts -> R1 preserved! ----
        let t2_bad = ObjectId::new();
        eng_a
            .control_enabled(
                ServerMsg::OverlayPathTrialStart {
                    trial_id: t2_bad,
                    request_id: 2,
                    path: RelayPathWire::new(vec![r2_id]).unwrap(),
                    requester_at_exit: false,
                    peer_node_id: id_b,
                    peer_wg_public_key: kp_b.public_base64(),
                    vni: 102,
                    generation: 3,
                    relay_node_id: r2_id,
                    relay_endpoints: vec!["127.0.0.1:9".into()],
                    bind_secret: BASE64.encode([0x30; 32]),
                    bind_secs: 30,
                    max_lifetime_secs: 120,
                },
                &ctx_a,
                &mut wg_a,
                &peers_a,
                &mut installed_a,
                true,
                true,
            )
            .await;
        assert!(
            eng_a.trials.contains_key(&t2_bad),
            "client must admit second upgrade trial R1->R2 after R0->R1 finalized"
        );
        assert!(!eng_a.trials.contains_key(&t1));
        assert!(eng_a.retired.contains(&t1));

        // Abort t2_bad before commit: R1 must stay installed, managed, and carrying traffic!
        eng_a
            .control_enabled(
                ServerMsg::OverlayPathTrialAbort { trial_id: t2_bad },
                &ctx_a,
                &mut wg_a,
                &peers_a,
                &mut installed_a,
                true,
                true,
            )
            .await;
        assert!(installed_a.contains_key(&id_b));
        assert!(
            conn1_a.is_alive(),
            "R1 connection must stay alive when R1->R2 aborts"
        );
        assert!(ctx_a.path_trial_managed.lock().unwrap().contains(&id_b));
        let r1_fwd_before = r1_stats.snapshot().forwarded;
        let pkt1 = ipv4_packet(ip_a, ip_b, b"still-on-r1");
        wg_a.send_ip_packet(&pkt1).await;
        let got1 = tokio::time::timeout(Duration::from_secs(2), inbox_b.recv())
            .await
            .expect("R1 still delivers after R1->R2 abort")
            .unwrap();
        assert_eq!(got1, pkt1);
        assert!(r1_stats.snapshot().forwarded > r1_fwd_before);

        // ---- Phase 3: R1 -> R2_good commits & finalizes -> switches to R2 & ignores late Abort(t1) ----
        let t2_good = ObjectId::new();
        let (s2_a, s2_b) = ([0x40; 32], [0x41; 32]);
        let (r2_addr, r2_stats, r2_task) = spawn_relay_session(
            103,
            4,
            kp_a.public.to_bytes(),
            kp_b.public.to_bytes(),
            s2_a,
            s2_b,
        )
        .await;
        eng_a
            .control_enabled(
                ServerMsg::OverlayPathTrialStart {
                    trial_id: t2_good,
                    request_id: 3,
                    path: RelayPathWire::new(vec![r2_id]).unwrap(),
                    requester_at_exit: false,
                    peer_node_id: id_b,
                    peer_wg_public_key: kp_b.public_base64(),
                    vni: 103,
                    generation: 4,
                    relay_node_id: r2_id,
                    relay_endpoints: vec![r2_addr.to_string()],
                    bind_secret: BASE64.encode(s2_a),
                    bind_secs: 30,
                    max_lifetime_secs: 120,
                },
                &ctx_a,
                &mut wg_a,
                &peers_a,
                &mut installed_a,
                true,
                true,
            )
            .await;
        eng_b
            .control_enabled(
                ServerMsg::OverlayPathTrialStart {
                    trial_id: t2_good,
                    request_id: 3,
                    path: RelayPathWire::new(vec![r2_id]).unwrap(),
                    requester_at_exit: false,
                    peer_node_id: id_a,
                    peer_wg_public_key: kp_a.public_base64(),
                    vni: 103,
                    generation: 4,
                    relay_node_id: r2_id,
                    relay_endpoints: vec![r2_addr.to_string()],
                    bind_secret: BASE64.encode(s2_b),
                    bind_secs: 30,
                    max_lifetime_secs: 120,
                },
                &ctx_b,
                &mut wg_b,
                &peers_b,
                &mut installed_b,
                true,
                true,
            )
            .await;

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                eng_a
                    .tick_enabled(
                        &ctx_a,
                        &mut wg_a,
                        &peers_a,
                        &mut installed_a,
                        &mut disc_a,
                        true,
                        true,
                    )
                    .await;
                eng_b
                    .tick_enabled(
                        &ctx_b,
                        &mut wg_b,
                        &peers_b,
                        &mut installed_b,
                        &mut disc_b,
                        true,
                        true,
                    )
                    .await;
                if wg_a.path_trial_handshake_done(t2_good)
                    && wg_b.path_trial_handshake_done(t2_good)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("R2 trial handshake completes");

        let now2 = Instant::now();
        seed_ready_windows(eng_a.trials.get_mut(&t2_good).unwrap(), now2, 60.0, 25.0);
        seed_ready_windows(eng_b.trials.get_mut(&t2_good).unwrap(), now2, 60.0, 25.0);
        eng_a.trials.get_mut(&t2_good).unwrap().phase = Phase::Ready;
        eng_b.trials.get_mut(&t2_good).unwrap().phase = Phase::Ready;

        for msg in [
            ServerMsg::OverlayPathTrialCommit { trial_id: t2_good },
            ServerMsg::OverlayPathTrialFinalize { trial_id: t2_good },
            // Server retires superseded t1 upon finalizing t2_good by pushing Abort(t1).
            ServerMsg::OverlayPathTrialAbort { trial_id: t1 },
        ] {
            eng_a
                .control_enabled(
                    msg.clone(),
                    &ctx_a,
                    &mut wg_a,
                    &peers_a,
                    &mut installed_a,
                    true,
                    true,
                )
                .await;
            eng_b
                .control_enabled(
                    msg,
                    &ctx_b,
                    &mut wg_b,
                    &peers_b,
                    &mut installed_b,
                    true,
                    true,
                )
                .await;
        }

        assert!(eng_a.trials[&t2_good].phase == Phase::Finalized);
        assert!(eng_b.trials[&t2_good].phase == Phase::Finalized);
        assert!(
            !conn1_a.is_alive(),
            "superseded R1 carrier must be closed once R2 finalizes"
        );
        let r2_fwd_before = r2_stats.snapshot().forwarded;
        let pkt2 = ipv4_packet(ip_a, ip_b, b"switched-to-r2");
        wg_a.send_ip_packet(&pkt2).await;
        let got2 = tokio::time::timeout(Duration::from_secs(2), inbox_b.recv())
            .await
            .expect("R2 delivers traffic after R1->R2 finalization and Abort(t1)")
            .unwrap();
        assert_eq!(got2, pkt2);
        assert!(r2_stats.snapshot().forwarded > r2_fwd_before);
        let pkt2_rev = ipv4_packet(ip_b, ip_a, b"reply-over-r2");
        wg_b.send_ip_packet(&pkt2_rev).await;
        let got2_rev = tokio::time::timeout(Duration::from_secs(2), inbox_a.recv())
            .await
            .expect("B->A traffic also rides R2")
            .unwrap();
        assert_eq!(got2_rev, pkt2_rev);

        let conn2_a = eng_a.trials[&t2_good].conn.clone().unwrap();
        assert!(conn2_a.is_alive());

        // ---- Phase 4: Follow-up R2 -> R3_bad aborts before commit, then peer is removed and re-added ----
        let t3_bad = ObjectId::new();
        let (s3_a, _s3_b) = ([0x50; 32], [0x51; 32]);
        eng_a
            .control_enabled(
                ServerMsg::OverlayPathTrialStart {
                    trial_id: t3_bad,
                    request_id: 4,
                    path: RelayPathWire::new(vec![r1_id]).unwrap(),
                    requester_at_exit: false,
                    peer_node_id: id_b,
                    peer_wg_public_key: kp_b.public_base64(),
                    vni: 104,
                    generation: 5,
                    relay_node_id: r1_id,
                    relay_endpoints: vec![r1_addr.to_string()],
                    bind_secret: BASE64.encode(s3_a),
                    bind_secs: 30,
                    max_lifetime_secs: 120,
                },
                &ctx_a,
                &mut wg_a,
                &peers_a,
                &mut installed_a,
                true,
                true,
            )
            .await;
        eng_a
            .control_enabled(
                ServerMsg::OverlayPathTrialAbort { trial_id: t3_bad },
                &ctx_a,
                &mut wg_a,
                &peers_a,
                &mut installed_a,
                true,
                true,
            )
            .await;
        assert!(eng_a.trials.is_empty());
        assert!(eng_a.promoted_conns.contains_key(&id_b));
        assert!(ctx_a.path_trial_managed.lock().unwrap().contains(&id_b));

        // Evict peer B (netmap ACL/removal): tick pruning & explicit eviction must BOTH release
        // promoted_conns AND clear path_trial_managed so B can receive a fresh relay session on return!
        let mut peers_a_evicted = peers_a.clone();
        let saved_np_b = peers_a_evicted.remove(&id_b).unwrap();
        installed_a.remove(&id_b);
        wg_a.remove_peer(&kp_b.public.to_bytes()).await;
        eng_a
            .tick_enabled(
                &ctx_a,
                &mut wg_a,
                &peers_a_evicted,
                &mut installed_a,
                &mut disc_a,
                true,
                true,
            )
            .await;
        assert!(
            !conn2_a.is_alive(),
            "promoted R2 carrier must close on peer eviction"
        );
        assert!(
            !eng_a.promoted_conns.contains_key(&id_b),
            "promoted_conns must be pruned on peer removal"
        );
        assert!(
            !ctx_a.path_trial_managed.lock().unwrap().contains(&id_b),
            "path_trial_managed must be cleared when promoted peer is removed so rejoin relay grants are accepted"
        );

        // Re-add peer B on a fresh org-relay session R_rejoin and prove packet delivery succeeds!
        let (sr_a, sr_b) = ([0x60; 32], [0x61; 32]);
        let (rejoin_addr, rejoin_stats, rejoin_task) = spawn_relay_session(
            105,
            6,
            kp_a.public.to_bytes(),
            kp_b.public.to_bytes(),
            sr_a,
            sr_b,
        )
        .await;
        let (sockr_a, _, _) = bind_any(
            &[rejoin_addr],
            105,
            6,
            &BindSecret::from_bytes(sr_a),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let (sockr_b, _, _) = bind_any(
            &[rejoin_addr],
            105,
            6,
            &BindSecret::from_bytes(sr_b),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let conn_rejoin_a = Arc::new(OrgRelayConn::new(
            Arc::new(sockr_a),
            rejoin_addr,
            105,
            "rejoin".into(),
        ));
        let conn_rejoin_b = Arc::new(OrgRelayConn::new(
            Arc::new(sockr_b),
            rejoin_addr,
            105,
            "rejoin".into(),
        ));
        peers_a_evicted.insert(id_b, saved_np_b);
        wg_b.remove_peer(&kp_a.public.to_bytes()).await;
        wg_a.add_peer(
            kp_b.public.to_bytes(),
            ip_b,
            Carrier::relay(conn_rejoin_a.clone(), conn_rejoin_a.synth_peer()),
            true,
        );
        wg_b.add_peer(
            kp_a.public.to_bytes(),
            ip_a,
            Carrier::relay(conn_rejoin_b.clone(), conn_rejoin_b.synth_peer()),
            false,
        );
        installed_a.insert(
            id_b,
            Installed {
                hs_done: true,
                initiated: true,
                relay_kind: Some(RelayKind::Org),
                carrier_dst: Some(conn_rejoin_a.synth_peer()),
                ..Installed::base(
                    kp_b.public.to_bytes(),
                    ip_b,
                    DirectTier::Relay,
                    Instant::now(),
                )
            },
        );
        assert!(
            !ctx_a.path_trial_managed.lock().unwrap().contains(&id_b),
            "re-added peer remains eligible for ordinary org-relay sessions"
        );
        let pkt_rejoin = ipv4_packet(ip_a, ip_b, b"rejoined-after-eviction");
        let got_rejoin = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                wg_a.send_ip_packet(&pkt_rejoin).await;
                if let Ok(Some(got)) =
                    tokio::time::timeout(Duration::from_millis(80), inbox_b.recv()).await
                {
                    break got;
                }
            }
        })
        .await
        .expect("re-added peer delivers over new relay session");
        assert_eq!(got_rejoin, pkt_rejoin);
        assert!(rejoin_stats.snapshot().forwarded > 0);

        r0_task.abort();
        r1_task.abort();
        r2_task.abort();
        rejoin_task.abort();
    }
}

#[cfg(test)]
mod loss_aware_promotion_tests {
    use super::*;
    use meshharbor_remote_control::signaling::RelayPathWire;

    fn feed_sample(
        m: &mut Measurements,
        at: Instant,
        d: Option<f64>,
        r: Option<f64>,
        now: Instant,
        collect_return: bool,
    ) {
        let a = |result| Attempt {
            nonce: [0; 8],
            at,
            dst: None,
            result: Some(result),
        };
        m.push_round(a(d), a(r));
        m.finish_with_return(now, collect_return);
    }

    fn feed_pattern(
        m: &mut Measurements,
        start: Instant,
        step: Duration,
        count: usize,
        direct_rtt: f64,
        direct_drops: &[usize],
        relay_rtt: f64,
        relay_drops: &[usize],
        collect_return: bool,
    ) -> Instant {
        let mut last = start;
        for i in 0..count {
            let at = start + step * (i as u32);
            let d = (!direct_drops.contains(&i)).then_some(direct_rtt);
            let r = (!relay_drops.contains(&i)).then_some(relay_rtt);
            feed_sample(m, at, d, r, at, collect_return);
            last = at;
        }
        last
    }

    #[test]
    fn path_trial_enabled_defaults_on_and_env_zero_disables() {
        let _guard = crate::env::test_env::Saved::cleared("PATH_TRIAL");
        assert!(enabled(), "PATH_TRIAL must default ON in v7.2");
        unsafe { crate::env::test_env::set("PATH_TRIAL", "0") };
        assert!(!enabled(), "MESHHARBORD_PATH_TRIAL=0 must disable cleanly");
        unsafe { crate::env::test_env::set("PATH_TRIAL", "false") };
        assert!(
            !enabled(),
            "MESHHARBORD_PATH_TRIAL=false must disable cleanly"
        );
        unsafe { crate::env::test_env::set("PATH_TRIAL", "1") };
        assert!(enabled(), "MESHHARBORD_PATH_TRIAL=1 must stay enabled");
    }

    #[test]
    fn scenario_1_clean_direct_40ms_vs_clean_relay_55ms_remains_direct() {
        let t0 = Instant::now();
        let mut m = Measurements::default();
        let end = feed_pattern(
            &mut m,
            t0,
            Duration::from_millis(65),
            128,
            40.0,
            &[],
            55.0,
            &[],
            false,
        );
        assert_eq!(m.promotion_reason(end, None, t0), None);
        assert!(!m.ready(end));
    }

    #[test]
    fn scenario_2_impaired_direct_40ms_7pct_vs_clean_relay_55ms_promotes() {
        let t0 = Instant::now();
        let mut m = Measurements::default();
        // 5 drops out of 64 (~7.8%) on direct, 0 drops on relay (55ms <= 1.75*40=70ms & <= 90ms).
        let direct_drops_64 = [5, 18, 31, 44, 57];
        let end64 = feed_pattern(
            &mut m,
            t0,
            Duration::from_millis(65),
            64,
            40.0,
            &direct_drops_64,
            55.0,
            &[],
            false,
        );
        assert_eq!(
            m.promotion_reason(end64, None, t0),
            Some(PromotionReason::Loss),
            "64 sequenced probes at ~7% direct loss vs clean 55ms relay must promote"
        );
        assert!(m.ready(end64));

        // Also verify 128 probes with 9/128 (7.03%) direct vs 1/128 (0.78%) relay -> promotes!
        let mut m2 = Measurements::default();
        let direct_drops_128: Vec<usize> = (0..9).map(|k| k * 14 + 3).collect();
        let end128 = feed_pattern(
            &mut m2,
            t0,
            Duration::from_millis(65),
            128,
            40.0,
            &direct_drops_128,
            55.0,
            &[60],
            false,
        );
        assert_eq!(
            m2.promotion_reason(end128, None, t0),
            Some(PromotionReason::Loss),
            "128 probes at 7% direct vs 0.8% 55ms relay must promote"
        );
    }

    #[test]
    fn scenario_3_moderate_direct_40ms_3pct_vs_clean_relay_45ms_requires_sufficient_evidence() {
        let t0 = Instant::now();
        let mut m = Measurements::default();

        // At 64 probes with 2 drops (3.125%) vs 0/64 relay: Wilson 95% confidence is NOT yet met!
        let end64 = feed_pattern(
            &mut m,
            t0,
            Duration::from_millis(65),
            64,
            40.0,
            &[15, 47],
            45.0,
            &[],
            false,
        );
        assert_eq!(
            m.promotion_reason(end64, None, t0),
            None,
            "3% loss over only 64 probes lacks 95% Wilson statistical confidence"
        );

        // Continue to 128 total probes (4/128 = 3.125% direct vs 0/128 = 0% relay) -> promotes!
        let end128 = feed_pattern(
            &mut m,
            end64 + Duration::from_millis(65),
            Duration::from_millis(65),
            64,
            40.0,
            &[15, 47],
            45.0,
            &[],
            false,
        );
        assert_eq!(
            m.promotion_reason(end128, None, t0),
            Some(PromotionReason::Loss),
            "3.125% direct vs 0% 45ms relay over 128 probes meets 95% Wilson confidence"
        );

        // Also verify corroborated passive DirectLossSnapshot (90/3000 = 3.0%) + 128 clean relay probes.
        let mut m_passive = Measurements::default();
        let end_p = feed_pattern(
            &mut m_passive,
            t0,
            Duration::from_millis(65),
            128,
            40.0,
            &[20, 80], // 1.56% small-ping loss corroborating 3.0% bulk WG loss
            45.0,
            &[],
            false,
        );
        let snap = rx_loss::DirectLossSnapshot {
            reason: rx_loss::DirectLossReason::PersistentModerate,
            loss_pct: 3.0,
            packets: 3000,
            lost: 90,
            valid_windows: 4,
            lossy_windows: 3,
            updated_at: end_p,
        };
        assert_eq!(
            m_passive.promotion_reason(end_p, Some(snap), t0),
            Some(PromotionReason::Loss),
            "live corroborated passive 3% direct loss + 128 clean relay probes promotes"
        );
    }

    #[test]
    fn scenario_4_and_5_reject_poor_or_equally_lossy_relay_candidates() {
        let t0 = Instant::now();
        let direct_drops: Vec<usize> = (0..9).map(|k| k * 14 + 2).collect();

        // Scenario 4: Direct 40ms/7% vs Relay 100ms/5% -> rejected (RTT AND relay loss!).
        let mut m4 = Measurements::default();
        let relay_drops_5pct: Vec<usize> = (0..6).map(|k| k * 20 + 5).collect();
        let end4 = feed_pattern(
            &mut m4,
            t0,
            Duration::from_millis(65),
            128,
            40.0,
            &direct_drops,
            100.0,
            &relay_drops_5pct,
            false,
        );
        assert_eq!(m4.promotion_reason(end4, None, t0), None);

        // Even a 0%-loss relay at 100ms (> 1.75*40=70ms and > 40+50=90ms) is rejected by effective RTT!
        let mut m4_rtt = Measurements::default();
        let end4_rtt = feed_pattern(
            &mut m4_rtt,
            t0,
            Duration::from_millis(65),
            128,
            40.0,
            &direct_drops,
            100.0,
            &[],
            false,
        );
        assert_eq!(m4_rtt.promotion_reason(end4_rtt, None, t0), None);

        // Scenario 5: Direct 40ms/7% vs Relay 55ms/7% -> rejected (pointless switch!).
        let mut m5 = Measurements::default();
        let end5 = feed_pattern(
            &mut m5,
            t0,
            Duration::from_millis(65),
            128,
            40.0,
            &direct_drops,
            55.0,
            &direct_drops,
            false,
        );
        assert_eq!(m5.promotion_reason(end5, None, t0), None);
    }

    #[test]
    fn scenario_6_stale_pre_trial_passive_loss_with_clean_live_probes_never_flaps() {
        let t0 = Instant::now();
        let trial_started = t0 + Duration::from_secs(5);
        let stale_snap = rx_loss::DirectLossSnapshot {
            reason: rx_loss::DirectLossReason::SevereSingleWindow,
            loss_pct: 12.0,
            packets: 600,
            lost: 72,
            valid_windows: 1,
            lossy_windows: 1,
            updated_at: t0, // Closed BEFORE trial started (transient spike already healed)
        };
        let mut m = Measurements::default();
        let end = feed_pattern(
            &mut m,
            trial_started,
            Duration::from_millis(65),
            128,
            40.0,
            &[], // 0% live probe loss during the trial
            55.0,
            &[],
            false,
        );
        assert_eq!(
            m.promotion_reason(end, Some(stale_snap), trial_started),
            None,
            "healed transient passive spike must not promote when live probes are clean"
        );
    }

    #[test]
    fn scenario_7_residence_120s_three_healthy_return_windows_and_relay_degradation_override() {
        let own = WgKeypair::generate();
        let remote = WgKeypair::generate();
        let peer_id = ObjectId::new();
        let np: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": peer_id.to_hex(),
            "overlay_ip": "100.64.0.9",
            "wg_public_key": remote.public_base64(),
            "reachable": true,
        }))
        .unwrap();
        let peer = peer_config_from_netmap(&np).unwrap();
        let (out, _rx) = mpsc::channel(16);
        let ctx = OverlayRuntime::new_relay(
            own,
            out,
            Box::new(|_, _, _| Err(std::io::Error::other("no TUN"))),
            1280,
        )
        .with_org_primary(true);

        let t_prom = Instant::now();
        let original =
            Installed::base(peer.public_key, peer.overlay_ip, DirectTier::Public, t_prom);
        let mut trial = Trial {
            peer_id,
            peer,
            original,
            started: t_prom,
            phase: Phase::Finalized,
            conn: None,
            measurements: Measurements::default(),
            committed_since: Some(t_prom),
            promoted_at: Some(t_prom),
            promotion_reason: Some(PromotionReason::Loss),
            last_control: t_prom,
            return_id: None,
            return_retired: Vec::new(),
            return_started: None,
            next_return: t_prom + MIN_RESIDENCE,
            direct_refreshed: None,
            incumbent_is_relay: false,
            direct_shadow_retired: false,
            requested: None,
        };

        // At t = 60s (< 120s residence), relay is healthy -> must NOT return even if direct looks clean.
        let t_mid = t_prom + Duration::from_secs(60);
        let end_mid = feed_pattern(
            &mut trial.measurements,
            t_mid,
            Duration::from_millis(500),
            20,
            40.0,
            &[],
            55.0,
            &[],
            false,
        );
        assert!(
            !trial.return_allowed(&ctx, end_mid),
            "must hold during 120s residence while relay is healthy"
        );

        // After 120s residence, run 3 consecutive 10s return windows (20 probes each, 0% loss, 40ms <= 1.1*55ms).
        let t_res = t_prom + MIN_RESIDENCE;
        let w1_end = feed_pattern(
            &mut trial.measurements,
            t_res,
            Duration::from_millis(550),
            20,
            40.0,
            &[],
            55.0,
            &[],
            true,
        );
        assert_eq!(trial.measurements.healthy_return_windows, 1);
        assert!(
            !trial.return_allowed(&ctx, w1_end),
            "1 healthy window is not enough"
        );

        let w2_end = feed_pattern(
            &mut trial.measurements,
            w1_end + Duration::from_millis(550),
            Duration::from_millis(550),
            20,
            40.0,
            &[],
            55.0,
            &[],
            true,
        );
        assert_eq!(trial.measurements.healthy_return_windows, 2);
        assert!(
            !trial.return_allowed(&ctx, w2_end),
            "2 healthy windows are not enough"
        );

        // Inject a bad window (5% loss: 1/20 dropped) -> resets streak to 0!
        let w_bad_end = feed_pattern(
            &mut trial.measurements,
            w2_end + Duration::from_millis(550),
            Duration::from_millis(550),
            20,
            40.0,
            &[10],
            55.0,
            &[],
            true,
        );
        assert_eq!(trial.measurements.healthy_return_windows, 0);
        assert!(!trial.return_allowed(&ctx, w_bad_end));

        // Now 3 consecutive healthy windows (<= 1.0% loss and direct_rtt <= 1.10 * relay_rtt) -> return allowed!
        let mut cursor = w_bad_end + Duration::from_millis(550);
        for w in 1..=3 {
            let end = feed_pattern(
                &mut trial.measurements,
                cursor,
                Duration::from_millis(550),
                20,
                40.0,
                &[],
                55.0,
                &[],
                true,
            );
            assert_eq!(trial.measurements.healthy_return_windows, w);
            if w < 3 {
                assert!(!trial.return_allowed(&ctx, end));
            } else {
                assert!(
                    trial.return_allowed(&ctx, end),
                    "3 consecutive healthy windows after 120s residence must permit clean return"
                );
            }
            cursor = end + Duration::from_millis(550);
        }

        // Verify immediate residence override when promoted relay degrades (>= 5% passive ORG loss) BEFORE 120s!
        trial.measurements.reset_for_post_commit();
        let t_early = t_prom + Duration::from_secs(20);
        let end_early = feed_pattern(
            &mut trial.measurements,
            t_early,
            Duration::from_millis(500),
            9,
            40.0,
            &[],
            55.0,
            &[],
            false,
        );
        assert!(
            !trial.return_allowed(&ctx, end_early),
            "still inside residence"
        );
        // Feed 6 sweeps of 8% ORG loss into rx_loss -> triggers passive ORG degradation!
        ctx.shadow(|s| {
            let mut span = 10;
            let mut acc = 10;
            s.rx_loss.note(
                peer_id,
                rx_loss::Via::Org,
                (span, acc),
                t_prom + Duration::from_secs(1),
            );
            for i in 1..=6u64 {
                span += 500;
                acc += 460;
                s.rx_loss.note(
                    peer_id,
                    rx_loss::Via::Org,
                    (span, acc),
                    t_prom + Duration::from_secs(1 + 3 * i),
                );
            }
        });
        assert!(
            trial.relay_degraded(&ctx, end_early),
            "ORG >= 5% loss must mark promoted relay degraded"
        );
        assert!(
            trial.return_allowed(&ctx, end_early),
            "degraded relay must override 120s residence immediately"
        );
    }

    #[test]
    fn scenario_10_exponential_backoff_schedule_and_resets() {
        let own = WgKeypair::generate();
        let (out, _rx) = mpsc::channel(16);
        let ctx = OverlayRuntime::new_relay(
            own,
            out,
            Box::new(|_, _, _| Err(std::io::Error::other("no TUN"))),
            1280,
        )
        .with_org_primary(true);
        let mut engine = Engine::new();
        let peer = ObjectId::new();
        let t0 = Instant::now();

        let expected_secs = [60u64, 120, 240, 480, 480];
        let mut t = t0;
        for &secs in &expected_secs {
            engine.record_trial_failure(peer, true, t);
            assert!(engine.peer_in_backoff(&peer, t + Duration::from_secs(secs - 1)));
            assert!(!engine.peer_in_backoff(&peer, t + Duration::from_secs(secs)));
            t += Duration::from_secs(secs);
        }

        // Clean promotion resets backoff immediately.
        engine.record_trial_failure(peer, true, t);
        assert!(engine.peer_in_backoff(&peer, t + Duration::from_secs(479)));
        engine.clear_peer_backoff(peer);
        assert!(!engine.peer_in_backoff(&peer, t));

        // Sustained healthy direct (3 consecutive <= 1% windows after failure) resets loss-triggered backoff!
        engine.record_trial_failure(peer, true, t);
        engine.record_trial_failure(peer, true, t);
        assert!(engine.peer_in_backoff(&peer, t + Duration::from_secs(119)));
        ctx.shadow(|s| {
            let mut span = 100;
            let mut acc = 100;
            s.rx_loss.note(peer, rx_loss::Via::Direct, (span, acc), t);
            for i in 1..=3u64 {
                span += 1000;
                acc += 1000;
                s.rx_loss.note(
                    peer,
                    rx_loss::Via::Direct,
                    (span, acc),
                    t + Duration::from_secs(2 * i),
                );
            }
        });
        engine.reconcile_healthy_backoffs(&ctx, t + Duration::from_secs(6));
        assert!(
            !engine.peer_in_backoff(&peer, t + Duration::from_secs(6)),
            "sustained healthy direct after loss recovery must reset backoff"
        );
    }

    #[tokio::test]
    async fn scenario_11_backbone_only_and_secondary_org_never_request_direct_trials() {
        let own = WgKeypair::generate();
        let remote = WgKeypair::generate();
        let peer_id = ObjectId::new();
        let now = Instant::now();

        // Case A: backbone_only peer on primary org -> no direct trial requested.
        let np_backbone: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": peer_id.to_hex(),
            "overlay_ip": "100.64.0.2",
            "wg_public_key": remote.public_base64(),
            "reachable": true,
            "supports_org_relay": true,
            "backbone_only": true,
        }))
        .unwrap();
        let peers_bb = HashMap::from([(peer_id, np_backbone.clone())]);
        let peer_cfg = peer_config_from_netmap(&np_backbone).unwrap();
        let mut installed = HashMap::from([(
            peer_id,
            Installed::base(
                peer_cfg.public_key,
                peer_cfg.overlay_ip,
                DirectTier::Public,
                now,
            ),
        )]);
        let (out, mut rx) = mpsc::channel(16);
        let ctx_primary = OverlayRuntime::new_relay(
            own.clone(),
            out,
            Box::new(|_, _, _| Err(std::io::Error::other("no TUN"))),
            1280,
        )
        .with_org_primary(true);
        let mut discovery = super::super::super::orgrelay::discovery::Discovery::default();
        discovery
            .request(true, true, &peers_bb, &ctx_primary.outbound, now)
            .await;
        let ClientMsg::OverlayOrgRelayDiscover { request_id, .. } = rx.recv().await.unwrap() else {
            panic!("discovery");
        };
        let cand = OrgRelayCandidateWire {
            path: RelayPathWire::new(vec![ObjectId::new()]).unwrap(),
            requester_at_exit: false,
            endpoints: vec!["8.8.8.8:3478".into()],
        };
        assert_eq!(
            discovery.receive(&peers_bb, peer_id, request_id, vec![cand.clone()], 30, now),
            1
        );
        let mut engine = Engine::new();
        let (mut wg, _) = WgDevice::new(own.secret.clone());
        engine
            .tick_enabled(
                &ctx_primary,
                &mut wg,
                &peers_bb,
                &mut installed,
                &mut discovery,
                true,
                true,
            )
            .await;
        assert!(
            rx.try_recv().is_err(),
            "backbone_only direct peer must never emit OverlayPathTrialRequest"
        );

        // Case B: secondary org (`org_primary == false`) -> never emits OverlayPathTrialRequest.
        let np_normal: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": peer_id.to_hex(),
            "overlay_ip": "100.64.0.2",
            "wg_public_key": remote.public_base64(),
            "reachable": true,
            "supports_org_relay": true,
            "backbone_only": false,
        }))
        .unwrap();
        let peers_sec = HashMap::from([(peer_id, np_normal)]);
        let (out2, mut rx2) = mpsc::channel(16);
        let ctx_secondary = OverlayRuntime::new_relay(
            own.clone(),
            out2,
            Box::new(|_, _, _| Err(std::io::Error::other("no TUN"))),
            1280,
        )
        .with_org_primary(false);
        let mut discovery2 = super::super::super::orgrelay::discovery::Discovery::default();
        discovery2
            .request(true, true, &peers_sec, &ctx_secondary.outbound, now)
            .await;
        let ClientMsg::OverlayOrgRelayDiscover {
            request_id: req2, ..
        } = rx2.recv().await.unwrap()
        else {
            panic!("discovery2");
        };
        assert_eq!(
            discovery2.receive(&peers_sec, peer_id, req2, vec![cand], 30, now),
            1
        );
        let mut engine2 = Engine::new();
        engine2
            .tick_enabled(
                &ctx_secondary,
                &mut wg,
                &peers_sec,
                &mut installed,
                &mut discovery2,
                true,
                true,
            )
            .await;
        assert!(
            rx2.try_recv().is_err(),
            "secondary org must never emit OverlayPathTrialRequest"
        );
    }

    #[test]
    fn scenario_12_legacy_v71_standard_disco_echoes_match_multi_inflight_probes_and_rtt_win() {
        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let direct_dst: SocketAddr = "198.51.100.1:41641".parse().unwrap();
        let relay_dst: SocketAddr = "198.51.100.2:3478".parse().unwrap();
        let t0 = Instant::now();
        let mut m = Measurements::default();

        // Dispatch 8 concurrent standard 85-byte Disco PING frames (v7.1 wire format).
        let mut frames = Vec::new();
        for i in 0..8u64 {
            let at = t0 + Duration::from_millis(i * 65);
            let (mut d, df) = m.frame(&kp_a, kp_b.public.as_bytes(), at);
            assert_eq!(df.len(), disco::FRAME_LEN);
            d.dst = Some(direct_dst);
            let (mut r, rf) = m.frame(&kp_a, kp_b.public.as_bytes(), at);
            assert_eq!(rf.len(), disco::FRAME_LEN);
            r.dst = Some(relay_dst);
            let dn = d.nonce;
            let rn = r.nonce;
            m.push_round(d, r);
            frames.push((at, dn, rn));
        }

        // Legacy v7.1 responder echoes pongs back out of order -> each matches its exact nonce!
        for &(at, dn, rn) in frames.iter().rev() {
            m.pong(
                ProbePath::Direct,
                kp_b.public.as_bytes(),
                &disco::DiscoInbound {
                    sender: *kp_b.public.as_bytes(),
                    nonce: dn,
                    src: direct_dst,
                    observed: None,
                    at: at + Duration::from_millis(40),
                },
            );
            m.pong(
                ProbePath::Relay,
                kp_b.public.as_bytes(),
                &disco::DiscoInbound {
                    sender: *kp_b.public.as_bytes(),
                    nonce: rn,
                    src: relay_dst,
                    observed: None,
                    at: at + Duration::from_millis(55),
                },
            );
        }
        m.finish(t0 + Duration::from_millis(600));
        assert!(m.in_flight.is_empty());
        assert_eq!(m.samples.len(), 8);
        assert_eq!(m.windows.len(), 8);
        assert_eq!(m.medians(), (Some(40.0), Some(55.0)));
    }

    #[test]
    fn fast_probing_holds_later_completed_rounds_behind_earlier_timeouts_and_counts_relay_losses() {
        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let direct_dst: SocketAddr = "198.51.100.11:41641".parse().unwrap();
        let relay_dst: SocketAddr = "198.51.100.12:3478".parse().unwrap();
        let t0 = Instant::now();
        let mut m = Measurements::default();

        // Dispatch 12 paired probes (0..12) paced at 75ms:
        // - Probes 0..3: direct responds in 100ms, relay DROPS (times out at +900ms).
        // - Probes 3..12 (9 probes): direct responds in 100ms, relay responds quickly in 50ms
        //   (would pass the 9-probe RTT win if appended out of send order!).
        let mut sent = Vec::new();
        for i in 0..12u64 {
            let at = t0 + Duration::from_millis(i * 75);
            let (mut d, _) = m.frame(&kp_a, kp_b.public.as_bytes(), at);
            d.dst = Some(direct_dst);
            let (mut r, _) = m.frame(&kp_a, kp_b.public.as_bytes(), at);
            r.dst = Some(relay_dst);
            let (dn, rn) = (d.nonce, r.nonce);
            m.push_round(d, r);
            sent.push((i, at, dn, rn));
        }

        for &(i, at, dn, rn) in &sent {
            m.pong(
                ProbePath::Direct,
                kp_b.public.as_bytes(),
                &disco::DiscoInbound {
                    sender: *kp_b.public.as_bytes(),
                    nonce: dn,
                    src: direct_dst,
                    observed: None,
                    at: at + Duration::from_millis(100),
                },
            );
            if i >= 3 {
                m.pong(
                    ProbePath::Relay,
                    kp_b.public.as_bytes(),
                    &disco::DiscoInbound {
                        sender: *kp_b.public.as_bytes(),
                        nonce: rn,
                        src: relay_dst,
                        observed: None,
                        at: at + Duration::from_millis(50),
                    },
                );
            }
        }

        // Before probe 0 times out (+880ms < +900ms): all 9 fast probes 3..11 are done,
        // yet MUST remain held behind unresolved probe 0 so promotion cannot happen!
        let t_before = t0 + Duration::from_millis(880);
        m.finish(t_before);
        assert_eq!(m.in_flight.len(), 12);
        assert!(m.samples.is_empty());
        assert!(m.windows.is_empty());
        assert!(!m.rtt_ready(t_before));
        assert_eq!(m.promotion_reason(t_before, None, t0), None);

        // At +980ms: probes 0 (+900ms) and 1 (+975ms) have timed out, probe 2 (+1050ms)
        // is still unresolved -> only probes 0 and 1 advance; 3..11 stay held behind probe 2.
        let t_mid = t0 + Duration::from_millis(980);
        m.finish(t_mid);
        assert_eq!(m.samples.len(), 2);
        assert!(m.samples.iter().all(|s| s.0.is_some() && s.1.is_none()));
        assert_eq!(m.in_flight.len(), 10);
        assert_eq!(m.promotion_reason(t_mid, None, t0), None);

        // At +1060ms: probe 2 has expired -> contiguous prefix 2..11 drains in strict send order,
        // putting all 3 relay losses into the denominator (3/12 = 25% > 1.5%), blocking promotion!
        let t_after = t0 + Duration::from_millis(1060);
        m.finish(t_after);
        assert!(m.in_flight.is_empty());
        assert_eq!(m.samples.len(), 12);
        assert_eq!(m.samples.iter().filter(|s| s.1.is_none()).count(), 3);
        assert!(
            m.samples
                .iter()
                .take(3)
                .all(|s| s.0.is_some() && s.1.is_none()),
            "probes 0..2 relay timeouts must enter samples first in strict send order"
        );
        assert!(
            m.samples
                .iter()
                .skip(3)
                .all(|s| s.0.is_some() && s.1.is_some()),
            "probes 3..11 must follow in strict send order"
        );
        assert!(!m.rtt_ready(t_after));
        assert_eq!(
            m.promotion_reason(t_after, None, t0),
            None,
            "3/12 relay losses must stay in the denominator and block RTT promotion"
        );

        // Contrast: if earlier probes 0..3 arrive late (still within 900ms) with clean fast RTT,
        // rounds stay held until 0..3 arrive, then drain contiguously and qualify under RTT.
        let mut m_clean = Measurements::default();
        let mut clean_sent = Vec::new();
        for i in 0..9u64 {
            let at = t0 + Duration::from_millis(i * 75);
            let (mut d, _) = m_clean.frame(&kp_a, kp_b.public.as_bytes(), at);
            d.dst = Some(direct_dst);
            let (mut r, _) = m_clean.frame(&kp_a, kp_b.public.as_bytes(), at);
            r.dst = Some(relay_dst);
            let (dn, rn) = (d.nonce, r.nonce);
            m_clean.push_round(d, r);
            clean_sent.push((i, at, dn, rn));
        }
        // Deliver probes 3..9 first, leaving 0..3 pending.
        for &(i, at, dn, rn) in &clean_sent {
            m_clean.pong(
                ProbePath::Direct,
                kp_b.public.as_bytes(),
                &disco::DiscoInbound {
                    sender: *kp_b.public.as_bytes(),
                    nonce: dn,
                    src: direct_dst,
                    observed: None,
                    at: at + Duration::from_millis(100),
                },
            );
            if i >= 3 {
                m_clean.pong(
                    ProbePath::Relay,
                    kp_b.public.as_bytes(),
                    &disco::DiscoInbound {
                        sender: *kp_b.public.as_bytes(),
                        nonce: rn,
                        src: relay_dst,
                        observed: None,
                        at: at + Duration::from_millis(50),
                    },
                );
            }
        }
        m_clean.finish(t0 + Duration::from_millis(700));
        assert!(m_clean.samples.is_empty());
        assert_eq!(
            m_clean.promotion_reason(t0 + Duration::from_millis(700), None, t0),
            None
        );
        // Now deliver probes 0..3 relay pongs cleanly within timeout -> all 9 drain and qualify!
        for &(i, at, _, rn) in &clean_sent[..3] {
            assert!(i < 3);
            m_clean.pong(
                ProbePath::Relay,
                kp_b.public.as_bytes(),
                &disco::DiscoInbound {
                    sender: *kp_b.public.as_bytes(),
                    nonce: rn,
                    src: relay_dst,
                    observed: None,
                    at: at + Duration::from_millis(50),
                },
            );
        }
        let t_clean = t0 + Duration::from_millis(750);
        m_clean.finish(t_clean);
        assert!(m_clean.in_flight.is_empty());
        assert_eq!(m_clean.samples.len(), 9);
        assert_eq!(
            m_clean.promotion_reason(t_clean, None, t0),
            Some(PromotionReason::Rtt)
        );
    }

    #[tokio::test]
    async fn fast_probe_tick_dispatches_at_most_one_pair_per_trial_even_after_long_gap() {
        let own = WgKeypair::generate();
        let (out, _rx) = mpsc::channel(16);
        let ctx = OverlayRuntime::new_relay(
            own.clone(),
            out,
            Box::new(|_, _, _| Err(std::io::Error::other("no TUN"))),
            1280,
        )
        .with_org_primary(true);
        let (mut wg, _) = WgDevice::new(own.secret.clone());
        let mut discovery = super::super::super::orgrelay::discovery::Discovery::default();
        let mut engine = Engine::new();
        let mut peers = HashMap::new();
        let mut installed = HashMap::new();
        let now = Instant::now();

        let mut trial_ids = Vec::new();
        for idx in 0..2u8 {
            let peer_kp = WgKeypair::generate();
            let peer_id = ObjectId::new();
            let trial_id = ObjectId::new();
            let ip = format!("100.64.0.{}", 20 + idx);
            let np: NetmapPeer = serde_json::from_value(serde_json::json!({
                "node_id": peer_id.to_hex(),
                "overlay_ip": ip,
                "wg_public_key": peer_kp.public_base64(),
                "reachable": true,
                "supports_org_relay": true,
                "backbone_only": false,
            }))
            .unwrap();
            let cfg = peer_config_from_netmap(&np).unwrap();
            let orig = Installed::base(cfg.public_key, cfg.overlay_ip, DirectTier::Public, now);
            peers.insert(peer_id, np);
            installed.insert(peer_id, orig.clone());

            // Mark direct peer as passive loss suspect so `uses_fast_loss_probing` is true.
            ctx.shadow(|s| {
                s.rx_loss.note_with_gen(
                    peer_id,
                    rx_loss::Via::Direct,
                    orig.carrier_gen,
                    (100, 100),
                    now - Duration::from_secs(12),
                );
                s.rx_loss.note_with_gen(
                    peer_id,
                    rx_loss::Via::Direct,
                    orig.carrier_gen,
                    (700, 620),
                    now - Duration::from_secs(2),
                );
            });
            assert!(
                ctx.shadow(|s| s.rx_loss.direct_loss_suspect_at(&peer_id, now))
                    .flatten()
                    .is_some()
            );

            let mut measurements = Measurements::default();
            // Simulate a 5-second delayed tick (previously would burst up to 6 pairs with inline sleeps!).
            measurements.last_round = Some(now - Duration::from_secs(5));
            engine.trials.insert(
                trial_id,
                Trial {
                    peer_id,
                    peer: cfg,
                    original: orig,
                    started: now,
                    phase: Phase::Measuring,
                    conn: None,
                    measurements,
                    committed_since: None,
                    promoted_at: None,
                    promotion_reason: None,
                    last_control: now,
                    return_id: None,
                    return_retired: Vec::new(),
                    return_started: None,
                    next_return: now,
                    direct_refreshed: None,
                    incumbent_is_relay: false,
                    direct_shadow_retired: false,
                    requested: None,
                },
            );
            trial_ids.push(trial_id);
        }

        // Single tick after a 5s gap MUST dispatch at most 1 pair per trial with zero inline sleep!
        let tick_start = Instant::now();
        engine
            .tick_enabled(&ctx, &mut wg, &peers, &mut installed, &mut discovery, true, true)
            .await;
        assert!(
            tick_start.elapsed() < Duration::from_millis(200),
            "single tick must remain bounded without inline catch-up sleeps"
        );
        for &tid in &trial_ids {
            let t = &engine.trials[&tid];
            assert_eq!(
                t.measurements.next_round_id, 1,
                "single tick after 5s gap must dispatch at most 1 probe pair per trial"
            );
            assert_eq!(t.measurements.in_flight.len(), 1);
        }

        // Immediate follow-up tick before LOSS_PROBE_GAP (65ms) must dispatch 0 additional pairs.
        engine
            .tick_enabled(&ctx, &mut wg, &peers, &mut installed, &mut discovery, true, true)
            .await;
        for &tid in &trial_ids {
            let t = &engine.trials[&tid];
            assert_eq!(
                t.measurements.next_round_id, 1,
                "tick inside LOSS_PROBE_GAP must dispatch 0 additional pairs"
            );
        }

        // Simulate another long elapsed gap (3s) -> next single tick dispatches exactly 1 more pair.
        for &tid in &trial_ids {
            engine.trials.get_mut(&tid).unwrap().measurements.last_round =
                Some(Instant::now() - Duration::from_secs(3));
        }
        engine
            .tick_enabled(&ctx, &mut wg, &peers, &mut installed, &mut discovery, true, true)
            .await;
        for &tid in &trial_ids {
            let t = &engine.trials[&tid];
            assert_eq!(
                t.measurements.next_round_id, 2,
                "subsequent tick after another long gap must still dispatch at most 1 pair"
            );
        }
    }
}
