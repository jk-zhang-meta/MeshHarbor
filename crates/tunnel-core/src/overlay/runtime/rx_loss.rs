//! Passive loss of the WG stream each peer sends us, per health sweep, from
//! the counters the data plane books ([`WgDevice::peer_rx_loss`]). Four
//! outputs: a 10-minute "loss by carrier" summary line, a shadow verdict when
//! an ORG carrier loses heavily, closed ORG windows that lost at least
//! [`REPORT_PCT`] for the server (`rc:overlay.org_relay_loss`), and a
//! multi-window `DIRECT_SUSPECT` detector for bilateral loss-aware path trials
//! ([`super::path_trial`]).
//!
//! Why: on the field's org-relay leg (2026-10-26, HK↔Tokyo through the Isvoro
//! relay) 7–10% of the packets were lost on the way into the relay and the pair
//! carried ~2 Mbit/s, while DERP through the same host carried 23–33. Equally,
//! direct P2P paths suffering 3–7% UDP packet loss at ~40 ms RTT stayed trapped
//! on direct while a clean regional UDP org relay sat unused.
//!
//! A peer's packets are bucketed and fenced by `(peer, via, carrier_gen)` so
//! carrier switches (`Direct <-> Org <-> Derp`) and WG rekeys / counter resets
//! cleanly close the previous window and discard ambiguous transition deltas
//! rather than attributing them as packet loss.
use super::*;
use std::collections::VecDeque;

/// Health sweeps per ORG verdict window (the sweep runs every 5 s).
const WINDOW_SWEEPS: u8 = 6;
/// A window short of [`MIN_PACKETS`] stays open up to this many sweeps
/// (10 min), so a light stream is judged too: ~3.3 min at 5 packets/s. A run
/// of its latest sweeps that clearly loses ([`clearly_lossy`]) is judged
/// before that, on its own.
const MAX_WINDOW_SWEEPS: u8 = 120;
/// Packets the peer must have sent in a window before its loss is judged.
const MIN_PACKETS: u64 = 1000;
/// The loss at which an ORG window counts as lossy. Loss-based TCP over a
/// 50 ms path is held near 1.4 Mbit/s at 3% and 0.7 Mbit/s at 8% (Mathis;
/// `netstack_tcp_lossy_rto_matrix`), so 5% is already a crippled carrier.
const LOSSY_PCT: f64 = 5.0;
/// The loss at which a closed ORG window is reported. Below the server's own
/// threshold on purpose, so that threshold can move without a client roll.
const REPORT_PCT: f64 = 1.0;
/// Reports held between two drains; the oldest go first.
const MAX_REPORTS: usize = 64;
/// Per-peer spacing of the shadow verdict's log line.
const LOG_EVERY: Duration = Duration::from_secs(60);
/// A peer not read for this long is forgotten.
const FORGET_AFTER: Duration = Duration::from_secs(600);

/// Non-overlapping direct loss window minimum span for heavy traffic.
const DIRECT_WINDOW_MIN: Duration = Duration::from_secs(2);
/// Maximum time a moderate-traffic direct window accumulates before closing
/// (if >= [`DIRECT_MODERATE_MIN_PACKETS`]) or discarding as idle/sparse.
const DIRECT_WINDOW_MAX: Duration = Duration::from_secs(10);
/// Authenticated packet span for fast 2 s direct window closure.
const DIRECT_FAST_MIN_PACKETS: u64 = 1000;
/// Minimum packet span for a moderate-traffic 10 s direct window.
const DIRECT_MODERATE_MIN_PACKETS: u64 = 200;
/// Minimum packet span required for a single-window severe (>= 10%) trigger.
const DIRECT_SEVERE_MIN_PACKETS: u64 = 500;
/// Persistent moderate direct loss threshold (%): >= 3.0% in 3 of last 4 windows.
const DIRECT_MODERATE_LOSS_PCT: f64 = 3.0;
/// Persistent serious direct loss threshold (%): >= 5.0% in 2 consecutive windows.
const DIRECT_SERIOUS_LOSS_PCT: f64 = 5.0;
/// Severe single-window direct loss threshold (%): >= 10.0% in 1 window (>= 500 pkts).
const DIRECT_SEVERE_LOSS_PCT: f64 = 10.0;
/// Healthy direct window ceiling (%) for sustained-healthy recovery tracking.
const DIRECT_HEALTHY_LOSS_PCT: f64 = 1.0;
/// Consecutive healthy direct windows required to reset failed-trial backoff.
const DIRECT_SUSTAINED_HEALTHY_WINDOWS: u8 = 3;
/// Number of recent valid non-overlapping direct windows retained per peer.
const DIRECT_HISTORY_WINDOWS: usize = 4;
/// Validity window of a [`DirectLossSnapshot`] without newer traffic.
const DIRECT_SUSPECT_TTL: Duration = Duration::from_secs(120);
/// Validity window of a passive ORG degradation (>= 5%) reading for residence override.
const ORG_DEGRADED_TTL: Duration = Duration::from_secs(60);
/// Physically implausible single-interval counter span jump (counter wrap/corrupt).
const MAX_PLAUSIBLE_SWEEP_SPAN: u64 = 100_000_000;
/// Large span jump with almost zero accepted packets indicates counter discontinuity.
const ANOMALOUS_SPARSE_JUMP_SPAN: u64 = 1_000_000;
const ANOMALOUS_SPARSE_JUMP_MAX_ACCEPTED: u64 = 64;

/// `OVERLAY_ORG_LOSS_REPORT=0|false|no|off` stops the reports; the summary
/// line and the shadow verdict stay. Default ON.
pub(super) fn report_enabled() -> bool {
    crate::env::flag("OVERLAY_ORG_LOSS_REPORT", true)
}

/// What carries our side of a pair, for the summary's buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Via {
    Direct,
    Turn,
    Org,
    Derp,
}

impl Via {
    const ALL: [Via; 4] = [Via::Direct, Via::Turn, Via::Org, Via::Derp];

    pub(super) fn of(is_direct: bool, relay: Option<RelayKind>) -> Self {
        match (is_direct, relay) {
            (true, _) => Via::Direct,
            (false, Some(RelayKind::Org)) => Via::Org,
            (false, Some(RelayKind::Derp)) => Via::Derp,
            (false, _) => Via::Turn,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Via::Direct => "direct",
            Via::Turn => "turn",
            Via::Org => "org",
            Via::Derp => "derp",
        }
    }
}

/// Why a direct peer is flagged as suffering verified passive packet loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirectLossReason {
    /// >= 3.0% loss in at least 3 of the last 4 valid non-overlapping windows.
    PersistentModerate,
    /// >= 5.0% loss in 2 consecutive valid non-overlapping windows.
    PersistentSerious,
    /// >= 10.0% loss in 1 sufficiently populated window (>= 500 packets).
    SevereSingleWindow,
}

/// Verified passive direct-path loss snapshot exposed to [`super::path_trial`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct DirectLossSnapshot {
    pub(super) reason: DirectLossReason,
    /// Aggregate loss percentage across the triggering valid window(s).
    pub(super) loss_pct: f64,
    /// Total authenticated counter span across the triggering window(s).
    pub(super) packets: u64,
    /// Total lost packets (`span - accepted`) across the triggering window(s).
    pub(super) lost: u64,
    /// Number of valid windows currently in the rolling history (`1..=4`).
    pub(super) valid_windows: u8,
    /// Number of windows in the rolling history with loss >= 3.0%.
    pub(super) lossy_windows: u8,
    /// Timestamp when the latest valid window closed.
    pub(super) updated_at: Instant,
}

#[derive(Clone, Copy, Debug)]
struct PrevSample {
    via: Via,
    carrier_gen: u64,
    span: u64,
    accepted: u64,
    at: Instant,
}

#[derive(Clone, Copy, Debug)]
struct DirectOpenWindow {
    started_at: Instant,
    span: u64,
    accepted: u64,
}

#[derive(Clone, Copy, Debug)]
struct DirectClosedWindow {
    packets: u64,
    lost: u64,
    loss_pct: f64,
    closed_at: Instant,
}

#[derive(Default, Debug)]
struct DirectTracker {
    open: Option<DirectOpenWindow>,
    recent: VecDeque<DirectClosedWindow>,
    suspect: Option<DirectLossSnapshot>,
    consecutive_healthy: u8,
    healthy_streak_started: Option<Instant>,
    last_healthy_at: Option<Instant>,
}

impl DirectTracker {
    fn reset_open(&mut self) {
        self.open = None;
    }

    fn note_delta(&mut self, ds: u64, da: u64, prev_at: Instant, now: Instant) {
        if ds == 0 && da == 0 {
            if let Some(open) = self.open
                && now.saturating_duration_since(open.started_at) >= DIRECT_WINDOW_MAX
            {
                self.open = None;
                if open.span >= DIRECT_MODERATE_MIN_PACKETS {
                    self.close_window(open, now);
                }
            }
            return;
        }
        let open = self.open.get_or_insert(DirectOpenWindow {
            started_at: prev_at,
            span: 0,
            accepted: 0,
        });
        open.span = open.span.saturating_add(ds);
        open.accepted = open.accepted.saturating_add(da);
        let elapsed = now.saturating_duration_since(open.started_at);
        if elapsed >= DIRECT_WINDOW_MIN && open.span >= DIRECT_FAST_MIN_PACKETS {
            let closed = self.open.take().unwrap();
            self.close_window(closed, now);
        } else if elapsed >= DIRECT_WINDOW_MAX {
            let closed = self.open.take().unwrap();
            if closed.span >= DIRECT_MODERATE_MIN_PACKETS {
                self.close_window(closed, now);
            }
        }
    }

    fn close_window(&mut self, open: DirectOpenWindow, now: Instant) {
        let packets = open.span;
        if packets == 0 {
            return;
        }
        let lost = packets.saturating_sub(open.accepted);
        let loss_pct = lost as f64 * 100.0 / packets as f64;
        if loss_pct <= DIRECT_HEALTHY_LOSS_PCT {
            if self.consecutive_healthy == 0 {
                self.healthy_streak_started = Some(now);
            }
            self.consecutive_healthy = self.consecutive_healthy.saturating_add(1);
            self.last_healthy_at = Some(now);
        } else {
            self.consecutive_healthy = 0;
            self.healthy_streak_started = None;
        }
        if self.recent.len() == DIRECT_HISTORY_WINDOWS {
            self.recent.pop_front();
        }
        self.recent.push_back(DirectClosedWindow {
            packets,
            lost,
            loss_pct,
            closed_at: now,
        });
        self.suspect = self.evaluate_suspect();
    }

    fn evaluate_suspect(&self) -> Option<DirectLossSnapshot> {
        let latest = self.recent.back()?;
        let valid_windows = self.recent.len() as u8;
        let lossy_windows = self
            .recent
            .iter()
            .filter(|w| w.loss_pct >= DIRECT_MODERATE_LOSS_PCT)
            .count() as u8;

        // Rule 3: Severe loss >= 10.0% in 1 sufficiently populated window (>= 500 packets).
        if latest.packets >= DIRECT_SEVERE_MIN_PACKETS && latest.loss_pct >= DIRECT_SEVERE_LOSS_PCT
        {
            return Some(DirectLossSnapshot {
                reason: DirectLossReason::SevereSingleWindow,
                loss_pct: latest.loss_pct,
                packets: latest.packets,
                lost: latest.lost,
                valid_windows,
                lossy_windows,
                updated_at: latest.closed_at,
            });
        }

        // Rule 2: Persistent serious loss >= 5.0% in 2 consecutive valid windows.
        if self.recent.len() >= 2
            && self
                .recent
                .iter()
                .rev()
                .take(2)
                .all(|w| w.loss_pct >= DIRECT_SERIOUS_LOSS_PCT)
        {
            let (packets, lost) = self.recent.iter().rev().take(2).fold((0u64, 0u64), |a, w| {
                (a.0.saturating_add(w.packets), a.1.saturating_add(w.lost))
            });
            let loss_pct = lost as f64 * 100.0 / packets.max(1) as f64;
            return Some(DirectLossSnapshot {
                reason: DirectLossReason::PersistentSerious,
                loss_pct,
                packets,
                lost,
                valid_windows,
                lossy_windows,
                updated_at: latest.closed_at,
            });
        }

        // Rule 1: Persistent moderate loss >= 3.0% in 3 of last 4 valid windows.
        if lossy_windows >= 3 {
            let (packets, lost) = self
                .recent
                .iter()
                .filter(|w| w.loss_pct >= DIRECT_MODERATE_LOSS_PCT)
                .fold((0u64, 0u64), |a, w| {
                    (a.0.saturating_add(w.packets), a.1.saturating_add(w.lost))
                });
            let loss_pct = lost as f64 * 100.0 / packets.max(1) as f64;
            return Some(DirectLossSnapshot {
                reason: DirectLossReason::PersistentModerate,
                loss_pct,
                packets,
                lost,
                valid_windows,
                lossy_windows,
                updated_at: latest.closed_at,
            });
        }

        None
    }
}

/// The latest run of at least [`WINDOW_SWEEPS`] sweeps in `window` whose loss
/// is clearly over [`LOSSY_PCT`], as `(span, accepted)`: the shortest such
/// run, so the clean sweeps before a relay turned lossy do not dilute it.
fn clearly_lossy(window: &VecDeque<(u64, u64)>) -> Option<(u64, u64)> {
    let (mut s, mut a) = (0u64, 0u64);
    for (i, (ds, da)) in window.iter().rev().enumerate() {
        (s, a) = (s + ds, a + da);
        if i + 1 >= usize::from(WINDOW_SWEEPS)
            && crate::loss::loss_clearly_at_least(s, s.saturating_sub(a), LOSSY_PCT)
        {
            return Some((s, a));
        }
    }
    None
}

/// The share of `span` packets that never arrived, once `span` is big enough
/// to judge. A window can read slightly negative (a late packet of the last
/// one); that is no loss.
pub(super) fn loss_pct(span: u64, accepted: u64) -> Option<f64> {
    (span >= MIN_PACKETS).then(|| span.saturating_sub(accepted) as f64 * 100.0 / span as f64)
}

#[derive(Default)]
pub(super) struct RxLoss {
    /// Each peer's last cumulative `(via, carrier_gen, span, accepted, at)`.
    prev: HashMap<ObjectId, PrevSample>,
    /// The open ORG verdict window per peer: each sweep's `(span, accepted)`.
    win: HashMap<ObjectId, VecDeque<(u64, u64)>>,
    /// Separate non-overlapping passive Direct loss detector per peer.
    direct: HashMap<ObjectId, DirectTracker>,
    /// Latest serious ORG loss (>= 5%) per peer for residence override.
    org_degraded: HashMap<ObjectId, (f64, Instant)>,
    /// `(span, accepted)` per [`Via`] since the last summary.
    by: [(u64, u64); 4],
    /// ORG windows judged lossy since the last summary.
    lossy: u64,
    last_log: HashMap<ObjectId, Instant>,
    /// Closed ORG windows to report, `(peer, packets, lost)`.
    reports: Vec<(ObjectId, u64, u64)>,
}

impl RxLoss {
    /// One sweep's reading for `peer`: its cumulative counters and what our
    /// side rides. Returns the loss of an ORG window that just closed lossy.
    #[cfg(test)]
    pub(super) fn note(
        &mut self,
        peer: ObjectId,
        via: Via,
        counters: (u64, u64),
        now: Instant,
    ) -> Option<f64> {
        let carrier_gen = self.prev.get(&peer).map_or(0, |p| p.carrier_gen);
        self.note_with_gen(peer, via, carrier_gen, counters, now)
    }

    /// Generation-fenced sweep reading for `(peer, via, carrier_gen)`.
    /// Carrier switches (`Direct <-> Org <-> Derp`), generation changes
    /// (rekeys/roams/reinstalls), or implausible counter jumps cleanly close
    /// the prior open window and discard ambiguous transition deltas.
    pub(super) fn note_with_gen(
        &mut self,
        peer: ObjectId,
        via: Via,
        carrier_gen: u64,
        (span, accepted): (u64, u64),
        now: Instant,
    ) -> Option<f64> {
        let prev = self.prev.insert(
            peer,
            PrevSample {
                via,
                carrier_gen,
                span,
                accepted,
                at: now,
            },
        )?;
        let stale_gap = now.saturating_duration_since(prev.at) >= FORGET_AFTER;
        let via_changed = prev.via != via;
        let gen_changed = prev.carrier_gen != carrier_gen;
        let counter_reset = span < prev.span || accepted < prev.accepted;
        if stale_gap || via_changed || gen_changed || counter_reset {
            self.fence_peer(&peer, stale_gap || via_changed || gen_changed);
            return None;
        }
        let (ds, da) = (span - prev.span, accepted - prev.accepted);
        let counter_discontinuity = (ds > 0 && da == 0)
            || ds > MAX_PLAUSIBLE_SWEEP_SPAN
            || (ds > ANOMALOUS_SPARSE_JUMP_SPAN && da < ANOMALOUS_SPARSE_JUMP_MAX_ACCEPTED);
        if counter_discontinuity {
            self.fence_peer(&peer, false);
            return None;
        }

        let bucket = &mut self.by[via as usize];
        bucket.0 += ds;
        bucket.1 += da;

        match via {
            Via::Direct => {
                self.win.remove(&peer);
                self.org_degraded.remove(&peer);
                self.direct
                    .entry(peer)
                    .or_default()
                    .note_delta(ds, da, prev.at, now);
                None
            }
            Via::Org => {
                self.direct.remove(&peer);
                let w = self.win.entry(peer).or_default();
                w.push_back((ds, da));
                if w.len() < usize::from(WINDOW_SWEEPS) {
                    return None;
                }
                let (ts, ta) = w.iter().fold((0, 0), |(s, a), (ds, da)| (s + ds, a + da));
                let early = clearly_lossy(w);
                if early.is_none() && ts < MIN_PACKETS && w.len() < usize::from(MAX_WINDOW_SWEEPS) {
                    return None;
                }
                w.clear();
                let (ws, wa) = early.unwrap_or((ts, ta));
                let judged = loss_pct(ws, wa)
                    .or_else(|| early.map(|_| ws.saturating_sub(wa) as f64 * 100.0 / ws as f64));
                if judged.is_some_and(|p| p >= REPORT_PCT) {
                    if self.reports.len() == MAX_REPORTS {
                        self.reports.remove(0);
                    }
                    self.reports.push((peer, ws, ws.saturating_sub(wa)));
                }
                let pct = judged.filter(|p| *p >= LOSSY_PCT)?;
                self.lossy += 1;
                self.org_degraded.insert(peer, (pct, now));
                if self
                    .last_log
                    .get(&peer)
                    .is_none_or(|&t| now.duration_since(t) >= LOG_EVERY)
                {
                    self.last_log.insert(peer, now);
                    info!(
                        peer = %peer, loss_pct = format!("{pct:.1}"), packets = ws,
                        "overlay relay[loss-shadow]: the ORG carrier lost this share of the peer's \
                         packets over ~30 s (longer for a light stream), a lossy relay path where DERP \
                         may carry the pair better \
                         (reported for the server to judge; rate-limited 1/min/peer)"
                    );
                }
                Some(pct)
            }
            Via::Turn | Via::Derp => {
                self.win.remove(&peer);
                self.direct.remove(&peer);
                self.org_degraded.remove(&peer);
                None
            }
        }
    }

    fn fence_peer(&mut self, peer: &ObjectId, clear_carrier_history: bool) {
        self.win.remove(peer);
        if clear_carrier_history {
            self.direct.remove(peer);
            self.org_degraded.remove(peer);
        } else if let Some(d) = self.direct.get_mut(peer) {
            d.reset_open();
        }
    }

    /// Query whether `peer` currently exhibits verified passive direct-path loss
    /// (for bilateral loss-aware path trials and runtime diagnostics).
    #[allow(dead_code)]
    pub(super) fn direct_loss_suspect(&self, peer: &ObjectId) -> Option<DirectLossSnapshot> {
        self.direct_loss_suspect_at(peer, Instant::now())
    }

    /// Deterministic clock-injected variant of [`Self::direct_loss_suspect`].
    pub(super) fn direct_loss_suspect_at(
        &self,
        peer: &ObjectId,
        now: Instant,
    ) -> Option<DirectLossSnapshot> {
        self.direct.get(peer).and_then(|d| {
            d.suspect
                .filter(|s| now.saturating_duration_since(s.updated_at) <= DIRECT_SUSPECT_TTL)
        })
    }

    /// True when `peer`'s direct path has produced at least
    /// [`DIRECT_SUSTAINED_HEALTHY_WINDOWS`] consecutive valid windows with
    /// `<= 1.0%` loss since `since`, with no active direct loss suspect.
    pub(super) fn direct_sustained_healthy_since(
        &self,
        peer: &ObjectId,
        since: Instant,
        now: Instant,
    ) -> bool {
        let Some(d) = self.direct.get(peer) else {
            return false;
        };
        if self.direct_loss_suspect_at(peer, now).is_some() {
            return false;
        }
        d.consecutive_healthy >= DIRECT_SUSTAINED_HEALTHY_WINDOWS
            && d.healthy_streak_started.is_some_and(|at| at >= since)
            && d.last_healthy_at
                .is_some_and(|at| now.saturating_duration_since(at) <= DIRECT_SUSPECT_TTL)
    }

    /// Returns the loss percentage of a recent serious (>= 5.0%) ORG window
    /// closed at or after `since` (used to override minimum residence on a
    /// degraded promoted org relay).
    pub(super) fn org_degraded_since(
        &self,
        peer: &ObjectId,
        since: Instant,
        now: Instant,
    ) -> Option<f64> {
        self.org_degraded.get(peer).and_then(|&(pct, at)| {
            (at >= since && now.saturating_duration_since(at) <= ORG_DEGRADED_TTL).then_some(pct)
        })
    }

    /// The ORG windows closed since the last call that lost at least
    /// [`REPORT_PCT`], as `(peer, packets, lost)`.
    pub(super) fn take_reports(&mut self) -> Vec<(ObjectId, u64, u64)> {
        std::mem::take(&mut self.reports)
    }

    /// The period's summary, `direct 0.10% of 52000, org 7.40% of 31000
    /// (lossy org windows: 4)`, and a fresh period. Peers no longer read are
    /// forgotten.
    pub(super) fn summary(&mut self, now: Instant) -> String {
        let buckets = Via::ALL
            .iter()
            .filter_map(|&v| {
                let (s, a) = self.by[v as usize];
                (s > 0).then(|| {
                    let lost = s.saturating_sub(a) as f64 * 100.0 / s as f64;
                    format!("{} {lost:.2}% of {s}", v.as_str())
                })
            })
            .collect::<Vec<_>>();
        self.by = [(0, 0); 4];
        let lossy = std::mem::take(&mut self.lossy);
        self.prev
            .retain(|_, p| now.saturating_duration_since(p.at) < FORGET_AFTER);
        self.win.retain(|p, _| self.prev.contains_key(p));
        self.direct.retain(|p, _| self.prev.contains_key(p));
        self.org_degraded.retain(|p, _| self.prev.contains_key(p));
        self.last_log.retain(|p, _| self.prev.contains_key(p));
        let buckets = if buckets.is_empty() {
            "no traffic".to_string()
        } else {
            buckets.join(", ")
        };
        format!("{buckets} (lossy org windows: {lossy})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> ObjectId {
        ObjectId::parse_str("6ade3631cd0b6f647805e07c").unwrap()
    }

    /// Feed `sweeps` readings that each add `sent` packets of which `got`
    /// arrived; returns the last verdict.
    fn feed(l: &mut RxLoss, via: Via, sweeps: u8, sent: u64, got: u64, t0: Instant) -> Option<f64> {
        let mut v = None;
        let (mut s, mut a) = (10, 10);
        l.note(peer(), via, (s, a), t0);
        for i in 1..=sweeps {
            s += sent;
            a += got;
            v = l.note(
                peer(),
                via,
                (s, a),
                t0 + Duration::from_secs(5 * u64::from(i)),
            );
        }
        v
    }

    #[test]
    fn a_lossy_org_window_is_judged_after_six_sweeps() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let pct = feed(&mut l, Via::Org, 6, 500, 460, t0).expect("8% over 3000 packets");
        assert!((pct - 8.0).abs() < 1e-9, "{pct}");
        assert!(
            l.summary(t0)
                .contains("org 8.00% of 3000 (lossy org windows: 1)")
        );
        assert_eq!(
            l.summary(t0),
            "no traffic (lossy org windows: 0)",
            "a fresh period"
        );
    }

    #[test]
    fn small_clean_or_non_org_windows_raise_no_verdict() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        assert_eq!(
            feed(&mut l, Via::Org, 5, 500, 400, t0),
            None,
            "the window is still open"
        );
        let mut l = RxLoss::default();
        assert_eq!(
            feed(&mut l, Via::Org, 6, 100, 93, t0),
            None,
            "7% of 600 packets: too few to judge, not clearly over 5%"
        );
        let mut l = RxLoss::default();
        assert_eq!(
            feed(&mut l, Via::Org, 6, 500, 490, t0),
            None,
            "2% is not lossy"
        );
        let mut l = RxLoss::default();
        assert_eq!(
            feed(&mut l, Via::Derp, 6, 500, 400, t0),
            None,
            "only ORG gets a verdict"
        );
        assert!(l.summary(t0).starts_with("derp 20.00% of 3000"));
    }

    #[test]
    fn closed_org_windows_from_one_percent_are_queued_for_the_server() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        assert_eq!(
            feed(&mut l, Via::Org, 6, 500, 490, t0),
            None,
            "2% is no verdict"
        );
        assert_eq!(
            l.take_reports(),
            vec![(peer(), 3000, 60)],
            "but it is reported"
        );
        assert!(l.take_reports().is_empty(), "drained");
        for (via, sweeps, sent, got, why) in [
            (Via::Org, 6, 500, 497, "0.6% is not reported"),
            (Via::Org, 5, 500, 400, "the window is still open"),
            (Via::Org, 6, 100, 93, "7% of 600 packets: too few to judge"),
            (Via::Derp, 6, 500, 400, "only ORG windows are reported"),
        ] {
            let mut l = RxLoss::default();
            feed(&mut l, via, sweeps, sent, got, t0);
            assert!(l.take_reports().is_empty(), "{why}");
        }
    }

    /// Field 2026-10-27 (rf-84f661a5a7e3, finding 3): at ~5 packets/s a 30 s
    /// window never held the 1000 packets a verdict needs, so a relay losing
    /// 10% of a light stream was never judged. Under that count the window
    /// stays open, up to [`MAX_WINDOW_SWEEPS`]; a full one still closes
    /// after six sweeps.
    #[test]
    fn a_light_stream_keeps_its_window_open_until_it_can_be_judged() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        assert_eq!(
            feed(&mut l, Via::Org, 39, 25, 24, t0),
            None,
            "975 packets: still open"
        );
        assert!(l.take_reports().is_empty(), "nothing closed yet");
        let mut l = RxLoss::default();
        assert_eq!(
            feed(&mut l, Via::Org, 40, 25, 24, t0),
            None,
            "4% is no verdict"
        );
        assert_eq!(l.take_reports(), vec![(peer(), 1000, 40)], "judged at 1000");

        // Too light to judge even then: the window closes unjudged at the
        // cap, and the next one starts empty.
        let mut l = RxLoss::default();
        assert_eq!(feed(&mut l, Via::Org, MAX_WINDOW_SWEEPS, 5, 5, t0), None);
        assert!(l.take_reports().is_empty());
        assert!(
            l.win.get(&peer()).is_some_and(|w| w.is_empty()),
            "a fresh window"
        );
    }

    /// Field 2026-10-27 (rf-a728a26325a1): a light stream (~2.4 packets/s)
    /// needs ~7 min for 1000 packets, so the window that saw a relay start
    /// losing 10% reached back to before it and read 4.6%. A run of recent
    /// sweeps whose loss is clearly over [`LOSSY_PCT`] is judged on its own,
    /// within about 200 lossy packets, and at its own loss.
    #[test]
    fn a_light_stream_turning_lossy_is_judged_on_its_recent_sweeps() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let at = |i: u64| t0 + Duration::from_secs(5 * i);
        let (mut s, mut a) = (10, 10);
        l.note(peer(), Via::Org, (s, a), t0);
        for i in 1..=60 {
            (s, a) = (s + 10, a + 10);
            assert_eq!(l.note(peer(), Via::Org, (s, a), at(i)), None, "clean");
        }
        let mut verdict = None;
        for i in 61..=90 {
            (s, a) = (s + 10, a + 9);
            if let Some(pct) = l.note(peer(), Via::Org, (s, a), at(i)) {
                verdict = Some((i - 60, pct));
                break;
            }
        }
        let (after, pct) = verdict.expect("judged within 30 sweeps of the onset");
        assert!((pct - 10.0).abs() < 1e-9, "its own loss, undiluted: {pct}");
        let reports = l.take_reports();
        assert_eq!(
            reports,
            vec![(peer(), after * 10, after)],
            "reported as judged"
        );

        // A light stream that steadily loses 4% is never judged lossy early.
        let mut l = RxLoss::default();
        let (mut s, mut a) = (10, 10);
        l.note(peer(), Via::Org, (s, a), t0);
        for i in 1..=u64::from(MAX_WINDOW_SWEEPS) {
            (s, a) = (s + 25, a + 24);
            assert_eq!(l.note(peer(), Via::Org, (s, a), at(i)), None, "sweep {i}");
        }
    }

    #[test]
    fn a_reinstalled_peer_books_no_loss() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        l.note(peer(), Via::Direct, (5000, 5000), t0);
        // Fresh `PeerStats` after a reinstall: the counters went backwards.
        assert_eq!(l.note(peer(), Via::Direct, (100, 100), t0), None);
        l.note(peer(), Via::Direct, (1100, 1100), t0);
        assert_eq!(l.summary(t0), "direct 0.00% of 1000 (lossy org windows: 0)");
    }

    #[test]
    fn via_buckets_our_side_of_the_pair() {
        assert_eq!(Via::of(true, Some(RelayKind::Org)), Via::Direct);
        assert_eq!(Via::of(false, Some(RelayKind::Org)), Via::Org);
        assert_eq!(Via::of(false, Some(RelayKind::Derp)), Via::Derp);
        assert_eq!(Via::of(false, Some(RelayKind::Turn)), Via::Turn);
        assert_eq!(Via::of(false, None), Via::Turn);
    }

    #[test]
    fn direct_persistent_moderate_loss_triggers_on_three_of_last_four_windows() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();
        let (mut s, mut a) = (100, 100);
        l.note(p, Via::Direct, (s, a), t0);

        // Window 1: 3.5% loss over 1000 packets (2s) -> not suspect yet (1 of 1).
        (s, a) = (s + 1000, a + 965);
        assert_eq!(
            l.note(p, Via::Direct, (s, a), t0 + Duration::from_secs(2)),
            None
        );
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(2))
                .is_none()
        );

        // Window 2: 0% clean -> still not suspect (1 of 2).
        (s, a) = (s + 1000, a + 1000);
        l.note(p, Via::Direct, (s, a), t0 + Duration::from_secs(4));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(4))
                .is_none()
        );

        // Window 3: 3.2% loss -> still not suspect (2 of 3).
        (s, a) = (s + 1000, a + 968);
        l.note(p, Via::Direct, (s, a), t0 + Duration::from_secs(6));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(6))
                .is_none()
        );

        // Window 4: 3.5% loss -> 3 of last 4 >= 3.0% => PersistentModerate!
        (s, a) = (s + 1000, a + 965);
        let t4 = t0 + Duration::from_secs(8);
        l.note(p, Via::Direct, (s, a), t4);
        let snap = l
            .direct_loss_suspect_at(&p, t4)
            .expect("3 of last 4 windows >= 3.0% triggers suspect");
        assert_eq!(l.direct_loss_suspect(&p), Some(snap));
        assert_eq!(snap.reason, DirectLossReason::PersistentModerate);
        assert_eq!(snap.valid_windows, 4);
        assert_eq!(snap.lossy_windows, 3);
        assert_eq!(snap.packets, 3000);
        assert_eq!(snap.lost, 102);
        assert!(snap.loss_pct >= 3.0);
        assert!(
            l.take_reports().is_empty(),
            "direct loss must never leak into ORG server loss reports"
        );
    }

    #[test]
    fn direct_persistent_serious_loss_triggers_on_two_consecutive_windows() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();
        let (mut s, mut a) = (0, 0);
        l.note(p, Via::Direct, (s, a), t0);

        // Window 1: 7% loss over 1000 packets -> 1 window alone must NOT trigger (Scenario 6).
        (s, a) = (s + 1000, a + 930);
        l.note(p, Via::Direct, (s, a), t0 + Duration::from_secs(2));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(2))
                .is_none(),
            "single 7% transient window must not trigger suspect"
        );

        // Window 2: second consecutive 7% window -> PersistentSerious!
        (s, a) = (s + 1000, a + 930);
        let t2 = t0 + Duration::from_secs(4);
        l.note(p, Via::Direct, (s, a), t2);
        let snap = l
            .direct_loss_suspect_at(&p, t2)
            .expect("2 consecutive >= 5.0% windows triggers PersistentSerious");
        assert_eq!(snap.reason, DirectLossReason::PersistentSerious);
        assert!((snap.loss_pct - 7.0).abs() < 1e-9);
        assert_eq!(snap.packets, 2000);
        assert_eq!(snap.lost, 140);
    }

    #[test]
    fn direct_severe_single_window_requires_500_packets_and_clears_on_recovery() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();
        let (mut s, mut a) = (0, 0);
        l.note(p, Via::Direct, (s, a), t0);

        // Moderate 10s window with 300 packets (< 500) at 12% loss -> NOT SevereSingleWindow.
        (s, a) = (s + 300, a + 264);
        let t1 = t0 + Duration::from_secs(10);
        l.note(p, Via::Direct, (s, a), t1);
        assert!(
            l.direct_loss_suspect_at(&p, t1).is_none(),
            "300 packets (< 500) cannot trigger single-window severe loss"
        );

        // Next 10s window with 600 packets (>= 500) at 10% loss -> SevereSingleWindow!
        (s, a) = (s + 600, a + 540);
        let t2 = t0 + Duration::from_secs(20);
        l.note(p, Via::Direct, (s, a), t2);
        let snap = l
            .direct_loss_suspect_at(&p, t2)
            .expect("10% over 600 packets triggers SevereSingleWindow");
        assert_eq!(snap.reason, DirectLossReason::SevereSingleWindow);
        assert_eq!(snap.packets, 600);
        assert!((snap.loss_pct - 10.0).abs() < 1e-9);

        // Three consecutive clean windows clear suspect and mark sustained healthy.
        for i in 1..=3u64 {
            (s, a) = (s + 1000, a + 1000);
            let t = t2 + Duration::from_secs(2 * i);
            l.note(p, Via::Direct, (s, a), t);
        }
        let t_end = t2 + Duration::from_secs(6);
        assert!(l.direct_loss_suspect_at(&p, t_end).is_none());
        assert!(l.direct_sustained_healthy_since(&p, t2, t_end));
    }

    #[test]
    fn direct_transient_single_window_loss_never_triggers_suspect() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();
        let (mut s, mut a) = (10, 10);
        l.note(p, Via::Direct, (s, a), t0);

        // 1 window of 7% loss followed by 3 clean windows -> never flagged.
        (s, a) = (s + 1000, a + 930);
        l.note(p, Via::Direct, (s, a), t0 + Duration::from_secs(2));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(2))
                .is_none()
        );

        for i in 2..=4u64 {
            (s, a) = (s + 1000, a + 1000);
            let t = t0 + Duration::from_secs(2 * i);
            l.note(p, Via::Direct, (s, a), t);
            assert!(l.direct_loss_suspect_at(&p, t).is_none());
        }
    }

    #[test]
    fn direct_idle_and_sparse_keepalive_peers_are_never_flagged_as_loss() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();
        l.note(p, Via::Direct, (500, 500), t0);

        // Zero traffic across 60 seconds -> never suspect, no traffic booked.
        for i in 1..=12u64 {
            let t = t0 + Duration::from_secs(5 * i);
            l.note(p, Via::Direct, (500, 500), t);
            assert!(l.direct_loss_suspect_at(&p, t).is_none());
        }
        assert_eq!(
            l.summary(t0 + Duration::from_secs(60)),
            "no traffic (lossy org windows: 0)"
        );

        // Ultra-sparse traffic (< 200 pkts over 10s, e.g. 20 pkts with 50% loss) -> discarded!
        let (mut s, mut a) = (500, 500);
        for i in 1..=6u64 {
            (s, a) = (s + 20, a + 10);
            let t = t0 + Duration::from_secs(60 + 10 * i);
            l.note(p, Via::Direct, (s, a), t);
            assert!(
                l.direct_loss_suspect_at(&p, t).is_none(),
                "sparse (< 200 pkt) 10s windows must never flag loss"
            );
        }
    }

    #[test]
    fn carrier_switch_rekey_and_counter_discontinuity_produce_zero_spurious_loss() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();

        // Start on Direct gen 1 with clean traffic.
        l.note_with_gen(p, Via::Direct, 1, (1000, 1000), t0);
        l.note_with_gen(p, Via::Direct, 1, (2000, 2000), t0 + Duration::from_secs(2));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(2))
                .is_none()
        );

        // WG rekey / generation bump with large counter gap (would look like 50% loss if unfenced!).
        l.note_with_gen(p, Via::Direct, 2, (4000, 2500), t0 + Duration::from_secs(4));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(4))
                .is_none()
        );

        // Carrier switch Direct -> Org with huge gap -> discarded!
        l.note_with_gen(p, Via::Org, 3, (8000, 3000), t0 + Duration::from_secs(6));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(6))
                .is_none()
        );
        assert!(l.take_reports().is_empty());

        // Carrier switch Org -> Derp -> Direct with gaps -> discarded!
        l.note_with_gen(p, Via::Derp, 4, (12000, 3500), t0 + Duration::from_secs(8));
        l.note_with_gen(
            p,
            Via::Direct,
            5,
            (16000, 4000),
            t0 + Duration::from_secs(10),
        );
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(10))
                .is_none()
        );

        // Same generation, counter reset backwards -> discarded!
        l.note_with_gen(p, Via::Direct, 5, (50, 50), t0 + Duration::from_secs(12));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(12))
                .is_none()
        );

        // Same generation, torn read (span advances with 0 accepted) -> discarded!
        l.note_with_gen(p, Via::Direct, 5, (5050, 50), t0 + Duration::from_secs(14));
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(14))
                .is_none()
        );

        // Same generation, huge anomalous wrap jump -> discarded!
        l.note_with_gen(
            p,
            Via::Direct,
            5,
            (5_005_050, 60),
            t0 + Duration::from_secs(16),
        );
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(16))
                .is_none()
        );

        // Follow with clean window: summary only booked the first clean 1000 + this clean 1000.
        l.note_with_gen(
            p,
            Via::Direct,
            5,
            (5_006_050, 1060),
            t0 + Duration::from_secs(18),
        );
        assert!(
            l.direct_loss_suspect_at(&p, t0 + Duration::from_secs(18))
                .is_none()
        );
        assert_eq!(
            l.summary(t0 + Duration::from_secs(18)),
            "direct 0.00% of 2000 (lossy org windows: 0)"
        );
    }

    #[test]
    fn org_loss_degradation_is_tracked_separately_for_residence_override() {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();
        assert!(l.org_degraded_since(&p, t0, t0).is_none());
        let pct = feed(&mut l, Via::Org, 6, 500, 460, t0).expect("8% ORG loss");
        assert!((pct - 8.0).abs() < 1e-9);
        let t_closed = t0 + Duration::from_secs(30);
        assert_eq!(l.org_degraded_since(&p, t0, t_closed), Some(pct));
        assert_eq!(
            l.org_degraded_since(
                &p,
                t_closed + Duration::from_secs(1),
                t_closed + Duration::from_secs(1)
            ),
            None
        );
    }

    #[test]
    fn carrier_gen_change_clears_prior_direct_suspect_and_org_degraded_while_same_carrier_discontinuity_preserves_history()
    {
        let t0 = Instant::now();
        let mut l = RxLoss::default();
        let p = peer();

        // Direct carrier gen 1 suffers 2 consecutive 7% windows -> DirectLossSuspect active.
        l.note_with_gen(p, Via::Direct, 1, (100, 100), t0);
        l.note_with_gen(p, Via::Direct, 1, (1100, 1030), t0 + Duration::from_secs(2));
        let t2 = t0 + Duration::from_secs(4);
        l.note_with_gen(p, Via::Direct, 1, (2100, 1960), t2);
        let snap = l
            .direct_loss_suspect_at(&p, t2)
            .expect("gen 1 must be flagged as PersistentSerious");
        assert_eq!(snap.reason, DirectLossReason::PersistentSerious);

        // In-place counter discontinuity on the SAME carrier (gen 1) resets only the open
        // window and preserves the valid prior closed-window suspect state.
        let t3 = t0 + Duration::from_secs(6);
        l.note_with_gen(p, Via::Direct, 1, (3100, 1960), t3);
        assert_eq!(
            l.direct_loss_suspect_at(&p, t3),
            Some(snap),
            "in-place discontinuity on the same carrier must keep valid closed-window history"
        );

        // Roaming to a fresh direct carrier (gen 1 -> gen 2) must IMMEDIATELY clear
        // DirectLossSuspect and all prior DirectTracker window history.
        let t4 = t0 + Duration::from_secs(8);
        l.note_with_gen(p, Via::Direct, 2, (10, 10), t4);
        assert!(
            l.direct_loss_suspect_at(&p, t4).is_none(),
            "roaming to carrier gen 2 must immediately clear prior gen 1 DirectLossSuspect"
        );

        // A single 7% window on gen 2 must NOT combine with gen 1 history into 2-consecutive.
        let t5 = t0 + Duration::from_secs(10);
        l.note_with_gen(p, Via::Direct, 2, (1010, 940), t5);
        assert!(
            l.direct_loss_suspect_at(&p, t5).is_none(),
            "fresh carrier gen 2 must start with empty recent window history"
        );

        // Switching to ORG gen 10 and accumulating serious ORG loss records org_degraded_since,
        // which must clear immediately when roaming to a new ORG carrier gen 11.
        let t_org = t0 + Duration::from_secs(12);
        let (mut s, mut a) = (10, 10);
        l.note_with_gen(p, Via::Org, 10, (s, a), t_org);
        for i in 1..=6u64 {
            s += 500;
            a += 460;
            l.note_with_gen(
                p,
                Via::Org,
                10,
                (s, a),
                t_org + Duration::from_secs(5 * i),
            );
        }
        let t_org_done = t_org + Duration::from_secs(30);
        assert!(l.org_degraded_since(&p, t_org, t_org_done).is_some());
        let t_org_roam = t_org_done + Duration::from_secs(2);
        l.note_with_gen(p, Via::Org, 11, (10, 10), t_org_roam);
        assert!(
            l.org_degraded_since(&p, t_org, t_org_roam).is_none(),
            "roaming to a new ORG carrier generation must clear prior org_degraded state"
        );
    }
}
