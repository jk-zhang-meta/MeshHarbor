// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Overlay node runtime (Phase 3b).
//!
//! Drives one node's membership in the overlay mesh: announces itself
//! (`rc:overlay.join`), applies the server's netmap (install / drop a
//! WireGuard peer per entry), brings up the TUN, and pumps packets
//! between the TUN and the [`WgDevice`](super::wg::WgDevice).
//!
//! The runtime **owns** the `WgDevice` and runs a single `select!` loop of
//! pure CONTROL work (netmap installs, carrier health sweeps, relay
//! coordination, route guard). The DATA PLANE is fully off-loop (P1/S6):
//! outbound rides the persistent TUN reader task → mpsc → the dedicated
//! outbound pump (a [`WgSender`](super::wg::WgSender) clone — the shared
//! send half of the device, single-writer/multi-reader); inbound rides the
//! per-peer recv tasks / shared demux → mpsc → the inbound writer task.
//! No control handler can therefore ever delay a packet; `warn_if_slow`
//! remains as the tripwire against re-coupling.
//!
//! Carrier construction (direct UDP vs coturn relay) is delegated to a
//! [`LinkFactory`] so this orchestration is testable with loopback
//! carriers + a mock TUN, and so the corp-NAT relay path can be added
//! without reworking the runtime.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use meshharbor_id::ObjectId;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use super::WgKeypair;
use super::direct;
use super::dns;
use super::hosts as dns_hosts;
use super::netmap::{PeerConfig, peer_config_from_netmap};
use super::relay_link::{ReadyLink, RelayCoordinator, RelayKind};
use super::tun::TunIo;
use super::wg::{
    Carrier, QUIC_BUILD_TIMEOUT, QUIC_UPGRADE_DEADLINE, QUIC_UPGRADE_RETRY_GAP, WG_OVERHEAD,
    WgDevice, overlay_quic_enabled,
};
use crate::localapi::{
    ConnectionType, DnsStatus, ExitNodeStatus, OverlayView, PathProbe, PeerCarrierDebug, PeerInfo,
    PeerWhy, ServiceView, TierWhy,
};
use crate::transport::derp::DerpMux;
use meshharbor_remote_control::signaling::{
    ClientMsg, IceServer, NetmapPeer, NetmapService, OverlayNetworkInfo, RelayProbeTargetWire,
    ServiceProto,
};

static RUNTIME_BACKBONE_PROBE_ENDPOINTS: std::sync::OnceLock<watch::Sender<Vec<String>>> =
    std::sync::OnceLock::new();

fn runtime_backbone_probe_endpoints_tx() -> &'static watch::Sender<Vec<String>> {
    RUNTIME_BACKBONE_PROBE_ENDPOINTS.get_or_init(|| watch::channel(Vec::new()).0)
}

/// Publish the latest server-advertised `PeerRelayServe::backbone_endpoints`
/// into the overlay runtime so `backbone_probe_targets` refreshes immediately
/// without triggering a full `OverlayJoin`.
pub fn set_runtime_backbone_probe_endpoints(serve: bool, endpoints: &[String]) {
    let next = if serve {
        endpoints.to_vec()
    } else {
        Vec::new()
    };
    let tx = runtime_backbone_probe_endpoints_tx();
    if *tx.borrow() != next {
        tx.send_replace(next);
    }
}

/// Read the latest server-advertised `PeerRelayServe::backbone_endpoints`.
pub fn runtime_backbone_probe_endpoints() -> Vec<String> {
    runtime_backbone_probe_endpoints_tx().borrow().clone()
}

fn peer_matches_ip(peer: &NetmapPeer, ip: IpAddr) -> bool {
    peer.srflx_endpoints
        .iter()
        .chain(peer.lan_endpoints.iter())
        .chain(peer.endpoints.iter())
        .filter_map(|raw| raw.parse::<SocketAddr>().ok())
        .any(|sa| sa.ip() == ip)
}

/// Merge refreshed `PeerRelayServe::backbone_endpoints` into the runtime's
/// `backbone_probe_targets` so newly advertised replacement relay endpoints
/// are immediately probed without requiring a full `OverlayJoin`.
fn merge_refreshed_backbone_probe_targets(
    existing_backbone: &[RelayProbeTargetWire],
    relay_probe_targets: &[RelayProbeTargetWire],
    current_peers: &HashMap<ObjectId, NetmapPeer>,
    refreshed_endpoints: &[String],
    policy: Option<&super::orgrelay::backbone::LocalBackbonePolicy>,
) -> Vec<RelayProbeTargetWire> {
    let Some(policy) = policy else {
        return existing_backbone.to_vec();
    };
    let mut parsed_refreshed: Vec<(String, SocketAddr)> = Vec::new();
    let mut seen_addrs: HashSet<SocketAddr> = HashSet::new();
    for raw in refreshed_endpoints {
        let Ok(addr) = raw.parse::<SocketAddr>() else {
            continue;
        };
        if policy.permits(addr) && seen_addrs.insert(addr) {
            parsed_refreshed.push((addr.to_string(), addr));
        }
    }

    let existing_backbone_ids: HashSet<ObjectId> = existing_backbone
        .iter()
        .map(|t| t.relay_node_id)
        .collect();
    let relay_probe_ids: HashSet<ObjectId> = relay_probe_targets
        .iter()
        .map(|t| t.relay_node_id)
        .collect();

    let mut merged: Vec<RelayProbeTargetWire> = Vec::with_capacity(existing_backbone.len());
    let mut displaced_relays: Vec<ObjectId> = Vec::new();
    for target in existing_backbone {
        let kept: Vec<String> = target
            .endpoints
            .iter()
            .filter_map(|raw| raw.parse::<SocketAddr>().ok())
            .filter(|addr| policy.permits(*addr))
            .map(|addr| addr.to_string())
            .collect();
        if kept.is_empty() && !target.endpoints.is_empty() {
            displaced_relays.push(target.relay_node_id);
        }
        if !kept.is_empty() {
            merged.push(RelayProbeTargetWire {
                relay_node_id: target.relay_node_id,
                endpoints: kept,
            });
        }
    }

    fn push_backbone_endpoint(
        merged: &mut Vec<RelayProbeTargetWire>,
        relay_node_id: ObjectId,
        ep_str: String,
        ep_addr: SocketAddr,
    ) {
        if let Some(existing) = merged
            .iter_mut()
            .find(|t| t.relay_node_id == relay_node_id)
        {
            if !existing
                .endpoints
                .iter()
                .filter_map(|e| e.parse::<SocketAddr>().ok())
                .any(|a| a == ep_addr)
                && existing.endpoints.len() < 4
            {
                existing.endpoints.push(ep_str);
            }
        } else {
            merged.push(RelayProbeTargetWire {
                relay_node_id,
                endpoints: vec![ep_str],
            });
        }
    }

    for (ep_str, ep_addr) in parsed_refreshed {
        let already_covered = merged.iter().any(|t| {
            t.endpoints
                .iter()
                .filter_map(|e| e.parse::<SocketAddr>().ok())
                .any(|a| a == ep_addr)
        });
        if already_covered {
            continue;
        }
        // 1. Exact endpoint or IP match in `relay_probe_targets`.
        let resolved_id = relay_probe_targets
            .iter()
            .find(|t| {
                t.endpoints
                    .iter()
                    .filter_map(|e| e.parse::<SocketAddr>().ok())
                    .any(|a| a == ep_addr)
            })
            .or_else(|| {
                relay_probe_targets.iter().find(|t| {
                    t.endpoints
                        .iter()
                        .filter_map(|e| e.parse::<SocketAddr>().ok())
                        .any(|a| a.ip() == ep_addr.ip())
                })
            })
            .map(|t| t.relay_node_id)
            // 2. Match against live peer endpoint sets (preferring known relays).
            .or_else(|| {
                let mut candidates: Vec<(u8, ObjectId)> = current_peers
                    .iter()
                    .filter(|(_, peer)| peer_matches_ip(peer, ep_addr.ip()))
                    .map(|(nid, peer)| {
                        let prio = if existing_backbone_ids.contains(nid) {
                            0
                        } else if relay_probe_ids.contains(nid) {
                            1
                        } else if peer.supports_org_relay {
                            2
                        } else {
                            3
                        };
                        (prio, *nid)
                    })
                    .collect();
                candidates.sort_unstable();
                candidates.first().map(|(_, nid)| *nid)
            })
            // 3. Single displaced backbone relay fallback (1-for-1 endpoint rotation
            //    arriving before the peer's endpoint delta).
            .or_else(|| (displaced_relays.len() == 1).then(|| displaced_relays[0]));

        if let Some(relay_node_id) = resolved_id {
            push_backbone_endpoint(&mut merged, relay_node_id, ep_str, ep_addr);
        }
    }

    merged
}

// rc.284 — the god-file split. The establishment half, the inbound-adopt
// handler, and the route-ownership/exit-routing half live in CHILD modules of
// `runtime` (not siblings), so the moved code keeps private-field access to
// [`OverlayRuntime`]/[`Installed`] and its `use super::*` inherits this import
// block unchanged — a pure move, no behavior change.
mod birthday;
mod establish;
mod inbound;
mod path_trial;
mod prefer_relay;
#[cfg(feature = "path-trial-test-support")]
#[doc(hidden)]
pub use path_trial::test_support::{
    Harness as PathTrialTestHarness, Snapshot as PathTrialTestSnapshot,
};
#[cfg(test)]
mod failover_bench;
#[cfg(test)]
mod prefer_relay_bench;
mod route_guard;
mod rx_loss;

use establish::*;
// §6 item 5 — the carrier plane binds and advertises the IPv6 socket the same way.
pub(in crate::overlay) use establish::{bind_v6_direct, refresh_v6_adverts, v6_adverts};
// Path-compat re-export: `tun.rs` purge names these as
// `crate::overlay::runtime::SPLIT_DEFAULT_V4`/`_V6`.
use route_guard::*;
pub(crate) use route_guard::{SPLIT_DEFAULT_V4, SPLIT_DEFAULT_V6};

// P2 — `DirectTier`, the lifecycle deadlines/constants, and the carrier/probe
// transition fns live in the sibling `lifecycle` module (one place for every
// rule that can kill a carrier). Glob-imported so this module — and its test
// module's `use super::*` — reads them unchanged.
use super::lifecycle::*;
// P3 PR-A — the PathMonitor (measured path selection) runs in SHADOW next to
// the legacy cooldown machinery below: fed the same evidence, asked the same
// questions, compared, never obeyed. See `PathShadow`.
use super::path;

/// P3 PR-A — the shadow harness around [`path::PathMonitor`]: the monitor +
/// the divergence bookkeeping the 48 h soak gate reads. Owned by
/// [`OverlayRuntime`] behind a `std::sync::Mutex` so the sweep/install
/// surfaces (whose signatures are frozen by the timer-parity tests) can feed
/// it through `&self`; every access goes through [`OverlayRuntime::shadow`],
/// which locks, runs a SYNC closure, and drops the guard — the guard can
/// never be held across an await by construction.
struct PathShadow {
    mode: path::PathMonMode,
    /// B2 — score-driven demotion engagement (off | shadow | on;
    /// default ON since the clean rc.296 shadow soak).
    demote: path::DemoteMode,
    /// B3 — mid-tier upward probing (`OVERLAY_UPWARD_PROBE`, default
    /// on): srflx/public incumbents probe an eligible higher tier every
    /// ≥120 s via the same MBB machinery.
    upward: bool,
    mon: path::PathMonitor,
    stats: path::ShadowStats,
    /// Per-peer divergence-warn rate limit (1/min/peer).
    last_div_log: HashMap<ObjectId, Instant>,
    /// B2 — per-peer shadow-demote log rate limit (1/min/peer; the
    /// deficit is sustained by definition, so unthrottled it would fire
    /// every evaluation tick).
    last_demote_log: HashMap<ObjectId, Instant>,
    /// Last 10-minute summary emission.
    last_summary: Instant,
    /// Harmful-class ledger: (peer, tier) the monitor refused while legacy
    /// proceeded. If legacy then PROVES the tier (probe latch / healthy rx)
    /// within [`SHADOW_HARM_WINDOW`], the refusal was harmful — the
    /// acceptance gate requires zero of these.
    refused: HashMap<(ObjectId, DirectTier), Instant>,
    /// Passive per-carrier loss of the peers' WG streams ([`rx_loss`]).
    rx_loss: rx_loss::RxLoss,
}

/// A monitor refusal contradicted by a legacy establishment within this
/// window counts as the HARMFUL divergence class.
const SHADOW_HARM_WINDOW: Duration = Duration::from_secs(60);
/// Shadow summary cadence.
const SHADOW_SUMMARY_EVERY: Duration = Duration::from_secs(600);

/// B1 — RTT→Q ingestion gate (config `overlay_rtt_q`, env
/// `MESHHARBORD_OVERLAY_RTT_Q`). Default ON; a kill switch only —
/// samples are Q-plane-only either way, never eligibility.
fn rtt_q_enabled() -> bool {
    crate::env::flag("OVERLAY_RTT_Q", true)
}

impl PathShadow {
    fn new() -> Self {
        let mode = path::PathMonMode::parse(crate::env::node_env("OVERLAY_PATHMON").as_deref());
        if mode != path::PathMonMode::On {
            // PR-E — the legacy selection machinery is deleted; there is no
            // shadow/off SELECTION to revert to any more. One startup warn so
            // an operator holding the old env understands what it now does.
            warn!(
                mode = mode.as_str(),
                "overlay pathmon: legacy selection removed (PR-E) — this mode now affects telemetry only; selection is always the monitor (rollback = deploy a pre-PR-E release)"
            );
        }
        let demote = path::DemoteMode::parse(crate::env::node_env("OVERLAY_DEMOTE").as_deref());
        let upward = crate::env::flag("OVERLAY_UPWARD_PROBE", true);
        // §6.3 F3 kill switch: `OVERLAY_FAST_RETURN=0` restores the pre-F3
        // return-to-direct pacing after a poke conviction.
        let fast_return = crate::env::flag("OVERLAY_FAST_RETURN", true);
        info!(
            demote = demote.as_str(),
            upward,
            fast_return,
            "overlay pathmon: voluntary moves armed (B2 demotion; B3 mid-tier upward probing)"
        );
        Self {
            mode,
            demote,
            upward,
            mon: path::PathMonitor::with_fast_return(fast_return)
                .with_fast_return_lan(crate::env::flag("OVERLAY_FAST_RETURN_LAN", true))
                .with_fast_return_extend(crate::env::flag("OVERLAY_FAST_RETURN_EXTEND", true)),
            stats: path::ShadowStats::default(),
            last_div_log: HashMap::new(),
            last_demote_log: HashMap::new(),
            last_summary: Instant::now(),
            refused: HashMap::new(),
            rx_loss: rx_loss::RxLoss::default(),
        }
    }

    /// B2 shadow — count a would-be demotion (its own `by_class` lane,
    /// `voluntary_demote:N/0`) + a rate-limited log carrying the verdict.
    fn note_shadow_demote(&mut self, peer: &ObjectId, action: path::PathAction, now: Instant) {
        let class = self
            .stats
            .by_class
            .entry("voluntary_demote")
            .or_insert((0, 0));
        class.0 += 1;
        if self
            .last_demote_log
            .get(peer)
            .is_none_or(|&t| now.duration_since(t) >= Duration::from_secs(60))
        {
            self.last_demote_log.insert(*peer, now);
            info!(
                peer = %peer, ?action,
                "overlay pathmon[demote-shadow]: sustained score deficit — would demote (not acting; rate-limited 1/min/peer)"
            );
        }
    }

    /// The tier a comparable action commits to, if any.
    fn action_tier(a: path::PathAction) -> Option<DirectTier> {
        match a {
            path::PathAction::Install(t) | path::PathAction::Probe(t) => Some(t),
            path::PathAction::Keep | path::PathAction::Relay => None,
        }
    }

    /// Record one legacy-vs-monitor comparison. `None` = "refuse / no
    /// decision" (the inbound gate's shape). Divergences are counted (per
    /// trigger class too — P3 PR-B: a reupgrade-tick divergence is a
    /// SCHEDULING disagreement, a netmap/delta one a selection disagreement,
    /// so the soak reads them separately), fed to the harmful ledger, and
    /// warn-logged at most once per minute per peer.
    fn compare(
        &mut self,
        surface: &'static str,
        trigger: &'static str,
        peer: &ObjectId,
        legacy: Option<path::PathAction>,
        monitor: Option<path::PathAction>,
        now: Instant,
    ) {
        self.stats.decisions += 1;
        let class = self.stats.by_class.entry(trigger).or_insert((0, 0));
        class.0 += 1;
        let diverged = match (legacy, monitor) {
            (Some(l), Some(m)) => path::classify(l, m) == path::DivergenceClass::Diverged,
            (l, m) => l != m,
        };
        if !diverged {
            return;
        }
        self.stats.diverged += 1;
        class.1 += 1;
        // Harmful ledger: legacy commits to a tier the monitor currently
        // holds ineligible (whatever the monitor proposed instead).
        if let Some(t) = legacy.and_then(Self::action_tier)
            && monitor.and_then(Self::action_tier) != Some(t)
            && !self.mon.eligible(peer, t, now)
        {
            self.refused.insert((*peer, t), now);
        }
        if self
            .last_div_log
            .get(peer)
            .is_none_or(|&t| now.duration_since(t) >= Duration::from_secs(60))
        {
            self.last_div_log.insert(*peer, now);
            info!(
                %surface, peer = %peer, ?legacy, ?monitor,
                "overlay pathmon[shadow]: decision divergence (legacy authoritative; rate-limited 1/min/peer)"
            );
        }
    }

    /// Legacy PROVED a tier for this peer (probe latched / direct carrier
    /// genuinely receiving) — grade any recent refusal as harmful.
    fn establishment(&mut self, peer: &ObjectId, tier: DirectTier, now: Instant) {
        if let Some(at) = self.refused.remove(&(*peer, tier))
            && now.duration_since(at) <= SHADOW_HARM_WINDOW
        {
            self.stats.harmful += 1;
            warn!(
                peer = %peer, ?tier,
                "overlay pathmon[shadow]: HARMFUL divergence — monitor refused a tier legacy then proved within 60 s"
            );
        }
    }

    /// Model-bug tripwire: right after the monitor booked a failure on a
    /// tier, that tier must be ineligible (the penalty math guarantees it).
    fn assert_ineligible(&mut self, peer: &ObjectId, tier: DirectTier, now: Instant) {
        if self.mon.eligible(peer, tier, now) {
            self.stats.post_death_eligible += 1;
            warn!(
                peer = %peer, ?tier,
                "overlay pathmon[shadow]: MODEL BUG — tier still eligible immediately after its failure booked"
            );
        }
    }

    /// The 10-minute rolling summary (driven from the 5 s health sweep).
    fn maybe_summary(&mut self, now: Instant) {
        // PR-E — `off` silences telemetry only (the monitor still selects).
        if self.mode == path::PathMonMode::Off {
            return;
        }
        if now.duration_since(self.last_summary) < SHADOW_SUMMARY_EVERY {
            return;
        }
        self.last_summary = now;
        // Expire stale refusals so the ledger can't grow unbounded.
        self.refused
            .retain(|_, &mut at| now.duration_since(at) <= SHADOW_HARM_WINDOW);
        info!(
            mode = self.mode.as_str(),
            demote = self.demote.as_str(),
            decisions = self.stats.decisions,
            diverged = self.stats.diverged,
            harmful = self.stats.harmful,
            post_death_eligible = self.stats.post_death_eligible,
            d10_redials = self.stats.d10_redials,
            rtt_samples = self.stats.rtt_samples,
            classes = %self.stats.classes_line(),
            "overlay pathmon: 10-min summary (soak gate: steady <0.1% diverged, harmful = 0)"
        );
        info!(
            rx_loss = %self.rx_loss.summary(now),
            "overlay pathmon: 10-min loss of the peers' WG streams, by the carrier our side rode"
        );
    }
}

/// #26 — WHY a sweep is arming forced revalidation pokes, which is also what
/// decides the conviction window of the pokes it arms. The two net-change
/// causes are deliberately NOT one flag: their rate limits differ by 40x (one
/// Major per 120 s vs one addr/iface wave per 3 s) and so does what they imply
/// about the carriers being judged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ForcedPoke {
    /// No forced arming this sweep — only the silence / stale-proof / re-init
    /// pressure triggers.
    No,
    /// An addr/iface signal that did NOT rise to a netstate Major: a virtual
    /// adapter appearing (Docker, WSL, Hyper-V, a VPN client's TAP), a lease
    /// renewal, an interface renumber. Worth revalidating — that is why this
    /// path exists — but NOT worth the tight window. These fire up to once per
    /// `netstate::ROUTE_WAVE_MIN_INTERVAL` (3 s) against carriers that are
    /// usually perfectly healthy, and a one-round-trip verdict would demote
    /// every direct pair on the box each time an adapter blinked. Judged on the
    /// tier deadline, exactly as before #26 — an answered poke costs one
    /// handshake round and nothing else, which is the property that makes
    /// arming here harmless in the first place.
    AddrIface,
    /// A material netstate **MAJOR** — the default route moved or addresses
    /// vanished. That is the VPN-transition signature, it is the class the
    /// measured 9-and-34-dropped-ping holes belong to, and `netstate` publishes
    /// at most one per `MAJOR_PUBLISH_COOLDOWN` (120 s). Judged on
    /// [`lifecycle::MAJOR_POKE_DEADLINE`].
    Major,
}

/// Stage 2 / #26 — an in-flight active-revalidation poke: WHEN it was armed
/// and WHICH class it is. The class rides the poke rather than the carrier on
/// purpose — it decides the conviction window
/// ([`lifecycle::MAJOR_POKE_DEADLINE`] vs the tier's handshake deadline),
/// so it must be impossible for it to outlive the poke it describes. Held
/// inside the `Option` for exactly that reason: clearing the poke clears the
/// class, structurally. A parallel `bool` on `Installed` would have worked
/// too, and would have had two places to keep in sync — which is precisely
/// the shape of the rc.411/412/415/416 floor wedges, where `floored`,
/// `dialing` and `derping` each outlived the thing they described and starved
/// a peer of its carrier for hours.
#[derive(Clone, Copy, Debug)]
struct PokeArm {
    at: Instant,
    from_major: bool,
    from_business: bool,
    /// #280 verification — armed because a handshake WE answered went
    /// unconfirmed. Rides the business window (2 s, one re-send) but is
    /// settled by our own handshake round trip alone: the pair may be idle,
    /// so no data is owed back, and a completed round trip proves both
    /// directions of the path the lost keepalive was judged on.
    from_confirm: bool,
}

/// A separate sampling baseline keeps the cheap business scout from changing
/// the health sweep's five-second one-way counters or consuming its liveness.
#[derive(Clone, Copy)]
struct BusinessTrafficSample {
    installed_at: Instant,
    traffic: (u64, u64),
    /// §6.3 F1 — the arm instant of the business proof this carrier already
    /// re-sent an initiation for (at most one re-send per proof).
    retapped: Option<Instant>,
    /// The previous sample saw business tx with rx flat: a send is waiting
    /// for its answer ([`business_scout_step`]).
    pending: bool,
}

/// The business scout's arming rule over consecutive 1 s samples whose rx did
/// not move: returns `(pending, arm)`. A send seen in one sample only makes
/// the carrier PENDING; the proof arms when the NEXT sample still has rx
/// flat, i.e. the send has gone unanswered for at least one whole tick. Arming
/// on the first sample read any request whose answer landed a few ms after
/// the tick as "unanswered": field 2026-11-17, a 15 s periodic sender
/// phase-locked just ahead of the scout tick rekeyed a 70 ms-RTT carrier on
/// every send, and each of those rekeys was a chance to convict it.
/// The caller resets `pending` whenever rx moves or the carrier is rebuilt.
fn business_scout_step(was_pending: bool, tx_moved: bool) -> (bool, bool) {
    if was_pending {
        (false, true)
    } else {
        (tx_moved, false)
    }
}

/// F5 — the business watch's per-carrier state ([`business_watch_step`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BusinessWatchSample {
    installed_at: Instant,
    rx: u64,
    /// tx when rx last moved: anything sent after it is unanswered so far.
    tx_at_rx: u64,
    /// The first sample that saw tx above `tx_at_rx` with rx flat.
    unanswered_since: Option<Instant>,
}

impl BusinessWatchSample {
    fn new(installed_at: Instant, tx: u64, rx: u64) -> Self {
        Self {
            installed_at,
            rx,
            tx_at_rx: tx,
            unanswered_since: None,
        }
    }

    /// P2-4-02 — When the watcher initializes a sample after an idle period,
    /// `tx_attempted` may already have incremented for the first isolated
    /// outbound datagram that woke the watcher. Consult WireGuard's
    /// `unanswered_for` timestamp so the pre-send baseline (`tx - 1`) and
    /// unanswered start time are preserved instead of missing that send.
    fn from_unanswered(
        installed_at: Instant,
        tx: u64,
        rx: u64,
        unanswered_for: Option<Duration>,
        now: Instant,
    ) -> Self {
        match unanswered_for {
            Some(elapsed) if tx > 0 => Self {
                installed_at,
                rx,
                tx_at_rx: tx - 1,
                unanswered_since: Some(now.checked_sub(elapsed).unwrap_or(now)),
            },
            _ => Self::new(installed_at, tx, rx),
        }
    }
}

/// P2-4-02 — Seed missing/reinstalled `BusinessWatchSample` entries for
/// eligible established peers (direct AND relay) using WireGuard's
/// unanswered-business timestamp before `watch_business_traffic` samples
/// counters.
fn seed_business_watch_samples(
    wg: &WgDevice,
    by_node: &HashMap<ObjectId, Installed>,
    samples: &mut HashMap<ObjectId, BusinessWatchSample>,
    now: Instant,
) {
    for (nid, e) in by_node {
        if wg.peer_is_dormant_or_waking(&e.pubkey) == Some(true)
            || !wg.peer_handshake_done(&e.pubkey).unwrap_or(false)
            || now.saturating_duration_since(e.since) < crate::overlay::lifecycle::DIRECT_GRACE
            || e.poke.is_some()
        {
            continue;
        }
        let needs_seed = match samples.get(nid) {
            Some(existing) => existing.installed_at != e.since,
            None => true,
        };
        if !needs_seed {
            continue;
        }
        if let Some((tx, rx)) = wg.peer_business_traffic(&e.pubkey) {
            samples.insert(
                *nid,
                BusinessWatchSample::from_unanswered(
                    e.since,
                    tx,
                    rx,
                    wg.peer_unanswered_for(&e.pubkey),
                    now,
                ),
            );
        }
    }
}

/// P2-4-03 — Clear an expired or interrupted `netcheck_pending_since` latch
/// AND schedule a bounded retry instead of waiting the full 20-minute normal
/// measurement interval.
fn reconcile_netcheck_pending(
    outbound_closed: bool,
    pending_since: &mut Option<Instant>,
    netcheck_next: &mut Instant,
    now: Instant,
    deadline: Duration,
    retry_delay: Duration,
) -> bool {
    if outbound_closed {
        if pending_since.take().is_some() {
            *netcheck_next = (*netcheck_next).min(now + retry_delay);
            return true;
        }
        return false;
    }
    if pending_since.is_some_and(|at| now.saturating_duration_since(at) >= deadline) {
        *pending_since = None;
        *netcheck_next = (*netcheck_next).min(now + retry_delay);
        return true;
    }
    false
}

/// F5 — one watch sample: `true` when business traffic on the carrier has
/// gone unanswered for `window`. Pure, so the timing rule is unit-tested.
/// A judged window restarts from here, so a proof answered with no data (a
/// one-way stream) re-arms only after a whole new window of unanswered tx.
fn business_watch_step(
    s: &mut BusinessWatchSample,
    installed_at: Instant,
    tx: u64,
    rx: u64,
    now: Instant,
    window: Duration,
) -> bool {
    if s.installed_at != installed_at {
        *s = BusinessWatchSample::new(installed_at, tx, rx);
        return false;
    }
    if rx != s.rx {
        *s = BusinessWatchSample::new(installed_at, tx, rx);
        return false;
    }
    if tx <= s.tx_at_rx {
        return false;
    }
    let since = *s.unanswered_since.get_or_insert(now);
    if now.saturating_duration_since(since) < window {
        return false;
    }
    *s = BusinessWatchSample::new(installed_at, tx, rx);
    true
}

/// F5 kill switch / tuning: `OVERLAY_BUSINESS_WATCH_MS` (default
/// [`BUSINESS_WATCH_UNANSWERED`]; `0` turns the watch off, leaving only the
/// 1 s scout). Read once.
fn business_watch_window() -> Option<Duration> {
    static W: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    *W.get_or_init(|| {
        match crate::env::node_env("OVERLAY_BUSINESS_WATCH_MS")
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            Some(0) => None,
            Some(ms) => Some(Duration::from_millis(ms.clamp(100, 5_000))),
            None => Some(BUSINESS_WATCH_UNANSWERED),
        }
    })
}

/// Item 3 kill switch (`OVERLAY_INPLACE_RELAY`, see
/// [`crate::overlay::wg::inplace_relay_enabled`]).
fn inplace_relay_enabled() -> bool {
    crate::overlay::wg::inplace_relay_enabled()
}

/// Monotonic generation bumped on every [`Installed`] carrier creation/roam so
/// `rx_loss::RxLoss::note_with_gen` cleanly fences passive loss windows across
/// same-`Via` Direct roams/reinstalls.
static NEXT_CARRIER_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// An installed peer carrier + the bookkeeping the direct→relay fallback
/// (rc.136/137) needs.
#[derive(Clone)]
struct Installed {
    pubkey: [u8; 32],
    overlay_ip: Ipv4Addr,
    /// `true` if reached over the direct LAN socket, `false` over the relay.
    is_direct: bool,
    /// Monotonic carrier generation bumped on every carrier install or roam,
    /// passed to `rx_loss::RxLoss::note_with_gen` to fence loss windows.
    carrier_gen: u64,
    /// When this carrier was installed — for the warm-up grace period.
    since: Instant,
    /// Last `(tx, rx)` snapshot from the previous sweep (rc.137 lock-free
    /// health). Only meaningful for direct carriers.
    last_traffic: (u64, u64),
    /// B8 health-only snapshot; public traffic remains the delivered totals.
    primary_traffic: (u64, u64),
    /// Consecutive sweeps where we sent but received nothing (tx grew, rx
    /// flat). A few in a row ⇒ the direct carrier is one-way / dead.
    bad_sweeps: u32,
    /// When `bad_sweeps` was last sampled against `primary_traffic` (paced to
    /// ~`FALLBACK_TICK` so another peer's 100 ms business-poke recheck cannot
    /// accelerate unrelated peers' passive one-way conviction to ~300 ms).
    last_one_way_sample_at: Option<Instant>,
    /// Stage 2 — the active-revalidation poke (a forced WG rekey) the sweep
    /// last armed for this carrier; `None` = none pending. Cleared when the
    /// poke is answered (an initiator-role handshake completed at-or-after it
    /// — `WgDevice::peer_initiator_hs_answered`); an unanswered poke past its
    /// window is a `DeathReason::RekeyUnanswered`.
    poke: Option<PokeArm>,
    /// F6 — the early standby: business traffic on this direct carrier has
    /// gone unanswered for [`EARLY_STANDBY_AFTER`], so its data is copied
    /// onto `/derp` already, ahead of any proof. Cleared when business rx
    /// moves again or the proof that follows is answered; a conviction
    /// replaces the entry.
    early_standby: bool,
    /// F6 — when the early standby last said so at `info` (once per
    /// [`EARLY_STANDBY_HOLDOFF`] per carrier; `debug` in between).
    early_standby_logged: Option<Instant>,
    /// F6 — when a business proof on this carrier was last ANSWERED: the
    /// path is alive and the traffic simply one-way, so the early standby
    /// stays off for [`EARLY_STANDBY_HOLDOFF`] (the proof-gated copies of F2
    /// still cover a real outage).
    biz_proof_ok_at: Option<Instant>,
    /// #279 — `(arm instant, business tx)` snapshotted when a business proof
    /// was armed: the data stage owes an answer only to business sent AFTER
    /// it ([`business_data_owed`]). `None` (or a stale instant) keeps the
    /// strict proof.
    proof_tx_mark: Option<(Instant, u64)>,
    /// #280 — when an answered-but-unconfirmed handshake on this direct
    /// carrier comes due (`RESPONDER_CONFIRM_DEADLINE` after we answered); the
    /// 1 s scout sets it so [`business_poke_recheck`] pulls the sweep forward.
    confirm_due: Option<Instant>,
    /// rc.275 honesty — the health sweep's verdict that this carrier is
    /// SILENTLY ONE-WAY: installed past the warm-up grace with either no
    /// completed WG handshake ever (the pre-handshake zombie whose tx/rx
    /// counters stay flat — winhost-a behind its corp VPN: every tier
    /// "installed", zero handshakes, `mh peers` said `direct`/`relay`
    /// while 100% of pings died) or the rc.137 one-way strike counter
    /// accumulating. Surfaced through the LocalAPI peer view so the CLI can
    /// render `stalled` instead of a healthy-looking tier label. Verdict
    /// only — every kill/refresh decision stays in `lifecycle::carrier_tick`.
    stalled: bool,
    /// P4 — inbound packets from this peer refused by the ingress ACL
    /// (`PeerStats::rx_denied`), snapshotted by the health sweep. Monotonic.
    /// Surfaced through the LocalAPI so a `warn`-mode fleet can be READ
    /// (`mh peers --json`) instead of grepped: the warning line is
    /// throttled to one per peer per minute, which is deliberately useless for
    /// measuring volume — and volume is exactly what decides whether `enforce`
    /// is safe to flip.
    rx_denied: u64,
    /// #22 — authenticated handshake INITIATIONS from the peer accumulated
    /// within the current [`Self::reinit_window_from`] window. A healthy
    /// peer re-initiates ~every 2 min; sustained ~5 s-cadence re-inits
    /// against an established session mean the peer cannot hear our
    /// responses (our outbound is one-way) — the sweep converts that
    /// pressure into an immediate revalidation poke instead of waiting for
    /// the slow proof-age trigger (the 08-18 zombie-leg wedge sat unheard
    /// for ~30 min on exactly this signal).
    reinit_recent: u32,
    /// Window anchor for [`Self::reinit_recent`]; reset every
    /// `REINIT_WINDOW`.
    reinit_window_from: Instant,
    /// The `Rpf(NoRoute)` subset of [`Self::rx_denied`] — sources NO installed
    /// peer owns, whose replies this node cannot route back (the multi-org
    /// wrong-source signature). Snapshotted beside it.
    rx_denied_noroute: u64,
    /// T9-3 — inbound packets from this peer that matched NO rule in
    /// `ingress_rules_preview` while the tenant's overlay ACL posture is `warn`.
    rx_would_deny: u64,
    /// Stats PR-5 — the prober's last RTT measurement for this peer (the
    /// B1 `RttSample` events previously fed only the path-monitor Q).
    /// Published through [`build_overlay_view`] so `mh peers` and the
    /// agent's heartbeat telemetry get a real `rtt_ms` instead of the
    /// historical hardcoded `None`.
    last_rtt_ms: Option<u32>,
    /// Monotonic instant we last HEARD from this peer — a real "last seen"
    /// (P3b-3). Seeded to `since` at install; advanced by `sweep_carrier_health`
    /// whenever the keepalive-inclusive `rx_any` liveness counter climbed since
    /// the previous sweep (rc.206 — NOT the IP-data `rx`, which stays flat on an
    /// idle-but-alive link whose only inbound is keepalives). Converted to an
    /// absolute epoch-ms `last_seen_ms` in `build_overlay_view`. Sweep cadence
    /// (`FALLBACK_TICK`, ~5 s) sets the granularity — fine for a human
    /// "Ns/Nm ago" column, and passive keepalives now keep it fresh for live
    /// peers (which is also what the rx-staleness watchdog relies on).
    last_rx_at: Instant,
    /// rc.187 — for a RELAY carrier: our own coturn-relayed address (the worker
    /// we allocated on) and the peer's relayed address we dial. `None` for a
    /// direct carrier. Surfaced in the LocalAPI `peers` view so an operator can
    /// see — without a debug-log hunt — which coturn worker each end pinned and
    /// whether a relay pair is same-worker (IPs equal) or cross-worker.
    relay_local: Option<std::net::SocketAddr>,
    relay_dst: Option<std::net::SocketAddr>,
    /// Phase A/C — for an OFF-LINK direct carrier (public-NIC dial OR srflx
    /// punch), the peer's public `ip:port` we dial (or accepted an inbound dial
    /// from). `None` for a same-LAN direct carrier or a relay carrier. It is a
    /// MANDATORY exit-node exemption — an off-link public dst is a real internet
    /// address reached via the default route, NOT on-link like a same-LAN peer,
    /// so the split-default `/1`s would capture the very path to the exit and
    /// self-wedge unless its IP is pinned via the original gateway (see
    /// [`exit_exemption_set`]). Which tier (`Public` vs `Srflx`) it is comes
    /// from [`tier`](Self::tier), not this field (both set it).
    public_direct_dst: Option<std::net::SocketAddr>,
    /// Phase C — which carrier tier this is. Drives the health sweep's tier-split
    /// cooldown (CC1) and the off-link handshake deadline. `Relay` for a coturn
    /// carrier, `Lan`/`Public`/`Srflx` for the three direct tiers.
    tier: DirectTier,
    /// FR-139 — diagnostic sub-kind when `tier == DirectTier::Lan` (`loopback` / `subnet` / `routed`).
    lan_path_kind: Option<super::candidates::LanPathKind>,
    /// rc.276 diagnostics — did WE initiate this carrier's flow (outbound dial /
    /// our own allocation), or was it adopted from an authenticated INBOUND
    /// dial (accept re-point / accepted-probe promote)? The winhost-a corp-VPN
    /// case turns on exactly this split: outbound-initiated flows are policy-
    /// dropped while inbound-accepted ones pass — and pre-rc.276 the
    /// `initiate` bit was discarded at install, so the peers view couldn't
    /// distinguish them.
    initiated: bool,
    /// rc.276 diagnostics — the sweep's latest `peer_handshake_done` read
    /// (set-once WG session latch, either role). Stamped each tick next to
    /// `stalled`; `false` until the first sweep after install.
    hs_done: bool,
    /// rc.276 diagnostics — the carrier socket's LOCAL address (for a relay
    /// carrier: the allocation's relayed address). Which socket each
    /// direction rides is the exact question the winhost-a field captures need
    /// answered.
    carrier_local: Option<std::net::SocketAddr>,
    /// rc.276 diagnostics — the carrier's send destination (direct: the dial
    /// dst or the accepted peer's observed src; relay: the peer's relayed
    /// address).
    carrier_dst: Option<std::net::SocketAddr>,
    /// Which relay flavour this carrier is; `None` for direct carriers.
    ///
    /// Started life (rc.276) as a `&'static str` label purely for the peers
    /// view. It is now also LOAD-BEARING: the DERP regrade
    /// ([`RelayCoordinator::derp_regrade_due`]) branches on it, so it is typed —
    /// a carrier decision must not hang off a debug string that a stray edit to
    /// the display label could silently change.
    relay_kind: Option<crate::overlay::relay_link::RelayKind>,
    /// The DERP incumbent remains active until this authorized ORG link
    /// proves an initiator-role WG handshake on its own private session.
    org_upgrade: Option<(ReadyLink, Instant)>,
    org_recovery_until: Option<Instant>,
    org_recovery_notified_until: Option<Instant>,
    org_recovery_needs_query: bool,
}

impl Installed {
    /// rc.279 — every field's inert default in ONE place. Install sites
    /// override only what they actually decide (`..Installed::base(…)`
    /// struct-update), so a new diagnostics field lands HERE instead of in
    /// every literal (adding `stalled`, then `initiated`, each swept ~20
    /// literals in this file and broke E0063 twice in a single session).
    /// `is_direct` is derived (`tier != Relay`) — every site agreed on that
    /// mapping, including the two that computed `tier` FROM `is_direct`.
    fn base(pubkey: [u8; 32], overlay_ip: Ipv4Addr, tier: DirectTier, now: Instant) -> Self {
        Installed {
            pubkey,
            overlay_ip,
            is_direct: !matches!(tier, DirectTier::Relay),
            carrier_gen: NEXT_CARRIER_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            since: now,
            last_traffic: (0, 0),
            primary_traffic: (0, 0),
            bad_sweeps: 0,
            last_one_way_sample_at: None,
            poke: None,
            early_standby: false,
            early_standby_logged: None,
            biz_proof_ok_at: None,
            proof_tx_mark: None,
            confirm_due: None,
            stalled: false,
            initiated: false,
            hs_done: false,
            carrier_local: None,
            carrier_dst: None,
            relay_kind: None,
            org_upgrade: None,
            org_recovery_until: None,
            org_recovery_notified_until: None,
            org_recovery_needs_query: false,
            last_rtt_ms: None,
            last_rx_at: now,
            relay_local: None,
            relay_dst: None,
            public_direct_dst: None,
            rx_denied: 0,
            rx_denied_noroute: 0,
            rx_would_deny: 0,
            reinit_recent: 0,
            reinit_window_from: now,
            tier,
            lan_path_kind: None,
        }
    }
}

/// Phase C (D8) — re-run the direct-upgrade evaluation every Nth fallback tick
/// (6 × [`FALLBACK_TICK`] ≈ 30 s). A lapsed suppression penalty otherwise only
/// matters when the next netmap happens to arrive, so a quiet mesh would never
/// re-attempt direct after a fallback; this drives that retry (and Phase C
/// punch convergence at large install skew) without a netmap.
const REUPGRADE_EVERY_N_TICKS: u32 = 6;
/// rc.139 — a dead RELAY carrier (one-way, same `tx>rx` signal) is usually a
/// STALE coturn port: the peer re-allocated (restart/churn → new port) and we
/// kept dialing the old one. Refresh it (re-request → fresh allocation, re-dial
/// the peer's CURRENT address) — but not more than once per this window, so two
/// ends each refreshing don't ping-pong faster than they can converge.
const RELAY_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
/// How often the carrier-health sweep runs. Cheap (lock-free atomic reads), so
/// a tighter cadence is fine and makes detection quicker.
const FALLBACK_TICK: Duration = Duration::from_secs(5);
/// How long the walk runs every tick after a direct candidate revives (two
/// ticks: the probe starts on the first, the second catches a late pong).
const PATH_REVIVED_WALK: Duration = Duration::from_secs(10);
/// F2 — how often each direct peer hears our `STANDBY_HELLO`.
const STANDBY_HELLO_EVERY: Duration = Duration::from_secs(20);
/// F2 — a proof unanswered this long starts standby copies: longer than a
/// healthy path's RTT, so a healthy one-way stream's proofs never copy.
const STANDBY_ARM_AFTER: Duration = Duration::from_millis(200);
/// F2 — while a proof is pending, the tees are re-decided this often.
const STANDBY_WATCH_TICK: Duration = Duration::from_millis(100);
/// F4 — while an upgrade probe is in flight, its latch is checked this often.
/// The responder end promotes the moment the initiator's first direct packet
/// arrives; until the initiator promotes too, its stream still rides `/derp`
/// in the relay carrier's session, which the responder has just replaced, so
/// that direction is dark for the initiator's promote lag (F0-WAN: 0–1 s, the
/// scout tick's phase).
const PROBE_WATCH_TICK: Duration = Duration::from_millis(100);
const BUSINESS_SCOUT_TICK: Duration = Duration::from_secs(1);
/// F5 — the business watch: between scout ticks, each established direct
/// carrier's business tx/rx counters are sampled this often (lock-free reads).
const BUSINESS_WATCH_TICK: Duration = Duration::from_millis(250);
/// F5 — business traffic left unanswered this long on an established direct
/// carrier arms the proof. It is counted from the first sample that saw tx
/// climb with rx flat, never from the last rx, so an idle carrier's first
/// packet is judged on its own wait and not on the idle time before it.
///
/// Why this value. TCP backs its retransmissions off at roughly 0.2 / 0.6 /
/// 1.4 / 3.0 s after a loss. The 1 s scout armed 1–2 s into an outage, so the
/// standby copies (F2) reached `/derp` after the 1.4 s retransmission and the
/// stream waited for the 3.0 s one: every break in the 11-11 field run
/// stalled the business stream 3.4 s. Armed here 0.65–0.9 s in, the copies
/// are on `/derp` before 1.4 s. A healthy direct path answers far inside the
/// window; a slower one (above ~0.4 s RTT) only gets a proof whose answer
/// stops the copies again — the trade F1 already makes.
const BUSINESS_WATCH_UNANSWERED: Duration = Duration::from_millis(400);

/// F6 — the early standby. Business traffic on an established direct carrier
/// that has gone unanswered this long starts its `/derp` copies at once,
/// without waiting for the F5 proof (armed 0.75–1.0 s into an outage) and the
/// F2 arm delay behind it (0.2–0.3 s more).
///
/// Why this value, and why it matters. A TCP stream over a low-latency direct
/// path retransmits 0.2, 0.6, 1.4 and 3.0 s after a loss (the netstack's and
/// Linux's 200 ms minimum RTO, doubling). Whichever retransmission is the
/// first to find the copies running resumes the stream one relay round trip
/// later. F5 + F2 started the copies 0.95–1.3 s in, so that was the 1.4 s
/// one: on a 620 ms relay the stream came back 2.0 s after the break, never
/// sooner (lab 2026-11-12, and the netstack in virtual time). Copies that
/// run by 0.45 s catch the 0.6 s retransmission: 1.2 s.
///
/// It is measured exactly (`WgDevice::peer_unanswered_for`: the first send
/// after the last receive), and it copies, nothing more: no proof is armed
/// and no carrier is judged here, so the verdict on a jittery-but-alive path
/// is exactly what it was. A healthy path answers inside the window; a slow
/// one costs duplicates on `/derp` until its next packet arrives.
const EARLY_STANDBY_AFTER: Duration = Duration::from_millis(400);
/// F6 — while some direct carrier is inside its early-standby window, the
/// decision is re-taken this often (lock-free reads). Idle otherwise.
const EARLY_STANDBY_TICK: Duration = Duration::from_millis(50);
/// F6 — after a business proof was ANSWERED on a carrier, the early standby
/// stays off this long. An answered proof behind unanswered traffic is a
/// one-way stream on a live path (a video uplink, a peer gone quiet); each of
/// its recurring proofs renews the hold, so such a stream is copied early
/// once, not every time its peer pauses.
const EARLY_STANDBY_HOLDOFF: Duration = Duration::from_secs(30);

/// F6 kill switch: `OVERLAY_STANDBY_EARLY=0` leaves the copies to F5 + F2
/// (the proof first, then its arm delay) and turns the reciprocal copies off
/// (`StandbyTee::reciprocate`). Read once.
fn early_standby_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("OVERLAY_STANDBY_EARLY", true))
}

// This is a bounded authorization query, never a session/cache authorization.
// Discovery hints are invalidated by ordinary D0 deltas and quality cooldowns,
// so they cannot gate recovery from actual carrier loss. The server re-runs
// current policy before issuing any session or secret. Keep DERP installed.
async fn request_org_fallbacks(
    enabled: bool,
    installed: &HashMap<ObjectId, Installed>,
    peers: &HashMap<ObjectId, NetmapPeer>,
    relay: &mut Option<RelayCoordinator>,
    now: Instant,
) -> Vec<ObjectId> {
    request_org_fallbacks_inner(enabled, installed, peers, relay, now, None).await
}

async fn request_org_fallbacks_inner(
    enabled: bool,
    installed: &HashMap<ObjectId, Installed>,
    peers: &HashMap<ObjectId, NetmapPeer>,
    relay: &mut Option<RelayCoordinator>,
    now: Instant,
    reactive_peers: Option<&HashSet<ObjectId>>,
) -> Vec<ObjectId> {
    if !enabled {
        return Vec::new();
    }
    let Some(relay) = relay.as_mut() else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    for (id, current) in installed {
        if reactive_peers.is_some_and(|hinted| !hinted.contains(id))
            || current.is_direct
            || current.relay_kind != Some(RelayKind::Derp)
            || current.org_recovery_until.is_some_and(|until| now < until)
        {
            continue;
        }
        let Some(metadata) = peers.get(id).filter(|p| p.supports_org_relay) else {
            continue;
        };
        let Some(peer) = peer_config_from_netmap(metadata) else {
            continue;
        };
        if peer.public_key != current.pubkey || peer.overlay_ip != current.overlay_ip {
            continue;
        }
        candidates.push(*id);
    }
    // DERP never carries a line peer. An ordinary carrierless peer joins this
    // lane only after an actual unanswered request exhausts its initial grace;
    // fresh ordinary establishment still belongs to the normal ladder.
    candidates.extend(
        peers
            .iter()
            .filter(|(id, p)| {
                reactive_peers.is_none_or(|hinted| hinted.contains(*id))
                    && (p.backbone_only
                        || relay.ungranted_org_retry_due(id, now)
                        || (reactive_peers.is_some()
                            && peer_config_from_netmap(p).is_some_and(|current| {
                                relay.matching_ungranted_peer(id, &current)
                            })))
                    && p.supports_org_relay
                    && p.reachable
                    && !installed.contains_key(id)
            })
            .map(|(id, _)| *id),
    );
    if reactive_peers.is_some() {
        let candidates = candidates
            .into_iter()
            .filter_map(|id| Some((id, peer_config_from_netmap(peers.get(&id)?)?)))
            .collect();
        return relay
            .request_org_fallback_batch_reactive(candidates, now)
            .await;
    }
    let lines: Vec<ObjectId> = peers
        .iter()
        .filter(|(_, p)| p.backbone_only)
        .map(|(id, _)| *id)
        .collect();
    relay.renew_expiring_lines(&lines, now).await;
    relay.request_org_fallback_batch(candidates, now).await
}

fn reconcile_org_recovery(
    wg: &mut WgDevice,
    by_node: &mut HashMap<ObjectId, Installed>,
    relay: &mut Option<RelayCoordinator>,
    org_q: &mut OrgBindQueue,
    alloc_q: &mut RelayAllocQueue,
    relay_bq: &mut RelayBuildQueue,
) {
    for (nid, e) in by_node.iter_mut() {
        if let Some(until) = wg.org_recovery_until(&e.pubkey)
            && e.org_recovery_notified_until.is_none_or(|old| until > old)
        {
            e.org_recovery_until = Some(until);
            e.org_recovery_notified_until = Some(until);
            e.org_recovery_needs_query = true;
            e.org_upgrade = None;
            wg.cancel_org_upgrade(&e.pubkey);
            org_q.invalidate(nid);
            alloc_q.invalidate(nid);
            relay_bq.invalidate(nid);
            if let Some(r) = relay.as_mut() {
                r.org_bind_failed(nid);
            }
        }
    }
}
fn finish_org_recovery_queries(
    sent: Vec<ObjectId>,
    wg: &WgDevice,
    by_node: &mut HashMap<ObjectId, Installed>,
) {
    for nid in sent {
        if let Some(e) = by_node.get_mut(&nid)
            && wg.finish_org_recovery_query(&e.pubkey)
        {
            e.org_recovery_needs_query = false;
            e.org_recovery_until = None;
            e.org_recovery_notified_until = None;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn request_reconciled_org_fallbacks(
    enabled: bool,
    wg: &mut WgDevice,
    installed: &mut HashMap<ObjectId, Installed>,
    peers: &HashMap<ObjectId, NetmapPeer>,
    relay: &mut Option<RelayCoordinator>,
    org_q: &mut OrgBindQueue,
    alloc_q: &mut RelayAllocQueue,
    relay_bq: &mut RelayBuildQueue,
    now: Instant,
) -> Vec<ObjectId> {
    // A delayed main loop can resume on this tick before its scout. Discharge
    // old work first, even when the local recovery backoff already expired.
    reconcile_org_recovery(wg, installed, relay, org_q, alloc_q, relay_bq);
    let sent = request_org_fallbacks(enabled, installed, peers, relay, now).await;
    finish_org_recovery_queries(sent.clone(), wg, installed);
    sent
}

/// #279 — whether a business proof whose handshake was answered still owes
/// DATA back: only if business was sent after the proof armed. The proof was
/// armed by a send that went unanswered; if that send was simply lost and the
/// sender is sparse (field 2026-11-17: one packet per 15 s, past the 12 s data
/// window), nothing is owed, and convicting read the single loss as a one-way
/// data path. A sender that keeps sending (TCP retransmits, a one-way stream:
/// the 11-03 blackhole) still owes, and is judged as before. Without a
/// snapshot for THIS proof the strict proof stands.
/// `OVERLAY_BUSINESS_DATA_OWED=0` restores the strict proof everywhere.
fn business_data_owed(
    mark: Option<(Instant, u64)>,
    armed_at: Instant,
    tx_now: Option<u64>,
) -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| crate::env::flag("OVERLAY_BUSINESS_DATA_OWED", true)) {
        return true;
    }
    match (mark, tx_now) {
        (Some((at, tx_at_arm)), Some(tx)) if at == armed_at => tx > tx_at_arm,
        _ => true,
    }
}

/// §6.3 F1 kill switch: `OVERLAY_BUSINESS_POKE_FAST=0` restores the pre-F1
/// business proof (one initiation, 6 s window). Read once.
fn business_poke_fast() -> bool {
    static FAST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FAST.get_or_init(|| crate::env::flag("OVERLAY_BUSINESS_POKE_FAST", true))
}

/// #279 — `OVERLAY_BUSINESS_DATA_PROOF` (default ON): a business proof is
/// settled only once DATA comes back on the direct carrier, not by a handshake
/// alone. `0` restores the handshake-only answer.
/// #280 — `OVERLAY_RESPONDER_CONFIRM` (default ON): a handshake we answered
/// on a direct carrier must be confirmed by the initiator's keepalive within
/// `RESPONDER_CONFIRM_DEADLINE`, else the carrier is convicted one-way.
fn responder_confirm() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("OVERLAY_RESPONDER_CONFIRM", true))
}

/// #280 kill switch: `OVERLAY_RESPONDER_VERIFY=0` restores the immediate
/// conviction. Default ON: an unconfirmed answered handshake first gets one
/// verification round trip of our own (`PokeArm::from_confirm`), and only an
/// unanswered verification convicts. The confirmation is ONE keepalive, so
/// convicting on its absence alone read a single lost datagram as a one-way
/// path — field 2026-11-17, siat45 ↔ wsl-debian at ~10 % burst loss: the
/// carrier was torn down every few minutes while both directions delivered.
fn responder_verify() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("OVERLAY_RESPONDER_VERIFY", true))
}

fn business_data_proof() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("OVERLAY_BUSINESS_DATA_PROOF", true))
}

fn business_poke_window() -> Duration {
    if business_poke_fast() {
        crate::overlay::lifecycle::BUSINESS_POKE_DEADLINE
    } else {
        crate::overlay::lifecycle::BUSINESS_POKE_LEGACY_DEADLINE
    }
}

/// SRTT-scaled business watch window: keeps `base` (default 400 ms) on low-RTT
/// paths and scales up to 5 s on 500–1500 ms weak links.
pub(super) fn adaptive_business_watch_window(base: Duration, srtt_ms: Option<u32>) -> Duration {
    match srtt_ms {
        Some(rtt) => {
            let srtt = u64::from(rtt);
            crate::overlay::lifecycle::adaptive_deadline(
                srtt,
                srtt / 4,
                250,
                base.as_millis() as u64,
                5_000,
            )
        }
        None => base,
    }
}

/// SRTT-scaled early standby threshold (floor [`EARLY_STANDBY_AFTER`] = 400 ms,
/// cap 4 s).
pub(super) fn adaptive_early_standby_after(srtt_ms: Option<u32>) -> Duration {
    match srtt_ms {
        Some(rtt) => {
            let srtt = u64::from(rtt);
            crate::overlay::lifecycle::adaptive_deadline(
                srtt,
                srtt / 4,
                250,
                EARLY_STANDBY_AFTER.as_millis() as u64,
                4_000,
            )
        }
        None => EARLY_STANDBY_AFTER,
    }
}

/// SRTT-scaled standby tee arm delay (floor [`STANDBY_ARM_AFTER`] = 200 ms,
/// cap 2.5 s).
pub(super) fn adaptive_standby_arm_after(srtt_ms: Option<u32>) -> Duration {
    match srtt_ms {
        Some(rtt) => {
            let srtt = u64::from(rtt);
            crate::overlay::lifecycle::adaptive_deadline(
                srtt,
                srtt / 4,
                250,
                STANDBY_ARM_AFTER.as_millis() as u64,
                2_500,
            )
        }
        None => STANDBY_ARM_AFTER,
    }
}

/// SRTT-scaled fallback recheck delay after a netstate Major arms forced pokes.
fn adaptive_major_recheck_after(by_node: &HashMap<ObjectId, Installed>) -> Duration {
    let min_window = by_node
        .values()
        .filter(|e| e.poke.is_some_and(|p| p.from_major))
        .map(|e| crate::overlay::lifecycle::adaptive_major_poke_deadline(e.last_rtt_ms))
        .min();
    match min_window {
        Some(w) => (w + Duration::from_millis(250)).max(MAJOR_RECHECK_AFTER),
        None => MAJOR_RECHECK_AFTER,
    }
}

fn business_poke_recheck(by_node: &HashMap<ObjectId, Installed>, now: Instant) -> Option<Duration> {
    let base_window = business_poke_window();
    let deadline = by_node
        .values()
        .filter_map(|e| {
            let p = e.poke?;
            if !p.from_business || p.from_major {
                return None;
            }
            let window = if e.is_direct {
                crate::overlay::lifecycle::adaptive_business_poke_deadline(
                    base_window,
                    e.last_rtt_ms,
                )
            } else {
                crate::overlay::lifecycle::adaptive_relay_business_poke_deadline(e.last_rtt_ms)
            };
            Some(p.at + window + Duration::from_millis(250))
        })
        // #280 — an answered handshake coming due for its confirmation.
        .chain(
            by_node
                .values()
                .filter_map(|e| e.confirm_due)
                .map(|d| d + Duration::from_millis(250)),
        )
        .min()?;
    let wait = deadline
        .saturating_duration_since(now)
        .max(Duration::from_millis(100));
    (wait < FALLBACK_TICK).then_some(wait)
}

/// FR-97 P3i — how often the host firewall is asked again what it lets a mesh
/// peer reach on the adapter. Zones and rules change by hand and rarely; the
/// sweep's view publish (every [`FALLBACK_TICK`]) carries a new answer out.
const HOST_FIREWALL_REPROBE: Duration = Duration::from_secs(600);
/// #26 — after a netstate MAJOR arms the forced revalidation pokes, pull the
/// next fallback tick forward to just past
/// [`lifecycle::MAJOR_POKE_DEADLINE`] instead of letting it land wherever
/// the 5 s grid happens to be. Without this the tight window buys much less
/// than it looks: the deadline is only ever EVALUATED on a tick, so a 2 s rule
/// judged on a 5 s grid convicts somewhere in 2–7 s (mean ~4.5) purely on the
/// phase of a timer started when the runtime did.
///
/// The margin over the deadline is deliberate and must stay comfortably above
/// timer jitter: the conviction predicate is a strict `>`, so a tick landing a
/// hair early doesn't just miss — it costs a whole `FALLBACK_TICK`. Locked
/// against both bounds by `major_recheck_lands_inside_the_grid`.
///
/// Reusing the fallback interval (rather than adding a select arm) is the
/// point: conviction alone changes nothing a peer can feel, and the SAME tick
/// body is what rebuilds — `install_peers` runs right behind the sweep inside
/// the post-Major `fast_reupgrade_until` window, and the DERP floor it builds
/// is synchronous over an already-open mux. One pulled-forward tick therefore
/// convicts, re-floors and republishes in a single pass.
const MAJOR_RECHECK_AFTER: Duration = Duration::from_millis(2_250);
/// #27 — minimum spacing between demote-follows for the SAME peer. Comfortably
/// above one carrier build + handshake, so a successful follow is never
/// re-triggered by frames already in flight, and short enough that a follow
/// declined for a transient reason (mux mid-reconnect) retries promptly rather
/// than waiting out the ordinary walk.
const DERP_FOLLOW_COOLDOWN: Duration = Duration::from_secs(5);

/// #34 — how long a freshly PROMOTED direct carrier is immune to the
/// demote-follow. The peer still has its own probe → latch → cutover to
/// finish (measured 4.2-7.4 s on a healthy LAN) and is legitimately still on
/// the relay until then; without this, our own promotion is torn down by the
/// peer's in-flight relay frames in the same second, and each round books a
/// strike that escalates the hold-down toward 15 minutes.
pub(crate) const PROMOTE_FOLLOW_GRACE: Duration = Duration::from_secs(15);
/// #28 — how soon after the `/derp` WS returns to pull the establish walk in.
/// Short but not zero: the WS is registered by the time `mark_up` fires, and a
/// small delay lets a burst of reconnects (central + regional muxes coming back
/// together) coalesce into ONE walk instead of one apiece.
const DERP_RECOVERY_RECHECK: Duration = Duration::from_millis(300);
/// #28 — how long to keep walking every tick after a `/derp` recovery. Long
/// enough to cover a second flap (the field case reconnected twice inside 2 s)
/// without becoming a standing cost: outside this window the walk returns to
/// its ~30 s cadence.
const DERP_RECOVERY_WALK_WINDOW: Duration = Duration::from_secs(15);
/// P8 — resume-from-suspend detection threshold: across one sweep interval,
/// wall-clock advancing this much MORE than the monotonic clock means the host
/// slept in between (monotonic clocks exclude suspend on Windows and Linux —
/// QPC and CLOCK_MONOTONIC both stop). Well above any NTP step correction.
const RESUME_SKEW_THRESHOLD: Duration = Duration::from_secs(120);

/// P8 — did the host suspend between two sweep samples? Pure (tested with
/// synthetic deltas). On resume every installed carrier is dead (NAT
/// mappings/firewall pinholes expired, peers tore their ends down while we
/// slept) and every cooldown is stale evidence — the caller drops both and
/// re-coordinates from scratch, exactly like a fresh session but without
/// losing the WS or the TUN.
fn resumed_from_suspend(mono_elapsed: Duration, wall_elapsed: Duration) -> bool {
    wall_elapsed > mono_elapsed + RESUME_SKEW_THRESHOLD
}
/// P1 (S6) — outbound TUN→pump queue depth. Sized for a full burst of
/// in-flight packets between the reader and the pump; the reader-side
/// backpressure warn fires if the pump ever lets it fill.
const OUTBOUND_QUEUE_PKTS: usize = 512;
/// Most packets the outbound pump hands the sender per call (one GSO send
/// carries at most 64 segments on Linux).
const OUTBOUND_BURST_PKTS: usize = 64;
/// Most decrypted packets the inbound writer hands the TUN per call: a Linux
/// offload device coalesces each TCP run among them into one super-packet
/// write. wireguard-go's batch size.
const INBOUND_BURST_PKTS: usize = 128;

/// rc.211 (re-scoped by P1/S6) — slow-handler watchdog threshold. Since P1 the
/// data plane runs entirely off-loop (reader → outbound pump → carriers), so a
/// slow select! arm can no longer delay packets — a trip here now means
/// CONTROL-PLANE convergence is late (carrier repair, netmap install,
/// inbound-init answering — the last still latency-relevant at the ~5 s WG
/// init retransmit). The same threshold guards the pump's per-packet send
/// (`pump:send_ip_packet`) and the reader-side backpressure twin, where a trip
/// IS a data-plane incident (a wedged carrier send). Permanent telemetry: this
/// is the tripwire that catches anyone re-coupling work onto the pump or
/// fattening a control arm.
const LOOP_STALL_WARN_MS: u128 = 250;

/// rc.211 — log a named slow handler / slow send (see [`LOOP_STALL_WARN_MS`]).
fn warn_if_slow(stage: &'static str, t0: Instant) {
    let ms = t0.elapsed().as_millis();
    if ms > LOOP_STALL_WARN_MS {
        warn!(
            stage,
            ms,
            "overlay: handler ran long (control-plane latency; data plane unaffected unless stage is pump:*)"
        );
    }
}

/// P1 (S6) test hook — when non-zero, the Netmap arm sleeps this long at its
/// top (async — the arm is genuinely busy on the loop for the duration).
/// Lets `control_stall_does_not_delay_outbound` prove a fat control arm can
/// no longer delay outbound packets. `None` (inert) outside tests.
///
/// Keyed by the stalled runtime's OWN public key: the static is process-wide,
/// and an unscoped stall froze every runtime in the test binary — a parallel
/// test's netmap prune landed ~4 s late (two netmaps × 2 s) and
/// `reattach_rejoins_reconciles_and_then_prunes` failed whenever the two
/// overlapped.
#[cfg(test)]
static TEST_NETMAP_STALL: std::sync::Mutex<Option<([u8; 32], u64)>> = std::sync::Mutex::new(None);

/// Test hook (R3-#4): injects artificial OS DNS teardown latency inside the
/// background `OsDnsWorker` for a specific runtime public key, proving that
/// slow OS DNS shell commands (`resolvectl` / PowerShell NRPT / `scdns`)
/// cannot stall `OverlayNetmapAck` past the 5 s containment barrier.
#[cfg(test)]
static TEST_OS_DNS_TEARDOWN_DELAY: std::sync::Mutex<Option<([u8; 32], u64)>> =
    std::sync::Mutex::new(None);

fn spawn_os_dns_worker(
    #[cfg(test)] pubkey: [u8; 32],
) -> (
    mpsc::UnboundedSender<OsDnsOp>,
    mpsc::UnboundedReceiver<OsDnsEvent>,
    tokio::task::JoinHandle<()>,
) {
    let (op_tx, mut op_rx) = mpsc::unbounded_channel::<OsDnsOp>();
    let (evt_tx, evt_rx) = mpsc::unbounded_channel::<OsDnsEvent>();
    let handle = tokio::spawn(async move {
        let mut guard: Option<dns::DnsOsGuard> = None;

        async fn drop_guard_off_loop(
            prev: Option<dns::DnsOsGuard>,
            #[cfg(test)] pubkey: [u8; 32],
        ) {
            #[cfg(test)]
            {
                let delay_ms = TEST_OS_DNS_TEARDOWN_DELAY
                    .lock()
                    .unwrap()
                    .filter(|(k, _)| *k == pubkey)
                    .map_or(0, |(_, ms)| ms);
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
            if let Some(g) = prev {
                let _ = tokio::task::spawn_blocking(move || drop(g)).await;
            }
        }

        while let Some(op) = op_rx.recv().await {
            match op {
                OsDnsOp::RevertSplit { unsteer_exit_magic } => {
                    drop_guard_off_loop(
                        guard.take(),
                        #[cfg(test)]
                        pubkey,
                    )
                    .await;
                    if let Some(old_magic) = unsteer_exit_magic {
                        dns::unsteer_default_dns(old_magic.as_deref()).await;
                    }
                }
                OsDnsOp::ConfigureSplit {
                    generation,
                    self_v4,
                    magic_domain,
                    link,
                    unsteer_exit_magic,
                } => {
                    drop_guard_off_loop(
                        guard.take(),
                        #[cfg(test)]
                        pubkey,
                    )
                    .await;
                    if let Some(old_magic) = unsteer_exit_magic {
                        dns::unsteer_default_dns(old_magic.as_deref()).await;
                    }
                    let next_guard =
                        dns::configure_os(self_v4, &magic_domain, link.as_deref()).await;
                    let active = next_guard.active();
                    let bypassed = next_guard.bypassed().map(str::to_string);
                    guard = Some(next_guard);
                    let _ = evt_tx.send(OsDnsEvent::SplitConfigured {
                        generation,
                        active,
                        bypassed,
                    });
                }
                OsDnsOp::SteerExit {
                    generation,
                    target,
                    magic_domain,
                } => {
                    let steered = dns::steer_default_dns(target, magic_domain.as_deref()).await;
                    let _ = evt_tx.send(OsDnsEvent::ExitSteered {
                        generation,
                        steered,
                    });
                }
                OsDnsOp::UnsteerExit { magic_domain } => {
                    dns::unsteer_default_dns(magic_domain.as_deref()).await;
                }
                OsDnsOp::Shutdown { done } => {
                    drop_guard_off_loop(
                        guard.take(),
                        #[cfg(test)]
                        pubkey,
                    )
                    .await;
                    let _ = done.send(());
                    break;
                }
            }
        }
        if let Some(g) = guard.take() {
            let _ = tokio::task::spawn_blocking(move || drop(g)).await;
        }
    });
    (op_tx, evt_rx, handle)
}

/// rc.211 — a finished OFF-LOOP QUIC-over-TURN carrier build (see
/// [`RelayBuildQueue`]). `quic: None` = the QUIC handshake failed/timed out →
/// the commit installs the link's already-built raw relay carrier (today's
/// fallback semantics, unchanged — just no longer blocking the loop).
struct BuiltRelay {
    epoch: u64,
    link: ReadyLink,
    quic: Option<Arc<Carrier>>,
}

fn should_commit_built_relay(
    relay_bq: &mut RelayBuildQueue,
    current_peers: &HashMap<ObjectId, NetmapPeer>,
    path_trial_managed: &std::sync::Mutex<HashSet<ObjectId>>,
    node_id: ObjectId,
    epoch: u64,
    relay_kind: RelayKind,
) -> bool {
    let cur = relay_bq.take_if_current(&node_id, epoch);
    if !cur {
        return false;
    }
    let Some(np) = current_peers.get(&node_id) else {
        return false;
    };
    if np.backbone_only && relay_kind != RelayKind::Org {
        return false;
    }
    !path_trial_managed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&node_id)
}

/// P2 (rc.211 + rc.218 merged) — epoch-token ABA bookkeeping for OFF-LOOP work,
/// generic over the completion payload. One instance per off-loop pipeline:
///
/// * `in_flight` maps node → the epoch stamped at spawn; a completion commits
///   ONLY if its epoch is still current, so any invalidating event (peer
///   removed, direct carrier installed / `coord.forget`) simply removes the
///   entry and the stale completion is dropped on arrival — immune to the
///   forget→re-request ABA a plain "is in flight" set would have.
/// * Call sites that would start duplicate work consult `in_flight` first
///   (see the per-alias docs below for each pipeline's specifics).
struct EpochQueue<T> {
    in_flight: HashMap<ObjectId, u64>,
    epoch: u64,
    tx: mpsc::Sender<T>,
}

impl<T> EpochQueue<T> {
    /// Stamp new in-flight work for `node` (supersedes any prior stamp).
    fn stamp(&mut self, node: ObjectId) -> u64 {
        self.epoch += 1;
        self.in_flight.insert(node, self.epoch);
        self.epoch
    }
    /// Invalidate any in-flight work for `node` — its completion will be
    /// dropped on arrival.
    fn invalidate(&mut self, node: &ObjectId) {
        self.in_flight.remove(node);
    }
    /// `true` iff `(node, epoch)` is still the CURRENT work for its peer;
    /// clears the entry either way (the completion consumes the slot).
    fn take_if_current(&mut self, node: &ObjectId, epoch: u64) -> bool {
        if self.in_flight.get(node) == Some(&epoch) {
            self.in_flight.remove(node);
            true
        } else {
            false
        }
    }
}

/// rc.211 — OFF-LOOP relay carrier builds. The QUIC-over-TURN rendezvous
/// (`Carrier::quic_relay`, capped at [`QUIC_BUILD_TIMEOUT`] = 8 s) used to run
/// INLINE on the steady-state select! loop — the field-proven head-of-line
/// stall behind the 1–2 s overlay RTT plateaus (the S1 watchdog named it five
/// times at 8.06 s in one 150 s run). `install_ready` spawns the build and the
/// completion is committed by a dedicated select! arm. `install_peers`' relay-
/// coordination branch checks `in_flight` so it never spawns a DUPLICATE
/// coordination for a peer whose carrier is mid-build (post-`try_build` the
/// coordinator no longer tracks the peer, so `!is_tracking` alone would
/// re-request during the 8 s window).
type RelayBuildQueue = EpochQueue<BuiltRelay>;

/// rc.218 — a finished OFF-LOOP relay ALLOCATE (see [`RelayAllocQueue`]).
/// `conn: None` = every TURN candidate failed/timed out → the commit arm
/// `forget`s the peer so the next netmap/sweep tick re-requests cleanly
/// (replacing the old park-in-`pending`-forever, which left a peer whose one
/// allocate failed PERMANENTLY blocked — nothing ever cleared `pending`).
struct AllocDone {
    epoch: u64,
    node_id: ObjectId,
    conn: Option<Arc<dyn crate::transport::relay::RelayConn>>,
}

/// rc.218 — OFF-LOOP relay allocates. rc.211 moved the QUIC-over-TURN build
/// off-loop and flagged `on_grant`'s inline DNS + TURN allocate (UDP 5 s →
/// TURNS/TCP 6 s caps per candidate) as "next in line if it ever fires in the
/// field" — it did: winhost-a's rc.213–216 logs still show `stalled the data
/// plane` from exactly this await on its hostile corp path. The `RelayGrant`
/// arm stashes the creds (`grant_accept`, sync), spawns
/// [`RelayCoordinator::allocate_for_pair`], and a dedicated select! arm
/// commits the result (`commit_alloc`, µs). Same epoch-token ABA guard, with
/// NO per-site invalidation plumbing except the P7 force-DERP conversion
/// (`invalidate` — a stale `AllocDone` landing after the pair re-cycled into
/// `pending` would otherwise commit a TURN link inside the forced window; the
/// orphan coturn allocation idles out at the server's TTL): LAST GRANT WINS
/// (every grant re-stamps, superseding any in-flight allocate), a stale
/// completion drops on epoch mismatch, and `commit_alloc` requiring the peer
/// still in `pending` drops the forgotten-not-re-requested case. While an
/// allocate is in flight the peer stays in `pending`, so `is_tracking` keeps
/// deduping re-requests exactly as before.
type RelayAllocQueue = EpochQueue<AllocDone>;

/// FR-19 P4b — a finished OFF-LOOP org-relay bind (see [`OrgBindQueue`]).
/// `conn: None` = no endpoint challenged → the commit arm drops the session
/// so the pair takes the TURN/DERP path on its next request.
struct OrgBindDone {
    epoch: u64,
    generation: u64,
    peer_public_key: [u8; 32],
    peer_overlay_ip: Ipv4Addr,
    node_id: ObjectId,
    relay_node_id: ObjectId,
    conn: Option<Arc<crate::overlay::orgrelay::client::OrgRelayConn>>,
    outcomes: Vec<crate::overlay::orgrelay::client::EndpointOutcome>,
}

/// FR-19 P4b — OFF-LOOP org-relay binds: the `RelayAllocQueue` discipline
/// applied to the bind handshake, because a network round trip per endpoint
/// must never run on the data-plane loop. Same epoch-token ABA guard — a
/// stale completion drops on epoch mismatch, and `commit_org_bind` requiring
/// the SAME session (by VNI) drops a bind that a re-mint superseded mid-flight.
type OrgBindQueue = EpochQueue<OrgBindDone>;

/// Result of one endpoint's off-loop short-burst MTU UDP probe.
struct EndpointBurstResult {
    endpoint: SocketAddr,
    base_rtt_ms: Option<u32>,
    base_jitter_ms: Option<u32>,
    base_loss_permille: Option<u16>,
    verdict: super::orgrelay::prober::BurstProbeVerdict,
}

/// Finished off-loop short-burst UDP probe batch for one relay node.
struct BurstReprobeDone {
    relay_node_id: ObjectId,
    /// `true` when triggered for an expired demotion (`due_for_reprobe`),
    /// `false` when triggered by elevated probe loss or an active demotion.
    was_due_reprobe: bool,
    results: Vec<EndpointBurstResult>,
}

/// Compute the privacy-preserving local network fingerprint hash from the
/// runtime's current local interface endpoints and srflx candidates.
fn compute_runtime_network_key(
    direct_ctx: Option<&DirectCtx>,
    base_endpoints: &[String],
    srflx_advertised: &[String],
) -> String {
    let mut local_addrs: Vec<SocketAddr> = base_endpoints
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect();
    if let Some(ctx) = direct_ctx {
        local_addrs.extend(
            ctx.endpoints
                .iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok()),
        );
    }
    let srflx_addrs: Vec<SocketAddr> = srflx_advertised
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect();
    super::orgrelay::demotion::compute_network_key_hash(&local_addrs, &srflx_addrs)
}

type BurstTargetSpec = (
    SocketAddr,
    Option<String>,
    Option<u32>,
    Option<u32>,
    Option<u16>,
);

/// Spawn a non-blocking off-loop short-burst MTU UDP probe across `targets`.
fn spawn_burst_reprobe(
    tx: mpsc::Sender<BurstReprobeDone>,
    relay_node_id: ObjectId,
    was_due_reprobe: bool,
    targets: Vec<BurstTargetSpec>,
) {
    tokio::spawn(async move {
        let jobs = targets.into_iter().map(
            |(endpoint, via, base_rtt_ms, base_jitter_ms, base_loss_permille)| async move {
                let verdict =
                    super::orgrelay::prober::probe_burst(endpoint, via.as_deref()).await;
                EndpointBurstResult {
                    endpoint,
                    base_rtt_ms,
                    base_jitter_ms,
                    base_loss_permille,
                    verdict,
                }
            },
        );
        let results = futures::future::join_all(jobs).await;
        let _ = tx
            .send(BurstReprobeDone {
                relay_node_id,
                was_due_reprobe,
                results,
            })
            .await;
    });
}

/// A queued relay request is not authority to demote a recovered direct path.
/// There is no direct-vs-relay quality grant in this protocol slice.
fn org_bind_needed(tracking: bool, installed: Option<&Installed>) -> bool {
    !installed.is_some_and(|p| p.is_direct) && (tracking || installed.is_some())
}

/// Accept a true replacement without losing the pre-replacement tracking
/// reason. A duplicate mint must preserve the current bind epoch and carrier.
///
/// `standby`: the peer is direct and B8 wants this session's carrier as its
/// standby leg ([`WgDevice::wants_multipath_standby`]); it never demotes direct.
#[allow(clippy::too_many_arguments)]
fn accept_org_bind_session(
    peer: ObjectId,
    session: super::orgrelay::member::OrgSession,
    relay: &mut RelayCoordinator,
    queue: &mut OrgBindQueue,
    alloc_queue: &mut RelayAllocQueue,
    peers: &HashMap<ObjectId, NetmapPeer>,
    installed: &HashMap<ObjectId, Installed>,
    standby: bool,
) -> bool {
    if relay.org_relay_pinned(&peer)
        || installed.get(&peer).is_some_and(|e| {
            e.org_recovery_until
                .is_some_and(|until| Instant::now() < until)
                || e.org_recovery_needs_query
        })
    {
        return false;
    }
    // A peer with no carrier at all binds the other end's session at once:
    // the unresponsive-peer backoff defers only OUR re-request, and "their own
    // request still pairs us" holds only if we bind what their request minted.
    let carrierless = !installed.contains_key(&peer);
    let needed =
        org_bind_needed(relay.is_tracking(&peer), installed.get(&peer)) || standby || carrierless;
    if !relay.org_session_accept(peer, session) {
        return false;
    }
    queue.invalidate(&peer);
    if needed && let Some(pc) = peers.get(&peer).and_then(peer_config_from_netmap) {
        alloc_queue.invalidate(&peer);
        relay.forget(&peer);
        relay.org_request_bind(peer, pc);
    }
    true
}

fn cancel_org_upgrade_candidate(
    peer: &ObjectId,
    wg: &mut WgDevice,
    installed: &mut HashMap<ObjectId, Installed>,
) {
    if let Some(e) = installed.get_mut(peer) {
        wg.cancel_org_upgrade(&e.pubkey);
        wg.cancel_derp_follow(&e.pubkey);
        e.org_upgrade = None;
    }
}

/// P7 — this process's join instance (`ClientMsg::OverlayJoin::instance`).
fn process_instance() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| format!("{:016x}", rand::random::<u64>()))
}

fn org_peer_identity(peer: &NetmapPeer) -> Option<([u8; 32], Ipv4Addr)> {
    peer_config_from_netmap(peer).map(|p| (p.public_key, p.overlay_ip))
}

/// Invalidate even a carrier-less peer's pending bind on remove/rekey/re-IP.
/// Called before netmap reconciliation; epoch invalidation prevents remove /
/// re-add ABA even when the returning row has the same public key and address.
fn invalidate_org_bind_identity(
    peer: &ObjectId,
    queue: &mut OrgBindQueue,
    relay: &mut Option<RelayCoordinator>,
) {
    queue.invalidate(peer);
    if let Some(r) = relay.as_mut() {
        r.org_bind_failed(peer);
    }
}

/// B8: a late relay link may become (or replace) a direct peer's standby leg
/// only while that direct carrier is not under suspicion. Swapping legs while
/// a revalidation poke is outstanding or the sweep already counts it bad can
/// discard the proven standby in the very tick the primary is convicted, and
/// a new leg is unproven, so B8 has nothing to commit to (real network R8
/// rn-fo-org: the late ORG link replaced the validated DERP leg 17 ms before
/// the conviction, and the pair fell back to the legacy relay rebuild). The
/// refused link is closed and requested again later; the healthy-primary
/// preference for ORG over DERP is unchanged.
fn direct_standby_window(e: &Installed) -> bool {
    e.is_direct && e.poke.is_none() && e.bad_sweeps == 0 && !e.stalled
}

/// The actual org completion convergence point. Re-check live membership,
/// captured identity and direct priority AFTER the async bind, not just when
/// it starts. Rejected current work releases its session/tracking; stale work
/// must not touch a newer session. A rejected relay carrier is marked closed before its completion is dropped.
/// `standby` admits a direct peer whose B8 standby leg this bind supplies;
/// the caller then adopts the link as that leg, never as the primary.
fn commit_current_org_bind(
    done: OrgBindDone,
    queue: &mut OrgBindQueue,
    peers: &HashMap<ObjectId, NetmapPeer>,
    installed: &HashMap<ObjectId, Installed>,
    relay: &mut RelayCoordinator,
    standby: bool,
) -> Option<ReadyLink> {
    if !queue.take_if_current(&done.node_id, done.epoch) {
        if let Some(conn) = done.conn {
            conn.close();
        }
        return None;
    }
    let identity_matches = peers.get(&done.node_id).and_then(org_peer_identity)
        == Some((done.peer_public_key, done.peer_overlay_ip));
    if relay.org_relay_pinned(&done.node_id)
        || !identity_matches
        || installed.get(&done.node_id).is_some_and(|p| {
            p.is_direct && !standby
                || p.org_recovery_until
                    .is_some_and(|until| Instant::now() < until)
                || p.org_recovery_needs_query
        })
    {
        if let Some(conn) = done.conn {
            conn.close();
        }
        relay.org_bind_failed(&done.node_id);
        debug!(peer = %done.node_id, "overlay: refusing org bind commit (peer changed/removed or direct recovered)");
        return None;
    }
    match done.conn {
        Some(conn) => relay.commit_org_bind(done.node_id, done.generation, conn),
        None => {
            // FR-142 — every endpoint was tried over UDP and none answered.
            if !done.outcomes.is_empty() {
                relay.note_org_udp_bind_failed();
            }
            relay.org_bind_failed(&done.node_id);
            None
        }
    }
}

/// Run one org-relay bind off-loop and hand the result to the commit arm.
/// The socket is fresh per session: the relay binds a member by its observed
/// source, so every session needs its own.
/// FR-142 — the `/derp` leg a bind job asked for (`via_derp`), if this node's
/// mux is up and the relay is a netmap peer whose key it can address.
fn org_bind_derp_leg(
    job: &crate::overlay::orgrelay::member::OrgBindJob,
    relay: &RelayCoordinator,
    current_peers: &HashMap<ObjectId, NetmapPeer>,
) -> Option<(Arc<crate::transport::derp::DerpMux>, [u8; 32])> {
    if !job.via_derp {
        return None;
    }
    let mux = relay.derp_mux_handle().filter(|m| m.is_alive())?;
    let key = current_peers
        .get(&job.relay_node_id)
        .and_then(|p| super::decode_public(&p.wg_public_key))?;
    Some((mux, key))
}

fn spawn_org_bind(
    job: crate::overlay::orgrelay::member::OrgBindJob,
    relay_label: String,
    epoch: u64,
    tx: mpsc::Sender<OrgBindDone>,
    derp: Option<(Arc<crate::transport::derp::DerpMux>, [u8; 32])>,
) {
    use crate::overlay::orgrelay::client::{DerpLeg, OrgRelayConn, bind_any, bind_derp};
    tokio::spawn(async move {
        let mut per_endpoint = job.per_endpoint;
        // FR-142 — this network cuts our UDP to org relays: try the relay over
        // `/derp` first. A failure there falls through to the UDP bind below,
        // so a relay whose bridge is not up costs one bind budget, never the pair.
        if let Some((mux, key)) = derp {
            // A bridge that answers does so in a few `/derp` round trips; one
            // that does not must not spend the whole bind budget before UDP
            // gets its turn.
            const DERP_BIND_MAX: Duration = Duration::from_secs(10);
            let leg = DerpLeg::new(mux, key, job.vni);
            let budget = job.per_endpoint.min(DERP_BIND_MAX);
            let started = Instant::now();
            let result = bind_derp(&leg, job.vni, job.generation, &job.secret, budget).await;
            // UDP gets what is left of the grant's bind window, not a fresh
            // one: the relay stops waiting for a bind when the window ends.
            let n = u32::try_from(job.endpoints.len().max(1)).unwrap_or(u32::MAX);
            per_endpoint = job
                .per_endpoint
                .saturating_sub(started.elapsed() / n)
                .max(crate::overlay::orgrelay::member::MIN_PER_ENDPOINT);
            match result {
                Ok(rtt) => {
                    info!(peer = %job.node_id, vni = job.vni, relay = %job.relay_node_id,
                        rtt_ms = rtt.as_millis() as u64,
                        "overlay relay: org-relay bound over /derp (this network cuts our UDP to the relay) (FR-142)");
                    let conn = OrgRelayConn::over_derp(leg, job.vni, relay_label.clone())
                        .with_rebind(job.generation, job.secret.clone());
                    let conn = if crate::overlay::relay_link::org_liveness_enabled() {
                        conn.with_liveness(rtt)
                    } else {
                        conn
                    };
                    let _ = tx
                        .send(OrgBindDone {
                            epoch,
                            generation: job.generation,
                            peer_public_key: job.peer_public_key,
                            peer_overlay_ip: job.peer_overlay_ip,
                            node_id: job.node_id,
                            relay_node_id: job.relay_node_id,
                            conn: Some(Arc::new(conn)),
                            // No UDP endpoint was measured: nothing to report.
                            outcomes: Vec::new(),
                        })
                        .await;
                    return;
                }
                Err(e) => {
                    info!(peer = %job.node_id, vni = job.vni, relay = %job.relay_node_id, %e,
                        "overlay relay: org-relay bind over /derp failed — trying UDP (FR-142)");
                }
            }
        }
        let (conn, outcomes) = match bind_any(
            &job.endpoints,
            job.vni,
            job.generation,
            &job.secret,
            per_endpoint,
        )
        .await
        {
            Ok((sock, relay, outcomes)) => {
                let conn = OrgRelayConn::new(Arc::new(sock), relay, job.vni, relay_label)
                    .with_rebind(job.generation, job.secret.clone());
                // Item 6 — watch the bound leg, timed by the bind round trip
                // just measured (the winning endpoint is the last outcome).
                let conn = if crate::overlay::relay_link::org_liveness_enabled() {
                    conn.with_liveness(outcomes.last().and_then(|o| o.rtt).unwrap_or_default())
                } else {
                    conn
                };
                (Some(Arc::new(conn)), outcomes)
            }
            Err((e, outcomes)) => {
                debug!(peer = %job.node_id, vni = job.vni, %e,
                    "overlay relay: org-relay bind failed on every endpoint");
                (None, outcomes)
            }
        };
        let _ = tx
            .send(OrgBindDone {
                epoch,
                generation: job.generation,
                peer_public_key: job.peer_public_key,
                peer_overlay_ip: job.peer_overlay_ip,
                node_id: job.node_id,
                relay_node_id: job.relay_node_id,
                conn,
                outcomes,
            })
            .await;
    });
}
/// Phase B — per-socket STUN attempt timeout when gathering srflx candidates at
/// startup. `srflx_query` retries a few times, so worst-case per socket is a
/// small multiple of this; the whole gather is additionally bounded by
/// [`SRFLX_GATHER_BUDGET`] so an unreachable STUN server can't stall the join.
pub(crate) const SRFLX_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(700);
/// Phase B — overall wall-clock cap on the startup srflx gather across all
/// sockets. The common case (coturn reachable) resolves on the first attempt
/// per socket in tens of ms; this only bounds the pathological all-unreachable
/// case so the runtime never blocks the netmap→install path for long.
pub(crate) const SRFLX_GATHER_BUDGET: Duration = Duration::from_secs(4);

/// Overlay control events the runtime consumes, fed in from the node's
/// signaling loop (the `ServerMsg::Overlay*` handlers forward these).
#[derive(Debug, Clone)]
pub enum OverlayEvent {
    /// Already authenticated agent/org scope; node identity is fenced again
    /// against the full map before touching this runtime's DNS table.
    SelfName {
        node_id: ObjectId,
        revision: String,
        name: String,
    },
    /// Full snapshot — carries the node's own `self_ip`, so the first one
    /// triggers TUN bring-up.
    Netmap {
        self_ip: String,
        network: OverlayNetworkInfo,
        peers: Vec<NetmapPeer>,
        org_relay_discovery: bool,
        path_trial_v1: bool,
    },
    /// FR-139 — cold-boot seed from the locally verified signed netmap cache
    /// when the coordination server is unreachable at startup. Brings up TUN,
    /// MagicDNS, and direct LAN/loopback probing immediately while marking the
    /// control-WS detached until a live `Reattach` + `Netmap` reconciles
    /// authoritatively without rebuilding TUN.
    CachedNetmap {
        self_ip: String,
        network: Box<OverlayNetworkInfo>,
        peers: Vec<NetmapPeer>,
        learned_endpoints: std::collections::BTreeMap<String, Vec<SocketAddr>>,
        /// Remaining cache lifetime before the signed snapshot reaches its
        /// max-age ceiling (`None` when unbounded in unit tests).
        remaining_ttl: Option<Duration>,
    },
    PathTrial(meshharbor_remote_control::signaling::ServerMsg),
    /// Incremental update.
    NetmapDelta {
        epoch: u64,
        auth_revision: u64,
        upserts: Vec<NetmapPeer>,
        removes: Vec<ObjectId>,
    },
    /// B3 — control-WS session detached while the persistent runtime remains
    /// up. Starts the bounded offline-continuity lease clock when configured.
    ControlDetached,
    /// B3 — timestamped control-WS detach preserved across queue coalescing so
    /// backlogged readers enforce the original continuity deadline.
    ControlDetachedAt(Instant),
    /// FR-47 — the server refused our `OverlayJoin` on a live control-WS.
    /// When `retryable` is `true` (`StoreUnavailable`, e.g. transient access
    /// projection contention), the runtime schedules a jittered re-join on the
    /// open control-WS; terminal refusals (`retryable: false`) never retry.
    JoinRefused {
        retryable: bool,
    },
    /// rc.307 (B) — a fresh control-WS session re-binding a PERSISTENT
    /// runtime: swap the outbound sender, re-send the join (the server
    /// replies with a full netmap the authoritative reconcile arm applies),
    /// re-advertise srflx. Carriers, TUN, WG state all stay up — a server
    /// deploy / pod roll no longer tears the data plane down (the corp-VPN
    /// relay-lock trigger, 2026-08-05).
    Reattach {
        outbound: mpsc::Sender<ClientMsg>,
    },
    /// FR-140 — refreshed coordination-server exemption IPs resolved on
    /// control-WS reattach (needed when a cold cache-seeded boot started offline
    /// without DNS and had empty `exit_server_ips`).
    ExitServerIps(Vec<IpAddr>),
    /// Coturn creds for a relay leg to `peer_node_id` (relay mode only).
    /// `pair_key` is the server's symmetric `sorted(a,b)` key — both ends
    /// receive an identical value and use it to pick the same coturn worker.
    RelayGrant {
        peer_node_id: ObjectId,
        ice_servers: Vec<IceServer>,
        pair_key: String,
    },
    /// C4 stage 1 — pair-less coturn creds for the standing WARM
    /// allocation (the reply to our own `rc:overlay.warm_relay_request`;
    /// relay mode only, gated by `overlay_warm_relay`).
    WarmRelayGrant {
        ice_servers: Vec<IceServer>,
    },
    /// P7 — server-pushed per-pair DERP escalation: the server observed
    /// sustained TURN churn for this pair and tells BOTH ends to pin it onto
    /// the DERP carrier for `ttl_ms`. Pushed (never grant-borne) because the
    /// single-relay DIALER never sends a relay_request and so never sees a
    /// grant.
    ForceDerp {
        peer_node_id: ObjectId,
        ttl_ms: u64,
        /// Multi-region DERP: the regional relay both ends must dial (server-
        /// computed, identical on both). `None` = the central `/derp`.
        derp_url: Option<String>,
    },
    /// B1 — one overlay ICMP RTT measurement from the agent's 15 s prober
    /// (OsPinger/NsPinger, measured over the ACTIVE carrier). Fed to the
    /// PathMonitor's Q for the peer's incumbent tier; never affects
    /// eligibility. Gated by `OVERLAY_RTT_Q` (default on).
    RttSample {
        node_id: ObjectId,
        rtt_ms: u32,
    },
    /// FR-19 P4b — the server minted an org-relay session for us and
    /// `peer_node_id` (`rc:overlay.relay_session`).
    OrgRelaySession {
        vni: u32,
        generation: u64,
        peer_node_id: ObjectId,
        relay_node_id: ObjectId,
        relay_endpoints: Vec<String>,
        bind_secret: String,
        bind_secs: u32,
        max_lifetime_secs: u32,
        /// FR-142 — the relay bridges members over `/derp`.
        relay_derp_bridge: bool,
    },
    /// FR-19 P4b — the server tore a session down (`rc:overlay.relay_revoke`:
    /// org mode off, an ACL edit, the relay's approval cleared, a party gone).
    OrgRelayRevoke {
        vni: u32,
        scope: meshharbor_remote_control::signaling::RelayRevokeScopeWire,
    },
    /// Discovery metadata only: never grants or installs an org-relay session.
    OrgRelayCandidates {
        peer_node_id: ObjectId,
        request_id: u64,
        candidates: Vec<meshharbor_remote_control::signaling::OrgRelayCandidateWire>,
        next_cursor: Option<meshharbor_remote_control::signaling::OrgRelayDiscoveryCursorWire>,
        scan: Option<meshharbor_remote_control::signaling::OrgRelayDiscoveryScanWire>,
        ttl_secs: u32,
    },
    /// R3/R4 — the embedder observed a LAN-address-set change on a
    /// control-WS reconnect (the `RuntimeFingerprint` lan_ips mismatch that
    /// used to spawn a WHOLE NEW runtime beside this one — which was never
    /// told, so both held direct sockets and the new one walked the
    /// stable-port band). The runtime now rebuilds its direct plane in
    /// place instead. Also useful for tests and future embedder triggers.
    RebuildDirect,
    /// M2 — full authoritative Service Exposure directory snapshot push
    /// (`rc:overlay.service_map`).
    ServiceMap {
        revision: u64,
        services: Vec<NetmapService>,
    },
}

/// Alias requested by callers integrating `RuntimeMsg::ServiceMap`.
pub type RuntimeMsg = OverlayEvent;

/// Agent callback factory spawning the gateway proxy loop (`Loopback` / `UnixSocket`
/// / `Lan`) over `SplitTun`'s Service VIP TCP/UDP channels.
#[cfg(feature = "overlay-netstack")]
pub type ServiceProxySink = Arc<
    dyn Fn(
            mpsc::Receiver<super::split_tun::ServiceTcpAccept>,
            mpsc::Receiver<super::split_tun::ServiceUdpPacket>,
            mpsc::Sender<Vec<u8>>,
            watch::Receiver<super::split_tun::ServiceInterceptTable>,
        ) -> tokio::task::JoinHandle<()>
        + Send
        + Sync,
>;

/// Builds the WG carrier for a peer. Production wires a direct UDP socket
/// or a coturn relay; tests inject pre-wired loopback carriers. Returning
/// `None` skips the peer (it is retried on the next netmap that lists it).
#[async_trait]
pub trait LinkFactory: Send + Sync {
    async fn build_carrier(&self, peer: &PeerConfig) -> Option<Arc<Carrier>>;
}

/// Await one coalesced listener transition. Closed/absent publishers never spin.
async fn relay_listener_changed(rx: &mut Option<watch::Receiver<Option<u16>>>) -> bool {
    match rx.as_mut() {
        Some(receiver) => match receiver.changed().await {
            Ok(()) => true,
            Err(_) => {
                *rx = None;
                false
            }
        },
        None => std::future::pending().await,
    }
}

/// Await one coalesced kernel WireGuard fast-lane advertisement transition.
async fn kwg_advert_changed(
    rx: &mut Option<watch::Receiver<Option<meshharbor_remote_control::signaling::KwgFastlaneAdvert>>>,
) -> bool {
    match rx.as_mut() {
        Some(receiver) => match receiver.changed().await {
            Ok(()) => true,
            Err(_) => {
                *rx = None;
                false
            }
        },
        None => std::future::pending().await,
    }
}

/// Creates the TUN once the node's overlay IP is known. Production
/// returns `SystemTun`; tests return a mock. Boxed so the runtime stays
/// device-agnostic. Args: `(self_ip, netmask, mtu)`.
pub type TunFactory =
    Box<dyn Fn(Ipv4Addr, Ipv4Addr, u16) -> std::io::Result<Arc<dyn TunIo>> + Send + Sync>;

/// IPv4 netmask for a CIDR prefix length (e.g. `10` → `255.192.0.0`).
fn netmask_for_prefix(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    Ipv4Addr::from(!0u32 << (32 - u32::from(prefix.min(32))))
}

/// Prefix length out of a `"a.b.c.d/n"` CIDR string.
fn prefix_of_cidr(cidr: &str) -> Option<u8> {
    cidr.split_once('/')
        .and_then(|(_, p)| p.trim().parse().ok())
}

/// Phase 2 MagicDNS — rebuild the resolver's `name → overlay-IP` map from the
/// current netmap peers PLUS this node itself. Called after each netmap
/// change. The self entry matters because the netmap's peer list excludes
/// self: without it, `<own-name>.<domain>` was NXDOMAIN from the node's own
/// resolver (W2 field find, 2026-08-14 — the NameMap doc claimed
/// self-inclusion that never existed). `self_name` comes from the server's
/// `OverlayNetworkInfo.self_name` (`None` from a pre-W2 server ⇒ peers-only,
/// the old behaviour).
#[derive(Clone, Debug)]
struct SelfNameUpdate {
    node_id: ObjectId,
    revision: u64,
    name: String,
}

impl SelfNameUpdate {
    fn parse(node_id: ObjectId, revision: &str, name: String) -> Option<Self> {
        let value = revision.parse::<u64>().ok()?;
        if value > i64::MAX as u64
            || value.to_string() != revision
            || name.is_empty()
            || name.len() > 63
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || name.starts_with('-')
            || name.ends_with('-')
        {
            return None;
        }
        Some(Self {
            node_id,
            revision: value,
            name,
        })
    }

    fn apply(&self, network: &mut OverlayNetworkInfo) -> bool {
        if network.self_node_id != Some(self.node_id) {
            return false;
        }
        if let Some(old) = network.self_name_revision.as_deref() {
            let Ok(old) = old.parse::<u64>() else {
                return false;
            };
            if self.revision < old {
                return false;
            }
            if self.revision == old {
                // Duplicate is harmless. Conflicting same-revision metadata
                // never replaces the already accepted projection.
                return false;
            }
        }
        network.self_name = Some(self.name.clone());
        network.self_name_revision = Some(self.revision.to_string());
        true
    }
}

/// Merge only DNS metadata. A stale/unversioned full map still carries other
/// useful state but cannot roll back a newer self-name frame.
fn merge_self_name(network: &mut OverlayNetworkInfo, incoming: &OverlayNetworkInfo) -> bool {
    if network.self_node_id.is_some() && network.self_node_id != incoming.self_node_id {
        return false;
    }
    if network.self_node_id.is_none() {
        network.self_node_id = incoming.self_node_id;
    }
    match (
        incoming.self_node_id,
        incoming.self_name_revision.as_deref(),
        incoming.self_name.clone(),
    ) {
        (Some(node), Some(revision), Some(name)) => {
            SelfNameUpdate::parse(node, revision, name).is_some_and(|update| update.apply(network))
        }
        (_, None, name) if network.self_name_revision.is_none() => {
            let changed = network.self_name != name;
            network.self_name = name;
            changed
        }
        _ => false,
    }
}

async fn sync_name_map(
    names: &dns::NameMap,
    peers: &HashMap<ObjectId, NetmapPeer>,
    self_name: Option<&str>,
    self_v4: Ipv4Addr,
) {
    let mut map = names.write().await;
    map.clear();
    for p in peers.values() {
        if p.name.is_empty() {
            continue;
        }
        if let Ok(ip) = p.overlay_ip.parse::<Ipv4Addr>() {
            map.insert(p.name.clone(), ip);
        }
    }
    if let Some(me) = self_name.filter(|s| !s.is_empty()) {
        map.insert(me.to_string(), self_v4);
    }
}

/// Phase C (D5) — the srflx keepalive / re-gather task. Every `interval`
/// (jittered) it re-runs a STUN Binding on the PUNCH socket (through the demux
/// STUN sink) to (a) hold the NAT mapping open on an idle link — WG keepalives
/// only cover ACTIVE sessions — and (b) detect a CHANGED public mapping and
/// re-advertise it, so a peer that joins later dials the live srflx, not a dead
/// one.
///
/// The STUN target is PINNED (A4): re-resolved only after several consecutive
/// failures, so a multi-worker DNS rotation can't masquerade as a mapping change
/// and fan a network-wide re-trickle every tick. On failure the last-known
/// advert is RETAINED (a transient STUN outage must not strip a working srflx).
/// Re-trickles ONLY when the punch mapping (`[0]`) actually changes. Ends when
/// the control channel closes (runtime gone).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn run_srflx_keepalive(
    punch_sock: Arc<UdpSocket>,
    stun_rx: mpsc::Receiver<crate::transport::stun::StunInbound>,
    stun_server: SocketAddr,
    stun_urls: Vec<String>,
    own_ips: Vec<Ipv4Addr>,
    advertised: Vec<String>,
    nat: Option<String>,
    outbound: ControlTx,
    interval: Duration,
    reattach_rx: tokio::sync::watch::Receiver<u64>,
    portmap: super::portmap::Source,
    v6: Option<Arc<UdpSocket>>,
) {
    run_srflx_keepalive_shared(
        punch_sock,
        Arc::new(tokio::sync::Mutex::new(stun_rx)),
        stun_server,
        stun_urls,
        own_ips,
        advertised,
        nat,
        outbound,
        interval,
        reattach_rx,
        portmap,
        v6,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_srflx_keepalive_shared(
    punch_sock: Arc<UdpSocket>,
    stun_sink: Arc<tokio::sync::Mutex<mpsc::Receiver<crate::transport::stun::StunInbound>>>,
    mut stun_server: SocketAddr,
    stun_urls: Vec<String>,
    own_ips: Vec<Ipv4Addr>,
    mut advertised: Vec<String>,
    nat: Option<String>,
    outbound: ControlTx,
    interval: Duration,
    // rc.307 (B) — bumped by the runtime's Reattach arm. The re-join's
    // server-side rehydrate WIPES srflx_endpoints, and only THIS task owns
    // the evolving advert (the runtime's copy is a startup snapshot), so the
    // restore must come from here.
    mut reattach_rx: tokio::sync::watch::Receiver<u64>,
    // §6 item 5 — where the gateway port mapping comes from.
    portmap: super::portmap::Source,
    // §6 item 5 — the IPv6 direct socket, whose advert tracks the host's
    // current global addresses (`refresh_v6_adverts`).
    v6: Option<Arc<UdpSocket>>,
) {
    let mut stun_rx = stun_sink.lock().await;
    const RERESOLVE_AFTER: u32 = 3;
    let mut failures: u32 = 0;
    // PR-B1 tripwire — one WARN per outage (not per cycle): repeated
    // keepalive failure means the advertised mapping may be dead (reader-less
    // socket / filtered path); DEBUG-only left it invisible.
    let mut warned = false;
    // rc.307 (B) — a pending (re-)advertise: set when the mapping changed or
    // a reattach fired, cleared by a successful send. A send failure now
    // means DETACHED (the runtime outlives sessions), never "runtime gone" —
    // so no `break`: keep the advert dirty and retry every tick until a
    // fresh session carries it. (Pre-B this task broke on send failure AND
    // committed `advertised[0]` before sending — a mapping change during an
    // outage was lost forever.)
    let mut resend_pending = false;
    // §6 item 5 — map the punch port on the gateway. Here, not in the
    // gather: the STUN advert is already out, so a silent gateway (most
    // cloud hosts; ≤ 2 × `portmap::WAIT`) delays nothing, and a grant
    // re-advertises with the mapping first.
    let mut pm = portmap.start(&punch_sock, &advertised).await;
    if pm.is_some() {
        resend_pending = true;
    }
    loop {
        // At the TOP, so a mapping granted before the first tick goes out
        // now, not one interval later; otherwise the same as sending right
        // after the previous iteration's select.
        if resend_pending {
            resend_pending = outbound
                .send(ClientMsg::OverlaySrflx {
                    // `advertised` stays STUN-only (`[0]` is the punch
                    // mapping compared below); the gateway mapping goes first.
                    candidates: super::portmap::advert(&advertised, pm.as_ref()),
                    // Re-send our NAT type with every advert so the server
                    // never clears it.
                    nat: super::portmap::advert_nat(nat.clone(), pm.as_ref()),
                    udp_dialer_ok: Some(crate::overlay::dialer::advertised_dialer_ok()),
                })
                .await
                .is_err();
            if resend_pending {
                debug!("overlay: srflx advert send failed (detached) — retrying next tick");
            }
        }
        // Small jitter (≤25% of the interval) so a fleet doesn't STUN in
        // lockstep; scaled to the interval so short test intervals stay quick.
        let jitter =
            Duration::from_millis(rand::random::<u64>() % (interval.as_millis() as u64 / 4 + 1));
        tokio::select! {
            _ = tokio::time::sleep(interval + jitter) => {
                match crate::transport::stun::srflx_query_via_sink(
                    &punch_sock,
                    &mut stun_rx,
                    stun_server,
                    SRFLX_ATTEMPT_TIMEOUT,
                )
                .await
                {
                    Ok(mapped) => {
                        failures = 0;
                        if warned {
                            warned = false;
                            info!("overlay: srflx keepalive recovered");
                        }
                        let ep = mapped.to_string();
                        if advertised.first().map(String::as_str) != Some(ep.as_str()) {
                            // Mapping changed → update the punch candidate `[0]`
                            // (keeping any other multi-homed candidates).
                            if advertised.is_empty() {
                                advertised.push(ep.clone());
                            } else {
                                advertised[0] = ep.clone();
                            }
                            info!(new_srflx = %ep, "overlay: srflx mapping changed — re-advertising (Phase C keepalive)");
                            resend_pending = true;
                            // The gateway's external address may have moved too.
                            if let Some(p) = pm.as_mut() {
                                p.recheck();
                            }
                        }
                    }
                    Err(e) => {
                        failures += 1;
                        if failures >= RERESOLVE_AFTER && !warned {
                            warned = true;
                            warn!(
                                %e, failures,
                                "overlay: srflx keepalive failing repeatedly — the advertised \
                                 mapping may be DEAD (reader-less socket / filtered path?); \
                                 peers punching it will fail"
                            );
                        } else {
                            debug!(%e, failures, "overlay: srflx keepalive query failed — retaining last advert");
                        }
                        if failures >= RERESOLVE_AFTER {
                            if let Some(fresh) =
                                direct::resolve_stun_server(&stun_urls, &own_ips).await
                            {
                                stun_server = fresh;
                            }
                            failures = 0;
                        }
                    }
                }
                // Refresh the gateway mapping when due (half its lifetime),
                // or ask again after a loss.
                if let Some(p) = pm.as_mut()
                    && p.poll(&advertised).await
                {
                    resend_pending = true;
                }
                if refresh_v6_adverts(&mut advertised, v6.as_ref()) {
                    info!(?advertised, "overlay: IPv6 address set changed — re-advertising");
                    resend_pending = true;
                }
            }
            changed = reattach_rx.changed() => {
                if changed.is_err() {
                    // The runtime dropped its sender = it exited; end with it,
                    // handing the gateway its port back.
                    if let Some(p) = pm.as_mut() {
                        p.release().await;
                    }
                    break;
                }
                if !advertised.is_empty() {
                    debug!("overlay: reattach — restoring the current srflx advert");
                    resend_pending = true;
                }
            }
        }
    }
}

/// R3 — spawn (or re-spawn, after a direct-plane rebuild) the srflx
/// keepalive task. Extracted from `run()`'s startup so the rebuild executor
/// can rebuild it against the NEW plane: the task captures its punch socket,
/// advert and NAT class by value, so a plane swap must replace the whole
/// task, not mutate it. `None` when any precondition is missing (no punch
/// socket / no STUN server / keepalive disabled / nothing advertised) —
/// exactly the startup semantics.
/// T12 — the device's own srflx STUN list when it set a non-empty one (and the
/// zone policy does not enforce `strict_stun`), else the server's.
fn pick_srflx_stun_urls(
    own: Option<&[String]>,
    server: &[String],
    strict_stun: bool,
) -> Vec<String> {
    if strict_stun {
        return server.to_vec();
    }
    match own {
        Some(urls) if !urls.is_empty() => urls.to_vec(),
        _ => server.to_vec(),
    }
}

#[cfg(test)]
mod t12_srflx_stun_tests {
    use super::pick_srflx_stun_urls;

    #[test]
    fn t12_the_devices_own_stun_list_replaces_the_servers_for_srflx() {
        let server = vec!["stun:203.0.113.7:3478".to_string()];
        let own = vec!["stun:198.51.100.9:3478".to_string()];
        assert_eq!(pick_srflx_stun_urls(Some(&own), &server, false), own);
        assert_eq!(pick_srflx_stun_urls(None, &server, false), server);
        // An empty own list is "unset", never "no STUN at all".
        assert_eq!(pick_srflx_stun_urls(Some(&[]), &server, false), server);
    }

    #[test]
    fn strict_stun_policy_overrides_local_device_stun_urls() {
        let server = vec!["stun:203.0.113.7:3478".to_string()];
        let own = vec!["stun:198.51.100.9:3478".to_string()];
        assert_eq!(pick_srflx_stun_urls(Some(&own), &server, true), server);
        assert!(pick_srflx_stun_urls(Some(&own), &[], true).is_empty());
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_srflx_keepalive(
    direct_ctx: &Option<DirectCtx>,
    stun_server: Option<SocketAddr>,
    stun_sink: Option<Arc<tokio::sync::Mutex<mpsc::Receiver<crate::transport::stun::StunInbound>>>>,
    stun_urls: &[String],
    advertised: &[String],
    my_nat: &Option<String>,
    outbound: ControlTx,
    reattach_rx: tokio::sync::watch::Receiver<u64>,
    portmap_key: Vec<u8>,
) -> Option<tokio::task::JoinHandle<()>> {
    let secs = direct::srflx_keepalive_secs();
    match (
        direct_ctx.as_ref().and_then(|c| c.punch.clone()),
        stun_server,
        stun_sink,
    ) {
        (Some((_, punch_sock)), Some(stun_server), Some(stun_sink))
            if direct::srflx_enabled()
                && secs > 0
                && !advertised.is_empty()
                && !stun_urls.is_empty() =>
        {
            Some(tokio::spawn(run_srflx_keepalive_shared(
                punch_sock,
                stun_sink,
                stun_server,
                stun_urls.to_vec(),
                direct_ctx
                    .as_ref()
                    .map(|c| c.socks.iter().map(|(ip, _)| *ip).collect())
                    .unwrap_or_default(),
                advertised.to_vec(),
                my_nat.clone(),
                outbound,
                Duration::from_secs(secs),
                reattach_rx,
                super::portmap::Source::DefaultGateway(portmap_key),
                direct_ctx.as_ref().and_then(|c| c.v6.clone()),
            )))
        }
        // NEVER return None silently. An org with no re-advert task keeps
        // whatever endpoint its one-shot join advert published — and the
        // server WIPES `srflx_endpoints` on every (re-)join, so if that
        // one-shot raced the socket bind, the org is pinned to a stale or
        // empty endpoint FOREVER. Every peer then dials a dead NAT mapping,
        // including peers on the same LAN, while the host's own outbound
        // works perfectly — so it presents as "that org is black-holed" with
        // nothing in the log to explain it.
        //
        // Field 2026-08-12 (winhost-a, dual-org): grox reachable, jovanov 100 %
        // loss from EVERY peer; fleet-host-2 aimed at :62349 while the host had
        // rebound to :59669. Restarting only swapped which org was stale.
        // Diagnosis cost hours precisely because this arm said nothing.
        (punch, stun, rx) => {
            warn!(
                has_punch_sock = punch.is_some(),
                has_stun_server = stun.is_some(),
                has_stun_sink = rx.is_some(),
                srflx_enabled = direct::srflx_enabled(),
                keepalive_secs = secs,
                advertised = advertised.len(),
                "overlay: NO srflx re-advert task for this org — its endpoint \
                 can never be refreshed after a NAT rebind; peers will keep \
                 dialing the last advertised mapping"
            );
            None
        }
    }
}

/// Multi-org v2 — the plane-mode replacement for [`spawn_srflx_keepalive`]:
/// the ONE keepalive lives on the [`CarrierPlane`] (its sockets, its STUN
/// sink); this task only mirrors its watch onto THIS runtime's control WS —
/// re-advertising on a mapping change, and restoring the current advert on a
/// reattach (the same two duties the per-runtime keepalive's select had).
/// Ends when the watch (plane) or the reattach sender (runtime) goes away.
fn spawn_plane_srflx_forwarder(
    mut srflx_rx: watch::Receiver<super::carrier_plane::SrflxShared>,
    outbound: ControlTx,
    mut reattach_rx: tokio::sync::watch::Receiver<u64>,
    label: Ipv4Addr,
) -> Option<tokio::task::JoinHandle<()>> {
    // Re-assert the shared srflx on a TIMER as well as on every change/
    // reattach. In plane mode the srflx gather is decoupled from each org's
    // WS: the server WIPES `srflx_endpoints` on every (re-)join, and a
    // forwarder that only fires on `changed()` misses the current value if it
    // subscribed AFTER the shared gather set it — so a re-join's one-shot
    // re-advert is the only thing keeping the mesh populated, and if it races
    // the join that org goes relay-locked (field 2026-08-10: winhost-a's GROX
    // mesh had `srflx=[]` while JOVANOV had the candidate — same plane socket,
    // one org simply lost its advert). The idempotent periodic re-advert makes
    // every org converge; the interval's immediate first tick also covers the
    // subscribe-after-set startup gap. Cadence tracks the NAT keepalive.
    let secs = super::direct::srflx_keepalive_secs().clamp(15, 60);
    Some(tokio::spawn(async move {
        info!(self_v4 = %label, secs, "overlay: plane srflx forwarder started");
        let mut tick = tokio::time::interval(Duration::from_secs(secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            // DIAG (rc.337): a stuck one-org srflx=[] in the field — log the
            // trigger + candidate count + send result so we can see whether
            // THIS org's forwarder ticks/sends, and which watch closes it.
            let trigger = tokio::select! {
                c = srflx_rx.changed() => if c.is_ok() { "change" } else { "srflx-watch-closed" },
                c = reattach_rx.changed() => if c.is_ok() { "reattach" } else { "reattach-watch-closed" },
                _ = tick.tick() => "tick",
            };
            if trigger.ends_with("closed") {
                warn!(self_v4 = %label, trigger, "overlay: plane srflx forwarder EXITING");
                break;
            }
            let s = srflx_rx.borrow().clone();
            let n = s.candidates.len();
            if s.candidates.is_empty() {
                debug!(self_v4 = %label, trigger, "overlay: plane srflx forwarder — watch empty, nothing to advertise");
                continue;
            }
            let sent = outbound
                .send(ClientMsg::OverlaySrflx {
                    candidates: s.candidates,
                    nat: s.my_nat,
                    // Read at SEND time so a mid-life latch flip rides the
                    // next periodic re-advert without any extra plumbing.
                    udp_dialer_ok: Some(crate::overlay::dialer::advertised_dialer_ok()),
                })
                .await;
            debug!(self_v4 = %label, trigger, candidates = n, ok = sent.is_ok(),
                "overlay: plane srflx re-advertised");
        }
    }))
}

/// R3 — minimum spacing between direct-plane rebuilds (the net-change
/// trigger respects it; resume and the embedder's fingerprint push bypass
/// it — those are authoritative). A rebuild is cheap but not free (~900 ms
/// worst-case port re-bind + a full re-establish wave), and interface
/// events arrive in storms.
pub(crate) const REBUILD_COOLDOWN: Duration = Duration::from_secs(30);

/// How the runtime obtains a carrier for each peer.
enum CarrierMode {
    /// Direct/test: a stateless [`LinkFactory`] builds the carrier
    /// immediately (loopback in tests).
    Direct(Arc<dyn LinkFactory>),
    /// Production: coturn relay coordination ([`RelayCoordinator`]) —
    /// field-pending.
    Relay,
}

/// rc.307 (B) — swappable control-plane sender. The overlay runtime OUTLIVES
/// a control-WS session now (`OverlayEvent::Reattach` re-binds it to each
/// fresh session), so every long-lived holder of the outbound `ClientMsg`
/// sender — the runtime itself, the [`RelayCoordinator`], the srflx
/// keepalive task — goes through this handle and picks up the swap without
/// being restarted. Send discipline: clone the CURRENT sender under the read
/// lock, await OUTSIDE it (never hold a std lock across an await). While
/// detached (the old session died, no reattach yet) sends fail exactly like
/// the old dead-channel sends did — every caller already tolerates that.
#[derive(Clone)]
pub struct ControlTx(Arc<std::sync::RwLock<mpsc::Sender<ClientMsg>>>);

impl From<mpsc::Sender<ClientMsg>> for ControlTx {
    fn from(tx: mpsc::Sender<ClientMsg>) -> Self {
        Self::new(tx)
    }
}

impl ControlTx {
    pub fn new(tx: mpsc::Sender<ClientMsg>) -> Self {
        Self(Arc::new(std::sync::RwLock::new(tx)))
    }
    /// Re-bind to a fresh session's outbound sender.
    pub fn swap(&self, tx: mpsc::Sender<ClientMsg>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = tx;
    }
    fn current(&self) -> mpsc::Sender<ClientMsg> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn is_closed(&self) -> bool {
        self.current().is_closed()
    }
    pub async fn send(
        &self,
        msg: ClientMsg,
    ) -> Result<(), tokio::sync::mpsc::error::SendError<ClientMsg>> {
        self.current().send(msg).await
    }
    /// Non-blocking send on the current control-plane channel.
    pub fn try_send(
        &self,
        msg: ClientMsg,
    ) -> Result<(), tokio::sync::mpsc::error::TrySendError<ClientMsg>> {
        self.current().try_send(msg)
    }
}

/// B3 — lexicographic `(auth_revision, epoch)` monotonicity guard for
/// control-plane multi-instance consistency.
///
/// - `auth_revision` is the MongoDB-persisted monotonic authority counter
///   (`OverlayNetwork.auth_revision`). Any frame carrying a non-zero
///   `auth_revision < applied_auth_revision` is from a lagging pod or
///   in-flight race and is rejected, even if its wall-clock `epoch` is higher.
/// - A strictly higher `auth_revision > applied_auth_revision` is always
///   accepted (newer authority supersedes wall-clock skew between pods) and
///   resets the epoch baseline to `incoming_epoch`.
/// - Within the same `auth_revision` (or when `incoming_auth_revision == 0`),
///   a frame with a non-zero `incoming_epoch < applied_epoch` is rejected as
///   out-of-order.
pub fn accept_netmap_version(
    applied_epoch: &mut u64,
    applied_auth_revision: &mut u64,
    incoming_epoch: u64,
    incoming_auth_revision: u64,
) -> bool {
    if incoming_auth_revision > 0 && incoming_auth_revision < *applied_auth_revision {
        return false;
    }
    if incoming_auth_revision > *applied_auth_revision {
        *applied_auth_revision = incoming_auth_revision;
        *applied_epoch = incoming_epoch;
        return true;
    }
    if incoming_epoch > 0 && incoming_epoch < *applied_epoch {
        return false;
    }
    if incoming_epoch > *applied_epoch {
        *applied_epoch = incoming_epoch;
    }
    true
}

/// B3 — Per-peer `(auth_revision, epoch)` watermark filter for incremental
/// `OverlayNetmapDelta` frames.
///
/// - `auth_revision` is a tenant-wide monotonic authority counter: any delta
///   with a non-zero `incoming_auth_revision < *applied_auth_revision` is from
///   a lagging pod and is rejected outright (`return false`).
/// - Within the same `auth_revision`, concurrent deltas for DIFFERENT peers
///   (`node_id` X at `epoch = 100` vs `node_id` Y at `epoch = 105`) must never
///   drop each other when arriving out of wall-clock order or across pods with
///   slight clock skew.
/// - `epoch` ordering is therefore enforced per `node_id` in `peer_versions`:
///   an out-of-order delta for the SAME `node_id` (`epoch < peer_epoch` at the
///   same `auth_revision`) is filtered out for that `node_id` without dropping
///   updates for other peers.
pub fn filter_netmap_delta_by_peer(
    applied_epoch: &mut u64,
    applied_auth_revision: &mut u64,
    peer_versions: &mut HashMap<ObjectId, (u64, u64)>,
    incoming_epoch: u64,
    incoming_auth_revision: u64,
    upserts: &mut Vec<NetmapPeer>,
    removes: &mut Vec<ObjectId>,
) -> bool {
    if incoming_auth_revision > 0 && incoming_auth_revision < *applied_auth_revision {
        return false;
    }
    let rev_advanced = incoming_auth_revision > *applied_auth_revision;
    if rev_advanced {
        *applied_auth_revision = incoming_auth_revision;
        *applied_epoch = incoming_epoch;
    }

    let mut accepted_in_packet: std::collections::HashSet<ObjectId> =
        std::collections::HashSet::new();
    let mut check_peer = |node_id: ObjectId| -> bool {
        if accepted_in_packet.contains(&node_id) {
            return true;
        }
        let existing = peer_versions.get(&node_id).copied();
        let eff_rev = if incoming_auth_revision > 0 {
            incoming_auth_revision
        } else {
            existing.map_or(*applied_auth_revision, |(r, _)| r)
        };
        let next_peer_epoch = if let Some((peer_rev, peer_epoch)) = existing {
            if eff_rev < peer_rev {
                return false;
            }
            if eff_rev == peer_rev && incoming_epoch > 0 && incoming_epoch < peer_epoch {
                return false;
            }
            if eff_rev == peer_rev {
                peer_epoch.max(incoming_epoch)
            } else {
                incoming_epoch
            }
        } else {
            incoming_epoch
        };
        peer_versions.insert(node_id, (eff_rev, next_peer_epoch));
        accepted_in_packet.insert(node_id);
        true
    };

    removes.retain(|&node_id| check_peer(node_id));
    upserts.retain(|peer| check_peer(peer.node_id));

    let any_accepted = rev_advanced || !removes.is_empty() || !upserts.is_empty();
    if !rev_advanced && any_accepted && incoming_epoch > *applied_epoch {
        *applied_epoch = incoming_epoch;
    }
    any_accepted
}

fn positive_peer_hint(
    peer: &NetmapPeer,
    previous: Option<(u64, u64)>,
    applied_revision: u64,
    epoch: u64,
    revision: u64,
) -> bool {
    let effective = if revision > 0 {
        revision
    } else {
        previous.map_or(applied_revision, |(revision, _)| revision)
    };
    peer.reachable && previous.is_none_or(|old| (effective, epoch) > old)
}

/// Observe accepted control updates only for currently offered probe relays.
/// Serials describe local hints, never a relay process incarnation. Full maps
/// establish a baseline without manufacturing an online event. State is
/// bounded by 32 offered identities and their current offered endpoint pairs.
#[derive(Default)]
pub struct RelayProbeUpdates {
    targets: Vec<super::orgrelay::prober::Target>,
    peers: HashMap<ObjectId, NetmapPeer>,
    versions: HashMap<ObjectId, (u64, u64)>,
    generations: HashMap<ObjectId, u64>,
    reachable: HashMap<(ObjectId, SocketAddr), bool>,
    epoch: u64,
    revision: u64,
    serial: u64,
}

impl RelayProbeUpdates {
    pub fn reset_full(
        &mut self,
        targets: &[super::orgrelay::prober::Target],
        peers: &[NetmapPeer],
        auth_revision: u64,
    ) {
        let mut offered = HashSet::new();
        for target in targets.iter().filter(|t| !t.endpoints.is_empty()) {
            if offered.len() < 32 {
                offered.insert(target.relay_node_id);
            }
        }
        self.targets = targets
            .iter()
            .filter(|t| offered.contains(&t.relay_node_id))
            .cloned()
            .collect();
        self.peers = peers
            .iter()
            .filter(|p| offered.contains(&p.node_id))
            .map(|p| (p.node_id, p.clone()))
            .collect();
        self.versions = self
            .peers
            .keys()
            .map(|id| (*id, (auth_revision, 0)))
            .collect();
        self.generations.retain(|id, _| offered.contains(id));
        let endpoints = self.offered_endpoints();
        self.reachable.retain(|key, _| endpoints.contains(key));
        self.epoch = 0;
        self.revision = auth_revision;
    }

    fn offered_endpoints(&self) -> HashSet<(ObjectId, SocketAddr)> {
        self.targets
            .iter()
            .flat_map(|t| {
                t.endpoints
                    .iter()
                    .map(|endpoint| (t.relay_node_id, *endpoint))
            })
            .collect()
    }

    fn next_hint(&mut self, id: ObjectId) -> Option<(ObjectId, u64)> {
        self.serial = self.serial.checked_add(1)?;
        Some((id, self.serial))
    }

    pub fn delta(
        &mut self,
        epoch: u64,
        auth_revision: u64,
        upserts: &[NetmapPeer],
        removes: &[ObjectId],
    ) -> Vec<(ObjectId, u64)> {
        let offered: HashSet<_> = self.targets.iter().map(|t| t.relay_node_id).collect();
        let mut upserts: Vec<_> = upserts
            .iter()
            .filter(|p| offered.contains(&p.node_id))
            .cloned()
            .collect();
        let mut removes: Vec<_> = removes
            .iter()
            .filter(|id| offered.contains(*id))
            .copied()
            .collect();
        let positive: HashSet<_> = upserts
            .iter()
            .filter(|p| {
                positive_peer_hint(
                    p,
                    self.versions.get(&p.node_id).copied(),
                    self.revision,
                    epoch,
                    auth_revision,
                )
            })
            .map(|p| p.node_id)
            .collect();
        if !filter_netmap_delta_by_peer(
            &mut self.epoch,
            &mut self.revision,
            &mut self.versions,
            epoch,
            auth_revision,
            &mut upserts,
            &mut removes,
        ) {
            return Vec::new();
        }
        for id in removes {
            self.peers.remove(&id);
        }
        for peer in upserts {
            self.peers.insert(peer.node_id, peer);
        }
        let mut ids: Vec<_> = positive
            .into_iter()
            .filter(|id| self.peers.get(id).is_some_and(|p| p.reachable))
            .collect();
        ids.sort_unstable();
        ids.into_iter()
            .filter_map(|id| self.next_hint(id))
            .collect()
    }

    /// Called only after the coordinator accepted a new immutable session.
    pub fn accepted_session(
        &mut self,
        relay_node_id: ObjectId,
        generation: u64,
    ) -> Option<(ObjectId, u64)> {
        if !self
            .targets
            .iter()
            .any(|t| t.relay_node_id == relay_node_id)
            || self
                .generations
                .get(&relay_node_id)
                .is_some_and(|old| generation <= *old)
        {
            return None;
        }
        self.generations.insert(relay_node_id, generation);
        self.next_hint(relay_node_id)
    }

    /// FR-125 P4 — a backbone leg this daemon bridged to `endpoint` just
    /// failed: a hint to re-measure the relay that offered it, if this
    /// runtime measures one. The measurement, not the failure, is what the
    /// center files.
    pub fn link_failed(&mut self, endpoint: SocketAddr) -> Option<(ObjectId, u64)> {
        let id = self
            .targets
            .iter()
            .find(|t| t.endpoints.contains(&endpoint))?
            .relay_node_id;
        self.next_hint(id)
    }

    /// Only a measured false -> true transition wakes recovery. An initial
    /// positive round supplies measurements without changing startup policy.
    pub fn reachable_results(&mut self, outcomes: &[super::orgrelay::prober::Outcome]) -> bool {
        let offered = self.offered_endpoints();
        let mut changed = false;
        for outcome in outcomes {
            let key = (outcome.relay_node_id, outcome.endpoint);
            if offered.contains(&key) {
                let reachable = outcome.rtt.is_some();
                changed |= self.reachable.insert(key, reachable) == Some(false) && reachable;
            }
        }
        changed
    }
}

/// B3 — optional maximum duration a persistent `OverlayRuntime` may continue
/// forwarding over cached netmap authority while its control-WS is detached.
///
/// Configured via `MESHHARBORD_OFFLINE_CONTINUITY_MAX_MS` (millisecond precision
/// for deterministic tests) or `MESHHARBORD_OFFLINE_CONTINUITY_MAX_SECS` (seconds).
#[cfg(test)]
static TEST_OFFLINE_CONTINUITY_MAX_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Unset or `0` = unlimited offline continuity (the rc.307 default).
pub fn offline_continuity_max_age() -> Option<Duration> {
    #[cfg(test)]
    {
        let test_ms = TEST_OFFLINE_CONTINUITY_MAX_MS.load(std::sync::atomic::Ordering::Relaxed);
        if test_ms > 0 {
            return Some(Duration::from_millis(test_ms));
        }
    }
    if let Some(ms) = crate::env::node_env("OFFLINE_CONTINUITY_MAX_MS")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
    {
        return Some(Duration::from_millis(ms));
    }
    crate::env::node_env("OFFLINE_CONTINUITY_MAX_SECS")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(Duration::from_secs)
}

#[cfg(test)]
static TEST_JOIN_RETRY_BASE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// FR-47 — fast exponential backoff + jitter for retrying stale-netmap recovery
/// (`auth_revision` lag) on a still-open control-WS session.
fn join_retry_delay(attempt: u32) -> Duration {
    let shift = attempt.min(4);
    #[cfg(test)]
    {
        let test_ms = TEST_JOIN_RETRY_BASE_MS.load(std::sync::atomic::Ordering::Relaxed);
        if test_ms > 0 {
            return Duration::from_millis(test_ms.saturating_mul(1u64 << shift));
        }
    }
    if let Some(base_ms) = crate::env::node_env("JOIN_RETRY_BASE_MS")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
    {
        return Duration::from_millis(base_ms.saturating_mul(1u64 << shift));
    }
    let base_ms = 500u64.saturating_mul(1u64 << shift);
    let jitter_ms = rand::random::<u64>() % 351;
    Duration::from_millis(base_ms + jitter_ms)
}

/// Separate retry state for `JoinRefused { retryable: true }` (`StoreUnavailable`)
/// using decorrelated jitter `uniform(500 ms, min(60 s, prev * 3))` so Mongo/store
/// outage bursts desynchronize and back off up to 60 s without slowing down
/// fast stale-netmap recovery (`join_retry_delay`).
#[derive(Debug, Clone, Copy)]
struct StoreUnavailableRetry {
    attempt: u32,
    prev_delay: Duration,
}

impl Default for StoreUnavailableRetry {
    fn default() -> Self {
        Self {
            attempt: 0,
            prev_delay: Duration::from_millis(500),
        }
    }
}

impl StoreUnavailableRetry {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn next_delay(&mut self) -> Duration {
        let attempt = self.attempt;
        self.attempt = self.attempt.saturating_add(1);
        #[cfg(test)]
        {
            let test_ms = TEST_JOIN_RETRY_BASE_MS.load(std::sync::atomic::Ordering::Relaxed);
            if test_ms > 0 {
                let d = Duration::from_millis(test_ms.saturating_mul(1u64 << attempt.min(4)));
                self.prev_delay = d;
                return d;
            }
        }
        if let Some(base_ms) = crate::env::node_env("JOIN_RETRY_BASE_MS")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
        {
            let d = Duration::from_millis(base_ms.saturating_mul(1u64 << attempt.min(4)));
            self.prev_delay = d;
            return d;
        }
        use rand::Rng;
        const BASE_MS: u64 = 500;
        const CAP_MS: u64 = 60_000;
        let upper_ms = (self.prev_delay.as_millis() as u64)
            .saturating_mul(3)
            .clamp(BASE_MS, CAP_MS);
        let delay_ms = rand::rng().random_range(BASE_MS..=upper_ms);
        let d = Duration::from_millis(delay_ms);
        self.prev_delay = d;
        d
    }
}

/// Zero-allocation semantic fingerprint of the overlay state observed by the
/// 5 s `fallback.tick()` sweep so idle ticks skip `publish_view` allocations
/// and watch wakeups while keeping fallback recovery completely decoupled.
#[allow(clippy::too_many_arguments)]
fn fallback_view_fingerprint(
    by_node: &HashMap<ObjectId, Installed>,
    current_peers: &HashMap<ObjectId, NetmapPeer>,
    upgrade_probes: &HashMap<ObjectId, UpgradeProbe>,
    exit_state: &ExitRoutingState,
    wg: &WgDevice,
    disco_paths: &std::sync::Mutex<Vec<super::disco::PathSample>>,
    dns_status: &Option<DnsStatus>,
    srflx_status: &Option<crate::localapi::SrflxStatus>,
    warm_relay_status: &Option<crate::localapi::WarmRelayStatus>,
    service_views: &std::sync::Mutex<Vec<ServiceView>>,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    by_node.len().hash(&mut h);
    current_peers.len().hash(&mut h);
    upgrade_probes.len().hash(&mut h);
    exit_state.split_default_installed.hash(&mut h);
    exit_state.v6_active.hash(&mut h);
    exit_state.withheld_reason.hash(&mut h);
    dns_status
        .as_ref()
        .map(|d| (d.resolver_bound, d.os_steer_active, d.os_steer_bypassed.as_deref()))
        .hash(&mut h);
    srflx_status
        .as_ref()
        .map(|s| (&s.nat, s.candidates.len()))
        .hash(&mut h);
    warm_relay_status
        .as_ref()
        .map(|w| (&w.state, w.relayed.as_deref(), w.flavor.as_deref()))
        .hash(&mut h);
    crate::evidence::DERP_INBOUND_UNROUTED
        .load(std::sync::atomic::Ordering::Relaxed)
        .hash(&mut h);
    crate::evidence::DERP_INBOUND_BACKPRESSURE
        .load(std::sync::atomic::Ordering::Relaxed)
        .hash(&mut h);
    disco_paths
        .lock()
        .map(|g| g.len())
        .unwrap_or(0)
        .hash(&mut h);
    service_views
        .lock()
        .map(|g| g.len())
        .unwrap_or(0)
        .hash(&mut h);
    // Order-independent combine over installed peers so HashMap iteration order
    // never causes spurious fingerprint churn.
    let mut peers_acc: u64 = 0;
    for (nid, inst) in by_node {
        let mut ph = std::collections::hash_map::DefaultHasher::new();
        nid.hash(&mut ph);
        inst.is_direct.hash(&mut ph);
        (inst.tier as u8).hash(&mut ph);
        inst.hs_done.hash(&mut ph);
        inst.initiated.hash(&mut ph);
        inst.stalled.hash(&mut ph);
        inst.last_rx_at.hash(&mut ph);
        inst.carrier_local.hash(&mut ph);
        inst.carrier_dst.hash(&mut ph);
        inst.relay_dst.hash(&mut ph);
        inst.relay_kind.map(|k| k as u8).hash(&mut ph);
        inst.last_traffic.hash(&mut ph);
        inst.rx_denied.max(wg.peer_rx_denied(&inst.pubkey)).hash(&mut ph);
        inst.rx_denied_noroute
            .max(wg.peer_rx_denied_noroute(&inst.pubkey))
            .hash(&mut ph);
        inst.rx_would_deny
            .max(wg.peer_rx_would_deny(&inst.pubkey))
            .hash(&mut ph);
        peers_acc = peers_acc.wrapping_add(ph.finish());
    }
    peers_acc.hash(&mut h);
    h.finish()
}

/// One node's overlay runtime. Construct with [`OverlayRuntime::new`] (or
/// [`new_relay`](OverlayRuntime::new_relay)), then
/// `tokio::spawn(rt.run(events, endpoints))`.
pub struct OverlayRuntime {
    keypair: WgKeypair,
    outbound: ControlTx,
    mode: CarrierMode,
    tun_factory: TunFactory,
    mtu: u16,
    /// FR-40 — the key epoch this node presents on its join (bumped by the
    /// agent on every rotation, persisted next to the key). `0` = never
    /// rotated. See [`Self::with_key_epoch`].
    key_epoch: u32,
    /// FR-19 P4b — see [`Self::with_org_primary`].
    org_primary: bool,
    /// Per-node override for multi-hop backbone path trials (see
    /// [`Self::with_backbone_enabled`]). Allows per-node/per-harness opt-in
    /// without mutating process-wide environment variables.
    backbone_enabled: bool,
    path_trial_managed: std::sync::Mutex<HashSet<ObjectId>>,
    /// The birthday spray's open sockets, by local address — the inbound
    /// accept path needs to know an init arrived on one (`birthday`).
    spray_locals: std::sync::Mutex<HashSet<std::net::SocketAddr>>,
    /// Actual daemon listener lifetime; never inferred from environment.
    relay_listener_readiness: Option<watch::Receiver<Option<u16>>>,
    /// MeshHarbor v7.6 — live kernel WireGuard fast-lane (`mh-kwg0`) advertisement
    /// published ONLY once `fabricd` reports `condition == "ready"`.
    kwg_advert_readiness:
        Option<watch::Receiver<Option<meshharbor_remote_control::signaling::KwgFastlaneAdvert>>>,
    /// MeshHarbor v7.6 — fail-closed callback invoked when the offline continuity
    /// lease expires so auxiliary data planes (e.g. `mh-kwg0`) clear immediately.
    on_lease_expired: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Phase 1 — subnet CIDRs this node advertises as a router (from config).
    /// Sent in the join; the server gates them behind admin approval.
    advertised_routes: Vec<String>,
    /// FR-97 P0b — why this node offers no routes although it was configured
    /// to: the host cannot forward or NAT for the overlay ([`super::nat::gate_offer`],
    /// run at the top of [`Self::run`], before the first join). Sent in the
    /// join and published for `mh status`. `None` = offering as
    /// configured.
    route_offer_withheld: Option<String>,
    /// Unification P1 — where to publish this node's live overlay view (self
    /// IP + peers with connection type) for the daemon's LocalAPI. `None` in
    /// test / direct mode (nothing reads it there).
    peer_view: Option<watch::Sender<OverlayView>>,
    /// P5 exit-node CLIENT opt-in — the mesh peer (its [`NetmapPeer::name`] or
    /// node-id hex) this node routes ALL its internet egress through. `None` =
    /// today's behaviour (no default routing). Only takes effect once the named
    /// peer is present, reachable, has a live carrier, AND is an admin-approved
    /// exit node (its netmap `routes` carry `0.0.0.0/0`). See
    /// [`OverlayRuntime::reconcile_exit_routing`].
    exit_node: Option<String>,
    /// P5 exit-node — carrier-critical endpoint IPs that MUST stay on the
    /// physical uplink (exempted from the split-default) for the mesh to survive
    /// exit routing: the coordination server's resolved A-records, provided by
    /// the agent (which knows `server_url`) BEFORE any `/1` is installed, so DNS
    /// still worked when they were resolved. Coturn worker IPs are added
    /// dynamically from live relay carriers. Empty unless `exit_node` is set.
    exit_server_ips: Vec<IpAddr>,
    /// FR-97 P0c-3 — the netstack SOCKS5 front's port, when the agent built
    /// this runtime over the userspace netstack. Copied onto the exit state:
    /// such a node's exit carries only what that front dials, and it never
    /// steers the host's DNS. Set via
    /// [`with_netstack_socks`](Self::with_netstack_socks).
    netstack_socks: Option<u16>,
    /// T12 — the device's own srflx STUN servers (`overlay_stun_urls`);
    /// `None` uses the server's `stun_urls`. See [`Self::srflx_stun_urls`].
    srflx_stun_override: Option<Vec<String>>,
    /// Phase D (DERP) — a factory that OPENS this node's `/derp` WS + returns
    /// its demux, called LAZILY by [`run`](Self::run) only when the node is
    /// itself UDP-blocked (its srflx gather found nothing). A UDP-capable node
    /// can never be in a both-UDP-blocked pair, so it never needs DERP — this
    /// way it doesn't hold an idle `/derp` WS. `None` (no factory / not called)
    /// ⇒ no DERP; the coordinator falls through to both-allocate. Set via
    /// [`with_derp_mux_factory`](Self::with_derp_mux_factory).
    derp_mux_factory: Option<DerpMuxFactory>,
    /// Multi-region DERP — per-URL regional mux opener (agent-provided, like
    /// [`derp_mux_factory`](Self::derp_mux_factory)); consulted by the
    /// force-DERP handler when a push carries a `derp_url`.
    regional_derp_factory: Option<RegionalDerpFactory>,
    /// P3 PR-A — the shadow [`path::PathMonitor`] + divergence bookkeeping.
    /// Behind a Mutex (not a field of the loop) because the feed sites are
    /// `&self` methods whose signatures are frozen by the timer-parity tests;
    /// accessed ONLY through [`Self::shadow`] (sync closure — the guard
    /// cannot cross an await). Uncontended: the overlay loop is the only
    /// caller.
    path_shadow: std::sync::Mutex<PathShadow>,
    /// S2 — the MagicDNS bring-up outcome, set once by [`run`](Self::run)
    /// after the resolver/OS-steer attempt and grafted onto every
    /// published [`OverlayView`]. `None` when MagicDNS is off.
    dns_status: Option<DnsStatus>,
    /// NAT-traversal — the srflx (STUN) gather outcome, set by [`run`](Self::run)
    /// on every gather and grafted onto every published [`OverlayView`], exactly
    /// like [`dns_status`](Self::dns_status). `None` before the first gather.
    ///
    /// Exists so an empty srflx tier is VISIBLE: it failed fleet-wide and
    /// silently on 2026-08-06 because both failure paths only logged at
    /// `debug!`.
    srflx_status: Option<crate::localapi::SrflxStatus>,
    /// FR-97 P3i — what the host's firewall lets a mesh peer reach on this
    /// runtime's adapter. Written by the probe task [`run`](Self::run) starts
    /// once the adapter exists (at once, then every ten minutes), read into
    /// every published view; shared because that task is not the run loop.
    host_firewall: Arc<std::sync::Mutex<Option<crate::localapi::HostFirewallStatus>>>,
    /// C4 stage 1 — the warm allocation's state, published into
    /// [`OverlayView::warm_relay`](crate::localapi::OverlayView) on every
    /// view publish. `None` while the feature is off.
    warm_relay_status: Option<crate::localapi::WarmRelayStatus>,
    /// Multi-org v2 — the process-wide shared carrier plane, when this
    /// runtime rides it (see [`with_carrier_plane`](Self::with_carrier_plane)).
    carrier_plane: Option<Arc<super::carrier_plane::CarrierPlane>>,
    /// C2 — disco rounds completed, for the periodic summary cadence.
    disco_rounds: std::sync::atomic::AtomicU64,
    /// A — the prober's latest table, republished by `disco_round` so
    /// `publish_view` (which has no access to the run loop's prober) can
    /// attach it to the peer view. Measurement only: nothing in the selector
    /// reads this.
    disco_paths: std::sync::Mutex<Vec<super::disco::PathSample>>,
    /// FR-139 — Disco-validated direct-path candidate planner (pure state
    /// machine behind an uncontended sync mutex, accessed via [`Self::planner`]).
    candidate_planner: std::sync::Mutex<super::candidates::CandidatePlanner>,
    /// FR-139 — true while a control-WS session is attached; cleared on
    /// `ControlDetached` / closed channel and restored on `Reattach` / live
    /// `Netmap`. Combined with `RelayCoordinator::has_live_derp_or_warm()` to
    /// measure `TierAvailability.relay`.
    control_ws_attached: Arc<std::sync::atomic::AtomicBool>,
    /// FR-139 — optional agent callback invoked whenever authoritative netmap
    /// state or learned direct endpoints change so the local signed cache stays
    /// fresh (and flushes synchronously on authority reduction).
    netmap_snapshot_sink: Option<NetmapSnapshotSink>,
    /// FR-140 — whether this build + runtime actually mounted the intercepted
    /// `p2pctl` listener on TCP 41642.
    p2pctl_supported: bool,
    /// FR-140 — round-robin cursor across peers in `disco_round` so early peers
    /// cannot starve later peers under the 50/s global candidate-probe budget.
    disco_peer_cursor: std::sync::atomic::AtomicUsize,
    /// Optional atomic on-disk persistence path for Layer 1 edge relay
    /// demotions (`<config_dir>/overlay/relay-demote-<tenant_id>.json`).
    relay_demotion_path: Option<std::path::PathBuf>,
    /// M2 — latest rendered Service Views grafted onto every published `OverlayView`.
    service_views: std::sync::Mutex<Vec<ServiceView>>,
    /// M2 — agent-provided gateway proxy sink consuming `SplitTun` TCP/UDP channels.
    #[cfg(feature = "overlay-netstack")]
    service_proxy_sink: Option<ServiceProxySink>,
    /// Optional userspace netstack handle to poke immediately when an overlay
    /// carrier heals, promotes, or fails over.
    #[cfg(feature = "overlay-netstack")]
    netstack_handle: Option<super::netstack::NetstackHandle>,
    /// Authenticated tenant scope for this overlay runtime (used to tag `PeerBinding`).
    tenant_id: Option<ObjectId>,
    /// Shared bidirectional overlay UDP service demultiplexer owned by this runtime.
    service_udp_demux: Arc<super::service_udp_demux::ServiceUdpDemux>,
}

/// FR-139 — state handed to the agent's local signed netmap-cache writer
/// whenever authoritative netmap state or learned peer direct endpoints change.
#[derive(Debug, Clone)]
pub struct NetmapSnapshot {
    pub self_ip: String,
    pub network: OverlayNetworkInfo,
    pub peers: Vec<NetmapPeer>,
    pub auth_revision: u64,
    /// `true` when produced by a live server `Netmap`, `NetmapDelta`, or
    /// `SelfName`; `false` when produced solely by a learned direct-endpoint
    /// discovery update (must NEVER extend `last_authoritative_at_ms` or
    /// `last_authoritative_revision`).
    pub authoritative: bool,
    /// `true` when peers were removed or authority narrowed; the agent MUST
    /// flush synchronously, bypassing any write debounce.
    pub urgent_flush: bool,
    /// Last Disco-verified direct LAN/loopback endpoints keyed by peer
    /// `node_id` hex string.
    pub learned_endpoints:
        std::collections::BTreeMap<String, Vec<super::netmap_cache::LearnedPeerEndpoint>>,
}

/// Non-blocking sink notified by [`OverlayRuntime`] when cacheable netmap or
/// learned-endpoint state updates.
pub type NetmapSnapshotSink = Arc<dyn Fn(NetmapSnapshot) + Send + Sync>;

/// Opens the node's `/derp` WS (the agent owns `server_url` + the token +
/// `tokio_tungstenite`) and returns the connected [`DerpMux`]. Boxed +
/// agent-provided so `tunnel-core` stays WebSocket-free; [`OverlayRuntime::run`]
/// calls it AT MOST ONCE, and only for a UDP-blocked node (lazy `/derp`).
///
/// `Send + Sync`: the `run` future keeps `&self` alive across awaits and is
/// spawned onto the multi-thread runtime, so `OverlayRuntime` (and thus this
/// factory) must be `Sync`. The agent's closure captures only `Sync` values
/// (`String` server-url/token + the 32-byte pubkey), so it satisfies both.
pub type DerpMuxFactory = Box<dyn FnOnce() -> Arc<DerpMux> + Send + Sync>;

/// Multi-region DERP: opens a `/derp` WS to a REGIONAL relay (`derp_url`) and
/// returns its demux, or `None` when the connection can't be attempted yet
/// (e.g. no admission ticket cached) — the caller then degrades to the central
/// mux. Called per distinct URL (results are cached in the coordinator), so
/// unlike [`DerpMuxFactory`] this is a reusable `Fn`.
pub type RegionalDerpFactory = Box<dyn Fn(&str) -> Option<Arc<DerpMux>> + Send + Sync>;

/// Map the runtime's live carrier bookkeeping into the LocalAPI [`OverlayView`]
/// — the daemon-internal shape the `mh status` / `peers` verbs read. Pure
/// (no I/O / no `self`) so the [`ConnectionType`] classification is unit-tested
/// directly. `current_peers` (the netmap) is authoritative for membership;
/// `by_node` tells us HOW we currently reach each one:
/// - installed **direct** carrier → [`ConnectionType::Direct`]
/// - installed **relay** carrier → [`ConnectionType::Relay`]
/// - known + server-reachable but no carrier yet (relay pending, cooling down)
///   → [`ConnectionType::Blocked`]
/// - not server-reachable → [`ConnectionType::Offline`]
///
/// `Tunnel` is never produced here — that's the userspace-tunnel fallback the
/// daemon labels once the tunnel-client folds in (P3). `rtt_ms` is the prober's
/// last `RttSample` for the peer's installed carrier (stats PR-5 — previously
/// hardcoded `None`; the daemon may still overlay its own ICMP measurement in
/// the LocalAPI merge); `last_seen_ms` is the
/// absolute epoch-ms of the peer's last inbound packet (P3b-3), `None` for a peer
/// with no installed carrier.
///
/// `now` + `epoch_now_ms` are the monotonic + wall-clock references captured by
/// the caller ([`publish_view`]); passed in (not read here) so this stays a pure
/// function the tests can drive with a fixed clock.
fn build_overlay_view(
    self_ip: &str,
    by_node: &HashMap<ObjectId, Installed>,
    current_peers: &HashMap<ObjectId, NetmapPeer>,
    probing: &HashMap<ObjectId, UpgradeProbe>,
    now: Instant,
    epoch_now_ms: u64,
    // Transport half of the relay label, keyed by peer pubkey. The KIND lives
    // on `Installed`; only the carrier knows udp-vs-tcp and which PoP served
    // the allocation, and this fn has no carrier access. Empty in tests.
    relay_transport: &HashMap<[u8; 32], (crate::transport::relay::RelayTransport, Option<String>)>,
) -> OverlayView {
    let mut peers: Vec<PeerInfo> = current_peers
        .values()
        .map(|np| {
            let inst = by_node.get(&np.node_id);
            let connection = match inst {
                Some(inst) if inst.is_direct => ConnectionType::Direct,
                Some(_) => ConnectionType::Relay,
                None if np.reachable => ConnectionType::Blocked,
                None => ConnectionType::Offline,
            };
            // Absolute epoch-ms of the last inbound packet (what the CLI's
            // `fmt_last_seen` expects). Only a peer with an installed carrier
            // has an `last_rx_at`; Blocked/Offline stay `None`.
            let last_seen_ms = inst.map(|inst| {
                let age_ms = now.saturating_duration_since(inst.last_rx_at).as_millis() as u64;
                epoch_now_ms.saturating_sub(age_ms)
            });
            PeerInfo {
                node_id: np.node_id.to_hex(),
                name: np.name.clone(),
                // Multi-org — the runtime is org-agnostic (it has no tenant
                // identity); the DAEMON stamps this when it merges the
                // per-org views, since only it knows which view is which org.
                org: String::new(),
                overlay_ip: (!np.overlay_ip.is_empty()).then(|| np.overlay_ip.clone()),
                overlay_ip6: derived_v6_of(&np.overlay_ip),
                online: np.reachable,
                connection,
                // P8-cosmetics — a relay-carried peer with an MBB probe in
                // flight renders as `upgrading` in the CLI, so a snapshot
                // taken mid-transition reads as what it is.
                upgrading: connection == ConnectionType::Relay && probing.contains_key(&np.node_id),
                // rc.275 honesty — the sweep's silently-one-way verdict.
                stalled: inst.is_some_and(|i| i.stalled),
                rtt_ms: inst.and_then(|i| i.last_rtt_ms),
                last_seen_ms,
                // P3b-3 — carry the backing agent id (hex) so the daemon can join
                // this peer to a tunnel flow and label it `Tunnel`.
                agent_id: np.agent_id.map(|a| a.to_hex()),
                // rc.187 — relay endpoints (relay carriers only) so `peers --json`
                // shows each end's coturn worker; same IP on both = same-worker.
                relay_local: inst.and_then(|i| i.relay_local).map(|a| a.to_string()),
                relay_dst: inst.and_then(|i| i.relay_dst).map(|a| a.to_string()),
                // Promote the relay label out of the JSON-only `debug` block:
                // the human table showed a bare `relay` for both a coturn hop
                // and a DERP one, so a dead PoP was invisible there.
                relay_kind: inst
                    .and_then(|i| i.relay_kind)
                    .map(|k| k.as_str().to_string()),
                relay_transport: inst
                    .and_then(|i| relay_transport.get(&i.pubkey))
                    .map(|(t, _)| t.as_str().to_string()),
                relay_server: inst
                    .and_then(|i| relay_transport.get(&i.pubkey))
                    .and_then(|(_, s)| s.clone()),
                // rc.276 diagnostics — the carrier forensic snapshot (JSON-only).
                debug: inst.map(|i| PeerCarrierDebug {
                    tier: match i.tier {
                        DirectTier::Lan => "lan",
                        DirectTier::Public => "public",
                        DirectTier::Srflx => "srflx",
                        DirectTier::Relay => "relay",
                    }
                    .to_string(),
                    path: (i.tier == DirectTier::Lan).then(|| {
                        i.lan_path_kind
                            .unwrap_or_else(|| {
                                if i.carrier_dst.is_some_and(|d| d.ip().is_loopback()) {
                                    super::candidates::LanPathKind::Loopback
                                } else {
                                    super::candidates::LanPathKind::Subnet
                                }
                            })
                            .as_str()
                            .to_string()
                    }),
                    initiated: i.initiated,
                    hs_done: i.hs_done,
                    local: i.carrier_local.map(|a| a.to_string()),
                    dst: i.carrier_dst.map(|a| a.to_string()),
                    tx: i.last_traffic.0,
                    rx: i.last_traffic.1,
                    last_rx_age_s: now.saturating_duration_since(i.last_rx_at).as_secs(),
                    relay_kind: i.relay_kind.map(|k| k.as_str().to_string()),
                    rx_denied: i.rx_denied,
                    rx_denied_noroute: i.rx_denied_noroute,
                    rx_would_deny: i.rx_would_deny,
                }),
                // F — grafted on by `publish_view`, which holds the monitor;
                // the pure builder cannot see the selector state.
                why: None,
                probes: Vec::new(),
            }
        })
        .collect();
    // Stable order so a LocalAPI reader doesn't see the list jitter between
    // otherwise-identical reads (HashMap iteration order is nondeterministic).
    peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    OverlayView {
        path_trials: None,
        self_ip: (!self_ip.is_empty()).then(|| self_ip.to_string()),
        self_ip6: derived_v6_of(self_ip),
        overlay_socks5_port: None,
        peers,
        // Set by `publish_view` from the runtime's exit-routing state (S4)
        // and DNS bring-up state (S2).
        exit_node: None,
        route_offer_withheld: None,
        host_firewall: None,
        dns: None,
        srflx: None,
        warm_relay: None,
        direct_socks: Vec::new(),
        // Set by `publish_view` from the process-global evidence counters.
        derp_inbound_drops: None,
        services: Vec::new(),
    }
}

/// The *derived* overlay IPv6 for an overlay-v4 string ([`derive_overlay_v6`]
/// as display text), or `None` for an empty/unparseable one. The runtime is the
/// single place the daemon-facing view learns v6 addresses — the daemon and its
/// clients (CLI / tray) render them without needing the `overlay` feature.
fn derived_v6_of(overlay_ip: &str) -> Option<String> {
    overlay_ip
        .parse::<Ipv4Addr>()
        .ok()
        .map(|v4| super::router::derive_overlay_v6(v4).to_string())
}

impl OverlayRuntime {
    /// FR-40 — the key epoch to present on the join. The agent persists it
    /// next to the key and bumps it on every rotation; the server stores it
    /// on the node row alongside the public key.
    pub fn with_key_epoch(mut self, key_epoch: u32) -> Self {
        self.key_epoch = key_epoch;
        self
    }
}

impl OverlayRuntime {
    /// Direct/test runtime: carriers come from `links`.
    pub fn new(
        keypair: WgKeypair,
        outbound: mpsc::Sender<ClientMsg>,
        links: Arc<dyn LinkFactory>,
        tun_factory: TunFactory,
        mtu: u16,
    ) -> Self {
        Self {
            keypair,
            outbound: ControlTx::new(outbound),
            mode: CarrierMode::Direct(links),
            tun_factory,
            mtu,
            key_epoch: 0,
            advertised_routes: Vec::new(),
            route_offer_withheld: None,
            peer_view: None,
            org_primary: false,
            backbone_enabled: false,
            path_trial_managed: std::sync::Mutex::new(HashSet::new()),
            spray_locals: std::sync::Mutex::new(HashSet::new()),
            relay_listener_readiness: None,
            kwg_advert_readiness: None,
            on_lease_expired: None,
            exit_node: None,
            exit_server_ips: Vec::new(),
            netstack_socks: None,
            srflx_stun_override: None,
            derp_mux_factory: None,
            regional_derp_factory: None,
            path_shadow: std::sync::Mutex::new(PathShadow::new()),
            dns_status: None,
            srflx_status: None,
            host_firewall: Default::default(),
            warm_relay_status: None,
            carrier_plane: None,
            disco_rounds: std::sync::atomic::AtomicU64::new(0),
            disco_paths: std::sync::Mutex::new(Vec::new()),
            candidate_planner: std::sync::Mutex::new(super::candidates::CandidatePlanner::default()),
            control_ws_attached: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            netmap_snapshot_sink: None,
            p2pctl_supported: false,
            disco_peer_cursor: std::sync::atomic::AtomicUsize::new(0),
            relay_demotion_path: None,
            service_views: std::sync::Mutex::new(Vec::new()),
            #[cfg(feature = "overlay-netstack")]
            service_proxy_sink: None,
            #[cfg(feature = "overlay-netstack")]
            netstack_handle: None,
            tenant_id: None,
            service_udp_demux: super::service_udp_demux::ServiceUdpDemux::new(
                super::service_udp_demux::DEFAULT_MAX_TRANSPORT_CONNS_NODE,
            ),
        }
    }

    /// Production runtime: carriers come from the coturn relay
    /// coordination (field-pending).
    pub fn new_relay(
        keypair: WgKeypair,
        outbound: mpsc::Sender<ClientMsg>,
        tun_factory: TunFactory,
        mtu: u16,
    ) -> Self {
        Self {
            keypair,
            outbound: ControlTx::new(outbound),
            mode: CarrierMode::Relay,
            tun_factory,
            mtu,
            key_epoch: 0,
            advertised_routes: Vec::new(),
            route_offer_withheld: None,
            peer_view: None,
            org_primary: false,
            backbone_enabled: false,
            path_trial_managed: std::sync::Mutex::new(HashSet::new()),
            spray_locals: std::sync::Mutex::new(HashSet::new()),
            relay_listener_readiness: None,
            kwg_advert_readiness: None,
            on_lease_expired: None,
            exit_node: None,
            exit_server_ips: Vec::new(),
            netstack_socks: None,
            srflx_stun_override: None,
            derp_mux_factory: None,
            regional_derp_factory: None,
            path_shadow: std::sync::Mutex::new(PathShadow::new()),
            dns_status: None,
            srflx_status: None,
            host_firewall: Default::default(),
            warm_relay_status: None,
            carrier_plane: None,
            disco_rounds: std::sync::atomic::AtomicU64::new(0),
            disco_paths: std::sync::Mutex::new(Vec::new()),
            candidate_planner: std::sync::Mutex::new(super::candidates::CandidatePlanner::default()),
            control_ws_attached: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            netmap_snapshot_sink: None,
            p2pctl_supported: false,
            disco_peer_cursor: std::sync::atomic::AtomicUsize::new(0),
            relay_demotion_path: None,
            service_views: std::sync::Mutex::new(Vec::new()),
            #[cfg(feature = "overlay-netstack")]
            service_proxy_sink: None,
            #[cfg(feature = "overlay-netstack")]
            netstack_handle: None,
            tenant_id: None,
            service_udp_demux: super::service_udp_demux::ServiceUdpDemux::new(
                super::service_udp_demux::DEFAULT_MAX_TRANSPORT_CONNS_NODE,
            ),
        }
    }

    /// Attach the authenticated tenant identity for this runtime's peer bindings.
    pub fn with_tenant_id(mut self, tenant_id: Option<ObjectId>) -> Self {
        self.tenant_id = tenant_id;
        self
    }

    /// Attach a preconfigured shared [`super::service_udp_demux::ServiceUdpDemux`]
    /// (for example with a workstation admission limit or pre-registered services).
    pub fn with_service_udp_demux(
        mut self,
        demux: Arc<super::service_udp_demux::ServiceUdpDemux>,
    ) -> Self {
        self.service_udp_demux = demux;
        self
    }

    /// Access the runtime-owned bidirectional [`super::service_udp_demux::ServiceUdpDemux`].
    pub fn service_udp_demux(&self) -> Arc<super::service_udp_demux::ServiceUdpDemux> {
        Arc::clone(&self.service_udp_demux)
    }

    pub(super) fn effective_tenant_id(&self) -> ObjectId {
        self.tenant_id
            .unwrap_or_else(|| ObjectId::from_bytes([0; 12]))
    }

    /// M2 — attach the gateway service proxy sink consuming `SplitTun` TCP/UDP
    /// Service VIP streams and hot-reloaded `ServiceInterceptTable` rules.
    #[cfg(feature = "overlay-netstack")]
    pub fn with_service_proxy_sink(mut self, sink: Option<ServiceProxySink>) -> Self {
        self.service_proxy_sink = sink;
        self
    }

    /// Attach a [`super::netstack::NetstackHandle`] so carrier heals and
    /// failovers immediately wake and probe userspace TCP sockets.
    #[cfg(feature = "overlay-netstack")]
    pub fn with_netstack_handle(
        mut self,
        handle: Option<super::netstack::NetstackHandle>,
    ) -> Self {
        self.netstack_handle = handle;
        self
    }

    /// Poke any attached userspace netstack after a carrier heals or fails over.
    pub(super) fn notify_carrier_healed(&self) {
        #[cfg(feature = "overlay-netstack")]
        if let Some(ns) = &self.netstack_handle {
            ns.notify_carrier_healed();
        }
    }

    /// FR-140 — declare whether this runtime actually serves the intercepted
    /// `p2pctl` listener on TCP 41642 (`overlay-netstack` + enabled).
    pub fn with_p2pctl_supported(mut self, supported: bool) -> Self {
        self.p2pctl_supported = supported;
        self
    }

    /// FR-140 — share the live control-WS attachment flag with `p2pctl` so
    /// offline capabilities are refused while this host is actually online.
    pub fn with_control_ws_attached(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.control_ws_attached = flag;
        self
    }

    /// FR-139 — attach a callback notified on authoritative netmap / delta
    /// changes and learned direct-endpoint discoveries so the agent can
    /// persist its signed local netmap cache.
    pub fn with_netmap_snapshot_sink(mut self, sink: Option<NetmapSnapshotSink>) -> Self {
        self.netmap_snapshot_sink = sink;
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_netmap_snapshot(
        &self,
        self_ip: &str,
        network: &OverlayNetworkInfo,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        auth_revision: u64,
        authoritative: bool,
        urgent_flush: bool,
        learned_endpoints: &std::collections::BTreeMap<
            String,
            Vec<super::netmap_cache::LearnedPeerEndpoint>,
        >,
    ) {
        let Some(sink) = &self.netmap_snapshot_sink else {
            return;
        };
        let mut peers: Vec<NetmapPeer> = current_peers.values().cloned().collect();
        peers.sort_by_key(|p| p.node_id);
        let mut net = network.clone();
        net.auth_revision = auth_revision;
        sink(NetmapSnapshot {
            self_ip: self_ip.to_string(),
            network: net,
            peers,
            auth_revision,
            authoritative,
            urgent_flush,
            learned_endpoints: learned_endpoints.clone(),
        });
    }

    /// FR-139 — run a short synchronous closure against the candidate planner
    /// (guard never crosses an `.await`).
    pub(super) fn planner<T>(
        &self,
        f: impl FnOnce(&mut super::candidates::CandidatePlanner) -> T,
    ) -> T {
        let mut g = self
            .candidate_planner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    /// P3 PR-A (re-scoped by PR-E) — run a SYNC closure against the path
    /// monitor. Always runs: the monitor IS the selector now, so `off` can no
    /// longer skip the feed (it only silences telemetry inside PathShadow's
    /// own methods). The lock/drop pair lives entirely inside this call, so
    /// no caller can hold the guard across an await; the closure being
    /// `FnOnce(&mut PathShadow) -> R` (not async) makes that structural.
    /// Returns `Option` purely for call-site compatibility — always `Some`.
    fn shadow<R>(&self, f: impl FnOnce(&mut PathShadow) -> R) -> Option<R> {
        let mut s = self.path_shadow.lock().unwrap_or_else(|p| p.into_inner());
        Some(f(&mut s))
    }

    /// Phase 1 — set the subnet routes this node advertises as a router.
    pub fn with_advertised_routes(mut self, routes: Vec<String>) -> Self {
        self.advertised_routes = routes;
        self
    }

    /// Phase D (DERP) — attach a factory that opens the node's `/derp` WS. The
    /// runtime calls it LAZILY, only when this node is itself UDP-blocked, so a
    /// UDP-capable node never opens an idle `/derp` WS. The factory (agent-side,
    /// owning `server_url`/token/`tokio_tungstenite`) creates the [`DerpMux`],
    /// opens the WS, and returns the mux for the relay coordinator to vend
    /// `DerpConn` carriers. `None` (the default) leaves DERP inert.
    pub fn with_derp_mux_factory(mut self, factory: Option<DerpMuxFactory>) -> Self {
        self.derp_mux_factory = factory;
        self
    }

    /// Multi-region DERP — install the per-URL regional relay opener.
    pub fn with_regional_derp_factory(mut self, factory: Option<RegionalDerpFactory>) -> Self {
        self.regional_derp_factory = factory;
        self
    }

    /// Multi-org v2 — attach this runtime to the process-wide
    /// [`CarrierPlane`](super::carrier_plane::CarrierPlane). Its `WgDevice`
    /// then registers sessions on the plane (receiver-index demux on the
    /// shared socket set), `setup_direct` consumes the plane's bound view
    /// instead of binding its own, and the srflx gather/keepalive are the
    /// plane's shared ones. `None` (the default) keeps every existing path.
    pub fn with_carrier_plane(
        mut self,
        plane: Option<Arc<super::carrier_plane::CarrierPlane>>,
    ) -> Self {
        self.carrier_plane = plane;
        self
    }

    /// P5 exit-node CLIENT opt-in — route this node's default internet egress
    /// through `exit_node` (a peer's [`NetmapPeer::name`] or node-id hex).
    /// `server_ips` are the coordination server's already-resolved IPs (the agent
    /// resolves `server_url` before the mesh forms — while the uplink is still
    /// clean — so they can be exempted from the split-default). Both `None` /
    /// empty (test / non-exit nodes) leaves exit routing entirely inert.
    pub fn with_exit_node(mut self, exit_node: Option<String>, server_ips: Vec<IpAddr>) -> Self {
        self.exit_node = exit_node;
        self.exit_server_ips = server_ips;
        self
    }

    /// FR-97 P0c-3 — this runtime runs over the userspace netstack, whose
    /// SOCKS5 front listens on `127.0.0.1:<port>`. A netstack node installs no
    /// OS routes, so an exit then carries only what the front dials:
    /// `mh status` says so, never claims IPv6 through it, and the host's
    /// DNS is left alone. `None` (an OS TUN, tests) changes nothing.
    pub fn with_netstack_socks(mut self, port: Option<u16>) -> Self {
        self.netstack_socks = port;
        self
    }

    /// T12 — gather srflx candidates from these STUN servers instead of the
    /// server's list. `None`, or an empty list, keeps the server's.
    pub fn with_srflx_stun_urls(mut self, urls: Option<Vec<String>>) -> Self {
        self.srflx_stun_override = urls.filter(|u| !u.is_empty());
        self
    }

    /// The STUN servers the srflx gather and its keepalive use: the device's
    /// own list when it set one, else the server's. Relay (TURN) worker
    /// identification deliberately keeps `network.stun_urls`.
    fn srflx_stun_urls(&self, network: &OverlayNetworkInfo) -> Vec<String> {
        pick_srflx_stun_urls(
            self.srflx_stun_override.as_deref(),
            &network.stun_urls,
            network.strict_stun,
        )
    }

    /// Unification P1 — publish this node's live overlay view (self IP + peers
    /// with connection type) on `tx` so the daemon's LocalAPI can answer
    /// `mh status` / `peers`. The runtime republishes on join and after
    /// every netmap / carrier-state change. Unset (test / direct mode) → the
    /// runtime publishes nothing.
    pub fn with_peer_view(mut self, tx: watch::Sender<OverlayView>) -> Self {
        self.peer_view = Some(tx);
        self
    }

    /// FR-19 P4b — whether this runtime serves the device's PRIMARY org.
    /// Carried on the join as `org_primary`: the server refuses every
    /// org-relay decision for a node that does not say `true`, and the agent
    /// drops relay frames on a secondary org's WS, so a secondary runtime is
    /// never handed a session.
    pub fn with_org_primary(mut self, primary: bool) -> Self {
        self.org_primary = primary;
        self
    }

    /// Enable or disable multi-hop backbone path trials for this specific
    /// runtime instance without relying on process-wide environment mutation.
    pub fn with_backbone_enabled(mut self, enabled: bool) -> Self {
        self.backbone_enabled = enabled;
        self
    }

    /// Inject the daemon's actually bound relay listener. Unset means this
    /// runtime is a client, even if a configuration flag requests serving.
    pub fn with_relay_listener_readiness(
        mut self,
        readiness: watch::Receiver<Option<u16>>,
    ) -> Self {
        self.relay_listener_readiness = Some(readiness);
        self
    }

    /// Inject the daemon's live kernel WireGuard fast-lane (`mh-kwg0`)
    /// advertisement watch channel (primary org only).
    pub fn with_kwg_advert_readiness(
        mut self,
        readiness: watch::Receiver<Option<meshharbor_remote_control::signaling::KwgFastlaneAdvert>>,
    ) -> Self {
        self.kwg_advert_readiness = Some(readiness);
        self
    }

    /// Register a callback invoked when the offline continuity lease expires
    /// while control-WS is detached so auxiliary data planes fail closed immediately.
    pub fn with_on_lease_expired(mut self, cb: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_lease_expired = Some(cb);
        self
    }

    /// Configure atomic on-disk persistence for local network-keyed edge relay
    /// demotions.
    pub fn with_relay_demotion_path(mut self, path: std::path::PathBuf) -> Self {
        self.relay_demotion_path = Some(path);
        self
    }

    fn ready_relay_port(&self) -> Option<u16> {
        let rx = self.relay_listener_readiness.as_ref()?;
        // A dead publisher is not readiness; a watch retains its last value.
        rx.has_changed().ok()?;
        (*rx.borrow()).filter(|port| *port != 0)
    }

    fn ready_kwg_advert(&self) -> Option<meshharbor_remote_control::signaling::KwgFastlaneAdvert> {
        if !self.org_primary {
            return None;
        }
        let rx = self.kwg_advert_readiness.as_ref()?;
        rx.has_changed().ok()?;
        rx.borrow().clone().filter(|adv| adv.port > 0)
    }

    /// Rebuild + publish the [`OverlayView`] if a LocalAPI receiver is wired.
    /// Cheap (a few-element Vec + a `watch` replace); called at each point the
    /// netmap or a carrier changes. The `watch` keeps only the latest value, so
    /// coalescing bursts is automatic.
    /// C2 — one disco round: absorb any pongs that arrived since the last
    /// tick, then send one fresh ping per installed DIRECT carrier over the
    /// exact socket+dst that carrier uses.
    ///
    /// Strictly measurement. It never demotes, penalises or re-ranks — the
    /// table it fills is read only by the LocalAPI and the summary log. That
    /// separation is deliberate: rc.346 coupled measurement to demotion in
    /// one release and took healthy carriers down with it.
    #[allow(clippy::too_many_arguments)] // Existing owners stay separately borrowed for the probe round.
    async fn disco_round(
        &self,
        prober: &mut super::disco::Prober,
        path_trials: &mut path_trial::Engine,
        birthday: &mut birthday::Engine,
        prefer: &mut prefer_relay::PreferRelay,
        rx: &mut Option<mpsc::Receiver<super::disco::DiscoInbound>>,
        wg: &WgDevice,
        by_node: &HashMap<ObjectId, Installed>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        direct_ctx: Option<&super::runtime::establish::DirectCtx>,
        learned_endpoints: &mut std::collections::BTreeMap<
            String,
            Vec<super::netmap_cache::LearnedPeerEndpoint>,
        >,
    ) -> (Vec<(ObjectId, DirectTier)>, bool) {
        let mut back = Vec::new();
        let mut learned_changed = false;
        if !crate::overlay::direct::disco_probe_enabled() {
            return (back, false);
        }
        let now = Instant::now();
        // FR-139 — drain authenticated inbound Disco ping sources as bounded
        // candidate hints (never promoted without a fresh source-matched pong).
        if let Some(ctx) = direct_ctx {
            for (pk, src) in wg.sender().take_inbound_disco_pings() {
                if let Some((egress, kind)) =
                    super::runtime::establish::classify_inbound_lan_hint(ctx, src)
                {
                    self.planner(|pl| pl.on_inbound_ping(pk, src, egress, kind, now));
                }
            }
        } else {
            let _ = wg.sender().take_inbound_disco_pings();
        }
        // Absorb replies first so this round's verdicts reflect the last one.
        let mut newly_verified_lan: Vec<[u8; 32]> = Vec::new();
        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Some(rx) = rx.as_mut() {
            while let Ok(p) = rx.try_recv() {
                path_trials.active_pong(&p);
                birthday.on_pong(&p);
                prober.on_pong(&p);
                prefer.on_pong(&p, by_node);
                if let Some(hit) = self.planner(|pl| pl.on_pong(&p)) {
                    if let Some((nid, _)) = current_peers.iter().find(|(_, np)| {
                        !np.backbone_only
                            && super::netmap::peer_config_from_netmap(np)
                                .is_some_and(|c| c.public_key == hit.peer)
                    }) {
                        let key = nid.to_hex();
                        let dst_str = hit.dst.to_string();
                        let list = learned_endpoints.entry(key).or_default();
                        let was_top = list.first().is_some_and(|e| e.addr == dst_str);
                        list.retain(|e| e.addr != dst_str);
                        list.insert(
                            0,
                            super::netmap_cache::LearnedPeerEndpoint {
                                addr: dst_str,
                                last_verified_at_ms: now_ms,
                            },
                        );
                        list.truncate(super::netmap_cache::MAX_LEARNED_PER_PEER);
                        if !was_top {
                            learned_changed = true;
                        }
                    }
                    if hit.newly_verified && !newly_verified_lan.contains(&hit.peer) {
                        newly_verified_lan.push(hit.peer);
                    }
                }
            }
        }
        let revived = prober.take_revived();
        // Everything probed this round, per peer — the keep-set for pruning
        // below. A peer contributes either its live carrier path or its
        // candidate set, never both, but collecting them uniformly means the
        // prune cannot depend on which branch ran.
        let mut probed: HashMap<[u8; 32], Vec<std::net::SocketAddr>> = HashMap::new();
        for e in by_node.values() {
            let (nonce, frame) =
                prober.next_ping(&e.pubkey, &self.keypair.secret, &self.keypair.public);
            let sent_at = Instant::now();
            if let Some(dst) = wg.sender().send_disco_raw(&e.pubkey, &frame).await {
                prober.sent_at(e.pubkey, dst, nonce, sent_at);
                probed.entry(e.pubkey).or_default().push(dst);
            }
        }
        // A2 + FR-139 — probe direct candidate paths for cold, relayed, and
        // non-LAN peers. Candidate LAN probes go through `CandidatePlanner`
        // (respecting the global 50 pings/s budget and rotating peer order
        // round-robin so early peers never starve later peers).
        let mut peer_order: Vec<(&ObjectId, &NetmapPeer)> = current_peers.iter().collect();
        peer_order.sort_by_key(|(nid, _)| **nid);
        if !peer_order.is_empty() {
            let start = self
                .disco_peer_cursor
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                % peer_order.len();
            peer_order.rotate_left(start);
        }
        for (nid, np) in peer_order {
            if !np.reachable || np.backbone_only {
                continue;
            }
            let Some(cfg) = super::netmap::peer_config_from_netmap(np) else {
                continue;
            };
            let inst = by_node.get(nid);
            // Newly Disco-verified LAN path for a cold, relayed, or non-LAN peer:
            // lift suppression and schedule an immediate walk.
            if newly_verified_lan.contains(&cfg.public_key)
                && inst.is_none_or(|i| !i.is_direct || i.tier != DirectTier::Lan)
                && !back.contains(&(*nid, DirectTier::Lan))
            {
                back.push((*nid, DirectTier::Lan));
            }
            let Some(ctx) = direct_ctx else { continue };
            // Probe LAN candidates for cold, relayed, and non-LAN-direct peers
            // (and loopback upgrades for non-loopback LAN peers on eligible hosts).
            let probe_loopback_only = inst.is_some_and(|i| {
                i.is_direct
                    && i.tier == DirectTier::Lan
                    && i.lan_path_kind != Some(super::candidates::LanPathKind::Loopback)
                    && ctx.loopback_eligible
                    && !ctx.public_sock_pinned
            });
            if inst.is_none_or(|i| !i.is_direct || i.tier != DirectTier::Lan) || probe_loopback_only
            {
                let mut adv_lan = super::runtime::establish::gather_lan_candidates(ctx, &cfg);
                if probe_loopback_only {
                    adv_lan.retain(|c| c.kind == super::candidates::LanPathKind::Loopback);
                } else if !self
                    .control_ws_attached
                    .load(std::sync::atomic::Ordering::Relaxed)
                {
                    // FR-139 — when offline and without an active LAN carrier,
                    // expand Disco-only recovery probes across this peer's
                    // known LAN/loopback IPs' stable port bands (capped at 16).
                    let learned_addrs: Vec<SocketAddr> = learned_endpoints
                        .get(&nid.to_hex())
                        .into_iter()
                        .flatten()
                        .filter_map(|e| e.addr.parse::<SocketAddr>().ok())
                        .collect();
                    let recovery = super::netmap_cache::offline_recovery_candidates(
                        &cfg,
                        &learned_addrs,
                        &adv_lan,
                        |sa| super::runtime::establish::classify_inbound_lan_hint(ctx, sa),
                    );
                    adv_lan.extend(recovery);
                }
                let planned = self.planner(|pl| pl.plan_probes(cfg.public_key, &adv_lan, now));
                for cand in planned {
                    let Some(sock) = super::runtime::establish::lan_egress_socket_for(
                        ctx,
                        cand.egress,
                        cand.dst,
                    )
                    .await
                    else {
                        continue;
                    };
                    let (nonce, frame) = prober.next_ping(
                        &cfg.public_key,
                        &self.keypair.secret,
                        &self.keypair.public,
                    );
                    let sent_at = Instant::now();
                    if sock.send_to(&frame, cand.dst).await.is_ok() {
                        prober.sent_at(cfg.public_key, cand.dst, nonce, sent_at);
                        self.planner(|pl| pl.record_sent(nonce, cfg.public_key, cand, sent_at));
                        probed.entry(cfg.public_key).or_default().push(cand.dst);
                    }
                }
            }
            // Existing A2 Public/Srflx measurement probes for peers parked on relay.
            if inst.is_none_or(|i| i.is_direct) {
                continue;
            }
            let cands = self.planner(|pl| {
                super::runtime::establish::resolve_direct_candidates_with(
                    direct_ctx,
                    &cfg,
                    Default::default(),
                    Some(pl),
                    now,
                )
            });
            for (tier, pair) in [
                (
                    DirectTier::Public,
                    cands.public.zip(ctx.public_sock.clone()),
                ),
                (
                    DirectTier::Srflx,
                    cands.srflx.and_then(|d| ctx.srflx_sock(d).map(|s| (d, s))),
                ),
            ] {
                let Some((dst, sock)) = pair else { continue };
                // A relayed peer's public/srflx candidate answering again is
                // the cue to probe it now (LAN keeps its own spacing, P8).
                if revived.contains(&(cfg.public_key, dst)) && !back.contains(&(*nid, tier)) {
                    back.push((*nid, tier));
                }
                let (nonce, frame) =
                    prober.next_ping(&cfg.public_key, &self.keypair.secret, &self.keypair.public);
                let sent_at = Instant::now();
                if sock.send_to(&frame, dst).await.is_ok() {
                    prober.sent_at(cfg.public_key, dst, nonce, sent_at);
                    probed.entry(cfg.public_key).or_default().push(dst);
                }
            }
        }
        // Anything we are no longer probing for a peer is stale (the carrier
        // moved, or a candidate went away) — see `retain_paths`.
        for (pk, dsts) in &probed {
            prober.retain_paths(pk, dsts);
        }
        // C2.s only observable: a periodic digest. Every 60 rounds ≈ 5 min
        // at the 5 s tick, so it is legible in a live journal without
        // drowning it.
        self.disco_rounds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self
            .disco_rounds
            .load(std::sync::atomic::Ordering::Relaxed)
            .is_multiple_of(60)
            && let Some(s) = prober.summary(|pk| {
                by_node
                    .values()
                    .find(|e| &e.pubkey == pk)
                    .map(|e| e.overlay_ip)
            })
        {
            info!("overlay disco: {s}");
        }

        // A — republish the table so `publish_view` can attach it to the peer
        // view. Done every round (cheap: a few entries), so a reader never
        // sees a table older than one tick.
        if let Ok(mut g) = self.disco_paths.lock() {
            *g = prober.paths();
        }
        // Forget peers that left, so the table can't grow without bound.
        // Keep both installed carriers AND current netmap peers (cold peers
        // are probed before their first carrier is installed).
        let mut live: std::collections::HashSet<[u8; 32]> =
            by_node.values().map(|e| e.pubkey).collect();
        for np in current_peers.values() {
            if let Some(cfg) = super::netmap::peer_config_from_netmap(np) {
                live.insert(cfg.public_key);
            }
        }
        for s in prober.paths() {
            if !live.contains(&s.peer) {
                prober.forget(&s.peer);
            }
        }
        (back, learned_changed)
    }

    #[allow(clippy::too_many_arguments)] // Snapshot the existing runtime owners without a new wrapper.
    fn publish_view(
        &self,
        self_ip: &str,
        by_node: &HashMap<ObjectId, Installed>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        probing: &HashMap<ObjectId, UpgradeProbe>,
        exit_status: Option<ExitNodeStatus>,
        wg: &WgDevice,
        path_trials: &path_trial::Engine,
        path_trial_supported: bool,
    ) {
        let active_demux_peers: HashMap<ObjectId, Ipv4Addr> = by_node
            .iter()
            .map(|(&nid, inst)| (nid, inst.overlay_ip))
            .collect();
        self.service_udp_demux
            .sync_active_peers(self.effective_tenant_id(), &active_demux_peers);

        if let Some(tx) = &self.peer_view {
            // Capture both clocks together so `last_seen_ms` (absolute epoch-ms)
            // is derived from the same instant the monotonic ages are measured
            // against. `UNIX_EPOCH` is monotonic-safe here (a backwards wall
            // clock only makes a last_seen look slightly newer).
            let now = Instant::now();
            let epoch_now_ms = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            // Carrier-side half of the relay label; the view builder is pure
            // over peers and has no `wg` access of its own.
            let relay_transport: HashMap<
                [u8; 32],
                (crate::transport::relay::RelayTransport, Option<String>),
            > = by_node
                .values()
                .filter(|i| !i.is_direct)
                .filter_map(|i| {
                    wg.sender()
                        .relay_transport_info(&i.pubkey)
                        .map(|info| (i.pubkey, info))
                })
                .collect();
            let mut view = build_overlay_view(
                self_ip,
                by_node,
                current_peers,
                probing,
                now,
                epoch_now_ms,
                &relay_transport,
            );
            for p in &mut view.peers {
                if let Some(d) = p.debug.as_mut()
                    && let Ok(nid) = ObjectId::parse_str(&p.node_id)
                    && let Some(inst) = by_node.get(&nid)
                {
                    d.rx_denied = d.rx_denied.max(wg.peer_rx_denied(&inst.pubkey));
                    d.rx_denied_noroute = d
                        .rx_denied_noroute
                        .max(wg.peer_rx_denied_noroute(&inst.pubkey));
                    d.rx_would_deny = d.rx_would_deny.max(wg.peer_rx_would_deny(&inst.pubkey));
                }
            }
            // A — attach the disco measurements, keyed peer-pubkey → view row.
            // Deliberately alongside `why`: the interesting case is the two
            // DISAGREEING (a path the prober says is clean that the selector
            // will not use), and that is unreadable if they live apart.
            {
                let table = self
                    .disco_paths
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                if !table.is_empty() {
                    let pk_of: HashMap<String, [u8; 32]> = view
                        .peers
                        .iter()
                        .filter_map(|p| {
                            ObjectId::parse_str(&p.node_id)
                                .ok()
                                .and_then(|n| by_node.get(&n))
                                .map(|i| (p.node_id.clone(), i.pubkey))
                        })
                        .collect();
                    for p in &mut view.peers {
                        let Some(pk) = pk_of.get(&p.node_id) else {
                            continue;
                        };
                        p.probes = table
                            .iter()
                            .filter(|s| &s.peer == pk)
                            .map(|s| PathProbe {
                                dst: s.dst.to_string(),
                                loss: s.loss,
                                rtt_ms: s.rtt_ms,
                                rtt_p95_ms: s.rtt_p95_ms,
                                rtt_max_ms: s.rtt_max_ms,
                            })
                            .collect();
                    }
                }
            }
            // F — attach the path decision. `build_overlay_view` is pure over
            // peers and holds no monitor, so like `exit_node`/`dns` this is
            // grafted on here. Done for EVERY peer on every publish, not on
            // demand: an incident capture is a `peers --json` taken while the
            // fault is live, and the explanation is worth far more inside that
            // snapshot than in a command someone had to know to run at the
            // time. `explain` is a pure read of already-computed state.
            self.shadow(|s| {
                for p in &mut view.peers {
                    let Ok(nid) = ObjectId::parse_str(&p.node_id) else {
                        continue;
                    };
                    let e = s.mon.explain(&nid, now);
                    p.why = Some(PeerWhy {
                        tiers: e
                            .tiers
                            .iter()
                            .map(|t| TierWhy {
                                tier: path::tier_label(t.tier).to_string(),
                                eligible: t.eligible,
                                blocked_by: t.blocked_by.map(|b| b.as_str().to_string()),
                                available: t.available,
                                base: t.base,
                                q: t.q,
                                penalty: t.penalty,
                                score: t.score,
                                fails: t.fails,
                            })
                            .collect(),
                        relayed_instead_s: e.relayed_instead_s,
                        relayed_instead_strikes: e.relayed_instead_strikes,
                        forced_derp_s: e.forced_derp_s,
                        probing: e.probing.map(|t| path::tier_label(t).to_string()),
                    });
                }
            });
            // S4 — the exit-node routing status the runtime holds (the view
            // builder is pure over peers, so this is grafted on after).
            view.path_trials = path_trials.observation(
                current_peers,
                by_node,
                self.org_primary && path_trial::enabled() && path_trial_supported,
            );
            view.exit_node = exit_status;
            view.overlay_socks5_port = self.netstack_socks;
            // FR-97 P0b — why this node offers no routes it was configured to.
            view.route_offer_withheld = self.route_offer_withheld.clone();
            // S2 — ditto for the DNS bring-up outcome.
            view.dns = self.dns_status.clone();
            // NAT-traversal — ditto for the srflx gather outcome. An empty
            // candidate list here is the "why is everything on relay?" signal.
            view.srflx = self.srflx_status.clone();
            // C4 stage 1 — ditto for the warm allocation state.
            view.warm_relay = self.warm_relay_status.clone();
            // PR-B1 — per-socket receive liveness: a bound socket whose
            // rx_pkts is frozen while its endpoint is advertised is the
            // 2026-08-10 wedge signature (reader-less, Recv-Q pegged).
            view.direct_socks = if let Some(p) = &self.carrier_plane {
                p.socket_stats()
            } else {
                wg.direct_sock_stats()
            };
            // FR-97 P3i — the host firewall's word on the adapter, as last probed.
            view.host_firewall = self
                .host_firewall
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            // #32 — the `/derp` inbound-drop counters, so an operator can ask
            // "is a peer relaying to us that we have not followed?" instead of
            // inferring it from an absence of log lines. Process-global (see
            // `evidence`), so no coordinator access is needed here.
            view.derp_inbound_drops = Some((
                crate::evidence::DERP_INBOUND_UNROUTED.load(std::sync::atomic::Ordering::Relaxed),
                crate::evidence::DERP_INBOUND_BACKPRESSURE
                    .load(std::sync::atomic::Ordering::Relaxed),
            ));
            view.services = self
                .service_views
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            // send_replace never fails (unlike send) even if the receiver is
            // transiently absent, and keeps the value for the next borrow.
            tx.send_replace(view);
        }
    }

    /// Run until the event channel closes (WS disconnect). Sends
    /// Build the `rc:overlay.join` for this node. Called at start AND on
    /// every rc.307 `Reattach` re-join — capability flags are re-read from
    /// the env each time, so a config change bridged via env lands on the
    /// next reconnect without a runtime rebuild.
    fn make_join(&self, endpoints: Vec<String>) -> ClientMsg {
        ClientMsg::OverlayJoin {
            supports_invite_deadlines: true,
            network_hint: None,
            wg_public_key: self.keypair.public_base64(),
            key_epoch: self.key_epoch,
            instance: Some(process_instance().to_owned()),
            supported: vec!["wireguard-v1".to_string()],
            mtu: self.mtu,
            endpoints,
            // rc.142 — advertise the QUIC-over-TURN capability so the server
            // only tells a peer to attempt QUIC when BOTH ends support it.
            supports_quic: overlay_quic_enabled(),
            // Phase D — advertise the single-relay capability (our OVERLAY_RELAY_SINGLE
            // flag) so the server only lets a peer pick single-relay when BOTH ends
            // opted in; a mixed pair stays on the both-allocate relay.
            // rc.276 — forced-TLS vetoes single-relay: the raw-UDP DIALER
            // role is the exact flow shape the affected hosts can't send,
            // and advertising the veto keeps both ends' strategy symmetric.
            supports_relay_single: crate::overlay::direct::relay_single_enabled()
                && !crate::overlay::direct::relay_tls_forced(),
            // Phase D (DERP) — advertise the DERP capability (our OVERLAY_DERP
            // flag) so a both-UDP-blocked pair only picks DERP when BOTH ends
            // opted in. Default-OFF until field-proven.
            supports_derp: crate::overlay::direct::derp_enabled(),
            // P7 — this build honors the server's per-pair `OverlayForceDerp`
            // escalation push. Same local flag as `supports_derp` (a node with
            // DERP disabled can't be force-pinned onto it).
            supports_forced_derp: crate::overlay::direct::derp_enabled(),
            // U2 — advertise that we accept a server-computed relay-tier
            // verdict. Default-OFF (env/config `OVERLAY_SERVER_RELAY_STRATEGY`)
            // until field-proven; the server only stamps a verdict when BOTH
            // ends advertise this.
            supports_server_relay_strategy: crate::overlay::direct::server_relay_strategy_enabled(),
            supports_derp_floor: crate::overlay::direct::derp_floor_enabled(),
            // Data-probe — this build's engine answers the overlay-native
            // echo inline (wired in `process_inbound`), so advertise it.
            supports_overlay_echo: true,
            // FR-140 — unified overlay P2P control plane (`p2pctl`, TCP 41642).
            // Advertised ONLY when this build & runtime actually mounted the
            // intercepted TCP 41642 listener and `P2P_CONTROL_ENABLED` is on.
            supports_p2pctl: self.p2pctl_supported && crate::env::flag("P2P_CONTROL_ENABLED", true),
            // FR-19 P4b — advertised only with `overlay_org_relay` on: the
            // server pushes `relay_session` frames only to a node that says it
            // can act on them, and a session on a build that cannot is a black
            // hole. `org_primary` gates every relay decision server-side
            // (absent = refused), and `relay_port` is what the mint pairs with
            // this node's public addresses when it serves.
            supports_org_relay: super::direct::org_relay_enabled(),
            // Parsing capability only; does not enable org relay or path trials.
            supports_org_relay_multi_candidate: true,
            supports_org_relay_discovery_cursor: true,
            // FR-47 — unconditionally true: understanding a refusal is not a
            // feature to roll out behind a flag, it is the difference between
            // "the server told us why" and waiting forever on a netmap that
            // is never coming.
            supports_join_refusal: true,
            org_primary: Some(self.org_primary),
            supports_path_trial_v1: path_trial::enabled() && self.org_primary,
            // MeshHarbor #21 — rides a cross-border peer over its line alone
            // (`PeerConfig::backbone_only`). The line arrives as an ordinary
            // org-relay session, so this needs the org-relay carrier, the
            // primary org and an MTU the relays' bridge carries. Without the
            // flag such a peer stays withheld (rule 4).
            // `OVERLAY_BACKBONE_ONLY=0` opts out.
            supports_backbone_only_v1: super::direct::org_relay_enabled()
                && self.org_primary
                && self.mtu <= meshharbor_remote_control::models::peer_relay_limits::BACKBONE_MAX_OVERLAY_MTU
                && crate::env::flag("OVERLAY_BACKBONE_ONLY", true),
            supports_path_backbone_v1: path_trial::enabled()
                && self.org_primary
                && self.mtu <= meshharbor_remote_control::models::peer_relay_limits::BACKBONE_MAX_OVERLAY_MTU
                && (super::orgrelay::backbone::path_enabled() || self.backbone_enabled),
            relay_backbone_ready: self.org_primary
                && self.ready_relay_port().is_some()
                && super::orgrelay::backbone::configured_destination_policy().is_some(),
            relay_port: self.ready_relay_port(),
            // Phase 1 — subnet routes we offer (admin must approve server-side).
            advertised_routes: self.advertised_routes.clone(),
            // FR-97 P0b — and, when we withheld them, why.
            route_offer_withheld: self.route_offer_withheld.clone(),
            // MeshHarbor v7.6 — optional kernel WG fast-lane advertisement.
            kwg_pubkey: self.ready_kwg_advert().map(|a| a.pubkey),
            kwg_port: self.ready_kwg_advert().map(|a| a.port),
            kwg_ip: self.ready_kwg_advert().map(|a| a.ip),
        }
    }

    /// `OverlayJoin`, waits for the first full netmap (which yields the
    /// node's overlay IP), brings up the TUN + inbound writer, then
    /// steady-state pumps TUN traffic and applies netmap deltas.
    pub async fn run(mut self, mut events: mpsc::Receiver<OverlayEvent>, endpoints: Vec<String>) {
        // FR-97 P0b — offer `/0` and subnet routes only if this host can
        // forward and NAT for the overlay, decided BEFORE the first join: every
        // join below sends `advertised_routes`, and `nat::enable` (after the
        // first netmap) and the ingress scope read the same list. A host that
        // cannot serve offers nothing, so no admin can approve a black hole.
        // FR-97 P0c-3 — and never from a netstack node, which forwards nothing.
        let offer = super::nat::gate_offer(
            std::mem::take(&mut self.advertised_routes),
            self.netstack_socks.is_some(),
        )
        .await;
        if let Some(why) = &offer.withheld {
            warn!(reason = %why,
                "overlay: route offer WITHHELD (no /0, no subnet route advertised): this host cannot forward or NAT for its peers");
        }
        self.advertised_routes = offer.routes;
        self.route_offer_withheld = offer.withheld;

        // rc.131 — direct LAN path: bind a shared UDP socket + discover our
        // LAN endpoint so a same-subnet peer dials us directly and skips the
        // relay. Off in Direct mode (the test/helper path) and when disabled.
        // `mut` — the srflx gather (below, after the first netmap) records the
        // punch socket into it (Phase C).
        let mut direct_ctx = self.setup_direct().await;
        // R3 — the non-plane half of the advertised set (agent-config
        // extras), kept so a rebuild can recompose `advertised` from the NEW
        // plane instead of replaying the startup snapshot.
        let base_endpoints = endpoints.clone();
        let mut advertised = endpoints;
        if let Some(ctx) = &direct_ctx {
            advertised.extend(ctx.endpoints.iter().cloned());
        }

        // Listener readiness is independent of the control WS lifetime. Keep
        // one coalescing watch subscription; no polling task or per-event queue.
        let mut listener_changes = self.relay_listener_readiness.clone();
        // Only the primary org runtime may subscribe to kernel WG fast-lane
        // readiness changes; secondary orgs never advertise `kwg_*`.
        let mut kwg_changes = if self.org_primary {
            self.kwg_advert_readiness.clone()
        } else {
            None
        };

        if self
            .outbound
            .send(self.make_join(advertised.clone()))
            .await
            .is_err()
        {
            // rc.307 (B): the spawning session died within ms. Don't die with
            // it — the runtime is persistent now; the next session's Reattach
            // re-joins. (If the process is exiting, the event channel closes
            // and the wait below returns.)
            warn!("overlay: control channel closed before join; awaiting reattach");
        } else {
            info!("overlay: rc:overlay.join sent");
        }

        // Phase 1 — wait for the first full netmap (it carries self_ip).
        let mut pending_self_name: Option<SelfNameUpdate> = None;
        let mut pending_service_map: Option<(u64, Vec<NetmapService>)> = None;
        let mut pre_store_retry = StoreUnavailableRetry::default();
        let mut pre_join_retry: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        let (
            self_ip,
            mut network,
            first_peers,
            mut server_org_discovery,
            mut server_path_trial_v1,
            seeded_from_cache,
            initial_learned,
            cached_remaining_ttl,
        ) = loop {
            let event = tokio::select! {
                changed = relay_listener_changed(&mut listener_changes) => {
                    if changed {
                        pre_join_retry = None;
                        let _ = self.outbound.send(self.make_join(advertised.clone())).await;
                    }
                    continue;
                }
                changed = kwg_advert_changed(&mut kwg_changes) => {
                    if changed {
                        pre_join_retry = None;
                        let _ = self.outbound.send(self.make_join(advertised.clone())).await;
                    }
                    continue;
                }
                () = async {
                    match pre_join_retry.as_mut() {
                        Some(sleep) => sleep.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    pre_join_retry = None;
                    if self.outbound.send(self.make_join(advertised.clone())).await.is_ok() {
                        info!(attempt = pre_store_retry.attempt, "overlay: rc:overlay.join re-sent after retryable refusal (pre-netmap)");
                    }
                    continue;
                }
                event = events.recv() => event,
            };
            match event {
                Some(OverlayEvent::SelfName {
                    node_id,
                    revision,
                    name,
                }) => {
                    if let Some(update) = SelfNameUpdate::parse(node_id, &revision, name)
                        && pending_self_name
                            .as_ref()
                            .is_none_or(|old| update.revision > old.revision)
                    {
                        pending_self_name = Some(update);
                    }
                    continue;
                }
                Some(OverlayEvent::ServiceMap { revision, services }) => {
                    let prev_rev = pending_service_map.as_ref().map_or(0, |(r, _)| *r);
                    if revision == 0 || revision >= prev_rev {
                        pending_service_map = Some((prev_rev.max(revision), services));
                    }
                    continue;
                }
                Some(OverlayEvent::Netmap {
                    self_ip,
                    network,
                    peers,
                    org_relay_discovery,
                    path_trial_v1,
                }) => {
                    break (
                        self_ip,
                        network,
                        peers,
                        org_relay_discovery,
                        path_trial_v1,
                        false,
                        std::collections::BTreeMap::new(),
                        None,
                    );
                }
                Some(OverlayEvent::CachedNetmap {
                    self_ip,
                    network,
                    peers,
                    learned_endpoints,
                    remaining_ttl,
                }) => {
                    self.control_ws_attached
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    let sanitized_net =
                        super::netmap_cache::sanitize_network_for_offline_replay(&network);
                    let sanitized_peers = super::netmap_cache::sanitize_for_offline_replay(&peers);
                    info!(
                        peers = sanitized_peers.len(),
                        auth_revision = sanitized_net.auth_revision,
                        "overlay: cold-booting data plane from verified local netmap cache (control-WS offline)"
                    );
                    break (
                        self_ip,
                        sanitized_net,
                        sanitized_peers,
                        false,
                        false,
                        true,
                        learned_endpoints,
                        remaining_ttl,
                    );
                }
                // rc.307 (B) — the session died before the first netmap:
                // re-bind + re-join on the fresh one, keep waiting.
                Some(OverlayEvent::Reattach { outbound }) => {
                    pre_join_retry = None;
                    pre_store_retry.reset();
                    self.outbound.swap(outbound);
                    if self
                        .outbound
                        .send(self.make_join(advertised.clone()))
                        .await
                        .is_err()
                    {
                        warn!("overlay: reattach join failed (session died immediately)");
                    } else {
                        info!("overlay: rc:overlay.join re-sent (reattach before first netmap)");
                    }
                    continue;
                }
                Some(OverlayEvent::JoinRefused { retryable }) => {
                    if retryable {
                        let delay = pre_store_retry.next_delay();
                        pre_join_retry = Some(Box::pin(tokio::time::sleep(delay)));
                    } else {
                        pre_join_retry = None;
                    }
                    continue;
                }
                Some(OverlayEvent::NetmapDelta { .. }) => continue, // pre-netmap; ignore
                Some(OverlayEvent::ControlDetached | OverlayEvent::ControlDetachedAt(_)) => {
                    pre_join_retry = None;
                    pre_store_retry.reset();
                    continue;
                }
                Some(OverlayEvent::RelayGrant { .. }) => continue, // pre-netmap; ignore
                Some(OverlayEvent::WarmRelayGrant { .. }) => continue, // pre-netmap; ignore
                Some(OverlayEvent::ForceDerp { .. }) => continue,  // pre-netmap; ignore
                Some(OverlayEvent::RttSample { .. }) => continue,  // pre-netmap; ignore
                Some(OverlayEvent::PathTrial(_)) => continue,
                Some(OverlayEvent::OrgRelaySession { .. }) => continue, // pre-netmap; ignore
                Some(OverlayEvent::OrgRelayRevoke { .. }) => continue,  // pre-netmap; ignore
                Some(OverlayEvent::OrgRelayCandidates { .. }) => continue, // no membership yet
                Some(OverlayEvent::ExitServerIps(ips)) => {
                    self.exit_server_ips = ips;
                    continue;
                }
                Some(OverlayEvent::RebuildDirect) => continue, // pre-netmap; no plane yet
                None => return,
            }
        };

        if let Some(update) = pending_self_name {
            update.apply(&mut network);
        }

        let mut server_org_fallback = network.org_relay_fallback_v1;
        let mut server_org_loss = network.org_relay_loss_v1;
        let mut applied_netmap_epoch: u64 = 0;
        let mut applied_auth_revision: u64 = network.auth_revision;
        let mut peer_netmap_versions: HashMap<ObjectId, (u64, u64)> = first_peers
            .iter()
            .map(|p| (p.node_id, (applied_auth_revision, 0)))
            .collect();
        let mut awaiting_first_live_netmap = seeded_from_cache;
        let mut control_detached_at: Option<Instant> = seeded_from_cache.then(Instant::now);
        let mut cached_offline_deadline: Option<Instant> =
            cached_remaining_ttl.map(|ttl| Instant::now() + ttl);
        let mut offline_continuity_expired = false;
        let mut post_join_retry_attempt: u32 = 0;
        let mut post_store_retry = StoreUnavailableRetry::default();
        let mut post_join_retry: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        let startup_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut learned_cache_endpoints: std::collections::BTreeMap<
            String,
            Vec<super::netmap_cache::LearnedPeerEndpoint>,
        > = initial_learned
            .iter()
            .map(|(nid, addrs)| {
                (
                    nid.clone(),
                    addrs
                        .iter()
                        .take(super::netmap_cache::MAX_LEARNED_PER_PEER)
                        .map(|sa| super::netmap_cache::LearnedPeerEndpoint {
                            addr: sa.to_string(),
                            last_verified_at_ms: startup_ms,
                        })
                        .collect(),
                )
            })
            .collect();
        if let Some(ctx) = direct_ctx.as_ref()
            && !initial_learned.is_empty()
        {
            let now = Instant::now();
            for p in &first_peers {
                if p.backbone_only {
                    continue;
                }
                if let Some(addrs) = initial_learned.get(&p.node_id.to_hex())
                    && let Some(cfg) = super::netmap::peer_config_from_netmap(p)
                {
                    self.planner(|pl| {
                        pl.seed_learned(
                            cfg.public_key,
                            addrs,
                            |sa| super::runtime::establish::classify_inbound_lan_hint(ctx, sa),
                            now,
                        );
                    });
                }
            }
        }

        let Ok(self_v4) = self_ip.parse::<Ipv4Addr>() else {
            warn!(%self_ip, "overlay: server sent a non-IPv4 self_ip; aborting runtime");
            return;
        };
        let netmask = netmask_for_prefix(prefix_of_cidr(&network.cidr).unwrap_or(10));

        let (mut wg, tun_rx) = WgDevice::new(self.keypair.secret.clone());
        // Multi-org v2 — attach the device to the shared carrier plane BEFORE
        // any peer installs: sessions then register on the plane's
        // receiver-index demux instead of the device's source-keyed one. The
        // events subscription is P1-d's rebuild protocol (Teardown/Ready).
        let mut plane_events = self.carrier_plane.as_ref().map(|plane| {
            wg.set_plane(plane.attach(wg.plane_hooks()));
            plane.subscribe_events()
        });
        let tun: Arc<dyn TunIo> = match (self.tun_factory)(self_v4, netmask, self.mtu) {
            Ok(t) => t,
            Err(e) => {
                warn!(%e, %self_v4, "overlay: TUN bring-up failed; aborting runtime");
                return;
            }
        };
        #[cfg(feature = "overlay-netstack")]
        let svc_split = super::split_tun::SplitTun::wrap_services(
            tun,
            self_v4,
            prefix_of_cidr(&network.cidr).unwrap_or(10),
            self.mtu,
        );
        #[cfg(feature = "overlay-netstack")]
        let tun: Arc<dyn TunIo> = svc_split.clone();
        #[cfg(feature = "overlay-netstack")]
        let (service_rules_watch_tx, service_rules_watch_rx) =
            watch::channel(super::split_tun::ServiceInterceptTable::new());
        #[cfg(feature = "overlay-netstack")]
        let (mut service_proxy_task, mut service_udp_demux_task) = {
            svc_split.set_internal_udp_ports(self.service_udp_demux.registered_ports());
            let sole_udp_rx = svc_split.take_service_udp_rx().await;
            let (proxy_task, proxy_udp_tx) = if let Some(sink) = self.service_proxy_sink.as_ref() {
                let (p_tx, p_rx) =
                    mpsc::channel::<super::split_tun::ServiceUdpPacket>(512);
                let task = svc_split
                    .take_service_tcp_rx()
                    .await
                    .map(|tcp_rx| sink(tcp_rx, p_rx, svc_split.raw_out_tx(), service_rules_watch_rx));
                (task, Some(p_tx))
            } else {
                (None, None)
            };
            let demux = Arc::clone(&self.service_udp_demux);
            let split_ref = Arc::clone(&svc_split);
            let raw_out_tx = svc_split.raw_out_tx();
            let tenant_id = self.effective_tenant_id();
            let demux_task = sole_udp_rx.map(|mut udp_rx| {
                tokio::spawn(async move {
                    let mut ingress_open = true;
                    loop {
                        tokio::select! {
                            maybe_pkt = udp_rx.recv(), if ingress_open => {
                                match maybe_pkt {
                                    Some(pkt) => {
                                        if pkt.rule.service_id
                                            == super::service_udp_demux::INTERNAL_OVERLAY_UDP_SERVICE_ID
                                        {
                                            let _ = demux.dispatch_ingress_by_ip(
                                                tenant_id,
                                                pkt.src_v4,
                                                pkt.listen_port,
                                                pkt.src_port,
                                                pkt.is_v6,
                                                bytes::Bytes::from(pkt.payload),
                                            );
                                        } else if let Some(ptx) = &proxy_udp_tx {
                                            let _ = ptx.try_send(pkt);
                                        } else {
                                            split_ref.enqueue_builtin_service_udp(pkt);
                                        }
                                    }
                                    None => ingress_open = false,
                                }
                            }
                            maybe_out = demux.next_verified_outbound() => {
                                let Some(out) = maybe_out else {
                                    break;
                                };
                                let ip_pkt = super::split_tun::encode_udp_reply_packet(
                                    self_v4,
                                    out.binding.local_service_port,
                                    out.peer_overlay_ip,
                                    out.remote_port,
                                    out.is_v6,
                                    &out.payload,
                                );
                                if raw_out_tx.send(ip_pkt).await.is_err() {
                                    break;
                                }
                            }
                            _ = demux.ports_changed_notified() => {
                                split_ref.set_internal_udp_ports(demux.registered_ports());
                            }
                        }
                    }
                })
            });
            (proxy_task, demux_task)
        };
        info!(%self_v4, mtu = self.mtu, "overlay: TUN up");

        // FR-97 P3i — what the host's firewall lets a mesh peer reach on this
        // adapter: probed now and every ten minutes, off the run loop, into the
        // slot every published view reads. It dies with the runtime. A device
        // with no OS surface (netstack, mocks) has no adapter to govern.
        // `MESHHARBORD_HOST_FW_PROBE=0` switches it off.
        let probe_host_firewall = crate::env::flag("HOST_FW_PROBE", true);
        let _host_firewall_probe = tun.os_name().filter(|_| probe_host_firewall).map(|ifname| {
            let slot = self.host_firewall.clone();
            crate::driver::AbortOnDrop::new(tokio::spawn(async move {
                let mut every = tokio::time::interval(HOST_FIREWALL_REPROBE);
                loop {
                    every.tick().await;
                    let status = super::hostfw::probe(&ifname).await;
                    *slot.lock().unwrap_or_else(|e| e.into_inner()) = status;
                }
            }))
        });

        // Phase 1 — if this node advertises subnet routes, turn on IP forwarding
        // + NAT so overlay peers can reach the LANs it fronts. Held for the
        // runtime's lifetime; its `Drop` reverts on WS disconnect / shutdown.
        // Multi-org v2 — the rules are scoped to THIS device's OS name; a
        // device with no OS surface (mock, netstack) falls back to the
        // historical per-platform singleton name, exactly as before.
        let nat_if = tun.os_name();
        // FR-47 P5e — NAT every block of the org, not just the one this node
        // is addressed in: a peer in another block is equally overlay-sourced,
        // and masquerading only our own would let its packets out un-NATed.
        //
        // `cidrs` is empty from a pre-P5d server, and then this is exactly the
        // single `network.cidr` it always was. It is also a one-element list
        // for every org that has not grown — so the commands issued are
        // byte-identical on every deployment that exists today.
        let nat_cidrs: Vec<String> = if network.cidrs.is_empty() {
            vec![network.cidr.clone()]
        } else {
            network.cidrs.clone()
        };
        // #1882 — the same blocks are what reaches this process THROUGH the
        // mesh; remote desktop's ICE reads them to keep a session off the
        // overlay when the device asks it to.
        crate::overlay_footprint::note_v4_nets(&nat_cidrs);
        let _subnet_router = super::nat::enable(
            nat_if.as_deref().unwrap_or(super::tun::IF_NAME),
            &nat_cidrs,
            &self.advertised_routes,
        )
        .await;

        // P4 — publish the ingress destination scope from the SAME list that
        // just provisioned forwarding, so the filter and the forwarding it
        // guards can never disagree. Set before any peer is installed.
        wg.set_local_scope(Some(self_v4), &self.advertised_routes);

        // Inbound writer: decrypted packets → TUN. Independent of the
        // device, so it's a plain spawned task. It hands the device what is
        // already queued, never waiting for more, so a Linux offload device
        // can coalesce TCP runs (`tun_offload`) at no added latency.
        let writer_tun = tun.clone();
        let inbound = tokio::spawn(async move {
            let mut rx = tun_rx;
            let mut burst: Vec<Vec<u8>> = Vec::with_capacity(INBOUND_BURST_PKTS);
            while let Some(pkt) = rx.recv().await {
                burst.push(pkt);
                while burst.len() < INBOUND_BURST_PKTS
                    && let Ok(p) = rx.try_recv()
                {
                    burst.push(p);
                }
                if let Err(e) = writer_tun.write_packets(&mut burst).await {
                    debug!(%e, "overlay: TUN write failed; inbound writer exiting");
                    break;
                }
            }
        });

        // node_id → installed carrier (pubkey/IP/kind/install-time).
        let mut by_node: HashMap<ObjectId, Installed> = HashMap::new();
        // rc.139 — peers whose stale relay was just refreshed (anti-ping-pong).
        let mut relay_refresh_cooldown: HashMap<ObjectId, Instant> = HashMap::new();
        // C2 — the disco prober + its pong sink (plane-fed). Inert unless
        // `overlay_disco_probe` is on; the sink is `None` when this runtime
        // has no plane (the device demux feeds its own path in C2b).
        let mut disco = super::disco::Prober::new();
        let mut disco_rx = wg.take_disco_events();
        // rc.208 — in-flight make-before-break upgrade probes (node → metadata).
        // The shadow carriers live in `WgDevice::probes`; this tracks tier +
        // deadline for `sweep_upgrade_probes`. Empty unless the feature is on.
        let mut upgrade_probes: HashMap<ObjectId, UpgradeProbe> = HashMap::new();

        // NAT-traversal Phase B/C — gather our server-reflexive (srflx)
        // candidates and advertise them, so a peer behind a DIFFERENT NAT can
        // dial us at the public mapping our own STUN query opens, AND record the
        // PUNCH SOCKET (the interface socket that owns our first candidate) so we
        // dial a peer's srflx from it (Phase C hole-punch). This MUST run BEFORE
        // the eager demux below starts reading these sockets: the STUN reply
        // rides the same socket the overlay traffic will use (that's the point —
        // the NAT mapping has to match), so a demux recv loop would otherwise
        // steal the response. Best-effort + time-bounded, so a slow/unreachable
        // STUN server just leaves srflx unset this run. WG keepalives hold the
        // mapping for active sessions; Phase C's in-band keepalive (demux-routed
        // STUN, chunk 2) refreshes an idle mapping + re-trickles on change.
        // Captured for the Phase C keepalive task (chunk 2): the pinned STUN
        // server it re-queries, the candidates it started from (so it only
        // re-trickles on a CHANGE), and our probed NAT type (re-sent on each
        // re-trickle so the server never clears it). Empty/None ⇒ no keepalive.
        // Phase D note preserved: the gather also runs when single-relay is on
        // (even with srflx-direct off) — a single-relay DIALER advertises no
        // relay, so the ANCHOR permits its inbound by the IP it learns from
        // our srflx. R1 — the whole pass lives in
        // `gather_and_advertise_srflx` now (establish.rs), callable again by
        // the direct-plane rebuild; these three locals keep their original
        // roles (keepalive seed + reattach restore).
        let srflx_stun = self.srflx_stun_urls(&network);
        // FR-139 — when cold-booted from the signed local netmap cache while
        // offline, skip blocking WAN STUN gather at startup so TUN, MagicDNS,
        // and LAN/loopback direct probing come up immediately; the first live
        // `Netmap` after `Reattach` runs srflx discovery and spawns keepalive.
        let gathered = if seeded_from_cache {
            SrflxGather {
                stun_server: None,
                advertised: Vec::new(),
                my_nat: None,
            }
        } else {
            self.gather_and_advertise_srflx(&mut direct_ctx, &srflx_stun)
                .await
        };
        let mut srflx_stun_server: Option<SocketAddr> = gathered.stun_server;
        let mut srflx_advertised: Vec<String> = gathered.advertised;
        let mut srflx_my_nat: Option<String> = gathered.my_nat;

        // Phase A/B — receiver for AUTHENTICATED inbound direct handshakes (a
        // NAT'd client dialing our public endpoint, or a known peer that roamed
        // to a new ephemeral port — the field-observed stale-port race). Wired
        // when EITHER public-dial tier is on (public-direct or srflx; CC8
        // flag-gate); the demux loops for our own sockets are started EAGERLY
        // here so an inbound INIT is read even before any peer is installed (an
        // exit with no other direct peers would otherwise never spawn a recv
        // loop for its public socket).
        let mut direct_events = if direct_ctx.is_some()
            && (direct::public_direct_enabled() || direct::srflx_enabled())
        {
            if let Some(ctx) = &direct_ctx {
                for (_ip, s) in &ctx.socks {
                    wg.ensure_direct_demux(s.clone());
                }
                if let Some(ps) = &ctx.public_sock {
                    wg.ensure_direct_demux(ps.clone());
                }
                if let Some(s6) = &ctx.v6 {
                    wg.ensure_direct_demux(s6.clone());
                }
            }
            wg.take_direct_events()
        } else {
            None
        };

        // Phase C (D5) — spawn the srflx keepalive/re-gather task. It re-queries
        // the PINNED STUN server on the punch socket every interval (via the
        // demux STUN sink wired just above) to hold an idle NAT mapping open and
        // re-advertise a changed one. Only when: srflx tier on, a punch socket +
        // STUN server resolved, an advert exists, and the interval isn't 0 (off).
        // rc.307 (B) — Reattach signal to the keepalive: bumped on every
        // re-join so the task (the sole owner of the EVOLVING advert)
        // restores it on the fresh session. Dropped when run() returns,
        // which ends the task.
        let (srflx_reattach_tx, srflx_reattach_rx) = tokio::sync::watch::channel(0u64);
        // Which re-advert path THIS org took, and whether it got one at all.
        // `overlay_shared_carrier=true` is supposed to mean "plane", but
        // winhost-a had it set and produced no plane log lines whatsoever —
        // there was no way to tell a plane-mode host from a legacy one, or a
        // spawned forwarder from a silently-skipped one, without this.
        // W5 — this runtime's OWN receiver on the plane's shared srflx watch,
        // consumed by a select arm below: the forwarder re-ADVERTISES on the
        // WS, but four runtime-local copies also go stale on a shared-state
        // change (DirectCtx.punch/my_nat, the relay coordinator's
        // udp_relay_ok, the srflx_* locals, the LocalAPI status) — before
        // this, `set_udp_relay_ok`'s only caller was the rebuild path, so a
        // NONE→SOME recovery left the node frozen as universal relay anchor.
        let srflx_owner_key = self.keypair.secret.to_bytes();
        let mut plane_srflx_rx = self
            .carrier_plane
            .as_ref()
            .map(|p| p.subscribe_srflx_for(&srflx_owner_key));
        let mut stun_sink = wg
            .take_stun_events()
            .map(|rx| Arc::new(tokio::sync::Mutex::new(rx)));
        let mut srflx_keepalive = if seeded_from_cache {
            None
        } else if let Some(plane) = &self.carrier_plane {
            info!(
                self_v4 = %self_v4,
                "overlay: srflx re-advert via the carrier PLANE forwarder"
            );
            // Multi-org v2 — the plane owns the keepalive (its sockets,
            // its STUN sink); this runtime only forwards mapping changes and
            // reattach restores onto ITS control WS.
            if self.srflx_stun_urls(&network).is_empty() {
                None
            } else {
                spawn_plane_srflx_forwarder(
                    plane.subscribe_srflx_for(&srflx_owner_key),
                    self.outbound.clone(),
                    srflx_reattach_rx,
                    self_v4,
                )
            }
        } else {
            info!(
                self_v4 = %self_v4,
                "overlay: srflx re-advert via the LEGACY per-org keepalive (no carrier plane)"
            );
            spawn_srflx_keepalive(
                &direct_ctx,
                srflx_stun_server,
                stun_sink.clone(),
                &self.srflx_stun_urls(&network),
                &srflx_advertised,
                &srflx_my_nat,
                self.outbound.clone(),
                srflx_reattach_rx,
                self.keypair.secret.to_bytes().to_vec(),
            )
        };
        if srflx_keepalive.is_none() && !seeded_from_cache {
            warn!(
                self_v4 = %self_v4,
                "overlay: this org has NO srflx re-advert task at all — a NAT \
                 rebind will strand every peer on a dead mapping until restart"
            );
        }
        // R3 — direct-plane rebuild scheduling: triggers (an addr/iface
        // event whose LAN-IP set actually changed, a resume-from-suspend, or
        // the embedder's fingerprint push) set the flag; ONE executor at the
        // top of the fallback tick runs the ordered sequence. `last_rebuild`
        // paces the net-change trigger; resume + embedder pushes clear it
        // (authoritative). `last_netcheck` debounces the gather behind
        // interface-event storms.
        let mut pending_rebuild: Option<&'static str> = None;
        let mut last_rebuild: Option<Instant> = None;
        let mut last_netcheck: Option<Instant> = None;

        // Latest netmap view (node_id → peer), so the fallback sweep can drive
        // the relay path for a downgraded peer without waiting for a netmap.
        let mut current_peers: HashMap<ObjectId, NetmapPeer> =
            first_peers.iter().map(|p| (p.node_id, p.clone())).collect();

        // Phase 2 MagicDNS — if the tenant set a domain, run a local split-DNS
        // resolver bound to our overlay IP:53, point the OS at it for that
        // domain, and keep the resolver's name→IP map synced with the netmap.
        // `None` when MagicDNS is off. `_dns_os_guard` reverts the OS DNS config
        // on runtime exit (WS disconnect / shutdown).
        // P5/Phase2 DNS. Compute the upstream — the resolver's forward target
        // AND (when MagicDNS is off) the exit-DNS catch-all target. `dns_magic` is
        // the normalised suffix, `None` when MagicDNS is off. Both can transition
        // in-place on authoritative full netmaps (e.g. entering or leaving
        // receive-only containment) without tearing down the overlay runtime.
        let mut dns_upstream = network
            .nameservers
            .iter()
            .find_map(|s| dns::parse_upstream(s))
            .unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)));
        let mut dns_magic: Option<String> = network
            .magic_domain
            .as_deref()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        let (os_dns_tx, mut os_dns_evt_rx, _os_dns_worker) = spawn_os_dns_worker(
            #[cfg(test)]
            self.keypair.public.to_bytes(),
        );
        let mut os_dns_evt_closed = false;
        let mut os_dns_split_gen: u64 = 0;
        let mut dns_os_configure_sent = false;
        // P5 S4b — did the local resolver actually bind :53? Only meaningful when
        // MagicDNS is on (else exit-DNS steers the public upstream directly). Gates
        // the "." steer so we never point the OS at a dead resolver (→ a total DNS
        // blackhole). Known before the first reconcile (awaited here), so there's
        // no late-bind race to chase.
        let mut dns_bound = false;
        // Owned so the teardown can stop it; see the ⚠️ at the spawn below.
        let mut dns_task: Option<tokio::task::JoinHandle<()>> = None;
        // FR-72 P2 — watched for the WHOLE session, not read once: the resolver
        // retries a failed bind, so it can come up long after the initial wait.
        let mut dns_bound_rx: Option<tokio::sync::watch::Receiver<bool>> = None;
        // FR-72 P6 — the last rung: where the OS DNS path is MEASURED not to
        // reach our resolver (a corporate DNS-enforcement layer refusing the
        // host's own queries), put the names in the hosts file instead.
        let mut dns_ladder: Option<dns_hosts::Ladder> = None;
        let dns_services: dns::NameMap = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let mut dns_names: Option<dns::NameMap> = if let Some(magic_domain) = dns_magic.clone() {
            let names: dns::NameMap = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
            sync_name_map(
                &names,
                &current_peers,
                network.self_name.as_deref(),
                self_v4,
            )
            .await;
            // FR-72 P2 — a `watch`, not a `oneshot`: the resolver now retries a
            // failed bind, so "bound" can arrive AFTER the wait below gives up,
            // and the loop re-reads this to steer the OS late (see the tick arm).
            let (bound_tx, mut bound_rx) = tokio::sync::watch::channel(false);
            dns_bound_rx = Some(bound_rx.clone());
            // ⚠️ KEEP THIS HANDLE. `dns::run` serves until its socket errors, so
            // a spawned-and-forgotten resolver outlives the runtime that made
            // it and keeps `<self overlay ip>:53` bound. The runtime is scoped
            // to ONE WS session, so every reconnect spawned another one and the
            // new one lost the bind to its own predecessor — field-measured on
            // a corp laptop, two starts 14 s apart in one daemon lifetime:
            //
            //   INFO magicdns: resolver up            bind=100.65.4.30:53
            //   WARN magicdns: bind failed; resolver off  … AddressAlreadyInUse
            //
            // The survivor still answered, from the DEAD session's name map, so
            // every MagicDNS name NXDOMAIN'd while `mh status` reported
            // whichever runtime's flag it happened to read — `active` or
            // `resolver DOWN` on the same host hours apart. It reads as a
            // third-party `:53` squatter and is not one: we were colliding with
            // ourselves. Aborted in the teardown below, beside every other task.
            dns_task = Some(tokio::spawn(dns::run(
                dns::DnsConfig {
                    bind: SocketAddr::new(self_v4.into(), 53),
                    magic_domain: magic_domain.clone(),
                    upstream: dns_upstream,
                    names: names.clone(),
                    services: dns_services.clone(),
                    // AAAA (derived overlay v6) default-on; MESHHARBORD_DNS_AAAA=0
                    // reverts to A-only without a rebuild — the mixed-fleet escape
                    // hatch (an old peer's OS doesn't own its derived v6, so v6 to
                    // it blackholes; happy-eyeballs apps fall back, sequential apps
                    // may hang on it).
                    answer_aaaa: crate::env::node_env("DNS_AAAA").as_deref() != Some("0"),
                },
                bound_tx,
            )));
            // The bind is a local UDP bind — microseconds; bound the wait so a hung
            // reactor can't stall the join. Timeout / send-error → not-bound.
            dns_bound = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if *bound_rx.borrow_and_update() {
                        return true;
                    }
                    // Sender gone ⇒ the resolver task is dead; not bound.
                    if bound_rx.changed().await.is_err() {
                        return false;
                    }
                }
            })
            .await
            .unwrap_or(false);
            // Point the OS resolver at us for `<magic_domain>` (reverted on Drop).
            //
            // Multi-org P2a: gated on `dns_bound` — steering the OS at a
            // resolver that never bound (`:53` taken, netstack-style modes
            // where the self-IP isn't an OS address, bind race) blackholes
            // the magic domain HOST-WIDE (Windows NRPT is registry-global).
            // The exit-DNS "." steer already had exactly this gate; the
            // magic-domain steer predates it. Un-steered ⇒ names simply
            // don't resolve via the OS (SOCKS DOMAIN resolution still
            // works), surfaced below as `os_steer_active=false`.
            if dns_bound {
                dns_os_configure_sent = true;
                os_dns_split_gen = os_dns_split_gen.wrapping_add(1);
                let _ = os_dns_tx.send(OsDnsOp::ConfigureSplit {
                    generation: os_dns_split_gen,
                    self_v4,
                    magic_domain: magic_domain.clone(),
                    link: tun.os_name(),
                    unsteer_exit_magic: None,
                });
            } else {
                tracing::warn!(
                    %magic_domain,
                    "overlay dns: resolver did not bind :53 — NOT steering the OS \
                     (would blackhole the magic domain); names resolve via SOCKS only"
                );
            }
            // FR-72 P6. Constructed even when the switch is off, because the
            // constructor is also the BOOT RECONCILER: a block left by a
            // previous process must be cleared whether or not we will write one.
            dns_ladder = Some(dns_hosts::Ladder::new(
                magic_domain.clone(),
                crate::env::node_env("MAGICDNS_HOSTS").as_deref() == Some("1"),
            ));
            Some(names)
        } else {
            None
        };
        // S2 — record the DNS bring-up outcome for the LocalAPI view
        // (`mh status` / the desktop's DNS section). `answer_aaaa`
        // recomputes the same expression the resolver was configured with.
        self.dns_status = dns_magic.clone().map(|magic_domain| DnsStatus {
            self_name: network.self_name.clone(),
            self_name_revision: network.self_name_revision.clone(),
            magic_domain,
            resolver_bound: dns_bound,
            os_steer_active: false,
            upstream: dns_upstream.to_string(),
            answer_aaaa: crate::env::node_env("DNS_AAAA").as_deref() != Some("0"),
            os_steer_bypassed: None,
        });

        // Independent of TURN coordination and the installed P2P/DERP carrier.
        let mut path_trials = path_trial::Engine::new();
        // Hard-NAT punching (default OFF); driven on the path-trial tick.
        let mut birthday = birthday::Engine::default();
        // Path quality: measure both paths of a suspect pair, report them,
        // and honor the server's prefer-relay verdict (`prefer_relay`).
        let mut prefer = prefer_relay::PreferRelay::new();
        prefer.server_wants = network.path_quality_v1;
        let mut prefer_tick = tokio::time::interval(super::path_quality::PROBE_EVERY);
        prefer_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let _path_trial_view_guard = path_trial::ObservationViewGuard::new(
            self.peer_view.clone(),
            path_trials.observation_runtime_id(),
        );
        let mut path_trial_tick = tokio::time::interval(Duration::from_millis(500));
        path_trial_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut path_trial_measure_tick = tokio::time::interval(Duration::from_millis(75));
        path_trial_measure_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut org_discovery = super::orgrelay::discovery::Discovery::default();
        let mut org_discovery_tick = tokio::time::interval(Duration::from_secs(11));
        org_discovery_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut fallback = tokio::time::interval(FALLBACK_TICK);
        let mut business_scout = tokio::time::interval(BUSINESS_SCOUT_TICK);
        business_scout.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut business_samples = HashMap::new();
        let business_watch_on = business_watch_window().is_some();
        let mut business_watch = tokio::time::interval(BUSINESS_WATCH_TICK);
        business_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut business_watch_samples: HashMap<ObjectId, BusinessWatchSample> = HashMap::new();
        let business_tx_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let business_tx_wake = Arc::new(tokio::sync::Notify::new());
        let mut business_watch_armed = false;
        let mut standby_peers: HashMap<[u8; 32], Option<Instant>> = HashMap::new();
        let mut standby_watch = tokio::time::interval(STANDBY_WATCH_TICK);
        standby_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // F6 — the early-standby lane rides the F5 watch's 250 ms tick while
        // idle and its own 50 ms one while a carrier is inside its window.
        let early_standby_on = early_standby_enabled() && super::direct::standby_copies_enabled();
        let mut early_standby_fast = false;
        let mut early_standby_tick = tokio::time::interval(EARLY_STANDBY_TICK);
        early_standby_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let probe_watch_on =
            super::direct::fast_probe_promote_enabled() && super::direct::probe_watch_enabled();
        let mut probe_watch = tokio::time::interval(PROBE_WATCH_TICK);
        probe_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Item 6 — liveness of the bound ORG legs; armed only while one exists.
        let mut org_liveness =
            tokio::time::interval(crate::overlay::relay_link::ORG_LIVENESS_IDLE_TICK);
        org_liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // netstate PR-2 — subscribe to the process-wide network monitor
        // (typed deltas replace the P4 string feed; ONE OS registration per
        // process, see `netstate`). `None` (either kill-switch off /
        // platform-unavailable) = tick-only, the pre-P4 behaviour exactly.
        // Immaterial deltas still arrive (an erased peer /32 is
        // snapshot-invisible), so the route-guard erase contract holds; the
        // MAJOR fast lane below is what turns a VPN transition from
        // flag-parking into an inline forced sweep.
        let mut net_watch = if super::netstate::route_events_enabled() {
            super::netstate::handle().map(|h| h.subscribe())
        } else {
            debug!("overlay: net-change consumer disabled (OVERLAY_ROUTE_EVENTS=0)");
            None
        };
        let mut last_route_wave: Option<Instant> = None;
        // #1282 — set by the event arm's trailing edge, consumed by the tick it
        // pulled forward, so a wave an EVENT caused is not read as the blind
        // tick's (`evidence::ROUTE_WAVES_PULLED`).
        let mut tick_pulled = false;
        // netstate PR-2 — after a MAJOR change's inline forced sweep, walk
        // install_peers on EVERY fallback tick inside this window (instead of
        // the ~30 s reupgrade cadence) so re-selection lands right behind the
        // poke verdicts' handshake deadlines (~12-30 s), not half a minute
        // later.
        let mut fast_reupgrade_until: Option<Instant> = None;
        // Net-change poke acceleration — one-shot flag set by the addr/iface
        // route-event arm, consumed by the next fallback sweep: every
        // established DIRECT carrier gets a forced revalidation poke, so a
        // captured-route casualty (corp-VPN connect) dies at its handshake
        // deadline (~seconds) instead of waiting out `POKE_SILENCE_AFTER` +
        // the passive rx-stale race (~90 s observed, winhost-a 2026-08-15).
        let mut netchange_poke_due = false;
        // rc.146 — re-assert per-peer /32 routes so a full-tunnel VPN can't
        // keep its competing capture routes installed. First tick fires
        // immediately; skip it (routes are freshly installed by
        // `install_peers` below). P4 demotion: with a live subscription the
        // tick is a 30 s belt-and-braces heartbeat (events + their
        // trailing-edge pull do the real catching); without one — or if the
        // watch dies mid-session (the event arm's `None` leg) — it is the
        // 2 s war cadence.
        let route_cadence = route_guard_cadence(
            net_watch.is_some(),
            crate::env::node_env("OVERLAY_ROUTE_TICK_SECS"),
        );
        let mut route_guard = tokio::time::interval(route_cadence);
        route_guard.tick().await;
        info!(
            events = net_watch.is_some(),
            tick_secs = route_cadence.as_secs(),
            "overlay: route guard armed"
        );
        // Phase D — LAZY `/derp`: open the WS (via the agent-provided factory)
        // Historically ONLY for a relay-mode node that is itself UDP-blocked —
        // its srflx gather found nothing (`srflx_advertised.is_empty()`), the
        // exact condition under which the DERP strategy arm can pick it. The
        // factory is `FnOnce`, so `take()` it; a reconnect re-runs `run` and
        // re-decides from the fresh gather.
        //
        // Phase A1 (overlay v3) — with `overlay_derp_floor` on, the mux opens
        // UNCONDITIONALLY in relay mode: the floor contract is "every
        // floor-capable node is registered on `/derp` at all times", so a pair
        // can be floored at birth without predicting the peer's mux state
        // (the rc.393 deadlock class). One idle WSS per org; the server's
        // 30 s keepalive (#509) carries it.
        //
        // P7 — the factory is RETAINED (moved into a local, not consumed at
        // startup unless needed): a UDP-capable node can now be force-pinned
        // onto DERP mid-run by the server's `OverlayForceDerp` push, and the
        // handler invokes the factory at-most-once THEN — see the ForceDerp
        // arm.
        let mut derp_factory = self.derp_mux_factory.take();
        // FR-124 — this node's zone keeps it off the centre's relay (a strict
        // zone whose countries do not hold the centre): no `/derp` socket at
        // all, not even the floor. Its rows carry no DERP tier, and the relay
        // would refuse the registration anyway; a flip of the flag rebuilds
        // the runtime (the re-join check below).
        if network.central_relay_denied && derp_factory.take().is_some() {
            info!(
                "overlay: this device's zone keeps it on relays inside the zone — not opening /derp"
            );
        }
        // Multi-region DERP — reusable per-URL opener for regional relays.
        let regional_derp_factory = self.regional_derp_factory.take();
        let derp_mux = if !seeded_from_cache
            && matches!(self.mode, CarrierMode::Relay)
            && (srflx_advertised.is_empty() || super::direct::derp_floor_enabled())
        {
            derp_factory.take().map(|f| f())
        } else {
            None
        };
        let mut relay = match self.mode {
            // Pass our LAN endpoints so the relay-endpoint trickle re-includes
            // them (the server replaces, so they'd otherwise be clobbered —
            // rc.135). Empty when the direct path is off.
            CarrierMode::Relay => {
                let mut r = RelayCoordinator::new(
                    self.outbound.clone(),
                    self.keypair.public.to_bytes(),
                    // Phase D — we can be the raw-UDP single-relay DIALER only if our
                    // own srflx gather succeeded (proof raw UDP to coturn works). A
                    // UDP-blocked host gathered none ⇒ it can only be the ANCHOR
                    // (TURNS/TCP allocation). The peer's equivalent is read off the
                    // netmap's `srflx_endpoints`, so the role choice is symmetric.
                    !srflx_advertised.is_empty(),
                    direct_ctx
                        .as_ref()
                        .map(|c| c.endpoints.clone())
                        .unwrap_or_default(),
                    derp_mux,
                );
                // W6 phase-2 — the full coturn worker IP set (uncapped
                // A-record resolve of the STUN hosts): the single-relay
                // dialer positively identifies the anchor's relayed address
                // with it; a NAT-less anchor's host addresses are public too,
                // and dialing one was the rx=0 QUIC rendezvous bug. One
                // resolve at startup; empty (DNS failure) = legacy pick.
                // FR-139: skip WAN DNS resolve during offline cache seed;
                // populated when the first live `Netmap` arrives.
                if !seeded_from_cache {
                    r.set_coturn_ips(direct::resolve_stun_worker_ips(&network.stun_urls).await);
                }
                r.set_org_only_backbone_preferred(
                    self.org_primary
                        && super::direct::org_relay_enabled()
                        && server_org_discovery
                        && server_org_fallback,
                );
                Some(r)
            }
            CarrierMode::Direct(_) => None,
        };
        // #27 — the demote-follow signal. ONE channel for every mux the
        // coordinator holds now or acquires later (central + regional); it
        // installs the sender as each arrives.
        let (mux_ev_tx, mut mux_ev_rx) = mpsc::channel::<crate::transport::derp::MuxEvent>(
            crate::transport::derp::DerpMux::EVENT_SINK_DEPTH,
        );
        if let Some(r) = relay.as_mut() {
            r.set_event_sink(mux_ev_tx);
        }
        // #27 — per-peer floor on how often a demote-follow may fire. The
        // signal is level-triggered (a demoted peer keeps relaying until we
        // converge), so without this a peer whose DERP build keeps failing
        // would re-follow on every inbound frame.
        let mut derp_follow_cooldown: HashMap<ObjectId, Instant> = HashMap::new();
        // C4 stage 1 — the warm-allocation manager's loop-side state
        // (measurement-only; see `warm_relay` module + docs/overlay-warm-relay.md).
        let warm_enabled =
            super::direct::warm_relay_enabled() && matches!(self.mode, CarrierMode::Relay);
        let mut warm = super::warm_relay::WarmRelay::default();
        let (warm_tx, mut warm_rx) = mpsc::channel::<super::warm_relay::WarmMsg>(4);
        let mut warm_tick = tokio::time::interval(std::time::Duration::from_secs(30));
        warm_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        if warm_enabled {
            info!("overlay warm relay: enabled — will establish once srflx proves UDP egress");
        }
        // Phase B (netcheck) — the measurement cadence. Rides the warm-grant
        // creds flow (`OverlayWarmRelayRequest` → `WarmRelayGrant`) with NO
        // new wire message: when a measurement is due, the tick requests
        // creds with `netcheck_pending` set, and the grant arm spawns the
        // dedicated probe allocation alongside (never instead of) the warm
        // machinery. A netstate Major invalidates the vector and pulls the
        // next measurement close.
        const NETCHECK_PENDING_DEADLINE: Duration = Duration::from_secs(30);
        let netcheck_enabled =
            super::direct::netcheck_enabled() && matches!(self.mode, CarrierMode::Relay);
        let mut netcheck_next = Instant::now() + super::netcheck::NETCHECK_STARTUP_DELAY;
        let mut netcheck_pending_since: Option<Instant> = None;
        // The measurement clock — deliberately NOT the warm tick (see the
        // netcheck select arm): 15 s granularity against the minutes-scale
        // `netcheck_next` schedule.
        let mut netcheck_tick = tokio::time::interval(std::time::Duration::from_secs(15));
        netcheck_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // rc.211 — off-loop relay carrier builds (see `RelayBuildQueue`).
        // Created before the FIRST install so the startup batch can spawn too.
        let (built_tx, mut built_rx) = mpsc::channel::<BuiltRelay>(16);
        let mut relay_bq = RelayBuildQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx: built_tx,
        };
        // rc.218 — off-loop relay ALLOCATES (see `RelayAllocQueue`).
        // FR-19 P4b — off-loop org-relay binds, the same shape as the TURN
        // allocate queue right below.
        let (org_tx, mut org_rx) = mpsc::channel::<OrgBindDone>(16);
        // MeshHarbor #5 — our RTT to every relay the netmap offers, measured
        // off-loop and reported below so the center's first mint for a pair
        // already ranks relays by latency.
        // #5 step B — the device's own backbone opt-in decides which offered
        // lines it may measure, and on which interface.
        let mut backbone_policy = super::orgrelay::backbone::configured_local_policy();
        let mut backbone_ep_rx = runtime_backbone_probe_endpoints_tx().subscribe();
        let mut last_backbone_endpoints = backbone_ep_rx.borrow_and_update().clone();
        if !last_backbone_endpoints.is_empty() {
            network.backbone_probe_targets = merge_refreshed_backbone_probe_targets(
                &network.backbone_probe_targets,
                &network.relay_probe_targets,
                &current_peers,
                &last_backbone_endpoints,
                backbone_policy.as_ref(),
            );
        }
        let (probe_targets_tx, probe_targets_rx) =
            watch::channel(super::orgrelay::prober::targets_from_wire(
                &network.relay_probe_targets,
                &network.backbone_probe_targets,
                backbone_policy.as_ref(),
            ));
        let (probe_res_tx, mut probe_res_rx) =
            mpsc::channel::<Vec<super::orgrelay::prober::Outcome>>(4);
        let mut probe_updates = RelayProbeUpdates::default();
        let mut last_probe_info_log: Option<(Instant, Vec<(ObjectId, SocketAddr, bool)>)> = None;
        let mut probe_info_suppressed: u64 = 0;
        probe_updates.reset_full(
            &probe_targets_tx.borrow(),
            &first_peers,
            network.auth_revision,
        );
        let (_relay_prober, reactive_probes) =
            super::orgrelay::prober::spawn_reactive(probe_targets_rx, probe_res_tx);
        let initial_net_key = if seeded_from_cache {
            String::new()
        } else {
            compute_runtime_network_key(direct_ctx.as_ref(), &base_endpoints, &srflx_advertised)
        };
        let mut demotion_book = super::orgrelay::demotion::RelayDemotionBook::load_or_new(
            self.relay_demotion_path.clone(),
            initial_net_key,
        );
        let (burst_reprobe_tx, mut burst_reprobe_rx) = mpsc::channel::<BurstReprobeDone>(32);
        let mut burst_in_flight: HashSet<ObjectId> = HashSet::new();
        // FR-125 P4 — backbone legs this daemon bridges that just failed.
        let mut link_failures = super::orgrelay::backbone::link_failures();
        let mut org_q = OrgBindQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx: org_tx,
        };
        let (alloc_tx, mut alloc_rx) = mpsc::channel::<AllocDone>(16);
        let mut alloc_q = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx: alloc_tx,
        };
        // P0 (FR-140 / pre-existing): load peer ingress ACLs & disco_authorized
        // BEFORE installing peers so BOTH cold CachedNetmap boots and initial
        // live netmaps enforce overlay ACLs from packet 1.
        wg.sync_peer_ingress(&current_peers);
        self.note_prefer_relay_rows(&prefer, &first_peers);
        self.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &first_peers,
            direct_ctx.as_ref(),
            &mut upgrade_probes,
            &mut relay_bq,
            "initial",
        )
        .await;
        if !seeded_from_cache {
            self.emit_netmap_snapshot(
                &self_ip,
                &network,
                &current_peers,
                applied_auth_revision,
                true,
                false,
                &learned_cache_endpoints,
            );
            if applied_auth_revision > 0 {
                let _ = self
                    .outbound
                    .send(ClientMsg::OverlayNetmapAck {
                        epoch: applied_netmap_epoch,
                        auth_revision: applied_auth_revision,
                    })
                    .await;
            }
        }
        // P5 exit-node — default-route capture state, reconciled after every
        // carrier change. Inert unless this node has `exit_node` configured.
        // P5 S4b — DNS-steering context for this run (immutable): whether MagicDNS
        // is on (→ steer "." at the LOCAL resolver `self_v4`, which forwards to the
        // network upstream via the exit; else steer "." at the public upstream
        // DIRECTLY), the catch-all target, and whether the local resolver bound.
        let dns_target = if dns_magic.is_some() {
            self_v4
        } else {
            match dns_upstream.ip() {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => Ipv4Addr::new(1, 1, 1, 1),
            }
        };
        let mut exit_state = ExitRoutingState {
            dns_magic_domain: dns_magic.clone(),
            dns_target: Some(dns_target),
            dns_bound,
            os_dns_tx: Some(os_dns_tx.clone()),
            socks5_port: self.netstack_socks,
            awaiting_first_live_netmap: seeded_from_cache,
            ..Default::default()
        };
        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state)
            .await;

        // Unification P1 — first LocalAPI view, so `mh status` right after
        // join isn't empty until the first sweep (carries the exit-node status).
        self.publish_view(
            &self_ip,
            &by_node,
            &current_peers,
            &upgrade_probes,
            exit_node_status(self.exit_node.as_deref(), &exit_state),
            &wg,
            &path_trials,
            server_path_trial_v1,
        );

        let mut service_revision: u64 = 0;
        let mut current_services: Vec<NetmapService> = Vec::new();
        let mut service_router = super::router::Router::new();
        let mut installed_service_vips: HashSet<Ipv4Addr> = HashSet::new();
        if let Some((rev, svcs)) = pending_service_map.take() {
            self.apply_service_map_update(
                rev,
                svcs,
                &mut service_revision,
                &mut current_services,
                &mut service_router,
                &mut installed_service_vips,
                self_v4,
                network.self_node_id,
                dns_magic.as_deref(),
                &dns_services,
                &mut wg,
                &tun,
                &by_node,
                &current_peers,
                &upgrade_probes,
                exit_node_status(self.exit_node.as_deref(), &exit_state),
                &path_trials,
                server_path_trial_v1,
                #[cfg(feature = "overlay-netstack")]
                &svc_split,
                #[cfg(feature = "overlay-netstack")]
                &service_rules_watch_tx,
            )
            .await;
        }

        // Phase C (D8) — re-upgrade tick counter (see `REUPGRADE_EVERY_N_TICKS`).
        let mut reupgrade_ticks: u32 = 0;
        let mut last_fallback_view_sig: Option<u64> = Some(fallback_view_fingerprint(
            &by_node,
            &current_peers,
            &upgrade_probes,
            &exit_state,
            &wg,
            &self.disco_paths,
            &self.dns_status,
            &self.srflx_status,
            &self.warm_relay_status,
            &self.service_views,
        ));

        // rc.206 — serializes the DETACHED route-guard re-assert (see the
        // `route_guard.tick()` arm): an owned `try_lock` drops any tick whose
        // predecessor batch is still running, so a slow Windows `netsh` sweep
        // never stacks concurrent delete-then-add mutations on the same prefix.
        let route_reassert_lock = Arc::new(tokio::sync::Mutex::new(()));

        // P8 — resume-from-suspend detector state (see `resumed_from_suspend`):
        // one (monotonic, wall) sample per sweep tick.
        let mut resume_probe = (Instant::now(), SystemTime::now());

        // rc.213 — dedicated outbound TUN reader (the Windows 1–2 s batching
        // fix). `tokio::select!` DROPS every losing arm's future each
        // iteration; a dropped `tun.read_packet()` future on Windows leaves its
        // blocking-pool thread parked in `WaitForMultipleObjects(INFINITE)` on
        // wintun's read event as a ZOMBIE waiter. The event releases ONE waiter
        // per edge, so an accumulated zombie usually swallows it and the live
        // read future starves — outbound packets then only left the ring when a
        // periodic arm (route guard 2 s / fallback 5 s) woke the loop and a
        // FRESH read future's `try_receive` drained the backlog. Field-proven
        // on devbox: buildhost-side tcpdump showed every overlay packet arriving in
        // bursts on exactly the union of those two timer grids (sub-ms aligned;
        // RTT sequence {2,2,1,1,2,2} s ⇒ the measured ~1.65 s averages) while
        // the raw wire RTT was 43 ms — and the rc.211 handler watchdog stayed
        // silent throughout, because the delay was future-PENDING time, which
        // no handler timer sees. A PERSISTENT reader task is never cancelled,
        // so exactly one event waiter exists and every edge lands on it; the
        // loop consumes via an mpsc arm, whose `recv()` is cancel-safe by
        // contract. Linux never suffered (level-triggered epoll on the tun fd,
        // no blocking-pool waiters) and shares the structure harmlessly.
        let (tun_pkt_tx, tun_pkt_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE_PKTS);
        let reader_tun = tun.clone();
        let tun_reader = tokio::spawn(async move {
            // One device read can carry many packets: every segment of a TSO
            // super-packet on a Linux offload device (`tun_offload`).
            let mut pkts: Vec<Vec<u8>> = Vec::new();
            loop {
                match reader_tun.read_packets(&mut pkts).await {
                    Ok(()) => {
                        // Reader-side twin of `warn_if_slow`: a slow send here
                        // means the channel is FULL — since P1 the consumer is
                        // the dedicated outbound PUMP, so a full queue indicts
                        // the send path itself (a wedged carrier send), not
                        // the control loop. Complements the pump's per-packet
                        // timer, which can't see future-PENDING time.
                        let t0 = Instant::now();
                        for pkt in pkts.drain(..) {
                            if tun_pkt_tx.send(pkt).await.is_err() {
                                return; // outbound pump gone
                            }
                        }
                        let ms = t0.elapsed().as_millis();
                        if ms > LOOP_STALL_WARN_MS {
                            warn!(
                                ms,
                                "overlay: outbound pump backpressured the TUN reader (send queue full — carrier send path wedged?)"
                            );
                        }
                    }
                    Err(e) => {
                        debug!(%e, "overlay: TUN read ended; reader exiting");
                        break;
                    }
                }
            }
        });

        // P1 (S6) — the dedicated OUTBOUND PUMP: TUN packets → encapsulate →
        // carrier, in its own task via the shared [`WgSender`], so NO control
        // work on the select! loop can ever delay an outbound packet again
        // (the structural close of the rc.206→rc.218 inline-await arc; the
        // loop below is pure control plane). Pump death is FATAL, never
        // respawned: it only exits when the TUN reader died (`recv()` →
        // `None` — the same condition the pre-P1 loop arm broke on) or on a
        // panic in the send path (respawning would just re-panic on the next
        // packet); either way the loop breaks and the agent's WS lifecycle
        // rebuilds the whole runtime.
        let sender = wg.sender();
        let pump_tx_seen = Arc::clone(&business_tx_seen);
        let pump_tx_wake = Arc::clone(&business_tx_wake);
        let mut outbound_pump = tokio::spawn(async move {
            let mut rx = tun_pkt_rx;
            let mut burst: Vec<Vec<u8>> = Vec::with_capacity(OUTBOUND_BURST_PKTS);
            while let Some(pkt) = rx.recv().await {
                // Take what is ALREADY queued, never waiting for more: a lone
                // packet leaves exactly as before, while a burst shares one
                // routing pass, one Tunn lock per peer and (Linux, direct)
                // GSO sends — FR-110's batched-I/O lever.
                burst.push(pkt);
                while burst.len() < OUTBOUND_BURST_PKTS
                    && let Ok(p) = rx.try_recv()
                {
                    burst.push(p);
                }
                if !pump_tx_seen.swap(true, std::sync::atomic::Ordering::Release) {
                    pump_tx_wake.notify_one();
                }
                let t0 = Instant::now();
                let _ = sender.send_ip_batch(&burst).await;
                // >250 ms here is now PURE send-path latency (a wedged
                // carrier send), un-polluted by loop scheduling.
                warn_if_slow("pump:send_ip_batch", t0);
                burst.clear();
            }
            debug!("overlay: TUN reader ended; outbound pump exiting");
        });

        // Phase 2 — steady state. Control plane ONLY (P1): the data plane
        // runs reader → pump → carriers / demux → inbound writer, entirely
        // off-loop.
        loop {
            tokio::select! {
                os_dns_evt = os_dns_evt_rx.recv(), if !os_dns_evt_closed => {
                    match os_dns_evt {
                        Some(OsDnsEvent::SplitConfigured { generation, active, bypassed }) => {
                            if generation == os_dns_split_gen
                                && let Some(status) = &mut self.dns_status
                            {
                                status.os_steer_active = active;
                                status.os_steer_bypassed = bypassed;
                                self.publish_view(
                                    &self_ip,
                                    &by_node,
                                    &current_peers,
                                    &upgrade_probes,
                                    exit_node_status(self.exit_node.as_deref(), &exit_state),
                                    &wg,
                                    &path_trials,
                                    server_path_trial_v1,
                                );
                            }
                        }
                        Some(OsDnsEvent::ExitSteered { generation, steered }) => {
                            if generation == exit_state.dns_steer_gen {
                                exit_state.dns_steer_pending = false;
                                exit_state.dns_steered = steered
                                    && exit_state.split_default_installed
                                    && (exit_state.dns_magic_domain.is_none() || exit_state.dns_bound);
                                if exit_state.dns_steered {
                                    info!(
                                        exit = self.exit_node.as_deref().unwrap_or(""),
                                        "overlay exit-node: DNS now steers all queries through the exit (no DNS leak)"
                                    );
                                } else if !steered {
                                    debug!(
                                        exit = self.exit_node.as_deref().unwrap_or(""),
                                        "overlay exit-node: DNS steer command failed (resolvectl/NRPT unavailable?) — DNS NOT steered"
                                    );
                                }
                                self.publish_view(
                                    &self_ip,
                                    &by_node,
                                    &current_peers,
                                    &upgrade_probes,
                                    exit_node_status(self.exit_node.as_deref(), &exit_state),
                                    &wg,
                                    &path_trials,
                                    server_path_trial_v1,
                                );
                            }
                        }
                        None => {
                            os_dns_evt_closed = true;
                        }
                    }
                }
                changed = relay_listener_changed(&mut listener_changes) => {
                    if changed {
                        post_join_retry = None;
                        backbone_policy = super::orgrelay::backbone::configured_local_policy();
                        last_backbone_endpoints = backbone_ep_rx.borrow_and_update().clone();
                        network.backbone_probe_targets = merge_refreshed_backbone_probe_targets(
                            &network.backbone_probe_targets,
                            &network.relay_probe_targets,
                            &current_peers,
                            &last_backbone_endpoints,
                            backbone_policy.as_ref(),
                        );
                        probe_targets_tx.send_replace(super::orgrelay::prober::targets_from_wire(
                            &network.relay_probe_targets,
                            &network.backbone_probe_targets,
                            backbone_policy.as_ref(),
                        ));
                        // Reannounce through the SAME authenticated socket.
                        // No Reattach: keep WG/direct paths and discovery state.
                        if self.outbound.send(self.make_join(advertised.clone())).await.is_err() {
                            warn!("overlay: listener readiness rejoin send failed; normal reattach will retry");
                        } else {
                            // Server-side rejoin rehydrates the row and clears
                            // srflx; immediately re-advertise current valid srflx
                            // so peers never see a transient blank-srflx oscillation.
                            if srflx_keepalive.is_some() {
                                srflx_reattach_tx.send_modify(|n| *n += 1);
                            } else if !srflx_advertised.is_empty() {
                                let _ = self
                                    .outbound
                                    .send(ClientMsg::OverlaySrflx {
                                        candidates: srflx_advertised.clone(),
                                        nat: srflx_my_nat.clone(),
                                        udp_dialer_ok: Some(super::dialer::advertised_dialer_ok()),
                                    })
                                    .await;
                            }
                        }
                    }
                }
                changed = kwg_advert_changed(&mut kwg_changes) => {
                    if changed {
                        post_join_retry = None;
                        if self.outbound.send(self.make_join(advertised.clone())).await.is_err() {
                            warn!("overlay: kwg fast-lane readiness rejoin send failed; normal reattach will retry");
                        } else {
                            if srflx_keepalive.is_some() {
                                srflx_reattach_tx.send_modify(|n| *n += 1);
                            } else if !srflx_advertised.is_empty() {
                                let _ = self
                                    .outbound
                                    .send(ClientMsg::OverlaySrflx {
                                        candidates: srflx_advertised.clone(),
                                        nat: srflx_my_nat.clone(),
                                        udp_dialer_ok: Some(super::dialer::advertised_dialer_ok()),
                                    })
                                    .await;
                            }
                            if let Some(r) = relay.as_mut() {
                                let _ = r.forget_ungranted_pending();
                                let _ = self
                                    .outbound
                                    .send(ClientMsg::OverlayEndpoints {
                                        candidates: r.all_endpoints(),
                                    })
                                    .await;
                            }
                        }
                    }
                }
                Ok(()) = backbone_ep_rx.changed() => {
                    // Refresh `backbone_probe_targets` immediately when `PeerRelayServe`
                    // advertises updated/replacement backbone endpoints without triggering
                    // a full `OverlayJoin`.
                    last_backbone_endpoints = backbone_ep_rx.borrow_and_update().clone();
                    backbone_policy = super::orgrelay::backbone::configured_local_policy();
                    network.backbone_probe_targets = merge_refreshed_backbone_probe_targets(
                        &network.backbone_probe_targets,
                        &network.relay_probe_targets,
                        &current_peers,
                        &last_backbone_endpoints,
                        backbone_policy.as_ref(),
                    );
                    probe_targets_tx.send_replace(super::orgrelay::prober::targets_from_wire(
                        &network.relay_probe_targets,
                        &network.backbone_probe_targets,
                        backbone_policy.as_ref(),
                    ));
                }
                () = async {
                    match post_join_retry.as_mut() {
                        Some(sleep) => sleep.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    post_join_retry = None;
                    if self
                        .outbound
                        .send(self.make_join(advertised.clone()))
                        .await
                        .is_err()
                    {
                        warn!("overlay: retryable join re-send failed; awaiting next session");
                    } else {
                        info!(
                            attempt = post_join_retry_attempt,
                            "overlay: rc:overlay.join re-sent after retryable refusal"
                        );
                        if srflx_keepalive.is_some() {
                            srflx_reattach_tx.send_modify(|n| *n += 1);
                        } else if !srflx_advertised.is_empty() {
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlaySrflx {
                                    candidates: srflx_advertised.clone(),
                                    nat: srflx_my_nat.clone(),
                                    udp_dialer_ok: Some(super::dialer::advertised_dialer_ok()),
                                })
                                .await;
                        }
                        if let Some(r) = relay.as_mut() {
                            let _ = r.forget_ungranted_pending();
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlayEndpoints {
                                    candidates: r.all_endpoints(),
                                })
                                .await;
                        }
                    }
                }
                // P1 (S6) — the pump ending is the session-fatal signal the
                // TUN-reader `None` used to be.
                _ = &mut outbound_pump => {
                    debug!("overlay: outbound pump ended; runtime exiting");
                    break;
                },
                // Item 6 — liveness of the bound ORG legs. The coordinator asks
                // each carrier's relay whether it still answers and convicts
                // the ones that do not; a death is then handled exactly like a
                // server revoke of its session: reported, the candidate
                // cancelled, and the sweep pulled forward so the pair sends on
                // the DERP floor at once. Where it goes next is the server's
                // verdict on the report and the ordinary paced ORG request.
                _ = org_liveness.tick(), if relay.as_ref().is_some_and(|r| r.has_bound_org_carrier()) => {
                    if let Some(r) = relay.as_mut() {
                        let (dead, watching) = r.scan_org_liveness(Instant::now());
                        for death in &dead {
                            if death.report {
                                r.report_org_relay_dead(death).await;
                            }
                            org_q.invalidate(&death.peer);
                            cancel_org_upgrade_candidate(&death.peer, &mut wg, &mut by_node);
                        }
                        if !dead.is_empty() {
                            org_discovery.invalidate(); // as on a revoke: no stale hint survives
                            fallback.reset_immediately();
                        }
                        org_liveness.reset_after(if watching {
                            crate::overlay::relay_link::ORG_LIVENESS_HOT_TICK
                        } else {
                            crate::overlay::relay_link::ORG_LIVENESS_IDLE_TICK
                        });
                    }
                },
                // Wake the gated 250 ms business watcher on the first outbound
                // business packet when peers or standby entries exist.
                _ = business_tx_wake.notified(), if (business_watch_on || early_standby_on)
                    && !business_watch_armed
                    && (!by_node.is_empty() || !standby_peers.is_empty()) =>
                {
                    business_tx_seen.store(false, std::sync::atomic::Ordering::Relaxed);
                    if business_watch_on {
                        seed_business_watch_samples(
                            &wg,
                            &by_node,
                            &mut business_watch_samples,
                            Instant::now(),
                        );
                    }
                    business_watch_armed = true;
                    business_watch.reset();
                },
                // F5 — the business watch: lock-free counter reads every
                // 250 ms while armed by business TX or active pokes/standby;
                // disarms completely at idle (0 wakeups/s).
                _ = business_watch.tick(), if (business_watch_on || early_standby_on)
                    && (!by_node.is_empty() || !standby_peers.is_empty())
                    && (business_watch_armed
                        || early_standby_fast
                        || by_node.values().any(|e| e.poke.is_some() || e.early_standby)) =>
                {
                    if business_watch_on {
                        seed_business_watch_samples(
                            &wg,
                            &by_node,
                            &mut business_watch_samples,
                            Instant::now(),
                        );
                    }
                    if business_watch_on
                        && self.watch_business_traffic(&mut wg, &mut by_node, &mut business_watch_samples)
                        && business_poke_fast()
                        && let Some(wait) = business_poke_recheck(&by_node, Instant::now())
                    {
                        fallback.reset_after(wait);
                    }
                    if early_standby_on && !standby_peers.is_empty() {
                        early_standby_fast = self.early_standby_pass(&wg, &mut by_node, &relay);
                    }
                    let has_active_window = business_watch_samples
                        .values()
                        .any(|s| s.unanswered_since.is_some())
                        || by_node.values().any(|e| e.poke.is_some() || e.early_standby)
                        || early_standby_fast;
                    if !business_tx_seen.swap(false, std::sync::atomic::Ordering::AcqRel)
                        && !has_active_window
                    {
                        business_watch_armed = false;
                    }
                },
                // F6 — the early standby, while some direct carrier's business
                // traffic is unanswered but not yet for EARLY_STANDBY_AFTER:
                // lock-free reads every 50 ms, then idle again. It starts
                // copies; it never arms a proof or judges a carrier.
                _ = early_standby_tick.tick(), if early_standby_fast => {
                    early_standby_fast = self.early_standby_pass(&wg, &mut by_node, &relay);
                },
                // Only lock-free traffic reads and a bounded fresh proof:
                // carrier verdicts, retries and the heavier work stay on the
                // original fallback cadence.
                _ = standby_watch.tick(), if !standby_peers.is_empty()
                    && by_node.values().any(|e| e.poke.is_some() || e.early_standby) =>
                {
                    if super::direct::standby_copies_enabled()
                        && let Some(mux) = relay.as_ref().and_then(|r| r.derp_mux_handle())
                    {
                        self.arm_standby_tees(&wg, &by_node, &mux);
                    }
                }
                // F4 — promote a latched probe within one watch tick instead of
                // on the next 1 s scout tick (see `PROBE_WATCH_TICK`). A lock-free
                // latch read per probe; the promote is the scout arm's own.
                _ = probe_watch.tick(), if probe_watch_on && !upgrade_probes.is_empty() => {
                    let latched = upgrade_probes
                        .values()
                        .any(|p| wg.probe_handshake_done(&p.pubkey) == Some(true));
                    if latched {
                        birthday.reconcile(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                        self.sweep_upgrade_probes(
                            &mut wg, &mut by_node, &mut relay, &tun,
                            &mut upgrade_probes, &mut relay_bq,
                        ).await;
                        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                    }
                }
                // Path quality: the probes that are due, the windows that
                // closed, and the server's prefer-relay verdict. Off with
                // `OVERLAY_PREFER_RELAY=0`: the arm then never runs.
                _ = prefer_tick.tick(), if prefer.on() => {
                    let t_arm = Instant::now();
                    if let Some(rx) = disco_rx.as_mut() {
                        while let Ok(p) = rx.try_recv() {
                            path_trials.active_pong(&p);
                            birthday.on_pong(&p);
                            disco.on_pong(&p);
                            prefer.on_pong(&p, &by_node);
                        }
                    }
                    let out = self.prefer_relay_tick(
                        &mut prefer, &mut wg, &mut by_node, &mut relay, &tun, &current_peers,
                        direct_ctx.as_ref(), &mut relay_bq, &mut upgrade_probes,
                    ).await;
                    if out.walk {
                        fast_reupgrade_until = Some(Instant::now() + PATH_REVIVED_WALK);
                    }
                    if out.changed {
                        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                    }
                    warn_if_slow("arm:prefer_relay", t_arm);
                },
                _ = business_scout.tick() => {
                    let multipath_promoted = self.sweep_multipath(&mut wg, &mut by_node, &mut relay).await;
                    let hs_changed = self.scout_business_traffic(&mut wg, &mut by_node, &mut business_samples);
                    // F1 — a proof armed here is convicted at its own deadline, not
                    // at whichever fallback tick comes next: only the fallback arm
                    // re-armed the recheck, so the verdict landed up to 5 s late
                    // (F0: the stall sat at 5.0 s, phase-locked to the tick).
                    if business_poke_fast()
                        && let Some(wait) = business_poke_recheck(&by_node, Instant::now())
                    {
                        fallback.reset_after(wait);
                    }
                    reconcile_org_recovery(&mut wg, &mut by_node, &mut relay, &mut org_q, &mut alloc_q, &mut relay_bq);
                    let followed = self.sweep_authenticated_derp_follow(&mut wg, &mut by_node, &mut relay, &current_peers);
                    let promoted = self.sweep_org_upgrades(&mut wg, &mut by_node, &mut relay, &current_peers);
                    // A latched make-before-break probe is promoted here, on the
                    // 1 s tick, rather than up to 5 s later on the fallback sweep;
                    // the exit-route reconcile below covers its new carrier.
                    let latched = super::direct::fast_probe_promote_enabled()
                        && upgrade_probes
                            .values()
                            .any(|p| wg.probe_handshake_done(&p.pubkey) == Some(true));
                    if latched {
                        birthday.reconcile(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                        self.sweep_upgrade_probes(
                            &mut wg, &mut by_node, &mut relay, &tun,
                            &mut upgrade_probes, &mut relay_bq,
                        ).await;
                    }
                    if super::direct::standby_copies_enabled()
                        && let Some(mux) = relay.as_ref().and_then(|r| r.derp_mux_handle())
                    {
                        self.sweep_standby(&mut wg, &by_node, &mux, &mut standby_peers).await;
                    }
                    if followed || promoted || latched || hs_changed || multipath_promoted {
                        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                    }
                },
                // rc.211 — commit a finished OFF-LOOP relay carrier build (the
                // spawned QUIC-over-TURN rendezvous — see `RelayBuildQueue`).
                // The install half is µs. A STALE completion (peer removed /
                // went direct / superseded mid-build) is dropped; the next
                // netmap/sweep tick re-coordinates cleanly.
                built = built_rx.recv() => {
                    if let Some(built) = built {
                        let t_arm = Instant::now();
                        if should_commit_built_relay(
                            &mut relay_bq,
                            &current_peers,
                            &self.path_trial_managed,
                            built.link.node_id,
                            built.epoch,
                            built.link.relay_kind,
                        ) {
                            let BuiltRelay { mut link, quic, .. } = built;
                            if let Some(cfg) = current_peers.get(&link.node_id).and_then(peer_config_from_netmap) {
                                link.subnets = cfg.subnets;
                            }
                            self.install_built(&mut wg, &mut by_node, &tun, link, quic).await;
                            // Same tail as a synchronous relay install: a new
                            // coturn worker may need an exit exemption, and the
                            // LocalAPI view must reflect the new carrier.
                            self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                            self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                        } else {
                            debug!(peer = %built.link.node_id, "overlay: dropping stale off-loop carrier build (peer removed/superseded mid-build)");
                        }
                        warn_if_slow("arm:relay_build_commit", t_arm);
                    }
                },
                // #27 — DEMOTE-FOLLOW. A `/derp` frame arrived that no local
                // conn could route, which means that peer has demoted to DERP
                // and we are still on a carrier it has abandoned. Follow it.
                //
                // This closes the one gap that made a VPN transition a
                // multi-minute outage rather than a blip: the hole is
                // `max(both ends)`, and the end whose network did NOT change
                // has no fast lane at all — it waits out `POKE_SILENCE_AFTER`
                // (floored by the ~25 s WG keepalive) plus its tier deadline.
                // Measured 2026-08-24: 67 s, with BOTH directions dark for the
                // whole window (our replies rode the abandoned path).
                //
                // The signal is trustworthy because the relay STAMPS the source
                // pubkey from the sender's authenticated registration — it is
                // not sender-chosen (`api::ws::derp::forward_frame`) — so it
                // can only name a node registered in this network whose ACL
                // permits reaching us. The worst a misbehaving member can do is
                // hold a pair on the relay it is already entitled to use, and
                // make-before-break re-upgrades it anyway.
                Some(ev) = mux_ev_rx.recv() => {
                    let t_arm = Instant::now();
                    match ev {
                        crate::transport::derp::MuxEvent::Unrouted(pk) => {
                            let installed = self.demote_follow(
                                pk, &mut wg, &mut by_node, &mut relay, &tun,
                                &current_peers, &mut relay_bq, &mut derp_follow_cooldown,
                            ).await;
                            if installed {
                                // Same tail as any other carrier flip: the relay
                                // set may need a new exit exemption, and the
                                // LocalAPI view must show the carrier the peer
                                // is actually on.
                                self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                                self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                            }
                        }
                        // #28 — the `/derp` WS is back. EVERY DERP build
                        // attempted during the outage was withheld (a carrier
                        // born over a dead WS convicts one-way and rebuilds
                        // forever), so those peers are carrier-less RIGHT NOW
                        // and the establish walk is what re-floors them.
                        //
                        // Open a short fast-walk window and pull the fallback
                        // tick into it — the same two levers the netstate-Major
                        // lane uses, for the same reason: without the window
                        // `install_peers` only runs every 6th tick (~30 s), and
                        // without the pull-forward the window's first walk
                        // waits out the 5 s grid. Field 2026-08-24: the WS
                        // returned in 1.5 s and the floor still took 5 s more.
                        crate::transport::derp::MuxEvent::Recovered => {
                            info!(
                                "overlay derp: /derp WS recovered — walking now to rebuild the carriers withheld during the outage"
                            );
                            fast_reupgrade_until =
                                Some(Instant::now() + DERP_RECOVERY_WALK_WINDOW);
                            fallback.reset_after(DERP_RECOVERY_RECHECK);
                        }
                    }
                    warn_if_slow("arm:derp_mux_event", t_arm);
                },
                // rc.218 — commit a finished OFF-LOOP relay ALLOCATE (the
                // spawned DNS + TURN allocate — see `RelayAllocQueue`). Success
                // advertises + tries to build (µs, on-loop by design: the
                // `OverlayEndpoints` trickle reads coordinator state); failure
                // FORGETS the peer so the next netmap/sweep tick re-requests —
                // the old inline path parked a failed peer in `pending`
                // forever, with nothing to ever retry it.
                done = alloc_rx.recv() => {
                    if let Some(done) = done {
                        let t_arm = Instant::now();
                        if offline_continuity_expired || !current_peers.contains_key(&done.node_id) {
                            alloc_q.invalidate(&done.node_id);
                            if let Some(r) = relay.as_mut() {
                                r.forget(&done.node_id);
                            }
                            continue;
                        }
                        if alloc_q.take_if_current(&done.node_id, done.epoch) {
                            if let Some(r) = relay.as_mut() {
                                match done.conn {
                                    Some(conn) => {
                                        let link = r.commit_alloc(done.node_id, conn).await;
                                        if let Some(mut link) = link {
                                            if let Some(cfg) = current_peers.get(&link.node_id).and_then(peer_config_from_netmap) {
                                                link.subnets = cfg.subnets;
                                            }
                                            let t0 = Instant::now();
                                            self.install_ready(&mut wg, &mut by_node, &tun, link, &mut relay_bq).await;
                                            warn_if_slow("install_ready(spawn-or-sync)", t0);
                                            // Same tail as the old inline grant path: a
                                            // newly-installed relay carrier adds a coturn
                                            // worker to exempt, and the LocalAPI view must
                                            // reflect the new carrier.
                                            self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                                            self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                                        }
                                    }
                                    None => {
                                        warn!(peer = %done.node_id, "overlay relay: off-loop allocate failed — dropping coordination (re-requested next tick)");
                                        r.forget(&done.node_id);
                                    }
                                }
                            }
                        } else {
                            debug!(peer = %done.node_id, "overlay: dropping stale off-loop allocate (peer superseded mid-allocate)");
                        }
                        warn_if_slow("arm:relay_alloc_commit", t_arm);
                    }
                },
                // FR-125 P4 — a backbone leg this daemon bridges failed:
                // re-measure that relay now, so the center learns the link is
                // down in seconds, not at the next probe round.
                Ok(endpoint) = link_failures.recv() => {
                    if let Some((id, serial)) = probe_updates.link_failed(endpoint) {
                        info!(%endpoint, relay = %id, "overlay relay: a backbone leg failed — re-measuring that relay");
                        reactive_probes.request(id, serial);
                    }
                },
                // MeshHarbor #5 — one prober round: a report per endpoint, the
                // same row a bind writes.
                Some(round) = probe_res_rx.recv() => {
                    const RELAY_PROBE_INFO_LOG_GAP: Duration = Duration::from_secs(600);
                    let rtts: Vec<String> = round
                        .iter()
                        .map(|o| match o.rtt {
                            Some(d) => format!("{}@{}={}ms", o.relay_node_id, o.endpoint, d.as_millis()),
                            None => format!("{}@{}=unreachable", o.relay_node_id, o.endpoint),
                        })
                        .collect();
                    let mut reach_sig: Vec<(ObjectId, SocketAddr, bool)> = round
                        .iter()
                        .map(|o| (o.relay_node_id, o.endpoint, o.rtt.is_some()))
                        .collect();
                    reach_sig.sort_unstable();
                    let now_probe = Instant::now();
                    let info_due = match last_probe_info_log.as_ref() {
                        None => true,
                        Some((at, prev_sig)) => {
                            *prev_sig != reach_sig
                                || now_probe.saturating_duration_since(*at) >= RELAY_PROBE_INFO_LOG_GAP
                        }
                    };
                    if info_due {
                        let suppressed = probe_info_suppressed;
                        probe_info_suppressed = 0;
                        last_probe_info_log = Some((now_probe, reach_sig));
                        info!(?rtts, suppressed, "overlay relay: measured our RTT to the relays the netmap offers");
                    } else {
                        probe_info_suppressed = probe_info_suppressed.saturating_add(1);
                        debug!(?rtts, "overlay relay: measured our RTT to the relays the netmap offers");
                    }
                    let now_unix = super::orgrelay::demotion::now_unix_secs();
                    let due_set: HashSet<ObjectId> = demotion_book
                        .due_for_reprobe(now_unix)
                        .into_iter()
                        .collect();
                    let net_key = (!demotion_book.network_key_hash().is_empty())
                        .then(|| demotion_book.network_key_hash().to_string());
                    let via_map: HashMap<(ObjectId, SocketAddr), Option<String>> = probe_targets_tx
                        .borrow()
                        .iter()
                        .flat_map(|t| {
                            t.endpoints
                                .iter()
                                .map(move |&ep| ((t.relay_node_id, ep), t.via.clone()))
                        })
                        .collect();
                    let mut burst_batches: HashMap<ObjectId, (bool, Vec<BurstTargetSpec>)> =
                        HashMap::new();
                    for o in &round {
                        let remaining = demotion_book.remaining_secs(o.relay_node_id, now_unix);
                        let _ = self
                            .outbound
                            .send(ClientMsg::OverlayRelayProbe {
                                relay_node_id: o.relay_node_id,
                                endpoint: o.endpoint.to_string(),
                                reachable: o.rtt.is_some(),
                                rtt_ms: o.rtt_ms(),
                                jitter_ms: o.rtt.map(|_| o.jitter_ms),
                                loss_permille: Some(o.loss_permille),
                                burst_loss_permille: o.burst_loss_permille,
                                burst_samples: o.burst_samples,
                                demoted_remaining_secs: remaining,
                                network_key_hash: net_key.clone(),
                            })
                            .await;
                        let is_due = due_set.contains(&o.relay_node_id);
                        let needs_burst = o.rtt.is_some()
                            && (is_due
                                || remaining.is_some()
                                || o.loss_permille
                                    >= super::orgrelay::demotion::BURST_LOSS_FAIL_PERMILLE);
                        if needs_burst {
                            let via = via_map
                                .get(&(o.relay_node_id, o.endpoint))
                                .cloned()
                                .flatten();
                            let entry = burst_batches
                                .entry(o.relay_node_id)
                                .or_insert_with(|| (is_due, Vec::new()));
                            entry.0 |= is_due;
                            entry.1.push((
                                o.endpoint,
                                via,
                                o.rtt_ms(),
                                o.rtt.map(|_| o.jitter_ms),
                                Some(o.loss_permille),
                            ));
                        }
                    }
                    for (relay_id, (was_due, targets)) in burst_batches {
                        if burst_in_flight.len() < 16 && burst_in_flight.insert(relay_id) {
                            if was_due {
                                demotion_book.mark_reprobe_in_flight(relay_id);
                            }
                            spawn_burst_reprobe(
                                burst_reprobe_tx.clone(),
                                relay_id,
                                was_due,
                                targets,
                            );
                        }
                    }
                    // Reports enter the actual control stream first. This is
                    // evidence of our measured path, not a backend readiness
                    // acknowledgement for another relay's private edges.
                    if probe_updates.reachable_results(&round) {
                        let hinted: HashSet<_> = current_peers.keys().copied().collect();
                        request_org_fallbacks_inner(
                            self.org_primary && super::direct::org_relay_enabled() && server_org_discovery && server_org_fallback,
                            &by_node, &current_peers, &mut relay, Instant::now(), Some(&hinted),
                        ).await;
                    }
                },
                Some(done) = burst_reprobe_rx.recv() => {
                    burst_in_flight.remove(&done.relay_node_id);
                    let now_unix = super::orgrelay::demotion::now_unix_secs();
                    let best_supported = done
                        .results
                        .iter()
                        .filter_map(|r| match r.verdict {
                            super::orgrelay::prober::BurstProbeVerdict::Supported {
                                loss_permille,
                                ..
                            } => Some(loss_permille),
                            super::orgrelay::prober::BurstProbeVerdict::Unsupported => None,
                        })
                        .min();
                    if done.was_due_reprobe {
                        match best_supported {
                            Some(loss_permille)
                                if loss_permille
                                    <= super::orgrelay::demotion::BURST_RECOVERY_MAX_LOSS_PERMILLE =>
                            {
                                demotion_book.record_reprobe_passed(done.relay_node_id);
                                info!(
                                    relay = %done.relay_node_id,
                                    loss_permille,
                                    "overlay relay: background burst re-probe passed — cleared local demotion"
                                );
                            }
                            Some(loss_permille) => {
                                let ttl = demotion_book.record_reprobe_failed(
                                    done.relay_node_id,
                                    loss_permille,
                                    now_unix,
                                );
                                info!(
                                    relay = %done.relay_node_id,
                                    loss_permille,
                                    demoted_secs = ttl.as_secs(),
                                    "overlay relay: background burst re-probe failed — renewed local demotion backoff"
                                );
                            }
                            None => {
                                demotion_book.record_reprobe_unsupported(done.relay_node_id);
                                debug!(
                                    relay = %done.relay_node_id,
                                    "overlay relay: burst probe unsupported (legacy relay) — cleared expired local demotion"
                                );
                            }
                        }
                    } else if let Some(loss_permille) = best_supported
                        && loss_permille >= super::orgrelay::demotion::BURST_LOSS_FAIL_PERMILLE
                        && demotion_book
                            .remaining_secs(done.relay_node_id, now_unix)
                            .is_none()
                    {
                        let ttl = demotion_book.record_loss(
                            done.relay_node_id,
                            loss_permille,
                            "burst_probe_loss",
                            now_unix,
                        );
                        info!(
                            relay = %done.relay_node_id,
                            loss_permille,
                            demoted_secs = ttl.as_secs(),
                            network_key = %demotion_book.network_key_hash(),
                            "overlay relay: locally demoted relay after burst UDP probe loss"
                        );
                    }
                    let remaining = demotion_book.remaining_secs(done.relay_node_id, now_unix);
                    let net_key = (!demotion_book.network_key_hash().is_empty())
                        .then(|| demotion_book.network_key_hash().to_string());
                    for res in done.results {
                        if let super::orgrelay::prober::BurstProbeVerdict::Supported {
                            sent,
                            received,
                            loss_permille,
                            min_rtt,
                        } = res.verdict
                        {
                            let rtt_ms = res.base_rtt_ms.or_else(|| {
                                min_rtt.map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX))
                            });
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlayRelayProbe {
                                    relay_node_id: done.relay_node_id,
                                    endpoint: res.endpoint.to_string(),
                                    reachable: received > 0 || res.base_rtt_ms.is_some(),
                                    rtt_ms,
                                    jitter_ms: res.base_jitter_ms,
                                    loss_permille: res.base_loss_permille,
                                    burst_loss_permille: Some(loss_permille),
                                    burst_samples: Some(sent),
                                    demoted_remaining_secs: remaining,
                                    network_key_hash: net_key.clone(),
                                })
                                .await;
                        }
                    }
                },
                // FR-19 P4b — an off-loop org-relay bind finished: report what
                // was measured, then commit the carrier (µs) or drop the session.
                done = org_rx.recv() => {
                    if let Some(done) = done {
                        let t_arm = Instant::now();
                        // Every endpoint tried is reported — the server ranks
                        // relays for the NEXT mint on these, and accepts them
                        // only about (relay, endpoint) pairs it minted for us.
                        let now_unix = super::orgrelay::demotion::now_unix_secs();
                        let remaining = demotion_book.remaining_secs(done.relay_node_id, now_unix);
                        let net_key = (!demotion_book.network_key_hash().is_empty())
                            .then(|| demotion_book.network_key_hash().to_string());
                        for o in &done.outcomes {
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlayRelayProbe {
                                    relay_node_id: done.relay_node_id,
                                    endpoint: o.endpoint.to_string(),
                                    reachable: o.reachable,
                                    rtt_ms: o.rtt.map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
                                    jitter_ms: None,
                                    loss_permille: None,
                                    burst_loss_permille: None,
                                    burst_samples: None,
                                    demoted_remaining_secs: remaining,
                                    network_key_hash: net_key.clone(),
                                })
                                .await;
                        }
                        if let Some(r) = relay.as_mut() {
                            let standby = by_node.get(&done.node_id).is_some_and(|e| {
                                direct_standby_window(e) && wg.wants_multipath_standby(&e.pubkey)
                            });
                            if let Some(link) = commit_current_org_bind(
                                done, &mut org_q, &current_peers, &by_node, r, standby,
                            ) {
                                if by_node.get(&link.node_id).is_some_and(|e| e.is_direct) {
                                    // B8 standby for a healthy direct peer: never the primary.
                                    if !wg.adopt_multipath_standby(&link.public_key, link.carrier.clone(), RelayKind::Org) {
                                        r.org_bind_failed(&link.node_id);
                                    }
                                } else {
                                    let t0 = Instant::now();
                                    self.install_ready(&mut wg, &mut by_node, &tun, link, &mut relay_bq).await;
                                    warn_if_slow("install_ready(org-relay)", t0);
                                    self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                                    self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                                }
                            }
                        } else if let Some(conn) = done.conn {
                            conn.close();
                        }
                        warn_if_slow("arm:org_bind_commit", t_arm);
                    }
                },
                // rc.136 — direct→relay fallback sweep. A DIRECT carrier whose
                // handshake never completes (or dies mid-session) means the LAN
                // path only LOOKED viable (same subnet) but isn't actually
                // reachable — a corp full-tunnel VPN that hijacks routing, Wi-Fi
                // AP/client isolation, an asymmetric firewall. Tear it down and
                // switch the peer to relay (with a cooldown so the next netmap
                // doesn't immediately re-upgrade it to direct).
                () = async {
                    let deadline = if offline_continuity_expired {
                        None
                    } else {
                        let mut dl = cached_offline_deadline;
                        if let Some(detached_at) = control_detached_at {
                            if let Some(env_max) = offline_continuity_max_age() {
                                let cand = detached_at + env_max;
                                dl = Some(dl.map_or(cand, |cur| cur.min(cand)));
                            }
                            if let Some(secs) = network.offline_max_age_s.filter(|&s| s > 0) {
                                let cand = detached_at + Duration::from_secs(secs);
                                dl = Some(dl.map_or(cand, |cur| cur.min(cand)));
                            }
                        }
                        dl
                    };
                    match deadline {
                        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if !offline_continuity_expired {
                        let mut dl = cached_offline_deadline;
                        if let Some(detached_at) = control_detached_at {
                            if let Some(env_max) = offline_continuity_max_age() {
                                let cand = detached_at + env_max;
                                dl = Some(dl.map_or(cand, |cur| cur.min(cand)));
                            }
                            if let Some(secs) = network.offline_max_age_s.filter(|&s| s > 0) {
                                let cand = detached_at + Duration::from_secs(secs);
                                dl = Some(dl.map_or(cand, |cur| cur.min(cand)));
                            }
                        }
                        if dl.is_some_and(|at| Instant::now() >= at) {
                            offline_continuity_expired = true;
                            if let Some(ref cb) = self.on_lease_expired {
                                cb();
                            }
                            warn!(
                                detached_ms = control_detached_at.map(|d| d.elapsed().as_millis()).unwrap_or(0),
                                "overlay: offline continuity lease expired while control-WS detached — failing closed and evicting installed peers until authoritative Netmap"
                            );
                            let mut all_ids: Vec<ObjectId> = by_node
                                .keys()
                                .chain(upgrade_probes.keys())
                                .chain(current_peers.keys())
                                .copied()
                                .collect();
                            all_ids.sort_unstable();
                            all_ids.dedup();
                            for nid in all_ids {
                                invalidate_org_bind_identity(&nid, &mut org_q, &mut relay);
                                self.evict_peer(
                                    nid, &mut wg, &mut by_node, &tun, &mut relay, &mut relay_bq,
                                    &mut alloc_q, &mut upgrade_probes, &mut current_peers,
                                    &mut relay_refresh_cooldown,
                                ).await;
                            }
                            org_discovery.invalidate();
                            wg.sync_peer_ingress(&current_peers);
                            if let Some(names) = &dns_names {
                                sync_name_map(names, &current_peers, network.self_name.as_deref(), self_v4).await;
                            }
                            self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                            self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                        }
                    }
                }
                _ = fallback.tick() => {
                    let t_arm = Instant::now();
                    if self.outbound.is_closed() {
                        self.control_ws_attached.store(false, std::sync::atomic::Ordering::Relaxed);
                        if control_detached_at.is_none() {
                            control_detached_at = Some(Instant::now());
                            info!("overlay: control-WS channel closed — entering offline continuity window");
                        }
                    }
                    let fallback_deadline = if offline_continuity_expired {
                        None
                    } else {
                        let mut dl = cached_offline_deadline;
                        if let Some(detached_at) = control_detached_at {
                            if let Some(env_max) = offline_continuity_max_age() {
                                let cand = detached_at + env_max;
                                dl = Some(dl.map_or(cand, |cur| cur.min(cand)));
                            }
                            if let Some(secs) = network.offline_max_age_s.filter(|&s| s > 0) {
                                let cand = detached_at + Duration::from_secs(secs);
                                dl = Some(dl.map_or(cand, |cur| cur.min(cand)));
                            }
                        }
                        dl
                    };
                    if fallback_deadline.is_some_and(|at| Instant::now() >= at)
                        && !offline_continuity_expired
                    {
                        offline_continuity_expired = true;
                        if let Some(ref cb) = self.on_lease_expired {
                            cb();
                        }
                        warn!(
                            detached_ms = control_detached_at.map(|d| d.elapsed().as_millis()).unwrap_or(0),
                            "overlay: offline continuity lease expired while control-WS detached — failing closed and evicting installed peers until authoritative Netmap"
                        );
                        let mut all_ids: Vec<ObjectId> = by_node
                            .keys()
                            .chain(upgrade_probes.keys())
                            .chain(current_peers.keys())
                            .copied()
                            .collect();
                        all_ids.sort_unstable();
                        all_ids.dedup();
                        for nid in all_ids {
                            invalidate_org_bind_identity(&nid, &mut org_q, &mut relay);
                            self.evict_peer(
                                nid, &mut wg, &mut by_node, &tun, &mut relay, &mut relay_bq,
                                &mut alloc_q, &mut upgrade_probes, &mut current_peers,
                                &mut relay_refresh_cooldown,
                            ).await;
                        }
                        org_discovery.invalidate();
                        wg.sync_peer_ingress(&current_peers);
                        if let Some(names) = &dns_names {
                            sync_name_map(names, &current_peers, network.self_name.as_deref(), self_v4).await;
                        }
                        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                    }
                    // FR-72 P2 — the resolver retries its bind, so it may come up
                    // after the bring-up wait already concluded "not bound" and
                    // WITHHELD the OS steer. Without this the retry is pointless:
                    // a bound resolver nobody is steered at answers nothing, which
                    // is exactly the state a corp laptop sat in for hours.
                    //
                    // ⚠️ One-way on purpose. This installs the steer when the bind
                    // finally lands; it never REVOKES it, because the guard's Drop
                    // already reverts on teardown and a flap must not repeatedly
                    // rewrite the host-global NRPT.
                    // FR-72 P6 — pick the resolution rung by measurement. Cheap
                    // (one `getaddrinfo` a minute) and it climbs back to DNS on
                    // its own, so a host that is only briefly enforced does not
                    // keep hosts entries.
                    if let (Some(l), Some(names)) = (dns_ladder.as_mut(), dns_names.as_ref()) {
                        l.tick(names, crate::env::node_env("DNS_AAAA").as_deref() != Some("0"))
                            .await;
                    }
                    if !dns_os_configure_sent
                        && let Some(rx) = dns_bound_rx.as_mut()
                        && *rx.borrow_and_update()
                        && let Some(magic_domain) = exit_state.dns_magic_domain.clone()
                    {
                        info!(%magic_domain, "magicdns: resolver bound late — steering the OS now");
                        dns_os_configure_sent = true;
                        os_dns_split_gen = os_dns_split_gen.wrapping_add(1);
                        let _ = os_dns_tx.send(OsDnsOp::ConfigureSplit {
                            generation: os_dns_split_gen,
                            self_v4,
                            magic_domain: magic_domain.clone(),
                            link: tun.os_name(),
                            unsteer_exit_magic: None,
                        });
                        // The exit-DNS "." steer is gated on the same fact.
                        exit_state.dns_bound = true;
                        self.dns_status = Some(DnsStatus {
                            self_name: network.self_name.clone(),
                            self_name_revision: network.self_name_revision.clone(),
                            magic_domain: magic_domain.clone(),
                            resolver_bound: true,
                            os_steer_active: false,
                            upstream: dns_upstream.to_string(),
                            answer_aaaa: crate::env::node_env("DNS_AAAA").as_deref() != Some("0"),
                            os_steer_bypassed: None,
                        });
                    }
                    // FR-19 P4b — expire org-relay sessions past their lifetime
                    // and spawn the binds `request` decided on since the last
                    // pass (a bind is a network round trip: never on-loop).
                    if let Some(r) = relay.as_mut() {
                        for p in r.reap_org_sessions(Instant::now()) {
                            org_q.invalidate(&p);
                            cancel_org_upgrade_candidate(&p, &mut wg, &mut by_node);
                            debug!(peer = %p, "overlay relay: org-relay session expired (absolute lifetime)");
                        }
                        for job in r.take_org_jobs() {
                            let label = current_peers.get(&job.relay_node_id).map(|p| p.name.clone()).unwrap_or_else(|| job.relay_node_id.to_hex());
                            let epoch = org_q.stamp(job.node_id);
                            let derp = org_bind_derp_leg(&job, r, &current_peers);
                            spawn_org_bind(job, label, epoch, org_q.tx.clone(), derp);
                        }
                    }
                    // P8 — resume-from-suspend: wall-vs-monotonic skew across
                    // the tick means the host slept. Every installed carrier is
                    // dead (NAT/pinhole state expired; peers tore their ends
                    // down while we slept) and every cooldown is stale
                    // evidence — drop both and re-coordinate NOW instead of
                    // letting the sweeps discover the corpses one deadline at
                    // a time (field 2026-07-25: a hibernate wake-up left the
                    // mesh relay-wedged for hours).
                    let (prev_mono, prev_wall) = resume_probe;
                    let wall_elapsed = SystemTime::now()
                        .duration_since(prev_wall)
                        .unwrap_or_default();
                    let mono_elapsed = prev_mono.elapsed();
                    resume_probe = (Instant::now(), SystemTime::now());
                    if resumed_from_suspend(mono_elapsed, wall_elapsed) {
                        warn!(
                            slept_s = wall_elapsed.as_secs(),
                            "overlay: resume from suspend — dropping all carriers + path penalties for fresh re-coordination"
                        );
                        let nids: Vec<ObjectId> = by_node.keys().copied().collect();
                        for nid in nids {
                            // Through the shared teardown: this used to leave
                            // `upgrade_probes` populated, so a later
                            // `promote_direct_probe` could re-upsert a STALE
                            // probe.overlay_ip and hijack a recycled address.
                            self.remove_peer_state(
                                nid, &mut wg, &mut by_node, &tun, &mut relay,
                                &mut relay_bq, Some(&mut alloc_q), &mut upgrade_probes,
                                PeerRoute::Drop,
                            ).await;
                        }
                        relay_refresh_cooldown.clear();
                        // P3 PR-A — same clean slate in the monitor (probe
                        // bookkeeping survives, like `upgrade_probes` does).
                        self.shadow(|s| s.mon.on_resume());
                        // R3 — a laptop resumes on a DIFFERENT network more
                        // often than the same one, and the old sockets are
                        // pinned (IP_UNICAST_IF) to pre-sleep interfaces —
                        // rebuild the whole direct plane rather than reusing
                        // the sockets verbatim (the pre-R3 behavior). The
                        // executor below rebinds + re-joins + re-gathers +
                        // installs; authoritative, so the cooldown clears.
                        if let Some(plane) = &self.carrier_plane {
                            // Multi-org v2 — the plane owns the sockets, so
                            // the rebuild is plane-wide (every org tears
                            // down, ONE re-bind, every org re-establishes).
                            plane.request_rebuild("resume", true);
                        } else {
                            pending_rebuild = Some("resume");
                            last_rebuild = None;
                        }
                    }
                    // R3 — the ONE direct-plane rebuild executor: triggers
                    // only set `pending_rebuild`; this runs the ordered
                    // sequence (teardown → retire → rebind → demux → join →
                    // gather → coordinator swap → keepalive respawn →
                    // re-establish). Ordering is load-bearing throughout —
                    // see `rebuild_direct_plane_sockets` and the join/gather
                    // contract on `gather_and_advertise_srflx`.
                    if let Some(reason) = pending_rebuild {
                        let rebuild_due =
                            last_rebuild.is_none_or(|t| t.elapsed() >= REBUILD_COOLDOWN);
                        if rebuild_due {
                            pending_rebuild = None;
                            last_rebuild = Some(Instant::now());
                            let t0 = Instant::now();
                            warn!(reason, "overlay: rebuilding the direct plane");
                            // The keepalive owns a punch-socket Arc by value —
                            // down first so the old ports can actually free.
                            if let Some(h) = srflx_keepalive.take() {
                                h.abort();
                            }
                            birthday.reset(&self, &mut wg).await;
                            let stun_rx = self
                                .rebuild_direct_plane_sockets(
                                    &mut wg, &mut by_node, &mut upgrade_probes, &mut relay,
                                    &mut relay_bq, &mut alloc_q, &tun, &mut direct_ctx,
                                )
                                .await;
                            stun_sink = stun_rx.map(|rx| Arc::new(tokio::sync::Mutex::new(rx)));
                            // Fresh join FROM THE NEW PLANE (the server's
                            // re-join updates lan_endpoints AND clears srflx
                            // — which is why the gather comes after).
                            advertised = base_endpoints.clone();
                            if let Some(ctx) = direct_ctx.as_ref() {
                                advertised.extend(ctx.endpoints.iter().cloned());
                            }
                            if self
                                .outbound
                                .send(self.make_join(advertised.clone()))
                                .await
                                .is_err()
                            {
                                warn!("overlay: rebuild join failed (detached); reattach will re-join");
                            }
                            let srflx_stun = self.srflx_stun_urls(&network);
                            let gathered = self
                                .gather_and_advertise_srflx(&mut direct_ctx, &srflx_stun)
                                .await;
                            srflx_stun_server = gathered.stun_server;
                            srflx_advertised = gathered.advertised;
                            srflx_my_nat = gathered.my_nat;
                            if let Some(r) = relay.as_mut() {
                                r.set_lan_endpoints(
                                    direct_ctx
                                        .as_ref()
                                        .map(|c| c.endpoints.clone())
                                        .unwrap_or_default(),
                                );
                                r.set_udp_relay_ok(!srflx_advertised.is_empty());
                            }
                            let next_net_key = compute_runtime_network_key(
                                direct_ctx.as_ref(),
                                &base_endpoints,
                                &srflx_advertised,
                            );
                            if demotion_book.set_network_key(next_net_key) {
                                info!(
                                    network_key = %demotion_book.network_key_hash(),
                                    "overlay relay: network key changed after direct rebuild — cleared local relay demotions"
                                );
                            }
                            srflx_keepalive = if let Some(plane) = &self.carrier_plane {
                                if self.srflx_stun_urls(&network).is_empty() {
                                    None
                                } else {
                                    spawn_plane_srflx_forwarder(
                                        plane.subscribe_srflx_for(&srflx_owner_key),
                                        self.outbound.clone(),
                                        srflx_reattach_tx.subscribe(),
                                        self_v4,
                                    )
                                }
                            } else {
                                spawn_srflx_keepalive(
                                    &direct_ctx,
                                    srflx_stun_server,
                                    stun_sink.clone(),
                                    &self.srflx_stun_urls(&network),
                                    &srflx_advertised,
                                    &srflx_my_nat,
                                    self.outbound.clone(),
                                    srflx_reattach_tx.subscribe(),
                                    self.keypair.secret.to_bytes().to_vec(),
                                )
                            };
                            let peers_now: Vec<NetmapPeer> =
                                current_peers.values().cloned().collect();
                            self.install_peers(
                                &mut wg, &mut by_node, &mut relay, &tun, &peers_now,
                                direct_ctx.as_ref(), &mut upgrade_probes, &mut relay_bq,
                                "rebuild",
                            ).await;
                            self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                            self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                            warn_if_slow("rebuild_direct_plane", t0);
                        }
                    }
                    let t0 = Instant::now();
                    // #26 — the parked flag is the ADDR/IFACE cause; a Major
                    // never reaches here (its lane consumes the flag inline).
                    // The distinction decides the conviction window, so it is
                    // a type, not a bool: see `ForcedPoke`.
                    let carrier_lost = self.sweep_and_repair_carriers(
                        &mut wg, &mut by_node, &mut relay, &tun,
                        &mut relay_refresh_cooldown, &current_peers,
                        if std::mem::take(&mut netchange_poke_due) {
                            ForcedPoke::AddrIface
                        } else {
                            ForcedPoke::No
                        },
                        direct_ctx.as_ref(), &mut upgrade_probes, &mut relay_bq,
                    ).await;
                    warn_if_slow("sweep_and_repair_carriers", t0);
                    if let Some(wait) = business_poke_recheck(&by_node, Instant::now()) {
                        fallback.reset_after(wait);
                    }
                    // C2 — disco round: one out-of-tunnel echo per direct
                    // carrier over the path it actually uses, then absorb the
                    // replies. MEASUREMENT ONLY — nothing below reads the
                    // table to make a routing decision (that is C3/C6, behind
                    // their own flags). Default OFF.
                    let (revived, learned_changed) = self
                        .disco_round(
                            &mut disco,
                            &mut path_trials,
                            &mut birthday,
                            &mut prefer,
                            &mut disco_rx,
                            &wg,
                            &by_node,
                            &current_peers,
                            direct_ctx.as_ref(),
                            &mut learned_cache_endpoints,
                        )
                        .await;
                    if learned_changed {
                        self.emit_netmap_snapshot(
                            &self_ip,
                            &network,
                            &current_peers,
                            applied_auth_revision,
                            false,
                            false,
                            &learned_cache_endpoints,
                        );
                    }
                    // A relayed peer's direct candidate answers disco again:
                    // lift its suppression and walk this very tick, so the
                    // make-before-break probe starts now instead of up to a
                    // minute after the heal.
                    if !revived.is_empty() {
                        for (nid, tier) in &revived {
                            info!(peer = %nid, ?tier, "overlay: a direct candidate answers disco again after going silent — probing it now (relay held)");
                            self.shadow(|s| s.mon.on_path_revived(nid, *tier));
                        }
                        fast_reupgrade_until = Some(Instant::now() + PATH_REVIVED_WALK);
                    }
                    // rc.208 — make-before-break: promote any upgrade probe whose
                    // handshake latched (cut over to direct, drop the relay) and
                    // expire any that missed its deadline (keep the relay). Inert
                    // when the feature is off / no probes are in flight.
                    let t0 = Instant::now();
                    birthday.reconcile(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                    self.sweep_upgrade_probes(
                        &mut wg, &mut by_node, &mut relay, &tun,
                        &mut upgrade_probes, &mut relay_bq,
                    ).await;
                    warn_if_slow("sweep_upgrade_probes", t0);
                    request_reconciled_org_fallbacks(
                        self.org_primary && super::direct::org_relay_enabled() && server_org_discovery && server_org_fallback,
                        &mut wg, &mut by_node, &current_peers, &mut relay,
                        &mut org_q, &mut alloc_q, &mut relay_bq, Instant::now(),
                    ).await;
                    // The sweep's closed ORG windows that lost enough to report;
                    // the server judges them (`rx_loss`) and Layer 1 immediately
                    // demotes relays suffering >= 5% sustained UDP loss locally.
                    let org_losses = self.shadow(|s| s.rx_loss.take_reports()).unwrap_or_default();
                    if self.org_primary && super::direct::org_relay_enabled() && server_org_loss
                        && rx_loss::report_enabled()
                        && let Some(r) = relay.as_ref()
                    {
                        let now_unix = super::orgrelay::demotion::now_unix_secs();
                        for (peer, packets, lost) in org_losses {
                            if let Some(relay_node_id) =
                                r.report_org_loss(peer, packets, lost).await
                            {
                                let loss_permille = if packets > 0 {
                                    ((lost.saturating_mul(1000) + packets / 2) / packets)
                                        .min(1000) as u16
                                } else {
                                    0
                                };
                                if loss_permille
                                    >= super::orgrelay::demotion::BURST_LOSS_FAIL_PERMILLE
                                    && demotion_book
                                        .remaining_secs(relay_node_id, now_unix)
                                        .is_none()
                                {
                                    let ttl = demotion_book.record_loss(
                                        relay_node_id,
                                        loss_permille,
                                        "sustained_udp_loss",
                                        now_unix,
                                    );
                                    info!(
                                        %peer,
                                        relay = %relay_node_id,
                                        loss_permille,
                                        demoted_secs = ttl.as_secs(),
                                        network_key = %demotion_book.network_key_hash(),
                                        "overlay relay: locally demoted relay after sustained ORG UDP loss"
                                    );
                                }
                            }
                        }
                    }
                    // Refresh backbone probe targets whenever `PeerRelayServe`
                    // updated local backbone endpoints without needing a full OverlayJoin.
                    let latest_backbone_policy =
                        super::orgrelay::backbone::configured_local_policy();
                    let latest_backbone_endpoints = runtime_backbone_probe_endpoints();
                    if latest_backbone_policy != backbone_policy
                        || latest_backbone_endpoints != last_backbone_endpoints
                    {
                        backbone_policy = latest_backbone_policy;
                        last_backbone_endpoints = latest_backbone_endpoints;
                        network.backbone_probe_targets = merge_refreshed_backbone_probe_targets(
                            &network.backbone_probe_targets,
                            &network.relay_probe_targets,
                            &current_peers,
                            &last_backbone_endpoints,
                            backbone_policy.as_ref(),
                        );
                        probe_targets_tx.send_replace(super::orgrelay::prober::targets_from_wire(
                            &network.relay_probe_targets,
                            &network.backbone_probe_targets,
                            backbone_policy.as_ref(),
                        ));
                    }
                    // Lightweight background burst re-probe sweep for any
                    // locally demoted relays whose backoff TTL has expired.
                    let reprobe_now_unix = super::orgrelay::demotion::now_unix_secs();
                    let due_reprobes = demotion_book.due_for_reprobe(reprobe_now_unix);
                    if !due_reprobes.is_empty() {
                        let offered = probe_targets_tx.borrow().clone();
                        for relay_id in due_reprobes {
                            if burst_in_flight.len() >= 16 {
                                break;
                            }
                            let targets: Vec<BurstTargetSpec> = offered
                                .iter()
                                .filter(|t| t.relay_node_id == relay_id)
                                .flat_map(|t| {
                                    t.endpoints
                                        .iter()
                                        .map(move |&ep| (ep, t.via.clone(), None, None, None))
                                })
                                .collect();
                            if targets.is_empty() {
                                continue;
                            }
                            if burst_in_flight.insert(relay_id) {
                                demotion_book.mark_reprobe_in_flight(relay_id);
                                spawn_burst_reprobe(
                                    burst_reprobe_tx.clone(),
                                    relay_id,
                                    true,
                                    targets,
                                );
                            }
                        }
                    }
                    // D8 — periodic direct re-upgrade (~every 6th tick ≈ 30 s).
                    // A lapsed cooldown only takes effect on the next netmap
                    // otherwise; a quiet mesh would never re-attempt direct after
                    // a fallback. Re-run the tier evaluation over the current
                    // netmap — install_peers no-ops on already-direct peers and
                    // won't re-request a relay it's already tracking, so this only
                    // (a) retries a direct tier whose cooldown lapsed and (b)
                    // drives Phase C punch convergence at large install skew.
                    reupgrade_ticks = reupgrade_ticks.wrapping_add(1);
                    // netstate PR-2 — inside the post-Major fast window, walk
                    // EVERY tick so re-selection lands right behind the forced
                    // sweep's handshake verdicts instead of at the 30 s cadence.
                    let fast_walk = fast_reupgrade_until.is_some_and(|t| Instant::now() < t);
                    if fast_reupgrade_until.is_some() && !fast_walk {
                        fast_reupgrade_until = None;
                    }
                    // §6.3 F3 — a peer convicted by an active proof is in its
                    // fast-return lane: walk every tick so the next direct
                    // attempt follows each short in-lane penalty at once.
                    let fast_walk = fast_walk
                        || self
                            .shadow(|s| s.mon.fast_return_active(Instant::now()))
                            .unwrap_or(false);
                    // FR-139 — when offline (control WS detached) and any
                    // reachable non-backbone peer is carrierless, retry direct
                    // discovery every ~10 s (2 ticks) instead of every 30 s.
                    let offline_direct_retry = !self
                        .control_ws_attached
                        .load(std::sync::atomic::Ordering::Relaxed)
                        && reupgrade_ticks.is_multiple_of(2)
                        && current_peers.iter().any(|(nid, np)| {
                            np.reachable && !np.backbone_only && !by_node.contains_key(nid)
                        });
                    // A loss already walked every peer in this same pass.
                    if !carrier_lost
                        && (fast_walk
                            || offline_direct_retry
                            || reupgrade_ticks.is_multiple_of(REUPGRADE_EVERY_N_TICKS))
                    {
                        let peers: Vec<NetmapPeer> = current_peers.values().cloned().collect();
                        let t0 = Instant::now();
                        self.install_peers(
                            &mut wg, &mut by_node, &mut relay, &tun,
                            &peers, direct_ctx.as_ref(), &mut upgrade_probes,
                            &mut relay_bq, if fast_walk { "net-change-walk" } else { "reupgrade" },
                        ).await;
                        warn_if_slow("install_peers(reupgrade)", t0);
                    }
                    // A carrier flip may have changed the coturn worker set or
                    // the exit peer's reachability — re-reconcile exit routing
                    // FIRST, so the refreshed view carries the new exit status.
                    let t0 = Instant::now();
                    self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state)
                        .await;
                    warn_if_slow("reconcile_exit_routing(sweep)", t0);
                    // A direct→relay fallback (or relay refresh) may have changed
                    // how we reach a peer (or the exit/DNS/drop state) — publish
                    // only when the semantic view fingerprint actually changed so
                    // idle 5 s fallback sweeps incur zero view allocations or
                    // subscriber wakeups while fallback recovery stays decoupled.
                    let fallback_sig = fallback_view_fingerprint(
                        &by_node,
                        &current_peers,
                        &upgrade_probes,
                        &exit_state,
                        &wg,
                        &self.disco_paths,
                        &self.dns_status,
                        &self.srflx_status,
                        &self.warm_relay_status,
                        &self.service_views,
                    );
                    if carrier_lost || last_fallback_view_sig != Some(fallback_sig) {
                        self.publish_view(
                            &self_ip,
                            &by_node,
                            &current_peers,
                            &upgrade_probes,
                            exit_node_status(self.exit_node.as_deref(), &exit_state),
                            &wg,
                            &path_trials,
                            server_path_trial_v1,
                        );
                        last_fallback_view_sig = Some(fallback_sig);
                    }
                    warn_if_slow("arm:fallback_sweep", t_arm);
                },
                // rc.146 — re-assert every installed peer's /32 on the overlay
                // NIC (evict any competing route a full-tunnel VPN re-added, then
                // re-add ours at low metric). Unconditional: a captured route
                // keeps our packets off the WG device, so the carrier's traffic
                // counters can't detect it — only a periodic re-assert can.
                _ = route_guard.tick() => {
                    // A tick wave counts as a wave for the event arm's rate
                    // limiter / trailing edge (P4 demotion — both arms share
                    // one wave clock).
                    last_route_wave = Some(Instant::now());
                    let pulled = std::mem::take(&mut tick_pulled);
                    // rc.206 — DETACH the per-peer /32 re-assert (the head-of-line
                    // bulk on Windows: N peers × `route`/`netsh` delete-then-add,
                    // ~0.3–2 s each) off the select! loop. Awaiting it INLINE
                    // stalled the outbound TUN-packet arm above (select! doesn't
                    // re-poll a sibling arm while the chosen handler awaits), so
                    // outbound packets piled unread in the wintun ring → ~1.8 s
                    // Windows RTT (lossless, just delayed) vs Linux's ~40 ms (one
                    // fast `ip route replace`). The owned `try_lock` drops a tick
                    // whose predecessor is still running (a slow batch must never
                    // stack concurrent delete-then-add on the same prefix) and
                    // releases on task end/panic. Worst case a since-removed peer
                    // leaves a harmless dangling /32 to a dead overlay IP (traffic
                    // there drops anyway; `store=active` clears on reboot).
                    if let Ok(guard) = route_reassert_lock.clone().try_lock_owned() {
                        let tun2 = tun.clone();
                        // rc.285 — the wave runs the DECLARATIVE defended set
                        // (every peer /32, then our own /32 + v6 twins —
                        // composed in one place, `route_guard::defended_routes`).
                        let mut set = defended_routes(&by_node, self_v4);
                        for &vip in &installed_service_vips {
                            if !by_node.values().any(|i| i.overlay_ip == vip) {
                                set.push(Defend::AssertPeer(vip));
                            }
                        }
                        // #1282 — attribute the wave to the TICK arm.
                        crate::evidence::ROUTE_WAVES_TICK
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if pulled {
                            crate::evidence::ROUTE_WAVES_PULLED
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        tokio::spawn(async move {
                            let _guard = guard;
                            run_defense_wave(tun2, set).await;
                        });
                    }
                    // P5 — the exit split-default /1 re-assert stays INLINE (NOT
                    // detached): a background task with a stale `split` snapshot
                    // could re-install a /1 that `teardown_exit_routing` (running
                    // on THIS loop) had just purged, black-holing the host's whole
                    // egress with no exit carrier to forward it — and the
                    // edge-triggered teardown would never heal it (self-wedge).
                    // Inline keeps it mutually exclusive with teardown. It's ≤4
                    // route calls and fires only on exit-node clients
                    // (`split_default_installed` is false everywhere else →
                    // skipped), so it isn't the latency bulk. Mirrors the per-peer
                    // /32 war (A7): a competing full-tunnel VPN default can't
                    // reclaim egress.
                    if exit_state.split_default_installed {
                        let t0 = Instant::now();
                        for cidr in SPLIT_DEFAULT_V4.iter().chain(SPLIT_DEFAULT_V6.iter()) {
                            tun.add_cidr_route(cidr).await.ok();
                        }
                        warn_if_slow("arm:route_guard(exit /1)", t0);
                    }
                },
                // P4 — OS route-table change → re-assert NOW (same body as the
                // tick above: detached /32 wave + inline exit /1). Rate-
                // limited to one wave per ROUTE_WAVE_MIN_INTERVAL because our
                // own re-asserts feed the subscription back; an event inside
                // the quiet window pulls the next tick to the due boundary
                // (trailing edge), so a quiet-window erase is repaired within
                // ROUTE_WAVE_MIN_INTERVAL — the demoted 30 s heartbeat never
                // carries it. Inert (`pending`) when the subscription is
                // off/unavailable.
                net_evt = async {
                    match net_watch.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match net_evt {
                        Ok(delta) => {
                            // R3 — an ADDRESS/INTERFACE-classed burst (N4) is
                            // the roam signal: gate on the ONLY thing that
                            // justifies a plane rebuild — the sorted LAN IP
                            // SET actually changed (IPs, never ifindexes,
                            // which Windows renumbers without addresses
                            // changing). Route-only bursts never trigger: a
                            // filter-only VPN changes no addresses, and the
                            // Major fast lane below owns that class.
                            if delta.saw_addr_signal || delta.saw_iface_signal {
                                let check_due = last_netcheck.is_none_or(|t| {
                                    t.elapsed() >= super::netstate::ROUTE_WAVE_MIN_INTERVAL
                                });
                                if check_due && pending_rebuild.is_none() {
                                    last_netcheck = Some(Instant::now());
                                    // W5(c) — poke the plane srflx task
                                    // UNCONDITIONALLY: a corp-VPN connect
                                    // changes NAT reality without touching the
                                    // LAN-IP set (the VPN adapter is
                                    // deny-listed from the gather). Notify
                                    // coalesces; SEEKING re-gathers now,
                                    // ESTABLISHED re-verifies the mapping.
                                    if let Some(plane) = &self.carrier_plane {
                                        plane.notify_regather();
                                    }
                                    if direct::netchange_poke_enabled() {
                                        netchange_poke_due = true;
                                    }
                                    let mut now_ips = direct::gather_lan_ips();
                                    now_ips.sort_unstable();
                                    let mut plane_ips: Vec<Ipv4Addr> = direct_ctx
                                        .as_ref()
                                        .map(|c| c.my_ips.clone())
                                        .unwrap_or_default();
                                    plane_ips.sort_unstable();
                                    if now_ips != plane_ips {
                                        info!(
                                            ?now_ips, ?plane_ips,
                                            "overlay: LAN address set changed — scheduling a direct-plane rebuild"
                                        );
                                        if let Some(plane) = &self.carrier_plane {
                                            plane.request_rebuild("net-change", false);
                                        } else {
                                            pending_rebuild = Some("net-change");
                                        }
                                    }
                                }
                            }
                            // netstate PR-2 — the MAJOR fast lane: the network
                            // materially moved (default route changed identity
                            // or addresses vanished). Don't park flags for the
                            // next 5 s tick — the E1 lab measured that parking
                            // as pure loss on a 28-50 s conn-side outage:
                            //   1. stale path evidence dies now (the old
                            //      network's scores/penalties/stickies mean
                            //      nothing on the new one),
                            //   2. every established carrier gets its forced
                            //      revalidation NOW (casualties die at their
                            //      handshake deadlines, ~12-30 s),
                            //   3. re-selection walks EVERY tick for the next
                            //      25 s so the verdicts are acted on as they
                            //      land, not at the ~30 s reupgrade cadence.
                            if delta.material
                                && delta.severity == super::netstate::Severity::Major
                                && direct::netchange_poke_enabled()
                            {
                                // Dialer honesty — a new network is a new
                                // egress policy: drop the not-dialer-capable
                                // latch and re-earn it (worst case one more
                                // failed dialer cycle). The sweep below syncs
                                // the coordinator mirror; the periodic srflx
                                // advert re-publishes the reset verdict.
                                super::dialer::reset_on_network_change();
                                // Phase B — the capability vector describes a
                                // network that no longer exists; invalidate
                                // and re-measure once the transition settles.
                                super::netcheck::invalidate_on_network_change();
                                netcheck_pending_since = None;
                                netcheck_next = Instant::now() + Duration::from_secs(60);
                                if let Some(coord) = relay.as_mut() {
                                    // FR-142 — the old network's UDP verdict
                                    // says nothing about this one.
                                    coord.reset_udp_hostility();
                                    coord.set_udp_dialer_ok(super::dialer::udp_dialer_ok());
                                    // B3 — the invalidate above just emptied
                                    // the slot; mirror the absence so roles
                                    // fall back to presence rules until the
                                    // re-measure lands.
                                    coord.set_relay_band_udp(
                                        super::netcheck::current_fresh()
                                            .and_then(|v| v.relay_band_udp),
                                    );
                                }
                                self.shadow(|s| s.mon.on_network_changed());
                                netchange_poke_due = false; // consumed inline
                                let t0 = Instant::now();
                                self.sweep_carrier_health(
                                    &mut wg, &mut by_node, &mut relay, &tun,
                                    &mut relay_refresh_cooldown, &current_peers,
                                    ForcedPoke::Major,
                                ).await;
                                warn_if_slow("sweep_carrier_health(net-change)", t0);
                                fast_reupgrade_until =
                                    Some(Instant::now() + Duration::from_secs(25));
                                // #26 — the sweep above only ARMED the pokes;
                                // the verdict lands on the next tick. Pull it
                                // to the deadline so the pokes are judged when
                                // they expire rather than at the next grid
                                // point, and the same tick re-floors the
                                // casualties (the fast_reupgrade window just
                                // opened makes `install_peers` run behind the
                                // sweep). Phase-shifting the fallback grid is
                                // harmless: every tick body is idempotent and
                                // the D8 re-upgrade counter is a modulo.
                                fallback.reset_after(adaptive_major_recheck_after(&by_node));
                            }
                            // The route wave rides EVERY delta — including
                            // immaterial ones (an erased peer /32 is
                            // snapshot-invisible; that wake-up is the whole
                            // P4 erase contract).
                            let due = last_route_wave
                                .is_none_or(|t| t.elapsed() >= super::netstate::ROUTE_WAVE_MIN_INTERVAL);
                            if due {
                                last_route_wave = Some(Instant::now());
                                let summary_short: String = delta.summary.chars().take(120).collect();
                                info!(
                                    material = delta.material, first = %summary_short,
                                    "overlay: network change — re-asserting peer routes now (netstate event-driven; heartbeat tick is the backstop)"
                                );
                                if let Ok(guard) = route_reassert_lock.clone().try_lock_owned() {
                                    let tun2 = tun.clone();
                                    // rc.285 — the same declarative set as the
                                    // tick arm. A VPN connect is exactly the
                                    // route storm that re-adds the hijacking
                                    // /32 for our own address; evict it NOW
                                    // rather than waiting for the 2 s tick.
                                    let mut set = defended_routes(&by_node, self_v4);
                                    for &vip in &installed_service_vips {
                                        if !by_node.values().any(|i| i.overlay_ip == vip) {
                                            set.push(Defend::AssertPeer(vip));
                                        }
                                    }
                                    // #1282 — attribute the wave to the EVENT arm.
                                    crate::evidence::ROUTE_WAVES_EVENT
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    tokio::spawn(async move {
                                        let _guard = guard;
                                        run_defense_wave(tun2, set).await;
                                    });
                                }
                                // P5 exit /1 — INLINE for the same teardown-
                                // mutual-exclusion reason as the tick arm.
                                if exit_state.split_default_installed {
                                    let t0 = Instant::now();
                                    for cidr in SPLIT_DEFAULT_V4.iter().chain(SPLIT_DEFAULT_V6.iter()) {
                                        tun.add_cidr_route(cidr).await.ok();
                                    }
                                    warn_if_slow("arm:net_events(exit /1)", t0);
                                }
                                // The heartbeat counts from the last wave.
                                route_guard.reset();
                                tick_pulled = false;
                            } else {
                                // Trailing edge: pull the next tick to the due
                                // boundary so an erase inside the quiet window
                                // waits ≤ ROUTE_WAVE_MIN_INTERVAL, not a full
                                // heartbeat.
                                tick_pulled = true;
                                let elapsed = last_route_wave
                                    .map(|t| t.elapsed())
                                    .unwrap_or_default();
                                route_guard.reset_after(
                                    super::netstate::ROUTE_WAVE_MIN_INTERVAL
                                        .saturating_sub(elapsed),
                                );
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                            // Only possible if THIS loop stalled behind 16+
                            // deltas. State was never lost (the snapshot has
                            // it) — reconcile conservatively: regather, arm
                            // the poke, and let the wave/tick machinery catch
                            // up on the next delta or heartbeat.
                            warn!(missed, "overlay: net-change deltas lagged — reconciling from snapshot");
                            if let Some(plane) = &self.carrier_plane {
                                plane.notify_regather();
                            }
                            if direct::netchange_poke_enabled() {
                                netchange_poke_due = true;
                            }
                            fast_reupgrade_until =
                                Some(Instant::now() + Duration::from_secs(25));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            // The monitor stopped (backend died). The 30 s
                            // heartbeat must not stay the only guard: restore
                            // the 2 s war cadence; the fresh interval fires
                            // immediately → one prompt catch-up wave.
                            warn!(
                                "overlay: netstate feed ended — restoring the 2 s route-guard tick"
                            );
                            net_watch = None;
                            route_guard = tokio::time::interval(ROUTE_GUARD_TICK);
                        }
                    }
                },
                // W5 — the plane's shared srflx state changed (mapping moved,
                // keepalive outage flagged, or a SEEKING re-gather RECOVERED
                // a candidate after NONE). Refresh the four runtime-local
                // copies a watch-publish alone never reached; the pairing
                // itself follows from the regrade tick + the monitor's
                // reupgrade sweep reading the refreshed state — no forced
                // re-install here.
                changed = async {
                    match plane_srflx_rx.as_mut() {
                        Some(r) => r.changed().await.is_ok(),
                        None => std::future::pending::<bool>().await,
                    }
                } => {
                    if changed {
                        let s = plane_srflx_rx
                            .as_ref()
                            .map(|r| r.borrow().clone())
                            .unwrap_or_default();
                        if let Some(ctx) = direct_ctx.as_mut() {
                            ctx.punch = s.punch.clone();
                            ctx.my_nat = s.my_nat.clone();
                        }
                        srflx_advertised = s.candidates.clone();
                        srflx_my_nat = s.my_nat.clone();
                        // (srflx_stun_server deliberately NOT refreshed: in
                        // plane mode that local only ever feeds the LEGACY
                        // keepalive spawn, which never runs here; the rebuild
                        // arm re-derives it from its own fresh gather.)
                        if let Some(r) = relay.as_mut() {
                            r.set_udp_relay_ok(!s.candidates.is_empty());
                        }
                        let next_net_key = compute_runtime_network_key(
                            direct_ctx.as_ref(),
                            &base_endpoints,
                            &srflx_advertised,
                        );
                        if demotion_book.set_network_key(next_net_key) {
                            info!(
                                network_key = %demotion_book.network_key_hash(),
                                "overlay relay: network key changed after srflx plane update — cleared local relay demotions"
                            );
                        }
                        self.srflx_status = Some(crate::localapi::SrflxStatus {
                            candidates: s.candidates.clone(),
                            stun_server: s.stun_server.map(|x| x.to_string()),
                            nat: s.my_nat.clone(),
                            via_public_dial: s.via_public_dial,
                            error: s.error.clone(),
                            portmap: s.portmap.clone(),
                        });
                        info!(
                            candidates = ?s.candidates,
                            generation = s.generation,
                            udp_relay_ok = !s.candidates.is_empty(),
                            "overlay: shared srflx state refreshed from the plane watch"
                        );
                    } else {
                        // Watch closed (plane gone in tests) — stop polling.
                        plane_srflx_rx = None;
                    }
                },
                // C4 stage 1 — warm-allocation cadence: request creds when
                // UDP provably works (srflx non-empty) and nothing is live;
                // probe liveness (a 1-byte permission assert, spawned
                // off-loop) while one is. The probe succeeding while srflx
                // is NONE is THE measurement: the flow is grandfathered.
                _ = path_trial_tick.tick() => {
                    if let Some(rx) = disco_rx.as_mut() { while let Ok(p) = rx.try_recv() {
                        path_trials.active_pong(&p); birthday.on_pong(&p); disco.on_pong(&p);
                        prefer.on_pong(&p, &by_node);
                    }}
                    path_trials.tick(&self, &mut wg, &current_peers, &mut by_node, &mut org_discovery, server_path_trial_v1).await;
                    birthday.tick(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                    path_trial::publish_observation_view(&self.peer_view,&path_trials,&current_peers,&by_node,
                        self.org_primary && path_trial::enabled() && server_path_trial_v1);
                },
                _ = path_trial_measure_tick.tick(), if path_trials.has_active_measuring() => {
                    if let Some(rx) = disco_rx.as_mut() { while let Ok(p) = rx.try_recv() {
                        path_trials.active_pong(&p); birthday.on_pong(&p); disco.on_pong(&p);
                        prefer.on_pong(&p, &by_node);
                    }}
                    path_trials.tick(&self, &mut wg, &current_peers, &mut by_node, &mut org_discovery, server_path_trial_v1).await;
                    path_trial::publish_observation_view(&self.peer_view,&path_trials,&current_peers,&by_node,
                        self.org_primary && path_trial::enabled() && server_path_trial_v1);
                },
                _ = org_discovery_tick.tick() => {
                    org_discovery.request(
                        self.org_primary && super::direct::org_relay_enabled(),
                        server_org_discovery, &current_peers, &self.outbound, Instant::now(),
                    ).await;
                },
                _ = warm_tick.tick(), if warm_enabled => {
                    let now = Instant::now();
                    // C4 stage 2 — request whenever nothing is live: the
                    // stage-1 srflx gate ("only when UDP provably works")
                    // kept strict-corp hosts permanently warm-less, and
                    // those are exactly the hosts the standing leg exists
                    // for. The FLAVOR decision at grant time consumes the
                    // srflx evidence instead (empty ⇒ TLS leg).
                    if warm.request_due(now) {
                        warm.note_requested(now);
                        if self.outbound.send(ClientMsg::OverlayWarmRelayRequest {}).await.is_ok() {
                            debug!(
                                udp_dead = srflx_advertised.is_empty(),
                                "overlay warm relay: creds requested"
                            );
                        }
                    }
                    if warm.probe_due(now)
                        && let Some((conn, dst)) = warm.probe_parts()
                    {
                        warm.note_probe_started();
                        let tx = warm_tx.clone();
                        tokio::spawn(async move {
                            let (_ms, ok) =
                                super::wg::assert_relay_permission(&conn, dst, "warm-probe").await;
                            let msg = if ok {
                                super::warm_relay::WarmMsg::ProbeOk
                            } else {
                                super::warm_relay::WarmMsg::ProbeFailed(
                                    "permission assert through the allocation failed".into(),
                                )
                            };
                            let _ = tx.send(msg).await;
                        });
                    }
                    self.warm_relay_status = Some(warm.status(now));
                },
                // Phase B (netcheck) — its OWN cadence arm. B1 parked this
                // logic inside the warm tick, but `warm_enabled` requires the
                // default-OFF `OVERLAY_WARM_RELAY` flag — so every host
                // without the warm leg (the whole direct-carrier fleet) never
                // measured, its peers saw no vector, and the B3 measured
                // branch silently stayed legacy for every pair touching such
                // a host. The request still rides the warm-grant creds wire
                // (`OverlayWarmRelayRequest` → `WarmRelayGrant`, whose arm
                // spawns the probe when `netcheck_pending` rides it) — only
                // the CLOCK is independent now.
                _ = netcheck_tick.tick(), if netcheck_enabled => {
                    const NETCHECK_RETRY_DELAY: Duration = Duration::from_secs(30);
                    let now = Instant::now();
                    if reconcile_netcheck_pending(
                        self.outbound.is_closed(),
                        &mut netcheck_pending_since,
                        &mut netcheck_next,
                        now,
                        NETCHECK_PENDING_DEADLINE,
                        NETCHECK_RETRY_DELAY,
                    ) {
                        debug!(
                            retry_in_s = NETCHECK_RETRY_DELAY.as_secs(),
                            "netcheck: pending warm-relay grant expired or interrupted; clearing latch and scheduling bounded retry"
                        );
                    }
                    // B3 — a dialer-role conviction is a DETECTOR: it
                    // requests an immediate re-measure instead of (only)
                    // flipping roles through the latch.
                    if super::dialer::take_probe_request() && netcheck_pending_since.is_none() {
                        info!("netcheck: dialer-role conviction — immediate re-measure scheduled");
                        netcheck_next = now;
                    }
                    if netcheck_pending_since.is_none() && now >= netcheck_next && !self.outbound.is_closed() {
                        if self
                            .outbound
                            .send(ClientMsg::OverlayWarmRelayRequest {})
                            .await
                            .is_ok()
                        {
                            netcheck_pending_since = Some(now);
                            netcheck_next = now + super::netcheck::NETCHECK_INTERVAL;
                            debug!("netcheck: measurement due — creds requested");
                        } else {
                            // Control WS detached: never latch `netcheck_pending_since`,
                            // and pace the next attempt until reattach.
                            netcheck_pending_since = None;
                            netcheck_next = now + Duration::from_secs(30);
                        }
                    }
                    // B3 — keep the coordinator's measured-verdict mirror in
                    // step with the slot (the publish runs off-loop;
                    // freshness expiry must also read as a change).
                    if let Some(coord) = relay.as_mut() {
                        coord.set_relay_band_udp(
                            super::netcheck::current_fresh().and_then(|v| v.relay_band_udp),
                        );
                    }
                },
                Some(wm) = warm_rx.recv() => {
                    let now = Instant::now();
                    let probe_ok = matches!(wm, super::warm_relay::WarmMsg::ProbeOk);
                    // PR-B — grab the leg's conn before `apply` consumes the
                    // message; the coordinator's fast-commit slot mirrors it.
                    let established_conn = match &wm {
                        super::warm_relay::WarmMsg::Established { conn, .. } => Some(conn.clone()),
                        _ => None,
                    };
                    match warm.apply(wm, now) {
                        super::warm_relay::WarmTransition::Established => {
                            let s = warm.status(now);
                            info!(
                                relayed = s.relayed.as_deref().unwrap_or("?"),
                                flavor = s.flavor.as_deref().unwrap_or("?"),
                                cred_expiry_in_s = s.cred_expiry_in_s.unwrap_or(-1),
                                "overlay warm relay: ESTABLISHED — standing allocation live"
                            );
                            // PR-B — arm the anchor fast-commit: the next
                            // single-relay-anchor pair (typically the one a
                            // VPN capture just killed) commits this leg
                            // instead of running the request round-trips.
                            if let Some(r) = relay.as_mut() {
                                r.set_warm_leg(established_conn);
                            }
                        }
                        super::warm_relay::WarmTransition::EstablishFailed => {
                            warn!(
                                detail = warm.status(now).detail.as_deref().unwrap_or("?"),
                                "overlay warm relay: establish failed; retrying on the spacing"
                            );
                        }
                        super::warm_relay::WarmTransition::Lost => {
                            warn!(
                                detail = warm.status(now).detail.as_deref().unwrap_or("?"),
                                "overlay warm relay: LOST — will re-establish when UDP egress returns"
                            );
                            // PR-B — a dead leg must never fast-commit; the
                            // committed pair's own carrier dies on its own
                            // terms (health sweep) and re-requests normally.
                            if let Some(r) = relay.as_mut() {
                                r.set_warm_leg(None);
                            }
                        }
                        super::warm_relay::WarmTransition::ProbeMissed => {
                            info!(
                                detail = warm.status(now).detail.as_deref().unwrap_or("?"),
                                "overlay warm relay: probe missed once — tolerating (2-strike rule)"
                            );
                        }
                        super::warm_relay::WarmTransition::ProbeOk => {}
                    }
                    if probe_ok && srflx_advertised.is_empty() && !warm.grandfather_logged {
                        warm.grandfather_logged = true;
                        info!(
                            "overlay warm relay: srflx is NONE but the warm allocation still \
                             answers — the flow is GRANDFATHERED across the network transition"
                        );
                    }
                    self.warm_relay_status = Some(warm.status(now));
                },
                // Multi-org v2 P1-d — the plane's rebuild steps. Teardown:
                // release every socket-pinning Arc (direct carriers, probes,
                // our DirectCtx view) and ack, so the plane can actually
                // re-bind. Ready: the plane re-bound — run the R3 tail
                // (join → gather → coordinator → install) via the ONE
                // executor, authoritative. `pending()` when not attached.
                pev = async {
                    match plane_events.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<super::carrier_plane::PlaneEvent>>().await,
                    }
                } => {
                    match pev {
                        Some(super::carrier_plane::PlaneEvent::Teardown { ack }) => {
                            let t_arm = Instant::now();
                            self.teardown_direct_carriers(
                                &mut wg, &mut by_node, &mut upgrade_probes,
                                &mut relay, &mut relay_bq, &mut alloc_q, &tun,
                            ).await;
                            // Our view of the old sockets goes too — holding
                            // it would keep the ports alive past the ack.
                            birthday.reset(&self, &mut wg).await;
                            direct_ctx = None;
                            self.shadow(|s| s.mon.on_local_rebuild());
                            let _ = ack.send(()).await;
                            warn_if_slow("arm:plane_teardown", t_arm);
                        }
                        Some(super::carrier_plane::PlaneEvent::Ready) => {
                            pending_rebuild = Some("plane-rebind");
                            last_rebuild = None;
                        }
                        None => {
                            // The plane is gone (test teardown) — stop polling.
                            plane_events = None;
                        }
                    }
                },
                // Phase A — an authenticated inbound direct handshake initiation
                // forwarded by a demux loop (a NAT'd client dialing our public
                // endpoint, or a peer roaming to a new port). `pending()` when
                // the public-direct tier is off, so this branch is inert on the
                // fleet default.
                maybe_init = async {
                    match direct_events.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<crate::overlay::wg::DirectInbound>>().await,
                    }
                } => {
                    if let Some(inb) = maybe_init {
                        let t_arm = Instant::now();
                        birthday.reconcile(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                        self.handle_direct_inbound(
                            &mut wg, &mut by_node, &mut relay, &tun,
                            &current_peers, &mut upgrade_probes,
                            &mut relay_bq, inb,
                        ).await;
                        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                        warn_if_slow("arm:direct_inbound", t_arm);
                    }
                },
                evt = events.recv() => match evt {
                    // rc.307 (B) — a fresh control-WS session re-binding this
                    // persistent runtime: swap the sender, re-join (the server
                    // replies with a full netmap → the authoritative reconcile
                    // arm below), re-advertise srflx (the server's copy may not
                    // survive the re-join, and the keepalive only re-trickles
                    // on a CHANGE). Carriers/TUN/WG stay untouched — that is
                    // the point.
                    Some(OverlayEvent::ControlDetached) => {
                        self.control_ws_attached.store(false, std::sync::atomic::Ordering::Relaxed);
                        post_join_retry = None;
                        post_join_retry_attempt = 0;
                        post_store_retry.reset();
                        netcheck_pending_since = None;
                        if control_detached_at.is_none() {
                            control_detached_at = Some(Instant::now());
                            info!("overlay: control-WS detached — entering offline continuity window");
                        }
                    }
                    Some(OverlayEvent::ControlDetachedAt(at)) => {
                        self.control_ws_attached.store(false, std::sync::atomic::Ordering::Relaxed);
                        post_join_retry = None;
                        post_join_retry_attempt = 0;
                        post_store_retry.reset();
                        netcheck_pending_since = None;
                        match &mut control_detached_at {
                            Some(prev) => {
                                if at < *prev {
                                    *prev = at;
                                }
                            }
                            None => {
                                control_detached_at = Some(at);
                                info!("overlay: control-WS detached — entering offline continuity window");
                            }
                        }
                    }
                    Some(OverlayEvent::JoinRefused { retryable }) => {
                        if control_detached_at.is_none() {
                            control_detached_at = Some(Instant::now());
                            info!(
                                retryable,
                                "overlay: join refused on live control-WS — entering offline continuity window"
                            );
                        }
                        if retryable {
                            let delay = post_store_retry.next_delay();
                            post_join_retry = Some(Box::pin(tokio::time::sleep(delay)));
                        } else {
                            post_join_retry = None;
                        }
                    }
                    Some(OverlayEvent::Reattach { outbound }) => {
                        let t_arm = Instant::now();
                        if control_detached_at.is_none() {
                            control_detached_at = Some(t_arm);
                        }
                        post_join_retry = None;
                        post_join_retry_attempt = 0;
                        post_store_retry.reset();
                        netcheck_pending_since = None;
                        path_trials.reset_observation(crate::localapi::PathTrialResetReason::Reattach);
                        path_trial::clear_observation_view(&self.peer_view,path_trials.observation_runtime_id());
                        server_path_trial_v1 = false;
                        server_org_discovery = false; // await explicit support on the NEW full netmap
                        server_org_fallback = false;
                        server_org_loss = false;
                        if let Some(r) = relay.as_mut() {
                            r.set_org_only_backbone_preferred(false);
                        }
                        prefer.server_wants = false;
                        org_discovery.invalidate(); // old WS replies cannot refresh metadata
                        self.outbound.swap(outbound);
                        // Join-send failure = the new session died within ms.
                        // NEVER exit here (a rapid double-flap must not kill
                        // the persistent runtime) — stay detached; the next
                        // Reattach retries.
                        if self
                            .outbound
                            .send(self.make_join(advertised.clone()))
                            .await
                            .is_err()
                        {
                            warn!("overlay: reattach join failed; awaiting the next session");
                        } else {
                            self.control_ws_attached.store(true, std::sync::atomic::Ordering::Relaxed);
                            info!("overlay: control-WS reattached — re-joined with carriers intact");
                        }
                        // srflx restore: the re-join's server-side rehydrate
                        // WIPED srflx_endpoints. The keepalive task owns the
                        // EVOLVING advert — signal it; only when it doesn't
                        // exist fall back to the startup snapshot.
                        if srflx_keepalive.is_some() {
                            srflx_reattach_tx.send_modify(|n| *n += 1);
                        } else if !srflx_advertised.is_empty() {
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlaySrflx {
                                    candidates: srflx_advertised.clone(),
                                    nat: srflx_my_nat.clone(),
                                    udp_dialer_ok: Some(super::dialer::advertised_dialer_ok()),
                                })
                                .await;
                        }
                        if let Some(r) = relay.as_mut() {
                            // A grant lost in flight (WS died between request
                            // and grant) would park its pair FOREVER now that
                            // the coordinator outlives sessions — `is_tracking`
                            // dedupes every later request. Forget ungranted
                            // pendings; the next netmap/sweep re-requests.
                            let dropped = r.forget_ungranted_pending();
                            if dropped > 0 {
                                info!(dropped, "overlay: reattach — re-requesting relays whose grant was lost in flight");
                            }
                            // The rehydrate also replaced our endpoints with
                            // the join's LAN-only list, wiping every LIVE
                            // relayed address (surviving allocations don't
                            // re-allocate, so nothing would re-trickle them).
                            // Restore the full union; per-connection FIFO
                            // guarantees it lands AFTER the join's rehydrate.
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlayEndpoints {
                                    candidates: r.all_endpoints(),
                                })
                                .await;
                        }
                        // NB: peers see our endpoints wiped-then-restored and
                        // clear their path-monitor evidence for us twice
                        // (`direct_endpoints_changed`) — harmless, converges.
                        warn_if_slow("arm:reattach", t_arm);
                    }
                    // Re-sync: a full netmap is the reconcile point — today it
                    // arrives on every rc.307 re-join (reattach), and the arm
                    // below applies it AUTHORITATIVELY against live state.
                    Some(OverlayEvent::ExitServerIps(ips)) => {
                        self.exit_server_ips = ips;
                        self.reconcile_exit_routing(
                            &mut wg,
                            &tun,
                            &by_node,
                            &current_peers,
                            &mut exit_state,
                        )
                        .await;
                    }
                    Some(OverlayEvent::CachedNetmap { .. }) => {
                        debug!("overlay: ignoring late CachedNetmap after netmap already active");
                    }
                    Some(OverlayEvent::SelfName { node_id, revision, name }) => {
                        if SelfNameUpdate::parse(node_id, &revision, name).is_some_and(|update| update.apply(&mut network)) {
                            if let Some(names) = &dns_names {
                                sync_name_map(names, &current_peers, network.self_name.as_deref(), self_v4).await;
                            }
                            if let Some(status) = &mut self.dns_status {
                                status.self_name = network.self_name.clone();
                                status.self_name_revision = network.self_name_revision.clone();
                            }
                            if let Some(view) = &self.peer_view {
                                view.send_modify(|view| view.dns = self.dns_status.clone());
                            }
                            if !awaiting_first_live_netmap {
                                self.emit_netmap_snapshot(
                                    &self_ip,
                                    &network,
                                    &current_peers,
                                    applied_auth_revision,
                                    true,
                                    false,
                                    &learned_cache_endpoints,
                                );
                            }
                            info!(node_id = %node_id, revision = %revision, name = ?network.self_name,
                                "overlay: applied self DNS name metadata without rebuilding the data plane");
                        }
                    }
                    Some(OverlayEvent::Netmap { self_ip: new_self_ip, network: new_network, peers, org_relay_discovery, path_trial_v1 }) => {
                        let t_arm = Instant::now();
                        let old_network = network.clone();
                        let first_live_after_cache = awaiting_first_live_netmap;
                        if !accept_netmap_version(
                            &mut applied_netmap_epoch,
                            &mut applied_auth_revision,
                            0,
                            new_network.auth_revision,
                        ) {
                            debug!(
                                incoming_auth_revision = new_network.auth_revision,
                                applied_auth_revision,
                                "overlay: ignoring stale full netmap with older auth_revision"
                            );
                            if control_detached_at.is_some() && post_join_retry.is_none() {
                                let delay = join_retry_delay(post_join_retry_attempt);
                                post_join_retry_attempt = post_join_retry_attempt.saturating_add(1);
                                post_join_retry = Some(Box::pin(tokio::time::sleep(delay)));
                            }
                            continue;
                        }
                        awaiting_first_live_netmap = false;
                        exit_state.awaiting_first_live_netmap = false;
                        // A full netmap is an authoritative full-table replacement
                        // for the newly attached control-WS session (possibly on a
                        // pod whose wall clock is slightly behind the previous pod
                        // at the same `auth_revision`). Re-anchor the session's
                        // delta epoch baseline so subsequent deltas on this
                        // session are never rejected against the old pod's clock.
                        applied_netmap_epoch = 0;
                        peer_netmap_versions = peers
                            .iter()
                            .map(|p| (p.node_id, (applied_auth_revision, 0)))
                            .collect();
                        self.control_ws_attached.store(true, std::sync::atomic::Ordering::Relaxed);
                        control_detached_at = None;
                        cached_offline_deadline = None;
                        offline_continuity_expired = false;
                        post_join_retry = None;
                        post_join_retry_attempt = 0;
                        post_store_retry.reset();
                        // A re-join can only reconcile onto the SAME identity.
                        // A different self_ip (re-enroll / tenant renumber) or
                        // subnet CIDR (netmask/NAT guard baked from the first
                        // netmap) needs a full rebuild — exit so the agent
                        // spawns a fresh runtime. MagicDNS domain / nameserver
                        // changes (e.g. entering or leaving receive-only
                        // containment) are applied in-place below so the
                        // authoritative netmap is applied and acknowledged
                        // immediately without a 25 s respawn stall.
                        if new_network.central_relay_denied != network.central_relay_denied {
                            info!(denied = new_network.central_relay_denied,
                                "overlay: this device's zone changed what it may relay through — exiting for a clean rebuild");
                            break;
                        }
                        if new_self_ip != self_ip || new_network.cidr != network.cidr {
                            warn!(old = %self_ip, new = %new_self_ip,
                                "overlay: re-join returned a different identity/network — exiting for a clean rebuild");
                            break;
                        }
                        merge_self_name(&mut network, &new_network);
                        network.cidrs = new_network.cidrs.clone();
                        let updated_nat_cidrs: Vec<String> = if network.cidrs.is_empty() {
                            vec![network.cidr.clone()]
                        } else {
                            network.cidrs.clone()
                        };
                        crate::overlay_footprint::note_v4_nets(&updated_nat_cidrs);
                        network.magic_domain = new_network.magic_domain.clone();
                        network.nameservers = new_network.nameservers.clone();
                        network.self_receive_only = new_network.self_receive_only;
                        network.auth_revision = applied_auth_revision;
                        network.network_id = new_network.network_id;
                        network.offline_cap_keys = new_network.offline_cap_keys.clone();
                        network.offline_caps_not_before_ms = new_network.offline_caps_not_before_ms;
                        network.offline_max_age_s = new_network.offline_max_age_s;
                        let next_dns_upstream = network
                            .nameservers
                            .iter()
                            .find_map(|s| dns::parse_upstream(s))
                            .unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)));
                        let next_dns_magic: Option<String> = network
                            .magic_domain
                            .as_deref()
                            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                            .filter(|d| !d.is_empty());
                        if next_dns_magic != dns_magic || next_dns_upstream != dns_upstream {
                            info!(
                                old_magic = ?dns_magic,
                                new_magic = ?next_dns_magic,
                                old_upstream = %dns_upstream,
                                new_upstream = %next_dns_upstream,
                                "overlay: applying MagicDNS/upstream change in-place"
                            );
                            if let Some(mut l) = dns_ladder.take() {
                                l.shutdown();
                            }
                            if let Some(h) = dns_task.take() {
                                h.abort();
                                let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
                            }
                            dns_bound_rx = None;
                            dns_bound = false;
                            dns_names = None;
                            dns_os_configure_sent = false;
                            dns_magic = next_dns_magic;
                            dns_upstream = next_dns_upstream;
                            if let Some(magic_domain) = dns_magic.clone() {
                                let names: dns::NameMap =
                                    Arc::new(tokio::sync::RwLock::new(HashMap::new()));
                                let (bound_tx, mut bound_rx) = tokio::sync::watch::channel(false);
                                dns_bound_rx = Some(bound_rx.clone());
                                dns_task = Some(tokio::spawn(dns::run(
                                    dns::DnsConfig {
                                        bind: SocketAddr::new(self_v4.into(), 53),
                                        magic_domain: magic_domain.clone(),
                                        upstream: dns_upstream,
                                        names: names.clone(),
                                        services: dns_services.clone(),
                                        answer_aaaa: crate::env::node_env("DNS_AAAA").as_deref()
                                            != Some("0"),
                                    },
                                    bound_tx,
                                )));
                                // Local UDP bind completes in microseconds; keep the
                                // wait short so an occupied `:53` never burns the 5 s
                                // containment ack barrier (the late-bind tick picks up
                                // delayed binds).
                                dns_bound = tokio::time::timeout(Duration::from_millis(250), async {
                                    loop {
                                        if *bound_rx.borrow_and_update() {
                                            return true;
                                        }
                                        if bound_rx.changed().await.is_err() {
                                            return false;
                                        }
                                    }
                                })
                                .await
                                .unwrap_or(false);
                                dns_ladder = Some(dns_hosts::Ladder::new(
                                    magic_domain,
                                    crate::env::node_env("MAGICDNS_HOSTS").as_deref() == Some("1"),
                                ));
                                dns_names = Some(names);
                            }
                            let next_exit_dns_target = if dns_magic.is_some() {
                                self_v4
                            } else {
                                match dns_upstream.ip() {
                                    IpAddr::V4(v4) => v4,
                                    IpAddr::V6(_) => Ipv4Addr::new(1, 1, 1, 1),
                                }
                            };
                            let unsteer_exit_magic = reset_exit_dns_for_transition(
                                &mut exit_state,
                                dns_magic.clone(),
                                Some(next_exit_dns_target),
                                dns_bound,
                            );
                            os_dns_split_gen = os_dns_split_gen.wrapping_add(1);
                            if let Some(magic_domain) = dns_magic.clone()
                                && dns_bound
                            {
                                dns_os_configure_sent = true;
                                let _ = os_dns_tx.send(OsDnsOp::ConfigureSplit {
                                    generation: os_dns_split_gen,
                                    self_v4,
                                    magic_domain,
                                    link: tun.os_name(),
                                    unsteer_exit_magic,
                                });
                            } else {
                                let _ = os_dns_tx.send(OsDnsOp::RevertSplit {
                                    unsteer_exit_magic,
                                });
                            }
                            self.dns_status = dns_magic.clone().map(|magic_domain| DnsStatus {
                                self_name: network.self_name.clone(),
                                self_name_revision: network.self_name_revision.clone(),
                                magic_domain,
                                resolver_bound: dns_bound,
                                os_steer_active: false,
                                upstream: dns_upstream.to_string(),
                                answer_aaaa: crate::env::node_env("DNS_AAAA").as_deref()
                                    != Some("0"),
                                os_steer_bypassed: None,
                            });
                        } else if let Some(status) = &mut self.dns_status {
                            status.self_name = network.self_name.clone();
                            status.self_name_revision = network.self_name_revision.clone();
                        }
                        if first_live_after_cache
                            || new_network.stun_urls != network.stun_urls
                            || new_network.strict_stun != network.strict_stun
                        {
                            let prev_srflx_stun = self.srflx_stun_urls(&network);
                            let server_stun_changed =
                                first_live_after_cache || new_network.stun_urls != network.stun_urls;
                            network.stun_urls = new_network.stun_urls.clone();
                            network.strict_stun = new_network.strict_stun;
                            if server_stun_changed
                                && let Some(r) = relay.as_mut()
                            {
                                r.set_coturn_ips(
                                    direct::resolve_stun_worker_ips(&network.stun_urls).await,
                                );
                            }
                            let next_srflx_stun = self.srflx_stun_urls(&network);
                            if first_live_after_cache || next_srflx_stun != prev_srflx_stun {
                                info!(
                                    old = ?prev_srflx_stun,
                                    new = ?next_srflx_stun,
                                    first_live_after_cache,
                                    "overlay: full netmap updating srflx discovery"
                                );
                                if let Some(h) = srflx_keepalive.take() {
                                    h.abort();
                                    let _ = h.await;
                                }
                                srflx_advertised.clear();
                                let gathered = self
                                    .reconfigure_srflx_on_stun_change(
                                        &mut direct_ctx,
                                        &next_srflx_stun,
                                        stun_sink.as_ref(),
                                    )
                                    .await;
                                srflx_stun_server = gathered.stun_server;
                                srflx_advertised = gathered.advertised;
                                srflx_my_nat = gathered.my_nat;
                                if let Some(r) = relay.as_mut() {
                                    r.set_udp_relay_ok(!srflx_advertised.is_empty());
                                }
                                let next_net_key = compute_runtime_network_key(
                                    direct_ctx.as_ref(),
                                    &base_endpoints,
                                    &srflx_advertised,
                                );
                                if demotion_book.set_network_key(next_net_key) {
                                    info!(
                                        network_key = %demotion_book.network_key_hash(),
                                        "overlay relay: network key changed after srflx reconfigure — cleared local relay demotions"
                                    );
                                }
                                srflx_keepalive = if next_srflx_stun.is_empty() {
                                    None
                                } else if let Some(plane) = &self.carrier_plane {
                                    spawn_plane_srflx_forwarder(
                                        plane.subscribe_srflx_for(&srflx_owner_key),
                                        self.outbound.clone(),
                                        srflx_reattach_tx.subscribe(),
                                        self_v4,
                                    )
                                } else {
                                    spawn_srflx_keepalive(
                                        &direct_ctx,
                                        srflx_stun_server,
                                        stun_sink.clone(),
                                        &next_srflx_stun,
                                        &srflx_advertised,
                                        &srflx_my_nat,
                                        self.outbound.clone(),
                                        srflx_reattach_tx.subscribe(),
                                        self.keypair.secret.to_bytes().to_vec(),
                                    )
                                };
                            }
                        }
                        if first_live_after_cache
                            && matches!(self.mode, CarrierMode::Relay)
                            && !network.central_relay_denied
                            && (srflx_advertised.is_empty() || super::direct::derp_floor_enabled())
                            && let Some(r) = relay.as_mut()
                            && !r.has_derp_mux()
                            && let Some(mux) = derp_factory.take().map(|f| f())
                        {
                            r.set_derp_mux(mux);
                        }
                        #[cfg(test)]
                        {
                            let me = self.keypair.public.to_bytes();
                            let stall = TEST_NETMAP_STALL
                                .lock()
                                .unwrap()
                                .filter(|(k, _)| *k == me)
                                .map_or(0, |(_, ms)| ms);
                            if stall > 0 {
                                tokio::time::sleep(Duration::from_millis(stall)).await;
                            }
                        }
                        path_trials.reset_observation(crate::localapi::PathTrialResetReason::FullNetmap);
                        path_trial::clear_observation_view(&self.peer_view,path_trials.observation_runtime_id());
                        server_path_trial_v1 = path_trial_v1;
                        server_org_discovery = org_relay_discovery;
                        server_org_fallback = new_network.org_relay_fallback_v1;
                        server_org_loss = new_network.org_relay_loss_v1;
                        if let Some(r) = relay.as_mut() {
                            r.set_org_only_backbone_preferred(
                                self.org_primary
                                    && super::direct::org_relay_enabled()
                                    && server_org_discovery
                                    && server_org_fallback,
                            );
                        }
                        prefer.server_wants = new_network.path_quality_v1;
                        network.relay_probe_targets = new_network.relay_probe_targets.clone();
                        network.backbone_probe_targets = new_network.backbone_probe_targets.clone();
                        backbone_policy = super::orgrelay::backbone::configured_local_policy();
                        probe_targets_tx.send_replace(super::orgrelay::prober::targets_from_wire(
                            &new_network.relay_probe_targets,
                            &new_network.backbone_probe_targets,
                            backbone_policy.as_ref(),
                        ));
                        probe_updates.reset_full(&probe_targets_tx.borrow(), &peers, new_network.auth_revision);
                        let positive: HashSet<_> = peers.iter().filter(|p| p.reachable && current_peers.get(&p.node_id).is_some_and(|old|
                            !old.reachable || org_peer_identity(old) != org_peer_identity(p)
                                || direct_endpoints_changed(old, p) || (!old.supports_org_relay && p.supports_org_relay)
                                || (!old.backbone_only && p.backbone_only)
                        )).map(|p| p.node_id).collect();
                        // Narrow generic TURN backoff resets: entering `backbone_only`
                        // (or any peer that is `backbone_only`) must NOT clear TURN
                        // request backoff back to 0 s.
                        let generic_backoff_reset: HashSet<_> = peers.iter().filter(|p| p.reachable && !p.backbone_only && current_peers.get(&p.node_id).is_some_and(|old|
                            !old.reachable || org_peer_identity(old) != org_peer_identity(p)
                                || direct_endpoints_changed(old, p) || old.backbone_only
                        )).map(|p| p.node_id).collect();
                        org_discovery.invalidate(); // authoritative membership / key / ACL reconciliation
                        let old_peers = std::mem::take(&mut current_peers);
                        current_peers = peers.iter().map(|p| (p.node_id, p.clone())).collect();
                        for (nid, old) in &old_peers {
                            if current_peers.get(nid).and_then(org_peer_identity)
                                != org_peer_identity(old)
                            {
                                invalidate_org_bind_identity(nid, &mut org_q, &mut relay);
                            }
                        }
                        if let Some(r) = relay.as_mut() {
                            for nid in &generic_backoff_reset {
                                r.reset_generic_request_backoff(nid);
                            }
                        }
                        // P4 — refresh per-source ingress rules from the netmap
                        // the server just shaped for us.
                        birthday.reconcile(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                        wg.sync_peer_ingress(&current_peers);
                        // rc.225 — a peer whose direct endpoints changed gets a
                        // clean slate: its old strike counts were measured
                        // against dial conditions that no longer exist.
                        for p in &peers {
                            if let Some(old) = old_peers.get(&p.node_id)
                                && direct_endpoints_changed(old, p)
                            {
                                // P3 PR-A — same clean slate in the monitor
                                // (penalties, strikes AND quality — F1).
                                self.shadow(|s| s.mon.on_endpoint_change(&p.node_id));
                                debug!(peer = %p.node_id, "overlay: peer's direct endpoints changed — cleared its path-monitor evidence");
                            }
                        }
                        // The full netmap is AUTHORITATIVE: anything we still
                        // hold that it does not list is gone — released, or
                        // ACL'd out.
                        //
                        // LIVE since rc.307 (B): the runtime persists across
                        // control-WS sessions, and every `Reattach` re-join is
                        // answered with a full netmap that lands HERE — this
                        // arm is the reconcile that replaces the old
                        // rebuild-from-empty ("a peer vanished while we were
                        // away" is now covered by the prune below; endpoint
                        // changes by `direct_endpoints_changed` + upsert).
                        // (Kept verbatim from its #278 "defensive" era, whose
                        // comment predicted exactly this use: "a re-join that
                        // keeps the connection".)
                        //
                        // MEMBERSHIP, not presence: P9 ghost rows are still
                        // LISTED (with `reachable = false`), so they are not
                        // pruned — an offline peer keeps its carrier and comes
                        // back without a rebuild. Only a peer the server dropped
                        // from the netmap entirely — released, or ACL'd out — is
                        // torn down here.
                        //
                        // Collect first: the diff holds borrows of `by_node`,
                        // `upgrade_probes` and `current_peers` that must end
                        // before the loop takes them mutably.
                        let mut vanished: Vec<ObjectId> = by_node
                            .keys()
                            .chain(upgrade_probes.keys())
                            .filter(|id| !current_peers.contains_key(id))
                            .copied()
                            .collect();
                        vanished.sort_unstable();
                        vanished.dedup();
                        if !vanished.is_empty() {
                            info!(pruned = vanished.len(), listed = current_peers.len(),
                                "overlay: full netmap prune");
                        }
                        // Prune BEFORE install_peers so a stale peer and the new
                        // owner of its address are never both installed.
                        for nid in vanished {
                            self.evict_peer(
                                nid, &mut wg, &mut by_node, &tun, &mut relay, &mut relay_bq,
                                &mut alloc_q, &mut upgrade_probes, &mut current_peers,
                                &mut relay_refresh_cooldown,
                            ).await;
                            path_trials.on_peer_evicted(nid, &self);
                        }
                        if let Some(names) = &dns_names { sync_name_map(names, &current_peers, network.self_name.as_deref(), self_v4).await; }
                        self.retire_forbidden_backbone_carriers(
                            &mut wg, &mut by_node, &tun, &mut relay, &mut relay_bq,
                            &mut alloc_q, &mut upgrade_probes, &current_peers,
                        ).await;
                        path_trials.retire_forbidden_direct_shadows(
                            &self, &mut wg, &current_peers, &mut by_node,
                        ).await;
                        request_org_fallbacks_inner(
                            self.org_primary && super::direct::org_relay_enabled() && server_org_discovery && server_org_fallback,
                            &by_node, &current_peers, &mut relay, Instant::now(), Some(&positive),
                        ).await;
                        let t0 = Instant::now();
                        if self.note_prefer_relay_rows(&prefer, &peers) {
                            fast_reupgrade_until = Some(Instant::now() + prefer_relay::WITHDRAWN_WALK);
                        }
                        self.install_peers(&mut wg, &mut by_node, &mut relay, &tun, &peers, direct_ctx.as_ref(), &mut upgrade_probes, &mut relay_bq, "netmap").await;
                        warn_if_slow("install_peers(netmap)", t0);
                        self.enforce_prefer_relay(&mut prefer, &mut wg, &mut by_node, &mut relay, &tun, &current_peers, &mut relay_bq, &mut upgrade_probes).await;
                        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                        learned_cache_endpoints.retain(|k, _| {
                            current_peers
                                .iter()
                                .any(|(nid, p)| !p.backbone_only && nid.to_hex() == *k)
                        });
                        let urgent_flush = super::netmap_cache::is_authority_reducing(
                            &old_network,
                            &old_peers,
                            &network,
                            &current_peers,
                        );
                        self.emit_netmap_snapshot(
                            &self_ip,
                            &network,
                            &current_peers,
                            applied_auth_revision,
                            true,
                            urgent_flush,
                            &learned_cache_endpoints,
                        );
                        if applied_auth_revision > 0 || applied_netmap_epoch > 0 {
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlayNetmapAck {
                                    epoch: applied_netmap_epoch,
                                    auth_revision: applied_auth_revision,
                                })
                                .await;
                        }
                        warn_if_slow("arm:netmap", t_arm);
                    }
                    Some(OverlayEvent::NetmapDelta { epoch, auth_revision, mut upserts, mut removes }) => {
                        if offline_continuity_expired || awaiting_first_live_netmap {
                            debug!("overlay: ignoring netmap_delta before authoritative full netmap; awaiting full netmap");
                            continue;
                        }
                        let prev_auth_revision = applied_auth_revision;
                        let mut positive: HashSet<_> = upserts.iter().filter(|p| positive_peer_hint(
                            p, peer_netmap_versions.get(&p.node_id).copied(), applied_auth_revision, epoch, auth_revision,
                        )).map(|p| p.node_id).collect();
                        if !filter_netmap_delta_by_peer(
                            &mut applied_netmap_epoch,
                            &mut applied_auth_revision,
                            &mut peer_netmap_versions,
                            epoch,
                            auth_revision,
                            &mut upserts,
                            &mut removes,
                        ) {
                            debug!(
                                incoming_epoch = epoch,
                                incoming_auth_revision = auth_revision,
                                applied_netmap_epoch,
                                applied_auth_revision,
                                "overlay: ignoring stale or out-of-order netmap_delta"
                            );
                            continue;
                        }
                        let urgent_flush = super::netmap_cache::delta_is_authority_reducing(
                            &current_peers,
                            &upserts,
                            &removes,
                        );
                        positive.retain(|id| upserts.iter().any(|p| p.node_id == *id && p.reachable));
                        let relay_hints = probe_updates.delta(epoch, auth_revision, &upserts, &removes);
                        let relay_changed = !relay_hints.is_empty();
                        for (id, serial) in relay_hints {
                            reactive_probes.request(id, serial);
                        }
                        path_trials.reset_observation(crate::localapi::PathTrialResetReason::NetmapDelta);
                        path_trial::clear_observation_view(&self.peer_view,path_trials.observation_runtime_id());
                        let t_arm = Instant::now();
                        // Multi-org P2a — REMOVES FIRST. The tenant-block
                        // renumber (P2b) re-IPs a node as a `remove(id) +
                        // upsert(id, new_ip)` pair in ONE delta; with the old
                        // upserts-first order the freshly-upserted peer was
                        // immediately evicted by its own remove — the pair
                        // netted to "peer gone". Removes-first makes the pair
                        // a genuine re-IP primitive (evict old → clean
                        // install new); disjoint-id deltas are order-blind.
                        for node_id in removes.iter().copied() {
                            invalidate_org_bind_identity(&node_id, &mut org_q, &mut relay);
                            self.evict_peer(
                                node_id, &mut wg, &mut by_node, &tun, &mut relay, &mut relay_bq,
                                &mut alloc_q, &mut upgrade_probes, &mut current_peers,
                                &mut relay_refresh_cooldown,
                            ).await;
                            path_trials.on_peer_evicted(node_id, &self);
                        }
                        let mut generic_backoff_reset: HashSet<ObjectId> = HashSet::new();
                        for p in &upserts {
                            if current_peers.get(&p.node_id).is_some_and(|old|
                                org_peer_identity(old) != org_peer_identity(p))
                            {
                                invalidate_org_bind_identity(&p.node_id, &mut org_q, &mut relay);
                            }
                            // rc.225 — endpoint change ⇒ clean cooldown slate
                            // (see the Netmap arm / `direct_endpoints_changed`).
                            if let Some(old) = current_peers.insert(p.node_id, p.clone()) {
                                if !old.backbone_only && p.backbone_only && p.reachable {
                                    positive.insert(p.node_id);
                                }
                                if p.reachable
                                    && !p.backbone_only
                                    && (!old.reachable
                                        || org_peer_identity(&old) != org_peer_identity(p)
                                        || direct_endpoints_changed(&old, p)
                                        || old.backbone_only)
                                {
                                    generic_backoff_reset.insert(p.node_id);
                                }
                                if direct_endpoints_changed(&old, p) {
                                    // P3 PR-A — same clean slate in the monitor
                                    // (penalties, strikes AND quality — F1).
                                    self.shadow(|s| s.mon.on_endpoint_change(&p.node_id));
                                    debug!(peer = %p.node_id, "overlay: peer's direct endpoints changed — cleared its path-monitor evidence");
                                }
                            } else if p.reachable && !p.backbone_only {
                                generic_backoff_reset.insert(p.node_id);
                            }
                        }
                        org_discovery.reconcile_delta(&current_peers, &removes);
                        birthday.reconcile(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                        // P4 — a delta can change a peer's grant without any
                        // install/removal, so the table is resynced here too.
                        wg.sync_peer_ingress(&current_peers);
                        if relay_changed {
                            // ORG fallback may retry across peers when an ORG relay
                            // target changed, but generic TURN backoff must NOT be
                            // wiped to 0 s on generic `relay_changed` or `backbone_only`.
                            positive.extend(current_peers.keys().copied());
                        }
                        if let Some(r) = relay.as_mut() {
                            for nid in &generic_backoff_reset {
                                r.reset_generic_request_backoff(nid);
                            }
                        }
                        self.retire_forbidden_backbone_carriers(
                            &mut wg, &mut by_node, &tun, &mut relay, &mut relay_bq,
                            &mut alloc_q, &mut upgrade_probes, &current_peers,
                        ).await;
                        path_trials.retire_forbidden_direct_shadows(
                            &self, &mut wg, &current_peers, &mut by_node,
                        ).await;
                        // Run before install_peers: this delta must not create
                        // an ordinary pending request and immediately use it
                        // as evidence for bypassing its own initial grace.
                        request_org_fallbacks_inner(
                            self.org_primary && super::direct::org_relay_enabled() && server_org_discovery && server_org_fallback,
                            &by_node, &current_peers, &mut relay, Instant::now(), Some(&positive),
                        ).await;
                        let t0 = Instant::now();
                        // The server's prefer-relay verdict rides the rows:
                        // read before the walk (a withdrawn verdict lets this
                        // walk probe direct), enforced after it.
                        if self.note_prefer_relay_rows(&prefer, &upserts) {
                            fast_reupgrade_until = Some(Instant::now() + prefer_relay::WITHDRAWN_WALK);
                        }
                        self.install_peers(&mut wg, &mut by_node, &mut relay, &tun, &upserts, direct_ctx.as_ref(), &mut upgrade_probes, &mut relay_bq, "delta").await;
                        warn_if_slow("install_peers(delta)", t0);
                        self.enforce_prefer_relay(&mut prefer, &mut wg, &mut by_node, &mut relay, &tun, &current_peers, &mut relay_bq, &mut upgrade_probes).await;
                        if let Some(names) = &dns_names { sync_name_map(names, &current_peers, network.self_name.as_deref(), self_v4).await; }
                        self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                        network.auth_revision = applied_auth_revision;
                        for nid in &removes {
                            learned_cache_endpoints.remove(&nid.to_hex());
                        }
                        self.emit_netmap_snapshot(
                            &self_ip,
                            &network,
                            &current_peers,
                            applied_auth_revision,
                            true,
                            urgent_flush,
                            &learned_cache_endpoints,
                        );
                        // B3 — Emit `OverlayNetmapAck` on `NetmapDelta` only when
                        // `auth_revision` advances (`applied_auth_revision > prev_auth_revision`)
                        // so routine `endpoints` / `srflx` trickle deltas do not cause
                        // O(N) MongoDB write amplification across the mesh.
                        if applied_auth_revision > prev_auth_revision {
                            let _ = self
                                .outbound
                                .send(ClientMsg::OverlayNetmapAck {
                                    epoch: applied_netmap_epoch,
                                    auth_revision: applied_auth_revision,
                                })
                                .await;
                        }
                        warn_if_slow("arm:netmap_delta", t_arm);
                    }
                    Some(OverlayEvent::RelayGrant { peer_node_id, ice_servers, pair_key }) => {
                        if current_peers.get(&peer_node_id).is_some_and(|p| p.backbone_only) {
                            alloc_q.invalidate(&peer_node_id);
                            if let Some(r) = relay.as_mut() {
                                r.clear_non_backbone_state(&peer_node_id);
                            }
                            debug!(
                                peer = %peer_node_id,
                                "overlay relay: ignoring TURN RelayGrant for backbone_only peer"
                            );
                            continue;
                        }
                        let t_arm = Instant::now();
                        if let Some(r) = relay.as_mut() {
                            // rc.218 — the DNS + TURN allocate no longer runs
                            // inline (it stalled the data plane for seconds on a
                            // hostile corp path — see `RelayAllocQueue`). Stash
                            // the creds sync, spawn the allocate, and let the
                            // `alloc_rx` arm commit the result. LAST GRANT WINS:
                            // re-stamping supersedes any in-flight allocate for
                            // this peer (its completion drops on epoch mismatch),
                            // and `grant_accept` requiring a `pending` slot drops
                            // grants for peers already torn down.
                            if let Some((ice, pair_key)) = r.grant_accept(peer_node_id, ice_servers, pair_key) {
                                let epoch = alloc_q.stamp(peer_node_id);
                                let tx = alloc_q.tx.clone();
                                tokio::spawn(async move {
                                    let conn = RelayCoordinator::allocate_for_pair(&ice, &pair_key).await;
                                    let _ = tx.send(AllocDone { epoch, node_id: peer_node_id, conn }).await;
                                });
                            }
                        }
                        warn_if_slow("arm:relay_grant", t_arm);
                    }
                    // C4 stage 1 — warm-allocation creds arrived: allocate
                    // over TURN/UDP off-loop (UDP-or-nothing — a TCP "warm"
                    // allocation would just be today's TURNS fallback), and
                    // let the warm_rx arm commit the outcome.
                    Some(OverlayEvent::WarmRelayGrant { ice_servers }) => {
                        // Phase B — a due netcheck rode this grant: spawn the
                        // DEDICATED probe allocation (never the warm leg —
                        // its relayed address is dialed by real peers) and
                        // publish the measured vector. Runs alongside the
                        // warm machinery below; allocation failure publishes
                        // an honest partial (relay_band unmeasured).
                        if netcheck_pending_since.take().is_some() {
                            netcheck_next = Instant::now() + super::netcheck::NETCHECK_INTERVAL;
                            let stun_udp = !srflx_advertised.is_empty();
                            let nat = srflx_my_nat.clone();
                            let derp_ws_ok = relay
                                .as_ref()
                                .map(|r| r.derp_ws_alive())
                                .unwrap_or(false);
                            let own_ips: Vec<std::net::IpAddr> = srflx_advertised
                                .iter()
                                .filter_map(|e| e.parse::<SocketAddr>().ok())
                                .map(|a| a.ip())
                                .collect();
                            let creds = super::relay_link::turn_creds(&ice_servers);
                            let advert_tx = self.outbound.clone();
                            tokio::spawn(async move {
                                let alloc = match (&creds, stun_udp) {
                                    (Some((urls, user, cred)), true) => {
                                        let udp = super::warm_relay::udp_turn_urls(urls);
                                        match crate::transport::relay::allocate_relay_from_ice_tiered(
                                            &udp, user, cred, false,
                                        )
                                        .await
                                        {
                                            Ok(c) => {
                                                let conn: std::sync::Arc<
                                                    dyn crate::transport::relay::RelayConn,
                                                > = std::sync::Arc::new(c);
                                                conn.local_addr().ok().map(|r| (conn, r))
                                            }
                                            Err(e) => {
                                                debug!(%e, "netcheck: probe allocation failed — relay_band unmeasured");
                                                None
                                            }
                                        }
                                    }
                                    _ => None,
                                };
                                super::netcheck::run_measurement(
                                    stun_udp, nat, derp_ws_ok, alloc, own_ips,
                                )
                                .await;
                                // B2 — advertise the fresh vector; the server
                                // stamps receipt time and surfaces it behind
                                // the freshness gate.
                                if let Some((v, _age)) = super::netcheck::current() {
                                    let _ = advert_tx
                                        .send(ClientMsg::OverlayNetcheck {
                                            caps: meshharbor_remote_control::signaling::CapVectorWire {
                                                stun_udp: v.stun_udp,
                                                relay_band_udp: v.relay_band_udp,
                                                derp_ws_ok: v.derp_ws_ok,
                                            },
                                        })
                                        .await;
                                }
                            });
                        }
                        if warm_enabled && !warm.is_live() {
                            match super::relay_link::turn_creds(&ice_servers) {
                                Some((urls, user, cred)) => {
                                    // C4 stage 2 — flavor ladder: UDP while it can work
                                    // (the grandfather-measurable leg), TURNS/TCP:443 when
                                    // fresh UDP is provably dead right now (srflx empty —
                                    // the strict-corp case the standing leg exists for).
                                    let flavor = warm.next_flavor(srflx_advertised.is_empty());
                                    let alloc_urls = match flavor {
                                        super::warm_relay::WarmFlavor::Udp => {
                                            super::warm_relay::udp_turn_urls(&urls)
                                        }
                                        // The tiered allocator's `tls_only` walks the
                                        // `turns:` urls itself — hand it the full grant.
                                        super::warm_relay::WarmFlavor::Tls => urls.clone(),
                                    };
                                    let tls_only = flavor == super::warm_relay::WarmFlavor::Tls;
                                    if alloc_urls.is_empty() {
                                        warn!(?flavor, "overlay warm relay: grant carried no usable turn urls; skipping");
                                    } else {
                                        let expiry = super::warm_relay::ephemeral_cred_expiry_s(&user);
                                        let tx = warm_tx.clone();
                                        tokio::spawn(async move {
                                            let msg = match crate::transport::relay::allocate_relay_from_ice_tiered(
                                                &alloc_urls, &user, &cred, tls_only,
                                            )
                                            .await
                                            {
                                                Ok(c) => {
                                                    let conn: std::sync::Arc<dyn crate::transport::relay::RelayConn> =
                                                        std::sync::Arc::new(c);
                                                    match conn.local_addr() {
                                                        Ok(relayed) => super::warm_relay::WarmMsg::Established {
                                                            conn,
                                                            relayed,
                                                            cred_expiry_epoch_s: expiry,
                                                            flavor,
                                                        },
                                                        Err(e) => super::warm_relay::WarmMsg::EstablishFailed {
                                                            flavor,
                                                            error: format!("relayed addr unreadable: {e}"),
                                                        },
                                                    }
                                                }
                                                Err(e) => super::warm_relay::WarmMsg::EstablishFailed {
                                                    flavor,
                                                    error: e.to_string(),
                                                },
                                            };
                                            let _ = tx.send(msg).await;
                                        });
                                    }
                                }
                                None => warn!("overlay warm relay: grant carried no turn creds; skipping"),
                            }
                        }
                    }
                    // FR-19 P4b — the server minted an org-relay session for a pair.
                    Some(OverlayEvent::PathTrial(msg)) => {
                        path_trials.control(msg, &self, &mut wg, &current_peers, &mut by_node, server_path_trial_v1).await;
                        let managed: Vec<_> = self.path_trial_managed.lock().unwrap_or_else(|e|e.into_inner()).iter().copied().collect();
                        for node in managed {
                            org_q.invalidate(&node); alloc_q.invalidate(&node); relay_bq.invalidate(&node);
                            if let Some(probe)=upgrade_probes.remove(&node) { wg.drop_direct_probe(&probe.pubkey).await; self.shadow(|s|s.mon.on_probe_aborted(&node)); }
                            if let Some(r)=relay.as_mut() { r.forget(&node); }
                        }
                        self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                    }
                    Some(OverlayEvent::OrgRelaySession { vni, generation, peer_node_id, relay_node_id, relay_endpoints, bind_secret, bind_secs, max_lifetime_secs, relay_derp_bridge }) => {
                        let t_arm = Instant::now();
                        if self.path_trial_managed.lock().unwrap_or_else(|e|e.into_inner()).contains(&peer_node_id) { continue; }
                        if by_node.get(&peer_node_id).is_some_and(|e| wg.org_recovery_held(&e.pubkey)) {
                            org_q.invalidate(&peer_node_id); alloc_q.invalidate(&peer_node_id); relay_bq.invalidate(&peer_node_id);
                            if let Some(r) = relay.as_mut() { r.org_bind_failed(&peer_node_id); }
                            continue;
                        }
                        if let Some(r) = relay.as_mut() {
                            match crate::overlay::orgrelay::member::OrgSession::from_wire(vni, generation, relay_node_id, &relay_endpoints, &bind_secret, bind_secs, max_lifetime_secs).map(|s| s.with_derp_bridge(relay_derp_bridge)) {
                                Some(session) => {
                                    let standby = by_node.get(&peer_node_id).is_some_and(|e| {
                                        e.is_direct && wg.wants_multipath_standby(&e.pubkey)
                                    });
                                    if accept_org_bind_session(
                                        peer_node_id, session, r, &mut org_q,
                                        &mut alloc_q, &current_peers, &by_node, standby,
                                    ) {
                                        cancel_org_upgrade_candidate(&peer_node_id, &mut wg, &mut by_node);
                                        if let Some((id, serial)) = probe_updates.accepted_session(relay_node_id, generation) {
                                            reactive_probes.request(id, serial);
                                        }
                                    }
                                    for job in r.take_org_jobs() {
                                        let label = current_peers.get(&job.relay_node_id).map(|p| p.name.clone()).unwrap_or_else(|| job.relay_node_id.to_hex());
                                        let epoch = org_q.stamp(job.node_id);
                                        let derp = org_bind_derp_leg(&job, r, &current_peers);
                                        spawn_org_bind(job, label, epoch, org_q.tx.clone(), derp);
                                    }
                                }
                                None => warn!(peer = %peer_node_id, vni,
                                    "overlay relay: malformed org-relay session (secret or endpoints); ignored"),
                            }
                        }
                        warn_if_slow("arm:org_relay_session", t_arm);
                    }
                    Some(OverlayEvent::OrgRelayCandidates { peer_node_id, request_id, candidates, ttl_secs, next_cursor, scan }) => {
                        if self.org_primary && super::direct::org_relay_enabled() && server_org_discovery {
                            let count = org_discovery.receive_wire_page(&current_peers, peer_node_id, request_id, candidates, ttl_secs, next_cursor, scan, Instant::now());
                            debug!(target: "tunnel_core::overlay::runtime::org_discovery_metadata", peer = %peer_node_id, candidates = count, "overlay: org-relay discovery metadata received (not a session or path decision)");
                        } else {
                            org_discovery.invalidate();
                        }
                    }
                    Some(OverlayEvent::OrgRelayRevoke { vni, scope }) => {
                        org_discovery.invalidate(); // no stale hints survive any relay revocation
                        if let Some(r) = relay.as_mut()
                            && let Some(peer) = r.org_session_revoke(vni, &scope)
                        {
                            org_q.invalidate(&peer);
                            cancel_org_upgrade_candidate(&peer, &mut wg, &mut by_node);
                            info!(%peer, vni, "overlay relay: org-relay session revoked by the server — the sweep re-coordinates the pair");
                            // Sweep now: the revoked carrier is convicted at
                            // once and the pair sends on DERP, instead of
                            // waiting up to a tick with no send carrier.
                            fallback.reset_immediately();
                        }
                    }
                    // MeshHarbor #21 — a cross-border peer rides its line
                    // alone: a DERP pin for it is never honoured.
                    Some(OverlayEvent::ForceDerp { peer_node_id, .. })
                        if current_peers.get(&peer_node_id).is_some_and(|p| p.backbone_only) =>
                    {
                        warn!(peer = %peer_node_id,
                            "overlay relay: force-derp for a backbone-only peer refused (cross-border line only)");
                    }
                    Some(OverlayEvent::ForceDerp { peer_node_id, ttl_ms, derp_url }) => {
                        let t_arm = Instant::now();
                        // P3 PR-A — annotate the pinned window in the monitor
                        // (relay-Q resets; direct decisions unaffected — the
                        // pin stays a server-side OVERRIDE, never scored).
                        self.shadow(|s| s.mon.on_forced_derp(&peer_node_id, Duration::from_millis(ttl_ms), Instant::now()));
                        birthday.reconcile(&self, &mut wg, &current_peers, &by_node, &mut upgrade_probes, direct_ctx.as_ref()).await;
                        if let Some(r) = relay.as_mut() {
                            // P7 — a UDP-capable node skipped the startup
                            // `/derp` open; lazily invoke the retained factory
                            // (at-most-once) before pinning.
                            if !r.has_derp_mux()
                                && let Some(f) = derp_factory.take()
                            {
                                r.set_derp_mux(f());
                            }
                            // Multi-region DERP — a push carrying a regional
                            // url: open (once per URL) via the reusable
                            // factory. An unopenable region (no ticket yet /
                            // factory absent) degrades to the central mux
                            // inside force_derp.
                            if let Some(url) = derp_url.as_deref()
                                && !r.has_regional_mux(url)
                                && let Some(f) = regional_derp_factory.as_ref()
                                && let Some(mux) = f(url)
                            {
                                r.set_regional_mux(url, mux);
                            }
                            // Supersede any in-flight off-loop ALLOCATE — a
                            // stale AllocDone must not resurrect a TURN link
                            // inside the forced window.
                            alloc_q.invalidate(&peer_node_id);
                            let mut link = r.force_derp(peer_node_id, Duration::from_millis(ttl_ms), derp_url.as_deref());
                            if r.org_relay_pinned(&peer_node_id) { org_q.invalidate(&peer_node_id); }
                            // rc.222 — stamp-only + an INSTALLED TURN relay for
                            // the pair: tear it down NOW and rebuild under the
                            // pin. The server just certified the pair's TURN
                            // broken, and a half-dead (one-way) relay keeps rx
                            // alive, so the liveness sweep would never cycle it
                            // (the field-observed ZOMBIE wedge). Direct
                            // carriers are left alone — the escalation is about
                            // the TURN tier.
                            if link.is_none()
                                && by_node.get(&peer_node_id).is_some_and(|e| !e.is_direct)
                                && let Some(e) = by_node.remove(&peer_node_id)
                            {
                                self.service_udp_demux.teardown_peer(
                                    self.effective_tenant_id(),
                                    peer_node_id,
                                    super::service_udp_demux::TeardownReason::PeerDisconnected,
                                );
                                wg.remove_peer(&e.pubkey).await;
                                del_peer_route_if_unowned(&tun, &by_node, e.overlay_ip).await;
                                r.forget(&peer_node_id);
                                if let Some(cfg) = current_peers
                                    .get(&peer_node_id)
                                    .and_then(peer_config_from_netmap)
                                {
                                    r.request(peer_node_id, cfg.clone()).await;
                                    link = r.maybe_complete(peer_node_id, &cfg);
                                }
                            }
                            if let Some(link) = link {
                                let t0 = Instant::now();
                                self.install_ready(&mut wg, &mut by_node, &tun, link, &mut relay_bq).await;
                                warn_if_slow("install_ready(spawn-or-sync)", t0);
                                self.reconcile_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state).await;
                                self.publish_view(&self_ip, &by_node, &current_peers, &upgrade_probes, exit_node_status(self.exit_node.as_deref(), &exit_state), &wg, &path_trials, server_path_trial_v1);
                            }
                        }
                        warn_if_slow("arm:force_derp", t_arm);
                    }
                    // B1 — one prober RTT measurement: Q-credit the peer's
                    // INCUMBENT tier (the ping rode the installed carrier).
                    // Uninstalled peer ⇒ drop (no carrier attribution).
                    Some(OverlayEvent::RttSample { node_id, rtt_ms }) => {
                        // Stats PR-5: remember the measurement for the
                        // LocalAPI / heartbeat views regardless of the
                        // Q-credit flag — `rtt_ms` was hardcoded None there.
                        if let Some(e) = by_node.get_mut(&node_id) {
                            e.last_rtt_ms = Some(rtt_ms);
                        }
                        if rtt_q_enabled()
                            && let Some(tier) = by_node.get(&node_id).map(|e| e.tier)
                        {
                            self.shadow(|s| {
                                s.stats.rtt_samples += 1;
                                s.mon.on_rtt_sample(&node_id, tier, rtt_ms);
                            });
                        }
                    }
                    Some(OverlayEvent::ServiceMap { revision, services }) => {
                        self.apply_service_map_update(
                            revision,
                            services,
                            &mut service_revision,
                            &mut current_services,
                            &mut service_router,
                            &mut installed_service_vips,
                            self_v4,
                            network.self_node_id,
                            dns_magic.as_deref(),
                            &dns_services,
                            &mut wg,
                            &tun,
                            &by_node,
                            &current_peers,
                            &upgrade_probes,
                            exit_node_status(self.exit_node.as_deref(), &exit_state),
                            &path_trials,
                            server_path_trial_v1,
                            #[cfg(feature = "overlay-netstack")]
                            &svc_split,
                            #[cfg(feature = "overlay-netstack")]
                            &service_rules_watch_tx,
                        )
                        .await;
                    }
                    Some(OverlayEvent::RebuildDirect) => {
                        // R4 — the embedder saw the LAN-IP fingerprint change
                        // on a WS reconnect. Authoritative: bypass the
                        // cooldown; the tick executor runs the sequence.
                        info!("overlay: embedder requested a direct-plane rebuild (fingerprint change)");
                        if let Some(plane) = &self.carrier_plane {
                            plane.request_rebuild("ws-fingerprint", true);
                        } else {
                            pending_rebuild = Some("ws-fingerprint");
                            last_rebuild = None;
                        }
                    }
                    None => break,
                },
            }
        }

        // P5 — revert exit-node default routing on a clean exit (WS disconnect /
        // shutdown). An UNCLEAN exit self-heals too (the OS default was never
        // deleted); S3.5 adds the process::exit + boot-reconciler paths (A2).
        self.teardown_exit_routing(&mut wg, &tun, &by_node, &current_peers, &mut exit_state)
            .await;

        for vip in installed_service_vips.drain() {
            if !by_node.values().any(|i| i.overlay_ip == vip) {
                tun.del_peer_route(vip).await;
            }
        }
        #[cfg(feature = "overlay-netstack")]
        if let Some(h) = service_udp_demux_task.take() {
            h.abort();
        }
        #[cfg(feature = "overlay-netstack")]
        if let Some(h) = service_proxy_task.take() {
            h.abort();
        }
        self.service_udp_demux.teardown_tenant(
            self.effective_tenant_id(),
            super::service_udp_demux::TeardownReason::RuntimeShutdown,
        );

        inbound.abort();
        // rc.213 — stop the dedicated outbound TUN reader; aborting drops its
        // in-flight `read_packet()` future, and the TUN `Arc` it holds drops
        // with the task, so session teardown isn't kept alive by the reader.
        tun_reader.abort();
        // P1 (S6) — and the outbound pump (it would end on its own once the
        // reader's channel closes, but an abort makes teardown prompt).
        outbound_pump.abort();
        // Phase C — stop the srflx keepalive task (if any) on runtime exit.
        if let Some(h) = srflx_keepalive {
            h.abort();
        }
        // FR-72 — and the MagicDNS resolver, which owns `<self overlay ip>:53`.
        // Without this it survives its own runtime and the NEXT session's
        // resolver cannot bind, so MagicDNS dies on the first WS reconnect and
        // stays dead until the process restarts. The socket is released when the
        // task drops, so the successor binds cleanly.
        // FR-72 P6 — give the hosts file back before anything else in the DNS
        // teardown. A block that outlives the daemon points names at addresses
        // nothing is serving, and overlay addresses are RECYCLED, so a stale
        // line is not merely dead — it can route to a different machine.
        if let Some(mut l) = dns_ladder.take() {
            l.shutdown();
        }
        if let Some(h) = dns_task {
            h.abort();
            // ⚠️ `abort()` only REQUESTS cancellation — the socket is released
            // when the task is next polled and dropped, which is NOT guaranteed
            // to have happened before the next session's resolver binds. Await
            // it (bounded, so a wedged task can't stall a reconnect) so the
            // successor cannot lose the race to its own aborted predecessor.
            let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
        }
        let (dns_done_tx, dns_done_rx) = tokio::sync::oneshot::channel();
        if os_dns_tx
            .send(OsDnsOp::Shutdown { done: dns_done_tx })
            .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(5), dns_done_rx).await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_service_map_update(
        &self,
        revision: u64,
        services: Vec<NetmapService>,
        current_revision: &mut u64,
        current_services: &mut Vec<NetmapService>,
        service_router: &mut super::router::Router,
        installed_vips: &mut HashSet<Ipv4Addr>,
        self_v4: Ipv4Addr,
        self_node_id: Option<ObjectId>,
        magic_domain: Option<&str>,
        dns_services: &dns::NameMap,
        wg: &mut WgDevice,
        tun: &Arc<dyn TunIo>,
        by_node: &HashMap<ObjectId, Installed>,
        current_peers: &HashMap<ObjectId, NetmapPeer>,
        upgrade_probes: &HashMap<ObjectId, UpgradeProbe>,
        exit_status: Option<ExitNodeStatus>,
        path_trials: &path_trial::Engine,
        server_path_trial_v1: bool,
        #[cfg(feature = "overlay-netstack")] svc_split: &super::split_tun::SplitTun,
        #[cfg(feature = "overlay-netstack")] rules_watch_tx: &watch::Sender<
            super::split_tun::ServiceInterceptTable,
        >,
    ) {
        if revision != 0 && revision < *current_revision {
            debug!(
                revision,
                current = *current_revision,
                "overlay services: ignoring stale ServiceMap revision"
            );
            return;
        }
        *current_revision = (*current_revision).max(revision);
        *current_services = services.clone();

        let mut service_routes: HashMap<Ipv4Addr, Vec<[u8; 32]>> = HashMap::new();
        let mut local_vips: HashSet<Ipv4Addr> = HashSet::new();
        let mut target_vips: HashSet<Ipv4Addr> = HashSet::new();
        let mut dns_map: HashMap<String, Ipv4Addr> = HashMap::new();
        let mut views: Vec<ServiceView> = Vec::with_capacity(services.len());
        #[cfg(feature = "overlay-netstack")]
        let mut intercept_rules = super::split_tun::ServiceInterceptTable::new();

        for svc in &services {
            let Ok(vip_v4) = svc.vip_v4.parse::<Ipv4Addr>() else {
                warn!(service = %svc.name, vip = %svc.vip_v4, "overlay services: skipping unparseable VIP");
                continue;
            };
            let label = svc.name.trim().to_ascii_lowercase();
            if !label.is_empty() {
                dns_map.insert(label.clone(), vip_v4);
            }

            let mut gw_pubkeys = Vec::new();
            let mut is_local_gateway = false;
            #[cfg(feature = "overlay-netstack")]
            let mut local_target = None;
            let mut enabled_gateways = 0usize;
            let mut remote_healthy = false;

            let self_pubkey = self.keypair.public.to_bytes();
            for ep in &svc.endpoints {
                if !ep.enabled {
                    continue;
                }
                enabled_gateways += 1;
                let pk_opt = super::decode_public(&ep.gateway_wg_public_key);
                let ep_is_local = self_node_id.is_some_and(|id| id == ep.gateway_node_id)
                    || ep.gateway_overlay_ip.parse::<Ipv4Addr>().ok() == Some(self_v4)
                    || pk_opt.is_some_and(|pk| pk == self_pubkey);
                if ep_is_local {
                    is_local_gateway = true;
                    local_vips.insert(vip_v4);
                    #[cfg(feature = "overlay-netstack")]
                    if let Some(t) = &ep.target {
                        local_target = Some(t.clone());
                    }
                } else {
                    if let Some(pk) = pk_opt
                        && !gw_pubkeys.contains(&pk)
                    {
                        gw_pubkeys.push(pk);
                    }
                    if by_node
                        .get(&ep.gateway_node_id)
                        .is_some_and(|inst| inst.bad_sweeps == 0)
                    {
                        remote_healthy = true;
                    }
                }
            }

            if !gw_pubkeys.is_empty() || is_local_gateway {
                target_vips.insert(vip_v4);
            }
            if !gw_pubkeys.is_empty() {
                service_routes.insert(vip_v4, gw_pubkeys);
            }

            #[cfg(feature = "overlay-netstack")]
            if let Some(target) = local_target {
                let mut allowed_source_ips: HashSet<Ipv4Addr> = svc
                    .allowed_source_ips
                    .iter()
                    .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                    .collect();
                // Gateway node is always authorized to consume services it hosts locally.
                allowed_source_ips.insert(self_v4);
                let key = super::split_tun::ServiceInterceptKey {
                    vip_v4,
                    proto: svc.proto,
                    listen_port: svc.listen_port,
                };
                intercept_rules.insert(
                    key,
                    super::split_tun::ServiceInterceptRule {
                        service_id: svc.service_id.to_hex(),
                        name: svc.name.clone(),
                        vip_v4,
                        listen_port: svc.listen_port,
                        proto: svc.proto,
                        target,
                        allowed_source_ips,
                        revision: svc.revision,
                    },
                );
            }

            let fqdn = match magic_domain {
                Some(d) if !d.is_empty() => format!("{label}.svc.{d}"),
                _ => format!("{label}.svc"),
            };
            let proto = match svc.proto {
                ServiceProto::Tcp => "tcp".to_string(),
                ServiceProto::Udp => "udp".to_string(),
            };
            views.push(ServiceView {
                service_id: svc.service_id.to_hex(),
                name: svc.name.clone(),
                fqdn,
                vip_v4: vip_v4.to_string(),
                vip_v6: Some(super::router::derive_overlay_v6(vip_v4).to_string()),
                listen_port: svc.listen_port,
                proto,
                healthy: is_local_gateway || remote_healthy,
                gateway_count: enabled_gateways,
                is_local_gateway,
                revision: svc.revision,
            });
        }

        // Keep BOTH ServiceRouter (status/HA tracking) AND WgDevice's live outbound
        // crypto-router synchronized so outbound client traffic to Service VIPs
        // routes through B5 sticky HA failover to the active healthy gateway!
        wg.set_service_routes(service_routes.clone());
        service_router.set_service_routes(service_routes);
        for inst in by_node.values() {
            let health = if inst.bad_sweeps > 0 {
                super::router::RouterHealth::Stalled
            } else if inst.is_direct {
                super::router::RouterHealth::HealthyDirect
            } else {
                super::router::RouterHealth::HealthyRelay
            };
            service_router.set_peer_health(inst.pubkey, health);
        }

        // Update MagicDNS service records.
        {
            let mut guard = dns_services.write().await;
            *guard = dns_map;
        }

        // Admit traffic to this node's active Service VIPs on WgDevice without
        // relaxing LocalScope to `unconstrained`.
        let mut scope_routes = self.advertised_routes.clone();
        let mut sorted_local_vips: Vec<Ipv4Addr> = local_vips.iter().copied().collect();
        sorted_local_vips.sort();
        for vip in sorted_local_vips {
            scope_routes.push(format!("{vip}/32"));
        }
        wg.set_local_scope(Some(self_v4), &scope_routes);
        wg.set_service_vips(local_vips.clone());

        // Hot-reload OS `/32` routes for active Service VIPs on SystemTun/NetstackTun.
        for vip in target_vips.difference(installed_vips) {
            if let Err(e) = tun.add_peer_route(*vip).await {
                debug!(%vip, %e, "overlay services: add_peer_route failed");
            }
        }
        for vip in installed_vips.difference(&target_vips) {
            if !by_node.values().any(|i| i.overlay_ip == *vip) {
                tun.del_peer_route(*vip).await;
            }
        }
        *installed_vips = target_vips;

        // Hot-reload dynamic SplitTun v2 rules and gateway proxy cancellation state.
        #[cfg(feature = "overlay-netstack")]
        {
            svc_split.set_service_rules(intercept_rules.clone());
            let _ = rules_watch_tx.send(intercept_rules);
        }

        *self
            .service_views
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = views;
        self.publish_view(
            &self_v4.to_string(),
            by_node,
            current_peers,
            upgrade_probes,
            exit_status,
            wg,
            path_trials,
            server_path_trial_v1,
        );
    }
}

#[cfg(test)]
mod tests {
    //! Phase 3b proof: two `OverlayRuntime`s, driven only by injected
    //! `rc:overlay.netmap` events + a loopback `LinkFactory`, bring up
    //! their WG peers and round-trip an IP packet between their mock
    //! TUNs — exercising join → netmap → add_peer → bridge end to end
    //! with no real device and no server.

    use super::*;
    use std::io;

    #[test]
    fn a_suspect_direct_carrier_takes_no_new_standby_leg() {
        let now = Instant::now();
        let healthy = Installed::base(
            [1; 32],
            Ipv4Addr::new(100, 64, 0, 9),
            DirectTier::Srflx,
            now,
        );
        assert!(direct_standby_window(&healthy));
        let poked = Installed {
            poke: Some(PokeArm {
                at: now,
                from_major: false,
                from_business: true,
                from_confirm: false,
            }),
            ..Installed::base(
                [1; 32],
                Ipv4Addr::new(100, 64, 0, 9),
                DirectTier::Srflx,
                now,
            )
        };
        assert!(!direct_standby_window(&poked));
        let bad = Installed {
            bad_sweeps: 1,
            ..Installed::base(
                [1; 32],
                Ipv4Addr::new(100, 64, 0, 9),
                DirectTier::Srflx,
                now,
            )
        };
        assert!(!direct_standby_window(&bad));
        let stalled = Installed {
            stalled: true,
            ..Installed::base(
                [1; 32],
                Ipv4Addr::new(100, 64, 0, 9),
                DirectTier::Srflx,
                now,
            )
        };
        assert!(!direct_standby_window(&stalled));
        let relayed = Installed::base(
            [1; 32],
            Ipv4Addr::new(100, 64, 0, 9),
            DirectTier::Relay,
            now,
        );
        assert!(!direct_standby_window(&relayed));
    }

    /// W2 — the resolver's name map must include the node ITSELF (the
    /// netmap's peer list excludes self, so before this fix
    /// `<own-name>.<domain>` was NXDOMAIN from the node's own resolver;
    /// the NameMap doc claimed a self-inclusion that never existed). A
    /// pre-W2 server sends no `self_name` ⇒ peers-only, the old shape.
    #[tokio::test]
    async fn sync_name_map_includes_self_when_the_server_names_us() {
        let names: dns::NameMap = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let me = Ipv4Addr::new(100, 65, 4, 2);
        sync_name_map(&names, &HashMap::new(), Some("devbox"), me).await;
        assert_eq!(
            names.read().await.get("devbox"),
            Some(&me),
            "own name must resolve to own overlay IP"
        );
        sync_name_map(&names, &HashMap::new(), None, me).await;
        assert!(
            names.read().await.is_empty(),
            "pre-W2 server (no self_name) keeps the peers-only shape"
        );
        sync_name_map(&names, &HashMap::new(), Some(""), me).await;
        assert!(names.read().await.is_empty(), "empty name never inserted");
    }
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn live_self_dns_name_resolves_without_rebuilding_resolver() {
        let names: dns::NameMap = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let me = Ipv4Addr::new(100, 65, 4, 2);
        sync_name_map(&names, &HashMap::new(), Some("old-self"), me).await;
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let resolver = tokio::spawn(dns::run(
            dns::DnsConfig {
                bind: addr,
                magic_domain: "test.meshharbor.net".into(),
                upstream: "127.0.0.1:0".parse().unwrap(),
                names: names.clone(),
                services: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
                answer_aaaa: true,
            },
            tx,
        ));
        rx.changed().await.unwrap();
        assert!(*rx.borrow_and_update());
        let node = ObjectId::new();
        let mut network = net();
        network.self_node_id = Some(node);
        network.self_name = Some("old-self".into());
        network.self_name_revision = Some("1".into());
        let stale = network.clone();
        assert!(
            SelfNameUpdate::parse(node, "2", "new-self".into())
                .unwrap()
                .apply(&mut network)
        );
        assert!(!merge_self_name(&mut network, &stale));
        sync_name_map(&names, &HashMap::new(), network.self_name.as_deref(), me).await;
        assert!(!names.read().await.contains_key("old-self"));
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in "new-self.test.meshharbor.net".split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&query, addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(len >= 12);
        assert_eq!(
            buf[3] & 15,
            0,
            "new self DNS label must resolve without reconnect"
        );
        assert_eq!(&buf[len - 4..len], &me.octets());
        // Same wire length; ask the very same resolver for the removed label.
        query[13..21].copy_from_slice(b"old-self");
        client.send_to(&query, addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        resolver.abort();
        assert_eq!(buf[3] & 15, 3, "old self DNS label must no longer resolve");
    }

    #[test]
    fn self_dns_revision_and_node_scope_fence() {
        let node = ObjectId::new();
        let mut network = net();
        network.self_node_id = Some(node);
        let update = SelfNameUpdate::parse(node, "9007199254740993", "new-self".into()).unwrap();
        assert!(update.apply(&mut network));
        assert!(!update.apply(&mut network));
        assert!(
            !SelfNameUpdate::parse(node, "9007199254740993", "conflict".into())
                .unwrap()
                .apply(&mut network)
        );
        assert!(
            !SelfNameUpdate::parse(ObjectId::new(), "9007199254740994", "wrong-node".into())
                .unwrap()
                .apply(&mut network)
        );
        assert!(!merge_self_name(&mut network, &net()));
        assert_eq!(network.self_name.as_deref(), Some("new-self"));
        for revision in ["01", "-1", "9223372036854775808"] {
            assert!(SelfNameUpdate::parse(node, revision, "label".into()).is_none());
        }
        for name in ["", "Display Name", "bad.name", "-label", "label-"] {
            assert!(SelfNameUpdate::parse(node, "1", name.into()).is_none());
        }
    }

    /// rc.307 — the stable-port bind helper: prefers the base, WALKS THE BAND
    /// when the base is swallowed (the Hyper-V/WSL reservation case that ate
    /// the original default), and `0` means plain ephemeral.
    #[tokio::test]
    async fn bind_direct_socket_prefers_base_then_walks_the_band() {
        use std::net::Ipv4Addr;
        // 0 → plain ephemeral bind.
        let scratch = establish::bind_direct_socket(Ipv4Addr::LOCALHOST, 0, "test")
            .await
            .expect("ephemeral bind");
        assert_ne!(scratch.local_addr().unwrap().port(), 0);
        drop(scratch);

        // Find a base whose whole band is free, then occupy the base only.
        let mut base = 43648u16;
        let mut held: Vec<UdpSocket> = Vec::new();
        loop {
            held.clear();
            let mut all_free = true;
            for p in direct::direct_port_candidates(base) {
                match UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).await {
                    Ok(s) => held.push(s),
                    Err(_) => {
                        all_free = false;
                        break;
                    }
                }
            }
            if all_free {
                break;
            }
            base = base
                .checked_add(direct::DIRECT_PORT_BAND)
                .expect("a free band");
            held.clear();
        }
        held.clear(); // release the whole band

        // Base free → bound exactly (the stability property).
        let on_base = establish::bind_direct_socket(Ipv4Addr::LOCALHOST, base, "test")
            .await
            .expect("base bind");
        assert_eq!(on_base.local_addr().unwrap().port(), base);

        // Base occupied → the NEXT band member, never ephemeral.
        let walked = establish::bind_direct_socket(Ipv4Addr::LOCALHOST, base, "test")
            .await
            .expect("band walk bind");
        let wp = walked.local_addr().unwrap().port();
        assert_ne!(wp, base, "base is taken");
        assert!(
            direct::direct_port_candidates(base).any(|c| c == wp),
            "must stay INSIDE the band (got {wp}), not fall to ephemeral"
        );
    }

    /// rc.211 — a fresh off-loop build queue for tests. The receiver is
    /// dropped: these tests exercise direct/LAN paths that never spawn a
    /// QUIC build, and a send into a closed channel is simply ignored.
    fn test_relay_bq() -> RelayBuildQueue {
        let (tx, _rx) = mpsc::channel(4);
        RelayBuildQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        }
    }

    /// rc.211 (P2: generic `EpochQueue`) — the off-loop queue's staleness
    /// guards. (a) A completion commits only while its epoch is current;
    /// (b) `invalidate` (peer removed / went direct) drops the in-flight work
    /// on arrival; (c) re-`stamp` for the same peer supersedes — the ABA case
    /// a plain "is in flight" set would get wrong (old completion must NOT
    /// commit, new one must). Exercised through the `RelayBuildQueue` alias;
    /// `RelayAllocQueue` is the same generic (its extra semantics — last
    /// grant wins, no per-site invalidation — are call-site policy, not
    /// queue mechanics).
    #[tokio::test]
    async fn relay_build_queue_epoch_guards() {
        let mut bq = test_relay_bq();
        let n = ObjectId::from_bytes([9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        // (a) current epoch commits, and the slot is consumed.
        let e1 = bq.stamp(n);
        assert!(bq.in_flight.contains_key(&n));
        assert!(bq.take_if_current(&n, e1));
        assert!(!bq.in_flight.contains_key(&n), "commit consumes the slot");
        assert!(
            !bq.take_if_current(&n, e1),
            "a second arrival of the same build is stale"
        );

        // (b) invalidate → the completion is dropped on arrival.
        let e2 = bq.stamp(n);
        bq.invalidate(&n);
        assert!(!bq.take_if_current(&n, e2));

        // (c) ABA: re-stamp supersedes — the OLD build must not commit, the
        // NEW one must.
        let e3 = bq.stamp(n);
        let e4 = bq.stamp(n);
        assert!(!bq.take_if_current(&n, e3), "superseded build is stale");
        assert!(bq.take_if_current(&n, e4), "current build commits");
    }

    /// rc.218 — the ALLOCATE queue rides the same generic: last grant wins
    /// (re-stamp supersedes), commits consume the slot, stale completions
    /// drop.
    #[tokio::test]
    async fn relay_alloc_queue_epoch_guards() {
        let (tx, _rx) = mpsc::channel::<AllocDone>(4);
        let mut q = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        let n = ObjectId::from_bytes([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        // (a) current epoch commits, and the slot is consumed.
        let e1 = q.stamp(n);
        assert!(q.take_if_current(&n, e1));
        assert!(!q.in_flight.contains_key(&n), "commit consumes the slot");
        assert!(
            !q.take_if_current(&n, e1),
            "a second arrival of the same allocate is stale"
        );

        // (b) last grant wins: the superseded allocate must not commit, the
        // newest must.
        let e2 = q.stamp(n);
        let e3 = q.stamp(n);
        assert!(!q.take_if_current(&n, e2), "superseded allocate stale");
        assert!(q.take_if_current(&n, e3), "current allocate commits");
    }

    /// P3 PR-E (was PR-C's ON-leg; the legacy control leg is gone with the
    /// legacy) — a FRESH peer with a probe already in flight rides relay
    /// instead of racing a destructive direct install over the probe (the
    /// soak-#1 Class-A fix, now the only behaviour).
    #[tokio::test(flavor = "multi_thread")]
    async fn fresh_peer_with_probe_in_flight_rides_relay_not_installing() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let tun: Arc<dyn TunIo> = tun_mock;
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let my_ip: Ipv4Addr = "10.1.2.9".parse().unwrap();
        let ctx = DirectCtx {
            socks: vec![(my_ip, sock)],
            my_ips: vec![my_ip],
            endpoints: vec![],
            public_sock: None,
            punch: None,
            my_nat: None,
            v6: None,
            my_v6: vec![],
            ..Default::default()
        };
        let mut relay: Option<RelayCoordinator> = None;
        let mut by_node = HashMap::new();
        let mut upgrade_probes = HashMap::new();
        let mut lan_peer = peer(&peer_kp, "100.64.0.7");
        lan_peer.lan_endpoints = vec!["10.1.2.3:1000".into()];

        // The Class-A shape: a probe survives its peer's carrier death.
        let probe_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.start_direct_probe(
            probe_sock,
            peer_kp.public.to_bytes(),
            "100.64.0.7".parse().unwrap(),
            "127.0.0.1:9".parse().unwrap(),
            false,
        )
        .await;
        rt.path_shadow.lock().unwrap().mon.on_probe_started(
            &lan_peer.node_id,
            DirectTier::Srflx,
            Instant::now(),
        );

        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&lan_peer),
            Some(&ctx),
            &mut upgrade_probes,
            &mut test_relay_bq(),
            "test",
        )
        .await;
        assert!(
            !by_node.contains_key(&lan_peer.node_id),
            "no fresh install while a probe is in flight (rides relay)"
        );
    }

    /// P3 PR-E — a monitor-penalized tier is not probed by the upgrade arm
    /// (the eligibility plane is the ONE suppression system now).
    /// Birth probe — a fresh LAN peer whose first carrier is the DERP floor
    /// starts its LAN upgrade probe in the SAME walk, instead of riding the
    /// floor until the next re-upgrade walk (F0 measured ~30 s per LAN pair).
    /// Make-before-break: the floor stays the installed carrier until the
    /// probe latches.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_floored_lan_peer_probes_lan_at_birth() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
        let mux = DerpMux::new(kp.public.to_bytes()).0;
        let mut relay = Some(RelayCoordinator::new(
            out_tx,
            kp.public.to_bytes(),
            true,
            vec![],
            Some(mux),
        ));
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let tun: Arc<dyn TunIo> = tun_mock;
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let my_ip: Ipv4Addr = "10.1.2.9".parse().unwrap();
        let ctx = DirectCtx {
            socks: vec![(my_ip, sock)],
            my_ips: vec![my_ip],
            endpoints: vec![],
            public_sock: None,
            punch: None,
            my_nat: None,
            v6: None,
            my_v6: vec![],
            ..Default::default()
        };
        let mut lan_peer = peer(&peer_kp, "100.64.0.7");
        lan_peer.lan_endpoints = vec!["10.1.2.3:1000".into()];
        lan_peer.supports_derp = true;
        lan_peer.supports_derp_floor = true;
        let mut by_node = HashMap::new();
        let mut upgrade_probes = HashMap::new();

        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&lan_peer),
            Some(&ctx),
            &mut upgrade_probes,
            &mut test_relay_bq(),
            "test",
        )
        .await;
        let e = by_node
            .get(&lan_peer.node_id)
            .expect("the floor is installed at birth");
        assert_eq!(
            e.relay_kind,
            Some(RelayKind::Derp),
            "the floor carries until the probe latches"
        );
        let probe = upgrade_probes
            .get(&lan_peer.node_id)
            .expect("the LAN probe starts in the same walk");
        assert_eq!(probe.tier, DirectTier::Lan);
        assert!(wg.has_direct_probe(&peer_kp.public.to_bytes()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn upgrade_arm_respects_monitor_penalty() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let tun: Arc<dyn TunIo> = tun_mock;
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let my_ip: Ipv4Addr = "10.1.2.9".parse().unwrap();
        let ctx = DirectCtx {
            socks: vec![(my_ip, sock)],
            my_ips: vec![my_ip],
            endpoints: vec![],
            public_sock: None,
            punch: None,
            my_nat: None,
            v6: None,
            my_v6: vec![],
            ..Default::default()
        };
        let mut relay: Option<RelayCoordinator> = None;
        let mut by_node = HashMap::new();
        let mut upgrade_probes = HashMap::new();
        let mut lan_peer = peer(&peer_kp, "100.64.0.7");
        lan_peer.lan_endpoints = vec!["10.1.2.3:1000".into()];
        by_node.insert(
            lan_peer.node_id,
            Installed {
                is_direct: false,
                ..Installed::base(
                    peer_kp.public.to_bytes(),
                    "100.64.0.7".parse().unwrap(),
                    DirectTier::Relay,
                    Instant::now(),
                )
            },
        );
        rt.path_shadow.lock().unwrap().mon.on_death(
            &lan_peer.node_id,
            DirectTier::Lan,
            DeathReason::HandshakeDeadline,
            true,
            Instant::now(),
        );

        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&lan_peer),
            Some(&ctx),
            &mut upgrade_probes,
            &mut test_relay_bq(),
            "test",
        )
        .await;
        assert!(
            !upgrade_probes.contains_key(&lan_peer.node_id),
            "no upgrade probe against a monitor-penalized tier"
        );
        // The suppression lapses (H_ORDINARY) — locked by path.rs's parity
        // curves; here we just confirm the monitor still holds the strike.
        assert_eq!(
            rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .strikes(&lan_peer.node_id, DirectTier::Lan),
            1
        );
    }

    /// #26 — the post-Major re-check has to land in the narrow band between
    /// "past the conviction window" and "before the tick it replaces", and
    /// BOTH bounds are load-bearing:
    ///
    /// * at or below `MAJOR_POKE_DEADLINE` the pulled-forward tick judges
    ///   a poke that has not expired yet, the strict `>` fails, and the real
    ///   verdict slips to the NEXT tick — i.e. the acceleration silently buys
    ///   nothing while looking like it works;
    /// * at or above `FALLBACK_TICK` it is not an acceleration at all, just a
    ///   phase shift of the ordinary grid.
    ///
    /// The margin also has to be big enough to swallow timer jitter, since
    /// undershooting costs a whole `FALLBACK_TICK` rather than a millisecond.
    #[test]
    fn major_recheck_lands_inside_the_grid() {
        assert!(
            MAJOR_RECHECK_AFTER > crate::overlay::lifecycle::MAJOR_POKE_DEADLINE,
            "the re-check must land AFTER the conviction window, or it judges an unexpired poke"
        );
        assert!(
            MAJOR_RECHECK_AFTER < FALLBACK_TICK,
            "a re-check at/after the ordinary cadence is not an acceleration"
        );
        assert!(
            MAJOR_RECHECK_AFTER - crate::overlay::lifecycle::MAJOR_POKE_DEADLINE
                >= Duration::from_millis(100),
            "leave real margin over timer jitter — undershooting costs a whole FALLBACK_TICK"
        );
    }

    /// #28 — the `/derp`-recovery levers must land where they can act. The
    /// pull-forward is only an acceleration below the ordinary cadence, and the
    /// walk window must outlast it or the tick it pulls in lands after the
    /// window has already closed — which would leave `install_peers` back on
    /// its ~30 s cadence and buy nothing at all.
    #[test]
    fn derp_recovery_levers_land_where_they_can_act() {
        assert!(
            DERP_RECOVERY_RECHECK < FALLBACK_TICK,
            "a recheck at/after the ordinary cadence is not an acceleration"
        );
        assert!(
            DERP_RECOVERY_WALK_WINDOW > DERP_RECOVERY_RECHECK,
            "the pulled-forward tick must land INSIDE the fast-walk window"
        );
        assert!(
            DERP_RECOVERY_WALK_WINDOW >= FALLBACK_TICK * 2,
            "cover a second flap — the field case reconnected twice inside 2 s"
        );
    }

    /// P8 — the resume detector: fires only when wall-clock outran the
    /// monotonic clock by more than the threshold (suspend), not on NTP-step
    /// noise or ordinary ticks.
    #[test]
    fn resume_detector_fires_on_suspend_skew_only() {
        let tick = Duration::from_secs(5);
        assert!(!resumed_from_suspend(tick, tick), "ordinary tick");
        assert!(
            !resumed_from_suspend(tick, tick + Duration::from_secs(60)),
            "NTP step below threshold"
        );
        assert!(
            resumed_from_suspend(tick, tick + Duration::from_secs(3600)),
            "an hour of sleep must fire"
        );
        assert!(
            !resumed_from_suspend(Duration::from_secs(3600), Duration::from_secs(3600)),
            "long but consistent gap (loop stalled, no sleep) must not fire"
        );
    }

    /// rc.225 (re-scoped by PR-E) — the endpoint-change PREDICATE reacts to
    /// the LAN/srflx buckets but NOT the churny relay-advert bucket (the
    /// wipe itself is `PathMonitor::on_endpoint_change`, locked by path.rs's
    /// `endpoint_change_resets_penalties_strikes_and_q`).
    #[test]
    fn endpoint_change_predicate_tracks_direct_buckets_only() {
        let a = ObjectId::from_bytes([1; 12]);
        let mk = |lan: &[&str], srflx: &[&str], relay: &[&str]| NetmapPeer {
            node_id: a,
            overlay_ip: "100.64.0.9".into(),
            name: "t".into(),
            wg_public_key: String::new(),
            endpoints: relay.iter().map(|s| s.to_string()).collect(),
            lan_endpoints: lan.iter().map(|s| s.to_string()).collect(),
            srflx_endpoints: srflx.iter().map(|s| s.to_string()).collect(),
            srflx_nat: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_derp_floor: false,
            caps: None,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };
        let base = mk(
            &["192.168.68.126:51573"],
            &["37.63.112.129:58770"],
            &["94.130.141.74:1"],
        );
        assert!(
            !direct_endpoints_changed(&base, &base.clone()),
            "identical ⇒ no reset"
        );
        assert!(
            direct_endpoints_changed(
                &base,
                &mk(
                    &["192.168.68.126:60001"],
                    &["37.63.112.129:58770"],
                    &["94.130.141.74:1"]
                )
            ),
            "LAN port change (daemon restart) ⇒ reset"
        );
        assert!(
            direct_endpoints_changed(
                &base,
                &mk(
                    &["192.168.68.126:51573"],
                    &["37.63.112.129:60002"],
                    &["94.130.141.74:1"]
                )
            ),
            "srflx change (roam / NAT rebind) ⇒ reset"
        );
        assert!(
            !direct_endpoints_changed(
                &base,
                &mk(
                    &["192.168.68.126:51573"],
                    &["37.63.112.129:58770"],
                    &["5.9.157.226:9"]
                )
            ),
            "relay-advert churn must NOT reset (it changes on every re-allocation)"
        );
        // The deadlines are ordered srflx/LAN (tight) < public (loose) <
        // relay (loosest — needs BOTH ends' allocations, and the peer's grant
        // cycle can lag). rc.204 — LAN gained a deadline: a false same-subnet
        // match must demote, not zombie forever. rc.223 — RELAY gained one
        // too: a never-handshaked relay was invisible to every other detector
        // (pre-handshake traffic advances neither tx nor rx) and wedged the
        // pair for good — while also starving the P7 churn counter.
        assert!(SRFLX_HANDSHAKE_DEADLINE < PUBLIC_HANDSHAKE_DEADLINE);
        assert!(LAN_HANDSHAKE_DEADLINE < PUBLIC_HANDSHAKE_DEADLINE);
        assert!(PUBLIC_HANDSHAKE_DEADLINE < RELAY_HANDSHAKE_DEADLINE);
        assert!(
            LAN_HANDSHAKE_DEADLINE > DIRECT_GRACE,
            "a blown LAN deadline must land past the warm-up grace"
        );
        assert!(
            RELAY_HANDSHAKE_DEADLINE > DIRECT_GRACE,
            "a blown relay deadline must land past the warm-up grace"
        );
        assert_eq!(DirectTier::Lan.handshake_deadline(), LAN_HANDSHAKE_DEADLINE);
        assert_eq!(
            DirectTier::Relay.handshake_deadline(),
            RELAY_HANDSHAKE_DEADLINE
        );
        // PR-E — the escalation thresholds live in the monitor now; keep the
        // cross-tier relationships the deleted legacy tests guarded (const
        // blocks: these are compile-time invariants, which is the point).
        const {
            assert!(path::MAX_FAILURES_SRFLX > path::MAX_FAILURES_LAN_PUBLIC);
        }
        assert!(path::H_ESCALATED.as_secs() > path::H_ORDINARY.as_secs() * 5);
    }

    /// Phase C (D7 + CC1) — the health sweep tears down a zombie srflx punch (a
    /// Srflx-tier carrier that never completed its WG handshake) once past the
    /// srflx deadline, and books the failure ONLY on the srflx cooldown tier —
    /// never poisoning the proven LAN or public-direct tiers.
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_tears_down_zombie_srflx_and_cools_only_srflx_tier() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        // A direct peer dialing a DEAD destination → the handshake never
        // completes → `peer_handshake_done` stays false (the zombie condition).
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 2);
        wg.add_direct_peer(
            sock.clone(),
            peer_kp.public.to_bytes(),
            overlay_ip,
            dead,
            true,
        )
        .await;
        assert_eq!(
            wg.peer_handshake_done(&peer_kp.public.to_bytes()),
            Some(false),
            "precondition: the punch never handshook"
        );

        let nid = ObjectId::from_bytes([5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                // Installed past the srflx handshake deadline (and the grace).
                since: Instant::now()
                    .checked_sub(Duration::from_secs(SRFLX_HANDSHAKE_DEADLINE.as_secs() + 3))
                    .unwrap(),
                public_direct_dst: Some(dead),
                ..Installed::base(
                    peer_kp.public.to_bytes(),
                    overlay_ip,
                    DirectTier::Srflx,
                    Instant::now(),
                )
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;

        assert!(
            !by_node.contains_key(&nid),
            "the zombie srflx carrier is torn down"
        );
        // PR-E — the failure bookkeeping is the monitor's suppression plane.
        let now = Instant::now();
        let s = rt.path_shadow.lock().unwrap();
        assert!(
            !s.mon.eligible(&nid, DirectTier::Srflx, now),
            "the srflx suppression penalty is booked"
        );
        assert_eq!(
            s.mon.strikes(&nid, DirectTier::Srflx),
            1,
            "one srflx strike"
        );
        assert!(
            s.mon.eligible(&nid, DirectTier::Lan, now) && s.mon.strikes(&nid, DirectTier::Lan) == 0,
            "CC1: the LAN tier is NOT poisoned"
        );
        assert!(
            s.mon.eligible(&nid, DirectTier::Public, now)
                && s.mon.strikes(&nid, DirectTier::Public) == 0,
            "CC1: the public-direct tier is NOT poisoned"
        );
    }

    /// rc.204 — the health sweep tears down a zombie LAN carrier (a Lan-tier
    /// carrier that never completed its WG handshake) once past the LAN
    /// deadline, and books the failure ONLY on the LAN cooldown tier. Before
    /// rc.204 the LAN tier had no handshake deadline: pre-handshake tx/rx stay
    /// flat, so the rx-flat heuristic never fired and a false same-subnet match
    /// was a PERMANENT zombie with no relay fallback (field-observed
    /// 2026-07-21: every LAN pair wedged in `HANDSHAKE(REKEY_TIMEOUT)`).
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_tears_down_zombie_lan_and_cools_only_lan_tier() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        // A LAN carrier dialing a DEAD destination → the handshake never
        // completes → `peer_handshake_done` stays false (the zombie condition).
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 3);
        wg.add_direct_peer(
            sock.clone(),
            peer_kp.public.to_bytes(),
            overlay_ip,
            dead,
            true,
        )
        .await;
        assert_eq!(
            wg.peer_handshake_done(&peer_kp.public.to_bytes()),
            Some(false),
            "precondition: the LAN carrier never handshook"
        );

        let nid = ObjectId::from_bytes([6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                // Installed past the LAN handshake deadline (and the grace).
                since: Instant::now()
                    .checked_sub(Duration::from_secs(LAN_HANDSHAKE_DEADLINE.as_secs() + 3))
                    .unwrap(),
                ..Installed::base(
                    peer_kp.public.to_bytes(),
                    overlay_ip,
                    DirectTier::Lan,
                    Instant::now(),
                )
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;

        assert!(
            !by_node.contains_key(&nid),
            "the zombie LAN carrier is torn down"
        );
        // PR-E — the failure bookkeeping is the monitor's suppression plane.
        let now = Instant::now();
        let s = rt.path_shadow.lock().unwrap();
        assert!(
            !s.mon.eligible(&nid, DirectTier::Lan, now),
            "the LAN suppression penalty is booked"
        );
        assert_eq!(s.mon.strikes(&nid, DirectTier::Lan), 1, "one LAN strike");
        assert!(
            s.mon.eligible(&nid, DirectTier::Srflx, now)
                && s.mon.strikes(&nid, DirectTier::Srflx) == 0,
            "CC1: the srflx tier is NOT poisoned"
        );
        assert!(
            s.mon.eligible(&nid, DirectTier::Public, now)
                && s.mon.strikes(&nid, DirectTier::Public) == 0,
            "CC1: the public-direct tier is NOT poisoned"
        );
    }

    /// Net-change acceleration — `force_poke` arms a revalidation poke on an
    /// established direct carrier with FRESH rx (none of the passive gates
    /// met), and without the flag the same sweep arms nothing. This is the
    /// contract that collapses the winhost-a CP-connect failover from ~90 s
    /// (waiting out `POKE_SILENCE_AFTER` + the rx-stale race) to ~one
    /// handshake deadline: the OS route event is the suspicion, the poke is
    /// the honest proof either way.
    #[tokio::test(flavor = "multi_thread")]
    async fn netchange_force_poke_arms_without_silence() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 5);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock.clone(), pk, overlay_ip, dead, true)
            .await;
        wg.test_latch_handshake_done(&pk);

        let nid = ObjectId::from_bytes([8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                // Past the warm-up grace but heard from JUST NOW, and young
                // enough that the stale-proof trigger (POKE_PROOF_AFTER,
                // 120 s — since_proof falls back to install age when we never
                // initiated) is nowhere near: NO passive trigger can fire.
                since: Instant::now().checked_sub(Duration::from_secs(30)).unwrap(),
                last_rx_at: Instant::now(),
                ..Installed::base(pk, overlay_ip, DirectTier::Lan, Instant::now())
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        // Control: no net-change flag → the fresh carrier is left alone.
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node.get(&nid).is_some_and(|e| e.poke.is_none()),
            "fresh carrier is not poked without the net-change flag"
        );

        // Net-change flag → the same fresh carrier gets a forced poke armed
        // (and survives the sweep — arming never kills).
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::Major,
        )
        .await;
        assert!(
            by_node
                .get(&nid)
                .is_some_and(|e| e.poke.is_some_and(|p| p.from_major)),
            "a Major forces a revalidation poke despite fresh rx, STAMPED \
             `from_major` (the stamp is what buys the tight conviction window)"
        );

        // #26 — the CHATTY cause arms the same poke but must NOT stamp it: an
        // addr/iface signal fires up to once per 3 s (a Docker/WSL adapter
        // blinking, a lease renewal) against carriers that are usually
        // healthy, so judging it on one round trip would demote every direct
        // pair on the box. Only the ≤1-per-120 s Major earns that.
        by_node.get_mut(&nid).unwrap().poke = None;
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::AddrIface,
        )
        .await;
        let p = by_node
            .get(&nid)
            .and_then(|e| e.poke)
            .expect("an addr/iface signal still arms the forced poke (pre-#26 behaviour)");
        assert!(
            !p.from_major,
            "an addr/iface signal must NOT inherit the Major conviction window"
        );
    }

    /// A minimal netmap peer for the demote-follow tests: derp-capable and
    /// reachable, with no endpoints (the follow resolves by pubkey, not by
    /// candidate). Shared so the two tests cannot drift apart on the fields
    /// that gate the path under test.
    fn test_netmap_peer(nid: ObjectId, overlay_ip: Ipv4Addr, kp: &WgKeypair) -> NetmapPeer {
        NetmapPeer {
            node_id: nid,
            overlay_ip: overlay_ip.to_string(),
            name: "pc".into(),
            wg_public_key: kp.public_base64(),
            supports_derp: true,
            supports_derp_floor: true,
            reachable: true,
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: false,
            supports_relay_single: false,
            supports_forced_derp: false,
            caps: None,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        }
    }

    /// #34 — a carrier we JUST promoted must survive the peer catching up.
    ///
    /// The peer has its own probe → latch → cutover to finish (4.2-7.4 s
    /// measured on a healthy LAN) and is legitimately still sending over the
    /// relay until then. Without a grace those in-flight frames read as "the
    /// peer relays instead" and tear down the promotion we just made — caught
    /// live 2026-08-26, promote and follow in the SAME SECOND, on a pair whose
    /// peer had itself INITIATED the direct handshake:
    ///
    ///   22:59:01  accepted inbound direct handshake as a PROBE
    ///   22:59:06  direct carrier PROMOTED (relay held throughout)
    ///   22:59:06  peer is relaying to us over /derp — following it (demote-follow)
    ///
    /// Each such round also books a strike, and #31 escalates the hold-down
    /// 3→6→12→15 min, so a pair pins itself to a relay for a quarter of an
    /// hour by the act of converging. Six laptops on one table sat on relay
    /// because of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_just_promoted_carrier_is_not_torn_down_by_the_peer_catching_up() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let pk = peer_kp.public.to_bytes();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
        let mux = DerpMux::new(kp.public.to_bytes()).0;
        let mut relay = Some(RelayCoordinator::new(
            out_tx,
            kp.public.to_bytes(),
            true,
            vec![],
            Some(mux),
        ));
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 65, 4, 34);
        wg.add_direct_peer(sock.clone(), pk, overlay_ip, dst, true)
            .await;
        let nid = ObjectId::from_bytes([9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();
        current_peers.insert(nid, test_netmap_peer(nid, overlay_ip, &peer_kp));
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut bq = test_relay_bq();
        let mut cooldown: HashMap<ObjectId, Instant> = HashMap::new();

        // Promoted one second ago — the peer is still cutting over.
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed::base(
                pk,
                overlay_ip,
                DirectTier::Lan,
                Instant::now() - Duration::from_secs(1),
            ),
        );
        assert!(
            !rt.demote_follow(
                pk,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut cooldown,
            )
            .await,
            "a carrier promoted 1 s ago must NOT be torn down by the peer's \
             in-flight relay frames"
        );
        assert!(
            by_node[&nid].is_direct,
            "and it must still be the direct carrier afterwards"
        );
        assert!(
            cooldown.is_empty(),
            "no strike, no cooldown — nothing disagreed"
        );

        // Past the grace, the same signal IS a real disagreement and is followed.
        by_node.insert(
            nid,
            Installed::base(
                pk,
                overlay_ip,
                DirectTier::Lan,
                Instant::now() - PROMOTE_FOLLOW_GRACE - Duration::from_secs(1),
            ),
        );
        assert!(
            rt.demote_follow(
                pk,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut cooldown,
            )
            .await,
            "past the grace, a peer still relaying to us is a genuine disagreement"
        );
    }

    /// #27 — the demote-follow, end to end. A peer we hold on a DIRECT carrier
    /// that is relaying to us over `/derp` flips onto DERP immediately, instead
    /// of waiting for our own passive detectors — which, on the end whose
    /// network did NOT change, means no netstate Major, so `POKE_SILENCE_AFTER`
    /// (floored by the ~25 s WG keepalive) plus a tier deadline. Field
    /// 2026-08-24: **67 s**, with BOTH directions dark for all of it.
    ///
    /// The three bounds are asserted with it: an unknown pubkey is ignored, a
    /// peer already ON derp is a no-op, and the per-peer cooldown holds.
    #[tokio::test(flavor = "multi_thread")]
    async fn demote_follow_flips_a_direct_carrier_onto_derp() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let pk = peer_kp.public.to_bytes();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);

        // A coordinator with a LIVE /derp mux — the follow builds over it.
        let mux = DerpMux::new(kp.public.to_bytes()).0;
        let mut relay = Some(RelayCoordinator::new(
            out_tx,
            kp.public.to_bytes(),
            true,
            vec![],
            Some(mux),
        ));

        // The peer, on a DIRECT (LAN) carrier that looks perfectly healthy.
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 65, 4, 28);
        wg.add_direct_peer(sock.clone(), pk, overlay_ip, dst, true)
            .await;
        let nid = ObjectId::from_bytes([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            // #34 — AGED past `PROMOTE_FOLLOW_GRACE`: this test is about a peer that
            // genuinely disagrees, not one still cutting over. The grace case is
            // covered by `a_just_promoted_carrier_is_not_torn_down_by_the_peer_catching_up`.
            Installed::base(
                pk,
                overlay_ip,
                DirectTier::Lan,
                Instant::now() - PROMOTE_FOLLOW_GRACE - Duration::from_secs(1),
            ),
        );

        let mut current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();
        current_peers.insert(
            nid,
            NetmapPeer {
                node_id: nid,
                overlay_ip: overlay_ip.to_string(),
                name: "pc".into(),
                wg_public_key: peer_kp.public_base64(),
                supports_derp: true,
                supports_derp_floor: true,
                reachable: true,
                endpoints: vec![],
                lan_endpoints: vec![],
                srflx_endpoints: vec![],
                srflx_nat: None,
                udp_dialer_ok: None,
                relay_home: None,
                warm_relay_endpoint: None,
                supports_quic: false,
                supports_relay_single: false,
                supports_forced_derp: false,
                caps: None,
                supports_overlay_echo: false,
                supports_p2pctl: false,
                supports_org_relay: false,
                relay_strategy: None,
                prefer_relay_ms: None,
                routes: vec![],
                agent_id: None,
                ingress_rules: None,
                ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
                backbone_only: false,
                reply_only_peer: false,
                allow_routed_replies: false,
                origin_exposure_epoch: None,
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut bq = test_relay_bq();
        let mut cooldown: HashMap<ObjectId, Instant> = HashMap::new();

        // A pubkey nobody in the netmap owns must be ignored outright — the
        // first bound on a signal that arrives from the network.
        assert!(
            !rt.demote_follow(
                [0xAB; 32],
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut cooldown,
            )
            .await,
            "an unknown pubkey must never move a carrier"
        );
        assert!(cooldown.is_empty(), "and must not even arm the cooldown");

        // The real signal: the peer is relaying to us. Follow it.
        assert!(
            rt.demote_follow(
                pk,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut cooldown,
            )
            .await,
            "a known peer relaying to us must flip our carrier"
        );
        let e = by_node.get(&nid).expect("still installed");
        assert_eq!(
            e.relay_kind,
            Some(crate::overlay::relay_link::RelayKind::Derp),
            "the carrier must now be DERP — the path the peer is actually using"
        );
        assert_eq!(e.tier, DirectTier::Relay);

        // #29 — the follow must SUPPRESS the tier it left, or make-before-break
        // re-promotes it on its next probe and the pair flaps on MBB's cadence
        // (field: every 60 s for hours). Decaying, so direct returns by itself.
        assert!(
            rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .strikes(&nid, DirectTier::Lan)
                >= 1,
            "following a peer onto DERP must suppress the direct tier we left"
        );

        // Repeat notices are ordinary (frames in flight when we flipped) and
        // must be inert, not a rebuild loop.
        assert!(
            !rt.demote_follow(
                pk,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut cooldown,
            )
            .await,
            "a peer already ON derp is a no-op"
        );

        // And the cooldown holds even if the carrier is somehow not derp.
        by_node.get_mut(&nid).unwrap().relay_kind = None;
        assert!(
            !rt.demote_follow(
                pk,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut cooldown,
            )
            .await,
            "the per-peer cooldown must bound how often a follow can fire"
        );
    }

    /// The member's half of the server's prefer-relay verdict, end to end. A
    /// pair on a healthy-looking DIRECT carrier whose netmap row arrives with
    /// `prefer_relay_ms` moves to the relay and stays there: no direct tier
    /// is selected, and nothing is booked against the tier it left, so the
    /// moment the server withdraws the verdict the ordinary upgrade is back.
    /// With the kill switch thrown the same row does nothing at all.
    ///
    /// Before this the pair had no way onto the relay short of its direct
    /// carrier dying (lab 2026-11-11: ten minutes on a 960 ms direct path
    /// with a 620 ms relay beside it).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_prefer_relay_verdict_moves_a_direct_pair_to_the_relay_and_holds_it() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let pk = peer_kp.public.to_bytes();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
        let mux = DerpMux::new(kp.public.to_bytes()).0;
        let mut relay = Some(RelayCoordinator::new(
            out_tx,
            kp.public.to_bytes(),
            true,
            vec![],
            Some(mux),
        ));
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 65, 4, 29);
        let nid = ObjectId::from_bytes([9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut bq = test_relay_bq();
        let mut probes: HashMap<ObjectId, UpgradeProbe> = HashMap::new();
        let mut current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();
        current_peers.insert(nid, test_netmap_peer(nid, overlay_ip, &peer_kp));
        let lan = path::TierAvailability {
            lan: true,
            ..Default::default()
        };
        let stamped = |ms: Option<u32>| NetmapPeer {
            prefer_relay_ms: ms,
            ..current_peers[&nid].clone()
        };

        // -- the kill switch: the row is ignored, the pair stays direct --------
        wg.add_direct_peer(sock.clone(), pk, overlay_ip, dst, true)
            .await;
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                hs_done: true,
                ..Installed::base(pk, overlay_ip, DirectTier::Lan, Instant::now())
            },
        );
        let mut off = prefer_relay::PreferRelay::with(false);
        assert!(!rt.note_prefer_relay_rows(&off, &[stamped(Some(60_000))]));
        assert!(
            !rt.enforce_prefer_relay(
                &mut off,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut probes,
            )
            .await
        );
        assert!(by_node[&nid].is_direct, "switched off: nothing moves");
        assert!(
            !rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .prefer_relay_active(&nid, Instant::now()),
            "and no hold is taken"
        );

        // -- on: no verdict, nothing moves ---------------------------------
        let mut st = prefer_relay::PreferRelay::with(true);
        rt.note_prefer_relay_rows(&st, &[stamped(None)]);
        assert!(
            !rt.enforce_prefer_relay(
                &mut st,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut probes,
            )
            .await
        );
        assert!(by_node[&nid].is_direct);

        // -- the verdict: the pair moves to the relay ------------------------
        rt.note_prefer_relay_rows(&st, &[stamped(Some(60_000))]);
        assert!(
            rt.enforce_prefer_relay(
                &mut st,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut probes,
            )
            .await,
            "a held pair on a direct carrier is moved"
        );
        let e = by_node.get(&nid).expect("still installed");
        assert_eq!(e.relay_kind, Some(RelayKind::Derp));
        assert!(!e.is_direct);
        {
            let mut shadow = rt.path_shadow.lock().unwrap();
            let now = Instant::now();
            assert_eq!(
                shadow.mon.strikes(&nid, DirectTier::Lan),
                0,
                "nothing is booked against the tier it left: the path did not fail"
            );
            assert_eq!(
                shadow
                    .mon
                    .decide(&nid, path::Incumbent::Relay, lan, true, now, true),
                path::PathAction::Keep,
                "and while the verdict stands the direct tier is not probed"
            );
        }
        // Enforcing again is a no-op: the pair is where the verdict wants it.
        assert!(
            !rt.enforce_prefer_relay(
                &mut st,
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &current_peers,
                &mut bq,
                &mut probes,
            )
            .await
        );

        // -- withdrawn: the ordinary upgrade is back at once ------------------
        assert!(
            rt.note_prefer_relay_rows(&st, &[stamped(Some(0))]),
            "a withdrawal is reported, so the loop walks now"
        );
        let mut shadow = rt.path_shadow.lock().unwrap();
        assert_eq!(
            shadow.mon.decide(
                &nid,
                path::Incumbent::Relay,
                lan,
                true,
                Instant::now(),
                true
            ),
            path::PathAction::Probe(DirectTier::Lan)
        );
    }

    /// #26 — a net-change RE-ARMS a poke that is already in flight, and the
    /// re-arm both restamps the clock and marks the poke net-change-class.
    ///
    /// This is the second half of the VPN-transition hole: the pre-#26 arming
    /// sat behind `last_poke_at.is_none()`, so a poke armed by the silence or
    /// proof trigger seconds before a VPN connect kept its establish-sized
    /// tier deadline (12-30 s) and blackholed that pair for the whole window
    /// while its neighbours failed over in ~2 s. Re-arming is also what makes
    /// the tight window honest: it judges an initiation sent NOW, not one
    /// whose last boringtun re-send may already be ~5 s old.
    #[tokio::test(flavor = "multi_thread")]
    async fn major_rearms_a_poke_already_in_flight() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 6);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock.clone(), pk, overlay_ip, dead, true)
            .await;
        wg.test_latch_handshake_done(&pk);

        let nid = ObjectId::from_bytes([9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // An ORDINARY poke armed 5 s ago (as the silence trigger would), on a
        // Public-tier carrier whose deadline is 30 s — so nothing convicts it
        // yet, and pre-#26 nothing would re-arm it either.
        let armed_at = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                since: Instant::now().checked_sub(Duration::from_secs(30)).unwrap(),
                last_rx_at: Instant::now(),
                poke: Some(PokeArm {
                    at: armed_at,
                    from_major: false,
                    from_business: false,
                    from_confirm: false,
                }),
                ..Installed::base(pk, overlay_ip, DirectTier::Public, Instant::now())
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::Major,
        )
        .await;

        let p = by_node
            .get(&nid)
            .expect("carrier survives the arming sweep")
            .poke
            .expect("the poke is still armed");
        assert!(
            p.from_major,
            "a net-change must PROMOTE an in-flight poke to the tight window"
        );
        assert!(
            p.at > armed_at,
            "the re-arm must restamp the clock — judging a 2 s window against a \
             5 s-old initiation would convict on stale evidence"
        );
    }

    /// An installed ORG carrier lives only as long as its session. Once the
    /// server revoked it, the very next sweep convicts the carrier, with no
    /// send needed to trip the latch first. Field 2026-10-27 (rf-84f661a5a7e3,
    /// finding 4): a revoke left the pair with no send carrier for 2.8 s and
    /// 4.5 s, until a send failed and the next 5 s tick saw it. A recent relay
    /// refresh must not postpone this authoritative withdrawal; an ordinary
    /// stale DERP carrier still observes the refresh holdoff.
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_convicts_an_org_carrier_whose_session_is_gone() {
        for (kind, lost) in [(RelayKind::Derp, false), (RelayKind::Org, true)] {
            let kp = WgKeypair::generate();
            let peer_kp = WgKeypair::generate();
            let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
            let (tun_mock, _inj, _del) = MockTun::new();
            let tf: TunFactory = {
                let m = tun_mock.clone();
                Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
            };
            let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
            let mut relay = Some(RelayCoordinator::new(
                out_tx,
                kp.public.to_bytes(),
                true,
                vec![],
                None,
            ));
            let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            wg.ensure_direct_demux(sock.clone());
            let ip = Ipv4Addr::new(100, 64, 0, 5);
            let pk = peer_kp.public.to_bytes();
            wg.add_direct_peer(sock, pk, ip, "127.0.0.1:9".parse().unwrap(), true)
                .await;
            wg.test_latch_handshake_done(&pk);
            let nid = ObjectId::from_bytes([75, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            let now = Instant::now();
            let stale = now.checked_sub(Duration::from_secs(180)).unwrap();
            let mut by_node = HashMap::new();
            by_node.insert(
                nid,
                Installed {
                    since: stale,
                    last_rx_at: if kind == RelayKind::Derp { stale } else { now },
                    relay_kind: Some(kind),
                    ..Installed::base(pk, ip, DirectTier::Relay, Instant::now())
                },
            );
            let tun: Arc<dyn TunIo> = tun_mock;
            let mut refresh = HashMap::from([(nid, now + RELAY_REFRESH_COOLDOWN)]);
            let peers = HashMap::new();
            assert_eq!(
                rt.sweep_carrier_health(
                    &mut wg,
                    &mut by_node,
                    &mut relay,
                    &tun,
                    &mut refresh,
                    &peers,
                    ForcedPoke::No
                )
                .await,
                lost,
                "{kind:?} carrier with no org session during relay refresh holdoff"
            );
            assert_eq!(by_node.contains_key(&nid), !lost);
            if kind == RelayKind::Derp {
                // The held carrier is actually stale: without the holdoff the
                // same sweep must remove it. Missing ORG authority alone gets
                // the immediate-withdrawal exception above.
                refresh.remove(&nid);
                assert!(
                    rt.sweep_carrier_health(
                        &mut wg,
                        &mut by_node,
                        &mut relay,
                        &tun,
                        &mut refresh,
                        &peers,
                        ForcedPoke::No
                    )
                    .await
                );
                assert!(!by_node.contains_key(&nid));
            }
        }
    }

    /// #279 — field 2026-11-03 (native Windows ↔ WSL node, ~40 s blackhole):
    /// handshakes kept completing while every DATA packet was lost, so each
    /// business proof read "answered", was cleared, and the scout re-armed a
    /// new one, forever. A business proof whose handshake answered but whose
    /// data path is silent must stay pending (so the standby tee stays wanted),
    /// convict after BUSINESS_DATA_DEADLINE, and settle as soon as an
    /// authenticated transport datagram arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_business_proof_needs_data_not_only_a_handshake() {
        let kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let window = crate::overlay::lifecycle::BUSINESS_DATA_DEADLINE;
        // peer A: proof armed past the data window; peer B: proof armed just now.
        let a = WgKeypair::generate().public.to_bytes();
        let b = WgKeypair::generate().public.to_bytes();
        let (ia, ib) = (Ipv4Addr::new(100, 64, 0, 5), Ipv4Addr::new(100, 64, 0, 6));
        let (na, nb) = (
            ObjectId::from_bytes([79, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ObjectId::from_bytes([79, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        );
        // peer C: like A, but nothing was sent after its proof armed.
        let c = WgKeypair::generate().public.to_bytes();
        let ic = Ipv4Addr::new(100, 64, 0, 4);
        let nc = ObjectId::from_bytes([79, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut by_node = HashMap::new();
        for (nid, pk, ip, poke_age) in [
            (na, a, ia, window + Duration::from_secs(2)),
            (nb, b, ib, Duration::from_secs(1)),
            (nc, c, ic, window + Duration::from_secs(2)),
        ] {
            wg.add_direct_peer(sock.clone(), pk, ip, dead, true).await;
            wg.test_latch_handshake_done(&pk);
            by_node.insert(
                nid,
                Installed {
                    since: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
                    last_rx_at: Instant::now(),
                    poke: Some(PokeArm {
                        at: Instant::now().checked_sub(poke_age).unwrap(),
                        from_major: false,
                        from_business: true,
                        from_confirm: false,
                    }),
                    ..Installed::base(pk, ip, DirectTier::Srflx, Instant::now())
                },
            );
            // The handshake answered (stamped after each arm instant); no data.
            wg.test_stamp_initiator_hs(&pk);
        }
        // A kept sending after its proof armed (the 11-03 blackhole); C's
        // sender is sparse: its one unanswered packet was simply lost.
        for (nid, pk, sent_after) in [(na, a, 5), (nc, c, 0)] {
            wg.test_set_ip_traffic(&pk, 10, 10);
            let at = by_node[&nid].poke.unwrap().at;
            by_node.get_mut(&nid).unwrap().proof_tx_mark = Some((at, 10));
            wg.test_set_ip_traffic(&pk, 10 + sent_after, 10);
        }
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay = None;
        let mut refresh = HashMap::new();
        let peers = HashMap::new();
        assert_eq!(
            establish::poke_settled(&wg, &b, true, by_node[&nb].poke.unwrap()),
            (false, true),
            "a handshake alone leaves a business proof pending on data (tee stays wanted)"
        );
        let lost = rt
            .sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut refresh,
                &peers,
                ForcedPoke::No,
            )
            .await;
        assert!(
            lost,
            "handshake-only answers past the data window convict the carrier"
        );
        assert!(
            !by_node.contains_key(&na),
            "A's direct carrier is torn down for a relay rebuild"
        );
        assert!(
            by_node[&nb].poke.is_some(),
            "B is inside its window: still pending, not settled by the handshake"
        );
        assert!(
            by_node.contains_key(&nc) && by_node[&nc].poke.is_none(),
            "nothing sent since C's proof armed: the handshake settles it, no data owed"
        );
        wg.test_stamp_data_rx(&b);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut refresh,
            &peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node[&nb].poke.is_none(),
            "data back on the direct carrier settles B's proof"
        );
        assert!(by_node.contains_key(&nb), "and B keeps its direct carrier");
    }

    /// T9-2 + #279 non-regression:
    /// 1) When a direct carrier is healthy in both directions and the peer's
    ///    ACL drops traffic as `NotPermitted`, the peer's rate-limited reject
    ///    reply settles A's business proof and keeps `bad_sweeps == 0`, so the
    ///    healthy direct carrier is NEVER falsely convicted.
    /// 2) When the direct carrier's `B -> A` transport data path is genuinely
    ///    blackholed (handshakes types 1..=3 pass, type-4 transport drops — the
    ///    exact #279 failure mode), B's reject frame is lost on that broken
    ///    direct path too, so `sweep_carrier_health` STILL convicts the direct
    ///    carrier past `BUSINESS_DATA_DEADLINE`.
    #[tokio::test(flavor = "multi_thread")]
    async fn t9_2_acl_denied_traffic_keeps_healthy_direct_alive_while_279_still_convicts_one_way_blackhole()
     {
        use crate::overlay::router::RpfMode;
        use meshharbor_remote_control::models::{OverlayRule, PortRange, ProtocolKind};

        async fn run_case(drop_b_to_a_transport: bool) -> bool {
            let kp_a = WgKeypair::generate();
            let kp_b = WgKeypair::generate();
            let (pk_a, pk_b) = (kp_a.public.to_bytes(), kp_b.public.to_bytes());
            let (ip_a, ip_b) = (Ipv4Addr::new(100, 64, 0, 21), Ipv4Addr::new(100, 64, 0, 22));

            let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let proxy_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let proxy_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let addr_a = sock_a.local_addr().unwrap();
            let addr_b = sock_b.local_addr().unwrap();
            let p_for_a = proxy_a.local_addr().unwrap();
            let p_for_b = proxy_b.local_addr().unwrap();

            let pa = proxy_a.clone();
            let pb = proxy_b.clone();
            let fwd_ab = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, _)) = pa.recv_from(&mut buf).await {
                    let _ = pb.send_to(&buf[..n], addr_b).await;
                }
            });
            let pa2 = proxy_a.clone();
            let pb2 = proxy_b.clone();
            let dropping = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drop_flag = dropping.clone();
            let fwd_ba = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, _)) = pb2.recv_from(&mut buf).await {
                    let is_transport = n >= 32 && buf[..4] == [4, 0, 0, 0];
                    if is_transport && drop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                        continue;
                    }
                    let _ = pa2.send_to(&buf[..n], addr_a).await;
                }
            });

            let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
            let (tun_mock, _inj, _del) = MockTun::new();
            let tf: TunFactory = {
                let m = tun_mock.clone();
                Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
            };
            let rt = OverlayRuntime::new_relay(kp_a.clone(), out_tx, tf, 1280);
            let (mut wg_a, mut rx_a) = WgDevice::new(kp_a.secret.clone());
            let (mut wg_b, _rx_b) = WgDevice::new(kp_b.secret.clone());
            wg_a.set_rpf_mode(RpfMode::Warn);
            wg_b.set_rpf_mode(RpfMode::Warn);
            wg_a.set_local_scope(Some(ip_a), &[]);
            wg_b.set_local_scope(Some(ip_b), &[]);

            let mut np_a = test_netmap_peer(ObjectId::new(), ip_a, &kp_a);
            np_a.ingress_rules = Some(vec![OverlayRule {
                expires_at_ms: None,
                cidr: format!("{ip_b}/32"),
                port_range: PortRange { low: 22, high: 22 },
                proto: ProtocolKind::Tcp,
            }]);
            wg_b.sync_peer_ingress(&HashMap::from([(np_a.node_id, np_a)]));
            let mut np_b = test_netmap_peer(ObjectId::new(), ip_b, &kp_b);
            np_b.ingress_rules = Some(Vec::new());
            wg_a.sync_peer_ingress(&HashMap::from([(np_b.node_id, np_b.clone())]));

            wg_a.ensure_direct_demux(sock_a.clone());
            wg_b.ensure_direct_demux(sock_b.clone());
            wg_a.add_direct_peer(sock_a.clone(), pk_b, ip_b, p_for_a, true)
                .await;
            wg_b.add_direct_peer(sock_b.clone(), pk_a, ip_a, p_for_b, false)
                .await;

            let deadline = Instant::now() + Duration::from_secs(5);
            while !wg_a.is_connected(&pk_b).await && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                wg_a.is_connected(&pk_b).await,
                "direct WG handshake established"
            );

            dropping.store(drop_b_to_a_transport, std::sync::atomic::Ordering::Relaxed);

            let window = crate::overlay::lifecycle::BUSINESS_DATA_DEADLINE;
            let poke_at = Instant::now()
                .checked_sub(window + Duration::from_secs(2))
                .unwrap_or_else(Instant::now);
            tokio::time::sleep(Duration::from_millis(5)).await;

            let mut syn = vec![0u8; 40];
            syn[0] = 0x45;
            syn[2..4].copy_from_slice(&40u16.to_be_bytes());
            syn[8] = 64;
            syn[9] = 6;
            syn[12..16].copy_from_slice(&ip_a.octets());
            syn[16..20].copy_from_slice(&ip_b.octets());
            syn[20..22].copy_from_slice(&50100u16.to_be_bytes());
            syn[22..24].copy_from_slice(&3389u16.to_be_bytes());
            syn[32] = 0x50;
            syn[33] = 0x02;

            let (tx0, rx0) = wg_a.peer_traffic(&pk_b).unwrap();
            let _ = wg_a.send_to_peer(&pk_b, &syn).await;
            let _ = tokio::time::timeout(Duration::from_millis(250), rx_a.recv()).await;
            wg_a.test_stamp_initiator_hs(&pk_b);

            let nb = np_b.node_id;
            let mut by_node = HashMap::from([(
                nb,
                Installed {
                    since: Instant::now()
                        .checked_sub(Duration::from_secs(60))
                        .unwrap_or_else(Instant::now),
                    last_rx_at: Instant::now(),
                    last_traffic: (tx0, rx0),
                    bad_sweeps: 2,
                    poke: Some(PokeArm {
                        at: poke_at,
                        from_major: false,
                        from_business: true,
                        from_confirm: false,
                    }),
                    ..Installed::base(pk_b, ip_b, DirectTier::Srflx, Instant::now())
                },
            )]);
            let tun: Arc<dyn TunIo> = tun_mock;
            let mut relay = None;
            let mut refresh = HashMap::new();
            let peers = HashMap::new();
            let lost = rt
                .sweep_carrier_health(
                    &mut wg_a,
                    &mut by_node,
                    &mut relay,
                    &tun,
                    &mut refresh,
                    &peers,
                    ForcedPoke::No,
                )
                .await;
            fwd_ab.abort();
            fwd_ba.abort();
            lost
        }

        assert!(
            !run_case(false).await,
            "healthy direct carrier MUST NOT be convicted when traffic is ACL-denied on B"
        );
        assert!(
            run_case(true).await,
            "#279 non-regression: genuinely blackholed B->A transport MUST STILL convict direct"
        );
    }

    /// #280 — the scout books an answered-but-unconfirmed handshake's due
    /// instant (which pulls the next tick forward), and the sweep convicts a
    /// direct carrier whose answered handshake stayed unconfirmed past
    /// RESPONDER_CONFIRM_DEADLINE, while a confirmed one keeps its carrier.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unconfirmed_answered_handshake_is_verified_before_it_convicts() {
        let kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let deadline = crate::overlay::lifecycle::RESPONDER_CONFIRM_DEADLINE;
        let a = WgKeypair::generate().public.to_bytes();
        let b = WgKeypair::generate().public.to_bytes();
        let na = ObjectId::from_bytes([80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let nb = ObjectId::from_bytes([80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let c = WgKeypair::generate().public.to_bytes();
        let nc = ObjectId::from_bytes([80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut by_node = HashMap::new();
        for (nid, pk, ip) in [
            (na, a, Ipv4Addr::new(100, 64, 0, 7)),
            (nb, b, Ipv4Addr::new(100, 64, 0, 8)),
            (nc, c, Ipv4Addr::new(100, 64, 0, 9)),
        ] {
            wg.add_direct_peer(sock.clone(), pk, ip, dead, true).await;
            wg.test_latch_handshake_done(&pk);
            by_node.insert(
                nid,
                Installed {
                    since: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
                    last_rx_at: Instant::now(),
                    ..Installed::base(pk, ip, DirectTier::Srflx, Instant::now())
                },
            );
        }
        // A and B both answered an initiation just now; neither confirmed yet.
        // (Real waiting, not backdating: a test process's monotonic epoch is
        // near zero, so a backdated stamp would saturate.)
        wg.test_stamp_responder_hs(&a, Duration::ZERO);
        wg.test_stamp_responder_hs(&b, Duration::ZERO);
        wg.test_stamp_responder_hs(&c, Duration::ZERO);
        let mut samples = HashMap::new();
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        let now = Instant::now();
        let due = by_node[&na]
            .confirm_due
            .expect("an unconfirmed answer is booked");
        assert!(
            due > now && due <= now + deadline,
            "due within the confirmation window"
        );
        let wait =
            business_poke_recheck(&by_node, now).expect("the due instant pulls the tick forward");
        assert!(
            wait <= deadline + Duration::from_millis(300) && wait < FALLBACK_TICK,
            "rechecked at the confirmation deadline, not on the 5 s grid: {wait:?}"
        );
        // B's initiator keepalive arrives; A's and C's never do.
        wg.test_stamp_data_rx(&b);
        tokio::time::sleep(deadline + Duration::from_millis(300)).await;
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay = None;
        let mut refresh = HashMap::new();
        let peers = HashMap::new();
        let lost = rt
            .sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut refresh,
                &peers,
                ForcedPoke::No,
            )
            .await;
        assert!(
            !lost,
            "one missing keepalive is verified first, never convicted on its own"
        );
        for nid in [na, nc] {
            let p = by_node[&nid]
                .poke
                .expect("a verification round trip is out");
            assert!(p.from_confirm && p.from_business && !p.from_major);
        }
        assert!(
            by_node[&nb].poke.is_none(),
            "a confirmed answer needs no proof"
        );
        // C's verification completes (our initiation answered); A's path is
        // dead, so its verification never does.
        tokio::time::sleep(Duration::from_millis(2)).await;
        wg.test_stamp_initiator_hs(&c);
        tokio::time::sleep(business_poke_window() + Duration::from_millis(300)).await;
        let lost = rt
            .sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut refresh,
                &peers,
                ForcedPoke::No,
            )
            .await;
        assert!(
            lost,
            "an unanswered verification convicts the direct carrier"
        );
        assert!(!by_node.contains_key(&na), "A rebuilds via relay");
        assert!(
            by_node.contains_key(&nb),
            "a confirmed answer keeps B's direct carrier"
        );
        assert!(
            by_node.contains_key(&nc),
            "a verified path keeps C's carrier"
        );
        assert!(by_node[&nc].poke.is_none());
        assert_eq!(
            wg.peer_responder_unconfirmed_age(&c),
            None,
            "the verified answer is retired, so it cannot re-arm"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_business_poke_before_silence_and_through_tcp_backoff() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let ip = Ipv4Addr::new(100, 64, 0, 4);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock, pk, ip, dead, true).await;
        wg.test_latch_handshake_done(&pk);
        let nid = ObjectId::from_bytes([74, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                since: Instant::now().checked_sub(Duration::from_secs(20)).unwrap(),
                last_rx_at: Instant::now(),
                ..Installed::base(pk, ip, DirectTier::Srflx, Instant::now())
            },
        );
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay = None;
        let mut refresh = HashMap::new();
        let peers = HashMap::new();
        // A healthy idle carrier must not gain a new revalidation trigger.
        assert!(
            !rt.sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut refresh,
                &peers,
                ForcedPoke::No
            )
            .await,
            "healthy idle peers do not request an immediate repair walk"
        );
        assert!(by_node[&nid].poke.is_none());
        // A periodic/pressure proof may already be in flight when business
        // becomes one-way. Upgrade it against a fresh initiation, rather than
        // leaving the business flow behind its old establishment-sized wait.
        let earlier = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: earlier,
            from_major: false,
            from_business: false,
            from_confirm: false,
        });
        wg.test_set_ip_traffic(&pk, 1, 0);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut refresh,
            &peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node[&nid].poke.is_some(),
            "unanswered business traffic must start round-trip validation immediately"
        );
        assert_eq!(by_node[&nid].bad_sweeps, 1);
        assert!(
            by_node[&nid].poke.unwrap().from_business,
            "business suspicion must select the established-path proof window"
        );
        let armed = by_node[&nid].poke.unwrap().at;
        assert!(armed > earlier, "a shorter window needs a fresh initiation");
        wg.test_set_ip_traffic(&pk, 2, 0);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut refresh,
            &peers,
            ForcedPoke::No,
        )
        .await;
        assert_eq!(
            by_node[&nid].poke.unwrap().at,
            armed,
            "repeated suspicion must not keep moving the proof deadline"
        );
        let major_at = Instant::now();
        by_node.get_mut(&nid).unwrap().bad_sweeps = 0;
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: major_at,
            from_major: true,
            from_business: false,
            from_confirm: false,
        });
        wg.test_set_ip_traffic(&pk, 3, 0);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut refresh,
            &peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node[&nid].poke.unwrap().from_major,
            "business suspicion must not replace the more urgent Major proof"
        );
        assert_eq!(by_node[&nid].poke.unwrap().at, major_at);

        // TCP backs off and submits no further packet. Its idle interval must
        // not cancel the independent handshake proof or restart its deadline.
        let at = Instant::now()
            .checked_sub(crate::overlay::lifecycle::BUSINESS_POKE_DEADLINE + Duration::from_secs(1))
            .unwrap();
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at,
            from_major: false,
            from_business: true,
            from_confirm: false,
        });
        assert!(
            rt.sweep_carrier_health(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut refresh,
                &peers,
                ForcedPoke::No
            )
            .await,
            "a real removal requests repair immediately"
        );
        assert!(!by_node.contains_key(&nid));
        assert_eq!(
            rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .strikes(&nid, DirectTier::Srflx),
            0,
            "an active proof failure must retain the existing no-strike policy"
        );
    }

    #[test]
    fn business_data_is_owed_only_for_business_sent_after_the_proof_armed() {
        let at = Instant::now();
        let other = at.checked_sub(Duration::from_secs(1)).unwrap();
        assert!(business_data_owed(Some((at, 10)), at, Some(11)), "sent");
        assert!(
            !business_data_owed(Some((at, 10)), at, Some(10)),
            "none sent"
        );
        assert!(business_data_owed(Some((other, 10)), at, Some(10)), "stale");
        assert!(business_data_owed(None, at, Some(10)), "no mark");
        assert!(business_data_owed(Some((at, 10)), at, None), "no counters");
    }

    #[test]
    fn business_scout_arms_only_after_a_whole_unanswered_tick() {
        // A send in this sample is pending, never armed at once.
        assert_eq!(business_scout_step(false, true), (true, false));
        // Still no rx one tick later: armed, and the pending mark is spent.
        assert_eq!(business_scout_step(true, false), (false, true));
        assert_eq!(business_scout_step(true, true), (false, true));
        // Nothing sent, nothing owed.
        assert_eq!(business_scout_step(false, false), (false, false));
    }

    #[tokio::test]
    async fn business_scout_resends_one_initiation_for_an_unanswered_business_proof() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let ip = Ipv4Addr::new(100, 64, 0, 7);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock.clone(), pk, ip, dead, true).await;
        wg.test_latch_handshake_done(&pk);
        let nid = ObjectId::from_bytes([77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                since: Instant::now() - Duration::from_secs(20),
                last_rx_at: Instant::now(),
                ..Installed::base(pk, ip, DirectTier::Srflx, Instant::now())
            },
        );
        let mut samples = HashMap::new();
        wg.test_set_ip_traffic(&pk, 10, 10);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);

        // A business proof armed before the re-send point, still unanswered.
        let at = Instant::now() - crate::overlay::lifecycle::BUSINESS_POKE_RETAP_AFTER;
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at,
            from_major: false,
            from_business: true,
            from_confirm: false,
        });
        // No new business tx since the proof armed (a sparse sender): the
        // re-send must not wait for more traffic (field 2026-11-17).
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert_eq!(
            samples[&nid].retapped,
            Some(at),
            "one fresh initiation for the unanswered proof"
        );
        assert_eq!(
            by_node[&nid].poke.unwrap().at,
            at,
            "the re-send keeps the proof's window"
        );

        // A Major proof is never re-sent by the scout.
        let major = Instant::now() - Duration::from_secs(1);
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: major,
            from_major: true,
            from_business: false,
            from_confirm: false,
        });
        wg.test_set_ip_traffic(&pk, 30, 10);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert_eq!(samples[&nid].retapped, Some(at));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn business_scout_detects_loss_inside_a_mixed_health_bucket() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let ip = Ipv4Addr::new(100, 64, 0, 6);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock.clone(), pk, ip, dead, true).await;
        wg.test_latch_handshake_done(&pk);
        let nid = ObjectId::from_bytes([76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                since: Instant::now() - Duration::from_secs(20),
                last_rx_at: Instant::now(),
                ..Installed::base(pk, ip, DirectTier::Srflx, Instant::now())
            },
        );
        let mut samples = HashMap::new();
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay = None;
        let mut refresh = HashMap::new();
        let peers = HashMap::new();

        // The scout first sees healthy traffic. A fault then loses one packet,
        // but the full five-second bucket still contains pre-fault receives.
        wg.test_set_ip_traffic(&pk, 10, 10);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(by_node[&nid].poke.is_none());
        wg.test_set_ip_traffic(&pk, 11, 10);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut refresh,
            &peers,
            ForcedPoke::No,
        )
        .await;
        assert_eq!(by_node[&nid].bad_sweeps, 0);
        assert!(
            by_node[&nid].poke.is_none(),
            "the mixed health bucket masks this loss"
        );
        wg.test_bump_rx_any(&pk);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(
            by_node[&nid].poke.is_none(),
            "one sample of tx without rx is only pending: the answer may land just after the tick"
        );
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        let armed = by_node[&nid]
            .poke
            .expect("the one-second scout must start proof before the next health sweep");
        assert!(armed.from_business && !armed.from_major);
        assert_eq!(by_node[&nid].bad_sweeps, 0);
        assert_eq!(by_node[&nid].last_traffic, (11, 10));
        assert_eq!(
            wg.peer_take_rx_any(&pk),
            1,
            "the scout must not drain sweep liveness"
        );
        assert_eq!(
            rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .strikes(&nid, DirectTier::Srflx),
            0
        );

        // Repeated sends or TCP idle backoff must not move an existing deadline.
        wg.test_set_ip_traffic(&pk, 12, 10);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert_eq!(by_node[&nid].poke.unwrap().at, armed.at);
        tokio::time::sleep(Duration::from_millis(2)).await;
        wg.test_stamp_initiator_hs(&pk);
        assert!(wg.peer_initiator_hs_answered(&pk, armed.at));
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert_eq!(
            by_node[&nid].poke.unwrap().at,
            armed.at,
            "only the normal sweep settles an answered proof"
        );
        wg.test_set_ip_traffic(&pk, 12, 11);
        // #279 — the healthy path's reply arrived as an authenticated transport
        // datagram; a business proof is settled by that, not by the handshake.
        wg.test_stamp_data_rx(&pk);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut refresh,
            &peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node[&nid].poke.is_none(),
            "an answered healthy path survives and settles"
        );
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(by_node[&nid].poke.is_none());

        let major = Instant::now();
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: major,
            from_major: true,
            from_business: false,
            from_confirm: false,
        });
        wg.test_set_ip_traffic(&pk, 13, 11);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert_eq!(by_node[&nid].poke.unwrap().at, major);
        assert!(by_node[&nid].poke.unwrap().from_major);
        let normal = major - Duration::from_secs(1);
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: normal,
            from_major: false,
            from_business: false,
            from_confirm: false,
        });
        wg.test_set_ip_traffic(&pk, 14, 11);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(by_node[&nid].poke.unwrap().from_business);
        assert!(by_node[&nid].poke.unwrap().at > normal);

        // New unestablished installations cannot inherit an older carrier's
        // sample; once a relay carrier has a completed handshake, the fast
        // business scout tracks it too so silent relay blackholes convict
        // promptly instead of stalling for 45–90s.
        by_node.get_mut(&nid).unwrap().poke = None;
        by_node.get_mut(&nid).unwrap().since = Instant::now() - Duration::from_secs(21);
        wg.test_set_ip_traffic(&pk, 15, 11);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(by_node[&nid].poke.is_none());
        wg.remove_peer(&pk).await;
        wg.add_direct_peer(sock, pk, ip, dead, false).await;
        wg.test_set_ip_traffic(&pk, 1, 0);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(by_node[&nid].poke.is_none());
        assert!(!samples.contains_key(&nid));
        by_node.get_mut(&nid).unwrap().is_direct = false;
        wg.test_latch_handshake_done(&pk);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(by_node[&nid].poke.is_none());
        assert!(
            samples.contains_key(&nid),
            "established relay carrier must be sampled for fast relay blackhole detection"
        );
        wg.test_set_ip_traffic(&pk, 2, 0);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(
            by_node[&nid].poke.is_none(),
            "first unanswered tx tick on relay sets pending without immediately poking"
        );
        wg.test_set_ip_traffic(&pk, 3, 0);
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(
            by_node[&nid].poke.is_some_and(|p| p.from_business),
            "second consecutive unanswered tx tick on relay must arm a fast business poke"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn business_scout_observes_a_failed_carrier_send_without_inflating_tx() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        // An IPv4-only carrier socket cannot send to an IPv6 destination.
        // This exercises a real send error without changing a host firewall.
        let impossible: SocketAddr = "[::1]:9".parse().unwrap();
        let ip = Ipv4Addr::new(100, 64, 0, 7);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock, pk, ip, impossible, false).await;
        wg.test_latch_handshake_done(&pk);
        let nid = ObjectId::from_bytes([77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                since: Instant::now() - Duration::from_secs(20),
                last_rx_at: Instant::now(),
                ..Installed::base(pk, ip, DirectTier::Srflx, Instant::now())
            },
        );
        let mut samples = HashMap::new();
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        let packet = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 100, 64, 0, 1, 100, 64, 0, 7,
        ];
        assert!(
            !wg.sender().send_to_peer(&pk, &packet).await,
            "the carrier send must actually fail"
        );
        assert_eq!(
            wg.peer_traffic(&pk),
            Some((0, 0)),
            "a failed send must not become successful API traffic"
        );
        assert_eq!(
            wg.peer_business_traffic(&pk),
            Some((1, 0)),
            "failed business sends still require path validation"
        );
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert!(by_node[&nid].poke.is_none(), "pending for one tick first");
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        let proof = by_node[&nid]
            .poke
            .expect("failed local business send arms proof");
        assert!(proof.from_business && !proof.from_major);
        assert_eq!(by_node[&nid].bad_sweeps, 0);
        assert_eq!(by_node[&nid].last_traffic, (0, 0));
        assert!(wg.poke_handshake(&pk));
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(
            wg.peer_business_traffic(&pk),
            Some((1, 0)),
            "a standalone handshake must not count as business traffic"
        );
        rt.scout_business_traffic(&mut wg, &mut by_node, &mut samples);
        assert_eq!(by_node[&nid].poke.unwrap().at, proof.at);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_repair_builds_floor_immediately_only_after_a_real_removal() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let new_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(32);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
        let mux = DerpMux::new(kp.public.to_bytes()).0;
        let mut relay = Some(RelayCoordinator::new(
            out_tx,
            kp.public.to_bytes(),
            true,
            vec![],
            Some(mux),
        ));
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let ip = Ipv4Addr::new(100, 64, 0, 8);
        let new_ip = Ipv4Addr::new(100, 64, 0, 9);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock, pk, ip, "127.0.0.1:9".parse().unwrap(), true)
            .await;
        wg.test_latch_handshake_done(&pk);
        let nid = ObjectId::from_bytes([78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let new_nid = ObjectId::from_bytes([79, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                since: Instant::now() - Duration::from_secs(20),
                last_rx_at: Instant::now(),
                ..Installed::base(pk, ip, DirectTier::Srflx, Instant::now())
            },
        );
        let mut current_peers = HashMap::new();
        current_peers.insert(nid, test_netmap_peer(nid, ip, &peer_kp));
        // This eligible but uninstalled sentinel exposes any extra walk on
        // a healthy pass: a walk would floor it immediately too.
        current_peers.insert(new_nid, test_netmap_peer(new_nid, new_ip, &new_kp));
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut refresh = HashMap::new();
        let mut probes = HashMap::new();
        let mut bq = test_relay_bq();
        assert!(
            !rt.sweep_and_repair_carriers(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut refresh,
                &current_peers,
                ForcedPoke::No,
                None,
                &mut probes,
                &mut bq
            )
            .await
        );
        assert!(by_node[&nid].is_direct);
        assert!(
            !by_node.contains_key(&new_nid),
            "healthy sweep must not walk or retry peers"
        );

        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: Instant::now()
                - crate::overlay::lifecycle::BUSINESS_POKE_DEADLINE
                - Duration::from_secs(1),
            from_major: false,
            from_business: true,
            from_confirm: false,
        });
        assert!(
            rt.sweep_and_repair_carriers(
                &mut wg,
                &mut by_node,
                &mut relay,
                &tun,
                &mut refresh,
                &current_peers,
                ForcedPoke::No,
                None,
                &mut probes,
                &mut bq
            )
            .await
        );
        let repaired = by_node
            .get(&nid)
            .expect("a dead carrier must be re-floored in this pass");
        assert!(!repaired.is_direct);
        assert_eq!(repaired.relay_kind, Some(RelayKind::Derp));
        assert_eq!(wg.test_route(&ip), Some(pk));
        assert!(
            by_node.contains_key(&new_nid),
            "the existing establish walk repairs all peers"
        );
    }

    /// F5 — a dead direct carrier under traffic is judged inside the window:
    /// tx climbs, rx stays flat, and the proof arms once the first unanswered
    /// sample is `window` old — not before, and not on the 1 s scout grid.
    #[test]
    fn business_watch_arms_once_traffic_is_unanswered_for_the_window() {
        let t0 = Instant::now();
        let w = Duration::from_millis(400);
        let tick = Duration::from_millis(250);
        let mut s = BusinessWatchSample::new(t0, 100, 50);
        // Healthy: every sample sees rx move with tx. Never arms.
        for k in 1..=8u64 {
            assert!(!business_watch_step(
                &mut s,
                t0,
                100 + 10 * k,
                50 + 10 * k,
                t0 + tick * k as u32,
                w
            ));
        }
        // The path dies after k=8: tx keeps climbing, rx is frozen at 130.
        let (tx0, rx0) = (180u64, 130u64);
        let mut armed_at = None;
        for k in 9..=16u64 {
            let now = t0 + tick * k as u32;
            if business_watch_step(&mut s, t0, tx0 + 10 * (k - 8), rx0, now, w) {
                armed_at = Some(now);
                break;
            }
        }
        let armed_at = armed_at.expect("a frozen rx under climbing tx must arm");
        // First unanswered sample at k=9; armed at the first sample >= 400 ms
        // after it (k=11), i.e. 0.5 s after the last answer at k=8.
        assert_eq!(armed_at, t0 + tick * 11);
    }

    /// F5 — an idle carrier's first packet is judged on its own wait: a
    /// long silence before it does not count as "unanswered".
    #[test]
    fn business_watch_does_not_count_idle_time_against_the_first_packet() {
        let t0 = Instant::now();
        let w = Duration::from_millis(400);
        let mut s = BusinessWatchSample::new(t0, 100, 50);
        // 10 s of nothing at all.
        assert!(!business_watch_step(
            &mut s,
            t0,
            100,
            50,
            t0 + Duration::from_secs(10),
            w
        ));
        // One packet goes out; the next sample sees it, the answer is not back yet.
        assert!(!business_watch_step(
            &mut s,
            t0,
            101,
            50,
            t0 + Duration::from_millis(10_250),
            w
        ));
        // The answer lands within the window: no proof, ever.
        assert!(!business_watch_step(
            &mut s,
            t0,
            101,
            51,
            t0 + Duration::from_millis(10_500),
            w
        ));
        assert!(!business_watch_step(
            &mut s,
            t0,
            101,
            51,
            t0 + Duration::from_secs(20),
            w
        ));
    }

    /// F5 — a judged window restarts, so a one-way stream (rx never moves)
    /// gets one proof per window of NEW unanswered tx, and a reinstalled
    /// carrier starts from scratch.
    #[test]
    fn business_watch_restarts_after_a_verdict_and_on_reinstall() {
        let t0 = Instant::now();
        let w = Duration::from_millis(400);
        let mut s = BusinessWatchSample::new(t0, 0, 0);
        assert!(!business_watch_step(
            &mut s,
            t0,
            10,
            0,
            t0 + Duration::from_millis(250),
            w
        ));
        assert!(business_watch_step(
            &mut s,
            t0,
            20,
            0,
            t0 + Duration::from_millis(750),
            w
        ));
        // Right after the verdict: same counters, no immediate re-arm.
        assert!(!business_watch_step(
            &mut s,
            t0,
            20,
            0,
            t0 + Duration::from_millis(1_000),
            w
        ));
        assert!(!business_watch_step(
            &mut s,
            t0,
            30,
            0,
            t0 + Duration::from_millis(1_250),
            w
        ));
        assert!(business_watch_step(
            &mut s,
            t0,
            40,
            0,
            t0 + Duration::from_millis(1_750),
            w
        ));
        // A reinstall (new `installed_at`) resets the state.
        let t1 = t0 + Duration::from_secs(5);
        assert!(!business_watch_step(
            &mut s,
            t1,
            50,
            0,
            t1 + Duration::from_millis(250),
            w
        ));
        assert_eq!(s, BusinessWatchSample::new(t1, 50, 0));
    }

    #[test]
    fn business_poke_recheck_reaches_deadline_without_a_busy_loop() {
        let now = Instant::now();
        let nid = ObjectId::from_bytes([75, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut peers = HashMap::new();
        peers.insert(
            nid,
            Installed {
                poke: Some(PokeArm {
                    at: now,
                    from_major: false,
                    from_business: true,
                    from_confirm: false,
                }),
                ..Installed::base(
                    [0; 32],
                    Ipv4Addr::new(100, 64, 0, 5),
                    DirectTier::Srflx,
                    now,
                )
            },
        );
        // §6.3 F1 — the 2 s business window closes before the next 5 s sweep,
        // so the recheck is scheduled from the moment the proof is armed.
        let due = crate::overlay::lifecycle::BUSINESS_POKE_DEADLINE + Duration::from_millis(250);
        assert_eq!(business_poke_recheck(&peers, now), Some(due));
        assert_eq!(
            business_poke_recheck(&peers, now + Duration::from_secs(1)),
            Some(due - Duration::from_secs(1))
        );
        assert_eq!(
            business_poke_recheck(&peers, now + Duration::from_secs(7)),
            Some(Duration::from_millis(100))
        );
        // Further away than the regular sweep: no extra wake-up.
        assert!(business_poke_recheck(&peers, now - Duration::from_secs(4)).is_none());
        peers
            .get_mut(&nid)
            .unwrap()
            .poke
            .as_mut()
            .unwrap()
            .from_business = false;
        assert!(business_poke_recheck(&peers, now + Duration::from_secs(5)).is_none());
        peers.get_mut(&nid).unwrap().poke = None;
        assert!(business_poke_recheck(&peers, now + Duration::from_secs(5)).is_none());
    }

    /// Stage 2 — the sweep's poke wiring end-to-end: a silent ESTABLISHED
    /// carrier gets a revalidation poke armed (and survives the arming
    /// sweep); unanswered past the tier's handshake-deadline window it dies
    /// `RekeyUnanswered` with NO strike and the tier still ELIGIBLE (the
    /// no-penalty contract `PathMonitor::on_death` promises); an answered
    /// poke (the initiator-handshake stamp advancing) clears instead and the
    /// carrier lives on.
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_poke_arms_reaps_unanswered_and_clears_answered() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 4);
        let pk = peer_kp.public.to_bytes();
        wg.add_direct_peer(sock.clone(), pk, overlay_ip, dead, true)
            .await;
        // ESTABLISHED phase (the poke is Established-only).
        wg.test_latch_handshake_done(&pk);

        let nid = ObjectId::from_bytes([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                // Old enough for the grace; silent past POKE_SILENCE_AFTER
                // but inside the 60 s rx-stale deadline.
                since: Instant::now()
                    .checked_sub(Duration::from_secs(120))
                    .unwrap(),
                last_rx_at: Instant::now()
                    .checked_sub(POKE_SILENCE_AFTER + Duration::from_secs(2))
                    .unwrap(),
                ..Installed::base(pk, overlay_ip, DirectTier::Lan, Instant::now())
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        // Sweep 1 — arms the poke, kills nothing.
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node.get(&nid).is_some_and(|e| e.poke.is_some()),
            "silent carrier survives the arming sweep with a poke pending"
        );

        // Back-date the poke past the LAN window (12 s): the next sweep must
        // reap it — RekeyUnanswered, and the no-penalty contract holds.
        by_node.get_mut(&nid).unwrap().poke = Some(PokeArm {
            at: Instant::now()
                .checked_sub(LAN_HANDSHAKE_DEADLINE + Duration::from_secs(1))
                .unwrap(),
            from_major: false,
            from_business: false,
            from_confirm: false,
        });
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            !by_node.contains_key(&nid),
            "the unanswered carrier is torn down"
        );
        {
            let now = Instant::now();
            let s = rt.path_shadow.lock().unwrap();
            assert_eq!(
                s.mon.strikes(&nid, DirectTier::Lan),
                0,
                "RekeyUnanswered books NO strike"
            );
            assert!(
                s.mon.eligible(&nid, DirectTier::Lan, now),
                "the LAN tier stays immediately eligible"
            );
        }

        // Answered variant: reinstall the carrier, arm a poke older than the
        // window, then stamp an initiator-handshake AFTER it — the sweep must
        // clear the poke and keep the carrier.
        wg.add_direct_peer(sock.clone(), pk, overlay_ip, dead, true)
            .await;
        wg.test_latch_handshake_done(&pk);
        by_node.insert(
            nid,
            Installed {
                since: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
                poke: Some(PokeArm {
                    at: Instant::now()
                        .checked_sub(LAN_HANDSHAKE_DEADLINE + Duration::from_secs(1))
                        .unwrap(),
                    from_major: false,
                    from_business: false,
                    from_confirm: false,
                }),
                ..Installed::base(pk, overlay_ip, DirectTier::Lan, Instant::now())
            },
        );
        wg.test_stamp_initiator_hs(&pk);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node.get(&nid).is_some_and(|e| e.poke.is_none()),
            "an answered poke clears and the carrier survives"
        );
    }

    /// A `TunIo` that records every peer-route add/remove, so the tests can
    /// assert what actually reached the OS routing table. `MockTun` takes the
    /// no-op default `add_peer_route`/`del_peer_route`, which makes route calls
    /// unobservable.
    struct RouteRecordingTun {
        routes: std::sync::Mutex<Vec<(&'static str, Ipv4Addr)>>,
    }
    impl RouteRecordingTun {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                routes: std::sync::Mutex::new(Vec::new()),
            })
        }
        fn calls(&self) -> Vec<(&'static str, Ipv4Addr)> {
            self.routes.lock().unwrap().clone()
        }
    }
    #[async_trait]
    impl TunIo for RouteRecordingTun {
        async fn read_packet(&self) -> io::Result<Vec<u8>> {
            // Never yields — the prune tests drive the helpers directly.
            std::future::pending().await
        }
        async fn write_packet(&self, _packet: &[u8]) -> io::Result<()> {
            Ok(())
        }
        async fn add_peer_route(&self, ip: Ipv4Addr) -> io::Result<()> {
            self.routes.lock().unwrap().push(("add", ip));
            Ok(())
        }
        async fn del_peer_route(&self, ip: Ipv4Addr) {
            self.routes.lock().unwrap().push(("del", ip));
        }
        async fn defend_self_route(&self, ip: Ipv4Addr) {
            self.routes.lock().unwrap().push(("defend", ip));
        }
        async fn defend_block_floor(&self) {
            // Change B — recorded with the unspecified address (the step has
            // no single IP; its CIDR math is unit-tested in `tun.rs`).
            self.routes
                .lock()
                .unwrap()
                .push(("floor", Ipv4Addr::UNSPECIFIED));
        }
        async fn verify_peer_path_ownership(&self, peers: &[Ipv4Addr]) {
            // v3 (#23) — recorded per peer, so the wave test can assert the
            // ownership check runs LAST and receives exactly the asserted peer set.
            let mut g = self.routes.lock().unwrap();
            for ip in peers {
                g.push(("verify", *ip));
            }
        }
    }

    /// rc.278 — the route-guard re-assert must cover our OWN overlay `/32`, not
    /// just peers'. A full-tunnel VPN (Check Point) installs a metric-1 `/32`
    /// for our own address that out-ranks Windows' metric-256 on-link route, so
    /// every packet addressed to us — including the REPLY to everything we
    /// initiate — is forwarded into the corp tunnel instead of delivered
    /// locally (field: winhost-a, 100 % IPv4 loss both ways while its WireGuard
    /// carriers were healthy and IPv6 worked). rc.285 — the test now drives the
    /// REAL wave (`defended_routes` → `run_defense_wave`, the exact code both
    /// select-loop arms spawn) instead of a hand-mirrored copy of the arms.
    #[tokio::test(flavor = "multi_thread")]
    async fn route_reassert_covers_self_and_peers() {
        let tun = RouteRecordingTun::new();
        let self_v4 = Ipv4Addr::new(100, 64, 0, 28);
        let peers = [Ipv4Addr::new(100, 64, 0, 2), Ipv4Addr::new(100, 64, 0, 4)];
        let mut by_node = HashMap::new();
        for (i, ip) in peers.iter().enumerate() {
            by_node.insert(ObjectId::new(), installed_at([i as u8 + 1; 32], *ip));
        }

        let t: Arc<dyn TunIo> = tun.clone();
        run_defense_wave(t, defended_routes(&by_node, self_v4)).await;

        let got = tun.calls();
        // v3 (#23) — peers asserted, self defended, floor, then the ownership check
        // step once per peer.
        assert_eq!(got.len(), peers.len() * 2 + 2);
        let verified: HashSet<Ipv4Addr> = got[peers.len() + 2..]
            .iter()
            .map(|(op, ip)| {
                assert_eq!(
                    *op, "verify",
                    "everything after the floor is the ownership check"
                );
                *ip
            })
            .collect();
        assert_eq!(
            verified,
            peers.iter().copied().collect::<HashSet<_>>(),
            "the ownership check receives exactly the asserted peer set, after the floor"
        );
        assert_eq!(
            got.get(peers.len() + 1),
            Some(&("floor", Ipv4Addr::UNSPECIFIED)),
            "the block-floor maintenance runs after peers + self (Change B)"
        );
        assert_eq!(
            got.get(peers.len()),
            Some(&("defend", self_v4)),
            "our own address defended after every peer re-assert"
        );
        let added: HashSet<Ipv4Addr> = got
            .iter()
            .filter(|(op, _)| *op == "add")
            .map(|(_, ip)| *ip)
            .collect();
        assert_eq!(
            added,
            peers.iter().copied().collect::<HashSet<_>>(),
            "every installed peer re-asserted exactly once"
        );
        assert!(
            !got.iter().any(|(op, ip)| *op == "add" && *ip == self_v4),
            "our own address must be EVICTION-only — never re-added via the TUN \
             (the on-link route already serves local delivery; adding a /32 to \
             ourselves risks a forwarding loop)"
        );
    }

    /// rc.285 — the defended-set composition is declarative: every installed
    /// peer exactly once, then self, then (Change B) the block-floor step
    /// LAST, and nothing else. (The P5 exit `/1`s are deliberately ABSENT —
    /// their re-assert is inline-only for the teardown mutual-exclusion; see
    /// [`Defend`].)
    #[test]
    fn defended_set_lists_every_peer_once_and_self_last() {
        let self_v4 = Ipv4Addr::new(100, 64, 0, 28);
        let ips = [
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(100, 64, 0, 4),
            Ipv4Addr::new(100, 64, 0, 9),
        ];
        let mut by_node = HashMap::new();
        for (i, ip) in ips.iter().enumerate() {
            by_node.insert(ObjectId::new(), installed_at([i as u8 + 1; 32], *ip));
        }

        let set = defended_routes(&by_node, self_v4);
        assert_eq!(set.len(), ips.len() + 2);
        assert_eq!(set.last(), Some(&Defend::BlockFloor));
        assert_eq!(
            set.get(set.len() - 2),
            Some(&Defend::EvictSelf(self_v4)),
            "self defended after every peer, before the floor step"
        );
        let asserted: HashSet<Ipv4Addr> = set
            .iter()
            .filter_map(|d| match d {
                Defend::AssertPeer(ip) => Some(*ip),
                Defend::EvictSelf(_) | Defend::BlockFloor => None,
            })
            .collect();
        assert_eq!(asserted, ips.iter().copied().collect::<HashSet<_>>());

        // An empty mesh still defends our own address + the floor.
        assert_eq!(
            defended_routes(&HashMap::new(), self_v4),
            vec![Defend::EvictSelf(self_v4), Defend::BlockFloor]
        );
    }

    /// The off-loop ALLOCATE queue's test twin (see `test_relay_bq`).
    fn test_alloc_q() -> RelayAllocQueue {
        let (tx, _rx) = mpsc::channel(4);
        RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        }
    }

    /// Build an `Installed` for a peer whose carrier details don't matter.
    fn installed_at(pubkey: [u8; 32], overlay_ip: Ipv4Addr) -> Installed {
        Installed::base(pubkey, overlay_ip, DirectTier::Lan, Instant::now())
    }

    /// The full netmap is authoritative: a peer it no longer lists loses its WG
    /// identity, its crypto-route and its OS `/32`. Before the prune, only a
    /// delta `removes` could evict — so a peer that vanished while this client
    /// was disconnected stayed installed (and kept accepting inbound) forever.
    #[tokio::test(flavor = "multi_thread")]
    async fn full_netmap_prune_tears_down_a_vanished_peer() {
        let kp = WgKeypair::generate();
        let gone_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let tun_rec = RouteRecordingTun::new();
        let tf: TunFactory = {
            let m = tun_rec.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let gone_pk = gone_kp.public.to_bytes();
        wg.add_direct_peer(sock.clone(), gone_pk, IP_A, dead, true)
            .await;

        let nid = ObjectId::from_bytes([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::from([(nid, installed_at(gone_pk, IP_A))]);
        let tun: Arc<dyn TunIo> = tun_rec.clone();
        let mut relay: Option<RelayCoordinator> = None;
        let mut relay_bq = test_relay_bq();
        let mut alloc_q = test_alloc_q();
        let mut upgrade_probes: HashMap<ObjectId, UpgradeProbe> = HashMap::new();
        // The peer is NOT in the incoming netmap — i.e. it vanished.
        let mut current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();

        rt.evict_peer(
            nid,
            &mut wg,
            &mut by_node,
            &tun,
            &mut relay,
            &mut relay_bq,
            &mut alloc_q,
            &mut upgrade_probes,
            &mut current_peers,
            &mut relay_refresh,
        )
        .await;

        assert!(!by_node.contains_key(&nid), "the carrier is gone");
        assert!(
            wg.peer_handshake_done(&gone_pk).is_none(),
            "the WG peer (and its inbound acceptance) is gone"
        );
        assert_eq!(
            tun_rec.calls(),
            vec![("del", IP_A)],
            "the OS /32 is dropped — nobody else claims it"
        );
    }

    /// …but a vanished peer whose address was RECYCLED to a live node must not
    /// take that node's OS route with it. This is the blackhole the release
    /// feature would otherwise introduce.
    #[tokio::test(flavor = "multi_thread")]
    async fn prune_keeps_the_os_route_of_a_recycled_overlay_ip() {
        let kp = WgKeypair::generate();
        let stale_kp = WgKeypair::generate();
        let live_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let tun_rec = RouteRecordingTun::new();
        let tf: TunFactory = {
            let m = tun_rec.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let stale_pk = stale_kp.public.to_bytes();
        let live_pk = live_kp.public.to_bytes();
        // Both hold IP_A: the server released it from `stale` and handed it to
        // `live`, and only now do we get around to reaping `stale`.
        wg.add_direct_peer(sock.clone(), stale_pk, IP_A, dead, true)
            .await;
        wg.add_direct_peer(sock.clone(), live_pk, IP_A, dead, true)
            .await;

        let stale_nid = ObjectId::from_bytes([8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let live_nid = ObjectId::from_bytes([9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::from([
            (stale_nid, installed_at(stale_pk, IP_A)),
            (live_nid, installed_at(live_pk, IP_A)),
        ]);
        let tun: Arc<dyn TunIo> = tun_rec.clone();
        let mut relay: Option<RelayCoordinator> = None;
        let mut relay_bq = test_relay_bq();
        let mut alloc_q = test_alloc_q();
        let mut upgrade_probes: HashMap<ObjectId, UpgradeProbe> = HashMap::new();
        let mut current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();

        rt.evict_peer(
            stale_nid,
            &mut wg,
            &mut by_node,
            &tun,
            &mut relay,
            &mut relay_bq,
            &mut alloc_q,
            &mut upgrade_probes,
            &mut current_peers,
            &mut relay_refresh,
        )
        .await;

        assert!(by_node.contains_key(&live_nid), "the live peer survives");
        assert!(
            tun_rec.calls().is_empty(),
            "the OS /32 is KEPT — the address now belongs to the live peer, got {:?}",
            tun_rec.calls()
        );
        assert!(
            wg.peer_handshake_done(&live_pk).is_some(),
            "the live peer's WG identity is untouched"
        );
        assert!(
            wg.peer_handshake_done(&stale_pk).is_none(),
            "…and the stale one is gone"
        );
        // The crypto-route still resolves IP_A, and to the LIVE peer.
        assert_eq!(wg.test_route(&IP_A), Some(live_pk));
    }

    /// rc.208 make-before-break test scaffold: a peer currently on RELAY with a
    /// shadow direct PROBE in flight for `dst`. Returns the runtime, the wg
    /// device (probe already started), the `by_node` (relay), and the
    /// `upgrade_probes` metadata — the caller drives `sweep_upgrade_probes`.
    async fn mbb_fixture(
        tier: DirectTier,
        probe_since: Instant,
    ) -> (
        OverlayRuntime,
        WgDevice,
        Arc<dyn TunIo>,
        HashMap<ObjectId, Installed>,
        HashMap<ObjectId, UpgradeProbe>,
        ObjectId,
        [u8; 32],
    ) {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 7);
        let pk = peer_kp.public.to_bytes();
        wg.start_direct_probe(sock, pk, overlay_ip, dead, true)
            .await;

        let nid = ObjectId::from_bytes([9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut by_node = HashMap::new();
        // The peer routes over RELAY while the probe runs (make-before-break).
        by_node.insert(
            nid,
            Installed::base(pk, overlay_ip, DirectTier::Relay, Instant::now()),
        );
        let mut upgrade_probes = HashMap::new();
        upgrade_probes.insert(
            nid,
            UpgradeProbe {
                pubkey: pk,
                overlay_ip,
                dst: dead,
                tier,
                since: probe_since,
                initiated: true,
                local: None,
            },
        );
        (rt, wg, tun_mock, by_node, upgrade_probes, nid, pk)
    }

    /// Make-before-break — a probe whose handshake LATCHES (direct proven both
    /// ways) is promoted: `by_node` retags to the direct tier, the shadow probe
    /// leaves the probe map, and the tier's accumulated strikes clear. The relay
    /// was held the entire time (no stall).
    #[tokio::test(flavor = "multi_thread")]
    async fn mbb_promotes_probe_on_handshake_latch() {
        let (rt, mut wg, tun, mut by_node, mut upgrade_probes, nid, pk) =
            mbb_fixture(DirectTier::Srflx, Instant::now()).await;
        assert_eq!(wg.probe_count(), 1);
        // The direct handshake completed (peer's response reached us).
        wg.test_latch_probe_handshake_done(&pk);

        // Stale strikes in the monitor — the latch must clear them (CC1).
        rt.path_shadow.lock().unwrap().mon.on_death(
            &nid,
            DirectTier::Srflx,
            DeathReason::HandshakeDeadline,
            true,
            Instant::now() - Duration::from_secs(3600),
        );
        let mut relay: Option<RelayCoordinator> = None;

        rt.sweep_upgrade_probes(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut upgrade_probes,
            &mut test_relay_bq(),
        )
        .await;

        assert!(upgrade_probes.is_empty(), "the probe settled");
        assert_eq!(wg.probe_count(), 0, "promoted out of the shadow map");
        let inst = by_node.get(&nid).expect("still tracked");
        assert!(inst.is_direct, "cut over to a DIRECT carrier");
        assert_eq!(inst.tier, DirectTier::Srflx);
        assert_eq!(
            inst.public_direct_dst.map(|d| d.to_string()),
            Some("127.0.0.1:9".into()),
            "off-link tier records its exit-exemption dst"
        );
        assert_eq!(
            rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .strikes(&nid, DirectTier::Srflx),
            0,
            "success clears the tier's strikes"
        );
    }

    /// P3 PR-B — the probe's REAL latch latency is measured from the PROBE
    /// START (the runtime's `since`), not the process epoch, and reads `None`
    /// while unlatched. Locks the `handshake_at` plumbing the PathMonitor's
    /// latch Q credit consumes (pre-PR-B the sweep's 5 s tick quantization
    /// made any number worse than none).
    #[tokio::test(flavor = "multi_thread")]
    async fn probe_latency_measures_from_probe_start() {
        let (_rt, wg, _tun, _by_node, _probes, _nid, pk) =
            mbb_fixture(DirectTier::Srflx, Instant::now()).await;
        // De-flake (2026-08-24): `probe_handshake_latency_ms` measures `since`
        // against the process-wide `wg_epoch()`, with a `saturating_duration_since`.
        // A `since` older than that epoch clamps to 0, and the assert then reads
        // "milliseconds since the WG epoch" instead of the probe latency — so the
        // test failed whenever it happened to run inside the first 200 ms of the
        // process, i.e. ALWAYS in isolation (`--lib -- probe_latency…`, where this
        // test is what initializes the epoch) and intermittently in the full suite
        // depending on scheduling. Age the epoch past the back-date first; the
        // fixture above has already touched it.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let since = Instant::now() - Duration::from_millis(200);
        assert_eq!(
            wg.probe_handshake_latency_ms(&pk, since),
            None,
            "unlatched probe has no latency"
        );
        wg.test_latch_probe_handshake_done(&pk);
        let ms = wg.probe_handshake_latency_ms(&pk, since).expect("latched");
        // PR-C — floor at 170, not 200: Windows quantizes Instant deltas to
        // the ~15.6 ms timer resolution, so the 200 ms back-date can measure
        // as low as ~185 (field-flaked on pristine master 2026-07-28).
        assert!(
            (170..10_000).contains(&ms),
            "latency runs from probe start (the back-dated since sets a ~200 ms floor, \
             minus Windows timer quantization), got {ms}"
        );
    }

    /// Make-before-break — a probe that never latches within the tier deadline is
    /// dropped and the RELAY is left untouched (the whole point: no stall on a
    /// peer that can only relay). The failure books ONE strike on the probed
    /// tier (CC1), so a persistently-unreachable tier still escalates.
    #[tokio::test(flavor = "multi_thread")]
    async fn mbb_expires_probe_and_keeps_relay_past_deadline() {
        let stale = Instant::now()
            .checked_sub(Duration::from_secs(SRFLX_HANDSHAKE_DEADLINE.as_secs() + 3))
            .unwrap();
        let (rt, mut wg, tun, mut by_node, mut upgrade_probes, nid, _pk) =
            mbb_fixture(DirectTier::Srflx, stale).await;
        assert_eq!(wg.probe_count(), 1);
        // NOT latched — the direct path never handshook.

        let mut relay: Option<RelayCoordinator> = None;

        rt.sweep_upgrade_probes(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut upgrade_probes,
            &mut test_relay_bq(),
        )
        .await;

        assert!(upgrade_probes.is_empty(), "the probe settled");
        assert_eq!(wg.probe_count(), 0, "the failed probe was dropped");
        let inst = by_node.get(&nid).expect("relay carrier kept");
        assert!(!inst.is_direct, "the RELAY carrier is untouched (no stall)");
        assert_eq!(inst.tier, DirectTier::Relay);
        let s = rt.path_shadow.lock().unwrap();
        assert_eq!(
            s.mon.strikes(&nid, DirectTier::Srflx),
            1,
            "one srflx strike booked"
        );
        assert!(
            !s.mon.eligible(&nid, DirectTier::Srflx, Instant::now()),
            "the srflx suppression penalty is set"
        );
    }

    /// Make-before-break — while a probe is in flight (not yet latched, within
    /// the deadline) the sweep is a no-op: the probe stays, and the peer keeps
    /// routing over its relay carrier.
    #[tokio::test(flavor = "multi_thread")]
    async fn mbb_holds_relay_while_probe_in_flight() {
        let (rt, mut wg, tun, mut by_node, mut upgrade_probes, nid, _pk) =
            mbb_fixture(DirectTier::Srflx, Instant::now()).await;
        let mut relay: Option<RelayCoordinator> = None;

        rt.sweep_upgrade_probes(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut upgrade_probes,
            &mut test_relay_bq(),
        )
        .await;

        assert_eq!(upgrade_probes.len(), 1, "still probing");
        assert_eq!(wg.probe_count(), 1, "the probe is still in flight");
        assert!(
            !by_node.get(&nid).unwrap().is_direct,
            "the relay is still the routing carrier"
        );
        assert_eq!(
            rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .strikes(&nid, DirectTier::Srflx),
            0,
            "no strike while the probe is still pending"
        );
    }

    /// rc.208 make-before-break INBOUND — an authenticated direct init arriving
    /// while the peer is on RELAY is accepted as a SHADOW PROBE (relay held), not
    /// a destructive re-point. With the feature OFF (the default) the same init
    /// tears the relay down and installs direct immediately.
    #[tokio::test(flavor = "multi_thread")]
    async fn mbb_inbound_accepts_init_as_probe_and_holds_relay() {
        let our = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(our.clone(), out_tx, tf, 1280);
        let tun: Arc<dyn TunIo> = tun_mock;

        // A private (LAN) source → tier Lan, no cooldown gating.
        let src: SocketAddr = "192.168.50.9:41000".parse().unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let np = peer(&peer_kp, "100.64.0.7");
        let nid = np.node_id;
        let mut current_peers = HashMap::new();
        current_peers.insert(nid, np);
        let relay_installed = || {
            Installed::base(
                peer_kp.public.to_bytes(),
                Ipv4Addr::new(100, 64, 0, 7),
                DirectTier::Relay,
                Instant::now(),
            )
        };
        let mut relay: Option<RelayCoordinator> = None;

        // Serialize env mutation (the CI overlay-l3 suite runs --test-threads=1).
        let key = "MESHHARBORD_OVERLAY_MBB";
        let restore = std::env::var(key).ok();

        // ── MBB ON: accept as a probe, hold the relay ──
        unsafe { std::env::set_var(key, "1") };
        let (mut wg, _rx) = WgDevice::new(our.secret.clone());
        let mut by_node = HashMap::from([(nid, relay_installed())]);
        let mut probes = HashMap::new();
        let inb = crate::overlay::wg::DirectInbound {
            src,
            sock: sock.clone(),
            packet: crate::overlay::wg::test_genuine_init(&peer_kp.secret, our.public.to_bytes()),
        };
        rt.handle_direct_inbound(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &current_peers,
            &mut probes,
            &mut test_relay_bq(),
            inb,
        )
        .await;
        assert_eq!(
            wg.probe_count(),
            1,
            "inbound init accepted as a shadow probe"
        );
        assert!(probes.contains_key(&nid), "the probe is recorded");
        let inst = by_node.get(&nid).expect("still tracked");
        assert!(!inst.is_direct, "the RELAY carrier is HELD, not destroyed");
        assert_eq!(inst.tier, DirectTier::Relay);

        // ── MBB OFF: the same init destructively re-points to direct ──
        unsafe { std::env::set_var(key, "0") };
        let (mut wg2, _rx2) = WgDevice::new(our.secret.clone());
        let mut by_node2 = HashMap::from([(nid, relay_installed())]);
        let mut probes2 = HashMap::new();
        let inb2 = crate::overlay::wg::DirectInbound {
            src,
            sock: sock.clone(),
            packet: crate::overlay::wg::test_genuine_init(&peer_kp.secret, our.public.to_bytes()),
        };
        rt.handle_direct_inbound(
            &mut wg2,
            &mut by_node2,
            &mut relay,
            &tun,
            &current_peers,
            &mut probes2,
            &mut test_relay_bq(),
            inb2,
        )
        .await;
        assert_eq!(wg2.probe_count(), 0, "MBB off → no probe");
        assert!(probes2.is_empty());
        assert!(
            by_node2.get(&nid).expect("tracked").is_direct,
            "MBB off → destructive re-point to a DIRECT carrier (pre-rc.208)"
        );

        match restore {
            Some(v) => unsafe { std::env::set_var(key, v) },
            None => unsafe { std::env::remove_var(key) },
        };
    }

    /// rc.206 — the silent-zombie backstop. An ESTABLISHED direct carrier whose
    /// inbound packets stop (peer roamed / NAT rebind / path died mid-session)
    /// goes tx-flat AND rx-flat once boringtun gives up re-handshaking, so the
    /// `tx>last_tx && rx==last_rx` heuristic reads it as benign idle and
    /// `punch_dead` can't fire (the handshake already latched). Pre-rc.206 it
    /// lived forever — field-observed as an 8-hour "direct" carrier at 100 %
    /// loss with a frozen last-seen. The absolute `last_rx_at` staleness deadline
    /// tears it down and re-requests via relay.
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_tears_down_established_carrier_gone_silent() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 2);
        wg.add_direct_peer(
            sock.clone(),
            peer_kp.public.to_bytes(),
            overlay_ip,
            dst,
            true,
        )
        .await;
        // Latch the handshake so this is an ESTABLISHED carrier: `punch_dead`
        // (which fires only PRE-handshake) can't be the reason it's reaped —
        // isolating the rx-staleness trigger.
        wg.test_latch_handshake_done(&peer_kp.public.to_bytes());
        assert_eq!(
            wg.peer_handshake_done(&peer_kp.public.to_bytes()),
            Some(true),
            "precondition: the carrier is established"
        );
        // Pin `last_traffic` to the current snapshot so the tx/rx-delta heuristic
        // takes its else-branch (no strike accrues) — only rx-staleness can be
        // the trigger for this teardown.
        let snap = wg.peer_traffic(&peer_kp.public.to_bytes()).unwrap();

        let nid = ObjectId::from_bytes([6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Installed (and last received) well past the rx-stale deadline — hence
        // also past DIRECT_GRACE.
        let stale = Instant::now()
            .checked_sub(RELAY_RX_STALE_DEADLINE + Duration::from_secs(5))
            .unwrap();
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                last_traffic: snap,
                public_direct_dst: Some(dst),
                ..Installed::base(
                    peer_kp.public.to_bytes(),
                    overlay_ip,
                    DirectTier::Srflx,
                    stale,
                )
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;

        assert!(
            !by_node.contains_key(&nid),
            "the silent established carrier is torn down via rx-staleness"
        );
        assert!(
            !rt.path_shadow
                .lock()
                .unwrap()
                .mon
                .eligible(&nid, DirectTier::Srflx, Instant::now()),
            "the failure books on the carrier's own tier → relay fallback"
        );
    }

    /// rc.206 — the rx-staleness backstop must NOT reap a HEALTHY but IDLE
    /// carrier. A live peer's only inbound on a quiet link is WG persistent-
    /// keepalives, which advance the keepalive-inclusive `rx_any` counter but
    /// NOT the IP-data `rx`. This locks that the sweep refreshes a stale
    /// `last_rx_at` from a keepalive (drained via `peer_take_rx_any`) so the
    /// carrier survives — the false premise the reviewer caught, now a real test
    /// (the earlier version injected a fresh `last_rx_at` keepalives never move).
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_keeps_established_idle_carrier_heard_via_keepalive() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 2);
        wg.add_direct_peer(
            sock.clone(),
            peer_kp.public.to_bytes(),
            overlay_ip,
            dst,
            true,
        )
        .await;
        wg.test_latch_handshake_done(&peer_kp.public.to_bytes());
        // Simulate a persistent-keepalive landing THIS interval: `rx_any` bumps
        // but the IP-data `rx` does NOT (a keepalive decapsulates to Done). The
        // sweep must read that as "heard" and refresh an otherwise-stale
        // `last_rx_at` — the exact case the pre-rc.206 `rx`-only signal missed.
        wg.test_bump_rx_any(&peer_kp.public.to_bytes());
        let snap = wg.peer_traffic(&peer_kp.public.to_bytes()).unwrap();

        let nid = ObjectId::from_bytes([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // `last_rx_at` last advanced > 90 s ago (looks silent) — but the keepalive
        // above proves the carrier is alive, so the sweep must NOT reap it.
        let old = Instant::now()
            .checked_sub(RELAY_RX_STALE_DEADLINE + Duration::from_secs(5))
            .unwrap();
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                last_traffic: snap,
                public_direct_dst: Some(dst),
                ..Installed::base(
                    peer_kp.public.to_bytes(),
                    overlay_ip,
                    DirectTier::Srflx,
                    old,
                )
            },
        );

        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;

        assert!(
            by_node.contains_key(&nid),
            "an idle carrier heard from via keepalive must survive the sweep"
        );
        assert!(
            by_node.get(&nid).unwrap().last_rx_at > old,
            "the sweep refreshed last_rx_at from the keepalive (rx_any), not rx"
        );
        {
            let s = rt.path_shadow.lock().unwrap();
            assert!(
                s.mon.eligible(&nid, DirectTier::Srflx, Instant::now())
                    && s.mon.strikes(&nid, DirectTier::Srflx) == 0,
                "no failure is booked for a healthy carrier"
            );
        }
    }

    /// #22 — re-init PRESSURE forces an immediate revalidation poke: a peer
    /// hammering handshake initiations at the ~5 s failure cadence against
    /// our ESTABLISHED session can't hear our responses, and rx-silence can
    /// never catch it (the re-inits themselves keep `last_rx_at` fresh — the
    /// 08-18 zombie-leg wedge sat 30 min on exactly that). Below the
    /// threshold nothing arms; at it, the poke arms at once.
    #[tokio::test(flavor = "multi_thread")]
    async fn reinit_pressure_forces_an_immediate_revalidation_poke() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.ensure_direct_demux(sock.clone());
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 3);
        wg.add_direct_peer(
            sock.clone(),
            peer_kp.public.to_bytes(),
            overlay_ip,
            dst,
            true,
        )
        .await;
        wg.test_latch_handshake_done(&peer_kp.public.to_bytes());
        let snap = wg.peer_traffic(&peer_kp.public.to_bytes()).unwrap();
        let nid = ObjectId::from_bytes([8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let now = Instant::now();
        let mut by_node = HashMap::new();
        by_node.insert(
            nid,
            Installed {
                last_traffic: snap,
                public_direct_dst: Some(dst),
                ..Installed::base(
                    peer_kp.public.to_bytes(),
                    overlay_ip,
                    DirectTier::Srflx,
                    now,
                )
            },
        );
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut relay_refresh: HashMap<ObjectId, Instant> = HashMap::new();
        let mut relay: Option<RelayCoordinator> = None;
        let current_peers: HashMap<ObjectId, NetmapPeer> = HashMap::new();

        // Below the threshold: a couple of inits (an ordinary rekey + a
        // stray retry) must NOT arm a poke on a fresh, healthy carrier.
        wg.test_bump_reinits(&peer_kp.public.to_bytes(), 2);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node.get(&nid).unwrap().poke.is_none(),
            "ordinary rekey cadence must not trigger the pressure poke"
        );

        // Sustained pressure: the retry storm crosses the threshold (the
        // window already holds 2) — the poke arms THIS sweep.
        wg.test_bump_reinits(&peer_kp.public.to_bytes(), 4);
        rt.sweep_carrier_health(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            &mut relay_refresh,
            &current_peers,
            ForcedPoke::No,
        )
        .await;
        assert!(
            by_node.get(&nid).unwrap().poke.is_some(),
            "re-init pressure must force an immediate revalidation poke"
        );
    }

    /// bind-to-interface-by-route (Phase 1): with the gate OFF, `lan_egress_socket`
    /// returns the same-subnet socket unchanged (byte-identical to pre-change).
    /// With the gate ON and a loopback ctx, the connect()-trick resolves the
    /// loopback source, `classify_egress` says `Use`, and the matching socket is
    /// returned — exercising the OS-routed selection path end to end.
    #[tokio::test(flavor = "multi_thread")]
    async fn lan_egress_socket_gate_off_then_on_selects_socket() {
        let n = "MESHHARBORD_OVERLAY_BIND_BY_ROUTE";
        let a = "MESHHARBORD_OVERLAY_BIND_BY_ROUTE";
        let (rn, ra) = (std::env::var(n).ok(), std::env::var(a).ok());
        let lo = Ipv4Addr::LOCALHOST;
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let want = sock.local_addr().unwrap();
        let ctx = DirectCtx {
            socks: vec![(lo, sock)],
            my_ips: vec![lo],
            endpoints: vec![],
            public_sock: None,
            punch: None,
            my_nat: None,
            v6: None,
            my_v6: vec![],
            ..Default::default()
        };
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();

        // Gate OFF → the same-subnet socket, no route query.
        unsafe {
            std::env::remove_var(n);
            std::env::remove_var(a);
        }
        let off = lan_egress_socket(&ctx, lo, dst).await.expect("same-subnet");
        assert_eq!(
            off.local_addr().unwrap(),
            want,
            "gate off → same-subnet pick"
        );

        // Gate ON → connect-trick to a loopback dst sources from 127.0.0.1,
        // which is in our socket set → Use(127.0.0.1) → the same socket.
        unsafe { std::env::set_var(n, "1") };
        let on = lan_egress_socket(&ctx, lo, dst)
            .await
            .expect("os-routed socket");
        assert_eq!(on.local_addr().unwrap(), want, "gate on → OS-routed socket");

        unsafe {
            match rn {
                Some(v) => std::env::set_var(n, v),
                None => std::env::remove_var(n),
            }
            match ra {
                Some(v) => std::env::set_var(a, v),
                None => std::env::remove_var(a),
            }
        }
    }

    /// rc.204 — the same-subnet LAN tier must scan ONLY the provenance-pure
    /// `lan_endpoints` bucket. The `endpoints` union also carries the peer's
    /// trickled coturn-RELAYED addresses, and on this fleet the coturn workers
    /// ride the hosts' own public IPs — pre-rc.204 a fleet host same-/24
    /// matched a peer's *relay allocation* and "LAN"-dialed coturn forever.
    #[tokio::test(flavor = "multi_thread")]
    async fn lan_tier_scans_only_the_pure_lan_endpoint_bucket() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let tun: Arc<dyn TunIo> = tun_mock;

        // Our side: one "interface" at 10.1.2.9 (the socket itself is bound to
        // loopback — nothing needs to actually flow in this test).
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let my_ip: Ipv4Addr = "10.1.2.9".parse().unwrap();
        let ctx = DirectCtx {
            socks: vec![(my_ip, sock)],
            my_ips: vec![my_ip],
            endpoints: vec!["10.1.2.9:41000".into()],
            public_sock: None,
            punch: None,
            my_nat: None,
            v6: None,
            my_v6: vec![],
            ..Default::default()
        };
        let mut relay: Option<RelayCoordinator> = None;
        let mut by_node = HashMap::new();

        // A same-/24 address present ONLY in the `endpoints` union (the shape
        // of a trickled relay allocation) must NOT produce a LAN carrier.
        let mut tainted = peer(&peer_kp, "100.64.0.7");
        tainted.endpoints = vec!["10.1.2.3:1000".into()];
        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&tainted),
            Some(&ctx),
            &mut HashMap::new(),
            &mut test_relay_bq(),
            "test",
        )
        .await;
        assert!(
            by_node.is_empty(),
            "an endpoints-union (relay-tainted) address must not become a LAN carrier"
        );

        // The SAME address in the pure `lan_endpoints` bucket → LAN carrier.
        let mut lan_peer = peer(&peer_kp, "100.64.0.7");
        lan_peer.node_id = tainted.node_id;
        lan_peer.lan_endpoints = vec!["10.1.2.3:1000".into()];
        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&lan_peer),
            Some(&ctx),
            &mut HashMap::new(),
            &mut test_relay_bq(),
            "test",
        )
        .await;
        let inst = by_node
            .get(&lan_peer.node_id)
            .expect("the pure-bucket LAN candidate installs a LAN carrier");
        assert_eq!(inst.tier, DirectTier::Lan);
        assert!(inst.is_direct);
    }

    /// P9 — a FRESH peer with a same-/24 candidate must NOT install the
    /// unproven LAN carrier destructively when a fallback tier exists: a
    /// false-subnet match (vendor-default /24s collide across sites) otherwise
    /// burns the whole LAN handshake deadline with NO carrier at all, on every
    /// retry (field 2026-07-28). The LAN candidate becomes a shadow PROBE and
    /// the working carrier comes from the fallback walk (here: srflx) in the
    /// SAME pass. The airgap case (nothing else dialable, `relay = None`) in
    /// `lan_tier_scans_only_the_pure_lan_endpoint_bucket` keeps the
    /// destructive install.
    #[tokio::test(flavor = "multi_thread")]
    async fn fresh_lan_probes_first_when_fallback_exists() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let tun: Arc<dyn TunIo> = tun_mock;

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let punch_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let my_ip: Ipv4Addr = "10.1.2.9".parse().unwrap();
        let ctx = DirectCtx {
            socks: vec![(my_ip, sock)],
            my_ips: vec![my_ip],
            endpoints: vec!["10.1.2.9:41000".into()],
            public_sock: None,
            punch: Some(("93.184.216.90:5555".into(), punch_sock)),
            my_nat: None,
            v6: None,
            my_v6: vec![],
            ..Default::default()
        };
        let mut relay: Option<RelayCoordinator> = None;
        let mut by_node = HashMap::new();
        let mut upgrade_probes = HashMap::new();

        // Same-/24 LAN candidate (possibly a false match) + a srflx fallback.
        let mut p = peer(&peer_kp, "100.64.0.7");
        p.lan_endpoints = vec!["10.1.2.3:1000".into()];
        p.srflx_endpoints = vec!["93.184.216.34:4444".into()];
        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&p),
            Some(&ctx),
            &mut upgrade_probes,
            &mut test_relay_bq(),
            "test",
        )
        .await;

        let probe = upgrade_probes
            .get(&p.node_id)
            .expect("the LAN candidate is a shadow probe, not the carrier");
        assert_eq!(probe.tier, DirectTier::Lan);
        assert_eq!(probe.dst.to_string(), "10.1.2.3:1000");
        assert_eq!(wg.probe_count(), 1, "one shadow probe in flight");
        let inst = by_node
            .get(&p.node_id)
            .expect("the working carrier comes from the fallback walk");
        assert_eq!(
            inst.tier,
            DirectTier::Srflx,
            "srflx fallback carries while the LAN probe runs"
        );
        assert!(inst.is_direct);

        // A second pass with the probe in flight must not duplicate it.
        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&p),
            Some(&ctx),
            &mut upgrade_probes,
            &mut test_relay_bq(),
            "test",
        )
        .await;
        assert_eq!(wg.probe_count(), 1, "no duplicate probe on re-entry");
    }

    /// P9 — a peer the server marked `reachable = false` (ghost enrollment /
    /// stale heartbeat / clean leave) is never dialed: no carrier install, no
    /// shadow probe, no relay request — even with perfectly dialable
    /// candidates on the row.
    #[tokio::test(flavor = "multi_thread")]
    async fn unreachable_peer_is_never_dialed() {
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let tun: Arc<dyn TunIo> = tun_mock;

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let my_ip: Ipv4Addr = "10.1.2.9".parse().unwrap();
        let ctx = DirectCtx {
            socks: vec![(my_ip, sock)],
            my_ips: vec![my_ip],
            endpoints: vec!["10.1.2.9:41000".into()],
            public_sock: None,
            punch: None,
            my_nat: None,
            v6: None,
            my_v6: vec![],
            ..Default::default()
        };
        let mut relay: Option<RelayCoordinator> = None;
        let mut by_node = HashMap::new();
        let mut upgrade_probes = HashMap::new();

        let mut p = peer(&peer_kp, "100.64.0.9");
        p.lan_endpoints = vec!["10.1.2.3:1000".into()];
        p.reachable = false;
        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&p),
            Some(&ctx),
            &mut upgrade_probes,
            &mut test_relay_bq(),
            "test",
        )
        .await;

        assert!(by_node.is_empty(), "no carrier for an unreachable peer");
        assert!(upgrade_probes.is_empty(), "no shadow probe either");
        assert_eq!(wg.probe_count(), 0);
    }

    /// Minimal STUN Binding Success carrying an XOR-MAPPED-ADDRESS (IPv4), so a
    /// keepalive test needs no real STUN server (RFC 5389 §15.2).
    fn stun_success(txn: [u8; 12], ip: [u8; 4], port: u16) -> Vec<u8> {
        const COOKIE: u32 = 0x2112_A442;
        let cookie = COOKIE.to_be_bytes();
        let xport = port ^ ((COOKIE >> 16) as u16);
        let mut r = Vec::new();
        r.extend_from_slice(&0x0101u16.to_be_bytes()); // Binding Success
        r.extend_from_slice(&12u16.to_be_bytes()); // one 12-byte attribute
        r.extend_from_slice(&cookie);
        r.extend_from_slice(&txn);
        r.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
        r.extend_from_slice(&8u16.to_be_bytes());
        r.push(0);
        r.push(0x01); // family IPv4
        r.extend_from_slice(&xport.to_be_bytes());
        r.extend_from_slice(&[
            ip[0] ^ cookie[0],
            ip[1] ^ cookie[1],
            ip[2] ^ cookie[2],
            ip[3] ^ cookie[3],
        ]);
        r
    }

    /// Phase C (D5) — the srflx keepalive re-advertises EXACTLY when the punch
    /// mapping changes, and never on a query returning the same mapping. A demux
    /// emulator feeds STUN replies into the sink as the real demux loop would.
    #[tokio::test(flavor = "multi_thread")]
    async fn srflx_keepalive_retrickles_only_on_mapping_change() {
        let punch = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server.local_addr().unwrap();
        let (sink_tx, sink_rx) = mpsc::channel::<crate::transport::stun::StunInbound>(16);

        // Reply to the FIRST query with the initial advert (no change), and to
        // every later query with a CHANGED mapping.
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut seen = 0u32;
            loop {
                let Ok((_n, _from)) = server.recv_from(&mut buf).await else {
                    break;
                };
                let txn: [u8; 12] = buf[8..20].try_into().unwrap();
                let port = if seen == 0 { 1111 } else { 2222 };
                seen += 1;
                let _ = sink_tx
                    .send(crate::transport::stun::StunInbound {
                        src: server_addr,
                        packet: stun_success(txn, [203, 0, 113, 7], port),
                    })
                    .await;
            }
        });

        let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(16);
        let advertised = vec!["203.0.113.7:1111".to_string()];
        let (_reattach_tx, reattach_rx) = tokio::sync::watch::channel(0u64);
        let task = tokio::spawn(run_srflx_keepalive(
            punch,
            sink_rx,
            server_addr,
            vec![],
            vec![], // own_ips (co-located-worker exclusion — none in this test)
            advertised,
            Some("cone".into()),
            out_tx.into(),
            Duration::from_millis(60),
            reattach_rx,
            crate::overlay::portmap::Source::Off,
            None,
        ));

        // First tick: mapping == advert → NO trickle. Second tick: changed to
        // :2222 → exactly one trickle with the new punch candidate at [0].
        let msg = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .expect("expected a re-trickle")
            .expect("channel closed");
        match msg {
            ClientMsg::OverlaySrflx {
                candidates, nat, ..
            } => {
                assert_eq!(candidates, vec!["203.0.113.7:2222".to_string()]);
                // The NAT type rides every re-trickle (mapping changed, class
                // didn't) so the server never clears it.
                assert_eq!(nat.as_deref(), Some("cone"));
            }
            other => panic!("expected OverlaySrflx, got {other:?}"),
        }
        // No further trickle while the mapping stays :2222.
        assert!(
            tokio::time::timeout(Duration::from_millis(400), out_rx.recv())
                .await
                .is_err(),
            "must not re-trickle when the mapping is unchanged"
        );
        task.abort();
    }

    /// §6 item 5 — a gateway that grants a mapping makes the keepalive
    /// re-advertise with that mapping FIRST and the NAT as `cone` (a
    /// symmetric peer can reach a mapped port), keeping the STUN candidate
    /// after it; the runtime's exit ends the task (which releases it).
    #[tokio::test(flavor = "multi_thread")]
    async fn srflx_keepalive_advertises_a_gateway_mapping_first() {
        let punch = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_sink_tx, sink_rx) = mpsc::channel::<crate::transport::stun::StunInbound>(1);
        let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(4);
        let (reattach_tx, reattach_rx) = tokio::sync::watch::channel(0u64);
        let external = std::net::SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 41641);
        let gw = crate::overlay::portmap::fake_pcp_gateway(external).await;
        let task = tokio::spawn(run_srflx_keepalive(
            punch,
            sink_rx,
            "127.0.0.1:9".parse().unwrap(),
            vec![],
            vec![],
            vec!["203.0.113.7:1111".to_string()],
            Some("symmetric".into()),
            out_tx.into(),
            Duration::from_secs(60),
            reattach_rx,
            crate::overlay::portmap::Source::At(gw, b"node-secret".to_vec()),
            None,
        ));
        let msg = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .expect("expected an advert with the mapping")
            .expect("channel closed");
        match msg {
            ClientMsg::OverlaySrflx {
                candidates, nat, ..
            } => {
                assert_eq!(
                    candidates,
                    vec![external.to_string(), "203.0.113.7:1111".to_string()]
                );
                assert_eq!(nat.as_deref(), Some("cone"));
            }
            other => panic!("expected OverlaySrflx, got {other:?}"),
        }
        drop(reattach_tx);
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("the runtime's exit ends the keepalive")
            .unwrap();
    }

    /// Phase C (D5) — a STUN outage must NOT strip a working advert: with no
    /// reply arriving, the keepalive retains the last-known srflx (no trickle).
    #[tokio::test(flavor = "multi_thread")]
    async fn srflx_keepalive_retains_advert_on_outage() {
        let punch = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        // Hold the sender so the channel stays open; never feed it (outage).
        let (_sink_tx, sink_rx) = mpsc::channel::<crate::transport::stun::StunInbound>(1);
        let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(4);
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (_reattach_tx, reattach_rx) = tokio::sync::watch::channel(0u64);
        let task = tokio::spawn(run_srflx_keepalive(
            punch,
            sink_rx,
            dead,
            vec![],
            vec![], // own_ips
            vec!["203.0.113.7:1111".to_string()],
            Some("cone".into()),
            out_tx.into(),
            Duration::from_millis(30),
            reattach_rx,
            crate::overlay::portmap::Source::Off,
            None,
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), out_rx.recv())
                .await
                .is_err(),
            "a STUN outage must not produce a re-trickle"
        );
        task.abort();
    }

    /// rc.307 (B) — the keepalive OUTLIVES control-WS sessions: a send
    /// failure while detached must NOT kill the task or lose a mapping
    /// change, and a reattach signal must restore the task's CURRENT
    /// (evolving) advert on the fresh session — the re-join's server-side
    /// rehydrate wiped it.
    #[tokio::test(flavor = "multi_thread")]
    async fn srflx_keepalive_survives_detach_and_restores_on_reattach() {
        let punch = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server.local_addr().unwrap();
        let (sink_tx, sink_rx) = mpsc::channel::<crate::transport::stun::StunInbound>(16);
        // Every query maps to :2222 — a CHANGE from the initial :1111 advert.
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((_n, _from)) = server.recv_from(&mut buf).await else {
                    break;
                };
                let txn: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = sink_tx
                    .send(crate::transport::stun::StunInbound {
                        src: server_addr,
                        packet: stun_success(txn, [203, 0, 113, 7], 2222),
                    })
                    .await;
            }
        });

        // Detached from the start: the receiver is dropped immediately.
        let (dead_tx, dead_rx) = mpsc::channel::<ClientMsg>(4);
        drop(dead_rx);
        let ctl = ControlTx::new(dead_tx);
        let (reattach_tx, reattach_rx) = tokio::sync::watch::channel(0u64);
        let task = tokio::spawn(run_srflx_keepalive(
            punch,
            sink_rx,
            server_addr,
            vec![],
            vec![],
            vec!["203.0.113.7:1111".to_string()],
            Some("cone".into()),
            ctl.clone(),
            Duration::from_millis(40),
            reattach_rx,
            crate::overlay::portmap::Source::Off,
            None,
        ));

        // Give it a few ticks: the mapping change lands, its send fails
        // (detached), and — the pre-B bug — the task must NOT exit.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "detached send failure must not kill the keepalive"
        );

        // Reattach: swap in a live session and signal. The task must push its
        // CURRENT advert (:2222 — the evolved one, not the startup snapshot).
        let (live_tx, mut live_rx) = mpsc::channel::<ClientMsg>(4);
        ctl.swap(live_tx);
        reattach_tx.send_modify(|n| *n += 1);
        let msg = tokio::time::timeout(Duration::from_secs(3), live_rx.recv())
            .await
            .expect("expected the advert restore after reattach")
            .expect("channel closed");
        match msg {
            ClientMsg::OverlaySrflx {
                candidates, nat, ..
            } => {
                assert_eq!(candidates, vec!["203.0.113.7:2222".to_string()]);
                assert_eq!(nat.as_deref(), Some("cone"));
            }
            other => panic!("expected OverlaySrflx, got {other:?}"),
        }
        task.abort();
    }

    #[test]
    fn overlay_view_classifies_connection_types_and_sorts() {
        // Locks the LocalAPI connection-type mapping (the Tailscale-style
        // per-device "how am I reaching it" column): installed-direct → Direct,
        // installed-relay → Relay, reachable-but-no-carrier → Blocked,
        // not-reachable → Offline. And the peer list is node_id-sorted so a
        // LocalAPI reader doesn't see it jitter.
        fn oid(b: u8) -> ObjectId {
            ObjectId::from_bytes([b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        }
        fn np(id: ObjectId, name: &str, ip: &str, reachable: bool) -> NetmapPeer {
            NetmapPeer {
                node_id: id,
                overlay_ip: ip.into(),
                name: name.into(),
                wg_public_key: String::new(),
                endpoints: vec![],
                lan_endpoints: vec![],
                srflx_endpoints: vec![],
                srflx_nat: None,
                udp_dialer_ok: None,
                relay_home: None,
                warm_relay_endpoint: None,
                reachable,
                supports_quic: false,
                supports_relay_single: false,
                supports_derp: false,
                supports_forced_derp: false,
                supports_derp_floor: false,
                caps: None,
                supports_overlay_echo: false,
                supports_p2pctl: false,
                supports_org_relay: false,
                relay_strategy: None,
                prefer_relay_ms: None,
                routes: vec![],
                agent_id: None,
                ingress_rules: None,
                ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
                backbone_only: false,
                reply_only_peer: false,
                allow_routed_replies: false,
                origin_exposure_epoch: None,
            }
        }
        fn installed(
            is_direct: bool,
            ip: Ipv4Addr,
            last_rx_at: Instant,
            relay: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
        ) -> Installed {
            Installed {
                last_rx_at,
                relay_local: relay.map(|(l, _)| l),
                relay_dst: relay.map(|(_, d)| d),
                ..Installed::base(
                    [0u8; 32],
                    ip,
                    if is_direct {
                        DirectTier::Lan
                    } else {
                        DirectTier::Relay
                    },
                    Instant::now(),
                )
            }
        }

        // Fixed clock basis so the epoch-ms conversion is deterministic. Both
        // the peers' `last_rx_at` and the view's `now` derive from this `now`.
        let now = Instant::now();
        let epoch_now_ms: u64 = 1_000_000_000_000;
        let (d, r, b, o) = (oid(0x01), oid(0x02), oid(0x03), oid(0x04));
        let mut by_node = HashMap::new();
        // Direct peer last received a packet 10 s ago; relay peer just now.
        by_node.insert(
            d,
            installed(
                true,
                Ipv4Addr::new(100, 64, 0, 1),
                now.checked_sub(std::time::Duration::from_secs(10)).unwrap(),
                None,
            ),
        );
        by_node.insert(
            r,
            installed(
                false,
                Ipv4Addr::new(100, 64, 0, 2),
                now,
                Some((
                    "94.130.141.74:10850".parse().unwrap(),
                    "5.9.157.226:12728".parse().unwrap(),
                )),
            ),
        );

        let mut current = HashMap::new();
        current.insert(d, np(d, "direct-peer", "100.64.0.1", true));
        current.insert(r, np(r, "relay-peer", "100.64.0.2", true));
        current.insert(b, np(b, "pending-peer", "100.64.0.3", true)); // no carrier
        current.insert(o, np(o, "offline-peer", "100.64.0.4", false));

        // P8-cosmetics — an in-flight MBB probe marks the RELAY peer (and only
        // it) as `upgrading`; a probe entry for the DIRECT peer is ignored
        // (the marker is a relay-tier transition signal).
        let mut probes: HashMap<ObjectId, UpgradeProbe> = HashMap::new();
        let dummy_probe = || UpgradeProbe {
            pubkey: [0u8; 32],
            overlay_ip: Ipv4Addr::new(100, 64, 0, 2),
            dst: "192.168.68.1:51820".parse().unwrap(),
            tier: DirectTier::Lan,
            since: now,
            initiated: true,
            local: None,
        };
        probes.insert(r, dummy_probe());
        probes.insert(d, dummy_probe());

        let view = build_overlay_view(
            "100.64.0.9",
            &by_node,
            &current,
            &probes,
            now,
            epoch_now_ms,
            &Default::default(),
        );
        assert_eq!(view.self_ip.as_deref(), Some("100.64.0.9"));
        assert_eq!(view.peers.len(), 4);
        assert!(
            view.peers[1].upgrading,
            "relay peer with a probe ⇒ upgrading"
        );
        assert!(
            !view.peers[0].upgrading,
            "direct peer never shows upgrading"
        );
        assert!(!view.peers[2].upgrading && !view.peers[3].upgrading);
        // Sorted by node_id hex → 01,02,03,04.
        assert_eq!(view.peers[0].connection, ConnectionType::Direct);
        assert_eq!(view.peers[0].name, "direct-peer");
        assert_eq!(view.peers[0].overlay_ip.as_deref(), Some("100.64.0.1"));
        assert!(view.peers[0].online);
        assert_eq!(view.peers[1].connection, ConnectionType::Relay);
        assert_eq!(view.peers[2].connection, ConnectionType::Blocked);
        assert!(
            view.peers[2].online,
            "blocked peer is still server-reachable"
        );
        assert_eq!(view.peers[3].connection, ConnectionType::Offline);
        assert!(!view.peers[3].online);
        // RTT isn't tracked by the runtime (the daemon's prober fills it).
        assert!(view.peers[0].rtt_ms.is_none());
        // last_seen_ms is absolute epoch-ms of the last inbound packet: the
        // direct peer 10 s ago, the relay peer ~now; carrier-less peers None.
        assert_eq!(view.peers[0].last_seen_ms, Some(epoch_now_ms - 10_000));
        assert_eq!(view.peers[1].last_seen_ms, Some(epoch_now_ms));
        assert!(view.peers[2].last_seen_ms.is_none());
        assert!(view.peers[3].last_seen_ms.is_none());
        // rc.187 — relay endpoints surface only for the relay peer (local=buildhost,
        // dst=fleet-host-2 ⇒ the cross-worker signal an operator reads from `peers`);
        // direct + carrier-less peers carry none.
        assert_eq!(
            view.peers[1].relay_local.as_deref(),
            Some("94.130.141.74:10850")
        );
        assert_eq!(
            view.peers[1].relay_dst.as_deref(),
            Some("5.9.157.226:12728")
        );
        assert!(view.peers[0].relay_local.is_none() && view.peers[0].relay_dst.is_none());
        assert!(view.peers[2].relay_dst.is_none());
        assert!(view.peers[3].relay_dst.is_none());
        // rc.276 — the carrier debug snapshot: present for installed peers
        // (tier + rx-age mapped through), absent for carrier-less ones.
        let d0 = view.peers[0].debug.as_ref().expect("direct peer has debug");
        assert_eq!(d0.tier, "lan");
        assert_eq!(d0.last_rx_age_s, 10);
        assert!(!d0.initiated && !d0.hs_done, "fixture defaults map through");
        assert!(d0.relay_kind.is_none());
        let d1 = view.peers[1].debug.as_ref().expect("relay peer has debug");
        assert_eq!(d1.tier, "relay");
        assert_eq!(d1.last_rx_age_s, 0);
        assert!(view.peers[2].debug.is_none() && view.peers[3].debug.is_none());
    }

    pub(super) struct MockTun {
        inject: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
        delivered: mpsc::UnboundedSender<Vec<u8>>,
    }
    impl MockTun {
        pub(super) fn new() -> (
            Arc<Self>,
            mpsc::UnboundedSender<Vec<u8>>,
            mpsc::UnboundedReceiver<Vec<u8>>,
        ) {
            let (i_tx, i_rx) = mpsc::unbounded_channel();
            let (d_tx, d_rx) = mpsc::unbounded_channel();
            (
                Arc::new(Self {
                    inject: Mutex::new(i_rx),
                    delivered: d_tx,
                }),
                i_tx,
                d_rx,
            )
        }
    }
    #[async_trait]
    impl TunIo for MockTun {
        async fn read_packet(&self) -> io::Result<Vec<u8>> {
            self.inject
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::other("mock inject closed"))
        }
        async fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
            self.delivered
                .send(packet.to_vec())
                .map_err(|_| io::Error::other("mock delivered closed"))
        }
    }

    /// A factory that always hands back a fixed loopback carrier (one
    /// peer per node in the test).
    struct LoopbackLinks {
        sock: Arc<UdpSocket>,
        dst: SocketAddr,
    }
    #[async_trait]
    impl LinkFactory for LoopbackLinks {
        async fn build_carrier(&self, _peer: &PeerConfig) -> Option<Arc<Carrier>> {
            Some(Carrier::direct(self.sock.clone(), self.dst))
        }
    }

    pub(super) fn synthetic_ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2] = (total >> 8) as u8;
        p[3] = (total & 0xff) as u8;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..].copy_from_slice(payload);
        p
    }

    pub(super) fn net() -> OverlayNetworkInfo {
        OverlayNetworkInfo {
            org_relay_fallback_v1: false,
            org_relay_loss_v1: false,
            path_quality_v1: false,
            cidr: "100.64.0.0/10".into(),
            cidrs: vec![],
            mtu: 1280,
            magic_domain: None,
            nameservers: vec![],
            self_name: None,
            self_node_id: None,
            self_name_revision: None,
            stun_urls: vec![],
            strict_stun: false,
            central_relay_denied: false,
            relay_probe_targets: vec![],
            backbone_probe_targets: vec![],
            auth_revision: 0,
            network_id: None,
            offline_cap_keys: Vec::new(),
            offline_caps_not_before_ms: None,
            offline_max_age_s: None,
            self_receive_only: false,
        }
    }
    pub(super) fn peer(kp: &WgKeypair, ip: &str) -> NetmapPeer {
        NetmapPeer {
            node_id: ObjectId::new(),
            overlay_ip: ip.into(),
            name: String::new(),
            wg_public_key: kp.public_base64(),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_derp_floor: false,
            caps: None,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        }
    }

    const IP_A: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const IP_B: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

    #[tokio::test(flavor = "multi_thread")]
    async fn runtime_installs_peer_from_netmap_and_round_trips() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (out_a, mut out_a_rx) = mpsc::channel::<ClientMsg>(16);
        let (out_b, mut out_b_rx) = mpsc::channel::<ClientMsg>(16);
        let (evt_a, evt_a_rx) = mpsc::channel::<OverlayEvent>(16);
        let (evt_b, evt_b_rx) = mpsc::channel::<OverlayEvent>(16);

        let (mock_a, inject_a, _del_a) = MockTun::new();
        let (mock_b, _inj_b, mut del_b) = MockTun::new();
        let tf_a: TunFactory = {
            let m = mock_a.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let tf_b: TunFactory = {
            let m = mock_b.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };

        let rt_a = OverlayRuntime::new(
            a.clone(),
            out_a,
            Arc::new(LoopbackLinks {
                sock: sock_a,
                dst: addr_b,
            }),
            tf_a,
            1280,
        );
        let rt_b = OverlayRuntime::new(
            b.clone(),
            out_b,
            Arc::new(LoopbackLinks {
                sock: sock_b,
                dst: addr_a,
            }),
            tf_b,
            1280,
        );
        tokio::spawn(rt_a.run(evt_a_rx, vec![]));
        tokio::spawn(rt_b.run(evt_b_rx, vec![]));

        // Both runtimes announce themselves first.
        assert!(matches!(
            out_a_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));
        assert!(matches!(
            out_b_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));

        // Server pushes each its netmap (the other node as the one peer).
        let self_node = ObjectId::new();
        // A rename can precede the full map in the same socket. It must be
        // cached, not wait for a runtime whose map is behind it in the queue.
        evt_a
            .send(OverlayEvent::SelfName {
                node_id: self_node,
                revision: "2".into(),
                name: "early-name".into(),
            })
            .await
            .unwrap();
        let mut network_a = net();
        network_a.self_node_id = Some(self_node);
        network_a.self_name_revision = Some("1".into());
        network_a.self_name = Some("old-self".into());
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: network_a,
                peers: vec![peer(&b, "100.64.0.2")],
            })
            .await
            .unwrap();
        evt_b
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.2".into(),
                network: net(),
                peers: vec![peer(&a, "100.64.0.1")],
            })
            .await
            .unwrap();

        // App on A sends to B's overlay IP; assert it arrives on B's TUN.
        // Re-inject (best-effort send drops until the WG session is up).
        let pkt = synthetic_ipv4(IP_A, IP_B, b"runtime-loopback");
        let mut before = false;
        for _ in 0..100 {
            let _ = inject_a.send(pkt.clone());
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(150), del_b.recv()).await
            {
                assert_eq!(got, pkt, "packet must traverse the overlay runtime intact");
                before = true;
                break;
            }
        }
        assert!(before, "packet did not traverse the runtime in time");
        evt_a
            .send(OverlayEvent::SelfName {
                node_id: self_node,
                revision: "3".into(),
                name: "live-name".into(),
            })
            .await
            .unwrap();
        // The existing WG session and carrier must keep carrying packets.
        let after = synthetic_ipv4(IP_A, IP_B, b"same-carrier-after-name");
        inject_a.send(after.clone()).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), del_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, after);
    }

    /// rc.307 (B) — the reattach flow end to end: a runtime whose control-WS
    /// died gets a `Reattach` from the next session, re-JOINS on the new
    /// sender, reconciles the re-join's full netmap against LIVE state
    /// (`install_peers` leaves the installed carrier alone), and the data
    /// plane keeps working across the whole exchange. Then the authoritative
    /// prune: a re-join netmap that no longer lists the peer tears it down.
    #[tokio::test(flavor = "multi_thread")]
    async fn reattach_rejoins_reconciles_and_then_prunes() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (out_a, mut out_a_rx) = mpsc::channel::<ClientMsg>(16);
        let (out_b, mut out_b_rx) = mpsc::channel::<ClientMsg>(16);
        let (evt_a, evt_a_rx) = mpsc::channel::<OverlayEvent>(16);
        let (evt_b, evt_b_rx) = mpsc::channel::<OverlayEvent>(16);

        let (mock_a, inject_a, _del_a) = MockTun::new();
        let (mock_b, _inj_b, mut del_b) = MockTun::new();
        let tf_a: TunFactory = {
            let m = mock_a.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let tf_b: TunFactory = {
            let m = mock_b.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };

        let rt_a = OverlayRuntime::new(
            a.clone(),
            out_a,
            Arc::new(LoopbackLinks {
                sock: sock_a,
                dst: addr_b,
            }),
            tf_a,
            1280,
        );
        let rt_b = OverlayRuntime::new(
            b.clone(),
            out_b,
            Arc::new(LoopbackLinks {
                sock: sock_b,
                dst: addr_a,
            }),
            tf_b,
            1280,
        );
        tokio::spawn(rt_a.run(evt_a_rx, vec![]));
        tokio::spawn(rt_b.run(evt_b_rx, vec![]));
        assert!(matches!(
            out_a_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));
        assert!(matches!(
            out_b_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));

        let peer_b = peer(&b, "100.64.0.2");
        let peer_a = peer(&a, "100.64.0.1");
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net(),
                peers: vec![peer_b.clone()],
            })
            .await
            .unwrap();
        evt_b
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.2".into(),
                network: net(),
                peers: vec![peer_a.clone()],
            })
            .await
            .unwrap();

        // Bring the pair up.
        let pkt = synthetic_ipv4(IP_A, IP_B, b"pre-reattach");
        let mut up = false;
        for _ in 0..100 {
            let _ = inject_a.send(pkt.clone());
            if tokio::time::timeout(Duration::from_millis(150), del_b.recv())
                .await
                .ok()
                .flatten()
                .is_some()
            {
                up = true;
                break;
            }
        }
        assert!(up, "pair did not come up");

        // The session dies (old outbound receiver dropped) and a NEW session
        // reattaches. The runtime must re-join on the NEW sender…
        drop(out_a_rx);
        let (out_a2, mut out_a2_rx) = mpsc::channel::<ClientMsg>(16);
        evt_a
            .send(OverlayEvent::Reattach { outbound: out_a2 })
            .await
            .unwrap();
        let rejoin = tokio::time::timeout(Duration::from_secs(3), out_a2_rx.recv())
            .await
            .expect("expected the re-join on the fresh session")
            .expect("new session channel closed");
        assert!(
            matches!(rejoin, ClientMsg::OverlayJoin { .. }),
            "first message after reattach must be the re-join, got {rejoin:?}"
        );

        // …and the re-join's full netmap (same peer) reconciles WITHOUT
        // touching the carrier: traffic keeps flowing.
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net(),
                peers: vec![peer_b.clone()],
            })
            .await
            .unwrap();
        let pkt2 = synthetic_ipv4(IP_A, IP_B, b"post-reattach");
        let mut alive = false;
        for _ in 0..100 {
            let _ = inject_a.send(pkt2.clone());
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(150), del_b.recv()).await
                && got == pkt2
            {
                alive = true;
                break;
            }
        }
        assert!(alive, "carrier must survive reattach + reconcile");

        // Authoritative prune: a re-join netmap WITHOUT the peer tears it
        // down — injected packets stop arriving.
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net(),
                peers: vec![],
            })
            .await
            .unwrap();
        // Let the prune land, then drain anything already in flight.
        tokio::time::sleep(Duration::from_millis(200)).await;
        while tokio::time::timeout(Duration::from_millis(100), del_b.recv())
            .await
            .ok()
            .flatten()
            .is_some()
        {}
        for _ in 0..5 {
            let _ = inject_a.send(pkt2.clone());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(400), del_b.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "pruned peer must stop receiving traffic"
        );
    }

    /// rc.307 (B) — a re-join that comes back with a DIFFERENT identity
    /// (re-enroll / tenant renumber while detached) cannot be reconciled in
    /// place: the runtime exits so the agent-side slot spawns a fresh one.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejoin_with_different_self_ip_exits_runtime() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_b: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (out_a, mut out_a_rx) = mpsc::channel::<ClientMsg>(16);
        let (evt_a, evt_a_rx) = mpsc::channel::<OverlayEvent>(16);
        let (mock_a, _inj_a, _del_a) = MockTun::new();
        let tf_a: TunFactory = {
            let m = mock_a.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt_a = OverlayRuntime::new(
            a.clone(),
            out_a,
            Arc::new(LoopbackLinks {
                sock: sock_a,
                dst: addr_b,
            }),
            tf_a,
            1280,
        );
        let handle = tokio::spawn(rt_a.run(evt_a_rx, vec![]));
        assert!(matches!(
            out_a_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net(),
                peers: vec![peer(&b, "100.64.0.2")],
            })
            .await
            .unwrap();
        // Give it a beat to enter the steady-state loop, then re-join with a
        // different identity.
        tokio::time::sleep(Duration::from_millis(100)).await;
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.9".into(),
                network: net(),
                peers: vec![],
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("runtime must exit on a self_ip change")
            .expect("runtime task panicked");
    }

    /// P1 (S6) — the permanent RE-COUPLING TRIPWIRE. A fat control arm (a
    /// 2 s Netmap handler, via [`TEST_NETMAP_STALL`]) must not delay
    /// outbound packets: the data plane runs on the dedicated pump, off the
    /// select! loop. Pre-P1 this fails by construction — the outbound arm
    /// shared the loop, so every packet injected during the stall queued for
    /// its full duration (one >2 s inter-arrival gap at the receiver);
    /// post-P1 the MAX GAP stays bounded. (A delivered-count assertion can't
    /// discriminate: the mpsc buffers the burst either way — the gap is the
    /// signal.)
    #[tokio::test(flavor = "multi_thread")]
    async fn control_stall_does_not_delay_outbound() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (out_a, mut out_a_rx) = mpsc::channel::<ClientMsg>(16);
        let (out_b, mut out_b_rx) = mpsc::channel::<ClientMsg>(16);
        let (evt_a, evt_a_rx) = mpsc::channel::<OverlayEvent>(16);
        let (evt_b, evt_b_rx) = mpsc::channel::<OverlayEvent>(16);

        let (mock_a, inject_a, _del_a) = MockTun::new();
        let (mock_b, _inj_b, mut del_b) = MockTun::new();
        let tf_a: TunFactory = {
            let m = mock_a.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let tf_b: TunFactory = {
            let m = mock_b.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };

        let rt_a = OverlayRuntime::new(
            a.clone(),
            out_a,
            Arc::new(LoopbackLinks {
                sock: sock_a,
                dst: addr_b,
            }),
            tf_a,
            1280,
        );
        let rt_b = OverlayRuntime::new(
            b.clone(),
            out_b,
            Arc::new(LoopbackLinks {
                sock: sock_b,
                dst: addr_a,
            }),
            tf_b,
            1280,
        );
        tokio::spawn(rt_a.run(evt_a_rx, vec![]));
        tokio::spawn(rt_b.run(evt_b_rx, vec![]));
        assert!(matches!(
            out_a_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));
        assert!(matches!(
            out_b_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));

        let netmap_a = OverlayEvent::Netmap {
            org_relay_discovery: false,
            path_trial_v1: false,
            self_ip: "100.64.0.1".into(),
            network: net(),
            peers: vec![peer(&b, "100.64.0.2")],
        };
        evt_a.send(netmap_a).await.unwrap();
        evt_b
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.2".into(),
                network: net(),
                peers: vec![peer(&a, "100.64.0.1")],
            })
            .await
            .unwrap();

        // Establish the session (first round-trip), then drain any handshake-
        // era straggler deliveries so the measurement starts clean.
        let pkt = synthetic_ipv4(IP_A, IP_B, b"stall-probe");
        let mut established = false;
        for _ in 0..100 {
            let _ = inject_a.send(pkt.clone());
            if tokio::time::timeout(Duration::from_millis(150), del_b.recv())
                .await
                .ok()
                .flatten()
                .is_some()
            {
                established = true;
                break;
            }
        }
        assert!(established, "session did not establish in time");
        while tokio::time::timeout(Duration::from_millis(300), del_b.recv())
            .await
            .ok()
            .flatten()
            .is_some()
        {}

        // Arm the 2 s stall and hand A a DUPLICATE netmap (same peer ⇒ the
        // already-installed carrier is kept — the arm just sits busy).
        *TEST_NETMAP_STALL.lock().unwrap() = Some((a.public.to_bytes(), 2000));
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net(),
                peers: vec![peer(&b, "100.64.0.2")],
            })
            .await
            .unwrap();
        // Let the loop pick the netmap arm up before measuring.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Collect delivery instants at B while injecting 40 packets at 50 ms
        // across the stall window.
        let collector = tokio::spawn(async move {
            let mut arrivals: Vec<Instant> = Vec::new();
            while arrivals.len() < 40 {
                match tokio::time::timeout(Duration::from_secs(1), del_b.recv()).await {
                    Ok(Some(_)) => arrivals.push(Instant::now()),
                    _ => break,
                }
            }
            arrivals
        });
        for _ in 0..40 {
            let _ = inject_a.send(pkt.clone());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let arrivals = collector.await.unwrap();
        *TEST_NETMAP_STALL.lock().unwrap() = None;

        assert!(
            arrivals.len() >= 35,
            "expected ≥35/40 deliveries over an established loopback session, got {}",
            arrivals.len()
        );
        let max_gap = arrivals
            .windows(2)
            .map(|w| w[1].duration_since(w[0]))
            .max()
            .unwrap_or_default();
        assert!(
            max_gap < Duration::from_millis(500),
            "outbound delayed by a control-arm stall: max inter-arrival gap {max_gap:?} \
             (pre-P1 the 2 s Netmap stall produces a >2 s gap here)"
        );
    }

    /// P1 (S6) — pump death is session-fatal, never respawned: when the TUN
    /// dies (inject sender dropped ⇒ `read_packet` errors ⇒ reader exits ⇒
    /// the pump's channel closes ⇒ the pump ends), the runtime loop must
    /// exit — same disposition the pre-P1 outbound arm had on reader death.
    #[tokio::test(flavor = "multi_thread")]
    async fn runtime_exits_when_outbound_pump_dies() {
        let a = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dst = sock_a.local_addr().unwrap();

        let (out_a, mut out_a_rx) = mpsc::channel::<ClientMsg>(16);
        let (evt_a, evt_a_rx) = mpsc::channel::<OverlayEvent>(16);
        let (mock_a, inject_a, _del_a) = MockTun::new();
        let tf_a: TunFactory = {
            let m = mock_a.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt_a = OverlayRuntime::new(
            a.clone(),
            out_a,
            Arc::new(LoopbackLinks { sock: sock_a, dst }),
            tf_a,
            1280,
        );
        let run = tokio::spawn(rt_a.run(evt_a_rx, vec![]));
        assert!(matches!(
            out_a_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));
        // Reach steady state (TUN up, reader + pump spawned).
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net(),
                peers: vec![],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Kill the TUN: reader errors out → pump ends → loop breaks.
        drop(inject_a);
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("runtime must exit once the outbound pump dies")
            .unwrap();
    }

    #[test]
    fn b3_accept_netmap_version_enforces_lexicographic_auth_revision_and_epoch_monotonicity() {
        let mut epoch = 100u64;
        let mut rev = 2u64;

        // Stale auth_revision from a lagging pod must be rejected even if its
        // wall-clock epoch is higher.
        assert!(!accept_netmap_version(&mut epoch, &mut rev, 500, 1));
        assert_eq!((epoch, rev), (100, 2));

        // Out-of-order epoch within the same auth_revision is rejected.
        assert!(!accept_netmap_version(&mut epoch, &mut rev, 99, 2));
        assert_eq!((epoch, rev), (100, 2));

        // Monotonic epoch within the same auth_revision is accepted.
        assert!(accept_netmap_version(&mut epoch, &mut rev, 150, 2));
        assert_eq!((epoch, rev), (150, 2));

        // Strictly newer auth_revision is accepted even if wall-clock epoch across
        // pods was slightly lower, and resets the epoch baseline to the new epoch.
        assert!(accept_netmap_version(&mut epoch, &mut rev, 140, 3));
        assert_eq!((epoch, rev), (140, 3));

        // Full OverlayNetmap (incoming_epoch = 0) with strictly newer auth_revision
        // resets applied_epoch to 0 so subsequent deltas at rev=4 with any epoch > 0
        // (even < 140) are accepted.
        assert!(accept_netmap_version(&mut epoch, &mut rev, 0, 4));
        assert_eq!((epoch, rev), (0, 4));
        assert!(accept_netmap_version(&mut epoch, &mut rev, 50, 4));
        assert_eq!((epoch, rev), (50, 4));
    }

    #[test]
    fn b3_filter_netmap_delta_by_peer_accepts_out_of_order_distinct_peers_and_rejects_same_peer_rollback()
     {
        let mut epoch = 0u64;
        let mut rev = 5u64;
        let peer_x_id = ObjectId::new();
        let peer_y_id = ObjectId::new();
        let peer_z_id = ObjectId::new();
        let mut peer_versions: HashMap<ObjectId, (u64, u64)> = HashMap::from([
            (peer_x_id, (5, 0)),
            (peer_y_id, (5, 0)),
            (peer_z_id, (5, 0)),
        ]);

        let make_peer = |id: ObjectId, ip: &str| NetmapPeer {
            node_id: id,
            overlay_ip: ip.to_string(),
            name: format!("peer-{id}"),
            wg_public_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".to_string(),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            caps: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: true,
            supports_forced_derp: false,
            supports_derp_floor: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            backbone_only: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };

        // 1. Peer Y delta (epoch = 105) arrives FIRST at auth_revision = 5.
        let mut upserts_y = vec![make_peer(peer_y_id, "100.64.0.2")];
        let mut removes_y = vec![];
        assert!(filter_netmap_delta_by_peer(
            &mut epoch,
            &mut rev,
            &mut peer_versions,
            105,
            5,
            &mut upserts_y,
            &mut removes_y,
        ));
        assert_eq!(upserts_y.len(), 1);
        assert_eq!((epoch, rev), (105, 5));

        // 2. Peer X delta (epoch = 100 < 105) arrives SECOND at the same auth_revision = 5:
        // must NOT be dropped despite global epoch = 105!
        let mut upserts_x = vec![make_peer(peer_x_id, "100.64.0.3")];
        let mut removes_x = vec![];
        assert!(filter_netmap_delta_by_peer(
            &mut epoch,
            &mut rev,
            &mut peer_versions,
            100,
            5,
            &mut upserts_x,
            &mut removes_x,
        ));
        assert_eq!(upserts_x.len(), 1);
        assert_eq!(peer_versions.get(&peer_x_id), Some(&(5, 100)));

        // 3. Cross-pod remove delta for Peer Z (epoch = 102 < 105) at auth_revision = 5:
        // must ALSO be accepted and remove Peer Z!
        let mut upserts_z = vec![];
        let mut removes_z = vec![peer_z_id];
        assert!(filter_netmap_delta_by_peer(
            &mut epoch,
            &mut rev,
            &mut peer_versions,
            102,
            5,
            &mut upserts_z,
            &mut removes_z,
        ));
        assert_eq!(removes_z, vec![peer_z_id]);

        // 4. Stale out-of-order delta for the SAME Peer X (epoch = 90 < 100) at auth_revision = 5:
        // must be filtered out and rejected!
        let mut upserts_x_stale = vec![make_peer(peer_x_id, "100.64.0.99")];
        let mut removes_x_stale = vec![];
        assert!(!filter_netmap_delta_by_peer(
            &mut epoch,
            &mut rev,
            &mut peer_versions,
            90,
            5,
            &mut upserts_x_stale,
            &mut removes_x_stale,
        ));
        assert!(upserts_x_stale.is_empty());
        assert_eq!(peer_versions.get(&peer_x_id), Some(&(5, 100)));

        // 5. Stale auth_revision = 4 from a lagging pod (even with epoch = 999) is rejected outright.
        let mut upserts_old_rev = vec![make_peer(peer_x_id, "100.64.0.88")];
        let mut removes_old_rev = vec![];
        assert!(!filter_netmap_delta_by_peer(
            &mut epoch,
            &mut rev,
            &mut peer_versions,
            999,
            4,
            &mut upserts_old_rev,
            &mut removes_old_rev,
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn b3_runtime_acks_netmap_rejects_stale_pod_delta_and_enforces_offline_continuity_lease()
    {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (out_a, mut out_a_rx) = mpsc::channel::<ClientMsg>(32);
        let (out_b, mut out_b_rx) = mpsc::channel::<ClientMsg>(32);
        let (evt_a, evt_a_rx) = mpsc::channel::<OverlayEvent>(32);
        let (evt_b, evt_b_rx) = mpsc::channel::<OverlayEvent>(32);

        let (mock_a, inject_a, _del_a) = MockTun::new();
        let (mock_b, _inj_b, mut del_b) = MockTun::new();
        let tf_a: TunFactory = {
            let m = mock_a.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let tf_b: TunFactory = {
            let m = mock_b.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };

        let rt_a = OverlayRuntime::new(
            a.clone(),
            out_a,
            Arc::new(LoopbackLinks {
                sock: sock_a,
                dst: addr_b,
            }),
            tf_a,
            1280,
        );
        let rt_b = OverlayRuntime::new(
            b.clone(),
            out_b,
            Arc::new(LoopbackLinks {
                sock: sock_b,
                dst: addr_a,
            }),
            tf_b,
            1280,
        );
        tokio::spawn(rt_a.run(evt_a_rx, vec![]));
        tokio::spawn(rt_b.run(evt_b_rx, vec![]));
        assert!(matches!(
            out_a_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));
        assert!(matches!(
            out_b_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));

        let peer_b = peer(&b, "100.64.0.2");
        let peer_a = peer(&a, "100.64.0.1");
        let mut net_a = net();
        net_a.auth_revision = 2;
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net_a,
                peers: vec![peer_b.clone()],
            })
            .await
            .unwrap();
        evt_b
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.2".into(),
                network: net(),
                peers: vec![peer_a.clone()],
            })
            .await
            .unwrap();

        // A must emit OverlayNetmapAck for auth_revision = 2.
        let ack = tokio::time::timeout(Duration::from_secs(3), out_a_rx.recv())
            .await
            .expect("expected initial netmap_ack")
            .unwrap();
        assert!(matches!(
            ack,
            ClientMsg::OverlayNetmapAck {
                epoch: 0,
                auth_revision: 2,
            }
        ));

        // Verify data plane comes up.
        let pkt = synthetic_ipv4(IP_A, IP_B, b"b3-initial");
        let mut up = false;
        for _ in 0..100 {
            let _ = inject_a.send(pkt.clone());
            if tokio::time::timeout(Duration::from_millis(150), del_b.recv())
                .await
                .ok()
                .flatten()
                .is_some()
            {
                up = true;
                break;
            }
        }
        assert!(up, "pair did not come up");

        // Send a stale NetmapDelta from a lagging pod (auth_revision=1, removes=[peer_b]).
        // A must reject it and keep peer_b installed!
        evt_a
            .send(OverlayEvent::NetmapDelta {
                epoch: 999,
                auth_revision: 1,
                upserts: vec![],
                removes: vec![peer_b.node_id],
            })
            .await
            .unwrap();
        // Now send a valid NetmapDelta (epoch=500, auth_revision=3, upserts=[peer_b]).
        evt_a
            .send(OverlayEvent::NetmapDelta {
                epoch: 500,
                auth_revision: 3,
                upserts: vec![peer_b.clone()],
                removes: vec![],
            })
            .await
            .unwrap();

        // Only the valid delta (epoch=500, auth_revision=3) is acknowledged.
        let ack2 = tokio::time::timeout(Duration::from_secs(3), out_a_rx.recv())
            .await
            .expect("expected delta netmap_ack")
            .unwrap();
        assert!(matches!(
            ack2,
            ClientMsg::OverlayNetmapAck {
                epoch: 500,
                auth_revision: 3,
            }
        ));

        // Out-of-order epoch within auth_revision=3 (epoch=400, removes=[peer_b]) is also rejected.
        evt_a
            .send(OverlayEvent::NetmapDelta {
                epoch: 400,
                auth_revision: 3,
                upserts: vec![],
                removes: vec![peer_b.node_id],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            out_a_rx.try_recv().is_err(),
            "stale epoch must not emit ack"
        );

        // Traffic still flows after both stale/out-of-order remove deltas were rejected!
        let pkt2 = synthetic_ipv4(IP_A, IP_B, b"b3-after-stale-deltas");
        let mut still_up = false;
        for _ in 0..50 {
            let _ = inject_a.send(pkt2.clone());
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(150), del_b.recv()).await
                && got == pkt2
            {
                still_up = true;
                break;
            }
        }
        assert!(still_up, "stale pod delta must not tear down active peer");

        // Bounded offline continuity: configure a 120ms lease, detach control WS
        // (even while `out_a_rx` is still open, e.g. on OverlayJoinRefused),
        // verify traffic survives immediately after detach and then fails closed
        // once the 120ms lease expires.
        // SAFETY: test-scoped env var read by `offline_continuity_max_age`.
        unsafe {
            std::env::set_var("MESHHARBORD_OFFLINE_CONTINUITY_MAX_MS", "120");
        }
        evt_a.send(OverlayEvent::ControlDetached).await.unwrap();

        // Immediately after detach (within lease window), traffic still flows.
        let pkt3 = synthetic_ipv4(IP_A, IP_B, b"b3-in-lease");
        let _ = inject_a.send(pkt3.clone());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), del_b.recv())
                .await
                .ok()
                .flatten()
                .is_some(),
            "traffic must continue during bounded offline continuity lease"
        );

        // Wait for the 120ms offline continuity lease to expire and drain in-flight packets.
        tokio::time::sleep(Duration::from_millis(250)).await;
        while tokio::time::timeout(Duration::from_millis(50), del_b.recv())
            .await
            .ok()
            .flatten()
            .is_some()
        {}
        for _ in 0..5 {
            let _ = inject_a.send(pkt3.clone());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(250), del_b.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "expired offline continuity lease must fail closed and evict peers"
        );

        // While offline_continuity_expired is true, a stray NetmapDelta must be
        // ignored and must NOT resurrect peers without a full Netmap.
        evt_a
            .send(OverlayEvent::NetmapDelta {
                epoch: 600,
                auth_revision: 3,
                upserts: vec![peer_b.clone()],
                removes: vec![],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            out_a_rx.try_recv().is_err(),
            "NetmapDelta while offline_continuity_expired must be ignored"
        );

        // Reattach + authoritative full Netmap (auth_revision=4) restores the mesh,
        // resets applied_netmap_epoch to 0, and emits OverlayNetmapAck { epoch: 0, auth_revision: 4 }.
        let (out_a2, mut out_a2_rx) = mpsc::channel::<ClientMsg>(32);
        evt_a
            .send(OverlayEvent::Reattach { outbound: out_a2 })
            .await
            .unwrap();
        assert!(matches!(
            out_a2_rx.recv().await,
            Some(ClientMsg::OverlayJoin { .. })
        ));
        let mut net_a4 = net();
        net_a4.auth_revision = 4;
        evt_a
            .send(OverlayEvent::Netmap {
                org_relay_discovery: false,
                path_trial_v1: false,
                self_ip: "100.64.0.1".into(),
                network: net_a4,
                peers: vec![peer_b.clone()],
            })
            .await
            .unwrap();
        let ack_reattach = tokio::time::timeout(Duration::from_secs(3), out_a2_rx.recv())
            .await
            .expect("expected reattach netmap_ack")
            .unwrap();
        assert!(matches!(
            ack_reattach,
            ClientMsg::OverlayNetmapAck {
                epoch: 0,
                auth_revision: 4,
            }
        ));

        unsafe {
            std::env::remove_var("MESHHARBORD_OFFLINE_CONTINUITY_MAX_MS");
        }
    }

    // ---- P5 exit-node pure helpers ----

    fn exit_oid(b: u8) -> ObjectId {
        ObjectId::from_bytes([b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    fn exit_np(id: ObjectId, name: &str, routes: Vec<String>) -> NetmapPeer {
        NetmapPeer {
            node_id: id,
            overlay_ip: "100.64.0.1".into(),
            name: name.into(),
            wg_public_key: String::new(),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_derp_floor: false,
            caps: None,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes,
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        }
    }

    #[test]
    fn resolve_exit_peer_matches_name_or_hex() {
        let a = exit_oid(0x0a);
        let b = exit_oid(0x0b);
        let mut peers = HashMap::new();
        peers.insert(a, exit_np(a, "fleet-host-1", vec![]));
        peers.insert(b, exit_np(b, "fleet-host-2", vec![]));
        // By name.
        assert_eq!(resolve_exit_peer("fleet-host-1", &peers), Some(a));
        assert_eq!(resolve_exit_peer("fleet-host-2", &peers), Some(b));
        // By node-id hex.
        assert_eq!(resolve_exit_peer(&a.to_hex(), &peers), Some(a));
        // Surrounding whitespace is tolerated.
        assert_eq!(resolve_exit_peer("  fleet-host-1  ", &peers), Some(a));
        // Unknown selector → None (reconcile defers rather than blackholing).
        assert_eq!(resolve_exit_peer("buildhost", &peers), None);
    }

    /// Names are recycled between machines now, so a NAME selector that starts
    /// resolving elsewhere must not silently move this host's whole egress. A
    /// hex selector can't drift and a first resolution isn't drift.
    #[test]
    fn exit_selector_drifted_only_fires_for_a_name_that_moved() {
        let a = exit_oid(0x31);
        let b = exit_oid(0x32);
        assert!(
            !exit_selector_drifted(None, "fleet-host-1", a),
            "first resolution is not drift"
        );
        assert!(
            !exit_selector_drifted(Some(a), "fleet-host-1", a),
            "same machine is not drift"
        );
        assert!(
            exit_selector_drifted(Some(a), "fleet-host-1", b),
            "the name moved to another machine"
        );
        assert!(
            !exit_selector_drifted(Some(a), &b.to_hex(), b),
            "a hex selector is unambiguous — never drift"
        );
    }

    #[test]
    fn peer_is_approved_exit_detects_default_route() {
        // An admin-approved exit node carries 0.0.0.0/0 in its netmap routes.
        assert!(peer_is_approved_exit(&exit_np(
            exit_oid(1),
            "x",
            vec!["0.0.0.0/0".into()]
        )));
        // Exit node that is ALSO a subnet router.
        assert!(peer_is_approved_exit(&exit_np(
            exit_oid(1),
            "x",
            vec!["192.168.1.0/24".into(), "0.0.0.0/0".into()]
        )));
        // A plain subnet router is NOT an exit node.
        assert!(!peer_is_approved_exit(&exit_np(
            exit_oid(1),
            "x",
            vec!["192.168.1.0/24".into()]
        )));
        assert!(!peer_is_approved_exit(&exit_np(exit_oid(1), "x", vec![])));
    }

    #[test]
    fn exit_exemption_set_unions_server_and_relay_workers() {
        fn inst(is_direct: bool, relay: Option<(SocketAddr, SocketAddr)>) -> Installed {
            Installed {
                relay_local: relay.map(|(l, _)| l),
                relay_dst: relay.map(|(_, d)| d),
                ..Installed::base(
                    [0u8; 32],
                    Ipv4Addr::new(100, 64, 0, 1),
                    if is_direct {
                        DirectTier::Lan
                    } else {
                        DirectTier::Relay
                    },
                    Instant::now(),
                )
            }
        }
        // Server A + AAAA (S3b — the v6 AAAA rides the set too; reconcile
        // partitions by family, and the v6 exemption keeps the WS-over-v6 direct).
        let server: Vec<IpAddr> = vec![
            "94.130.141.98".parse().unwrap(),
            "94.130.141.99".parse().unwrap(),
            "2a01:4f8:c17:b8f::2".parse().unwrap(),
        ];
        let mut by_node = HashMap::new();
        // A relay carrier → BOTH its coturn worker IPs are exempted.
        by_node.insert(
            exit_oid(1),
            inst(
                false,
                Some((
                    "94.130.141.74:10850".parse().unwrap(),
                    "5.9.157.226:12728".parse().unwrap(),
                )),
            ),
        );
        // A direct carrier → contributes NO exemption (same-subnet / on-link).
        by_node.insert(exit_oid(2), inst(true, None));

        let set = exit_exemption_set(&server, &by_node);
        assert!(set.contains(&"94.130.141.98".parse::<IpAddr>().unwrap()));
        assert!(set.contains(&"94.130.141.99".parse::<IpAddr>().unwrap()));
        assert!(set.contains(&"2a01:4f8:c17:b8f::2".parse::<IpAddr>().unwrap())); // AAAA
        assert!(set.contains(&"94.130.141.74".parse::<IpAddr>().unwrap())); // relay_local
        assert!(set.contains(&"5.9.157.226".parse::<IpAddr>().unwrap())); // relay_dst
        // Exactly the 3 server (2×A + 1×AAAA) + 2 relay IPs; direct added nothing.
        assert_eq!(set.len(), 5);
    }

    /// Phase A never-self-wedge: a PUBLIC-DIRECT carrier's peer IP MUST be
    /// exempted (it's a real internet dst reached via the default route, unlike
    /// an on-link LAN peer), or the split-default `/1`s would swallow the path
    /// to the very exit that carries egress.
    #[test]
    fn exit_exemption_set_includes_public_direct_dst() {
        let pd: std::net::SocketAddr = "5.9.157.226:41234".parse().unwrap();
        let mut by_node = HashMap::new();
        by_node.insert(
            exit_oid(9),
            Installed {
                public_direct_dst: Some(pd),
                ..Installed::base(
                    [1u8; 32],
                    Ipv4Addr::new(100, 64, 0, 9),
                    DirectTier::Public,
                    Instant::now(),
                )
            },
        );
        let set = exit_exemption_set(&[], &by_node);
        assert!(
            set.contains(&pd.ip()),
            "a public-direct peer IP must be exempted from the split-default"
        );
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn exit_peer_allowed_ips_preserves_real_subnets_and_appends_split_default() {
        let kp = WgKeypair::generate();
        let exit = NetmapPeer {
            node_id: exit_oid(7),
            overlay_ip: "100.64.0.7".into(),
            name: "fleet-host-1".into(),
            wg_public_key: kp.public_base64(),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_derp_floor: false,
            caps: None,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes: vec!["192.168.5.0/24".into(), "0.0.0.0/0".into()],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };
        let strs: Vec<String> = exit_peer_allowed_ips(&exit)
            .iter()
            .map(|c| c.to_string())
            .collect();
        // Real subnet preserved; both /1 halves appended; the bare /0 dropped.
        assert!(strs.contains(&"192.168.5.0/24".to_string()));
        assert!(strs.contains(&"0.0.0.0/1".to_string()));
        assert!(strs.contains(&"128.0.0.0/1".to_string()));
        assert!(!strs.contains(&"0.0.0.0/0".to_string()));
        assert_eq!(strs.len(), 3);
    }

    /// FR-97 — the field black-hole, in the crypto-router: the exit
    /// reconcile sets the split-default as the exit peer's allowed-IPs once,
    /// then a re-install of that peer runs the generic `install_subnets`,
    /// which REPLACES them with its real subnets. The reconcile must see the
    /// `/1`s gone (and re-assert them), or every v4 packet the OS routes into
    /// the TUN finds no peer while the state still says "installed".
    #[test]
    fn a_reinstall_that_drops_the_exit_split_default_is_seen() {
        use crate::overlay::router::{Cidr, Router};
        let exit = [7u8; 32];
        let real = vec![Cidr::parse("192.168.5.0/24").unwrap()];
        let mut allowed = real.clone();
        allowed.extend(SPLIT_DEFAULT_V4.iter().map(|c| Cidr::parse(c).unwrap()));
        let mut r = Router::new();
        r.set_subnets(exit, &allowed);
        assert!(!split_default_missing(&r.subnets_of(&exit)));
        // The generic peer install: its real subnets, the /0 filtered out.
        r.set_subnets(exit, &real);
        assert!(
            split_default_missing(&r.subnets_of(&exit)),
            "a re-install that replaced the allowed-IPs must read as missing"
        );
        // Half of it is no better than none.
        r.set_subnets(exit, &[allowed[0], allowed[1]]);
        assert!(split_default_missing(&r.subnets_of(&exit)));
        // Re-asserted: whole again; another peer's routes never count.
        r.set_subnets(exit, &allowed);
        assert!(!split_default_missing(&r.subnets_of(&exit)));
        assert!(split_default_missing(&r.subnets_of(&[8u8; 32])));
    }

    #[test]
    fn exit_readiness_reports_distinct_split_tunnel_reasons() {
        let id = exit_oid(0x21);
        let no_carriers: HashMap<ObjectId, Installed> = HashMap::new();

        // Not in the mesh at all.
        let empty: HashMap<ObjectId, NetmapPeer> = HashMap::new();
        assert_eq!(
            exit_readiness("fleet-host-1", &empty, &no_carriers).unwrap_err(),
            "exit node not visible in the mesh yet"
        );

        // Present, but not an admin-approved exit node (no /0 in its routes).
        let mut subnet_only = HashMap::new();
        subnet_only.insert(
            id,
            exit_np(id, "fleet-host-1", vec!["192.168.1.0/24".into()]),
        );
        assert_eq!(
            exit_readiness("fleet-host-1", &subnet_only, &no_carriers).unwrap_err(),
            "not an admin-approved exit node (no 0.0.0.0/0 approved)"
        );

        // Approved, but no live carrier yet.
        let mut approved = HashMap::new();
        approved.insert(id, exit_np(id, "fleet-host-1", vec!["0.0.0.0/0".into()]));
        assert_eq!(
            exit_readiness("fleet-host-1", &approved, &no_carriers).unwrap_err(),
            "exit node has no live carrier yet"
        );

        // Approved + carriered → ready, yields the peer's pubkey.
        let mut carriered = HashMap::new();
        carriered.insert(
            id,
            Installed::base(
                [7u8; 32],
                Ipv4Addr::new(100, 64, 0, 1),
                DirectTier::Lan,
                Instant::now(),
            ),
        );
        let (rid, _np, pk) = exit_readiness("fleet-host-1", &approved, &carriered).unwrap();
        assert_eq!(rid, id);
        assert_eq!(pk, [7u8; 32]);
    }

    #[test]
    fn exit_node_status_reflects_active_and_withheld() {
        let mut st = ExitRoutingState::default();
        // Not configured (no selector) → no status at all.
        assert!(exit_node_status(None, &st).is_none());
        // Configured + withheld surfaces the reason.
        st.withheld_reason = Some("exit node has no live carrier yet".into());
        let w = exit_node_status(Some("fleet-host-1"), &st).unwrap();
        assert_eq!(w.selector, "fleet-host-1");
        assert!(!w.active);
        assert_eq!(
            w.withheld_reason.as_deref(),
            Some("exit node has no live carrier yet")
        );
        // Withheld → v6 is never "on".
        assert!(!w.v6_active);
        // Active but v6 undecided/fail-closed → active, v6 off.
        st.split_default_installed = true;
        let a = exit_node_status(Some("fleet-host-1"), &st).unwrap();
        assert!(a.active);
        assert!(a.withheld_reason.is_none());
        assert!(!a.v6_active);
        // Active AND v6 enabled → both on.
        st.v6_active = Some(true);
        let a6 = exit_node_status(Some("fleet-host-1"), &st).unwrap();
        assert!(a6.active && a6.v6_active);
        // Active but v6 fail-closed → v4 on, v6 off.
        st.v6_active = Some(false);
        assert!(
            !exit_node_status(Some("fleet-host-1"), &st)
                .unwrap()
                .v6_active
        );
        // S4b — DNS steered surfaces only while active.
        st.dns_steered = true;
        let d = exit_node_status(Some("fleet-host-1"), &st).unwrap();
        assert!(d.active && d.dns_steered);
        // Not active → dns_steered is never reported true (masked like v6).
        st.split_default_installed = false;
        assert!(
            !exit_node_status(Some("fleet-host-1"), &st)
                .unwrap()
                .dns_steered
        );
    }

    /// FR-97 P0c-3 — measured 2026-10-17 on a netstack exit client: its SOCKS5
    /// front carried IPv4 literals through the exit (a SYN from its overlay
    /// address on the exit's TUN, one new MASQUERADE flow) and refused IPv6
    /// destinations, while `mh status` said "active, v6 on" for the whole
    /// host. The status now carries the front, never IPv6 through it.
    #[test]
    fn a_netstack_exit_reports_its_socks_front_and_never_v6() {
        let mut st = ExitRoutingState {
            split_default_installed: true,
            v6_active: Some(true),
            ..Default::default()
        };
        let os_tun = exit_node_status(Some("exit"), &st).unwrap();
        assert!(os_tun.active && os_tun.v6_active);
        assert_eq!(os_tun.socks5_port, None);
        st.socks5_port = Some(1080);
        let ns = exit_node_status(Some("exit"), &st).unwrap();
        assert!(ns.active, "the front's IPv4 dials do ride the exit");
        assert!(
            !ns.v6_active,
            "the front refuses every non-overlay IPv6 destination"
        );
        assert_eq!(ns.socks5_port, Some(1080));
    }

    /// FR-97 P0c-3 — the DNS steer is host-wide on Windows (an NRPT catch-all)
    /// and macOS (a resolver entry). From a netstack node, whose OS routes
    /// nothing through the exit, it would only move every app to the public
    /// upstream over the uplink, and cut a managed laptop off from its own
    /// names. Locked here so the gate cannot drift from the reconcile.
    #[test]
    fn a_netstack_node_never_steers_the_hosts_dns() {
        let mut st = ExitRoutingState {
            split_default_installed: true,
            dns_target: Some(Ipv4Addr::new(1, 1, 1, 1)),
            ..Default::default()
        };
        assert!(
            dns_steer_allowed(&st),
            "MagicDNS off, an OS TUN: the steer runs"
        );
        st.socks5_port = Some(1080);
        assert!(!dns_steer_allowed(&st));
        // The pre-existing gates still hold for an OS TUN.
        st.socks5_port = None;
        st.dns_magic_domain = Some("org.example".into());
        assert!(
            !dns_steer_allowed(&st),
            "MagicDNS on needs a live local resolver"
        );
        st.dns_bound = true;
        assert!(dns_steer_allowed(&st));
        st.dns_steered = true;
        assert!(!dns_steer_allowed(&st), "once is enough");
        st.dns_steered = false;
        st.split_default_installed = false;
        assert!(!dns_steer_allowed(&st), "never without the split-default");
    }

    // ---- FR-97 P1a — pins that stop holding, and the cause they report ----

    #[test]
    fn a_pin_failure_is_news_once_per_cause() {
        let mut st = ExitRoutingState::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(note_exemption_failure(&mut st, ip, "no IPv4 default route"));
        assert!(
            !note_exemption_failure(&mut st, ip, "no IPv4 default route"),
            "the same cause again is not news: the gate retries every few seconds"
        );
        assert!(
            note_exemption_failure(&mut st, ip, "route refused the pin"),
            "a new cause is"
        );
        let other: IpAddr = "198.51.100.9".parse().unwrap();
        assert!(
            note_exemption_failure(&mut st, other, "route refused the pin"),
            "and it is per endpoint"
        );
        // It pinned, which clears it, so failing again later is news again.
        st.exemption_failures.remove(&ip);
        assert!(note_exemption_failure(&mut st, ip, "route refused the pin"));
    }

    #[test]
    fn the_withheld_reason_names_the_lowest_missing_v4_cause() {
        let mut st = ExitRoutingState::default();
        let a: IpAddr = "198.51.100.9".parse().unwrap();
        let b: IpAddr = "203.0.113.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        let want: HashSet<IpAddr> = [a, b, v6].into_iter().collect();
        st.exemption_failures.insert(a, "cause a".into());
        st.exemption_failures.insert(b, "cause b".into());
        st.exemption_failures.insert(v6, "cause v6".into());
        assert_eq!(
            exemption_withheld_reason(&want, &st),
            "carrier-endpoint exemption for 198.51.100.9 unavailable: cause a"
        );
        // Once that one pins, the next is named. v6 never decides the v4 gate.
        st.exemptions.insert(a);
        assert_eq!(
            exemption_withheld_reason(&want, &st),
            "carrier-endpoint exemption for 203.0.113.7 unavailable: cause b"
        );
        st.exemption_failures.clear();
        assert_eq!(
            exemption_withheld_reason(&want, &st),
            "carrier-endpoint exemption for 203.0.113.7 unavailable",
            "no recorded cause still names the endpoint"
        );
    }

    #[test]
    fn the_pin_recheck_is_bounded() {
        let t0 = Instant::now();
        assert!(exemption_recheck_due(None, t0), "never checked: due");
        assert!(!exemption_recheck_due(Some(t0), t0));
        assert!(!exemption_recheck_due(
            Some(t0),
            t0 + EXEMPTION_RECHECK_EVERY - Duration::from_millis(1)
        ));
        assert!(exemption_recheck_due(
            Some(t0),
            t0 + EXEMPTION_RECHECK_EVERY
        ));
    }

    /// A device for the exit gate: pins succeed or fail on demand, the device
    /// names the pins it scripts as stale, and every route call is recorded.
    struct ExemptionTun {
        pin_ok: std::sync::atomic::AtomicBool,
        stale: std::sync::Mutex<Vec<IpAddr>>,
        calls: std::sync::Mutex<Vec<String>>,
    }
    impl ExemptionTun {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                pin_ok: std::sync::atomic::AtomicBool::new(true),
                stale: std::sync::Mutex::new(Vec::new()),
                calls: std::sync::Mutex::new(Vec::new()),
            })
        }
        fn log(&self, call: String) {
            self.calls.lock().unwrap().push(call);
        }
        fn take_calls(&self) -> Vec<String> {
            std::mem::take(&mut *self.calls.lock().unwrap())
        }
    }
    #[async_trait]
    impl TunIo for ExemptionTun {
        async fn read_packet(&self) -> io::Result<Vec<u8>> {
            std::future::pending().await
        }
        async fn write_packet(&self, _packet: &[u8]) -> io::Result<()> {
            Ok(())
        }
        async fn add_cidr_route(&self, cidr: &str) -> io::Result<()> {
            self.log(format!("add {cidr}"));
            Ok(())
        }
        async fn del_cidr_route(&self, cidr: &str) {
            self.log(format!("del {cidr}"));
        }
        async fn add_host_exemption(&self, ip: IpAddr) -> io::Result<()> {
            self.log(format!("pin {ip}"));
            if self.pin_ok.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(())
            } else {
                Err(io::Error::other(
                    "no IPv4 default route through a gateway to pin it on",
                ))
            }
        }
        async fn del_host_exemption(&self, ip: IpAddr) {
            self.log(format!("unpin {ip}"));
        }
        async fn stale_host_exemptions(&self, pinned: &[IpAddr]) -> Vec<IpAddr> {
            self.log(format!("recheck {}", pinned.len()));
            std::mem::take(&mut *self.stale.lock().unwrap())
        }
    }

    /// FR-97 — the field black-hole, end to end. The reconcile installs the
    /// exit; then the exit peer is re-installed the way a carrier rebuild or
    /// a netmap update does it (the generic `install_subnets`, which logs
    /// "dropped advertised default route(s)" and REPLACES the peer's
    /// allowed-IPs). The next reconcile must put the split-default back into
    /// the crypto-router: it did not, and every v4 packet the OS routed into
    /// the TUN found no peer until a restart (tart Mac exit clients, twice).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reinstalled_exit_peer_gets_its_split_default_back() {
        use crate::overlay::router::Cidr;
        let kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let tun = ExemptionTun::new();
        let tf: TunFactory = {
            let m = tun.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let id = exit_oid(0x32);
        let server: IpAddr = "203.0.113.7".parse().unwrap();
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280)
            .with_exit_node(Some(id.to_hex()), vec![server]);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let dev: Arc<dyn TunIo> = tun.clone();
        let pk = [7u8; 32];
        let mut peers = HashMap::new();
        peers.insert(id, exit_np(id, "exit-a", vec!["0.0.0.0/0".into()]));
        let mut by_node = HashMap::new();
        by_node.insert(
            id,
            Installed::base(
                pk,
                Ipv4Addr::new(100, 64, 0, 1),
                DirectTier::Lan,
                Instant::now(),
            ),
        );
        let mut st = ExitRoutingState::default();

        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert!(st.split_default_installed);
        assert!(!split_default_missing(&wg.peer_subnets(&pk)), "installed");

        // The re-install, as the runtime runs it for this peer.
        rt.install_subnets(&mut wg, &dev, id, pk, &[Cidr::parse("0.0.0.0/0").unwrap()])
            .await;
        assert!(
            split_default_missing(&wg.peer_subnets(&pk)),
            "the field state: the re-install replaced the allowed-IPs"
        );
        assert!(st.split_default_installed, "…while the state still says in");

        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert!(
            !split_default_missing(&wg.peer_subnets(&pk)),
            "the next reconcile must put the split-default back: {:?}",
            wg.peer_subnets(&pk)
        );
        assert!(st.split_default_installed);
    }

    /// B5 — Subnet-Router HA OS CIDR route lifecycle and active/standby failover:
    /// 1. Two HA routers claiming `10.20.0.0/24` both register in the WG router;
    ///    when one withdraws the route via `reconcile_peer_subnets`, the OS CIDR
    ///    route is NOT removed while the surviving HA peer still claims it, and
    ///    traffic fails over to the surviving router.
    /// 2. When a peer is evicted via `remove_peer_state(..., PeerRoute::Drop)`,
    ///    `del 10.20.0.0/24` is suppressed while another HA claimant remains and
    ///    fires once the last claimant is evicted.
    /// 3. `reconcile_peer_subnets` on an active exit peer preserves its `/1`
    ///    split-default entries in the crypto-router while adding/removing LAN
    ///    subnets in-place.
    #[tokio::test(flavor = "multi_thread")]
    async fn subnet_ha_reconcile_and_evict_keep_os_cidr_route_until_last_claimant_leaves() {
        use crate::overlay::router::Cidr;
        let kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let tun = ExemptionTun::new();
        let tf: TunFactory = {
            let m = tun.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let id_a = exit_oid(0x41);
        let id_b = exit_oid(0x42);
        let server: IpAddr = "203.0.113.7".parse().unwrap();
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280)
            .with_exit_node(Some(id_a.to_hex()), vec![server]);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let dev: Arc<dyn TunIo> = tun.clone();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let pk_a = [0x11u8; 32];
        let pk_b = [0x22u8; 32];
        wg.add_peer(
            pk_a,
            Ipv4Addr::new(100, 64, 0, 11),
            Carrier::direct(sock.clone(), "127.0.0.1:9".parse().unwrap()),
            false,
        );
        wg.add_peer(
            pk_b,
            Ipv4Addr::new(100, 64, 0, 12),
            Carrier::direct(sock, "127.0.0.1:9".parse().unwrap()),
            false,
        );

        let cidr = Cidr::parse("10.20.0.0/24").unwrap();
        let dst = Ipv4Addr::new(10, 20, 0, 42);
        let mut by_node = HashMap::new();
        by_node.insert(
            id_a,
            Installed::base(
                pk_a,
                Ipv4Addr::new(100, 64, 0, 11),
                DirectTier::Lan,
                Instant::now(),
            ),
        );
        by_node.insert(
            id_b,
            Installed::base(
                pk_b,
                Ipv4Addr::new(100, 64, 0, 12),
                DirectTier::Lan,
                Instant::now(),
            ),
        );

        rt.install_subnets(&mut wg, &dev, id_a, pk_a, &[cidr]).await;
        rt.install_subnets(&mut wg, &dev, id_b, pk_b, &[cidr]).await;
        wg.test_latch_handshake_done(&pk_b);
        wg.test_latch_handshake_done(&pk_a);
        let _ = tun.take_calls();

        // Both healthy direct: pk_b > pk_a wins initial election and is pinned.
        assert_eq!(wg.test_route(&dst), Some(pk_b));

        // Stalling pk_b fails over to pk_a; recovering pk_b keeps sticky pk_a.
        wg.set_peer_router_stalled(&pk_b, true);
        assert_eq!(wg.test_route(&dst), Some(pk_a));
        wg.set_peer_router_stalled(&pk_b, false);
        assert_eq!(
            wg.test_route(&dst),
            Some(pk_a),
            "recovering standby must not preempt sticky active pk_a"
        );

        // Also make id_a the active exit node and verify reconcile_peer_subnets
        // preserves its split-default /1 routes in-place.
        let mut peers = HashMap::new();
        peers.insert(
            id_a,
            exit_np(
                id_a,
                "exit-ha-a",
                vec!["10.20.0.0/24".into(), "0.0.0.0/0".into()],
            ),
        );
        let mut st = ExitRoutingState::default();
        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert!(!split_default_missing(&wg.peer_subnets(&pk_a)));
        let _ = tun.take_calls();

        // Router A withdraws 10.20.0.0/24 while remaining exit node; Router B still
        // claims 10.20.0.0/24 -> no `del 10.20.0.0/24` on OS TUN, split-default kept!
        rt.reconcile_peer_subnets(
            &mut wg,
            &dev,
            id_a,
            pk_a,
            &[Cidr::parse("0.0.0.0/0").unwrap()],
        )
        .await;
        let calls = tun.take_calls();
        assert!(
            !calls.iter().any(|c| c == "del 10.20.0.0/24"),
            "OS route must stay while standby router B still claims 10.20.0.0/24: {calls:?}"
        );
        assert!(
            !split_default_missing(&wg.peer_subnets(&pk_a)),
            "in-place subnet reconcile on active exit must preserve split-default /1s"
        );
        assert_eq!(wg.test_route(&dst), Some(pk_b));

        // Re-add 10.20.0.0/24 on Router A, then evict Router B -> OS route still kept!
        rt.reconcile_peer_subnets(&mut wg, &dev, id_a, pk_a, &[cidr])
            .await;
        let _ = tun.take_calls();
        let mut relay = None;
        let mut bq = test_relay_bq();
        let mut probes = HashMap::new();
        rt.remove_peer_state(
            id_b,
            &mut wg,
            &mut by_node,
            &dev,
            &mut relay,
            &mut bq,
            None,
            &mut probes,
            PeerRoute::Drop,
        )
        .await;
        let calls = tun.take_calls();
        assert!(
            !calls.iter().any(|c| c == "del 10.20.0.0/24"),
            "evicting one HA router must not delete OS CIDR route while survivor claims it: {calls:?}"
        );
        assert_eq!(wg.test_route(&dst), Some(pk_a));

        // Evict the last claimant (Router A) -> now `del 10.20.0.0/24` MUST fire.
        rt.remove_peer_state(
            id_a,
            &mut wg,
            &mut by_node,
            &dev,
            &mut relay,
            &mut bq,
            None,
            &mut probes,
            PeerRoute::Drop,
        )
        .await;
        let calls = tun.take_calls();
        assert!(
            calls.iter().any(|c| c == "del 10.20.0.0/24"),
            "evicting the last HA claimant must delete OS CIDR route: {calls:?}"
        );
    }

    /// FR-97 P1a — the uplink moves under an active exit (Wi-Fi ↔ Ethernet).
    /// A pin that stops holding is re-pinned through the new uplink with the
    /// `/1`s left in place; one that cannot be re-pinned is DELETED before it
    /// is forgotten, and the exit is withheld with the device's own cause. A
    /// forgotten host route on a dead next hop black-holes the endpoint it
    /// was pinned for, and no later teardown would ever remove it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pin_that_stops_holding_is_repinned_or_removed_never_forgotten() {
        let kp = WgKeypair::generate();
        let (out_tx, _out_rx) = mpsc::channel::<ClientMsg>(16);
        let tun = ExemptionTun::new();
        let tf: TunFactory = {
            let m = tun.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let id = exit_oid(0x31);
        let server: IpAddr = "203.0.113.7".parse().unwrap();
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx, tf, 1280)
            .with_exit_node(Some(id.to_hex()), vec![server]);
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let dev: Arc<dyn TunIo> = tun.clone();
        let mut peers = HashMap::new();
        peers.insert(id, exit_np(id, "exit-a", vec!["0.0.0.0/0".into()]));
        let mut by_node = HashMap::new();
        by_node.insert(
            id,
            Installed::base(
                [7u8; 32],
                Ipv4Addr::new(100, 64, 0, 1),
                DirectTier::Lan,
                Instant::now(),
            ),
        );
        let mut st = ExitRoutingState::default();

        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert!(st.split_default_installed && st.exemptions.contains(&server));
        assert_eq!(
            tun.take_calls().first().map(String::as_str),
            Some("pin 203.0.113.7"),
            "pinned BEFORE the /1s"
        );

        // The uplink moved and the new one takes the pin: re-pinned in place,
        // nothing torn down.
        *tun.stale.lock().unwrap() = vec![server];
        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert_eq!(tun.take_calls(), ["recheck 1", "pin 203.0.113.7"]);
        assert!(st.split_default_installed && st.exemptions.contains(&server));

        // A carrier event right after does not re-check again.
        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert!(tun.take_calls().is_empty(), "the re-check is bounded");

        // It moves again, and this time the pin cannot follow.
        st.exemptions_checked_at = None;
        tun.pin_ok.store(false, std::sync::atomic::Ordering::SeqCst);
        *tun.stale.lock().unwrap() = vec![server];
        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        let calls = tun.take_calls();
        let unpin = calls
            .iter()
            .position(|c| c == "unpin 203.0.113.7")
            .unwrap_or_else(|| panic!("a pin that cannot follow is deleted: {calls:?}"));
        assert!(
            calls[..unpin].iter().any(|c| c == "pin 203.0.113.7"),
            "after the re-pin was tried: {calls:?}"
        );
        assert!(
            calls.iter().any(|c| c == "del 0.0.0.0/1"),
            "and the /1s come out: {calls:?}"
        );
        assert!(!st.split_default_installed);
        assert!(st.exemptions.is_empty());
        assert_eq!(
            st.withheld_reason.as_deref(),
            Some(
                "carrier-endpoint exemption for 203.0.113.7 unavailable: \
                 no IPv4 default route through a gateway to pin it on"
            ),
            "the status names the device's cause"
        );
    }

    #[test]
    fn invitation_deadline_capability_is_advertised_on_join() {
        let (out, _) = mpsc::channel(1);
        let tf: TunFactory = Box::new(|_, _, _| panic!("join test must not create TUN"));
        let rt = OverlayRuntime::new_relay(WgKeypair::generate(), out, tf, 1280);
        assert!(matches!(
            rt.make_join(vec![]),
            ClientMsg::OverlayJoin {
                supports_invite_deadlines: true,
                ..
            }
        ));
    }

    #[test]
    fn org_relay_join_advertises_multi_candidate_parser_capability() {
        let (out, _) = mpsc::channel(1);
        let tf: TunFactory = Box::new(|_, _, _| panic!("join test must not create TUN"));
        let rt = OverlayRuntime::new_relay(WgKeypair::generate(), out, tf, 1280);
        assert!(matches!(
            rt.make_join(vec![]),
            ClientMsg::OverlayJoin {
                supports_org_relay_multi_candidate: true,
                ..
            }
        ));
    }

    #[test]
    fn relay_listener_readiness_controls_join_and_rejoin_port() {
        let (out, _) = mpsc::channel(1);
        let tf: TunFactory = Box::new(|_, _, _| panic!("join test must not create TUN"));
        let rt = OverlayRuntime::new_relay(WgKeypair::generate(), out, tf, 1280);
        let port = |msg| match msg {
            ClientMsg::OverlayJoin { relay_port, .. } => relay_port,
            _ => panic!("expected join"),
        };
        assert_eq!(port(rt.make_join(vec![])), None);
        let (tx, rx) = watch::channel(None);
        let rt = rt.with_relay_listener_readiness(rx);
        assert_eq!(port(rt.make_join(vec![])), None);
        tx.send_replace(Some(43210));
        assert_eq!(port(rt.make_join(vec![])), Some(43210));
        tx.send_replace(None);
        assert_eq!(port(rt.make_join(vec![])), None);
        tx.send_replace(Some(43210));
        drop(tx);
        assert_eq!(
            port(rt.make_join(vec![])),
            None,
            "closed publisher is not a live listener"
        );
    }

    /// Controlled completion at the SAME convergence function used by org_rx:
    /// a bind starts, then direct recovers, then the old completion arrives.
    /// No WAN or global environment is used.
    #[tokio::test]
    async fn org_bind_completion_never_replaces_recovered_direct() {
        let kp = WgKeypair::generate();
        let nid = ObjectId::new();
        let ip = Ipv4Addr::new(100, 64, 0, 7);
        let peers = HashMap::from([(nid, test_netmap_peer(nid, ip, &kp))]);
        let (tx, _rx) = mpsc::channel(8);
        let mut relay = RelayCoordinator::new(tx, [0; 32], true, vec![], None);
        let (done, mut q, conn) = pending_org_test_bind(&mut relay, nid, &peers[&nid], 7, 1).await;
        let (mut wg, _wg_rx) = WgDevice::new(WgKeypair::generate().secret);
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        wg.add_peer(
            kp.public.to_bytes(),
            ip,
            Carrier::direct(sock, "127.0.0.1:9".parse().unwrap()),
            false,
        );
        wg.test_latch_handshake_done(&kp.public.to_bytes());
        let direct = Installed::base(kp.public.to_bytes(), ip, DirectTier::Lan, Instant::now());
        let by_node = HashMap::from([(nid, direct)]);
        assert!(
            !org_bind_needed(true, by_node.get(&nid)),
            "stale tracking cannot demote direct"
        );
        assert!(
            commit_current_org_bind(done, &mut q, &peers, &by_node, &mut relay, false).is_none()
        );
        assert!(by_node[&nid].is_direct);
        assert_eq!(by_node[&nid].pubkey, kp.public.to_bytes());
        assert_eq!(wg.peer_count(), 1);
        assert_eq!(
            wg.peer_handshake_done(&kp.public.to_bytes()),
            Some(true),
            "the installed direct WG session survives the late completion"
        );
        wg.remove_peer(&kp.public.to_bytes()).await;
        assert!(!conn.is_alive(), "unused bound relay socket is closed");
        assert!(!relay.is_tracking(&nid), "no stuck in-flight bookkeeping");
    }

    pub(super) async fn pending_org_test_bind(
        relay: &mut RelayCoordinator,
        nid: ObjectId,
        peer: &NetmapPeer,
        vni: u32,
        generation: u64,
    ) -> (
        OrgBindDone,
        OrgBindQueue,
        Arc<super::super::orgrelay::client::OrgRelayConn>,
    ) {
        use super::super::orgrelay::{bind::BindSecret, client::OrgRelayConn, member::OrgSession};
        let pc = peer_config_from_netmap(peer).unwrap();
        relay.org_session_accept(
            nid,
            OrgSession {
                vni,
                generation,
                relay_node_id: ObjectId::new(),
                endpoints: vec!["127.0.0.1:9".parse().unwrap()],
                secret: BindSecret::from_bytes([7; 32]),
                bind_budget: Duration::from_secs(3),
                expires_at: Instant::now() + Duration::from_secs(60),
                conn: None,
                relay_derp_bridge: false,
            },
        );
        relay.org_request_bind(nid, pc);
        let job = relay.take_org_jobs().pop().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let mut q = OrgBindQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        let epoch = q.stamp(nid);
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let conn = Arc::new(OrgRelayConn::new(
            sock,
            job.endpoints[0],
            vni,
            "fixture".into(),
        ));
        let done = OrgBindDone {
            epoch,
            generation,
            peer_public_key: job.peer_public_key,
            peer_overlay_ip: job.peer_overlay_ip,
            node_id: nid,
            relay_node_id: job.relay_node_id,
            conn: Some(conn.clone()),
            outcomes: vec![],
        };
        (done, q, conn)
    }

    #[tokio::test]
    async fn org_bind_completion_drops_removed_rekeyed_and_readded_peers() {
        let kp = WgKeypair::generate();
        let nid = ObjectId::new();
        let ip = Ipv4Addr::new(100, 64, 0, 7);
        let peer = test_netmap_peer(nid, ip, &kp);
        for case in ["removed", "rekeyed", "remove-readd"] {
            let (tx, _rx) = mpsc::channel(8);
            let mut relay = Some(RelayCoordinator::new(tx, [0; 32], true, vec![], None));
            let (done, mut q, conn) =
                pending_org_test_bind(relay.as_mut().unwrap(), nid, &peer, 7, 1).await;
            let mut peers = HashMap::from([(nid, peer.clone())]);
            if case == "removed" {
                peers.remove(&nid);
            }
            if case == "rekeyed" {
                peers.insert(nid, test_netmap_peer(nid, ip, &WgKeypair::generate()));
            }
            if case == "remove-readd" {
                invalidate_org_bind_identity(&nid, &mut q, &mut relay);
            }
            assert!(
                commit_current_org_bind(
                    done,
                    &mut q,
                    &peers,
                    &HashMap::new(),
                    relay.as_mut().unwrap(),
                    false
                )
                .is_none(),
                "{case}"
            );
            assert!(!conn.is_alive(), "{case}");
        }
    }

    #[tokio::test]
    async fn org_fallback_force_pin_wins_over_controlled_udp_completion_and_late_session() {
        use base64::Engine as _;
        let kp = WgKeypair::generate();
        let nid = ObjectId::new();
        let ip = Ipv4Addr::new(100, 64, 0, 7);
        let peers = HashMap::from([(nid, test_netmap_peer(nid, ip, &kp))]);
        let (tx, _rx) = mpsc::channel(8);
        let mux = DerpMux::new([0; 32]).0;
        let mut relay = RelayCoordinator::new(tx, [0; 32], true, vec![], Some(mux));
        let (done, mut q, conn) = pending_org_test_bind(&mut relay, nid, &peers[&nid], 17, 7).await;
        let _ = relay.force_derp(nid, Duration::from_secs(60), None);
        assert!(relay.org_relay_pinned(&nid));
        assert!(
            commit_current_org_bind(done, &mut q, &peers, &HashMap::new(), &mut relay, false)
                .is_none()
        );
        assert!(
            !conn.is_alive(),
            "completed old UDP bind must be closed inside pin"
        );
        let secret = base64::engine::general_purpose::STANDARD.encode([8u8; 32]);
        let late = super::super::orgrelay::member::OrgSession::from_wire(
            18,
            8,
            ObjectId::new(),
            &["8.8.8.8:47865".into()],
            &secret,
            10,
            60,
        )
        .unwrap();
        let (alloc_tx, _alloc_rx) = mpsc::channel(1);
        let mut alloc = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx: alloc_tx,
        };
        accept_org_bind_session(
            nid,
            late,
            &mut relay,
            &mut q,
            &mut alloc,
            &peers,
            &HashMap::new(),
            false,
        );
        assert!(
            relay.take_org_jobs().is_empty(),
            "late session may not start another bind while pinned"
        );
    }

    #[tokio::test]
    async fn org_bind_completion_preserves_fallback_and_rejects_old_generation() {
        let kp = WgKeypair::generate();
        let nid = ObjectId::new();
        let ip = Ipv4Addr::new(100, 64, 0, 7);
        let peers = HashMap::from([(nid, test_netmap_peer(nid, ip, &kp))]);
        let (tx, _rx) = mpsc::channel(8);
        let mut relay = RelayCoordinator::new(tx, [0; 32], true, vec![], None);
        let (mut done, mut q, conn) =
            pending_org_test_bind(&mut relay, nid, &peers[&nid], 7, 2).await;
        done.generation = 1;
        assert!(
            commit_current_org_bind(done, &mut q, &peers, &HashMap::new(), &mut relay, false)
                .is_none()
        );
        assert!(
            !conn.is_alive(),
            "same VNI with stale session generation is refused"
        );
        let (done, mut q, conn) = pending_org_test_bind(&mut relay, nid, &peers[&nid], 8, 3).await;
        let link =
            commit_current_org_bind(done, &mut q, &peers, &HashMap::new(), &mut relay, false)
                .expect("no direct: current relay remains valid fallback");
        assert_eq!(link.relay_kind, RelayKind::Org);
        assert_eq!(link.public_key, kp.public.to_bytes());
        assert!(conn.is_alive());
        assert!(org_bind_needed(true, None));
    }

    /// Field, 2026-11-22: both ends of a pair held a relay-death streak from
    /// hours of failures, so each deferred its own re-request 300 s; with no
    /// carrier left, a session the OTHER end asked for was stored and never
    /// bound, and the two ends took turns binding only their own requests.
    #[tokio::test]
    async fn a_pushed_session_binds_a_peer_with_no_carrier_while_our_request_is_held() {
        use super::super::orgrelay::{bind::BindSecret, member::OrgSession};
        let kp = WgKeypair::generate();
        let nid = ObjectId::new();
        let peers = HashMap::from([(
            nid,
            test_netmap_peer(nid, Ipv4Addr::new(100, 64, 0, 7), &kp),
        )]);
        let (tx, _rx) = mpsc::channel(8);
        let mut relay = RelayCoordinator::new(tx, [0; 32], true, vec![], None);
        for _ in 0..3 {
            relay.note_refresh_context(nid, Some(RelayKind::Org), "one_way");
        }
        relay
            .request(nid, peer_config_from_netmap(&peers[&nid]).unwrap())
            .await;
        assert!(!relay.is_tracking(&nid), "our own request is held");
        let session = OrgSession {
            vni: 9,
            generation: 1,
            relay_node_id: ObjectId::new(),
            endpoints: vec!["127.0.0.1:9".parse().unwrap()],
            secret: BindSecret::from_bytes([9; 32]),
            bind_budget: Duration::from_secs(3),
            expires_at: Instant::now() + Duration::from_secs(60),
            conn: None,
            relay_derp_bridge: false,
        };
        let (tx, _rx) = mpsc::channel(8);
        let mut alloc = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        let (tx, _rx) = mpsc::channel(8);
        let mut q = OrgBindQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        assert!(accept_org_bind_session(
            nid,
            session,
            &mut relay,
            &mut q,
            &mut alloc,
            &peers,
            &HashMap::new(),
            false,
        ));
        assert_eq!(
            relay.take_org_jobs().len(),
            1,
            "the other end's request pairs a carrier-less peer at once"
        );
    }

    #[tokio::test]
    async fn org_bind_duplicate_session_preserves_inflight_epoch_and_bound_carrier() {
        use super::super::orgrelay::{bind::BindSecret, member::OrgSession};
        let kp = WgKeypair::generate();
        let nid = ObjectId::new();
        let peers = HashMap::from([(
            nid,
            test_netmap_peer(nid, Ipv4Addr::new(100, 64, 0, 7), &kp),
        )]);
        let (tx, _rx) = mpsc::channel(8);
        let mut relay = RelayCoordinator::new(tx, [0; 32], true, vec![], None);
        let (done, mut q, conn) = pending_org_test_bind(&mut relay, nid, &peers[&nid], 7, 1).await;
        let duplicate = OrgSession {
            vni: 7,
            generation: 1,
            relay_node_id: done.relay_node_id,
            endpoints: vec!["127.0.0.1:9".parse().unwrap()],
            secret: BindSecret::from_bytes([7; 32]),
            bind_budget: Duration::from_secs(3),
            expires_at: Instant::now() + Duration::from_secs(60),
            conn: None,
            relay_derp_bridge: false,
        };
        let (tx, _rx) = mpsc::channel(8);
        let mut alloc = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        let epoch = done.epoch;
        accept_org_bind_session(
            nid,
            duplicate.clone(),
            &mut relay,
            &mut q,
            &mut alloc,
            &peers,
            &HashMap::new(),
            false,
        );
        assert_eq!(q.in_flight.get(&nid), Some(&epoch));
        assert!(
            relay.is_tracking(&nid),
            "duplicate does not lose the only pending bind"
        );
        assert!(
            relay.take_org_jobs().is_empty(),
            "duplicate does not restart a bind"
        );
        assert!(
            commit_current_org_bind(done, &mut q, &peers, &HashMap::new(), &mut relay, false)
                .is_some()
        );
        accept_org_bind_session(
            nid,
            duplicate,
            &mut relay,
            &mut q,
            &mut alloc,
            &peers,
            &HashMap::new(),
            false,
        );
        assert!(
            conn.is_alive(),
            "duplicate after commit must not close the bound carrier"
        );
        assert!(relay.take_org_jobs().is_empty());
    }

    #[tokio::test]
    async fn org_bind_replacement_reschedules_and_old_failure_cannot_drop_it() {
        use super::super::orgrelay::{bind::BindSecret, member::OrgSession};
        let kp = WgKeypair::generate();
        let nid = ObjectId::new();
        let peers = HashMap::from([(
            nid,
            test_netmap_peer(nid, Ipv4Addr::new(100, 64, 0, 7), &kp),
        )]);
        let (tx, _rx) = mpsc::channel(8);
        let mut relay = RelayCoordinator::new(tx, [0; 32], true, vec![], None);
        let (mut done, mut q, conn) =
            pending_org_test_bind(&mut relay, nid, &peers[&nid], 7, 1).await;
        let replacement = OrgSession {
            vni: 7,
            generation: 2,
            relay_node_id: done.relay_node_id,
            endpoints: vec!["127.0.0.1:9".parse().unwrap()],
            secret: BindSecret::from_bytes([8; 32]),
            bind_budget: Duration::from_secs(3),
            expires_at: Instant::now() + Duration::from_secs(60),
            conn: None,
            relay_derp_bridge: false,
        };
        let (tx, _rx) = mpsc::channel(8);
        let mut alloc = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        };
        accept_org_bind_session(
            nid,
            replacement,
            &mut relay,
            &mut q,
            &mut alloc,
            &peers,
            &HashMap::new(),
            false,
        );
        let job = relay
            .take_org_jobs()
            .pop()
            .expect("pre-replacement tracking starts the replacement bind");
        assert_eq!(job.generation, 2);
        let replacement_epoch = q.stamp(nid);
        conn.close();
        done.conn = None; // the old asynchronous bind failed, after replacement
        assert!(
            commit_current_org_bind(done, &mut q, &peers, &HashMap::new(), &mut relay, false)
                .is_none()
        );
        assert!(
            relay.is_tracking(&nid),
            "stale failure must not drop newer session/bind"
        );
        assert_eq!(q.in_flight.get(&nid), Some(&replacement_epoch));
    }

    #[tokio::test]
    async fn listener_watch_reannounces_actual_port_over_existing_control_sender() {
        let (out, mut messages) = mpsc::channel(4);
        let tf: TunFactory =
            Box::new(|_, _, _| panic!("listener control test must not create TUN"));
        let (tx, rx) = watch::channel(Some(3478));
        let rt = OverlayRuntime::new_relay(WgKeypair::generate(), out, tf, 1280)
            .with_relay_listener_readiness(rx);
        let mut changes = rt.relay_listener_readiness.clone();
        tx.send_replace(None);
        assert!(relay_listener_changed(&mut changes).await);
        rt.outbound
            .send(rt.make_join(vec!["203.0.113.1:41641".into()]))
            .await
            .unwrap();
        assert!(matches!(
            messages.recv().await,
            Some(ClientMsg::OverlayJoin {
                relay_port: None,
                ..
            })
        ));
        tx.send_replace(Some(3479));
        assert!(relay_listener_changed(&mut changes).await);
        rt.outbound.send(rt.make_join(vec![])).await.unwrap();
        assert!(matches!(
            messages.recv().await,
            Some(ClientMsg::OverlayJoin {
                relay_port: Some(3479),
                ..
            })
        ));
        drop(tx);
        assert!(!relay_listener_changed(&mut changes).await);
        assert!(changes.is_none());
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                relay_listener_changed(&mut changes)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn listener_watch_running_runtime_withdraws_without_reattach_or_netmap() {
        let (out, mut messages) = mpsc::channel(4);
        let (events, event_rx) = mpsc::channel(4);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let links = Arc::new(LoopbackLinks {
            dst: socket.local_addr().unwrap(),
            sock: socket,
        });
        let tf: TunFactory = Box::new(|_, _, _| panic!("no netmap means no TUN creation"));
        let (tx, rx) = watch::channel(Some(3478));
        let rt = OverlayRuntime::new(WgKeypair::generate(), out, links, tf, 1280)
            .with_relay_listener_readiness(rx);
        let task = tokio::spawn(rt.run(event_rx, vec![]));
        let first = tokio::time::timeout(Duration::from_secs(1), messages.recv())
            .await
            .unwrap();
        assert!(matches!(
            first,
            Some(ClientMsg::OverlayJoin {
                relay_port: Some(3478),
                ..
            })
        ));
        tx.send_replace(None);
        let withdrawn = tokio::time::timeout(Duration::from_secs(1), messages.recv())
            .await
            .unwrap();
        assert!(matches!(
            withdrawn,
            Some(ClientMsg::OverlayJoin {
                relay_port: None,
                ..
            })
        ));
        assert!(
            !task.is_finished(),
            "same runtime stayed attached; no Reattach event was sent"
        );
        drop(events);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn secondary_org_ignores_kwg_readiness_flips_while_primary_rejoins_and_preserves_endpoints()
    {
        use meshharbor_remote_control::signaling::KwgFastlaneAdvert;

        let sample_adv = KwgFastlaneAdvert {
            pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            port: 51822,
            ip: "100.126.0.7".into(),
        };

        // 1. Secondary org (`org_primary == false`) MUST NOT advertise KWG or re-join on KWG flips.
        {
            let (out_tx, mut out_rx) = mpsc::channel(8);
            let (evt_tx, evt_rx) = mpsc::channel(8);
            let (kwg_tx, kwg_rx) = watch::channel(None);
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let links = Arc::new(LoopbackLinks {
                dst: socket.local_addr().unwrap(),
                sock: socket,
            });
            let tf: TunFactory =
                Box::new(|_, _, _| panic!("pre-netmap secondary test must not create TUN"));
            let rt = OverlayRuntime::new(WgKeypair::generate(), out_tx, links, tf, 1280)
                .with_org_primary(false)
                .with_kwg_advert_readiness(kwg_rx);
            let task = tokio::spawn(rt.run(evt_rx, vec![]));

            let first = tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                first,
                ClientMsg::OverlayJoin {
                    kwg_pubkey: None,
                    kwg_port: None,
                    kwg_ip: None,
                    ..
                }
            ));

            kwg_tx.send_replace(Some(sample_adv.clone()));
            let extra = tokio::time::timeout(Duration::from_millis(150), out_rx.recv()).await;
            assert!(
                extra.is_err(),
                "secondary org must NOT emit OverlayJoin on KWG readiness change: {extra:?}"
            );
            drop(evt_tx);
            let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
        }

        // 2. Primary org post-netmap KWG readiness flip MUST emit OverlayJoin with KWG metadata
        //    AND immediately replay `OverlayEndpoints` (so TURN candidates are not wiped).
        {
            let (out_tx, mut out_rx) = mpsc::channel(32);
            let (evt_tx, evt_rx) = mpsc::channel(16);
            let (kwg_tx, kwg_rx) = watch::channel(None);
            let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
            let kept_c = Arc::clone(&kept);
            let tun_factory: TunFactory = Box::new(move |_ip, _mask, _mtu| {
                let (tun_mock, inj, del) = MockTun::new();
                kept_c.lock().unwrap().push((inj, del));
                Ok(tun_mock as Arc<dyn TunIo>)
            });
            let rt = OverlayRuntime::new_relay(WgKeypair::generate(), out_tx, tun_factory, 1280)
                .with_org_primary(true)
                .with_kwg_advert_readiness(kwg_rx);
            let task = tokio::spawn(rt.run(evt_rx, vec![]));

            let first = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(first, ClientMsg::OverlayJoin { kwg_ip: None, .. }));

            // Deliver initial Netmap so the runtime enters the main loop with `relay: Some(...)`.
            evt_tx
                .send(OverlayEvent::Netmap {
                    self_ip: "100.65.0.7".into(),
                    network: net(),
                    peers: vec![],
                    org_relay_discovery: false,
                    path_trial_v1: false,
                })
                .await
                .unwrap();

            // Drain any immediate startup messages (e.g. OverlayNetmapAck).
            tokio::time::sleep(Duration::from_millis(80)).await;
            while out_rx.try_recv().is_ok() {}

            // Flip KWG readiness -> must emit OverlayJoin with KWG advert AND OverlayEndpoints replay!
            kwg_tx.send_replace(Some(sample_adv.clone()));
            let mut saw_kwg_join = false;
            let mut saw_endpoints_replay = false;
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline && !(saw_kwg_join && saw_endpoints_replay) {
                if let Ok(Some(msg)) =
                    tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await
                {
                    match msg {
                        ClientMsg::OverlayJoin {
                            kwg_pubkey,
                            kwg_port,
                            kwg_ip,
                            ..
                        } if kwg_pubkey.as_deref() == Some(sample_adv.pubkey.as_str())
                            && kwg_port == Some(51822)
                            && kwg_ip.as_deref() == Some("100.126.0.7") =>
                        {
                            saw_kwg_join = true;
                        }
                        ClientMsg::OverlayEndpoints { .. } => {
                            saw_endpoints_replay = true;
                        }
                        _ => {}
                    }
                }
            }
            assert!(saw_kwg_join, "primary org must emit OverlayJoin with KWG advert");
            assert!(
                saw_endpoints_replay,
                "primary org KWG readiness rejoin must replay OverlayEndpoints to preserve TURN endpoints"
            );

            drop(evt_tx);
            let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
        }
    }

    #[tokio::test]
    async fn offline_continuity_lease_expiry_fires_on_lease_expired_callback() {
        let (out_tx, mut out_rx) = mpsc::channel(16);
        let (evt_tx, evt_rx) = mpsc::channel(16);
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept_c = Arc::clone(&kept);
        let tun_factory: TunFactory = Box::new(move |_ip, _mask, _mtu| {
            let (tun_mock, inj, del) = MockTun::new();
            kept_c.lock().unwrap().push((inj, del));
            Ok(tun_mock as Arc<dyn TunIo>)
        });
        let expired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let expired_c = expired.clone();

        let rt = OverlayRuntime::new_relay(WgKeypair::generate(), out_tx, tun_factory, 1280)
            .with_org_primary(true)
            .with_on_lease_expired(Arc::new(move || {
                expired_c.store(true, std::sync::atomic::Ordering::SeqCst);
            }));
        let task = tokio::spawn(rt.run(evt_rx, vec![]));

        let _ = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap();

        // Cold-boot via CachedNetmap with a crisp 80ms remaining TTL so we don't mutate process env.
        evt_tx
            .send(OverlayEvent::CachedNetmap {
                self_ip: "100.65.0.7".into(),
                network: Box::new(net()),
                peers: vec![],
                learned_endpoints: std::collections::BTreeMap::new(),
                remaining_ttl: Some(Duration::from_millis(80)),
            })
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !expired.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            expired.load(std::sync::atomic::Ordering::SeqCst),
            "on_lease_expired callback must fire immediately when offline continuity lease expires"
        );

        drop(evt_tx);
        let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
    }
}

#[cfg(test)]
mod org_fallback_tests {
    use super::*;
    use meshharbor_remote_control::signaling::OrgRelayCandidateWire;

    #[test]
    fn relay_probe_updates_require_offered_newer_reachable_control_evidence() {
        let mut peer = super::tests::peer(&WgKeypair::generate(), "100.64.0.3");
        peer.reachable = false;
        let target = super::super::orgrelay::prober::Target {
            relay_node_id: peer.node_id,
            endpoints: vec!["127.0.0.1:9".parse().unwrap()],
            via: None,
        };
        let mut updates = RelayProbeUpdates::default();
        updates.reset_full(&[target], &[peer.clone()], 1);
        assert_eq!(updates.serial, 0, "a full snapshot is not an online event");
        assert!(updates.delta(10, 2, &[peer.clone()], &[]).is_empty());
        peer.reachable = true;
        let first = updates.delta(20, 2, &[peer.clone()], &[]);
        assert_eq!(first, vec![(peer.node_id, 1)]);
        assert!(updates.delta(20, 2, &[peer.clone()], &[]).is_empty());
        assert!(updates.delta(19, 2, &[peer.clone()], &[]).is_empty());
        assert!(updates.delta(30, 1, &[peer.clone()], &[]).is_empty());
        assert_eq!(
            updates.delta(21, 2, &[peer.clone()], &[]),
            vec![(peer.node_id, 2)]
        );
        assert_eq!(
            updates.delta(22, 2, &[peer.clone()], &[peer.node_id]),
            vec![(peer.node_id, 3)],
            "removes precede same-packet upserts"
        );
        let mut unknown = peer.clone();
        unknown.node_id = ObjectId::new();
        assert!(updates.delta(23, 2, &[unknown], &[]).is_empty());
        assert_eq!(updates.peers.len(), 1);
        assert_eq!(updates.versions.len(), 1);
        assert_eq!(
            updates.accepted_session(peer.node_id, 8),
            Some((peer.node_id, 4))
        );
        assert_eq!(updates.accepted_session(peer.node_id, 8), None);
        assert_eq!(updates.accepted_session(peer.node_id, 7), None);
        updates.reset_full(&[], &[peer.clone()], 2);
        assert!(updates.delta(24, 2, &[peer.clone()], &[]).is_empty());
        assert_eq!(updates.accepted_session(peer.node_id, 9), None);
        assert!(updates.peers.is_empty() && updates.versions.is_empty());
    }

    /// FR-125 P4 — a failed backbone leg names an endpoint; the hint goes to
    /// the offered relay that holds it, with a fresh serial each time, and to
    /// nobody when no offered relay holds it.
    #[test]
    fn a_failed_backbone_leg_hints_the_relay_that_offered_its_endpoint() {
        use super::super::orgrelay::prober::Target;
        let peer = super::tests::peer(&WgKeypair::generate(), "100.64.0.3");
        let entry: SocketAddr = "198.51.100.7:3478".parse().unwrap();
        let target = Target {
            relay_node_id: peer.node_id,
            endpoints: vec!["203.0.113.5:3478".parse().unwrap(), entry],
            via: None,
        };
        let mut updates = RelayProbeUpdates::default();
        updates.reset_full(&[target], std::slice::from_ref(&peer), 1);
        assert_eq!(updates.link_failed(entry), Some((peer.node_id, 1)));
        assert_eq!(updates.link_failed(entry), Some((peer.node_id, 2)));
        assert_eq!(updates.link_failed("192.0.2.1:3478".parse().unwrap()), None);
        updates.reset_full(&[], std::slice::from_ref(&peer), 2);
        assert_eq!(
            updates.link_failed(entry),
            None,
            "a withdrawn offer is not re-measured"
        );
    }

    #[test]
    fn relay_probe_observations_ignore_initial_success_and_prune_with_authority() {
        use super::super::orgrelay::prober::{Outcome, Target};
        let peer = super::tests::peer(&WgKeypair::generate(), "100.64.0.3");
        let endpoint = "127.0.0.1:9".parse().unwrap();
        let target = Target {
            relay_node_id: peer.node_id,
            endpoints: vec![endpoint],
            via: None,
        };
        let mut updates = RelayProbeUpdates::default();
        updates.reset_full(&[target], std::slice::from_ref(&peer), 1);
        let mut outcome = Outcome {
            relay_node_id: peer.node_id,
            endpoint,
            rtt: Some(Duration::from_millis(1)),
            jitter_ms: 0,
            loss_permille: 0,
            burst_loss_permille: None,
            burst_samples: None,
        };
        assert!(!updates.reachable_results(&[outcome.clone()]));
        assert!(!updates.reachable_results(&[outcome.clone()]));
        outcome.rtt = None;
        assert!(!updates.reachable_results(&[outcome.clone()]));
        outcome.rtt = Some(Duration::from_millis(1));
        assert!(updates.reachable_results(&[outcome.clone()]));
        assert!(!updates.reachable_results(&[outcome.clone()]));
        outcome.endpoint = "127.0.0.1:10".parse().unwrap();
        assert!(!updates.reachable_results(&[outcome]));
        assert_eq!(updates.reachable.len(), 1);
        updates.reset_full(&[], &[peer], 1);
        assert!(updates.reachable.is_empty());
    }

    #[test]
    fn relay_probe_control_observer_keeps_only_thirty_two_offered_identities() {
        use super::super::orgrelay::prober::Target;
        let peers: Vec<_> = (0..33)
            .map(|_| super::tests::peer(&WgKeypair::generate(), "100.64.0.3"))
            .collect();
        let targets: Vec<_> = peers
            .iter()
            .map(|p| Target {
                relay_node_id: p.node_id,
                endpoints: vec!["127.0.0.1:9".parse().unwrap()],
                via: None,
            })
            .collect();
        let mut updates = RelayProbeUpdates::default();
        updates.reset_full(&targets, &peers, 1);
        assert_eq!(updates.peers.len(), 32);
        assert_eq!(updates.versions.len(), 32);
        assert_eq!(updates.accepted_session(peers[32].node_id, 1), None);
        assert!(updates.delta(1, 1, &peers[32..], &[]).is_empty());
        assert_eq!(updates.versions.len(), 32);
    }

    #[tokio::test]
    async fn reactive_org_recovery_requires_a_preexisting_matching_ungranted_request() {
        let (id, mut installed, mut peers, _, _, _, _) = fixture().await;
        installed.clear();
        peers.get_mut(&id).unwrap().relay_strategy =
            Some(meshharbor_remote_control::signaling::RelayStrategyWire::BothAllocate);
        let original = peers[&id].clone();
        let cfg = peer_config_from_netmap(&original).unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let mut coordinator = RelayCoordinator::new(tx, [0; 32], true, vec![], None);
        coordinator.set_org_relay(true);
        let mut relay = Some(coordinator);
        let hinted = HashSet::from([id]);
        let now = Instant::now();
        assert!(
            request_org_fallbacks_inner(true, &installed, &peers, &mut relay, now, Some(&hinted))
                .await
                .is_empty()
        );
        assert!(
            rx.try_recv().is_err(),
            "a hint must not create fresh ordinary coordination"
        );
        relay.as_mut().unwrap().request(id, cfg.clone()).await;
        assert!(matches!(
            rx.try_recv(),
            Ok(ClientMsg::OverlayRelayRequest { .. })
        ));
        for gate in 0..4 {
            let mut changed = original.clone();
            match gate {
                0 => changed.reachable = false,
                1 => changed.supports_org_relay = false,
                2 => changed.wg_public_key = WgKeypair::generate().public_base64(),
                3 => changed.overlay_ip = "100.64.0.99".into(),
                _ => unreachable!(),
            }
            peers.insert(id, changed);
            assert!(
                request_org_fallbacks_inner(
                    true,
                    &installed,
                    &peers,
                    &mut relay,
                    now,
                    Some(&hinted)
                )
                .await
                .is_empty(),
                "reactive metadata gate {gate}"
            );
            assert!(rx.try_recv().is_err());
        }
        peers.insert(id, original);
        assert_eq!(
            request_org_fallbacks_inner(true, &installed, &peers, &mut relay, now, Some(&hinted))
                .await,
            vec![id]
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(ClientMsg::OverlayOrgRelayFallbackRequest { .. })
        ));
        installed.insert(
            id,
            Installed {
                is_direct: false,
                relay_kind: Some(RelayKind::Org),
                ..Installed::base(cfg.public_key, cfg.overlay_ip, DirectTier::Relay, now)
            },
        );
        assert!(
            request_org_fallbacks_inner(
                true,
                &installed,
                &peers,
                &mut relay,
                now + Duration::from_secs(60),
                Some(&hinted)
            )
            .await
            .is_empty()
        );
        assert!(
            rx.try_recv().is_err(),
            "a healthy ORG carrier must not be re-requested or renewed by a hint"
        );
    }

    async fn running_delta_runtime(
        peers: Vec<NetmapPeer>,
        mut network: OverlayNetworkInfo,
        primary: bool,
    ) -> (
        mpsc::Sender<OverlayEvent>,
        mpsc::Receiver<ClientMsg>,
        tokio::task::JoinHandle<()>,
        mpsc::UnboundedSender<Vec<u8>>,
    ) {
        let (tun, inject, _delivered) = super::tests::MockTun::new();
        let factory: TunFactory = Box::new(move |_, _, _| Ok(tun.clone() as Arc<dyn TunIo>));
        let (outbound, mut messages) = mpsc::channel(128);
        let (events, event_rx) = mpsc::channel(32);
        let runtime = OverlayRuntime::new_relay(WgKeypair::generate(), outbound, factory, 1280)
            .with_org_primary(primary);
        let task = tokio::spawn(runtime.run(event_rx, vec![]));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), messages.recv())
                .await
                .unwrap(),
            Some(ClientMsg::OverlayJoin { .. })
        ));
        network.auth_revision = 1;
        events
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.1".into(),
                network,
                peers,
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        (events, messages, task, inject)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accepted_peer_online_delta_retries_ungranted_org_before_initial_grace() {
        for (primary, enabled, capable, expected) in [
            (true, true, true, true),
            (false, true, true, false),
            (true, false, true, false),
            (true, true, false, false),
        ] {
            let mut peer = super::tests::peer(&WgKeypair::generate(), "100.64.0.2");
            peer.supports_org_relay = capable;
            peer.relay_strategy =
                Some(meshharbor_remote_control::signaling::RelayStrategyWire::BothAllocate);
            let id = peer.node_id;
            let mut network = super::tests::net();
            network.org_relay_fallback_v1 = enabled;
            let (events, mut messages, task, _inject) =
                running_delta_runtime(vec![peer.clone()], network, primary).await;
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    match messages.recv().await.unwrap() {
                        ClientMsg::OverlayRelayRequest { peer_node_id, .. }
                            if peer_node_id == id =>
                        {
                            break;
                        }
                        ClientMsg::OverlayOrgRelayFallbackRequest { .. } => {
                            panic!("ordinary startup must keep its initial request grace");
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("runtime must issue a real unanswered relay request");
            let requested = Instant::now();
            // No Grant is supplied: keep the same runtime and its actual pending
            // request through an authoritative offline -> online transition.
            peer.reachable = false;
            events
                .send(OverlayEvent::NetmapDelta {
                    epoch: 10,
                    auth_revision: 2,
                    upserts: vec![peer.clone()],
                    removes: vec![],
                })
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match messages.recv().await.unwrap() {
                        ClientMsg::OverlayNetmapAck {
                            auth_revision: 2, ..
                        } => break,
                        ClientMsg::OverlayOrgRelayFallbackRequest { .. } => {
                            panic!("an offline update must not request ORG recovery");
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("offline delta must actually be accepted before the online delta");
            peer.reachable = true;
            let online = OverlayEvent::NetmapDelta {
                epoch: 20,
                auth_revision: 3,
                upserts: vec![peer.clone()],
                removes: vec![],
            };
            events.send(online.clone()).await.unwrap();
            let first =
                tokio::time::timeout(Duration::from_secs(if expected { 3 } else { 1 }), async {
                    loop {
                        match messages.recv().await.unwrap() {
                            ClientMsg::OverlayOrgRelayFallbackRequest { peer_node_id, .. } => {
                                assert_eq!(peer_node_id, id);
                                break;
                            }
                            ClientMsg::OverlayRelayRequest { .. } => {
                                panic!("reactive ORG recovery must not reopen TURN coordination");
                            }
                            _ => {}
                        }
                    }
                })
                .await;
            if first.is_ok() {
                events.send(online).await.unwrap(); // duplicate epoch
                events
                    .send(OverlayEvent::NetmapDelta {
                        epoch: 30,
                        auth_revision: 2, // stale authority, even with a newer epoch
                        upserts: vec![peer.clone()],
                        removes: vec![],
                    })
                    .await
                    .unwrap();
                for (epoch, reachable) in [(40, true), (50, false), (60, true)] {
                    peer.reachable = reachable;
                    events
                        .send(OverlayEvent::NetmapDelta {
                            epoch,
                            auth_revision: 3,
                            upserts: vec![peer.clone()],
                            removes: vec![],
                        })
                        .await
                        .unwrap();
                }
            }
            let repeated = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if matches!(
                        messages.recv().await.unwrap(),
                        ClientMsg::OverlayOrgRelayFallbackRequest { .. }
                            | ClientMsg::OverlayRelayRequest { .. }
                    ) {
                        break;
                    }
                }
            })
            .await;
            task.abort();
            let _ = task.await;
            assert_eq!(
                first.is_ok(),
                expected,
                "an accepted peer-online delta must wake ORG recovery before the initial 60-second grace only when primary, enabled and capable"
            );
            assert!(requested.elapsed() < Duration::from_secs(60));
            assert!(
                repeated.is_err(),
                "duplicate, stale and repeated reachability updates must retain the actual ORG request gap"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accepted_relay_online_delta_reprobes_the_real_offered_endpoint() {
        use crate::overlay::orgrelay::{
            bind::CookieKey,
            server::{RelayServer, RelayStats},
        };
        use meshharbor_remote_control::signaling::RelayProbeTargetWire;

        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let endpoint = socket.local_addr().unwrap().to_string();
        let mut relay_peer = super::tests::peer(&WgKeypair::generate(), "100.64.0.3");
        relay_peer.reachable = false;
        let id = relay_peer.node_id;
        let mut network = super::tests::net();
        network.relay_probe_targets = vec![RelayProbeTargetWire {
            relay_node_id: id,
            endpoints: vec![endpoint.clone()],
        }];
        let (events, mut messages, task, _inject) =
            running_delta_runtime(vec![relay_peer.clone()], network, true).await;
        // The socket genuinely exists but has no responder yet. Require the
        // production prober's measured failure before bringing its server up.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let ClientMsg::OverlayRelayProbe {
                    relay_node_id,
                    endpoint: measured,
                    reachable,
                    ..
                } = messages.recv().await.unwrap()
                    && relay_node_id == id
                    && measured == endpoint
                {
                    assert!(
                        !reachable,
                        "silent UDP endpoint must not be reported reachable"
                    );
                    break;
                }
            }
        })
        .await
        .expect("initial real probe must report the silent endpoint unreachable");
        let (server, _handle) = RelayServer::new(
            CookieKey::from_bytes([1; 32]),
            Arc::new(RelayStats::default()),
        );
        let server_task = tokio::spawn(server.serve(socket));
        relay_peer.reachable = true;
        events
            .send(OverlayEvent::NetmapDelta {
                epoch: 10,
                auth_revision: 2,
                upserts: vec![relay_peer],
                removes: vec![],
            })
            .await
            .unwrap();
        let reprobed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let ClientMsg::OverlayRelayProbe {
                    relay_node_id,
                    endpoint: measured,
                    reachable: true,
                    ..
                } = messages.recv().await.unwrap()
                    && relay_node_id == id
                    && measured == endpoint
                {
                    break;
                }
            }
        })
        .await;
        task.abort();
        server_task.abort();
        let _ = task.await;
        let _ = server_task.await;
        assert!(
            reprobed.is_ok(),
            "an accepted relay-online delta must trigger a real probe before the 240-second periodic round"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn runtime_background_burst_reprobe_recovers_expired_demotion_and_reports_burst_metrics() {
        use crate::overlay::orgrelay::{
            bind::CookieKey,
            demotion::{RelayDemotionBook, now_unix_secs},
            prober::BURST_SAMPLES,
            server::{RelayServer, RelayStats},
        };
        use meshharbor_remote_control::signaling::RelayProbeTargetWire;

        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let endpoint = socket.local_addr().unwrap().to_string();
        let (server, _handle) = RelayServer::new(
            CookieKey::from_bytes([5; 32]),
            Arc::new(RelayStats::default()),
        );
        let server_task = tokio::spawn(server.serve(socket));

        let relay_peer = super::tests::peer(&WgKeypair::generate(), "100.64.0.4");
        let id = relay_peer.node_id;

        let dir = std::env::temp_dir().join(format!(
            "mh-runtime-demote-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let demote_path = dir.join("relay-demote-test.json");
        let past_unix = now_unix_secs().saturating_sub(1_200);
        {
            let mut book =
                RelayDemotionBook::load_or_new_at(Some(demote_path.clone()), String::new(), past_unix);
            book.record_loss(id, 150, "sustained_udp_loss", past_unix);
            assert!(!book.due_for_reprobe(now_unix_secs()).is_empty());
        }

        let (tun, _inject, _delivered) = super::tests::MockTun::new();
        let factory: TunFactory = Box::new(move |_, _, _| Ok(tun.clone() as Arc<dyn TunIo>));
        let (outbound, mut messages) = mpsc::channel(128);
        let (events, event_rx) = mpsc::channel(32);
        let runtime = OverlayRuntime::new_relay(WgKeypair::generate(), outbound, factory, 1280)
            .with_org_primary(true)
            .with_relay_demotion_path(demote_path.clone());
        let task = tokio::spawn(runtime.run(event_rx, vec![]));

        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), messages.recv())
                .await
                .unwrap(),
            Some(ClientMsg::OverlayJoin { .. })
        ));

        let mut network = super::tests::net();
        network.auth_revision = 1;
        network.relay_probe_targets = vec![RelayProbeTargetWire {
            relay_node_id: id,
            endpoints: vec![endpoint.clone()],
        }];
        events
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.1".into(),
                network,
                peers: vec![relay_peer],
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();

        let burst_seen = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let ClientMsg::OverlayRelayProbe {
                    relay_node_id,
                    endpoint: measured,
                    reachable: true,
                    burst_loss_permille: Some(burst_loss),
                    burst_samples: Some(samples),
                    demoted_remaining_secs,
                    ..
                } = messages.recv().await.unwrap()
                    && relay_node_id == id
                    && measured == endpoint
                {
                    return (burst_loss, samples, demoted_remaining_secs);
                }
            }
        })
        .await;

        task.abort();
        server_task.abort();
        let _ = task.await;
        let _ = server_task.await;

        let (burst_loss, samples, demoted_remaining_secs) =
            burst_seen.expect("expired demotion must trigger background burst re-probe");
        assert_eq!(burst_loss, 0);
        assert_eq!(samples, BURST_SAMPLES as u16);
        assert_eq!(demoted_remaining_secs, None);

        let reloaded = RelayDemotionBook::load_or_new(Some(demote_path), String::new());
        assert!(
            reloaded.is_empty(),
            "passing background burst re-probe must clear persisted demotion on disk"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn fixture() -> (
        ObjectId,
        HashMap<ObjectId, Installed>,
        HashMap<ObjectId, NetmapPeer>,
        super::super::orgrelay::discovery::Discovery,
        Option<RelayCoordinator>,
        mpsc::Receiver<ClientMsg>,
        Instant,
    ) {
        let key = WgKeypair::generate();
        let id = ObjectId::new();
        let now = Instant::now();
        let peer:NetmapPeer=serde_json::from_value(serde_json::json!({
            "node_id":id.to_hex(),"overlay_ip":"100.64.0.2","wg_public_key":key.public_base64(),
            "reachable":true,"supports_org_relay":true,"supports_derp":true,"supports_derp_floor":true
        })).unwrap();
        let peers = HashMap::from([(id, peer)]);
        let cfg = peer_config_from_netmap(&peers[&id]).unwrap();
        let (tx, rx) = mpsc::channel(8);
        let mux = DerpMux::new([0; 32]).0;
        let mut relay = RelayCoordinator::new(tx, [0; 32], false, vec![], Some(mux));
        relay.set_org_relay(true);
        assert!(relay.build_floor(id, &cfg).is_some());
        let installed = HashMap::from([(
            id,
            Installed {
                is_direct: false,
                relay_kind: Some(RelayKind::Derp),
                ..Installed::base(cfg.public_key, cfg.overlay_ip, DirectTier::Relay, now)
            },
        )]);
        let mut discovery = super::super::orgrelay::discovery::Discovery::default();
        let (metadata_tx, mut metadata_rx) = mpsc::channel(4);
        discovery
            .request(true, true, &peers, &ControlTx::new(metadata_tx), now)
            .await;
        let ClientMsg::OverlayOrgRelayDiscover { request_id, .. } = metadata_rx.try_recv().unwrap()
        else {
            panic!("expected actual queued discovery request")
        };
        assert_eq!(
            discovery.receive_page(
                &peers,
                id,
                request_id,
                vec![OrgRelayCandidateWire {
                    path: meshharbor_remote_control::signaling::RelayPathWire::new(vec![
                        ObjectId::new()
                    ])
                    .unwrap(),
                    requester_at_exit: false,
                    endpoints: vec!["8.8.8.8:47865".into()]
                }],
                30,
                None,
                now
            ),
            1
        );
        (id, installed, peers, discovery, Some(relay), rx, now)
    }

    #[tokio::test]
    async fn org_fallback_runtime_fresh_hint_bootstraps_derp_without_replacing_it() {
        let (id, installed, peers, _discovery, mut relay, mut rx, now) = fixture().await;
        let since = installed[&id].since;
        request_org_fallbacks(true, &installed, &peers, &mut relay, now).await;
        assert!(
            matches!(rx.try_recv(),Ok(ClientMsg::OverlayOrgRelayFallbackRequest{peer_node_id,..})if peer_node_id==id),
            "a fresh metadata hint must reach the real server-mint control channel from DERP"
        );
        assert_eq!(installed[&id].since, since);
        assert_eq!(installed[&id].relay_kind, Some(RelayKind::Derp));
        assert!(relay.as_ref().unwrap().is_floored(&id));
        assert!(
            relay
                .as_mut()
                .unwrap()
                .grant_accept(id, vec![], "unrelated-turn".into())
                .is_none()
        );
    }

    #[tokio::test]
    async fn org_fallback_runtime_requires_enabled_current_identity_capability_and_derp() {
        for gate in 0..8 {
            let (id, mut installed, mut peers, _discovery, mut relay, mut rx, now) =
                fixture().await;
            let mut enabled = true;
            let at = now;
            match gate {
                0 => enabled = false,
                1 => installed.get_mut(&id).unwrap().is_direct = true,
                2 => peers.get_mut(&id).unwrap().supports_org_relay = false,
                3 => peers.get_mut(&id).unwrap().reachable = false,
                4 => {
                    peers.get_mut(&id).unwrap().wg_public_key =
                        WgKeypair::generate().public_base64()
                }
                5 => installed.get_mut(&id).unwrap().relay_kind = Some(RelayKind::Turn),
                6 => peers.get_mut(&id).unwrap().overlay_ip = "100.64.0.99".into(),
                7 => {
                    peers.remove(&id);
                }
                _ => unreachable!(),
            }
            request_org_fallbacks(enabled, &installed, &peers, &mut relay, at).await;
            assert!(rx.try_recv().is_err(), "unsafe request at gate {gate}");
        }
    }
    #[tokio::test]
    async fn org_fallback_runtime_retries_an_aged_unanswered_ordinary_peer_without_turn_reopen() {
        let (id, mut installed, mut peers, _, _, _, _) = fixture().await;
        installed.clear();
        assert!(!peers[&id].backbone_only);
        peers.get_mut(&id).unwrap().relay_strategy =
            Some(meshharbor_remote_control::signaling::RelayStrategyWire::BothAllocate);
        let cfg = peer_config_from_netmap(&peers[&id]).unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let mut coordinator = RelayCoordinator::new(tx, [0; 32], true, vec![], None);
        coordinator.set_org_relay(true);
        let began = Instant::now();
        coordinator.request(id, cfg.clone()).await;
        assert!(matches!(rx.try_recv(), Ok(ClientMsg::OverlayRelayRequest {
            peer_node_id, ..
        }) if peer_node_id == id));
        // A refused request has no Grant; retain the same control channel,
        // current reachable ORG-capable peer, and carrierless runtime state.
        let posted = Instant::now();
        let gap = Duration::from_secs(60);
        let mut relay = Some(coordinator);
        assert!(
            request_org_fallbacks(
                true,
                &installed,
                &peers,
                &mut relay,
                began + gap - Duration::from_millis(1)
            )
            .await
            .is_empty()
        );
        assert!(
            rx.try_recv().is_err(),
            "ordinary establishment keeps its initial grace"
        );
        assert_eq!(
            request_org_fallbacks(true, &installed, &peers, &mut relay, posted + gap).await,
            vec![id],
            "an ordinary ungranted request must not permanently suppress ORG recovery"
        );
        assert!(
            matches!(rx.try_recv(), Ok(ClientMsg::OverlayOrgRelayFallbackRequest {
            peer_node_id, ..
        }) if peer_node_id == id)
        );
        relay.as_mut().unwrap().request(id, cfg).await;
        assert!(
            rx.try_recv().is_err(),
            "ORG recovery must not reopen TURN coordination"
        );
        assert!(
            request_org_fallbacks(
                true,
                &installed,
                &peers,
                &mut relay,
                posted + gap + gap - Duration::from_millis(1)
            )
            .await
            .is_empty()
        );
        assert!(
            rx.try_recv().is_err(),
            "the existing ORG request gap still applies"
        );
    }

    #[tokio::test]
    async fn org_fallback_runtime_asks_for_the_line_of_a_line_peer_with_no_carrier() {
        let (id, mut installed, mut peers, _discovery, mut relay, mut rx, now) = fixture().await;
        installed.remove(&id);
        request_org_fallbacks(true, &installed, &peers, &mut relay, now).await;
        assert!(
            rx.try_recv().is_err(),
            "an ordinary peer with no carrier belongs to the establish ladder"
        );
        peers.get_mut(&id).unwrap().backbone_only = true;
        request_org_fallbacks(true, &installed, &peers, &mut relay, now).await;
        assert!(
            matches!(rx.try_recv(), Ok(ClientMsg::OverlayOrgRelayFallbackRequest { peer_node_id, .. }) if peer_node_id == id),
            "DERP never carries a line peer, so one with no carrier asks for its line"
        );
        request_org_fallbacks(
            true,
            &installed,
            &peers,
            &mut relay,
            now + Duration::from_secs(1),
        )
        .await;
        assert!(
            rx.try_recv().is_err(),
            "the fallback's own gap paces the line request"
        );
    }

    #[tokio::test]
    async fn org_fallback_runtime_quality_cooldown_does_not_block_real_carrier_loss() {
        let (id, installed, peers, mut discovery, mut relay, mut rx, now) = fixture().await;
        let candidate = discovery.candidate_for(&peers, id, now).unwrap();
        let identity = (
            peers[&id].wg_public_key.clone(),
            peers[&id].overlay_ip.clone(),
        );
        discovery.note_failure(&peers, id, &identity, &candidate, now);
        assert!(
            discovery.candidate_for(&peers, id, now).is_none(),
            "normal quality trials must retain their existing failure cooldown"
        );
        request_org_fallbacks(true, &installed, &peers, &mut relay, now).await;
        assert!(
            matches!(rx.try_recv(), Ok(ClientMsg::OverlayOrgRelayFallbackRequest { peer_node_id, .. }) if peer_node_id == id),
            "fresh current metadata must allow the server-authorized fallback query during DERP, independently of quality trial cooldown"
        );
        assert!(relay.as_ref().unwrap().is_floored(&id));
    }

    #[tokio::test]
    async fn org_fallback_runtime_unrelated_delta_cannot_delay_authoritative_query() {
        let (id, installed, peers, mut discovery, mut relay, mut rx, now) = fixture().await;
        discovery.reconcile_delta(&peers, &[]);
        assert!(
            discovery.candidate_for(&peers, id, now).is_none(),
            "discovery authorization hints must remain invalidated on every delta"
        );
        request_org_fallbacks(true, &installed, &peers, &mut relay, now).await;
        assert!(
            matches!(rx.try_recv(), Ok(ClientMsg::OverlayOrgRelayFallbackRequest { peer_node_id, .. }) if peer_node_id == id),
            "current peer and DERP carrier must reach authoritative server authorization after an unrelated D0 delta"
        );
    }

    #[tokio::test]
    async fn org_fallback_runtime_expired_discovery_does_not_reuse_session_or_block_query() {
        let (id, installed, peers, discovery, mut relay, mut rx, now) = fixture().await;
        let at = now + Duration::from_secs(31);
        assert!(discovery.candidate_for(&peers, id, at).is_none());
        request_org_fallbacks(true, &installed, &peers, &mut relay, at).await;
        assert!(
            matches!(rx.try_recv(), Ok(ClientMsg::OverlayOrgRelayFallbackRequest { peer_node_id, .. }) if peer_node_id == id)
        );
        assert!(relay.as_ref().unwrap().is_floored(&id));
    }
}

#[cfg(test)]
mod org_upgrade_tests {
    use super::*;
    fn test_relay_bq() -> RelayBuildQueue {
        let (tx, _rx) = mpsc::channel(4);
        RelayBuildQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx,
        }
    }

    fn test_netmap_peer(nid: ObjectId, overlay_ip: Ipv4Addr, kp: &WgKeypair) -> NetmapPeer {
        NetmapPeer {
            node_id: nid,
            overlay_ip: overlay_ip.to_string(),
            name: "pc".into(),
            wg_public_key: kp.public_base64(),
            supports_derp: true,
            supports_derp_floor: true,
            reachable: true,
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: false,
            supports_relay_single: false,
            supports_forced_derp: false,
            caps: None,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        }
    }

    use crate::overlay::disco::derp_follow as proofwire;
    use base64::Engine;
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Default)]
    struct FollowTap {
        frames: std::sync::Mutex<Vec<Vec<u8>>>,
        held: std::sync::Mutex<Vec<Vec<u8>>>,
        hold_init: AtomicBool,
        hold_proof: AtomicBool,
    }
    impl FollowTap {
        fn forward(&self, bytes: &[u8]) -> bool {
            let mut seen = self.frames.lock().unwrap();
            if seen.len() == 1024 {
                seen.remove(0);
            }
            seen.push(bytes.to_vec());
            drop(seen);
            let body = &bytes[32..];
            let hold =
                body.len() == 148 && body[0] == 1 && self.hold_init.swap(false, Ordering::Relaxed)
                    || proofwire::shaped(body)
                        && body[8] == proofwire::Kind::Proof as u8
                        && self.hold_proof.swap(false, Ordering::Relaxed);
            if hold {
                self.held.lock().unwrap().push(bytes.to_vec());
            }
            !hold
        }
        fn count(&self, kind: proofwire::Kind) -> usize {
            self.frames
                .lock()
                .unwrap()
                .iter()
                .filter(|f| proofwire::shaped(&f[32..]) && f[40] == kind as u8)
                .count()
        }
    }
    struct FollowUdp {
        socket: UdpSocket,
        drop_ack: Arc<AtomicBool>,
    }
    #[async_trait]
    impl crate::transport::relay::RelayConn for FollowUdp {
        async fn send_to(&self, bytes: &[u8], target: SocketAddr) -> std::io::Result<usize> {
            if proofwire::shaped(bytes)
                && bytes[8] == proofwire::Kind::HelloAck as u8
                && self.drop_ack.load(Ordering::Relaxed)
            {
                return Ok(bytes.len()); // fixture drops only capability ACK on the actual carrier
            }
            self.socket.send_to(bytes, target).await
        }
        async fn recv_from(&self, bytes: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            self.socket.recv_from(bytes).await
        }
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            self.socket.local_addr()
        }
    }

    struct CandidateTun;
    #[async_trait]
    impl TunIo for CandidateTun {
        async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
            std::future::pending().await
        }
        async fn write_packet(&self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct End {
        rt: OverlayRuntime,
        wg: WgDevice,
        received: mpsc::Receiver<Vec<u8>>,
        installed: HashMap<ObjectId, Installed>,
        peers: HashMap<ObjectId, NetmapPeer>,
        relay: Option<RelayCoordinator>,
        tun: Arc<dyn TunIo>,
        bq: RelayBuildQueue,
        mux: Arc<DerpMux>,
        events: mpsc::Receiver<crate::transport::derp::MuxEvent>,
        id: ObjectId,
        pk: [u8; 32],
        ip: Ipv4Addr,
        control: mpsc::Receiver<ClientMsg>,
        tap: Arc<FollowTap>,
        drop_org_ack: Arc<AtomicBool>,
    }
    async fn pair() -> (End, End, Vec<tokio::task::JoinHandle<()>>) {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let aip = Ipv4Addr::new(100, 65, 4, 2);
        let bip = Ipv4Addr::new(100, 65, 4, 3);
        let aid = ObjectId::new();
        let bid = ObjectId::new();
        let (am, mut ar) = DerpMux::new(a.public.to_bytes());
        let (bm, mut br) = DerpMux::new(b.public.to_bytes());
        async fn end(
            key: WgKeypair,
            peer: &WgKeypair,
            id: ObjectId,
            ip: Ipv4Addr,
            mux: Arc<DerpMux>,
        ) -> End {
            let (tx, control) = mpsc::channel(16);
            let mock = Arc::new(CandidateTun);
            let tf: TunFactory = {
                let m = mock.clone();
                Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
            };
            let rt = OverlayRuntime::new_relay(key.clone(), tx.clone(), tf, 1280);
            let (mut wg, received) = WgDevice::new(key.secret.clone());
            let peers = HashMap::from([(id, test_netmap_peer(id, ip, peer))]);
            let cfg = peer_config_from_netmap(&peers[&id]).unwrap();
            let mut r =
                RelayCoordinator::new(tx, key.public.to_bytes(), false, vec![], Some(mux.clone()));
            let floor = r.build_floor(id, &cfg).unwrap();
            let tun: Arc<dyn TunIo> = mock;
            let mut installed = HashMap::new();
            let mut bq = test_relay_bq();
            let (et, events) = mpsc::channel(32);
            mux.set_event_sink(et);
            rt.install_ready(&mut wg, &mut installed, &tun, floor, &mut bq)
                .await;
            End {
                rt,
                wg,
                received,
                installed,
                peers,
                relay: Some(r),
                tun,
                bq,
                mux,
                events,
                id,
                pk: peer.public.to_bytes(),
                ip,
                control,
                tap: Arc::new(FollowTap::default()),
                drop_org_ack: Arc::new(AtomicBool::new(false)),
            }
        }
        let ea = end(a.clone(), &b, bid, bip, am.clone()).await;
        let eb = end(b.clone(), &a, aid, aip, bm.clone()).await;
        let ap = a.public.to_bytes();
        let bp = b.public.to_bytes();
        let tap_ab = ea.tap.clone();
        let tap_ba = eb.tap.clone();
        let bridge_ab = tokio::spawn(async move {
            while let Some((_, mut f)) = ar.recv().await {
                f[..32].copy_from_slice(&ap);
                if tap_ab.forward(&f) {
                    bm.deliver(&f);
                }
            }
        });
        let bridge_ba = tokio::spawn(async move {
            while let Some((_, mut f)) = br.recv().await {
                f[..32].copy_from_slice(&bp);
                if tap_ba.forward(&f) {
                    am.deliver(&f);
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !(ea.wg.peer_handshake_done(&ea.pk) == Some(true)
            && eb.wg.peer_handshake_done(&eb.pk) == Some(true))
        {
            assert!(Instant::now() < deadline, "real DERP WG handshake");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (ea, eb, vec![bridge_ab, bridge_ba])
    }
    async fn links(a: &End, b: &End) -> (ReadyLink, ReadyLink) {
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let aa = sa.local_addr().unwrap();
        let ba = sb.local_addr().unwrap();
        let ca: Arc<dyn crate::transport::relay::RelayConn> = Arc::new(FollowUdp {
            socket: sa,
            drop_ack: a.drop_org_ack.clone(),
        });
        let cb: Arc<dyn crate::transport::relay::RelayConn> = Arc::new(FollowUdp {
            socket: sb,
            drop_ack: b.drop_org_ack.clone(),
        });
        let make = |e: &End, c: Arc<dyn crate::transport::relay::RelayConn>, dst| ReadyLink {
            node_id: e.id,
            public_key: e.pk,
            overlay_ip: e.ip,
            carrier: Carrier::relay(c.clone(), dst),
            relay_parts: Some((c, dst)),
            extra_permission_targets: vec![],
            supports_quic: false,
            single_relay: None,
            relay_kind: RelayKind::Org,
            subnets: vec![],
        };
        (make(a, ca, ba), make(b, cb, aa))
    }
    async fn stage(e: &mut End, l: ReadyLink) {
        e.rt.install_ready(&mut e.wg, &mut e.installed, &e.tun, l, &mut e.bq)
            .await;
    }
    fn settle(e: &mut End) -> bool {
        e.rt.sweep_org_upgrades(&mut e.wg, &mut e.installed, &mut e.relay, &e.peers)
    }
    fn packet(src: Ipv4Addr, dst: Ipv4Addr, label: u8) -> Vec<u8> {
        let mut p = vec![0u8; 21];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&21u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20] = label;
        p
    }
    async fn payload(a: &End, b: &mut End, label: u8) {
        let p = packet(b.ip, a.ip, label);
        assert!(a.wg.send_ip_packet(&p).await);
        let got = tokio::time::timeout(Duration::from_secs(2), b.received.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, p, "real WG payload must survive on current sender");
    }
    async fn promoted(a: &mut End, b: &mut End) {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            settle(a);
            settle(b);
            if a.installed[&a.id].relay_kind == Some(RelayKind::Org)
                && b.installed[&b.id].relay_kind == Some(RelayKind::Org)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "both own INIT responses must promote"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    #[tokio::test]
    async fn org_upgrade_failed_candidate_keeps_real_derp_payload_and_cannot_borrow_floor_proof() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, _lb) = links(&a, &b).await;
        stage(&mut a, la).await;
        assert_eq!(
            a.installed[&a.id].relay_kind,
            Some(RelayKind::Derp),
            "unproven candidate cannot replace DERP"
        );
        payload(&a, &mut b, 1).await;
        payload(&b, &mut a, 2).await;
        assert!(
            !settle(&mut a),
            "floor handshake/data are not candidate proof"
        );
        assert_eq!(a.installed[&a.id].relay_kind, Some(RelayKind::Derp));
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn org_upgrade_simultaneous_real_handshakes_and_delayed_floor_frames() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, lb) = links(&a, &b).await;
        stage(&mut a, la).await;
        stage(&mut b, lb).await;
        let deadline = Instant::now() + Duration::from_secs(8);
        while !(a.wg.org_upgrade_ready(&a.pk) && b.wg.org_upgrade_ready(&b.pk)) {
            assert!(
                Instant::now() < deadline,
                "real initiator-role proof on both candidates"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(settle(&mut a));
        assert_eq!(b.installed[&b.id].relay_kind, Some(RelayKind::Derp));
        let before = a.wg.peer_traffic(&a.pk).unwrap();
        // B is genuinely still sending old-session encrypted business over
        // DERP while A's sender has already cut over to ORG.
        payload(&b, &mut a, 3).await;
        assert!(
            a.events.try_recv().is_err(),
            "valid delayed floor data must not emit demote-follow"
        );
        assert_eq!(
            a.wg.peer_traffic(&a.pk).unwrap(),
            before,
            "valid floor data cannot credit ORG counters"
        );
        payload(&a, &mut b, 4).await;
        assert!(settle(&mut b));
        payload(&a, &mut b, 5).await;
        payload(&b, &mut a, 6).await;
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn org_upgrade_one_end_early_recovers_its_own_initiator_proof() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, lb) = links(&a, &b).await;
        stage(&mut a, la).await;
        let mut discarded = [0u8; 2048];
        loop {
            let n = tokio::time::timeout(
                Duration::from_secs(1),
                lb.relay_parts.as_ref().unwrap().0.recv_from(&mut discarded),
            )
            .await
            .unwrap()
            .unwrap()
            .0;
            if n >= 148 && discarded[0] == 1 {
                break;
            }
            assert_eq!(
                &discarded[..n],
                b"\x00",
                "only the real permission bootstrap precedes INIT"
            );
        }
        stage(&mut b, lb).await;
        promoted(&mut a, &mut b).await;
        payload(&a, &mut b, 5).await;
        payload(&b, &mut a, 6).await;
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn org_upgrade_remove_fences_late_real_candidate_completion() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, lb) = links(&a, &b).await;
        stage(&mut a, la).await;
        a.wg.remove_peer(&a.pk).await;
        stage(&mut b, lb).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!settle(&mut a), "removed incumbent cannot be resurrected");
        assert_eq!(a.wg.peer_handshake_done(&a.pk), None);
        for t in tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn org_upgrade_identical_completion_does_not_rearm_and_expiry_keeps_floor() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, _lb) = links(&a, &b).await;
        stage(&mut a, la.clone()).await;
        let since = a.installed[&a.id].org_upgrade.as_ref().unwrap().1;
        stage(&mut a, la).await;
        assert_eq!(a.installed[&a.id].org_upgrade.as_ref().unwrap().1, since);
        a.installed
            .get_mut(&a.id)
            .unwrap()
            .org_upgrade
            .as_mut()
            .unwrap()
            .1 = Instant::now() - DirectTier::Relay.handshake_deadline() - Duration::from_secs(1);
        assert!(!settle(&mut a));
        assert!(a.installed[&a.id].org_upgrade.is_none());
        payload(&a, &mut b, 7).await;
        payload(&b, &mut a, 8).await;
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn org_upgrade_force_pin_replacement_cancels_late_real_handshake() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, lb) = links(&a, &b).await;
        stage(&mut a, la).await;
        let id = a.id;
        let mut r = a.relay.take().unwrap();
        let mut floor = r.force_derp(id, Duration::from_secs(60), None);
        if floor.is_none() {
            // Same stamp-only fallback used by the real ForceDerp arm.
            floor = r.follow_peer_to_derp(id, peer_config_from_netmap(&a.peers[&id]).unwrap());
        }
        a.relay = Some(r);
        stage(&mut a, floor.unwrap()).await;
        stage(&mut b, lb).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!settle(&mut a));
        assert!(a.installed[&id].org_upgrade.is_none());
        assert_eq!(a.installed[&id].relay_kind, Some(RelayKind::Derp));
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn org_upgrade_revoke_cancels_pending_candidate_without_weakening_floor() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, lb) = links(&a, &b).await;
        let session = super::super::orgrelay::member::OrgSession::from_wire(
            77,
            1,
            ObjectId::new(),
            &["8.8.8.8:47865".into()],
            &base64::engine::general_purpose::STANDARD.encode([11u8; 32]),
            10,
            60,
        )
        .unwrap();
        let revoke_scope = meshharbor_remote_control::signaling::RelayRevokeScopeWire {
            relay_node_id: session.relay_node_id,
            generation: session.generation,
            peer_node_id: Some(a.id),
        };
        assert!(a.relay.as_mut().unwrap().org_session_accept(a.id, session));
        stage(&mut a, la).await;
        let id = a
            .relay
            .as_mut()
            .unwrap()
            .org_session_revoke(77, &revoke_scope)
            .unwrap();
        cancel_org_upgrade_candidate(&id, &mut a.wg, &mut a.installed);
        stage(&mut b, lb).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!settle(&mut a));
        assert!(a.installed[&id].org_upgrade.is_none());
        payload(&a, &mut b, 9).await;
        payload(&b, &mut a, 10).await;
        for t in tasks {
            t.abort();
        }
    }
    fn fresh_poll(e: &mut End) -> bool {
        e.rt.sweep_authenticated_derp_follow(&mut e.wg, &mut e.installed, &mut e.relay, &e.peers)
    }
    async fn cap_ready(a: &mut End, b: &mut End) {
        let until = Instant::now() + Duration::from_secs(9);
        while !a.wg.test_follow_capable(&a.pk) || !b.wg.test_follow_capable(&b.pk) {
            fresh_poll(a);
            fresh_poll(b);
            assert!(
                Instant::now() < until,
                "fresh ORG-owner capability exchange"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    async fn as_org(a: &mut End, b: &mut End) {
        let (la, lb) = links(a, b).await;
        stage(a, la).await;
        stage(b, lb).await;
        promoted(a, b).await;
        cap_ready(a, b).await;
    }
    async fn fallback(e: &mut End) {
        let link = e
            .relay
            .as_mut()
            .unwrap()
            .follow_peer_to_derp(e.id, peer_config_from_netmap(&e.peers[&e.id]).unwrap())
            .unwrap();
        stage(e, link).await;
        assert!(
            e.wg.poke_handshake(&e.pk),
            "new actual DERP owner emits a real INIT"
        );
    }
    async fn held(tap: &FollowTap) -> Vec<u8> {
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(p) = tap.held.lock().unwrap().pop() {
                return p;
            }
            assert!(Instant::now() < until, "expected real withheld wire packet");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    #[tokio::test]
    async fn fresh_follow_real_new_derp_init_restores_same_floor_and_recovers_after_org_loss() {
        let (mut a, mut b, tasks) = pair().await;
        as_org(&mut a, &mut b).await;
        payload(&a, &mut b, 20).await;
        payload(&b, &mut a, 21).await;
        fallback(&mut b).await; // destroys B's real ORG UDP socket/owner
        let until = Instant::now() + Duration::from_secs(3);
        while a.installed[&a.id].relay_kind != Some(RelayKind::Derp) {
            fresh_poll(&mut a);
            assert!(
                Instant::now() < until,
                "authenticated owner proof must follow without health timeout"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(a.wg.org_recovery_held(&a.pk));
        assert!(b.wg.org_recovery_held(&b.pk));
        assert!(a.installed[&a.id].org_recovery_needs_query);
        payload(&a, &mut b, 22).await;
        payload(&b, &mut a, 23).await;
        // A second copy of a consumed actual proof cannot change the sender.
        let proof = b
            .tap
            .frames
            .lock()
            .unwrap()
            .iter()
            .find(|f| proofwire::shaped(&f[32..]) && f[40] == proofwire::Kind::Proof as u8)
            .unwrap()
            .clone();
        a.mux.deliver(&proof);
        assert!(!fresh_poll(&mut a));
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn fresh_follow_unseen_old_init_while_peer_org_and_old_data_do_not_demote() {
        let (mut a, mut b, tasks) = pair().await;
        b.tap.hold_init.store(true, Ordering::Relaxed);
        assert!(b.wg.poke_handshake(&b.pk));
        let old = held(&b.tap).await; // a valid, previously unseen floor INIT
        as_org(&mut a, &mut b).await;
        let old_org = a.wg.peer_traffic(&a.pk).unwrap();
        a.mux.deliver(&old);
        let until = Instant::now() + Duration::from_millis(400);
        while Instant::now() < until {
            fresh_poll(&mut a);
            fresh_poll(&mut b);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            a.tap.count(proofwire::Kind::Challenge) > 0,
            "old unseen INIT really passed Tunn and initiated a fresh challenge"
        );
        assert_eq!(
            b.tap.count(proofwire::Kind::Proof),
            0,
            "retained floor cannot attest while ORG owner is active"
        );
        assert_eq!(a.installed[&a.id].relay_kind, Some(RelayKind::Org));
        assert_eq!(
            a.wg.peer_traffic(&a.pk).unwrap(),
            old_org,
            "old floor does not credit ORG"
        );
        // Replay the same authentic INIT, and delayed genuine old ciphertext.
        a.mux.deliver(&old);
        if let Some(data) = b
            .tap
            .frames
            .lock()
            .unwrap()
            .iter()
            .find(|f| f.len() > 36 && f[32..36] == [4, 0, 0, 0])
            .cloned()
        {
            a.mux.deliver(&data);
        }
        fresh_poll(&mut a);
        assert_eq!(a.installed[&a.id].relay_kind, Some(RelayKind::Org));
        payload(&a, &mut b, 24).await;
        payload(&b, &mut a, 25).await;
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn fresh_follow_missing_hello_ack_never_sends_derp_challenge_and_later_recovers_capability()
     {
        let (mut a, mut b, tasks) = pair().await;
        b.drop_org_ack.store(true, Ordering::Relaxed);
        let (la, lb) = links(&a, &b).await;
        stage(&mut a, la).await;
        stage(&mut b, lb).await;
        promoted(&mut a, &mut b).await;
        let until = Instant::now() + Duration::from_millis(3_300);
        while Instant::now() < until {
            fresh_poll(&mut a);
            fresh_poll(&mut b);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!a.wg.test_follow_capable(&a.pk));
        assert_eq!(
            a.tap.count(proofwire::Kind::Challenge),
            0,
            "no new frame goes to DERP before explicit capability ACK"
        );
        payload(&a, &mut b, 26).await;
        payload(&b, &mut a, 27).await;
        b.drop_org_ack.store(false, Ordering::Relaxed);
        cap_ready(&mut a, &mut b).await;
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn fresh_follow_late_valid_proof_cannot_revive_after_revoke_pin_remove_rekey_or_reip() {
        for case in 0..5 {
            let (mut a, mut b, tasks) = pair().await;
            as_org(&mut a, &mut b).await;
            b.tap.hold_proof.store(true, Ordering::Relaxed);
            fallback(&mut b).await;
            let until = Instant::now() + Duration::from_secs(2);
            while b.tap.held.lock().unwrap().is_empty() {
                fresh_poll(&mut a);
                assert!(Instant::now() < until);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let proof = held(&b.tap).await;
            let previous_key = a.pk;
            match case {
                0 => {
                    let session = super::super::orgrelay::member::OrgSession::from_wire(
                        77,
                        1,
                        ObjectId::new(),
                        &["8.8.8.8:47865".into()],
                        &base64::engine::general_purpose::STANDARD.encode([17u8; 32]),
                        10,
                        60,
                    )
                    .unwrap();
                    let revoke_scope = meshharbor_remote_control::signaling::RelayRevokeScopeWire {
                        relay_node_id: session.relay_node_id,
                        generation: session.generation,
                        peer_node_id: Some(a.id),
                    };
                    a.relay.as_mut().unwrap().org_session_accept(a.id, session);
                    let peer = a
                        .relay
                        .as_mut()
                        .unwrap()
                        .org_session_revoke(77, &revoke_scope)
                        .unwrap();
                    cancel_org_upgrade_candidate(&peer, &mut a.wg, &mut a.installed);
                }
                1 => {
                    let r = a.relay.as_mut().unwrap();
                    let floor = r
                        .force_derp(a.id, Duration::from_secs(60), None)
                        .or_else(|| {
                            r.follow_peer_to_derp(
                                a.id,
                                peer_config_from_netmap(&a.peers[&a.id]).unwrap(),
                            )
                        })
                        .unwrap();
                    assert!(r.org_relay_pinned(&a.id));
                    stage(&mut a, floor).await;
                }
                2 => {
                    a.wg.remove_peer(&a.pk).await;
                    a.installed.remove(&a.id);
                    a.peers.remove(&a.id);
                }
                _ => {
                    a.wg.remove_peer(&a.pk).await;
                    a.installed.remove(&a.id);
                    let mut peer = a.peers[&a.id].clone();
                    if case == 3 {
                        let replacement = WgKeypair::generate();
                        peer.wg_public_key = replacement.public_base64();
                        a.pk = replacement.public.to_bytes();
                    } else {
                        a.ip = Ipv4Addr::new(100, 65, 4, 99);
                        peer.overlay_ip = a.ip.to_string();
                    }
                    a.peers.insert(a.id, peer);
                    let floor = a
                        .relay
                        .as_mut()
                        .unwrap()
                        .follow_peer_to_derp(
                            a.id,
                            peer_config_from_netmap(&a.peers[&a.id]).unwrap(),
                        )
                        .unwrap();
                    stage(&mut a, floor).await;
                }
            }
            a.mux.deliver(&proof);
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                !fresh_poll(&mut a),
                "old nonce/owner must not mutate replacement state"
            );
            if case == 0 {
                assert_eq!(a.installed[&a.id].relay_kind, Some(RelayKind::Org));
            }
            if case == 1 {
                assert_eq!(a.installed[&a.id].relay_kind, Some(RelayKind::Derp));
            }
            if case == 2 {
                assert_eq!(a.wg.peer_count(), 0);
            }
            if case >= 3 {
                assert_eq!(a.wg.peer_count(), 1);
                assert_eq!(a.installed[&a.id].pubkey, a.pk);
                assert_eq!(a.installed[&a.id].overlay_ip, a.ip);
                assert_eq!(a.installed[&a.id].relay_kind, Some(RelayKind::Derp));
                if case == 3 {
                    assert_eq!(a.wg.peer_handshake_done(&previous_key), None);
                }
                if case == 4 {
                    assert!(
                        !a.wg.org_recovery_held(&a.pk),
                        "different IP never inherits another identity's hold"
                    );
                }
            }
            for t in tasks {
                t.abort();
            }
        }
    }
    #[tokio::test]
    async fn fresh_follow_hold_rejects_late_session_and_expiry_requires_successful_fresh_request() {
        let (mut a, mut b, tasks) = pair().await;
        as_org(&mut a, &mut b).await;
        let (old_done, mut q, old_conn) = super::tests::pending_org_test_bind(
            a.relay.as_mut().unwrap(),
            a.id,
            &a.peers[&a.id],
            88,
            1,
        )
        .await;
        let (at, _ar) = mpsc::channel(4);
        let mut alloc = RelayAllocQueue {
            in_flight: HashMap::new(),
            epoch: 0,
            tx: at,
        };
        let alloc_epoch = alloc.stamp(a.id);
        let mut old_bq = test_relay_bq();
        let build_epoch = old_bq.stamp(a.id);
        assert!(old_conn.is_alive());
        fallback(&mut b).await;
        let until = Instant::now() + Duration::from_secs(3);
        while !fresh_poll(&mut a) {
            assert!(Instant::now() < until);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            q.in_flight.contains_key(&a.id),
            "simulate fallback tick running before its first recovery scout"
        );
        let now = Instant::now();
        a.relay.as_mut().unwrap().set_org_relay(true);
        for p in a.peers.values_mut() {
            p.supports_org_relay = true;
        }
        assert!(
            request_org_fallbacks(true, &a.installed, &a.peers, &mut a.relay, now)
                .await
                .is_empty()
        );
        let secret = base64::engine::general_purpose::STANDARD.encode([13u8; 32]);
        let session = || {
            super::super::orgrelay::member::OrgSession::from_wire(
                99,
                1,
                ObjectId::new(),
                &["8.8.8.8:47865".into()],
                &secret,
                10,
                60,
            )
            .unwrap()
        };
        assert!(!accept_org_bind_session(
            a.id,
            session(),
            a.relay.as_mut().unwrap(),
            &mut q,
            &mut alloc,
            &a.peers,
            &a.installed,
            false
        ));
        // Isolate expiry-boundary testing from packet authentication: only the
        // monotonic hold clock is advanced, no WG/proof counter is fabricated.
        a.wg.test_expire_recovery_hold(&a.pk);
        a.installed.get_mut(&a.id).unwrap().org_recovery_until =
            Some(Instant::now() - Duration::from_millis(1));
        assert!(
            !accept_org_bind_session(
                a.id,
                session(),
                a.relay.as_mut().unwrap(),
                &mut q,
                &mut alloc,
                &a.peers,
                &a.installed,
                false
            ),
            "expiry alone cannot revive a lease"
        );
        for p in a.peers.values_mut() {
            p.supports_org_relay = true;
        }
        let sent = request_reconciled_org_fallbacks(
            true,
            &mut a.wg,
            &mut a.installed,
            &a.peers,
            &mut a.relay,
            &mut q,
            &mut alloc,
            &mut old_bq,
            Instant::now(),
        )
        .await;
        assert!(!q.in_flight.contains_key(&a.id));
        assert!(!alloc.take_if_current(&a.id, alloc_epoch));
        assert!(!old_bq.take_if_current(&a.id, build_epoch));
        assert!(
            old_conn.is_alive(),
            "off-loop completion closes at its rejected commit, not queue invalidation"
        );
        assert_eq!(sent, vec![a.id]);
        assert!(matches!(
            a.control.try_recv().unwrap(),
            ClientMsg::OverlayOrgRelayFallbackRequest { .. }
        ));
        assert!(
            a.wg.org_recovery_until(&a.pk).is_none(),
            "successful fresh query consumes the expired marker"
        );
        assert!(
            accept_org_bind_session(
                a.id,
                session(),
                a.relay.as_mut().unwrap(),
                &mut q,
                &mut alloc,
                &a.peers,
                &a.installed,
                false
            ),
            "fresh request permits a new bind, not an old pending completion"
        );
        assert!(
            commit_current_org_bind(
                old_done,
                &mut q,
                &a.peers,
                &a.installed,
                a.relay.as_mut().unwrap(),
                false
            )
            .is_none(),
            "pre-fence completion cannot overwrite fresh admission after expiry"
        );
        assert!(
            !old_conn.is_alive(),
            "rejected late completion releases its actual UDP conn"
        );
        reconcile_org_recovery(
            &mut a.wg,
            &mut a.installed,
            &mut a.relay,
            &mut q,
            &mut alloc,
            &mut old_bq,
        );
        assert!(
            !a.installed[&a.id].org_recovery_needs_query,
            "expired marker cannot reappear after successful fresh request"
        );
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn fresh_follow_proof_attestation_blocks_an_already_wg_ready_org_candidate() {
        let (mut a, mut b, tasks) = pair().await;
        let (la, lb) = links(&a, &b).await;
        let retained_org = lb.clone();
        stage(&mut a, la).await;
        stage(&mut b, lb).await;
        promoted(&mut a, &mut b).await;
        cap_ready(&mut a, &mut b).await;
        fallback(&mut b).await;
        stage(&mut b, retained_org).await;
        let until = Instant::now() + Duration::from_secs(3);
        while !b.wg.org_upgrade_ready(&b.pk) {
            assert!(
                Instant::now() < until,
                "candidate must possess genuine WG proof before fence"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(b.installed[&b.id].relay_kind, Some(RelayKind::Derp));
        while !b.wg.org_recovery_held(&b.pk) {
            fresh_poll(&mut a);
            assert!(Instant::now() < until);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !settle(&mut b),
            "proof attestation and promotion serialize through the same sender owner"
        );
        assert_eq!(b.installed[&b.id].relay_kind, Some(RelayKind::Derp));
        assert!(b.installed[&b.id].org_upgrade.is_none());
        while a.installed[&a.id].relay_kind != Some(RelayKind::Derp) {
            fresh_poll(&mut a);
            assert!(Instant::now() < until);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        payload(&a, &mut b, 28).await;
        payload(&b, &mut a, 29).await;
        for t in tasks {
            t.abort();
        }
    }
    #[tokio::test]
    async fn fresh_follow_closed_or_full_control_queue_cannot_clear_admission_fence() {
        for full in [false, true] {
            let (mut a, mut b, tasks) = pair().await;
            as_org(&mut a, &mut b).await;
            fallback(&mut b).await;
            let until = Instant::now() + Duration::from_secs(3);
            while !fresh_poll(&mut a) {
                assert!(Instant::now() < until);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            a.wg.test_expire_recovery_hold(&a.pk);
            a.installed.get_mut(&a.id).unwrap().org_recovery_until =
                Some(Instant::now() - Duration::from_millis(1));
            a.relay.as_mut().unwrap().set_org_relay(true);
            for p in a.peers.values_mut() {
                p.supports_org_relay = true;
            }
            if full {
                for i in 0..16 {
                    a.rt.outbound
                        .send(ClientMsg::OverlayOrgRelayFallbackRequest {
                            peer_node_id: ObjectId::new(),
                            request_id: i,
                        })
                        .await
                        .unwrap();
                }
            } else {
                a.control.close();
            }
            let sent =
                request_org_fallbacks(true, &a.installed, &a.peers, &mut a.relay, Instant::now())
                    .await;
            assert!(sent.is_empty(), "only a true successful enqueue qualifies");
            finish_org_recovery_queries(sent, &a.wg, &mut a.installed);
            assert!(a.installed[&a.id].org_recovery_needs_query);
            for t in tasks {
                t.abort();
            }
        }
    }

    #[tokio::test]
    async fn full_netmap_stun_urls_change_reconciles_srflx_discovery_and_stops_removed_stun() {
        async fn stun_reflector(
            mapped_ip: [u8; 4],
            mapped_port: u16,
        ) -> (
            SocketAddr,
            Arc<std::sync::atomic::AtomicUsize>,
            tokio::task::JoinHandle<()>,
        ) {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
            let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let hits_bg = hits.clone();
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                    if n < 20 {
                        continue;
                    }
                    hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut txn = [0u8; 12];
                    txn.copy_from_slice(&buf[8..20]);
                    // Build minimal XOR-MAPPED-ADDRESS (0x0020) STUN Binding Success.
                    let cookie = [0x21u8, 0x12, 0xA4, 0x42];
                    let xport = mapped_port ^ 0x2112;
                    let mut resp = Vec::with_capacity(32);
                    resp.extend_from_slice(&[0x01, 0x01, 0x00, 0x0C]);
                    resp.extend_from_slice(&cookie);
                    resp.extend_from_slice(&txn);
                    resp.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
                    resp.extend_from_slice(&xport.to_be_bytes());
                    for i in 0..4 {
                        resp.push(mapped_ip[i] ^ cookie[i]);
                    }
                    let _ = sock.send_to(&resp, from).await;
                }
            });
            (addr, hits, task)
        }

        let (hk_stun, hk_hits, hk_task) = stun_reflector([202, 181, 7, 10], 51001).await;
        let (cn_stun, cn_hits, cn_task) = stun_reflector([139, 199, 1, 10], 51002).await;

        struct IdleTun;
        #[async_trait::async_trait]
        impl TunIo for IdleTun {
            async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
                std::future::pending().await
            }
            async fn write_packet(&self, _: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
        }

        let kp = WgKeypair::generate();
        let (out_tx, mut out_rx) = mpsc::channel(32);
        let tun: Arc<dyn TunIo> = Arc::new(IdleTun);
        let tf: TunFactory = {
            let t = tun.clone();
            Box::new(move |_, _, _| Ok(t.clone()))
        };
        let (evt_tx, evt_rx) = mpsc::channel(16);
        let plane = crate::overlay::carrier_plane::CarrierPlane::new();
        *plane.lan_only.lock().unwrap() = Some(Vec::new());
        *plane.mirrored_guest.lock().unwrap() = Some(true);
        let view_tx = tokio::sync::watch::channel(crate::localapi::OverlayView::default()).0;
        let rt = OverlayRuntime::new_relay(kp, out_tx, tf, 1280)
            .with_carrier_plane(Some(plane))
            .with_peer_view(view_tx.clone());
        let rt_task = tokio::spawn(rt.run(evt_rx, Vec::new()));

        let mk_net = |rev: u64, stun_urls: Vec<String>| OverlayNetworkInfo {
            cidr: "100.64.0.0/10".into(),
            cidrs: vec!["100.64.0.0/10".into()],
            mtu: 1280,
            magic_domain: None,
            nameservers: vec![],
            self_name: None,
            self_node_id: Some(ObjectId::new()),
            self_name_revision: None,
            stun_urls,
            strict_stun: false,
            central_relay_denied: false,
            relay_probe_targets: vec![],
            backbone_probe_targets: vec![],
            org_relay_fallback_v1: true,
            org_relay_loss_v1: true,
            path_quality_v1: false,
            auth_revision: rev,
            network_id: None,
            offline_cap_keys: Vec::new(),
            offline_caps_not_before_ms: None,
            offline_max_age_s: None,
            self_receive_only: false,
        };

        // 1. Initial unrestricted netmap with HK STUN.
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.10".into(),
                network: mk_net(1, vec![format!("stun:{hk_stun}")]),
                peers: vec![],
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_hk_srflx = false;
        while Instant::now() < deadline {
            if let Ok(msg) = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await
                && let Some(ClientMsg::OverlaySrflx { candidates, .. }) = msg
                && candidates.iter().any(|c| c == "202.181.7.10:51001")
            {
                saw_hk_srflx = true;
                break;
            }
        }
        assert!(
            saw_hk_srflx,
            "initial netmap must gather srflx from HK STUN"
        );
        let hk_before = hk_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert!(hk_before >= 1);
        assert_eq!(cn_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2. Full-netmap replacement changes stun_urls to Mainland CN STUN only.
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.10".into(),
                network: mk_net(2, vec![format!("stun:{cn_stun}")]),
                peers: vec![],
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_cn_srflx = false;
        while Instant::now() < deadline {
            if let Ok(msg) = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await
                && let Some(ClientMsg::OverlaySrflx { candidates, .. }) = msg
                && candidates.iter().any(|c| c == "139.199.1.10:51002")
            {
                saw_cn_srflx = true;
                break;
            }
        }
        assert!(
            saw_cn_srflx,
            "full-netmap replacement must re-gather srflx against new Mainland STUN"
        );
        assert!(cn_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        assert_eq!(
            hk_hits.load(std::sync::atomic::Ordering::SeqCst),
            hk_before,
            "removed HK STUN must receive zero additional queries after replacement"
        );

        // 3. Full-netmap replacement empties stun_urls -> clears srflx and stops discovery.
        let cn_before_clear = cn_hits.load(std::sync::atomic::Ordering::SeqCst);
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.10".into(),
                network: mk_net(3, vec![]),
                peers: vec![],
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_cleared = false;
        while Instant::now() < deadline {
            if let Ok(msg) = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await
                && let Some(ClientMsg::OverlaySrflx { candidates, .. }) = msg
                && candidates.is_empty()
            {
                saw_cleared = true;
                break;
            }
        }
        assert!(
            saw_cleared,
            "emptied stun_urls must advertise cleared OverlaySrflx"
        );
        assert_eq!(
            cn_hits.load(std::sync::atomic::Ordering::SeqCst),
            cn_before_clear,
            "emptied stun_urls must stop querying removed CN STUN"
        );

        drop(evt_tx);
        let _ = rt_task.await;
        hk_task.abort();
        cn_task.abort();
    }

    #[tokio::test]
    async fn join_refused_retryable_resends_join_both_pre_and_post_netmap_while_terminal_does_not()
    {
        struct ResetTestDelay;
        impl Drop for ResetTestDelay {
            fn drop(&mut self) {
                TEST_JOIN_RETRY_BASE_MS.store(0, std::sync::atomic::Ordering::Relaxed);
                TEST_OFFLINE_CONTINUITY_MAX_MS.store(0, std::sync::atomic::Ordering::Relaxed);
            }
        }
        TEST_JOIN_RETRY_BASE_MS.store(25, std::sync::atomic::Ordering::Relaxed);
        let _reset = ResetTestDelay;

        struct IdleTun;
        #[async_trait::async_trait]
        impl TunIo for IdleTun {
            async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
                std::future::pending().await
            }
            async fn write_packet(&self, _: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
        }

        let kp = WgKeypair::generate();
        let (out_tx, mut out_rx) = mpsc::channel(32);
        let tun: Arc<dyn TunIo> = Arc::new(IdleTun);
        let tf: TunFactory = {
            let t = tun.clone();
            Box::new(move |_, _, _| Ok(t.clone()))
        };
        let (evt_tx, evt_rx) = mpsc::channel(16);
        let plane = crate::overlay::carrier_plane::CarrierPlane::new();
        *plane.lan_only.lock().unwrap() = Some(Vec::new());
        *plane.mirrored_guest.lock().unwrap() = Some(true);
        let view_tx = tokio::sync::watch::channel(crate::localapi::OverlayView::default()).0;
        let rt = OverlayRuntime::new_relay(kp, out_tx, tf, 1280)
            .with_carrier_plane(Some(plane))
            .with_peer_view(view_tx.clone());
        let rt_task = tokio::spawn(rt.run(evt_rx, Vec::new()));

        async fn recv_join(rx: &mut mpsc::Receiver<ClientMsg>, wait_ms: u64) -> bool {
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            while Instant::now() < deadline {
                if let Ok(Some(msg)) =
                    tokio::time::timeout(Duration::from_millis(20), rx.recv()).await
                    && matches!(msg, ClientMsg::OverlayJoin { .. })
                {
                    return true;
                }
            }
            false
        }

        // 0. Startup sends initial OverlayJoin.
        assert!(recv_join(&mut out_rx, 500).await, "expected initial join");

        // 1. Pre-netmap terminal refusal (`retryable: false`) must NOT retry.
        evt_tx
            .send(OverlayEvent::JoinRefused { retryable: false })
            .await
            .unwrap();
        assert!(
            !recv_join(&mut out_rx, 120).await,
            "terminal pre-netmap refusal must never retry join"
        );

        // 2. Pre-netmap retryable refusal (`retryable: true`) MUST re-send OverlayJoin.
        evt_tx
            .send(OverlayEvent::JoinRefused { retryable: true })
            .await
            .unwrap();
        assert!(
            recv_join(&mut out_rx, 500).await,
            "retryable pre-netmap refusal must re-send OverlayJoin"
        );

        // 3. Deliver authoritative Netmap (with 1 peer) to enter steady-state post-netmap loop.
        let peer_id = ObjectId::new();
        let peer = NetmapPeer {
            node_id: peer_id,
            overlay_ip: "100.64.0.20".to_string(),
            name: "peer-twenty".to_string(),
            wg_public_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".to_string(),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            caps: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: true,
            supports_forced_derp: false,
            supports_derp_floor: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            backbone_only: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };
        let mk_net = |rev: u64| OverlayNetworkInfo {
            cidr: "100.64.0.0/10".into(),
            cidrs: vec!["100.64.0.0/10".into()],
            mtu: 1280,
            magic_domain: None,
            nameservers: vec![],
            self_name: None,
            self_node_id: Some(ObjectId::new()),
            self_name_revision: None,
            stun_urls: vec![],
            strict_stun: false,
            central_relay_denied: false,
            relay_probe_targets: vec![],
            backbone_probe_targets: vec![],
            org_relay_fallback_v1: true,
            org_relay_loss_v1: true,
            path_quality_v1: false,
            auth_revision: rev,
            network_id: None,
            offline_cap_keys: Vec::new(),
            offline_caps_not_before_ms: None,
            offline_max_age_s: None,
            self_receive_only: false,
        };
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.10".into(),
                network: mk_net(2),
                peers: vec![peer.clone()],
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(view_tx.borrow().peers.len(), 1);
        while out_rx.try_recv().is_ok() {}

        // 4. Post-netmap terminal refusal (`retryable: false`) must NOT retry.
        evt_tx
            .send(OverlayEvent::JoinRefused { retryable: false })
            .await
            .unwrap();
        assert!(
            !recv_join(&mut out_rx, 120).await,
            "terminal post-netmap refusal must never retry join"
        );

        // 5. Post-netmap retryable refusal (`retryable: true`) MUST re-send OverlayJoin.
        evt_tx
            .send(OverlayEvent::JoinRefused { retryable: true })
            .await
            .unwrap();
        assert!(
            recv_join(&mut out_rx, 500).await,
            "retryable post-netmap refusal must re-send OverlayJoin on open WS"
        );

        // 6. Restore authoritative Netmap, then verify repeated `JoinRefused` bursts
        // do NOT postpone the fixed-deadline offline continuity lease eviction.
        TEST_OFFLINE_CONTINUITY_MAX_MS.store(120, std::sync::atomic::Ordering::Relaxed);
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.10".into(),
                network: mk_net(3),
                peers: vec![peer],
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(view_tx.borrow().peers.len(), 1);
        while out_rx.try_recv().is_ok() {}

        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(240) {
            evt_tx
                .send(OverlayEvent::JoinRefused { retryable: true })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            while out_rx.try_recv().is_ok() {}
            if view_tx.borrow().peers.is_empty() {
                break;
            }
        }
        assert!(
            view_tx.borrow().peers.is_empty(),
            "repeated JoinRefused bursts must not postpone offline continuity expiry"
        );

        // 7. While detached, an overtaken stale full Netmap (`auth_revision: 1 < 3`)
        // is ignored without rollback AND schedules a fresh retry `OverlayJoin`.
        evt_tx.send(OverlayEvent::ControlDetached).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        while out_rx.try_recv().is_ok() {}
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.10".into(),
                network: mk_net(1),
                peers: vec![],
                org_relay_discovery: true,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        assert!(
            recv_join(&mut out_rx, 500).await,
            "stale full netmap while detached must schedule retry OverlayJoin"
        );

        drop(evt_tx);
        let _ = rt_task.await;
    }

    async fn make_bound_org_session(
        coord: &mut RelayCoordinator,
        peer_id: ObjectId,
        peer_cfg: PeerConfig,
        vni: u32,
    ) -> (
        tokio::task::JoinHandle<()>,
        Arc<crate::overlay::orgrelay::client::OrgRelayConn>,
        ReadyLink,
    ) {
        use crate::overlay::orgrelay::bind::{BindSecret, CookieKey};
        use crate::overlay::orgrelay::client::{OrgRelayConn, bind_any};
        use crate::overlay::orgrelay::server::{RelayServer, RelayStats};
        use crate::overlay::orgrelay::session::{Member, Session};

        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let (server, handle) = RelayServer::new(
            CookieKey::from_bytes([9; 32]),
            Arc::new(RelayStats::default()),
        );
        let serve = tokio::spawn(server.serve(relay_sock));
        let now = Instant::now();
        assert!(handle.install(Session {
            vni,
            generation: 1,
            members: [
                Member {
                    wg_public: [0x11; 32],
                    secret: BindSecret::from_bytes([3; 32]),
                },
                Member {
                    wg_public: [0x22; 32],
                    secret: BindSecret::from_bytes([4; 32]),
                },
            ],
            bound: [None, None],
            max_lifetime: now + Duration::from_secs(3600),
            idle_deadline: now + Duration::from_secs(3600),
            bind_deadline: now + Duration::from_secs(30),
        }));
        coord.org_session_accept(
            peer_id,
            crate::overlay::orgrelay::member::OrgSession {
                vni,
                generation: 1,
                relay_node_id: ObjectId::new(),
                endpoints: vec![relay_addr],
                secret: BindSecret::from_bytes([3; 32]),
                bind_budget: Duration::from_secs(30),
                expires_at: now + Duration::from_secs(3600),
                conn: None,
                relay_derp_bridge: false,
            },
        );
        coord.org_request_bind(peer_id, peer_cfg);
        let job = coord.take_org_jobs().pop().expect("org bind job");
        let (sock, bound_to, _) = bind_any(
            &job.endpoints,
            job.vni,
            job.generation,
            &job.secret,
            job.per_endpoint,
        )
        .await
        .expect("bind on loopback org relay");
        let conn = Arc::new(
            OrgRelayConn::new(Arc::new(sock), bound_to, job.vni, "r".into())
                .with_rebind(job.generation, job.secret.clone()),
        );
        let link = coord
            .commit_org_bind(peer_id, job.generation, conn.clone())
            .expect("commit bound org carrier");
        (serve, conn, link)
    }

    /// Field 2026-11-25: when a same-zone (`backbone_only == false`) `RelayKind::Org`
    /// carrier died in `sweep_carrier_health` (without an explicit server revoke),
    /// `forget` preserved the live-TTL `org_sessions` entry with `s.conn.is_some()`,
    /// causing `relay_strategy()` -> `org_request_bind()` to silently no-op and
    /// wedge both dialer and anchor ends in `blocked` for up to 1 hour.
    #[tokio::test(flavor = "multi_thread")]
    async fn sweep_dead_same_zone_org_carrier_drops_session_and_re_requests_both_roles() {
        use crate::overlay::runtime::tests::MockTun;
        use meshharbor_remote_control::signaling::RelayStrategyWire;
        for (label, strategy, paced) in [
            (
                "dialer-unpaced",
                RelayStrategyWire::SingleRelayDialer,
                false,
            ),
            (
                "anchor-unpaced",
                RelayStrategyWire::SingleRelayAnchor,
                false,
            ),
            ("anchor-paced", RelayStrategyWire::SingleRelayAnchor, true),
        ] {
            let kp = WgKeypair::generate();
            let peer_kp = WgKeypair::generate();
            let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(16);
            let (tun_mock, _inj, _del) = MockTun::new();
            let tf: TunFactory = {
                let m = tun_mock.clone();
                Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
            };
            let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
            let mut coord = RelayCoordinator::new(out_tx, kp.public.to_bytes(), true, vec![], None);
            coord.set_org_relay(true);

            let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
            let ip = Ipv4Addr::new(100, 65, 72, 25);
            let pk = peer_kp.public.to_bytes();
            let nid = ObjectId::new();
            let mut np = test_netmap_peer(nid, ip, &peer_kp);
            np.supports_derp = false;
            np.supports_derp_floor = false;
            np.supports_relay_single = true;
            np.supports_org_relay = true;
            np.udp_dialer_ok = Some(false);
            np.relay_strategy = Some(strategy);
            np.backbone_only = false;
            let cfg = peer_config_from_netmap(&np).unwrap();
            let (serve, conn, link) = make_bound_org_session(&mut coord, nid, cfg, 41).await;

            // Install the real ORG carrier in WgDevice + by_node.
            wg.add_peer(pk, ip, link.carrier, true);
            wg.test_latch_handshake_done(&pk);
            let now = Instant::now();
            let stale = now.checked_sub(Duration::from_secs(180)).unwrap();
            let mut by_node = HashMap::new();
            by_node.insert(
                nid,
                Installed {
                    since: stale,
                    last_rx_at: stale,
                    relay_kind: Some(RelayKind::Org),
                    ..Installed::base(pk, ip, DirectTier::Relay, stale)
                },
            );
            // If testing the paced branch, pre-spend ORG_FALLBACK_GAP so
            // `request_org_fallback` returns `false`, proving we STILL drop the
            // dead session and fall through to `coord.request` cleanly.
            if paced {
                assert!(coord.request_org_fallback(nid, now).await);
                let _ = out_rx.try_recv();
                let (serve_p, conn_p, link_p) = make_bound_org_session(
                    &mut coord,
                    nid,
                    peer_config_from_netmap(&np).unwrap(),
                    42,
                )
                .await;
                wg.add_peer(pk, ip, link_p.carrier, true);
                wg.test_latch_handshake_done(&pk);
                let _ = conn_p;
                serve_p.abort();
            }
            while out_rx.try_recv().is_ok() {}

            let mut relay = Some(coord);
            let tun: Arc<dyn TunIo> = tun_mock;
            let mut refresh = HashMap::new();
            let peers = HashMap::from([(nid, np)]);

            assert!(
                rt.sweep_carrier_health(
                    &mut wg,
                    &mut by_node,
                    &mut relay,
                    &tun,
                    &mut refresh,
                    &peers,
                    ForcedPoke::No,
                )
                .await,
                "{label}: dead same-zone ORG carrier must be convicted"
            );
            assert!(!by_node.contains_key(&nid), "{label}: dead peer removed");
            let r = relay.as_ref().unwrap();
            assert!(
                !r.holds_org_session(&nid),
                "{label}: dead org session must be dropped so org_request_bind cannot wedge"
            );
            if !paced {
                assert!(!conn.is_alive(), "{label}: dead org conn must be closed");
                assert!(
                    matches!(
                        out_rx.try_recv(),
                        Ok(ClientMsg::OverlayOrgRelayFallbackRequest { peer_node_id, .. })
                            if peer_node_id == nid
                    ),
                    "{label}: dead same-zone ORG carrier must request fresh org path immediately"
                );
            } else {
                assert!(
                    matches!(
                        out_rx.try_recv(),
                        Ok(ClientMsg::OverlayRelayRequest { peer_node_id, .. })
                            if peer_node_id == nid
                    ),
                    "{label}: when ORG fallback is paced, anchor must fall through to OverlayRelayRequest instead of wedging"
                );
            }
            serve.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn install_peers_repairs_stale_bound_org_session_and_remove_peer_state_drops_org() {
        use crate::overlay::runtime::tests::MockTun;
        use meshharbor_remote_control::signaling::RelayStrategyWire;
        let kp = WgKeypair::generate();
        let peer_kp = WgKeypair::generate();
        let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(16);
        let (tun_mock, _inj, _del) = MockTun::new();
        let tf: TunFactory = {
            let m = tun_mock.clone();
            Box::new(move |_, _, _| Ok(m.clone() as Arc<dyn TunIo>))
        };
        let rt = OverlayRuntime::new_relay(kp.clone(), out_tx.clone(), tf, 1280);
        let mut coord = RelayCoordinator::new(out_tx, kp.public.to_bytes(), true, vec![], None);
        coord.set_org_relay(true);

        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let ip = Ipv4Addr::new(100, 65, 72, 26);
        let pk = peer_kp.public.to_bytes();
        let nid = ObjectId::new();
        let mut np = test_netmap_peer(nid, ip, &peer_kp);
        np.supports_derp = false;
        np.supports_derp_floor = false;
        np.supports_relay_single = true;
        np.supports_org_relay = true;
        np.udp_dialer_ok = Some(false);
        np.relay_strategy = Some(RelayStrategyWire::SingleRelayAnchor);
        np.backbone_only = false;
        let cfg = peer_config_from_netmap(&np).unwrap();

        // 1. Stale bound org session while `by_node` is empty: `install_peers`
        // repairs it and sends `OverlayRelayRequest`.
        let (serve1, conn1, _link1) =
            make_bound_org_session(&mut coord, nid, cfg.clone(), 51).await;
        let mut relay = Some(coord);
        let mut by_node = HashMap::new();
        let tun: Arc<dyn TunIo> = tun_mock;
        let mut probes = HashMap::new();
        let mut bq = test_relay_bq();
        rt.install_peers(
            &mut wg,
            &mut by_node,
            &mut relay,
            &tun,
            std::slice::from_ref(&np),
            None,
            &mut probes,
            &mut bq,
            "test-repair",
        )
        .await;
        assert!(!relay.as_ref().unwrap().holds_org_session(&nid));
        assert!(!conn1.is_alive());
        assert!(matches!(
            out_rx.try_recv(),
            Ok(ClientMsg::OverlayRelayRequest { peer_node_id, .. }) if peer_node_id == nid
        ));
        serve1.abort();

        // 2. `remove_peer_state` on an installed `RelayKind::Org` peer (e.g.
        // resume-from-suspend) drops its bound org session cleanly.
        let r = relay.as_mut().unwrap();
        r.forget(&nid);
        let (serve2, conn2, link2) = make_bound_org_session(r, nid, cfg, 52).await;
        wg.add_peer(pk, ip, link2.carrier, true);
        by_node.insert(
            nid,
            Installed {
                relay_kind: Some(RelayKind::Org),
                ..Installed::base(pk, ip, DirectTier::Relay, Instant::now())
            },
        );
        rt.remove_peer_state(
            nid,
            &mut wg,
            &mut by_node,
            &tun,
            &mut relay,
            &mut bq,
            None,
            &mut probes,
            PeerRoute::Drop,
        )
        .await;
        assert!(!relay.as_ref().unwrap().holds_org_session(&nid));
        assert!(!conn2.is_alive());
        serve2.abort();
    }

    #[tokio::test]
    async fn fr139_cached_netmap_cold_boot_and_live_reattach_reconcile_without_tun_rebuild() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let kp_self = WgKeypair::generate();
        let kp_kept = WgKeypair::generate();
        let kp_revoked = WgKeypair::generate();
        let nid_kept = ObjectId::new();
        let nid_revoked = ObjectId::new();

        // Start with a closed control channel (cold boot while server is unreachable).
        let (closed_out_tx, closed_out_rx) = mpsc::channel(8);
        drop(closed_out_rx);

        let tun_creations = Arc::new(AtomicUsize::new(0));
        let tun_creations_c = Arc::clone(&tun_creations);
        let kept_tun_channels = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept_tun_channels_c = Arc::clone(&kept_tun_channels);
        let tun_factory: TunFactory = Box::new(move |_ip, _mask, _mtu| {
            tun_creations_c.fetch_add(1, Ordering::SeqCst);
            let (tun_mock, inj, del) = crate::overlay::runtime::tests::MockTun::new();
            kept_tun_channels_c.lock().unwrap().push((inj, del));
            Ok(tun_mock as Arc<dyn TunIo>)
        });

        let snapshots = Arc::new(std::sync::Mutex::new(Vec::<NetmapSnapshot>::new()));
        let snapshots_c = Arc::clone(&snapshots);
        let sink: NetmapSnapshotSink = Arc::new(move |snap| {
            snapshots_c.lock().unwrap().push(snap);
        });

        let (view_tx, view_rx) = watch::channel(OverlayView::default());
        let (evt_tx, evt_rx) = mpsc::channel(32);

        let rt = OverlayRuntime::new_relay(kp_self, closed_out_tx, tun_factory, 1280)
            .with_peer_view(view_tx)
            .with_netmap_snapshot_sink(Some(sink));
        let handle = tokio::spawn(rt.run(evt_rx, vec![]));

        let mut net = OverlayNetworkInfo {
            org_relay_fallback_v1: false,
            org_relay_loss_v1: false,
            path_quality_v1: false,
            cidr: "100.64.0.0/10".into(),
            cidrs: vec!["100.64.0.0/10".into()],
            mtu: 1280,
            magic_domain: None,
            nameservers: vec![],
            self_name: Some("offline-node".into()),
            self_node_id: None,
            self_name_revision: None,
            stun_urls: vec![],
            strict_stun: false,
            central_relay_denied: false,
            relay_probe_targets: vec![],
            backbone_probe_targets: vec![],
            auth_revision: 5,
            network_id: None,
            offline_cap_keys: Vec::new(),
            offline_caps_not_before_ms: None,
            offline_max_age_s: None,
            self_receive_only: false,
        };
        let peer_kept = NetmapPeer {
            node_id: nid_kept,
            overlay_ip: "100.64.0.2".into(),
            name: "kept".into(),
            wg_public_key: kp_kept.public_base64(),
            endpoints: vec!["203.0.113.2:55555".into()],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            supports_org_relay: false,
            caps: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: false, // cached offline presence -> sanitized to true!
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            relay_strategy: None,
            prefer_relay_ms: Some(30_000),
            backbone_only: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_derp_floor: false,
            routes: vec![],
            agent_id: None,
            ingress_rules: Some(vec![]),
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };
        let peer_revoked = NetmapPeer {
            node_id: nid_revoked,
            overlay_ip: "100.64.0.3".into(),
            name: "revoked".into(),
            wg_public_key: kp_revoked.public_base64(),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            supports_org_relay: false,
            caps: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: false,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            backbone_only: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_derp_floor: false,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };

        // 1. Cold boot from CachedNetmap brings up TUN + publishes both peers as online
        // without emitting an authoritative snapshot yet.
        evt_tx
            .send(OverlayEvent::CachedNetmap {
                self_ip: "100.64.0.1".into(),
                network: Box::new(net.clone()),
                peers: vec![peer_kept.clone(), peer_revoked.clone()],
                learned_endpoints: std::collections::BTreeMap::new(),
                remaining_ttl: None,
            })
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let ready = {
                    let v = view_rx.borrow();
                    v.self_ip.as_deref() == Some("100.64.0.1") && v.peers.len() == 2
                };
                if ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("cached netmap should bring up TUN and view");
        assert_eq!(tun_creations.load(Ordering::SeqCst), 1);
        assert!(view_rx.borrow().peers.iter().all(|p| p.online));
        assert!(
            snapshots.lock().unwrap().is_empty(),
            "cached cold boot must not emit an authoritative snapshot"
        );

        // 2. Server reconnects: Reattach + live Netmap revoking `peer_revoked`
        // reconciles in place WITHOUT rebuilding TUN and emits an urgent authoritative snapshot.
        let (live_out_tx, mut live_out_rx) = mpsc::channel(16);
        evt_tx
            .send(OverlayEvent::Reattach {
                outbound: live_out_tx,
            })
            .await
            .unwrap();
        let join_msg = tokio::time::timeout(Duration::from_secs(2), live_out_rx.recv())
            .await
            .expect("join after reattach")
            .expect("live outbound open");
        assert!(matches!(join_msg, ClientMsg::OverlayJoin { .. }));

        net.auth_revision = 6;
        let mut live_kept = peer_kept.clone();
        live_kept.reachable = true;
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: "100.64.0.1".into(),
                network: net,
                peers: vec![live_kept],
                org_relay_discovery: false,
                path_trial_v1: false,
            })
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if view_rx.borrow().peers.len() == 1 && !snapshots.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("live netmap should prune revoked peer and emit snapshot");

        // Zero TUN rebuilds across CachedNetmap -> Reattach -> live Netmap!
        assert_eq!(tun_creations.load(Ordering::SeqCst), 1);
        assert_eq!(view_rx.borrow().peers[0].node_id, nid_kept.to_hex());

        {
            let snaps = snapshots.lock().unwrap();
            let last = snaps.last().expect("snapshot recorded");
            assert!(last.authoritative);
            assert!(last.urgent_flush, "revoked peer must trigger urgent_flush");
            assert_eq!(last.auth_revision, 6);
            assert_eq!(last.peers.len(), 1);
            assert_eq!(last.peers[0].ingress_rules, Some(vec![]));
        }

        drop(evt_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "overlay-netstack")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sole_local_gateway_consumes_own_vip_tcp_and_udp_and_ignores_stale_service_map() {
        use meshharbor_remote_control::signaling::{NetmapServiceEndpoint, ServiceTargetWire};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        let self_ip = Ipv4Addr::new(100, 64, 0, 1);
        let vip_tcp = Ipv4Addr::new(100, 64, 250, 50);
        let vip_udp = Ipv4Addr::new(100, 64, 250, 51);
        let kp_self = WgKeypair::generate();
        let nid_self = ObjectId::new();

        let tcp_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_backend_port = tcp_backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_backend.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_backend_port = udp_backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_backend.recv_from(&mut buf).await {
                let mut reply = b"udp-echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp_backend.send_to(&reply, peer).await;
            }
        });

        let local_ns = super::super::netstack::Netstack::start(self_ip, 10, 1280);
        let local_tun = local_ns.tun.clone() as Arc<dyn TunIo>;
        let tun_factory: TunFactory = Box::new(move |_ip, _mask, _mtu| Ok(local_tun.clone()));

        let proxy_sink: ServiceProxySink = Arc::new(|mut tcp_rx, mut udp_rx, raw_out_tx, _rules_rx| {
            let udp_mux = super::super::split_tun::ServiceUdpMux::new(
                raw_out_tx,
                32,
                Duration::from_secs(30),
            );
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        Some(mut accept) = tcp_rx.recv() => {
                            tokio::spawn(async move {
                                let addr = match accept.target {
                                    ServiceTargetWire::Loopback { port, .. } => {
                                        std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port))
                                    }
                                    _ => return,
                                };
                                if let Ok(mut backend) = tokio::net::TcpStream::connect(addr).await {
                                    let _ = tokio::io::copy_bidirectional(&mut accept.stream, &mut backend).await;
                                }
                            });
                        }
                        Some(pkt) = udp_rx.recv() => {
                            udp_mux.dispatch(pkt).await;
                        }
                        else => break,
                    }
                }
            })
        });

        let (out_tx, _out_rx) = mpsc::channel(16);
        let (view_tx, view_rx) = watch::channel(OverlayView::default());
        let (evt_tx, evt_rx) = mpsc::channel(32);

        let rt = OverlayRuntime::new_relay(kp_self.clone(), out_tx, tun_factory, 1280)
            .with_peer_view(view_tx)
            .with_service_proxy_sink(Some(proxy_sink));
        let handle = tokio::spawn(rt.run(evt_rx, vec![]));

        let net = OverlayNetworkInfo {
            org_relay_fallback_v1: false,
            org_relay_loss_v1: false,
            path_quality_v1: false,
            cidr: "100.64.0.0/10".into(),
            cidrs: vec!["100.64.0.0/10".into()],
            mtu: 1280,
            magic_domain: None,
            nameservers: vec![],
            self_name: Some("sole-gw".into()),
            self_node_id: Some(nid_self),
            self_name_revision: None,
            stun_urls: vec![],
            strict_stun: false,
            central_relay_denied: false,
            relay_probe_targets: vec![],
            backbone_probe_targets: vec![],
            auth_revision: 1,
            network_id: None,
            offline_cap_keys: Vec::new(),
            offline_caps_not_before_ms: None,
            offline_max_age_s: None,
            self_receive_only: false,
        };
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: self_ip.to_string(),
                network: net,
                peers: vec![],
                org_relay_discovery: false,
                path_trial_v1: false,
            })
            .await
            .unwrap();

        let svc_tcp = NetmapService {
            service_id: ObjectId::new(),
            name: "local-web".into(),
            vip_v4: vip_tcp.to_string(),
            listen_port: 443,
            proto: ServiceProto::Tcp,
            endpoints: vec![NetmapServiceEndpoint {
                gateway_node_id: nid_self,
                gateway_wg_public_key: kp_self.public_base64(),
                gateway_overlay_ip: self_ip.to_string(),
                target: Some(ServiceTargetWire::Loopback {
                    port: tcp_backend_port,
                    bind_ip: None,
                }),
                enabled: true,
            }],
            allowed_source_ips: vec![self_ip.to_string()],
            revision: 1,
        };
        let svc_udp = NetmapService {
            service_id: ObjectId::new(),
            name: "local-dns".into(),
            vip_v4: vip_udp.to_string(),
            listen_port: 5353,
            proto: ServiceProto::Udp,
            endpoints: vec![NetmapServiceEndpoint {
                gateway_node_id: nid_self,
                gateway_wg_public_key: kp_self.public_base64(),
                gateway_overlay_ip: self_ip.to_string(),
                target: Some(ServiceTargetWire::Loopback {
                    port: udp_backend_port,
                    bind_ip: None,
                }),
                enabled: true,
            }],
            allowed_source_ips: vec![self_ip.to_string()],
            revision: 1,
        };

        evt_tx
            .send(OverlayEvent::ServiceMap {
                revision: 11,
                services: vec![svc_tcp, svc_udp],
            })
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if view_rx.borrow().services.len() == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("sole local gateway must publish both services");

        // Delayed lower revision 10 must be ignored when revision 11 is already applied.
        evt_tx
            .send(OverlayEvent::ServiceMap {
                revision: 10,
                services: vec![],
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let v = view_rx.borrow();
            assert_eq!(v.services.len(), 2);
            assert!(v.services.iter().all(|s| s.healthy && s.is_local_gateway));
        }

        // TCP self-consumption roundtrip from the sole local gateway to its own VIP.
        let mut tcp_stream = local_ns
            .handle
            .connect(std::net::SocketAddr::from((vip_tcp, 443)))
            .await
            .expect("sole local gateway TCP connect to own VIP");
        tcp_stream.write_all(b"self-tcp-ok").await.unwrap();
        tcp_stream.shutdown().await.unwrap();
        let mut tcp_out = Vec::new();
        tcp_stream.read_to_end(&mut tcp_out).await.unwrap();
        assert_eq!(tcp_out, b"self-tcp-ok");

        // UDP self-consumption roundtrip from the sole local gateway to its own VIP.
        let mut udp_sock = local_ns.handle.udp_bind().await.unwrap();
        udp_sock
            .send_to(b"self-udp-ok", std::net::SocketAddr::from((vip_udp, 5353)))
            .await
            .unwrap();
        let (udp_reply, udp_from) = tokio::time::timeout(Duration::from_secs(3), udp_sock.recv_from())
            .await
            .expect("sole local gateway UDP reply from own VIP")
            .unwrap();
        assert_eq!(udp_reply, b"udp-echo:self-udp-ok");
        assert_eq!(udp_from, std::net::SocketAddr::from((vip_udp, 5353)));

        drop(evt_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refreshed_backbone_endpoints_replace_stale_probe_targets_without_overlay_join() {
        use super::super::orgrelay::backbone::LocalBackbonePolicy;
        use super::super::orgrelay::prober::targets_from_wire;

        let relay_b_id = ObjectId::new();
        let relay_c_id = ObjectId::new();
        let old_b_ep = "198.51.100.10:45000";
        let new_b_ep = "203.0.113.20:45000";
        let new_c_ep = "203.0.113.30:45000";

        // Stale pre-change netmap only carried Relay B's old IP.
        let stale_backbone = vec![RelayProbeTargetWire {
            relay_node_id: relay_b_id,
            endpoints: vec![old_b_ep.to_string()],
        }];
        let relay_targets = vec![RelayProbeTargetWire {
            relay_node_id: relay_c_id,
            endpoints: vec![new_c_ep.to_string()],
        }];

        // Peer delta updated Relay B's public IP to 203.0.113.20 (no OverlayJoin needed).
        let mut peers = HashMap::new();
        let mut peer_b =
            test_netmap_peer(relay_b_id, Ipv4Addr::new(100, 64, 0, 9), &WgKeypair::generate());
        peer_b.srflx_endpoints = vec!["203.0.113.20:51820".to_string()];
        peer_b.supports_org_relay = true;
        peers.insert(relay_b_id, peer_b);

        // `PeerRelayServe` now permits the replacement endpoints (NOT the old 198.51.100.10).
        let updated_policy = LocalBackbonePolicy {
            enabled: true,
            interface: "eth0".to_string(),
            allowed_cidrs: vec![
                "203.0.113.20/32".parse().unwrap(),
                "203.0.113.30/32".parse().unwrap(),
            ],
            overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
        };
        let refreshed_eps = vec![new_b_ep.to_string(), new_c_ep.to_string()];

        // Before our fix, `targets_from_wire(&[], &stale_backbone, Some(&updated_policy))`
        // dropped the stale endpoint and produced an EMPTY backbone target set!
        assert!(
            targets_from_wire(&[], &stale_backbone, Some(&updated_policy)).is_empty(),
            "sanity check: raw intersection against stale backbone_probe_targets drops everything"
        );

        let merged = merge_refreshed_backbone_probe_targets(
            &stale_backbone,
            &relay_targets,
            &peers,
            &refreshed_eps,
            Some(&updated_policy),
        );
        let probe_targets = targets_from_wire(&[], &merged, Some(&updated_policy));
        let b_target = probe_targets
            .iter()
            .find(|t| t.relay_node_id == relay_b_id)
            .expect("replacement endpoint for relay_b must appear in refreshed probe targets");
        assert_eq!(b_target.endpoints, vec![new_b_ep.parse::<SocketAddr>().unwrap()]);
        assert_eq!(b_target.via.as_deref(), Some("eth0"));

        let c_target = probe_targets
            .iter()
            .find(|t| t.relay_node_id == relay_c_id)
            .expect("new relay_c endpoint matched via relay_probe_targets must appear");
        assert_eq!(c_target.endpoints, vec![new_c_ep.parse::<SocketAddr>().unwrap()]);

        // Also verify single-relay displacement fallback when PeerRelayServe arrives
        // BEFORE the peer's srflx delta updates `current_peers`.
        let merged_before_peer_delta = merge_refreshed_backbone_probe_targets(
            &stale_backbone,
            &[],
            &HashMap::new(),
            &[new_b_ep.to_string()],
            Some(&LocalBackbonePolicy {
                enabled: true,
                interface: "eth0".to_string(),
                allowed_cidrs: vec!["203.0.113.20/32".parse().unwrap()],
                overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
            }),
        );
        let fallback_targets = targets_from_wire(
            &[],
            &merged_before_peer_delta,
            Some(&updated_policy),
        );
        assert_eq!(fallback_targets.len(), 1);
        assert_eq!(fallback_targets[0].relay_node_id, relay_b_id);
        assert_eq!(
            fallback_targets[0].endpoints,
            vec![new_b_ep.parse::<SocketAddr>().unwrap()]
        );
    }

    /// P2-4-01 — `fallback_view_fingerprint` must change when a peer's
    /// `stalled` verdict or `last_rx_at` timestamp changes so `mh peers` never
    /// hides carrier stall state or stale liveness.
    #[test]
    fn p2_4_01_fallback_view_fingerprint_reflects_stalled_and_last_rx_at() {
        let nid = ObjectId::new();
        let kp = WgKeypair::generate();
        let self_kp = WgKeypair::generate();
        let (wg, _wg_rx) = WgDevice::new(self_kp.secret);
        let t0 = Instant::now();
        let mut by_node = HashMap::new();
        let mut inst = Installed::base(
            kp.public.to_bytes(),
            Ipv4Addr::new(100, 64, 0, 2),
            DirectTier::Relay,
            t0,
        );
        inst.initiated = true;
        inst.relay_kind = Some(crate::overlay::relay_link::RelayKind::Derp);
        by_node.insert(nid, inst);
        let current_peers = HashMap::new();
        let upgrade_probes = HashMap::new();
        let exit_state = ExitRoutingState::default();
        let disco_paths = std::sync::Mutex::new(Vec::new());
        let service_views = std::sync::Mutex::new(Vec::new());

        let sig_healthy = fallback_view_fingerprint(
            &by_node,
            &current_peers,
            &upgrade_probes,
            &exit_state,
            &wg,
            &disco_paths,
            &None,
            &None,
            &None,
            &service_views,
        );

        by_node.get_mut(&nid).unwrap().stalled = true;
        let sig_stalled = fallback_view_fingerprint(
            &by_node,
            &current_peers,
            &upgrade_probes,
            &exit_state,
            &wg,
            &disco_paths,
            &None,
            &None,
            &None,
            &service_views,
        );
        assert_ne!(
            sig_healthy, sig_stalled,
            "carrier stall transition must change fallback_view_fingerprint"
        );

        by_node.get_mut(&nid).unwrap().last_rx_at = t0 + Duration::from_secs(12);
        let sig_keepalive = fallback_view_fingerprint(
            &by_node,
            &current_peers,
            &upgrade_probes,
            &exit_state,
            &wg,
            &disco_paths,
            &None,
            &None,
            &None,
            &service_views,
        );
        assert_ne!(
            sig_stalled, sig_keepalive,
            "keepalive advancing last_rx_at must refresh fallback_view_fingerprint"
        );
    }

    /// P2-4-02 — Seeding a fresh `BusinessWatchSample` after an isolated
    /// outbound send from idle captures `tx_at_rx = tx - 1` and
    /// `unanswered_since` from WireGuard so `business_watch_step` immediately
    /// tracks and fires at `window` without needing a second send or the 1 s scout.
    #[test]
    fn p2_4_02_first_isolated_send_after_idle_arms_fast_business_watch() {
        let t_install = Instant::now();
        let t_send = t_install + Duration::from_secs(10);
        let window = Duration::from_millis(400);

        // First isolated send after idle bumped tx 5 -> 6 while rx stayed 5.
        let mut s = BusinessWatchSample::from_unanswered(
            t_install,
            6,
            5,
            Some(Duration::from_millis(10)),
            t_send,
        );
        assert_eq!(s.tx_at_rx, 5, "tx_at_rx must preserve pre-send baseline");
        assert!(s.unanswered_since.is_some());

        // Before 400 ms window: stays armed (`unanswered_since` kept), does not fire yet.
        assert!(!business_watch_step(
            &mut s,
            t_install,
            6,
            5,
            t_send + Duration::from_millis(200),
            window,
        ));
        assert!(s.unanswered_since.is_some());

        // Once 400 ms elapses with no second packet needed, fast validation fires!
        assert!(business_watch_step(
            &mut s,
            t_install,
            6,
            5,
            t_send + Duration::from_millis(400),
            window,
        ));
    }

    /// P2-4-03 — When a 30 s `netcheck_pending_since` grant expires (or control
    /// WS closes while pending), the latch clears AND `netcheck_next` is pulled
    /// back to a bounded retry rather than waiting the full 20-minute interval.
    #[test]
    fn p2_4_03_expired_netcheck_pending_reschedules_bounded_retry() {
        let t0 = Instant::now();
        let deadline = Duration::from_secs(30);
        let retry = Duration::from_secs(30);
        let mut pending = Some(t0);
        let mut next = t0 + crate::overlay::netcheck::NETCHECK_INTERVAL;

        // Before 30 s deadline: latch stays set, next stays at +20m.
        assert!(!reconcile_netcheck_pending(
            false,
            &mut pending,
            &mut next,
            t0 + Duration::from_secs(20),
            deadline,
            retry,
        ));
        assert!(pending.is_some());
        assert_eq!(next, t0 + crate::overlay::netcheck::NETCHECK_INTERVAL);

        // At 30 s deadline: latch clears and next is rescheduled to now + 30 s!
        let t_exp = t0 + Duration::from_secs(30);
        assert!(reconcile_netcheck_pending(
            false,
            &mut pending,
            &mut next,
            t_exp,
            deadline,
            retry,
        ));
        assert!(pending.is_none());
        assert_eq!(next, t_exp + retry);

        // Control socket disconnect while pending also pulls next to bounded retry.
        let mut pending2 = Some(t_exp);
        let mut next2 = t_exp + crate::overlay::netcheck::NETCHECK_INTERVAL;
        let t_disc = t_exp + Duration::from_secs(5);
        assert!(reconcile_netcheck_pending(
            true,
            &mut pending2,
            &mut next2,
            t_disc,
            deadline,
            retry,
        ));
        assert!(pending2.is_none());
        assert_eq!(next2, t_disc + retry);
    }

    /// Regression test for Codex R2 P1-2 & P1-3:
    /// 1. Transitioning `magic_domain` (`Some -> None` on entering containment,
    ///    then `None -> Some` on trust restoration) MUST apply in-place without
    ///    exiting the overlay runtime, and immediately emit `OverlayNetmapAck`
    ///    well inside the 5 s device-share barrier.
    /// 2. Full-netmap reconciliation MUST propagate `self_receive_only` in both
    ///    directions (`false -> true` AND `true -> false`) into emitted
    ///    `NetmapSnapshot`s so trust restoration clears daemon containment
    ///    without requiring a daemon restart.
    #[tokio::test]
    async fn full_netmap_applies_self_receive_only_and_magic_domain_changes_in_place_with_immediate_ack()
    {
        let kp_self = WgKeypair::generate();
        let nid_self = ObjectId::new();
        let self_ip = "100.64.0.77".to_string();

        let kept_tun_channels = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept_tun_channels_c = Arc::clone(&kept_tun_channels);
        let tun_factory: TunFactory = Box::new(move |_ip, _mask, _mtu| {
            let (tun_mock, inj, del) = crate::overlay::runtime::tests::MockTun::new();
            kept_tun_channels_c.lock().unwrap().push((inj, del));
            Ok(tun_mock as Arc<dyn TunIo>)
        });

        let (out_tx, mut out_rx) = mpsc::channel(32);
        let (view_tx, view_rx) = watch::channel(OverlayView::default());
        let (evt_tx, evt_rx) = mpsc::channel(32);
        let (snap_tx, mut snap_rx) = mpsc::unbounded_channel::<NetmapSnapshot>();
        let snap_sink: NetmapSnapshotSink = Arc::new(move |s| {
            let _ = snap_tx.send(s);
        });

        let rt = OverlayRuntime::new_relay(kp_self, out_tx, tun_factory, 1280)
            .with_peer_view(view_tx)
            .with_netmap_snapshot_sink(Some(snap_sink));
        let handle = tokio::spawn(rt.run(evt_rx, vec![]));

        let mk_net = |auth_revision: u64, magic_domain: Option<&str>, self_receive_only: bool| {
            OverlayNetworkInfo {
                org_relay_fallback_v1: false,
                org_relay_loss_v1: false,
                path_quality_v1: false,
                cidr: "100.64.0.0/10".into(),
                cidrs: vec!["100.64.0.0/10".into()],
                mtu: 1280,
                magic_domain: magic_domain.map(str::to_string),
                nameservers: vec![],
                self_name: Some("box-b".into()),
                self_node_id: Some(nid_self),
                self_name_revision: None,
                stun_urls: vec![],
                strict_stun: false,
                central_relay_denied: false,
                relay_probe_targets: vec![],
                backbone_probe_targets: vec![],
                auth_revision,
                network_id: None,
                offline_cap_keys: Vec::new(),
                offline_caps_not_before_ms: None,
                offline_max_age_s: None,
                self_receive_only,
            }
        };

        async fn wait_ack(rx: &mut mpsc::Receiver<ClientMsg>, want_rev: u64) {
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    match rx.recv().await {
                        Some(ClientMsg::OverlayNetmapAck { auth_revision, .. })
                            if auth_revision == want_rev =>
                        {
                            return;
                        }
                        Some(_) => continue,
                        None => panic!("outbound channel closed before ack for rev {want_rev}"),
                    }
                }
            })
            .await
            .expect("timed out waiting for OverlayNetmapAck");
        }

        // 1. Initial join with MagicDNS ON (`corp.mesh.test`) and trusted (`self_receive_only=false`).
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: self_ip.clone(),
                network: mk_net(1, Some("corp.mesh.test"), false),
                peers: vec![],
                org_relay_discovery: false,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        wait_ack(&mut out_rx, 1).await;
        let s1 = tokio::time::timeout(Duration::from_secs(2), snap_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!s1.network.self_receive_only);
        assert_eq!(s1.network.magic_domain.as_deref(), Some("corp.mesh.test"));
        assert_eq!(
            view_rx
                .borrow()
                .dns
                .as_ref()
                .map(|d| d.magic_domain.as_str()),
            Some("corp.mesh.test")
        );

        // 2. Device sharing engages containment: `self_receive_only: false -> true` AND
        //    `magic_domain: Some("corp.mesh.test") -> None`. MUST apply in-place (no runtime exit!)
        //    and send OverlayNetmapAck(rev=2) well within 5 s (here < 1 s).
        let t_contain = Instant::now();
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: self_ip.clone(),
                network: mk_net(2, None, true),
                peers: vec![],
                org_relay_discovery: false,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        wait_ack(&mut out_rx, 2).await;
        assert!(
            t_contain.elapsed() < Duration::from_secs(2),
            "containment transition with MagicDNS teardown must ack immediately"
        );
        let s2 = tokio::time::timeout(Duration::from_secs(2), snap_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(s2.network.self_receive_only);
        assert!(s2.network.magic_domain.is_none());
        assert!(s2.urgent_flush, "false -> true containment must trigger urgent_flush");
        assert!(view_rx.borrow().dns.is_none(), "MagicDNS view must clear on containment");
        assert!(!handle.is_finished(), "runtime must stay alive across MagicDNS teardown");

        // 3. Trust restoration: `self_receive_only: true -> false` AND `magic_domain: None -> Some(...)`.
        //    MUST propagate `self_receive_only = false` into emitted snapshot AND ack rev=3!
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: self_ip.clone(),
                network: mk_net(3, Some("corp.mesh.test"), false),
                peers: vec![],
                org_relay_discovery: false,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        wait_ack(&mut out_rx, 3).await;
        let s3 = tokio::time::timeout(Duration::from_secs(3), snap_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            !s3.network.self_receive_only,
            "restored full netmap MUST emit self_receive_only=false so daemon lifts containment"
        );
        assert_eq!(s3.network.magic_domain.as_deref(), Some("corp.mesh.test"));
        assert_eq!(
            view_rx
                .borrow()
                .dns
                .as_ref()
                .map(|d| d.magic_domain.as_str()),
            Some("corp.mesh.test")
        );
        assert!(!handle.is_finished());

        drop(evt_tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    }

    /// Regression test for Codex R3-#3:
    /// When MagicDNS or upstream nameservers change in-place while an exit
    /// node is active and `dns_steered == true`, `reset_exit_dns_for_transition`
    /// MUST clear `dns_steered`, schedule withdrawal of the previous exit DNS
    /// steer, and allow `reconcile_exit_routing` to re-steer `.` to the new
    /// target (or withhold steering when MagicDNS is re-enabled but unbound)
    /// in strict FIFO order on the serialized OS-DNS worker.
    #[tokio::test]
    async fn magic_domain_change_resets_and_re_steers_active_exit_dns() {
        let kp = WgKeypair::generate();
        let id = ObjectId::new();
        let (out_tx, _out_rx) = mpsc::channel(8);
        let (tun, _inj, _del) = crate::overlay::runtime::tests::MockTun::new();
        let rt = OverlayRuntime::new_relay(
            kp.clone(),
            out_tx,
            Box::new(|_, _, _| unreachable!()),
            1280,
        )
        .with_exit_node(
            Some("exit-a".into()),
            vec!["203.0.113.10".parse().unwrap()],
        );
        let (mut wg, _tun_rx) = WgDevice::new(kp.secret.clone());
        let dev: Arc<dyn TunIo> = tun.clone();
        let pk = [9u8; 32];
        let mut peers = HashMap::new();
        peers.insert(
            id,
            NetmapPeer {
                node_id: id,
                overlay_ip: "100.64.0.1".into(),
                name: "exit-a".into(),
                wg_public_key: String::new(),
                endpoints: vec![],
                lan_endpoints: vec![],
                srflx_endpoints: vec![],
                srflx_nat: None,
                udp_dialer_ok: None,
                relay_home: None,
                warm_relay_endpoint: None,
                reachable: true,
                supports_quic: false,
                supports_relay_single: false,
                supports_derp: false,
                supports_forced_derp: false,
                supports_derp_floor: false,
                caps: None,
                supports_overlay_echo: false,
                supports_p2pctl: false,
                supports_org_relay: false,
                relay_strategy: None,
                prefer_relay_ms: None,
                routes: vec!["0.0.0.0/0".into()],
                agent_id: None,
                ingress_rules: None,
                ingress_rules_preview: None,
                kwg_pubkey: None,
                kwg_port: None,
                kwg_ip: None,
                backbone_only: false,
                reply_only_peer: false,
                allow_routed_replies: false,
                origin_exposure_epoch: None,
            },
        );
        let mut by_node = HashMap::new();
        by_node.insert(
            id,
            Installed::base(
                pk,
                Ipv4Addr::new(100, 64, 0, 1),
                DirectTier::Lan,
                Instant::now(),
            ),
        );

        let (op_tx, mut op_rx) = mpsc::unbounded_channel::<OsDnsOp>();
        let mut st = ExitRoutingState {
            active_peer: Some(id),
            split_default_installed: true,
            dns_magic_domain: Some("corp.mesh.test".into()),
            dns_target: Some(Ipv4Addr::new(100, 64, 0, 77)),
            dns_bound: true,
            dns_steered: true,
            os_dns_tx: Some(op_tx.clone()),
            ..Default::default()
        };

        // 1. MagicDNS turns OFF (`Some -> None`, e.g. containment or admin toggle)
        //    while exit node stays active: previous catch-all pointing at the now-stopped
        //    local resolver `100.64.0.77` MUST be unsteered and replaced with `1.1.1.1`.
        let unsteer = reset_exit_dns_for_transition(
            &mut st,
            None,
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            false,
        );
        assert_eq!(unsteer, Some(Some("corp.mesh.test".to_string())));
        assert!(!st.dns_steered);
        assert!(dns_steer_allowed(&st));
        op_tx
            .send(OsDnsOp::RevertSplit {
                unsteer_exit_magic: unsteer,
            })
            .unwrap();

        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert!(
            st.dns_steer_pending,
            "reconcile_exit_routing must enqueue re-steering against the new upstream target"
        );
        match op_rx.try_recv().unwrap() {
            OsDnsOp::RevertSplit {
                unsteer_exit_magic: Some(Some(dom)),
            } => assert_eq!(dom, "corp.mesh.test"),
            _ => panic!("expected RevertSplit withdrawing prior corp.mesh.test exit steer first"),
        }
        match op_rx.try_recv().unwrap() {
            OsDnsOp::SteerExit {
                target,
                magic_domain,
                ..
            } => {
                assert_eq!(target, Ipv4Addr::new(1, 1, 1, 1));
                assert_eq!(magic_domain, None);
            }
            _ => panic!("expected SteerExit to 1.1.1.1 immediately after RevertSplit"),
        }

        // 2. MagicDNS turns back ON (`None -> Some`) while `:53` has NOT bound yet:
        //    previous upstream steer MUST be withdrawn, `dns_steer_allowed` must stay
        //    false, and reconcile must NOT enqueue steering at an unbound resolver.
        let unsteer2 = reset_exit_dns_for_transition(
            &mut st,
            Some("corp.mesh.test".into()),
            Some(Ipv4Addr::new(100, 64, 0, 77)),
            false,
        );
        assert_eq!(unsteer2, Some(None));
        assert!(!st.dns_steered);
        assert!(!st.dns_steer_pending);
        assert!(!dns_steer_allowed(&st));
        rt.reconcile_exit_routing(&mut wg, &dev, &by_node, &peers, &mut st)
            .await;
        assert!(
            op_rx.try_recv().is_err(),
            "unbound MagicDNS transition must NOT steer '.' at a dead local resolver"
        );
    }

    /// Regression test for Codex R3-#4:
    /// A 6-second OS DNS teardown inside `OsDnsWorker` (exceeding the 5 s
    /// containment ack barrier) MUST NOT block `OverlayNetmapAck` once
    /// WireGuard ingress, internal DNS task teardown, and `self_receive_only`
    /// snapshot emission are complete.
    #[tokio::test]
    async fn slow_os_dns_teardown_does_not_stall_containment_netmap_ack() {
        struct DelayReset;
        impl Drop for DelayReset {
            fn drop(&mut self) {
                *TEST_OS_DNS_TEARDOWN_DELAY.lock().unwrap() = None;
            }
        }

        let kp_self = WgKeypair::generate();
        let pub_bytes = kp_self.public.to_bytes();
        let nid_self = ObjectId::new();
        let self_ip = "100.64.0.88".to_string();

        *TEST_OS_DNS_TEARDOWN_DELAY.lock().unwrap() = Some((pub_bytes, 6_000));
        let _reset = DelayReset;

        let kept_tun_channels = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept_tun_channels_c = Arc::clone(&kept_tun_channels);
        let tun_factory: TunFactory = Box::new(move |_ip, _mask, _mtu| {
            let (tun_mock, inj, del) = crate::overlay::runtime::tests::MockTun::new();
            kept_tun_channels_c.lock().unwrap().push((inj, del));
            Ok(tun_mock as Arc<dyn TunIo>)
        });

        let (out_tx, mut out_rx) = mpsc::channel(32);
        let (view_tx, _view_rx) = watch::channel(OverlayView::default());
        let (evt_tx, evt_rx) = mpsc::channel(32);
        let (snap_tx, mut snap_rx) = mpsc::unbounded_channel::<NetmapSnapshot>();
        let snap_sink: NetmapSnapshotSink = Arc::new(move |s| {
            let _ = snap_tx.send(s);
        });

        let rt = OverlayRuntime::new_relay(kp_self, out_tx, tun_factory, 1280)
            .with_peer_view(view_tx)
            .with_netmap_snapshot_sink(Some(snap_sink));
        let handle = tokio::spawn(rt.run(evt_rx, vec![]));

        let mk_net = |auth_revision: u64, magic_domain: Option<&str>, self_receive_only: bool| {
            OverlayNetworkInfo {
                org_relay_fallback_v1: false,
                org_relay_loss_v1: false,
                path_quality_v1: false,
                cidr: "100.64.0.0/10".into(),
                cidrs: vec!["100.64.0.0/10".into()],
                mtu: 1280,
                magic_domain: magic_domain.map(str::to_string),
                nameservers: vec![],
                self_name: Some("box-r3".into()),
                self_node_id: Some(nid_self),
                self_name_revision: None,
                stun_urls: vec![],
                strict_stun: false,
                central_relay_denied: false,
                relay_probe_targets: vec![],
                backbone_probe_targets: vec![],
                auth_revision,
                network_id: None,
                offline_cap_keys: Vec::new(),
                offline_caps_not_before_ms: None,
                offline_max_age_s: None,
                self_receive_only,
            }
        };

        async fn wait_ack(rx: &mut mpsc::Receiver<ClientMsg>, want_rev: u64, budget: Duration) {
            tokio::time::timeout(budget, async {
                loop {
                    match rx.recv().await {
                        Some(ClientMsg::OverlayNetmapAck { auth_revision, .. })
                            if auth_revision == want_rev =>
                        {
                            return;
                        }
                        Some(_) => continue,
                        None => panic!("outbound channel closed before ack for rev {want_rev}"),
                    }
                }
            })
            .await
            .expect("timed out waiting for OverlayNetmapAck");
        }

        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: self_ip.clone(),
                network: mk_net(1, Some("corp.mesh.test"), false),
                peers: vec![],
                org_relay_discovery: false,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        wait_ack(&mut out_rx, 1, Duration::from_secs(3)).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), snap_rx.recv())
            .await
            .unwrap()
            .unwrap();

        // Trigger containment (`magic_domain: Some -> None`, `self_receive_only: true`).
        // Even with a 6-second injected OS DNS teardown delay in `OsDnsWorker`,
        // `OverlayNetmapAck` MUST arrive in < 1.5 s (well inside the 5 s barrier)
        // AND the containment snapshot must already have been emitted!
        let t0 = Instant::now();
        evt_tx
            .send(OverlayEvent::Netmap {
                self_ip: self_ip.clone(),
                network: mk_net(2, None, true),
                peers: vec![],
                org_relay_discovery: false,
                path_trial_v1: false,
            })
            .await
            .unwrap();
        wait_ack(&mut out_rx, 2, Duration::from_millis(1500)).await;
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "slow OS DNS teardown must NOT stall containment OverlayNetmapAck (elapsed={:?})",
            t0.elapsed()
        );
        let s2 = snap_rx
            .try_recv()
            .expect("containment snapshot must be emitted before OverlayNetmapAck");
        assert!(s2.network.self_receive_only);
        assert!(s2.network.magic_domain.is_none());

        // Clear delay before shutdown so runtime exits cleanly without sleeping 6s.
        *TEST_OS_DNS_TEARDOWN_DELAY.lock().unwrap() = None;
        drop(evt_tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    }
}
