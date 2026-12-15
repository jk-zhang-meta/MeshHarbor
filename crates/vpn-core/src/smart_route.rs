//! Smart Multi-Hop Path Selector with Admin `TransitPolicy`, `TransportCaps`
//! filtering, hysteresis anti-flap, sticky flow bindings, and clean UI summaries.
//!
//! For any target `exit_node_id`, evaluates ALL authorized candidate paths:
//! - Direct -> Exit (`mhvf1` over Mesh WG, `wireguard`, `hysteria2`, `vless-reality`, `ss2022`)
//!   when `allow_direct_exit == true` and allowed by [`AdminTransitPolicy`]
//! - 2-hop `Client -> [Granted Entry] -> [MHVF1 over Mesh WG] -> [Exit]` via the
//!   Entry's advertised protocols
//!
//! Switching rules:
//! - **Hysteresis**: if the currently active path is healthy, a challenger path
//!   must beat its score by `>= 25%` continuously for `>= 20s` before taking over.
//! - **Immediate failover**: if the active path becomes unhealthy or unauthorized,
//!   switches immediately to the best healthy eligible candidate.
//! - **Sticky flows**: path selection happens per NEW flow; existing flows hold
//!   their [`StickyFlowBinding`] until closed, dead, or revoked.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use sha2::{Digest, Sha256};

pub use crate::topology::{
    AdminTransitPolicy, MAX_TRANSIT_CHAIN_HOPS, TransitPolicyMode, VpnEntryNodeInfo,
    VpnExitNodeInfo, VpnProtocolEndpoint, VpnTopologySnapshot, VpnTransitChainSpec,
    compute_transit_route_id,
};
use crate::types::{SelectedPathSummary, TransportCaps, is_mesh_overlay_ip};

/// Duration an unhealthy path is suppressed from selection when healthy alternatives exist.
const UNHEALTHY_COOLDOWN: Duration = Duration::from_secs(30);
/// Shorter half-open retry cooldown when EVERY eligible candidate for an exit is unhealthy
/// (e.g. after a brief Wi-Fi outage), allowing automatic self-healing on subsequent requests.
const ALL_UNHEALTHY_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
/// Cross-border latency penalty (ms) applied to direct paths crossing a partitioned
/// boundary (e.g. `"CN"` <-> non-`"CN"`) when a healthy same-zone Entry relay exists.
const CROSS_ZONE_DIRECT_PENALTY_MS: u64 = 400;
/// Smaller penalty applied to out-of-zone Entry relays that also cross the partitioned
/// boundary when a same-zone Entry exists, keeping same-zone Entry first without stranding failover.
const CROSS_ZONE_OUT_OF_ZONE_ENTRY_PENALTY_MS: u64 = 200;

/// Hysteresis parameters preventing route flapping under noisy latency probes.
#[derive(Debug, Clone, Copy)]
pub struct HysteresisConfig {
    /// Challenger score must improve over active score by at least this percentage (default 25%).
    pub min_improvement_pct: u32,
    /// Challenger must sustain the >=25% advantage for at least this long (default 20s).
    pub sustain_duration: Duration,
}

impl Default for HysteresisConfig {
    fn default() -> Self {
        Self {
            min_improvement_pct: 25,
            sustain_duration: Duration::from_secs(20),
        }
    }
}

/// Concrete transport realization of a candidate path to an Exit Node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidatePathKind {
    /// Direct flow-native `MHVF1` over MeshHarbor WireGuard overlay (`100.64.x.x:flow_port`).
    DirectOverlayMhvf {
        exit_id: String,
        overlay_addr: SocketAddr,
    },
    /// Direct multi-protocol endpoint exposed on the Exit Node itself.
    DirectExitEndpoint {
        exit_id: String,
        endpoint: VpnProtocolEndpoint,
    },
    /// 2-hop relay: `Client -> Granted Entry -> MHVF1 over Mesh WG -> Exit`.
    EntryTransit {
        exit_id: String,
        entry_id: String,
        entry_name: String,
        entry_endpoint: VpnProtocolEndpoint,
        exit_overlay_addr: SocketAddr,
    },
    /// Explicit multi-hop chain (`1..=4` ordered intermediate hops -> final Exit) using
    /// negotiated `MHVF1` `ChainTcp` / `ChainUdp` over either hop-0 overlay `mhvf1` OR
    /// hop-0 public Entry protocol (`Hysteria2` / `VLESS-REALITY` / `SS2022`).
    ChainTransit {
        exit_id: String,
        route_id: String,
        policy_rev: u64,
        chain_name: String,
        chain_priority: u32,
        hop_node_ids: Vec<String>,
        hop_names: Vec<String>,
        hop0_endpoint: VpnProtocolEndpoint,
        hop0_overlay_addr: SocketAddr,
    },
}

/// Authorized candidate path for reaching an Exit Node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePath {
    pub id: String,
    pub exit_id: String,
    pub entry_id: Option<String>,
    pub entry_name: Option<String>,
    pub protocol: String,
    pub is_direct: bool,
    pub mode_label: String,
    pub caps: TransportCaps,
    pub kind: CandidatePathKind,
    /// Lower value = higher Admin policy preference within the same `chain_tier`.
    pub policy_rank: u32,
    /// Strict priority tier: explicit chains use `chain.priority` (`0` primary, `1` backup, ...);
    /// auto fallback candidates behind explicit chains use `u32::MAX`; plain non-chain topologies use `0`.
    pub chain_tier: u32,
    /// Ordered transit hop names for explicit chains (empty for direct/2-hop paths).
    pub hop_names: Vec<String>,
    /// Admin-assigned label of the active explicit chain (`None` for non-chain paths).
    pub chain_name: Option<String>,
    /// First-principles cross-zone penalty added in `score_of` when a path crosses a
    /// partitioned boundary (e.g. `"CN"` <-> overseas) and a same-zone Entry is available.
    pub cross_zone_penalty_ms: u64,
}

impl CandidatePath {
    /// Distinct chain route key used during failover so a multi-protocol primary chain
    /// with a dead intermediate hop cannot exhaust the failover budget before trying a
    /// distinct backup chain (`route_id`).
    pub fn failover_route_key(&self) -> Option<&str> {
        match &self.kind {
            CandidatePathKind::ChainTransit { route_id, .. } => Some(route_id.as_str()),
            _ => None,
        }
    }
}

/// Failover hint passed by `PolicyGroupManager` when retrying failed dial attempts so
/// the final failover attempt is reserved for a distinct backup chain (or direct path
/// in `Auto` mode) instead of exhausting the attempt budget on one broken chain.
#[derive(Debug, Clone, Default)]
pub struct SmartFailoverHint {
    pub prefer_direct_fallback: bool,
    pub avoid_route_ids: HashSet<String>,
}

/// Measured RTT, cold-start estimate, packet loss (parts-per-million), and health status for one path.
///
/// `measured_rtt_ms` is STRICTLY separated from `estimated_rtt_ms`:
/// - `SelectedPathSummary.rtt_ms` exposes ONLY `measured_rtt_ms` (`None` -> `—` until a real probe succeeds).
/// - On the 1st real observation, `measured_rtt_ms` replaces the cold estimate completely (never averaged
///   with hardcoded `85 ms` seeds!).
#[derive(Debug, Clone)]
pub struct PathHealthMetrics {
    pub measured_rtt_ms: Option<u32>,
    pub estimated_rtt_ms: Option<u32>,
    /// Packet loss in parts-per-million (`0` = 0%, `1_000_000` = 100%).
    pub loss_ppm: u32,
    pub consecutive_failures: u32,
    pub healthy: bool,
    pub last_updated: Option<Instant>,
    pub measurement_gen: u64,
}

impl Default for PathHealthMetrics {
    fn default() -> Self {
        Self {
            measured_rtt_ms: None,
            estimated_rtt_ms: None,
            loss_ppm: 0,
            consecutive_failures: 0,
            healthy: true,
            last_updated: None,
            measurement_gen: 0,
        }
    }
}

impl PathHealthMetrics {
    /// Composite latency-equivalent score in milliseconds (lower is better).
    pub fn score_ms(&self, policy_rank: u32) -> u64 {
        let base_rtt = self
            .measured_rtt_ms
            .or(self.estimated_rtt_ms)
            .unwrap_or(120)
            .max(1) as u64;
        // 10% loss => +40% effective penalty; 50% loss => +200% penalty
        let loss_mult = 1_000_000u64 + (self.loss_ppm.min(1_000_000) as u64) * 4;
        let weighted = (base_rtt * loss_mult) / 1_000_000;
        let fail_penalty = (self.consecutive_failures as u64) * 150;
        // Small deterministic tie-breaker for admin protocol order (2ms per rank step)
        weighted + fail_penalty + (policy_rank as u64) * 2
    }
}

/// Explicit routing outcome distinguishing missing smart-route topology from strict policy denial.
#[derive(Debug, Clone)]
pub enum SmartRouteDecision {
    /// No smart-route topology governs this exit (standalone / external subscription mode).
    NoPolicy,
    /// An authorized healthy candidate path was selected.
    Selected(StickyFlowBinding),
    /// Smart-route topology governs this exit, but NO authorized healthy path exists
    /// (e.g. strict `fallback_to_auto == false` with unmatched/unhealthy chains, or
    /// `allow_direct_exit == false` with no entries). Callers MUST FAIL CLOSED!
    Denied(String),
}

/// Per-flow sticky snapshot returned when establishing a new flow.
/// Existing active flows keep using their bound path even if a newer path later wins hysteresis.
#[derive(Debug, Clone)]
pub struct StickyFlowBinding {
    pub flow_id: u64,
    pub path: CandidatePath,
    pub credential_rev: u64,
    pub user_token: [u8; 32],
    pub bound_at: Instant,
}

#[derive(Debug, Clone)]
struct ActiveSlotState {
    active_path_id: String,
    challenger_path_id: Option<String>,
    challenger_since: Option<Instant>,
}

struct SelectorInner {
    topology: VpnTopologySnapshot,
    candidates_by_exit: HashMap<String, Vec<CandidatePath>>,
    metrics: HashMap<String, PathHealthMetrics>,
    /// Keyed by `(exit_id, is_udp)` so TCP and UDP can independently respect `forbid_direct_udp` / `TransportCaps`.
    active_slots: HashMap<(String, bool), ActiveSlotState>,
    /// Whether this host can reach overlay `100.64.0.0/10` TCP endpoints directly
    /// (via OS TUN route or active userspace netstack dialer).
    overlay_reachable: bool,
    next_flow_id: u64,
    /// Monotonic epoch bumped on `update_topology` and `purge_idle_state` so stale
    /// in-flight probe results never recreate metrics after reload or VPN stop (P1-11).
    topology_epoch: u64,
}

impl Default for SelectorInner {
    fn default() -> Self {
        Self {
            topology: VpnTopologySnapshot::default(),
            candidates_by_exit: HashMap::new(),
            metrics: HashMap::new(),
            active_slots: HashMap::new(),
            overlay_reachable: true,
            next_flow_id: 0,
            topology_epoch: 1,
        }
    }
}

/// Smart Multi-Hop Path Selector shared by `PolicyGroupManager`, `TunLoop`, and `LocalProxy`.
pub struct SmartPathSelector {
    hysteresis: HysteresisConfig,
    inner: RwLock<SelectorInner>,
}

impl SmartPathSelector {
    pub fn new(hysteresis: HysteresisConfig) -> Arc<Self> {
        Arc::new(Self {
            hysteresis,
            inner: RwLock::new(SelectorInner::default()),
        })
    }

    /// Monotonic topology/purge epoch used to reject stale asynchronous probe writes (P1-11).
    pub fn topology_epoch(&self) -> u64 {
        self.inner.read().topology_epoch
    }

    /// Release retained topology, candidate paths, health metrics, and sticky slot state
    /// when the VPN engine is stopped / OFF.
    pub fn purge_idle_state(&self) {
        let mut g = self.inner.write();
        g.topology_epoch = g.topology_epoch.wrapping_add(1).max(1);
        g.topology = VpnTopologySnapshot::default();
        g.candidates_by_exit.clear();
        g.candidates_by_exit.shrink_to_fit();
        g.metrics.clear();
        g.metrics.shrink_to_fit();
        g.active_slots.clear();
        g.active_slots.shrink_to_fit();
    }

    /// Update topology snapshot, rebuild authorized candidate paths per Exit,
    /// and seed initial health metrics from netmap RTT hints.
    pub fn update_topology(&self, topology: VpnTopologySnapshot) {
        let mut g = self.inner.write();
        g.topology_epoch = g.topology_epoch.wrapping_add(1).max(1);
        let mut candidates_by_exit: HashMap<String, Vec<CandidatePath>> = HashMap::new();

        for exit in &topology.visible_exits {
            let paths = build_candidates_for_exit(&topology, exit);
            for p in &paths {
                g.metrics.entry(p.id.clone()).or_insert_with(|| {
                    // Cold-start scoring estimate ONLY — NEVER exposed in `SelectedPathSummary.rtt_ms`!
                    let estimated_rtt = match &p.kind {
                        CandidatePathKind::DirectOverlayMhvf { .. }
                        | CandidatePathKind::DirectExitEndpoint { .. } => exit.rtt_ms,
                        CandidatePathKind::EntryTransit { entry_id, .. } => {
                            let entry_rtt = topology
                                .granted_entries
                                .iter()
                                .find(|e| e.node_id == *entry_id)
                                .and_then(|e| e.rtt_ms);
                            Some(entry_rtt.map(|a| a.saturating_add(35)).unwrap_or(85))
                        }
                        CandidatePathKind::ChainTransit { hop_node_ids, .. } => {
                            let hop0_rtt = hop_node_ids.first().and_then(|hid| {
                                topology
                                    .granted_entries
                                    .iter()
                                    .find(|e| e.node_id == *hid)
                                    .and_then(|e| e.rtt_ms)
                            });
                            let per_hop = (hop_node_ids.len() as u32).saturating_mul(25);
                            Some(hop0_rtt.map(|a| a.saturating_add(per_hop)).unwrap_or(85 + per_hop))
                        }
                    };
                    PathHealthMetrics {
                        measured_rtt_ms: None,
                        estimated_rtt_ms: estimated_rtt,
                        loss_ppm: 0,
                        consecutive_failures: 0,
                        healthy: exit.online,
                        last_updated: None,
                        measurement_gen: 0,
                    }
                });
            }
            candidates_by_exit.insert(exit.node_id.clone(), paths);
        }

        let policy_changed = g.topology.transit_policy != topology.transit_policy
            || g.topology.exit_transit_policies != topology.exit_transit_policies
            || g.topology.client_region_code != topology.client_region_code
            || g.topology.tenant_id != topology.tenant_id;
        g.topology = topology;
        g.candidates_by_exit = candidates_by_exit;
        if policy_changed {
            // Admin changed transit mode, explicit chains, pinned entries, protocol order,
            // or client region changed -> apply immediately without forcing a 20 s hysteresis wait!
            g.active_slots.clear();
        } else {
            let valid_cands = g.candidates_by_exit.clone();
            g.active_slots.retain(|(exit_id, _), slot| {
                valid_cands
                    .get(exit_id)
                    .is_some_and(|list| list.iter().any(|c| c.id == slot.active_path_id))
            });
        }
    }

    /// Update whether MeshHarbor overlay `100.64.0.0/10` TCP endpoints are directly
    /// reachable on this host (OS TUN or active userspace netstack dialer).
    /// When `false`, overlay `mhvf1` candidates are skipped in favor of reachable public
    /// endpoints (`vless-reality`, `hysteria2`, `ss2022`).
    pub fn set_overlay_reachable(&self, reachable: bool) {
        let mut g = self.inner.write();
        if g.overlay_reachable == reachable {
            return;
        }
        g.overlay_reachable = reachable;
        if !reachable {
            let candidates_by_exit = g.candidates_by_exit.clone();
            g.active_slots.retain(|(exit_id, _), slot| {
                candidates_by_exit
                    .get(exit_id)
                    .and_then(|list| list.iter().find(|c| c.id == slot.active_path_id))
                    .is_some_and(|c| !is_overlay_mhvf_candidate(c))
            });
        }
    }

    pub fn overlay_reachable(&self) -> bool {
        self.inner.read().overlay_reachable
    }

    /// Clear transient unhealthy marks across all candidates (e.g. after network rebind).
    pub fn reset_unhealthy(&self) {
        let mut g = self.inner.write();
        for m in g.metrics.values_mut() {
            m.healthy = true;
            m.consecutive_failures = 0;
            m.loss_ppm = 0;
        }
    }

    pub fn topology(&self) -> VpnTopologySnapshot {
        self.inner.read().topology.clone()
    }

    pub fn list_candidates(&self, exit_id: &str) -> Vec<CandidatePath> {
        self.inner
            .read()
            .candidates_by_exit
            .get(exit_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Record a periodic real end-to-end RTT & loss probe observation for `path_id` at `now`.
    ///
    /// On the first real observation, replaces any cold-start estimate completely without
    /// averaging into hardcoded seeds. Subsequent real observations smooth gently across
    /// real measurements only.
    pub fn record_probe(&self, path_id: &str, rtt_ms: Option<u32>, loss_ppm: u32, now: Instant) {
        let mut g = self.inner.write();
        Self::record_probe_locked(&mut g, path_id, rtt_ms, loss_ppm, now);
    }

    /// Epoch-fenced variant of [`Self::record_probe`] that silently discards late probe
    /// observations if `update_topology` or `purge_idle_state` advanced `topology_epoch`
    /// while the probe was in flight (P1-11).
    pub fn record_probe_for_epoch(
        &self,
        expected_epoch: u64,
        path_id: &str,
        rtt_ms: Option<u32>,
        loss_ppm: u32,
        now: Instant,
    ) -> bool {
        let mut g = self.inner.write();
        if g.topology_epoch != expected_epoch {
            return false;
        }
        Self::record_probe_locked(&mut g, path_id, rtt_ms, loss_ppm, now);
        true
    }

    fn record_probe_locked(
        g: &mut SelectorInner,
        path_id: &str,
        rtt_ms: Option<u32>,
        loss_ppm: u32,
        now: Instant,
    ) {
        let entry = g.metrics.entry(path_id.to_string()).or_default();
        match rtt_ms {
            Some(ms) => {
                entry.measured_rtt_ms = Some(match entry.measured_rtt_ms {
                    // 1st real observation replaces seed completely!
                    None => ms,
                    // Subsequent real observations use EWMA over real measurements only.
                    Some(prev) => (prev + ms) / 2,
                });
                entry.estimated_rtt_ms = None;
                entry.loss_ppm = loss_ppm;
                entry.consecutive_failures = 0;
                entry.healthy = loss_ppm < 500_000;
                entry.measurement_gen = entry.measurement_gen.saturating_add(1);
            }
            None => {
                entry.measured_rtt_ms = None;
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                entry.loss_ppm = 1_000_000;
                entry.healthy = false;
                entry.measurement_gen = entry.measurement_gen.saturating_add(1);
            }
        }
        entry.last_updated = Some(now);
    }

    /// Directly set an exact probe snapshot (useful for deterministic probing / tests).
    pub fn set_metrics(
        &self,
        path_id: &str,
        rtt_ms: Option<u32>,
        loss_ppm: u32,
        healthy: bool,
        now: Instant,
    ) {
        let mut g = self.inner.write();
        let next_gen = g
            .metrics
            .get(path_id)
            .map(|m| m.measurement_gen.saturating_add(1))
            .unwrap_or(1);
        g.metrics.insert(
            path_id.to_string(),
            PathHealthMetrics {
                measured_rtt_ms: rtt_ms,
                estimated_rtt_ms: None,
                loss_ppm,
                consecutive_failures: if healthy { 0 } else { 3 },
                healthy,
                last_updated: Some(now),
                measurement_gen: next_gen,
            },
        );
    }

    /// Inspect the current [`PathHealthMetrics`] for `path_id` (primarily for diagnostics/tests).
    pub fn metrics_for(&self, path_id: &str) -> Option<PathHealthMetrics> {
        self.inner.read().metrics.get(path_id).cloned()
    }

    pub fn mark_unhealthy(&self, path_id: &str, now: Instant) {
        self.record_probe(path_id, None, 1_000_000, now);
    }

    /// Look up the explicit chain `route_id` for `(exit_id, path_id)`, if this candidate
    /// represents a `CandidatePathKind::ChainTransit`.
    pub fn candidate_route_id(&self, exit_id: &str, path_id: &str) -> Option<String> {
        self.inner
            .read()
            .candidates_by_exit
            .get(exit_id)?
            .iter()
            .find(|c| c.id == path_id)
            .and_then(|c| c.failover_route_key().map(str::to_string))
    }

    /// Deterministic SHA-256 fingerprint of the current effective routing topology
    /// (stripping volatile `rtt_ms` telemetry so identical periodic topology pushes
    /// produce an identical fingerprint and never trigger spurious flow resets).
    pub fn effective_routing_fingerprint(&self) -> [u8; 32] {
        let g = self.inner.read();
        let mut norm = g.topology.clone();
        for ex in &mut norm.visible_exits {
            ex.rtt_ms = None;
        }
        for en in &mut norm.granted_entries {
            en.rtt_ms = None;
        }
        let mut h = Sha256::new();
        h.update(b"mh-smart-topo-fp-v1\0");
        h.update([u8::from(g.overlay_reachable)]);
        if let Ok(bytes) = serde_json::to_vec(&norm) {
            h.update(&bytes);
        }
        h.finalize().into()
    }

    /// Evaluate candidate paths for `(exit_id, require_udp, require_ipv6)` honoring
    /// Admin `TransitPolicy`, `TransportCaps`, overlay reachability, and hysteresis anti-flap rules.
    pub fn evaluate_and_select(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        now: Instant,
    ) -> Option<CandidatePath> {
        let empty = HashSet::new();
        self.evaluate_and_select_excluding(exit_id, require_udp, require_ipv6, &empty, now)
    }

    /// Evaluate candidate paths while excluding candidates in `excluded` (used during
    /// immediate per-dial failover loops so a just-failed candidate is never retried).
    pub fn evaluate_and_select_excluding(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        now: Instant,
    ) -> Option<CandidatePath> {
        self.evaluate_and_select_with_options(
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            false,
            now,
        )
    }

    /// Evaluate candidate paths with optional `prefer_direct_fallback`.
    /// When `prefer_direct_fallback` is `true` in `TransitPolicyMode::Auto`, eligible untried
    /// Direct candidates are preferred ahead of additional Entry candidates so a final failover
    /// slot is reserved for a viable Direct path (while strictly honoring `allow_direct_exit`,
    /// `forbid_direct_udp`, `overlay_reachable`, `excluded`, and transport caps).
    pub fn evaluate_and_select_with_options(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        prefer_direct_fallback: bool,
        now: Instant,
    ) -> Option<CandidatePath> {
        let hint = SmartFailoverHint {
            prefer_direct_fallback,
            avoid_route_ids: HashSet::new(),
        };
        self.evaluate_and_select_with_failover(
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            &hint,
            now,
        )
    }

    /// Evaluate candidate paths with rich [`SmartFailoverHint`] support (reserving the
    /// final failover attempt for a distinct backup chain `route_id` or direct path).
    pub fn evaluate_and_select_with_failover(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        now: Instant,
    ) -> Option<CandidatePath> {
        let mut g = self.inner.write();
        let policy = g.topology.effective_transit_policy_for_exit(exit_id).clone();
        let transit_mode = policy.mode;
        let forbid_direct_udp = policy.forbid_direct_udp;
        let explicit_chains_active = transit_mode != TransitPolicyMode::DirectOnly
            && (!policy.transit_chains.is_empty() || !policy.fallback_to_auto);
        let overlay_reachable = g.overlay_reachable;
        let candidates = g.candidates_by_exit.get(exit_id)?.clone();

        let all_eligible: Vec<CandidatePath> = candidates
            .into_iter()
            .filter(|c| {
                if excluded.contains(&c.id) {
                    return false;
                }
                if !overlay_reachable && is_overlay_mhvf_candidate(c) {
                    return false;
                }
                if require_udp && forbid_direct_udp && c.is_direct {
                    return false;
                }
                c.caps.can_handle(require_udp, true, require_ipv6)
            })
            .collect();

        if all_eligible.is_empty() {
            return None;
        }

        let score_of = |c: &CandidatePath, metrics: &HashMap<String, PathHealthMetrics>| -> (bool, u64) {
            let m = metrics.get(&c.id).cloned().unwrap_or_default();
            let eff_healthy = m.healthy
                || m.last_updated
                    .is_some_and(|t| now.saturating_duration_since(t) >= UNHEALTHY_COOLDOWN);
            (
                eff_healthy,
                m.score_ms(c.policy_rank)
                    .saturating_add(c.cross_zone_penalty_ms),
            )
        };

        // Failover route-diversity narrowing:
        // 1. If the caller reserved the final attempt for a distinct route (`avoid_route_ids`),
        //    prefer healthy candidates on a DIFFERENT chain `route_id` (e.g. Backup chain or
        //    authorized Auto fallback) before trying yet another transport on the same broken chain.
        // 2. Otherwise, when reserving a final failover attempt for Direct in Auto mode (only
        //    when NOT governed by explicit chains!), narrow to healthy Direct candidates.
        let eligible: Vec<CandidatePath> = if !hint.avoid_route_ids.is_empty() {
            let distinct_healthy: Vec<CandidatePath> = all_eligible
                .iter()
                .filter(|c| {
                    let is_avoided = c
                        .failover_route_key()
                        .is_some_and(|rid| hint.avoid_route_ids.contains(rid));
                    !is_avoided && score_of(c, &g.metrics).0
                })
                .cloned()
                .collect();
            if !distinct_healthy.is_empty() {
                distinct_healthy
            } else {
                all_eligible
            }
        } else if hint.prefer_direct_fallback
            && transit_mode == TransitPolicyMode::Auto
            && !explicit_chains_active
        {
            let healthy_direct: Vec<CandidatePath> = all_eligible
                .iter()
                .filter(|c| c.is_direct && score_of(c, &g.metrics).0)
                .cloned()
                .collect();
            if !healthy_direct.is_empty() {
                healthy_direct
            } else {
                all_eligible
            }
        } else {
            all_eligible
        };

        let SelectorInner {
            ref metrics,
            ref mut active_slots,
            ..
        } = *g;

        // Select the highest-priority (lowest `chain_tier`) healthy chain first, then the
        // best-scoring transport within that chain tier!
        // If ALL eligible candidates are marked unhealthy, permit a bounded half-open retry
        // of the least-recently-failed candidate after `ALL_UNHEALTHY_RETRY_COOLDOWN`.
        let best = eligible
            .iter()
            .filter_map(|c| {
                let (healthy, score) = score_of(c, metrics);
                if healthy {
                    Some((c, c.chain_tier, score))
                } else {
                    None
                }
            })
            .min_by_key(|&(_, tier, score)| (tier, score))
            .or_else(|| {
                eligible
                    .iter()
                    .filter_map(|c| {
                        let m = metrics.get(&c.id)?;
                        let updated = m.last_updated?;
                        if now.saturating_duration_since(updated) >= ALL_UNHEALTHY_RETRY_COOLDOWN {
                            Some((
                                c,
                                c.chain_tier,
                                updated,
                                m.score_ms(c.policy_rank)
                                    .saturating_add(c.cross_zone_penalty_ms),
                            ))
                        } else {
                            None
                        }
                    })
                    .min_by_key(|&(_, tier, updated, score)| (tier, updated, score))
                    .map(|(c, tier, _, score)| (c, tier, score))
            })?;

        let slot_key = (exit_id.to_string(), require_udp);
        let chosen_id = match active_slots.get_mut(&slot_key) {
            None => {
                active_slots.insert(
                    slot_key,
                    ActiveSlotState {
                        active_path_id: best.0.id.clone(),
                        challenger_path_id: None,
                        challenger_since: None,
                    },
                );
                best.0.id.clone()
            }
            Some(slot) => {
                // Check if current active path is still eligible and healthy
                let cur_eligible = eligible.iter().find(|c| c.id == slot.active_path_id);
                let cur_status = cur_eligible.map(|c| (c.chain_tier, score_of(c, metrics)));

                match cur_status {
                    Some((cur_tier, (true, cur_score))) => {
                        if best.0.id == slot.active_path_id {
                            slot.challenger_path_id = None;
                            slot.challenger_since = None;
                            slot.active_path_id.clone()
                        } else if best.1 < cur_tier {
                            // A higher-priority chain recovered while traffic was on a backup chain:
                            // enforce bounded recovery hysteresis (`sustain_duration`) before reclaiming.
                            if slot.challenger_path_id.as_deref() == Some(best.0.id.as_str()) {
                                let since = slot.challenger_since.get_or_insert(now);
                                if now.saturating_duration_since(*since)
                                    >= self.hysteresis.sustain_duration
                                {
                                    slot.active_path_id = best.0.id.clone();
                                    slot.challenger_path_id = None;
                                    slot.challenger_since = None;
                                }
                            } else {
                                slot.challenger_path_id = Some(best.0.id.clone());
                                slot.challenger_since = Some(now);
                            }
                            slot.active_path_id.clone()
                        } else if best.1 > cur_tier {
                            // Never let a lower-priority backup chain preempt a healthy primary chain!
                            slot.challenger_path_id = None;
                            slot.challenger_since = None;
                            slot.active_path_id.clone()
                        } else {
                            // Same tier: challenger MUST beat active by >= min_improvement_pct (25%)
                            let threshold = cur_score
                                .saturating_mul(
                                    100u64.saturating_sub(self.hysteresis.min_improvement_pct as u64),
                                )
                                / 100;
                            if best.2 <= threshold {
                                if slot.challenger_path_id.as_deref() == Some(best.0.id.as_str()) {
                                    let since = slot.challenger_since.get_or_insert(now);
                                    if now.saturating_duration_since(*since)
                                        >= self.hysteresis.sustain_duration
                                    {
                                        slot.active_path_id = best.0.id.clone();
                                        slot.challenger_path_id = None;
                                        slot.challenger_since = None;
                                    }
                                } else {
                                    slot.challenger_path_id = Some(best.0.id.clone());
                                    slot.challenger_since = Some(now);
                                }
                            } else {
                                // Margin < 25%: reset challenger so transient blips don't accumulate
                                slot.challenger_path_id = None;
                                slot.challenger_since = None;
                            }
                            slot.active_path_id.clone()
                        }
                    }
                    _ => {
                        // Active path became unhealthy, excluded on failover, or removed by policy -> immediate failover!
                        slot.active_path_id = best.0.id.clone();
                        slot.challenger_path_id = None;
                        slot.challenger_since = None;
                        slot.active_path_id.clone()
                    }
                }
            }
        };

        eligible.into_iter().find(|c| c.id == chosen_id)
    }

    /// Evaluate and bind a sticky flow returning an explicit [`SmartRouteDecision`] that
    /// distinguishes missing smart-route topology (`NoPolicy`) from strict policy denial (`Denied`).
    pub fn bind_sticky_flow_decision(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        now: Instant,
    ) -> SmartRouteDecision {
        let empty = HashSet::new();
        self.bind_sticky_flow_decision_with_options(
            exit_id,
            require_udp,
            require_ipv6,
            &empty,
            false,
            now,
        )
    }

    /// Evaluate and bind a sticky flow with explicit [`SmartRouteDecision`] and failover options.
    pub fn bind_sticky_flow_decision_with_options(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        prefer_direct_fallback: bool,
        now: Instant,
    ) -> SmartRouteDecision {
        let governed = {
            let g = self.inner.read();
            g.candidates_by_exit.contains_key(exit_id)
                || g.topology.visible_exits.iter().any(|e| e.node_id == exit_id)
        };
        if !governed {
            return SmartRouteDecision::NoPolicy;
        }
        if let Some(binding) = self.bind_sticky_flow_with_options(
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            prefer_direct_fallback,
            now,
        ) {
            return SmartRouteDecision::Selected(binding);
        }
        let g = self.inner.read();
        let policy = g.topology.effective_transit_policy_for_exit(exit_id);
        let reason = if policy.mode != TransitPolicyMode::DirectOnly && !policy.fallback_to_auto {
            format!(
                "strict transit chain policy denied exit '{exit_id}': no eligible healthy transit chain and fallback_to_auto=false"
            )
        } else if !g.topology.allow_direct_exit {
            format!(
                "transit policy denied exit '{exit_id}': allow_direct_exit=false and no eligible healthy entry relay"
            )
        } else if require_udp && policy.forbid_direct_udp {
            format!(
                "transit policy denied UDP for exit '{exit_id}': forbid_direct_udp=true and no eligible UDP relay"
            )
        } else {
            format!("no eligible healthy path available for exit '{exit_id}'")
        };
        SmartRouteDecision::Denied(reason)
    }

    /// Create a sticky binding for a newly initiated TCP/UDP flow.
    /// Once bound, this flow stays on its selected path even if a better path wins hysteresis later.
    pub fn bind_sticky_flow(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        now: Instant,
    ) -> Option<StickyFlowBinding> {
        let empty = HashSet::new();
        self.bind_sticky_flow_excluding(exit_id, require_udp, require_ipv6, &empty, now)
    }

    /// Create a sticky binding while excluding already-failed candidate IDs in `excluded`.
    pub fn bind_sticky_flow_excluding(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        now: Instant,
    ) -> Option<StickyFlowBinding> {
        self.bind_sticky_flow_with_options(
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            false,
            now,
        )
    }

    /// Create a sticky binding with optional `prefer_direct_fallback` for final-attempt failover.
    pub fn bind_sticky_flow_with_options(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        prefer_direct_fallback: bool,
        now: Instant,
    ) -> Option<StickyFlowBinding> {
        let hint = SmartFailoverHint {
            prefer_direct_fallback,
            avoid_route_ids: HashSet::new(),
        };
        self.bind_sticky_flow_with_failover(
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            &hint,
            now,
        )
    }

    /// Create a sticky binding with rich [`SmartFailoverHint`] route-diversity options.
    pub fn bind_sticky_flow_with_failover(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        now: Instant,
    ) -> Option<StickyFlowBinding> {
        let path = self.evaluate_and_select_with_failover(
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            hint,
            now,
        )?;
        let mut g = self.inner.write();
        g.next_flow_id = g.next_flow_id.saturating_add(1);
        Some(StickyFlowBinding {
            flow_id: g.next_flow_id,
            path,
            credential_rev: g.topology.credential_rev,
            user_token: g.topology.user_vpn_token,
            bound_at: now,
        })
    }

    /// Return clean UI summary for `exit_id` (TCP primary path).
    ///
    /// Exposes ONLY real `measured_rtt_ms` (`None` until an actual probe or dial succeeds).
    pub fn selected_path_summary(&self, exit_id: &str) -> Option<SelectedPathSummary> {
        let now = Instant::now();
        let chosen = self.evaluate_and_select(exit_id, false, false, now)?;
        let g = self.inner.read();
        let rtt_ms = g.metrics.get(&chosen.id).and_then(|m| m.measured_rtt_ms);
        Some(SelectedPathSummary {
            exit_id: chosen.exit_id,
            entry_id: chosen.entry_id,
            entry_name: chosen.entry_name,
            protocol: chosen.protocol,
            rtt_ms,
            mode: chosen.mode_label,
            hop_names: chosen.hop_names,
            chain_name: chosen.chain_name,
        })
    }

    pub fn all_selected_summaries(&self) -> Vec<SelectedPathSummary> {
        let exit_ids: Vec<String> = self
            .inner
            .read()
            .topology
            .visible_exits
            .iter()
            .map(|e| e.node_id.clone())
            .collect();
        exit_ids
            .into_iter()
            .filter_map(|id| self.selected_path_summary(&id))
            .collect()
    }
}

pub(crate) fn is_overlay_mhvf_candidate(c: &CandidatePath) -> bool {
    match &c.kind {
        CandidatePathKind::DirectOverlayMhvf { overlay_addr, .. } => {
            is_mesh_overlay_ip(overlay_addr.ip())
        }
        CandidatePathKind::EntryTransit { entry_endpoint, .. } => {
            entry_endpoint.protocol.eq_ignore_ascii_case("mhvf1")
                && entry_endpoint
                    .host
                    .parse::<IpAddr>()
                    .is_ok_and(is_mesh_overlay_ip)
        }
        CandidatePathKind::ChainTransit { hop0_endpoint, .. } => {
            hop0_endpoint.protocol.eq_ignore_ascii_case("mhvf1")
                && hop0_endpoint
                    .host
                    .parse::<IpAddr>()
                    .is_ok_and(is_mesh_overlay_ip)
        }
        CandidatePathKind::DirectExitEndpoint { .. } => false,
    }
}

fn protocol_rank(protocol: &str, order: &[String]) -> u32 {
    if order.is_empty() {
        return match protocol {
            "mhvf1" | "wireguard" => 0,
            "hysteria2" => 1,
            "vless-reality" => 2,
            "ss2022" => 3,
            _ => 10,
        };
    }
    order
        .iter()
        .position(|p| p.eq_ignore_ascii_case(protocol))
        .map(|i| i as u32)
        .unwrap_or(50)
}

fn caps_for_endpoint(ep: &VpnProtocolEndpoint, native_l3: bool) -> TransportCaps {
    let max_udp = match ep.protocol.to_ascii_lowercase().as_str() {
        "hysteria2" => 1200,
        "wireguard" => 1232,
        _ => 1400,
    };
    TransportCaps {
        tcp: true,
        udp: ep.supports_udp,
        domain_dst: !ep.protocol.eq_ignore_ascii_case("wireguard"),
        ipv4: true,
        ipv6: ep.supports_ipv6,
        max_udp_payload: if ep.supports_udp { max_udp } else { 0 },
        half_close: true,
        native_l3,
    }
}

fn is_partitioned_region(code: &str) -> bool {
    code.eq_ignore_ascii_case("CN")
}

/// Returns `true` in `TransitPolicyMode::Auto` when dialing `exit` directly crosses a
/// mainland/partitioned boundary (e.g. `"CN"` <-> non-`"CN"`) AND at least one online
/// granted Entry exists in the client's region with at least one endpoint.
pub fn is_cross_zone_penalized_direct(
    topology: &VpnTopologySnapshot,
    exit: &VpnExitNodeInfo,
) -> bool {
    let policy = topology.effective_transit_policy_for_exit(&exit.node_id);
    if policy.mode != TransitPolicyMode::Auto {
        return false;
    }
    let Some(client_region) = topology
        .client_region_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let exit_region = exit.region_code.trim();
    if exit_region.is_empty() || exit_region.eq_ignore_ascii_case(client_region) {
        return false;
    }
    if is_partitioned_region(client_region) == is_partitioned_region(exit_region) {
        return false;
    }
    topology.granted_entries.iter().any(|entry| {
        entry.online
            && !entry.endpoints.is_empty()
            && entry.region_code.trim().eq_ignore_ascii_case(client_region)
    })
}

fn build_candidates_for_exit(
    topology: &VpnTopologySnapshot,
    exit: &VpnExitNodeInfo,
) -> Vec<CandidatePath> {
    let policy = topology.effective_transit_policy_for_exit(&exit.node_id);
    let mut out = Vec::new();
    let overlay_ip: Option<IpAddr> = exit.overlay_ip.parse().ok();
    let exit_overlay_addr = overlay_ip.map(|ip| SocketAddr::new(ip, exit.flow_port));
    let cross_zone_direct = is_cross_zone_penalized_direct(topology, exit);
    let direct_cross_zone_penalty = if cross_zone_direct {
        CROSS_ZONE_DIRECT_PENALTY_MS
    } else {
        0
    };
    let client_region = topology
        .client_region_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // DirectOnly explicitly forbids transit chains and must ALWAYS build direct candidates
    // (when `allow_direct_exit == true`), even if a saved policy carries `fallback_to_auto == false`.
    let is_direct_only = policy.mode == TransitPolicyMode::DirectOnly;
    let explicit_chains_active =
        !is_direct_only && (!policy.transit_chains.is_empty() || !policy.fallback_to_auto);

    // 0. Explicit Multi-Hop Transit Chains (Primary -> Backup priority tiers)
    if !is_direct_only && !policy.transit_chains.is_empty() {
        let mut matched_chains: Vec<&VpnTransitChainSpec> = policy
            .transit_chains
            .iter()
            .filter(|chain| {
                if chain.client_regions.is_empty() {
                    true
                } else if let Some(cr) = client_region {
                    chain
                        .client_regions
                        .iter()
                        .any(|r| r.trim().eq_ignore_ascii_case(cr))
                } else {
                    // Unresolved client region never matches region-scoped strict chains!
                    false
                }
            })
            .collect();
        matched_chains.sort_by_key(|c| c.priority);

        for chain in matched_chains {
            if chain.hop_node_ids.is_empty() || chain.hop_node_ids.len() > MAX_TRANSIT_CHAIN_HOPS {
                continue;
            }
            let mut seen_hops = HashSet::with_capacity(chain.hop_node_ids.len());
            let mut hop_infos: Vec<&VpnEntryNodeInfo> =
                Vec::with_capacity(chain.hop_node_ids.len());
            let mut complete_and_online = true;
            for hid in &chain.hop_node_ids {
                if hid == &exit.node_id || !seen_hops.insert(hid.as_str()) {
                    complete_and_online = false;
                    break;
                }
                match topology
                    .granted_entries
                    .iter()
                    .find(|e| e.node_id == *hid && e.online)
                {
                    Some(info) => hop_infos.push(info),
                    None => {
                        complete_and_online = false;
                        break;
                    }
                }
            }
            if !complete_and_online {
                continue;
            }
            let hop0 = hop_infos[0];
            let Ok(hop0_ip) = hop0.overlay_ip.parse::<IpAddr>() else {
                continue;
            };
            let hop0_overlay_addr = SocketAddr::new(hop0_ip, hop0.flow_port);
            let hop_names: Vec<String> = hop_infos.iter().map(|h| h.name.clone()).collect();
            let route_id = compute_transit_route_id(
                &topology.tenant_id,
                policy.policy_rev,
                &chain.hop_node_ids,
                &exit.node_id,
            );
            let tier = chain.priority.min(u32::MAX - 1);

            for ep in &hop0.endpoints {
                if !policy.protocol_order.is_empty()
                    && policy.mode == TransitPolicyMode::PinChain
                    && !policy
                        .protocol_order
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&ep.protocol))
                {
                    continue;
                }
                let pr = protocol_rank(&ep.protocol, &policy.protocol_order);
                let mut caps = caps_for_endpoint(ep, false);
                // ChainUdp rides inside hop-0 TCP (either MHVF1 or outer Entry TCP tunnel),
                // so UDP is supported whenever TCP + MHVF1 UDP framing is available.
                caps.udp = true;
                caps.domain_dst = true;
                if caps.max_udp_payload == 0 {
                    caps.max_udp_payload = crate::flow_proto::MHVF_MAX_UDP_PAYLOAD as u16;
                }
                out.push(CandidatePath {
                    id: format!(
                        "chain:{}:{}:{}:{}:{}:{}",
                        exit.node_id,
                        route_id,
                        policy.policy_rev,
                        hop0.node_id,
                        ep.protocol,
                        ep.port
                    ),
                    exit_id: exit.node_id.clone(),
                    entry_id: Some(hop0.node_id.clone()),
                    entry_name: Some(hop0.name.clone()),
                    protocol: ep.protocol.clone(),
                    is_direct: false,
                    mode_label: "chain".to_string(),
                    caps,
                    kind: CandidatePathKind::ChainTransit {
                        exit_id: exit.node_id.clone(),
                        route_id: route_id.clone(),
                        policy_rev: policy.policy_rev,
                        chain_name: chain.name.clone(),
                        chain_priority: chain.priority,
                        hop_node_ids: chain.hop_node_ids.clone(),
                        hop_names: hop_names.clone(),
                        hop0_endpoint: ep.clone(),
                        hop0_overlay_addr,
                    },
                    policy_rank: pr,
                    chain_tier: tier,
                    hop_names: hop_names.clone(),
                    chain_name: Some(chain.name.clone()),
                    cross_zone_penalty_ms: 0,
                });
            }
        }
    }

    // Strict fail-closed: when `fallback_to_auto == false`, NEVER add auto direct or
    // auto 2-hop entry fallback candidates!
    if explicit_chains_active && !policy.fallback_to_auto {
        return out;
    }

    let fallback_tier = if explicit_chains_active { u32::MAX } else { 0 };

    let allow_direct = topology.allow_direct_exit
        && matches!(
            policy.mode,
            TransitPolicyMode::Auto | TransitPolicyMode::DirectOnly
        );
    let allow_entries = !matches!(policy.mode, TransitPolicyMode::DirectOnly);

    let mode_str = match policy.mode {
        TransitPolicyMode::Auto => "auto",
        TransitPolicyMode::PinChain => "pin_chain",
        TransitPolicyMode::DirectOnly => "direct_only",
    };

    // 1. Direct -> Exit paths
    if allow_direct {
        if let Some(ov_addr) = exit_overlay_addr {
            let pr = protocol_rank("mhvf1", &policy.protocol_order);
            out.push(CandidatePath {
                id: format!("direct:{}:mhvf1", exit.node_id),
                exit_id: exit.node_id.clone(),
                entry_id: None,
                entry_name: None,
                protocol: "mhvf1".to_string(),
                is_direct: true,
                mode_label: if policy.mode == TransitPolicyMode::DirectOnly {
                    "direct_only".to_string()
                } else {
                    "direct".to_string()
                },
                caps: TransportCaps {
                    tcp: true,
                    udp: true,
                    domain_dst: true,
                    ipv4: true,
                    ipv6: exit.supports_ipv6,
                    max_udp_payload: crate::flow_proto::MHVF_MAX_UDP_PAYLOAD as u16,
                    half_close: true,
                    native_l3: true,
                },
                kind: CandidatePathKind::DirectOverlayMhvf {
                    exit_id: exit.node_id.clone(),
                    overlay_addr: ov_addr,
                },
                policy_rank: pr,
                chain_tier: fallback_tier,
                hop_names: Vec::new(),
                chain_name: None,
                cross_zone_penalty_ms: direct_cross_zone_penalty,
            });
        }

        for ep in &exit.direct_endpoints {
            let pr = protocol_rank(&ep.protocol, &policy.protocol_order);
            out.push(CandidatePath {
                id: format!("direct:{}:{}:{}", exit.node_id, ep.protocol, ep.port),
                exit_id: exit.node_id.clone(),
                entry_id: None,
                entry_name: None,
                protocol: ep.protocol.clone(),
                is_direct: true,
                mode_label: if policy.mode == TransitPolicyMode::DirectOnly {
                    "direct_only".to_string()
                } else {
                    "direct".to_string()
                },
                caps: caps_for_endpoint(ep, ep.protocol.eq_ignore_ascii_case("wireguard")),
                kind: CandidatePathKind::DirectExitEndpoint {
                    exit_id: exit.node_id.clone(),
                    endpoint: ep.clone(),
                },
                policy_rank: pr,
                chain_tier: fallback_tier,
                hop_names: Vec::new(),
                chain_name: None,
                cross_zone_penalty_ms: direct_cross_zone_penalty,
            });
        }
    }

    // 2. 2-Hop Entry Transit paths: Client -> [Granted Entry] -> [MHVF1 over Mesh WG] -> [Exit]
    if allow_entries {
        if let Some(ov_addr) = exit_overlay_addr {
            for entry in &topology.granted_entries {
                if !entry.online {
                    continue;
                }
                if policy.mode == TransitPolicyMode::PinChain
                    && !policy.pinned_entries.is_empty()
                    && !policy.pinned_entries.iter().any(|id| id == &entry.node_id)
                {
                    continue;
                }
                let entry_rank = if policy.pinned_entries.is_empty() {
                    0
                } else {
                    policy
                        .pinned_entries
                        .iter()
                        .position(|id| id == &entry.node_id)
                        .map(|i| i as u32)
                        .unwrap_or(5)
                };

                for ep in &entry.endpoints {
                    if !policy.protocol_order.is_empty()
                        && policy.mode == TransitPolicyMode::PinChain
                        && !policy
                            .protocol_order
                            .iter()
                            .any(|p| p.eq_ignore_ascii_case(&ep.protocol))
                    {
                        continue;
                    }
                    let pr = entry_rank * 4 + protocol_rank(&ep.protocol, &policy.protocol_order);
                    let entry_cross_zone_penalty = if cross_zone_direct {
                        let entry_reg = entry.region_code.trim();
                        if let Some(cr) = client_region
                            && !entry_reg.is_empty()
                            && is_partitioned_region(cr) != is_partitioned_region(entry_reg)
                        {
                            CROSS_ZONE_OUT_OF_ZONE_ENTRY_PENALTY_MS
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    out.push(CandidatePath {
                        id: format!(
                            "relay:{}:{}:{}:{}",
                            exit.node_id, entry.node_id, ep.protocol, ep.port
                        ),
                        exit_id: exit.node_id.clone(),
                        entry_id: Some(entry.node_id.clone()),
                        entry_name: Some(entry.name.clone()),
                        protocol: ep.protocol.clone(),
                        is_direct: false,
                        mode_label: if policy.mode == TransitPolicyMode::PinChain {
                            "pin_chain".to_string()
                        } else if mode_str == "auto" {
                            "relay".to_string()
                        } else {
                            mode_str.to_string()
                        },
                        caps: caps_for_endpoint(ep, false),
                        kind: CandidatePathKind::EntryTransit {
                            exit_id: exit.node_id.clone(),
                            entry_id: entry.node_id.clone(),
                            entry_name: entry.name.clone(),
                            entry_endpoint: ep.clone(),
                            exit_overlay_addr: ov_addr,
                        },
                        policy_rank: pr,
                        chain_tier: fallback_tier,
                        hop_names: Vec::new(),
                        chain_name: None,
                        cross_zone_penalty_ms: entry_cross_zone_penalty,
                    });
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_topology(policy: AdminTransitPolicy) -> VpnTopologySnapshot {
        VpnTopologySnapshot {
            tenant_id: "t-test".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-us".into(),
                name: "US Exit".into(),
                overlay_ip: "100.64.0.20".into(),
                flow_port: 18443,
                region_code: "US".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(180),
                supports_ipv6: false,
                direct_endpoints: vec![],
            }],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-hk".into(),
                name: "HK Entry".into(),
                overlay_ip: "100.64.0.10".into(),
                flow_port: 18443,
                region_code: "HK".into(),
                online: true,
                rtt_ms: Some(30),
                endpoints: vec![
                    VpnProtocolEndpoint {
                        protocol: "hysteria2".into(),
                        host: "198.51.100.1".into(),
                        port: 8443,
                        sni: Some("hk.example.com".into()),
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: true,
                    },
                    VpnProtocolEndpoint {
                        protocol: "vless-reality".into(),
                        host: "198.51.100.1".into(),
                        port: 443,
                        sni: Some("www.apple.com".into()),
                        public_key: Some("pk".into()),
                        short_id: Some("0102".into()),
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: true,
                    },
                ],
            }],
            allow_direct_exit: true,
            transit_policy: policy,
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x33u8; 32],
            credential_rev: 9,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        }
    }

    #[test]
    fn smart_path_hysteresis_sticky_flow_and_policy_enforcement() {
        let sel = SmartPathSelector::new(HysteresisConfig {
            min_improvement_pct: 25,
            sustain_duration: Duration::from_secs(20),
        });
        sel.update_topology(test_topology(AdminTransitPolicy::default()));

        let t0 = Instant::now();
        let direct_id = "direct:exit-us:mhvf1";
        let relay_hy2 = "relay:exit-us:entry-hk:hysteria2:8443";
        let relay_vless = "relay:exit-us:entry-hk:vless-reality:443";

        // Initial RTTs: Direct=100ms, Relay Hy2=120ms, Relay VLESS=130ms -> Direct wins
        sel.set_metrics(direct_id, Some(100), 0, true, t0);
        sel.set_metrics(relay_hy2, Some(120), 0, true, t0);
        sel.set_metrics(relay_vless, Some(130), 0, true, t0);

        let flow1 = sel.bind_sticky_flow("exit-us", false, false, t0).unwrap();
        assert_eq!(flow1.path.id, direct_id);

        // Relay Hy2 improves to 85ms (only 15% better than 100ms, < 25% threshold) -> MUST NOT switch!
        let t1 = t0 + Duration::from_secs(5);
        sel.set_metrics(relay_hy2, Some(85), 0, true, t1);
        assert_eq!(
            sel.evaluate_and_select("exit-us", false, false, t1).unwrap().id,
            direct_id
        );

        // Relay Hy2 improves to 60ms (40% better, >= 25% threshold), starts challenger clock at t2
        let t2 = t0 + Duration::from_secs(10);
        sel.set_metrics(relay_hy2, Some(60), 0, true, t2);
        assert_eq!(
            sel.evaluate_and_select("exit-us", false, false, t2).unwrap().id,
            direct_id
        );
        // At t2 + 10s (< 20s sustain), still holds active Direct path
        assert_eq!(
            sel.evaluate_and_select("exit-us", false, false, t2 + Duration::from_secs(10))
                .unwrap()
                .id,
            direct_id
        );

        // At t2 + 21s (>= 20s sustained >= 25% improvement), switches NEW flows to Relay Hy2!
        let t3 = t2 + Duration::from_secs(21);
        let flow2 = sel.bind_sticky_flow("exit-us", false, false, t3).unwrap();
        assert_eq!(flow2.path.id, relay_hy2);
        // Existing flow1 remains sticky on direct_id!
        assert_eq!(flow1.path.id, direct_id);

        let summary = sel.selected_path_summary("exit-us").unwrap();
        assert_eq!(summary.entry_id.as_deref(), Some("entry-hk"));
        assert_eq!(summary.entry_name.as_deref(), Some("HK Entry"));
        assert_eq!(summary.protocol, "hysteria2");
        assert_eq!(summary.mode, "relay");

        // Active path fails -> immediate failover to healthy VLESS/Direct without waiting 20s!
        let t4 = t3 + Duration::from_secs(1);
        sel.mark_unhealthy(relay_hy2, t4);
        let failover = sel.evaluate_and_select("exit-us", false, false, t4).unwrap();
        assert_ne!(failover.id, relay_hy2);

        // Admin policy: forbid_direct_udp forces UDP to relay even when direct TCP is faster
        let mut udp_policy = AdminTransitPolicy::default();
        udp_policy.forbid_direct_udp = true;
        sel.update_topology(test_topology(udp_policy));
        sel.set_metrics(direct_id, Some(20), 0, true, t4);
        sel.set_metrics(relay_hy2, Some(80), 0, true, t4);
        let tcp_path = sel.evaluate_and_select("exit-us", false, false, t4).unwrap();
        let udp_path = sel.evaluate_and_select("exit-us", true, false, t4).unwrap();
        assert_eq!(tcp_path.id, direct_id);
        assert!(!udp_path.is_direct);
    }

    #[test]
    fn userspace_overlay_skips_mhvf1_and_policy_change_switches_immediately() {
        let sel = SmartPathSelector::new(HysteresisConfig {
            min_improvement_pct: 25,
            sustain_duration: Duration::from_secs(20),
        });

        let mut topo = test_topology(AdminTransitPolicy {
            mode: TransitPolicyMode::Auto,
            pinned_entries: vec![],
            protocol_order: vec!["hysteria2".into(), "vless-reality".into()],
            forbid_direct_udp: false,
            ..AdminTransitPolicy::default()
        });
        topo.visible_exits[0].direct_endpoints = vec![
            VpnProtocolEndpoint {
                protocol: "vless-reality".into(),
                host: "203.0.113.10".into(),
                port: 443,
                sni: Some("www.apple.com".into()),
                public_key: Some("pk".into()),
                short_id: Some("0102".into()),
                server_ipsk_b64: None,
                obfs: None,
                obfs_password: None,
                alpn: vec![],
                skip_cert_verify: false,
                supports_ipv6: false,
                supports_udp: true,
            },
            VpnProtocolEndpoint {
                protocol: "hysteria2".into(),
                host: "203.0.113.10".into(),
                port: 8443,
                sni: Some("exit.example.com".into()),
                public_key: None,
                short_id: None,
                server_ipsk_b64: None,
                obfs: Some("salamander".into()),
                obfs_password: Some("pw".into()),
                alpn: vec![],
                skip_cert_verify: true,
                supports_ipv6: false,
                supports_udp: true,
            },
        ];
        // Also add an overlay-IP mhvf1 entry endpoint that must be excluded when overlay is unreachable.
        topo.granted_entries[0].endpoints.push(VpnProtocolEndpoint {
            protocol: "mhvf1".into(),
            host: "100.64.0.10".into(),
            port: 18443,
            sni: None,
            public_key: None,
            short_id: None,
            server_ipsk_b64: None,
            obfs: None,
            obfs_password: None,
            alpn: vec![],
            skip_cert_verify: false,
            supports_ipv6: false,
            supports_udp: true,
        });

        sel.update_topology(topo.clone());
        let t0 = Instant::now();

        // Userspace overlay without OS TUN or netstack dialer: MUST skip DirectOverlayMhvf
        // AND overlay-IP mhvf1 entry transit even when DirectOverlayMhvf has lower RTT!
        sel.set_overlay_reachable(false);
        sel.set_metrics("direct:exit-us:mhvf1", Some(5), 0, true, t0);
        sel.set_metrics("relay:exit-us:entry-hk:mhvf1:18443", Some(10), 0, true, t0);
        sel.set_metrics("direct:exit-us:hysteria2:8443", Some(90), 0, true, t0);
        sel.set_metrics("direct:exit-us:vless-reality:443", Some(120), 0, true, t0);
        sel.set_metrics("relay:exit-us:entry-hk:hysteria2:8443", Some(150), 0, true, t0);
        sel.set_metrics("relay:exit-us:entry-hk:vless-reality:443", Some(160), 0, true, t0);

        let first = sel.evaluate_and_select("exit-us", false, false, t0).unwrap();
        assert_eq!(first.id, "direct:exit-us:hysteria2:8443");

        // Excluding active candidate fails over immediately to vless-reality (bypassing 20s hysteresis)!
        let mut excluded = std::collections::HashSet::new();
        excluded.insert(first.id.clone());
        let second = sel
            .evaluate_and_select_excluding("exit-us", false, false, &excluded, t0)
            .unwrap();
        assert_eq!(second.id, "direct:exit-us:vless-reality:443");

        // Even when all public endpoints are excluded, unreachable overlay mhvf1 candidates
        // MUST NOT be selected when overlay_reachable == false!
        excluded.insert(second.id.clone());
        excluded.insert("relay:exit-us:entry-hk:hysteria2:8443".into());
        excluded.insert("relay:exit-us:entry-hk:vless-reality:443".into());
        assert!(
            sel.evaluate_and_select_excluding("exit-us", false, false, &excluded, t0)
                .is_none(),
            "unreachable overlay mhvf1 candidates must not be selected when overlay is unreachable"
        );

        // Admin updates protocol_order -> MUST take effect immediately without 20s hysteresis!
        let mut topo2 = topo;
        topo2.transit_policy.protocol_order = vec!["vless-reality".into(), "hysteria2".into()];
        sel.update_topology(topo2);
        sel.set_metrics("direct:exit-us:hysteria2:8443", Some(90), 0, true, t0);
        sel.set_metrics("direct:exit-us:vless-reality:443", Some(90), 0, true, t0);
        let after_policy = sel
            .evaluate_and_select("exit-us", false, false, t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(after_policy.id, "direct:exit-us:vless-reality:443");

        // Re-enabling overlay reachability allows selecting fast DirectOverlayMhvf again!
        sel.set_overlay_reachable(true);
        let after_overlay = sel
            .evaluate_and_select_excluding("exit-us", false, false, &excluded, t0 + Duration::from_secs(2))
            .unwrap();
        assert_eq!(after_overlay.id, "direct:exit-us:mhvf1");
    }

    fn zone_aware_topology(
        client_region_code: Option<&str>,
        exit_region: &str,
        policy: AdminTransitPolicy,
    ) -> VpnTopologySnapshot {
        VpnTopologySnapshot {
            tenant_id: "t-zone".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-jp".into(),
                name: "hyonix-tokyo".into(),
                overlay_ip: "100.64.0.21".into(),
                flow_port: 18443,
                region_code: exit_region.into(),
                region_label: None,
                online: true,
                rtt_ms: Some(70),
                supports_ipv6: false,
                direct_endpoints: vec![VpnProtocolEndpoint {
                    protocol: "vless-reality".into(),
                    host: "203.0.113.21".into(),
                    port: 18445,
                    sni: Some("www.apple.com".into()),
                    public_key: Some("pk-exit".into()),
                    short_id: Some("0102".into()),
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
            }],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-cn-gz".into(),
                name: "po0-gz".into(),
                overlay_ip: "100.64.0.11".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(20),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "vless-reality".into(),
                    host: "198.51.100.11".into(),
                    port: 18445,
                    sni: Some("www.apple.com".into()),
                    public_key: Some("pk-entry".into()),
                    short_id: Some("0304".into()),
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
            }],
            allow_direct_exit: true,
            transit_policy: policy,
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x77u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: client_region_code.map(str::to_string),
        }
    }

    #[test]
    fn zone_aware_cn_to_jp_prefers_same_zone_cn_entry_on_packet_one() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let topo = zone_aware_topology(Some("CN"), "JP", AdminTransitPolicy::default());
        assert!(is_cross_zone_penalized_direct(&topo, &topo.visible_exits[0]));
        sel.update_topology(topo);

        let t0 = Instant::now();
        // Zero active probes run yet: packet #1 must immediately choose same-zone CN Entry (`po0-gz`)
        // instead of direct CN -> JP even though direct exit RTT hint (70ms) is small!
        let first = sel.evaluate_and_select("exit-jp", false, false, t0).unwrap();
        assert!(!first.is_direct, "expected CN Entry transit, got {}", first.id);
        assert_eq!(first.entry_id.as_deref(), Some("entry-cn-gz"));
        assert_eq!(first.entry_name.as_deref(), Some("po0-gz"));
        assert_eq!(first.cross_zone_penalty_ms, 0);

        // Even if direct exit probes slightly lower raw RTT (50ms) than CN Entry (90ms),
        // cross-zone direct penalty (+400ms) keeps CN Entry strongly preferred!
        sel.set_metrics("direct:exit-jp:mhvf1", Some(50), 0, true, t0);
        sel.set_metrics("direct:exit-jp:vless-reality:18445", Some(50), 0, true, t0);
        sel.set_metrics(
            "relay:exit-jp:entry-cn-gz:vless-reality:18445",
            Some(90),
            0,
            true,
            t0,
        );
        let after_probe = sel
            .evaluate_and_select("exit-jp", false, false, t0 + Duration::from_secs(30))
            .unwrap();
        assert_eq!(after_probe.entry_id.as_deref(), Some("entry-cn-gz"));
    }

    #[test]
    fn zone_aware_overseas_and_same_region_prefer_direct_without_penalty() {
        let t0 = Instant::now();
        for client_region in ["JP", "US"] {
            let sel = SmartPathSelector::new(HysteresisConfig::default());
            let topo = zone_aware_topology(Some(client_region), "JP", AdminTransitPolicy::default());
            assert!(
                !is_cross_zone_penalized_direct(&topo, &topo.visible_exits[0]),
                "{client_region} -> JP must not incur CN cross-zone penalty"
            );
            sel.update_topology(topo);
            sel.set_metrics("direct:exit-jp:mhvf1", Some(35), 0, true, t0);
            sel.set_metrics(
                "relay:exit-jp:entry-cn-gz:vless-reality:18445",
                Some(120),
                0,
                true,
                t0,
            );
            let chosen = sel.evaluate_and_select("exit-jp", false, false, t0).unwrap();
            assert!(
                chosen.is_direct,
                "{client_region} -> JP should prefer direct, got {}",
                chosen.id
            );
            assert_eq!(chosen.cross_zone_penalty_ms, 0);
        }
    }

    #[test]
    fn zone_aware_direct_only_policy_overrides_cross_zone_preference() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let policy = AdminTransitPolicy {
            mode: TransitPolicyMode::DirectOnly,
            pinned_entries: vec![],
            protocol_order: vec![],
            forbid_direct_udp: false,
            ..AdminTransitPolicy::default()
        };
        let topo = zone_aware_topology(Some("CN"), "JP", policy);
        assert!(!is_cross_zone_penalized_direct(&topo, &topo.visible_exits[0]));
        sel.update_topology(topo);

        let chosen = sel
            .evaluate_and_select("exit-jp", false, false, Instant::now())
            .unwrap();
        assert!(chosen.is_direct);
        assert_eq!(chosen.mode_label, "direct_only");
        assert_eq!(chosen.cross_zone_penalty_ms, 0);
    }

    #[test]
    fn zone_aware_cn_entry_failure_gracefully_fails_back_to_direct() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let topo = zone_aware_topology(Some("CN"), "JP", AdminTransitPolicy::default());
        sel.update_topology(topo);

        let t0 = Instant::now();
        let entry_path = sel.evaluate_and_select("exit-jp", false, false, t0).unwrap();
        assert_eq!(entry_path.entry_id.as_deref(), Some("entry-cn-gz"));

        // Mark all CN Entry candidates unhealthy -> Direct must immediately take over as fallback!
        let t1 = t0 + Duration::from_secs(1);
        sel.mark_unhealthy(&entry_path.id, t1);
        let fallback = sel.evaluate_and_select("exit-jp", false, false, t1).unwrap();
        assert!(
            fallback.is_direct,
            "expected Direct fallback when all same-zone Entries are unhealthy, got {}",
            fallback.id
        );
    }

    #[test]
    fn explicit_chain_primary_to_backup_failover_strict_denial_and_real_measured_rtt() {
        use crate::topology::VpnTransitChainSpec;

        let mk_entry = |id: &str, name: &str, ip: &str| VpnEntryNodeInfo {
            node_id: id.into(),
            name: name.into(),
            overlay_ip: ip.into(),
            flow_port: 18443,
            region_code: "CN".into(),
            online: true,
            rtt_ms: None,
            endpoints: vec![VpnProtocolEndpoint {
                protocol: "mhvf1".into(),
                host: ip.into(),
                port: 18443,
                sni: None,
                public_key: None,
                short_id: None,
                server_ipsk_b64: None,
                obfs: None,
                obfs_password: None,
                alpn: vec![],
                skip_cert_verify: false,
                supports_ipv6: false,
                supports_udp: true,
            }],
        };

        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let mut exit_policies = std::collections::BTreeMap::new();
        exit_policies.insert(
            "exit-jp".to_string(),
            AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["mhvf1".into()],
                forbid_direct_udp: false,
                transit_chains: vec![
                    VpnTransitChainSpec {
                        name: "广州 PO0 主线".into(),
                        hop_node_ids: vec!["hop0-gz".into(), "hop1-hk".into(), "hop2-jp".into()],
                        client_regions: vec!["CN".into()],
                        priority: 0,
                    },
                    VpnTransitChainSpec {
                        name: "沪日 IPLC 备线".into(),
                        hop_node_ids: vec!["hop0-sh".into(), "hop1-hk".into()],
                        client_regions: vec!["CN".into()],
                        priority: 1,
                    },
                ],
                fallback_to_auto: false,
                policy_rev: 12,
            },
        );

        let topo = VpnTopologySnapshot {
            tenant_id: "tid-chain".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-jp".into(),
                name: "hyonix-tokyo".into(),
                overlay_ip: "100.64.0.99".into(),
                flow_port: 18443,
                region_code: "JP".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(30),
                supports_ipv6: false,
                direct_endpoints: vec![],
            }],
            granted_entries: vec![
                mk_entry("hop0-gz", "po0-gz", "100.64.0.10"),
                mk_entry("hop1-hk", "po0-hk", "100.64.0.11"),
                mk_entry("hop2-jp", "hyonix-hk", "100.64.0.12"),
                mk_entry("hop0-sh", "iplc-sh", "100.64.0.13"),
            ],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: exit_policies,
            user_vpn_token: [0x55u8; 32],
            credential_rev: 4,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        };

        sel.update_topology(topo);
        let t0 = Instant::now();

        // 1. Primary chain (priority 0) selected first; BEFORE any real probe,
        //    SelectedPathSummary.rtt_ms MUST be None (NEVER hardcoded 85ms seed!).
        let primary = sel.evaluate_and_select("exit-jp", false, false, t0).unwrap();
        assert_eq!(primary.mode_label, "chain");
        assert_eq!(primary.entry_id.as_deref(), Some("hop0-gz"));
        let sum0 = sel.selected_path_summary("exit-jp").unwrap();
        assert_eq!(sum0.rtt_ms, None, "unprobed path MUST expose rtt_ms=None, not scoring seed");
        assert_eq!(sum0.chain_name.as_deref(), Some("广州 PO0 主线"));
        assert_eq!(
            sum0.hop_names,
            vec!["po0-gz", "po0-hk", "hyonix-hk"]
        );

        // 2. First real probe observation replaces scoring seed COMPLETELY (137ms, not blended with 85ms!).
        sel.record_probe(&primary.id, Some(137), 0, t0 + Duration::from_millis(50));
        let sum1 = sel.selected_path_summary("exit-jp").unwrap();
        assert_eq!(sum1.rtt_ms, Some(137));

        // 3. Primary fails -> immediately fails over to Backup chain (priority 1)!
        let t1 = t0 + Duration::from_secs(1);
        sel.mark_unhealthy(&primary.id, t1);
        let backup = sel.evaluate_and_select("exit-jp", false, false, t1).unwrap();
        assert_eq!(backup.entry_id.as_deref(), Some("hop0-sh"));
        let sum_b = sel.selected_path_summary("exit-jp").unwrap();
        assert_eq!(sum_b.chain_name.as_deref(), Some("沪日 IPLC 备线"));
        assert_eq!(sum_b.hop_names, vec!["iplc-sh", "po0-hk"]);
        assert_eq!(sum_b.rtt_ms, None);

        // 4. Backup ALSO fails while `fallback_to_auto == false` -> MUST return Denied (fail-closed),
        //    NEVER falling back to DirectOverlayMhvf even though allow_direct_exit == true!
        let t2 = t1 + Duration::from_secs(1);
        sel.mark_unhealthy(&backup.id, t2);
        match sel.bind_sticky_flow_decision("exit-jp", false, false, t2) {
            SmartRouteDecision::Denied(msg) => {
                assert!(
                    msg.contains("fallback_to_auto"),
                    "expected strict fallback_to_auto denial message, got: {msg}"
                );
            }
            other => panic!("expected SmartRouteDecision::Denied, got {other:?}"),
        }

        // 5. Primary recovers while backup is still unhealthy -> immediate takeover with fresh RTT!
        let t3 = t2 + Duration::from_secs(5);
        sel.record_probe(&primary.id, Some(64), 0, t3);
        let recovered = sel.evaluate_and_select("exit-jp", false, false, t3).unwrap();
        assert_eq!(recovered.id, primary.id);
        assert_eq!(sel.selected_path_summary("exit-jp").unwrap().rtt_ms, Some(64));

        // 6. Primary fails while backup is healthy -> switches to backup; when primary recovers,
        //    bounded recovery hysteresis (`sustain_duration` = 20s) prevents premature flapping,
        //    then reclaims primary cleanly once sustained!
        let t4 = t3 + Duration::from_secs(1);
        sel.record_probe(&backup.id, Some(80), 0, t4);
        sel.mark_unhealthy(&primary.id, t4);
        assert_eq!(
            sel.evaluate_and_select("exit-jp", false, false, t4)
                .unwrap()
                .id,
            backup.id
        );
        let t5 = t4 + Duration::from_secs(1);
        sel.record_probe(&primary.id, Some(52), 0, t5);
        // First observation of recovery starts hysteresis timer (still on healthy backup)
        assert_eq!(
            sel.evaluate_and_select("exit-jp", false, false, t5)
                .unwrap()
                .id,
            backup.id
        );
        // After sustain_duration (20s), primary reclaims cleanly!
        let t6 = t5 + Duration::from_secs(21);
        assert_eq!(
            sel.evaluate_and_select("exit-jp", false, false, t6)
                .unwrap()
                .id,
            primary.id
        );
        assert_eq!(sel.selected_path_summary("exit-jp").unwrap().rtt_ms, Some(52));
    }

    #[test]
    fn direct_only_mode_with_fallback_to_auto_false_still_builds_direct_candidates() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let topo = VpnTopologySnapshot {
            tenant_id: "t-direct-only".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-sg".into(),
                name: "SG Exit".into(),
                overlay_ip: "100.64.0.21".into(),
                flow_port: 18443,
                region_code: "SG".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![VpnProtocolEndpoint {
                    protocol: "vless-reality".into(),
                    host: "203.0.113.21".into(),
                    port: 443,
                    sni: Some("www.apple.com".into()),
                    public_key: Some("pk".into()),
                    short_id: Some("01020304".into()),
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::DirectOnly,
                pinned_entries: vec![],
                protocol_order: vec![],
                forbid_direct_udp: false,
                transit_chains: vec![],
                fallback_to_auto: false,
                policy_rev: 3,
            },
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x22u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        };

        sel.update_topology(topo.clone());
        let cands = sel.list_candidates("exit-sg");
        assert!(
            cands.len() >= 2 && cands.iter().all(|c| c.is_direct && c.mode_label == "direct_only"),
            "DirectOnly with fallback_to_auto=false must still emit direct candidates, got {cands:?}"
        );
        let chosen = sel
            .evaluate_and_select("exit-sg", false, false, Instant::now())
            .expect("DirectOnly must select a direct candidate");
        assert!(chosen.is_direct);
        assert_eq!(chosen.mode_label, "direct_only");

        // When allow_direct_exit == false, DirectOnly must still fail closed!
        let mut denied_topo = topo;
        denied_topo.allow_direct_exit = false;
        sel.update_topology(denied_topo);
        match sel.bind_sticky_flow_decision("exit-sg", false, false, Instant::now()) {
            SmartRouteDecision::Denied(msg) => {
                assert!(
                    msg.contains("allow_direct_exit=false"),
                    "expected allow_direct_exit denial, got: {msg}"
                );
            }
            other => panic!("expected Denied when allow_direct_exit=false, got {other:?}"),
        }
    }
}
