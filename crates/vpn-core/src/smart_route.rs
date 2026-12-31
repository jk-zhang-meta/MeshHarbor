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
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::topology::{
    AdminTransitPolicy, CarrierBillingMode, MAX_TRANSIT_CHAIN_HOPS, NodeScheduleHint,
    TrafficPolicy, TransitPolicyMode, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
    VpnTopologySnapshot, VpnTransitChainSpec, compute_transit_route_id,
};
use crate::types::{EntryLoadSummary, SelectedPathSummary, TransportCaps, is_mesh_overlay_ip};

/// Duration an unhealthy path is suppressed from selection when healthy alternatives exist.
const UNHEALTHY_COOLDOWN: Duration = Duration::from_secs(30);
/// Base cooldown applied when a candidate triggers a first-byte downlink blackhole timeout
/// (stronger than transient dial failure; cleared immediately on `on_network_roam()`).
const FIRST_BYTE_BLACKHOLE_BASE_COOLDOWN: Duration = Duration::from_secs(120);
/// Maximum exponential cooldown cap for repeated first-byte downlink blackholes.
const FIRST_BYTE_BLACKHOLE_MAX_COOLDOWN: Duration = Duration::from_secs(600);
/// Shorter half-open retry cooldown when EVERY eligible candidate for an exit is unhealthy
/// (e.g. after a brief Wi-Fi outage), allowing automatic self-healing on subsequent requests.
const ALL_UNHEALTHY_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
/// Cross-border latency penalty (ms) applied to direct paths crossing a partitioned
/// boundary (e.g. `"CN"` <-> non-`"CN"`) when a healthy same-zone Entry relay exists.
const CROSS_ZONE_DIRECT_PENALTY_MS: u64 = 400;
/// Smaller penalty applied to out-of-zone Entry relays that also cross the partitioned
/// boundary when a same-zone Entry exists, keeping same-zone Entry first without stranding failover.
const CROSS_ZONE_OUT_OF_ZONE_ENTRY_PENALTY_MS: u64 = 200;
/// Peak-EWMA decay time constant (10 seconds): latency spikes jump immediately,
/// recovery decays smoothly over τ = 10s.
const PEAK_EWMA_TAU_SECS: f64 = 10.0;
/// Maximum number of destination-affinity cache entries retained per selector.
const MAX_AFFINITY_ENTRIES: usize = 512;
/// Destination-affinity TTL for `Interactive` and `RealtimeUdp` flows.
const AFFINITY_TTL: Duration = Duration::from_secs(60);
/// Minimum weight ratio (`candidate_weight / max_weight`) for an affinity target to retain
/// its pin before shedding new flows.
const AFFINITY_MIN_WEIGHT_RATIO: f64 = 0.50;
/// Near-optimal weight floor ratios relative to the tier's best weight.
const INTERACTIVE_POOL_WEIGHT_FLOOR: f64 = 0.25;
const BULK_POOL_WEIGHT_FLOOR: f64 = 0.05;

/// High-throughput media, CDN, package-mirror, and object-storage host suffixes classified
/// as [`TrafficClass::Bulk`] for multi-entry load spreading and interactive traffic isolation.
const BULK_HOST_SUFFIXES: &[&str] = &[
    "googlevideo.com",
    "nflxvideo.net",
    "ttvnw.net",
    "jtvnw.net",
    "bilivideo.com",
    "hdslb.com",
    "akamaized.net",
    "vimeocdn.com",
    "fbcdn.net",
    "cdninstagram.com",
    "twimg.com",
    "steamcontent.com",
    "steamstatic.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
    "cdn-lfs.huggingface.co",
    "cdn-lfs-us-1.huggingface.co",
    "registry-1.docker.io",
    "production.cloudflare.docker.com",
    "r2.cloudflarestorage.com",
    "s3.amazonaws.com",
    "storage.googleapis.com",
    "mzstatic.com",
    "icloud-content.com",
    "dl.google.com",
    "archive.ubuntu.com",
    "deb.debian.org",
];

/// Coarse traffic class used by [`SmartPathSelector`] to isolate latency-sensitive
/// interactive/realtime sessions from parallel bulk media/download flows across entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficClass {
    Interactive,
    Bulk,
    RealtimeUdp,
}

impl TrafficClass {
    /// Pure, zero-allocation flow classifier.
    ///
    /// - All UDP flows map to [`TrafficClass::RealtimeUdp`] so UDP transport capability
    ///   requirements remain strictly coupled.
    /// - Latency-critical TCP ports (`22, 53, 853, 5222, 5228`) always classify as
    ///   [`TrafficClass::Interactive`].
    /// - Known high-throughput media/CDN/download host suffixes classify as [`TrafficClass::Bulk`].
    /// - Remaining TCP flows default to [`TrafficClass::Interactive`].
    pub fn classify(dst_host: Option<&str>, dst_port: u16, is_udp: bool) -> Self {
        if is_udp {
            return Self::RealtimeUdp;
        }
        if matches!(dst_port, 22 | 53 | 853 | 5222 | 5228) {
            return Self::Interactive;
        }
        if let Some(raw) = dst_host {
            let host = raw.trim().trim_end_matches('.');
            if !host.is_empty()
                && BULK_HOST_SUFFIXES
                    .iter()
                    .any(|suffix| host_matches_suffix_ascii(host, suffix))
            {
                return Self::Bulk;
            }
        }
        Self::Interactive
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::Bulk => "bulk",
            Self::RealtimeUdp => "realtime_udp",
        }
    }
}

#[inline]
fn host_matches_suffix_ascii(host: &str, suffix: &str) -> bool {
    let h = host.as_bytes();
    let s = suffix.as_bytes();
    if h.len() < s.len() {
        return false;
    }
    let start = h.len() - s.len();
    if start > 0 && h[start - 1] != b'.' {
        return false;
    }
    h[start..].eq_ignore_ascii_case(s)
}

#[inline]
fn hash_str_u64(s: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

#[inline]
fn hash_host_ascii_lower_u64(host: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for &b in host.trim().trim_end_matches('.').as_bytes() {
        h.write_u8(b.to_ascii_lowercase());
    }
    h.finish()
}

#[inline]
fn wrv_uniform_open01(seed: u64, dst_hash: u64, nonce: u64, candidate_id: &str) -> f64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&seed.to_le_bytes());
    hasher.update(&dst_hash.to_le_bytes());
    hasher.update(&nonce.to_le_bytes());
    hasher.update(candidate_id.as_bytes());
    let digest = hasher.finalize();
    let raw = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap());
    // Map top 53 bits strictly into (0.0, 1.0) so -ln(U) is always finite and positive.
    let mantissa = (raw >> 11) as f64;
    (mantissa + 0.5) / ((1u64 << 53) as f64)
}

#[derive(Debug, Clone, Copy)]
struct PathBottleneckFactors {
    headroom: f64,
    wcap: f64,
    priority_factor: f64,
    quota_factor: f64,
    interactive_only: bool,
    bulk_preferred: bool,
}

fn node_schedule_factors(
    hint: &NodeScheduleHint,
    active_flows: f64,
) -> Option<(f64, f64, f64, f64)> {
    if hint.is_hard_exhausted() {
        return None;
    }
    let c = hint.cpu_cores.unwrap_or(2).max(1) as f64;
    let m = hint.memory_mb.unwrap_or(2048).max(128) as f64;
    let b = hint.max_bandwidth_mbps.unwrap_or(100).max(1) as f64;
    let f = (256.0 * c).min(m / 4.0).max(16.0);
    let bw_util = (hint.bw_util_pct.min(100) as f64) / 100.0;
    let cpu_util = (hint.cpu_util_pct.min(100) as f64) / 100.0;
    let mem_util = (hint.mem_util_pct.min(100) as f64) / 100.0;
    let h = (1.0 - bw_util)
        .min(1.0 - cpu_util)
        .min(1.0 - mem_util)
        .min(1.0 / (1.0 + (active_flows / f).powi(2)))
        .clamp(0.02, 1.0);
    let wcap = b * h;
    let p = 2.0_f64.powf((hint.priority.clamp(0, 100) as f64 - 50.0) / 25.0);
    let q = match hint.quota_used_pct {
        None => {
            if hint.soft_throttled {
                0.25
            } else {
                1.0
            }
        }
        Some(used_pct) => {
            let u = (used_pct.min(100) as f64) / 100.0;
            let hard = (hint.hard_limit_pct.clamp(1, 100) as f64) / 100.0;
            let t = (hint.quota_elapsed_pct.min(100) as f64) / 100.0;
            let soft = ((hint.soft_limit_pct.min(100) as f64) / 100.0)
                .min((hard - 0.01).max(0.0));
            let span = (hard - soft).max(0.01);
            let z = ((u - soft) / span).clamp(0.0, 1.0);
            let smooth = 1.0 - 3.0 * z * z + 2.0 * z * z * z;
            let r = ((hard - u) / (hard * (1.0 - t).max(1e-3))).clamp(0.0, 1.0);
            (smooth * r.powf(1.5)).max(0.001)
        }
    };
    Some((h, wcap, p, q))
}

fn path_bottleneck_factors(g: &SelectorInner, c: &CandidatePath) -> Option<PathBottleneckFactors> {
    let mut h_min = 1.0_f64;
    let mut wcap_min = f64::INFINITY;
    let mut p_prod = 1.0_f64;
    let mut q_min = 1.0_f64;
    let mut interactive_only = false;
    let mut bulk_preferred = false;
    let mut any_hop = false;

    let mut apply_hint = |hint: &NodeScheduleHint, active_flows: f64| -> bool {
        let Some((h, wcap, p, q)) = node_schedule_factors(hint, active_flows) else {
            return false;
        };
        any_hop = true;
        h_min = h_min.min(h);
        wcap_min = wcap_min.min(wcap);
        p_prod *= p;
        q_min = q_min.min(q);
        match hint.traffic_policy {
            TrafficPolicy::InteractiveOnly => interactive_only = true,
            TrafficPolicy::BulkPreferred => bulk_preferred = true,
            TrafficPolicy::All => {}
        }
        true
    };

    // 1. Entry hop(s)
    match &c.kind {
        CandidatePathKind::EntryTransit { entry_id, .. } => {
            if let Some(en) = g
                .topology
                .granted_entries
                .iter()
                .find(|e| e.node_id == *entry_id)
            {
                let (i, b, u, _) = g
                    .entry_load_counters
                    .get(entry_id)
                    .map(|cnt| cnt.snapshot())
                    .unwrap_or((0, 0, 0, 0));
                if !apply_hint(&en.schedule_hint, (i + b + u) as f64) {
                    return None;
                }
            }
        }
        CandidatePathKind::ChainTransit { hop_node_ids, .. } => {
            let mut seen: Vec<&str> = Vec::with_capacity(hop_node_ids.len());
            for hid in hop_node_ids {
                if seen.contains(&hid.as_str()) {
                    continue;
                }
                seen.push(hid.as_str());
                if let Some(en) = g.topology.granted_entries.iter().find(|e| e.node_id == *hid) {
                    let (i, b, u, _) = g
                        .entry_load_counters
                        .get(hid)
                        .map(|cnt| cnt.snapshot())
                        .unwrap_or((0, 0, 0, 0));
                    if !apply_hint(&en.schedule_hint, (i + b + u) as f64) {
                        return None;
                    }
                }
            }
        }
        CandidatePathKind::DirectOverlayMhvf { .. }
        | CandidatePathKind::DirectExitEndpoint { .. } => {}
    }

    // 2. Final Exit node
    if let Some(ex) = g
        .topology
        .visible_exits
        .iter()
        .find(|e| e.node_id == c.exit_id)
    {
        let exit_flows: u32 = g
            .candidates_by_exit
            .get(&c.exit_id)
            .map(|list| {
                list.iter()
                    .map(|cand| {
                        g.load_counters
                            .get(&cand.id)
                            .map(|cnt| {
                                let (i, b, u, _) = cnt.snapshot();
                                i.saturating_add(b).saturating_add(u)
                            })
                            .unwrap_or(0)
                    })
                    .sum()
            })
            .unwrap_or(0);
        if !apply_hint(&ex.schedule_hint, exit_flows as f64) {
            return None;
        }
    }

    if !any_hop {
        return Some(PathBottleneckFactors {
            headroom: 1.0,
            wcap: 100.0,
            priority_factor: 1.0,
            quota_factor: 1.0,
            interactive_only: false,
            bulk_preferred: false,
        });
    }

    Some(PathBottleneckFactors {
        headroom: h_min,
        wcap: if wcap_min.is_finite() { wcap_min } else { 100.0 },
        priority_factor: p_prod,
        quota_factor: q_min,
        interactive_only,
        bulk_preferred: !interactive_only && bulk_preferred,
    })
}

fn candidate_weight(
    c: &CandidatePath,
    m: &PathHealthMetrics,
    factors: PathBottleneckFactors,
    traffic_class: TrafficClass,
    local_active_bulk: u32,
) -> f64 {
    let peak_rtt = m.effective_peak_rtt_ms();
    let loss_fraction = (m.loss_ppm.min(1_000_000) as f64) / 1_000_000.0;
    let jitter = m.jitter_ms;
    let fail_penalty = (m.consecutive_failures as f64) * 150.0;
    let rank_penalty = (c.policy_rank as f64) * 2.0;
    let bulk_isolation_ms = match traffic_class {
        TrafficClass::Interactive => (local_active_bulk as f64) * 20.0,
        TrafficClass::RealtimeUdp => (local_active_bulk as f64) * 15.0,
        TrafficClass::Bulk => 0.0,
    };
    let l = peak_rtt * (1.0 + 4.0 * loss_fraction)
        + 2.0 * jitter
        + (c.cross_zone_penalty_ms as f64)
        + fail_penalty
        + rank_penalty
        + bulk_isolation_ms;

    let raw = match traffic_class {
        TrafficClass::Interactive => {
            factors.priority_factor
                * factors.headroom.sqrt()
                * (0.5 + 0.5 * factors.quota_factor.sqrt())
                / (20.0 + l).powf(1.5)
        }
        TrafficClass::RealtimeUdp => {
            factors.priority_factor
                * factors.headroom.sqrt()
                * (0.5 + 0.5 * factors.quota_factor.sqrt())
                / (20.0 + l + 3.0 * jitter + 500.0 * loss_fraction).powi(2)
        }
        TrafficClass::Bulk => {
            let policy_bonus = if factors.bulk_preferred { 1.5 } else { 1.0 };
            factors.wcap
                * factors.quota_factor
                * factors.priority_factor.powf(0.15)
                * policy_bonus
                / (1.0 + l / 300.0)
        }
    };
    if raw.is_finite() {
        raw.max(1e-12)
    } else {
        1e-12
    }
}

/// Lock-free atomic active-flow load counters tracked per candidate `path_id` and per `entry_id`.
#[derive(Debug, Default)]
struct PathLoadCounter {
    active_interactive: AtomicU32,
    active_bulk: AtomicU32,
    active_udp: AtomicU32,
    total_flows: AtomicU64,
}

impl PathLoadCounter {
    #[inline]
    fn increment(&self, traffic_class: TrafficClass) {
        match traffic_class {
            TrafficClass::Interactive => {
                self.active_interactive.fetch_add(1, Ordering::Relaxed);
            }
            TrafficClass::Bulk => {
                self.active_bulk.fetch_add(1, Ordering::Relaxed);
            }
            TrafficClass::RealtimeUdp => {
                self.active_udp.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.total_flows.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn decrement(&self, traffic_class: TrafficClass) {
        match traffic_class {
            TrafficClass::Interactive => {
                self.active_interactive.fetch_sub(1, Ordering::Relaxed);
            }
            TrafficClass::Bulk => {
                self.active_bulk.fetch_sub(1, Ordering::Relaxed);
            }
            TrafficClass::RealtimeUdp => {
                self.active_udp.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn snapshot(&self) -> (u32, u32, u32, u64) {
        (
            self.active_interactive.load(Ordering::Relaxed),
            self.active_bulk.load(Ordering::Relaxed),
            self.active_udp.load(Ordering::Relaxed),
            self.total_flows.load(Ordering::Relaxed),
        )
    }
}

/// RAII lease accounting for one active flow on its bound candidate path (and optional Entry node).
///
/// Always held inside `Arc<FlowLoadLease>` so cloning [`StickyFlowBinding`] never
/// double-decrements, and dropping the last clone (on EOF, error, failover, or abort)
/// decrements the atomic counter cleanly.
#[derive(Debug)]
pub struct FlowLoadLease {
    path_id: String,
    traffic_class: TrafficClass,
    path_counter: Arc<PathLoadCounter>,
    entry_counters: Vec<Arc<PathLoadCounter>>,
}

impl FlowLoadLease {
    fn acquire(
        path_id: String,
        traffic_class: TrafficClass,
        path_counter: Arc<PathLoadCounter>,
        entry_counters: Vec<Arc<PathLoadCounter>>,
    ) -> Arc<Self> {
        path_counter.increment(traffic_class);
        for ec in &entry_counters {
            ec.increment(traffic_class);
        }
        Arc::new(Self {
            path_id,
            traffic_class,
            path_counter,
            entry_counters,
        })
    }

    pub fn path_id(&self) -> &str {
        &self.path_id
    }

    pub fn traffic_class(&self) -> TrafficClass {
        self.traffic_class
    }
}

impl Drop for FlowLoadLease {
    fn drop(&mut self) {
        self.path_counter.decrement(self.traffic_class);
        for ec in &self.entry_counters {
            ec.decrement(self.traffic_class);
        }
    }
}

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

    /// Return all distinct intermediate transit hop node IDs traversed by this candidate path
    /// (empty for direct paths, 1 entry for `EntryTransit`, and every deduplicated hop in
    /// `hop_node_ids` for `ChainTransit`).
    pub(crate) fn distinct_transit_hop_ids(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        match &self.kind {
            CandidatePathKind::ChainTransit { hop_node_ids, .. } => {
                for hid in hop_node_ids {
                    let s = hid.as_str();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            CandidatePathKind::EntryTransit { entry_id, .. } => {
                out.push(entry_id.as_str());
            }
            CandidatePathKind::DirectOverlayMhvf { .. }
            | CandidatePathKind::DirectExitEndpoint { .. } => {}
        }
        if out.is_empty() {
            if let Some(ref eid) = self.entry_id {
                out.push(eid.as_str());
            }
        }
        out
    }
}

#[inline]
fn candidate_supports_transport(
    c: &CandidatePath,
    overlay_reachable: bool,
    forbid_direct_udp: bool,
    require_udp: bool,
    require_ipv6: bool,
) -> bool {
    if !overlay_reachable && is_overlay_mhvf_candidate(c) {
        return false;
    }
    if require_udp && forbid_direct_udp && c.is_direct {
        return false;
    }
    c.caps.can_handle(require_udp, true, require_ipv6)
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
    /// Peak-EWMA RTT in ms (`τ = 10s`): jumps immediately on spikes, decays smoothly on recovery.
    pub peak_rtt_ms: Option<f64>,
    /// EWMA of inter-sample RTT jitter `|sample - last_rtt|` in ms.
    pub jitter_ms: f64,
    /// Last raw measured RTT sample (ms), used to compute jitter delta on the next observation.
    pub last_rtt_ms: Option<u32>,
    /// Packet loss in parts-per-million (`0` = 0%, `1_000_000` = 100%).
    pub loss_ppm: u32,
    pub consecutive_failures: u32,
    pub healthy: bool,
    pub last_updated: Option<Instant>,
    pub measurement_gen: u64,
    /// Active downlink-blackhole suppression deadline (stronger cooldown `>= 120s`,
    /// cleared immediately by `SmartPathSelector::on_network_roam()` or healthy probe).
    pub blackholed_until: Option<Instant>,
    pub blackhole_count: u32,
    /// Last timestamp at which any real downlink data (or 204 probe response) arrived on this path.
    pub last_downlink_at: Option<Instant>,
}

impl Default for PathHealthMetrics {
    fn default() -> Self {
        Self {
            measured_rtt_ms: None,
            estimated_rtt_ms: None,
            peak_rtt_ms: None,
            jitter_ms: 0.0,
            last_rtt_ms: None,
            loss_ppm: 0,
            consecutive_failures: 0,
            healthy: true,
            last_updated: None,
            measurement_gen: 0,
            blackholed_until: None,
            blackhole_count: 0,
            last_downlink_at: None,
        }
    }
}

impl PathHealthMetrics {
    /// Returns `true` when this candidate is eligible as healthy at `now`, enforcing both
    /// standard transient unhealthy cooldown (`30s`) and stronger downlink-blackhole cooldown (`>= 120s`).
    #[inline]
    pub fn is_effectively_healthy(&self, now: Instant) -> bool {
        if self.blackholed_until.is_some_and(|until| now < until) {
            return false;
        }
        self.healthy
            || self
                .last_updated
                .is_some_and(|t| now.saturating_duration_since(t) >= UNHEALTHY_COOLDOWN)
    }

    #[inline]
    pub fn effective_peak_rtt_ms(&self) -> f64 {
        self.peak_rtt_ms.unwrap_or_else(|| {
            self.measured_rtt_ms
                .or(self.estimated_rtt_ms)
                .unwrap_or(120)
                .max(1) as f64
        })
    }

    /// Composite latency-equivalent score in milliseconds (lower is better).
    pub fn score_ms(&self, policy_rank: u32) -> u64 {
        let base_rtt = self.effective_peak_rtt_ms();
        let loss_frac = (self.loss_ppm.min(1_000_000) as f64) / 1_000_000.0;
        // 10% loss => +40% effective penalty; 50% loss => +200% penalty + 2x jitter
        let weighted = (base_rtt * (1.0 + 4.0 * loss_frac) + 2.0 * self.jitter_ms)
            .round()
            .max(1.0) as u64;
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
    pub traffic_class: TrafficClass,
    pub load_lease: Option<Arc<FlowLoadLease>>,
    /// `SmartPathSelector::topology_epoch` captured atomically when this candidate was bound,
    /// enabling P2-6 epoch-fenced dial outcome recording.
    pub topology_epoch: u64,
}

#[derive(Debug, Clone)]
struct ActiveSlotState {
    active_path_id: String,
    challenger_path_id: Option<String>,
    challenger_since: Option<Instant>,
}

#[derive(Debug, Clone)]
struct AffinityEntry {
    path_id: String,
    last_used: Instant,
}

/// Lock-free monotonic downlink timestamp handle bound to a single `SmartPathSelector` epoch.
///
/// Stores `ns + 1` elapsed since `base` (`0` = no downlink bytes observed in this epoch).
/// Detached automatically on `on_network_roam()` / `reset_unhealthy()` / `purge_idle_state()`
/// so pre-roam streams can never pollute post-roam blackhole detection.
#[derive(Clone, Debug)]
pub struct DownlinkActivityHandle {
    base: Instant,
    last_rx_ns: Arc<AtomicU64>,
}

impl DownlinkActivityHandle {
    fn new(base: Instant) -> Self {
        Self {
            base,
            last_rx_ns: Arc::new(AtomicU64::new(0)),
        }
    }

    #[inline]
    fn encode_ns(base: Instant, t: Instant) -> Option<u64> {
        let dur = t.checked_duration_since(base)?;
        let ns = dur.as_nanos().min((u64::MAX - 1) as u128) as u64;
        Some(ns.saturating_add(1))
    }

    /// Record real application-layer downlink bytes arriving at `now` without locks or allocations.
    #[inline]
    pub fn record_rx(&self, now: Instant) {
        if let Some(stamp) = Self::encode_ns(self.base, now) {
            self.last_rx_ns.fetch_max(stamp, Ordering::Release);
        }
    }

    #[inline]
    fn has_activity_since(&self, since: Instant) -> bool {
        let stamp = self.last_rx_ns.load(Ordering::Acquire);
        if stamp == 0 {
            return false;
        }
        match Self::encode_ns(self.base, since) {
            Some(since_stamp) => stamp >= since_stamp,
            None => true,
        }
    }
}

struct SelectorInner {
    topology: VpnTopologySnapshot,
    candidates_by_exit: HashMap<String, Vec<CandidatePath>>,
    metrics: HashMap<String, PathHealthMetrics>,
    /// Per-candidate lock-free active flow load counters keyed by `path_id`.
    load_counters: HashMap<String, Arc<PathLoadCounter>>,
    /// Per-entry aggregate lock-free active flow load counters keyed by `entry_id`.
    entry_load_counters: HashMap<String, Arc<PathLoadCounter>>,
    /// Per-candidate lock-free downlink activity stamps keyed by `path_id`.
    /// Replaced on `on_network_roam()` / `reset_unhealthy()` and cleared on `purge_idle_state()`
    /// so pre-roam streams cannot pollute post-roam blackhole detection.
    downlink_activity: HashMap<String, DownlinkActivityHandle>,
    /// Bounded destination-affinity cache keyed by `(exit_id_hash, traffic_class, dst_host_hash)`.
    affinity_cache: HashMap<(u64, TrafficClass, u64), AffinityEntry>,
    /// Monotonic flow nonce fed into Efraimidis-Spirakis Weighted Rendezvous hashing.
    lb_cursor: u64,
    /// Per-instance random seed for Efraimidis-Spirakis Weighted Rendezvous so independent
    /// clients smoothly spread load without thundering-herd synchronization.
    wrv_seed: u64,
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
            load_counters: HashMap::new(),
            entry_load_counters: HashMap::new(),
            downlink_activity: HashMap::new(),
            affinity_cache: HashMap::new(),
            lb_cursor: 0,
            wrv_seed: rand::rng().next_u64(),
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
    created_at: Instant,
    inner: RwLock<SelectorInner>,
}

impl SmartPathSelector {
    pub fn new(hysteresis: HysteresisConfig) -> Arc<Self> {
        Arc::new(Self {
            hysteresis,
            created_at: Instant::now(),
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
        g.load_counters.clear();
        g.load_counters.shrink_to_fit();
        g.entry_load_counters.clear();
        g.entry_load_counters.shrink_to_fit();
        g.downlink_activity.clear();
        g.downlink_activity.shrink_to_fit();
        g.affinity_cache.clear();
        g.affinity_cache.shrink_to_fit();
        g.lb_cursor = 0;
        g.active_slots.clear();
        g.active_slots.shrink_to_fit();
    }

    /// Update topology snapshot, rebuild authorized candidate paths per Exit,
    /// and seed initial health metrics from netmap RTT hints.
    pub fn update_topology(&self, topology: VpnTopologySnapshot) {
        let mut g = self.inner.write();
        g.topology_epoch = g.topology_epoch.wrapping_add(1).max(1);
        let mut candidates_by_exit: HashMap<String, Vec<CandidatePath>> = HashMap::new();
        let mut valid_path_ids: HashSet<String> = HashSet::new();
        let mut valid_entry_ids: HashSet<String> = HashSet::new();

        for entry in &topology.granted_entries {
            valid_entry_ids.insert(entry.node_id.clone());
            g.entry_load_counters
                .entry(entry.node_id.clone())
                .or_default();
        }

        for exit in &topology.visible_exits {
            let paths = build_candidates_for_exit(&topology, exit);
            for p in &paths {
                valid_path_ids.insert(p.id.clone());
                g.load_counters.entry(p.id.clone()).or_default();
                g.downlink_activity
                    .entry(p.id.clone())
                    .or_insert_with(|| DownlinkActivityHandle::new(self.created_at));
                for hid in p.distinct_transit_hop_ids() {
                    valid_entry_ids.insert(hid.to_string());
                    g.entry_load_counters.entry(hid.to_string()).or_default();
                }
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
                        peak_rtt_ms: None,
                        jitter_ms: 0.0,
                        last_rtt_ms: None,
                        loss_ppm: 0,
                        consecutive_failures: 0,
                        healthy: exit.online,
                        last_updated: None,
                        measurement_gen: 0,
                        blackholed_until: None,
                        blackhole_count: 0,
                        last_downlink_at: None,
                    }
                });
            }
            candidates_by_exit.insert(exit.node_id.clone(), paths);
        }

        g.metrics.retain(|id, _| valid_path_ids.contains(id));
        g.load_counters.retain(|id, _| valid_path_ids.contains(id));
        g.entry_load_counters
            .retain(|id, _| valid_entry_ids.contains(id));
        g.downlink_activity
            .retain(|id, _| valid_path_ids.contains(id));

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
            g.affinity_cache.clear();
        } else {
            let valid_cands = g.candidates_by_exit.clone();
            g.active_slots.retain(|(exit_id, _), slot| {
                valid_cands
                    .get(exit_id)
                    .is_some_and(|list| list.iter().any(|c| c.id == slot.active_path_id))
            });
            g.affinity_cache
                .retain(|_, entry| valid_path_ids.contains(&entry.path_id));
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
            g.affinity_cache.retain(|_, entry| {
                !candidates_by_exit.values().any(|list| {
                    list.iter()
                        .find(|c| c.id == entry.path_id)
                        .is_some_and(is_overlay_mhvf_candidate)
                })
            });
        }
    }

    pub fn overlay_reachable(&self) -> bool {
        self.inner.read().overlay_reachable
    }

    /// Clear transient unhealthy marks across all candidates (e.g. after network rebind),
    /// advancing `topology_epoch` so pre-rebind streams cannot reapply stale failures.
    pub fn reset_unhealthy(&self) {
        let mut g = self.inner.write();
        g.topology_epoch = g.topology_epoch.wrapping_add(1).max(1);
        for m in g.metrics.values_mut() {
            m.healthy = true;
            m.consecutive_failures = 0;
            m.loss_ppm = 0;
            m.blackholed_until = None;
            m.blackhole_count = 0;
            m.last_downlink_at = None;
        }
        for handle in g.downlink_activity.values_mut() {
            *handle = DownlinkActivityHandle::new(self.created_at);
        }
    }

    /// React to a network roam (Wi-Fi <-> 5G / interface change) by advancing `topology_epoch`
    /// (fencing pre-roam in-flight streams from reapplying cleared cooldowns) and clearing stale
    /// per-network unhealthy & downlink-blackhole marks plus sticky slot/affinity pins so Tier-1
    /// fast paths recover immediately on clean broadband.
    pub fn on_network_roam(&self) {
        let mut g = self.inner.write();
        g.topology_epoch = g.topology_epoch.wrapping_add(1).max(1);
        for m in g.metrics.values_mut() {
            m.healthy = true;
            m.consecutive_failures = 0;
            m.loss_ppm = 0;
            m.blackholed_until = None;
            m.blackhole_count = 0;
            m.last_downlink_at = None;
        }
        for handle in g.downlink_activity.values_mut() {
            *handle = DownlinkActivityHandle::new(self.created_at);
        }
        g.active_slots.clear();
        g.affinity_cache.clear();
    }

    /// Record a confirmed first-byte downlink blackhole on `candidate_id` (TCP connected and
    /// uplink payload sent, but 0 downlink bytes received before the first-byte deadline).
    ///
    /// Applies a stronger blackhole cooldown (`>= 120s`, doubling up to `600s` on repeat
    /// failures) and evicts sticky slot & destination-affinity pins for `candidate_id` so
    /// subsequent flows immediately fail over to higher-traversal protocols (e.g. `vless-reality`
    /// `:443`). Cleared automatically by [`Self::on_network_roam`].
    pub fn record_first_byte_blackhole(&self, candidate_id: &str) {
        self.record_first_byte_blackhole_at(candidate_id, Instant::now());
    }

    /// Deterministic time-injected variant of [`Self::record_first_byte_blackhole`].
    pub fn record_first_byte_blackhole_at(&self, candidate_id: &str, now: Instant) {
        let mut g = self.inner.write();
        if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(candidate_id) {
            return;
        }
        Self::record_first_byte_blackhole_locked(&mut g, candidate_id, now);
    }

    /// Epoch-fenced variant of [`Self::record_first_byte_blackhole_at`] preventing late
    /// first-byte timeouts after a topology reload from polluting or recreating pruned metrics.
    pub fn record_first_byte_blackhole_for_epoch(
        &self,
        expected_epoch: u64,
        candidate_id: &str,
        now: Instant,
    ) -> bool {
        let mut g = self.inner.write();
        if g.topology_epoch != expected_epoch {
            return false;
        }
        if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(candidate_id) {
            return false;
        }
        Self::record_first_byte_blackhole_locked(&mut g, candidate_id, now);
        true
    }

    fn record_first_byte_blackhole_locked(
        g: &mut SelectorInner,
        candidate_id: &str,
        now: Instant,
    ) {
        let entry = g.metrics.entry(candidate_id.to_string()).or_default();
        if entry.blackholed_until.is_some_and(|until| now < until) {
            // Already under active blackhole suppression from a concurrent flow in this burst:
            // preserve current backoff tier instead of escalating on N simultaneous streams.
            g.active_slots
                .retain(|_, slot| slot.active_path_id != candidate_id);
            g.affinity_cache
                .retain(|_, aff| aff.path_id != candidate_id);
            return;
        }
        entry.measured_rtt_ms = None;
        entry.peak_rtt_ms = None;
        entry.last_rtt_ms = None;
        entry.jitter_ms = 0.0;
        entry.loss_ppm = 1_000_000;
        entry.healthy = false;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(3);
        entry.blackhole_count = entry.blackhole_count.saturating_add(1).min(4);
        let shift = entry.blackhole_count.saturating_sub(1).min(2);
        let cd_secs = FIRST_BYTE_BLACKHOLE_BASE_COOLDOWN
            .as_secs()
            .saturating_mul(1u64 << shift);
        let cooldown = Duration::from_secs(cd_secs).min(FIRST_BYTE_BLACKHOLE_MAX_COOLDOWN);
        entry.blackholed_until = Some(now + cooldown);
        entry.last_updated = Some(now);
        entry.measurement_gen = entry.measurement_gen.saturating_add(1);

        // Immediately clear any sticky slot or destination affinity pointing at the blackholed path.
        g.active_slots
            .retain(|_, slot| slot.active_path_id != candidate_id);
        g.affinity_cache
            .retain(|_, aff| aff.path_id != candidate_id);
    }

    /// Returns `true` when TCP candidate `path_id` for `exit_id` uses a traversal tier
    /// susceptible to DPI downlink blackholing (`Fast` or non-443 `StealthHighPort`),
    /// so `PolicyGroupManager` wraps its TCP stream with `FirstByteBlackholeStream`.
    pub fn should_guard_first_byte_blackhole(&self, exit_id: &str, path_id: &str) -> bool {
        let g = self.inner.read();
        let Some(cand) = g
            .candidates_by_exit
            .get(exit_id)
            .and_then(|list| list.iter().find(|c| c.id == path_id))
        else {
            return false;
        };
        let port = match &cand.kind {
            CandidatePathKind::DirectOverlayMhvf { overlay_addr, .. } => overlay_addr.port(),
            CandidatePathKind::DirectExitEndpoint { endpoint, .. } => endpoint.port,
            CandidatePathKind::EntryTransit { entry_endpoint, .. } => entry_endpoint.port,
            CandidatePathKind::ChainTransit { hop0_endpoint, .. } => hop0_endpoint.port,
        };
        crate::protocol_selector::classify_protocol_tier(&cand.protocol, port)
            != crate::protocol_selector::ProtocolTraversalTier::Escape443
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
        // Guard against recreating pruned metrics after a topology shrink (P2-6).
        if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(path_id) {
            return;
        }
        Self::record_probe_locked(&mut g, path_id, rtt_ms, loss_ppm, now, true);
    }

    /// Epoch-fenced variant of [`Self::record_probe`] that silently discards late probe
    /// or dial observations if `update_topology` or `purge_idle_state` advanced `topology_epoch`
    /// while the probe/dial was in flight (P1-11, P2-6).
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
        if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(path_id) {
            return false;
        }
        Self::record_probe_locked(&mut g, path_id, rtt_ms, loss_ppm, now, true);
        true
    }

    /// Epoch-fenced dial-connect RTT observation for first-byte-guarded TCP/UDP transports
    /// (e.g. `SS2022` where TCP SYN-ACK or UDP socket creation succeeds even during a downlink
    /// DPI blackhole).
    ///
    /// Updates RTT ONLY when the candidate is NOT under active blackhole suppression, NEVER
    /// clears `blackholed_until` / `blackhole_count`, and NEVER marks `last_downlink_at`.
    pub fn record_dial_rtt_for_epoch(
        &self,
        expected_epoch: u64,
        path_id: &str,
        rtt_ms: u32,
        now: Instant,
    ) -> bool {
        let mut g = self.inner.write();
        if g.topology_epoch != expected_epoch {
            return false;
        }
        if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(path_id) {
            return false;
        }
        if g.metrics
            .get(path_id)
            .and_then(|m| m.blackholed_until)
            .is_some_and(|until| now < until)
        {
            return false;
        }
        Self::record_probe_locked(&mut g, path_id, Some(rtt_ms), 0, now, false);
        true
    }

    /// Obtain the lock-free monotonic downlink timestamp handle for `path_id` within
    /// `expected_epoch`, enabling established streams to publish ongoing receive progress
    /// without taking `self.inner` locks on the hot read path.
    pub fn downlink_activity_handle_for_epoch(
        &self,
        expected_epoch: u64,
        path_id: &str,
    ) -> Option<DownlinkActivityHandle> {
        {
            let g = self.inner.read();
            if g.topology_epoch != expected_epoch {
                return None;
            }
            if let Some(handle) = g.downlink_activity.get(path_id) {
                return Some(handle.clone());
            }
            if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(path_id) {
                return None;
            }
        }
        let mut g = self.inner.write();
        if g.topology_epoch != expected_epoch {
            return None;
        }
        if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(path_id) {
            return None;
        }
        Some(
            g.downlink_activity
                .entry(path_id.to_string())
                .or_insert_with(|| DownlinkActivityHandle::new(self.created_at))
                .clone(),
        )
    }

    /// Epoch-fenced downlink confirmation called once real application-layer downlink bytes
    /// arrive on a guarded stream, clearing any active blackhole suppression on `path_id`.
    pub fn confirm_downlink_for_epoch(
        &self,
        expected_epoch: u64,
        path_id: &str,
        now: Instant,
    ) -> bool {
        let mut g = self.inner.write();
        if g.topology_epoch != expected_epoch {
            return false;
        }
        if !g.candidates_by_exit.is_empty() && !g.metrics.contains_key(path_id) {
            return false;
        }
        let entry = g.metrics.entry(path_id.to_string()).or_default();
        entry.blackholed_until = None;
        entry.blackhole_count = 0;
        entry.healthy = true;
        entry.consecutive_failures = 0;
        entry.loss_ppm = 0;
        entry.last_downlink_at = Some(now);
        entry.last_updated = Some(now);
        if let Some(handle) = g.downlink_activity.get(path_id) {
            handle.record_rx(now);
        }
        true
    }

    /// Returns `true` when `candidate_id` is already under an active confirmed downlink
    /// blackhole cooldown within `expected_epoch`, allowing concurrent stalled streams to
    /// fail fast without issuing redundant confirmation probes.
    pub fn is_actively_blackholed_for_epoch(
        &self,
        expected_epoch: u64,
        candidate_id: &str,
        now: Instant,
    ) -> bool {
        let g = self.inner.read();
        if g.topology_epoch != expected_epoch {
            return false;
        }
        g.metrics
            .get(candidate_id)
            .and_then(|m| m.blackholed_until)
            .is_some_and(|until| now < until)
    }

    /// Returns `true` when real downlink bytes (from any first-byte or established sibling
    /// stream, or a passing end-to-end health probe) were observed on `candidate_id` at or
    /// after `since` within `expected_epoch`, proving the transport path is delivering
    /// downlink data so a single slow application flow is NOT misclassified as a blackhole.
    pub fn has_downlink_activity_since(
        &self,
        expected_epoch: u64,
        candidate_id: &str,
        since: Instant,
    ) -> bool {
        let g = self.inner.read();
        if g.topology_epoch != expected_epoch {
            return false;
        }
        if g.metrics
            .get(candidate_id)
            .and_then(|m| m.last_downlink_at)
            .is_some_and(|t| t >= since)
        {
            return true;
        }
        g.downlink_activity
            .get(candidate_id)
            .is_some_and(|h| h.has_activity_since(since))
    }

    /// Epoch-fenced variant of [`Self::mark_unhealthy`] preventing late dial failures after a
    /// topology reload from recreating pruned metrics (P2-6).
    pub fn mark_unhealthy_for_epoch(
        &self,
        expected_epoch: u64,
        path_id: &str,
        now: Instant,
    ) -> bool {
        self.record_probe_for_epoch(expected_epoch, path_id, None, 1_000_000, now)
    }

    fn record_probe_locked(
        g: &mut SelectorInner,
        path_id: &str,
        rtt_ms: Option<u32>,
        loss_ppm: u32,
        now: Instant,
        confirm_downlink: bool,
    ) {
        let entry = g.metrics.entry(path_id.to_string()).or_default();
        match rtt_ms {
            Some(ms) => {
                let sample = ms.max(1) as f64;
                let dt_secs = entry
                    .last_updated
                    .map(|prev_t| now.saturating_duration_since(prev_t).as_secs_f64())
                    .unwrap_or(0.0);
                let prev_last = entry.last_rtt_ms;
                entry.measured_rtt_ms = Some(match entry.measured_rtt_ms {
                    // 1st real observation replaces seed completely!
                    None => ms,
                    // Subsequent real observations use EWMA over real measurements only.
                    Some(prev) => (prev + ms) / 2,
                });
                entry.peak_rtt_ms = Some(match entry.peak_rtt_ms {
                    None => sample,
                    Some(old) => {
                        let decay = (-dt_secs / PEAK_EWMA_TAU_SECS).exp();
                        let ewma = old * decay + sample * (1.0 - decay);
                        sample.max(ewma)
                    }
                });
                if let Some(prev_sample) = prev_last {
                    let diff = (ms as f64 - prev_sample as f64).abs();
                    entry.jitter_ms = if entry.measurement_gen <= 1 {
                        diff
                    } else {
                        entry.jitter_ms * 0.75 + diff * 0.25
                    };
                } else {
                    entry.jitter_ms = 0.0;
                }
                entry.last_rtt_ms = Some(ms);
                entry.estimated_rtt_ms = None;
                entry.loss_ppm = loss_ppm;
                entry.consecutive_failures = 0;
                entry.healthy = loss_ppm < 500_000;
                if entry.healthy && confirm_downlink {
                    entry.blackholed_until = None;
                    entry.blackhole_count = 0;
                    entry.last_downlink_at = Some(now);
                }
                entry.measurement_gen = entry.measurement_gen.saturating_add(1);
            }
            None => {
                entry.measured_rtt_ms = None;
                entry.peak_rtt_ms = None;
                entry.last_rtt_ms = None;
                entry.jitter_ms = 0.0;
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
                peak_rtt_ms: rtt_ms.map(|ms| ms.max(1) as f64),
                jitter_ms: 0.0,
                last_rtt_ms: rtt_ms,
                loss_ppm,
                consecutive_failures: if healthy { 0 } else { 3 },
                healthy,
                last_updated: Some(now),
                measurement_gen: next_gen,
                blackholed_until: None,
                blackhole_count: 0,
                last_downlink_at: None,
            },
        );
    }

    /// Returns `true` when `exit_id` (or every TCP/IPv4-eligible candidate path reaching
    /// `exit_id`) is marked hard-exhausted in `schedule_hint`.
    pub fn is_exit_hard_exhausted(&self, exit_id: &str) -> bool {
        self.is_exit_hard_exhausted_for_transport(exit_id, false, false)
    }

    /// Transport-specific exhaustion check: returns `true` when `exit_id` itself is
    /// `hard_exhausted` OR when at least one candidate path is permitted & capable for
    /// `(require_udp, require_ipv6)` (honoring `overlay_reachable`, `forbid_direct_udp`,
    /// and `TransportCaps`) and EVERY such transport-eligible candidate is hard-exhausted.
    ///
    /// A TCP-capable direct candidate therefore NEVER masks exhaustion of the only
    /// permitted UDP relay for `exit_id`!
    pub fn is_exit_hard_exhausted_for_transport(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
    ) -> bool {
        let g = self.inner.read();
        if let Some(ex) = g
            .topology
            .visible_exits
            .iter()
            .find(|e| e.node_id == exit_id)
        {
            if ex.schedule_hint.is_hard_exhausted() {
                return true;
            }
        }
        let Some(cands) = g.candidates_by_exit.get(exit_id) else {
            return false;
        };
        if cands.is_empty() {
            return false;
        }
        let policy = g.topology.effective_transit_policy_for_exit(exit_id);
        let forbid_direct_udp = policy.forbid_direct_udp;
        let overlay_reachable = g.overlay_reachable;
        let mut any_transport_eligible = false;
        for c in cands {
            if !candidate_supports_transport(
                c,
                overlay_reachable,
                forbid_direct_udp,
                require_udp,
                require_ipv6,
            ) {
                continue;
            }
            any_transport_eligible = true;
            if path_bottleneck_factors(&g, c).is_some() {
                return false;
            }
        }
        any_transport_eligible
    }

    /// Acquire a deferred [`FlowLoadLease`] for an already-selected `path_id` once flow-mode
    /// forwarding is confirmed (P2-2).
    pub fn acquire_lease_for_path(
        &self,
        path_id: &str,
        traffic_class: TrafficClass,
    ) -> Option<Arc<FlowLoadLease>> {
        let mut g = self.inner.write();
        let path = g
            .candidates_by_exit
            .values()
            .find_map(|list| list.iter().find(|c| c.id == path_id).cloned())?;
        Some(Self::acquire_lease_locked(&mut g, &path, traffic_class))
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
            ex.schedule_hint.clear_dynamic_telemetry();
        }
        for en in &mut norm.granted_entries {
            en.rtt_ms = None;
            en.schedule_hint.clear_dynamic_telemetry();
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
        self.evaluate_and_select_with_failover_locked(
            &mut g,
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            hint,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_and_select_with_failover_locked(
        &self,
        g: &mut SelectorInner,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        now: Instant,
    ) -> Option<CandidatePath> {
        let policy = g.topology.effective_transit_policy_for_exit(exit_id).clone();
        let transit_mode = policy.mode;
        let forbid_direct_udp = policy.forbid_direct_udp;
        let explicit_chains_active = transit_mode != TransitPolicyMode::DirectOnly
            && (!policy.transit_chains.is_empty() || !policy.fallback_to_auto);
        let overlay_reachable = g.overlay_reachable;
        let candidates = g.candidates_by_exit.get(exit_id)?.clone();

        let all_eligible: Vec<(CandidatePath, PathBottleneckFactors)> = candidates
            .into_iter()
            .filter_map(|c| {
                if excluded.contains(&c.id) {
                    return None;
                }
                if !candidate_supports_transport(
                    &c,
                    overlay_reachable,
                    forbid_direct_udp,
                    require_udp,
                    require_ipv6,
                ) {
                    return None;
                }
                // Strictly exclude any candidate whose Entry hop(s) or Exit is hard-exhausted
                // (even for pinned routes!).
                let factors = path_bottleneck_factors(g, &c)?;
                Some((c, factors))
            })
            .collect();

        if all_eligible.is_empty() {
            return None;
        }

        let score_of = |c: &CandidatePath,
                        factors: PathBottleneckFactors,
                        metrics: &HashMap<String, PathHealthMetrics>|
         -> (bool, u64) {
            let m = metrics.get(&c.id).cloned().unwrap_or_default();
            let eff_healthy = m.is_effectively_healthy(now);
            let base = m
                .score_ms(c.policy_rank)
                .saturating_add(c.cross_zone_penalty_ms);
            let mult = (factors.priority_factor
                * factors.headroom.sqrt()
                * (0.5 + 0.5 * factors.quota_factor.sqrt()))
            .max(1e-3);
            let eff_score = ((base as f64) / mult).round().max(1.0) as u64;
            (eff_healthy, eff_score)
        };

        // Failover route-diversity narrowing:
        // 1. If the caller reserved the final attempt for a distinct route (`avoid_route_ids`),
        //    prefer healthy candidates on a DIFFERENT chain `route_id` (e.g. Backup chain or
        //    authorized Auto fallback) before trying yet another transport on the same broken chain.
        // 2. Otherwise, when reserving a final failover attempt for Direct in Auto mode (only
        //    when NOT governed by explicit chains!), narrow to healthy Direct candidates.
        let eligible: Vec<(CandidatePath, PathBottleneckFactors)> = if !hint.avoid_route_ids.is_empty()
        {
            let distinct_healthy: Vec<(CandidatePath, PathBottleneckFactors)> = all_eligible
                .iter()
                .filter(|(c, f)| {
                    let is_avoided = c
                        .failover_route_key()
                        .is_some_and(|rid| hint.avoid_route_ids.contains(rid));
                    !is_avoided && score_of(c, *f, &g.metrics).0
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
            let healthy_direct: Vec<(CandidatePath, PathBottleneckFactors)> = all_eligible
                .iter()
                .filter(|(c, f)| c.is_direct && score_of(c, *f, &g.metrics).0)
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
            .filter_map(|(c, f)| {
                let (healthy, score) = score_of(c, *f, metrics);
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
                    .filter_map(|(c, f)| {
                        let m = metrics.get(&c.id)?;
                        let updated = m.last_updated?;
                        if now.saturating_duration_since(updated) >= ALL_UNHEALTHY_RETRY_COOLDOWN {
                            let (_, score) = score_of(c, *f, metrics);
                            Some((c, c.chain_tier, updated, score))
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
                let cur_eligible = eligible.iter().find(|(c, _)| c.id == slot.active_path_id);
                let cur_status = cur_eligible.map(|(c, f)| (c.chain_tier, score_of(c, *f, metrics)));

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
                        // Active path became unhealthy, hard-exhausted, excluded on failover, or removed by policy -> immediate failover!
                        slot.active_path_id = best.0.id.clone();
                        slot.challenger_path_id = None;
                        slot.challenger_since = None;
                        slot.active_path_id.clone()
                    }
                }
            }
        };

        eligible
            .into_iter()
            .find(|(c, _)| c.id == chosen_id)
            .map(|(c, _)| c)
    }

    fn acquire_lease_locked(
        g: &mut SelectorInner,
        path: &CandidatePath,
        traffic_class: TrafficClass,
    ) -> Arc<FlowLoadLease> {
        let path_counter = Arc::clone(g.load_counters.entry(path.id.clone()).or_default());
        let hop_ids: Vec<String> = path
            .distinct_transit_hop_ids()
            .into_iter()
            .map(str::to_string)
            .collect();
        let entry_counters = hop_ids
            .into_iter()
            .map(|hid| Arc::clone(g.entry_load_counters.entry(hid).or_default()))
            .collect();
        FlowLoadLease::acquire(path.id.clone(), traffic_class, path_counter, entry_counters)
    }

    fn denial_reason_locked(g: &SelectorInner, exit_id: &str, require_udp: bool) -> String {
        let policy = g.topology.effective_transit_policy_for_exit(exit_id);
        if policy.mode != TransitPolicyMode::DirectOnly && !policy.fallback_to_auto {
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
        }
    }

    /// Side-effect-free (no load-lease or `total_flows` bump) route evaluation returning
    /// [`SmartRouteDecision`] for metadata/status inspection (`PolicyGroupManager::resolve`).
    pub(crate) fn evaluate_decision_unleased(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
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
        if let Some(path) = self.evaluate_and_select(exit_id, require_udp, require_ipv6, now) {
            let g = self.inner.read();
            let traffic_class = if require_udp {
                TrafficClass::RealtimeUdp
            } else {
                TrafficClass::Interactive
            };
            return SmartRouteDecision::Selected(StickyFlowBinding {
                flow_id: 0,
                path,
                credential_rev: g.topology.credential_rev,
                user_token: g.topology.user_vpn_token,
                bound_at: now,
                traffic_class,
                load_lease: None,
                topology_epoch: g.topology_epoch,
            });
        }
        let g = self.inner.read();
        SmartRouteDecision::Denied(Self::denial_reason_locked(&g, exit_id, require_udp))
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
        SmartRouteDecision::Denied(Self::denial_reason_locked(&g, exit_id, require_udp))
    }

    /// Traffic-class-aware variant of [`Self::bind_sticky_flow_decision`] combining
    /// multi-factor Peak-EWMA + capacity/quota/priority scoring, Efraimidis-Spirakis
    /// Weighted Rendezvous, destination affinity, and fail-closed policy enforcement.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_sticky_flow_decision_classified(
        &self,
        exit_id: &str,
        traffic_class: TrafficClass,
        dst_host: Option<&str>,
        dst_port: u16,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        now: Instant,
    ) -> SmartRouteDecision {
        self.bind_sticky_flow_decision_classified_ex(
            exit_id,
            traffic_class,
            dst_host,
            dst_port,
            require_udp,
            require_ipv6,
            excluded,
            hint,
            true,
            now,
        )
    }

    /// Extended variant allowing deferred [`FlowLoadLease`] acquisition (`acquire_lease = false`)
    /// so TUN UDP resolution can check native L3 fast-path before committing a flow lease (P2-2).
    #[allow(clippy::too_many_arguments)]
    pub fn bind_sticky_flow_decision_classified_ex(
        &self,
        exit_id: &str,
        traffic_class: TrafficClass,
        dst_host: Option<&str>,
        dst_port: u16,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        acquire_lease: bool,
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
        if let Some(binding) = self.bind_sticky_flow_classified_inner(
            exit_id,
            traffic_class,
            dst_host,
            dst_port,
            require_udp,
            require_ipv6,
            excluded,
            hint,
            acquire_lease,
            now,
        ) {
            return SmartRouteDecision::Selected(binding);
        }
        let g = self.inner.read();
        SmartRouteDecision::Denied(Self::denial_reason_locked(&g, exit_id, require_udp))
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
    ///
    /// Evaluates candidate selection and acquires the [`FlowLoadLease`] inside a single
    /// write lock so concurrent topology updates cannot observe a TOCTOU gap (P2-12).
    pub fn bind_sticky_flow_with_failover(
        &self,
        exit_id: &str,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        now: Instant,
    ) -> Option<StickyFlowBinding> {
        let mut g = self.inner.write();
        let path = self.evaluate_and_select_with_failover_locked(
            &mut g,
            exit_id,
            require_udp,
            require_ipv6,
            excluded,
            hint,
            now,
        )?;
        let traffic_class = if require_udp {
            TrafficClass::RealtimeUdp
        } else {
            TrafficClass::Interactive
        };
        g.next_flow_id = g.next_flow_id.saturating_add(1);
        let lease = Self::acquire_lease_locked(&mut g, &path, traffic_class);
        Some(StickyFlowBinding {
            flow_id: g.next_flow_id,
            path,
            credential_rev: g.topology.credential_rev,
            user_token: g.topology.user_vpn_token,
            bound_at: now,
            traffic_class,
            load_lease: Some(lease),
            topology_epoch: g.topology_epoch,
        })
    }

    /// Traffic-class-aware Peak-EWMA + Jitter EWMA + multi-factor capacity/quota/priority
    /// scoring + Efraimidis-Spirakis Weighted Rendezvous + destination affinity.
    ///
    /// Preserves 100% of Admin `TransitPolicy` rules (`PinChain`, `DirectOnly`,
    /// `allow_direct_exit`, `forbid_direct_udp`, `fallback_to_auto`, `TransportCaps`,
    /// `overlay_reachable`, and cross-zone penalties), while strictly excluding
    /// `hard_exhausted` hops even on pinned routes.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_sticky_flow_classified(
        &self,
        exit_id: &str,
        traffic_class: TrafficClass,
        dst_host: Option<&str>,
        dst_port: u16,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        now: Instant,
    ) -> Option<StickyFlowBinding> {
        self.bind_sticky_flow_classified_inner(
            exit_id,
            traffic_class,
            dst_host,
            dst_port,
            require_udp,
            require_ipv6,
            excluded,
            hint,
            true,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_sticky_flow_classified_inner(
        &self,
        exit_id: &str,
        traffic_class: TrafficClass,
        dst_host: Option<&str>,
        dst_port: u16,
        require_udp: bool,
        require_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
        acquire_lease: bool,
        now: Instant,
    ) -> Option<StickyFlowBinding> {
        let mut g = self.inner.write();
        let policy = g.topology.effective_transit_policy_for_exit(exit_id).clone();
        let transit_mode = policy.mode;
        let forbid_direct_udp = policy.forbid_direct_udp;
        let explicit_chains_active = transit_mode != TransitPolicyMode::DirectOnly
            && (!policy.transit_chains.is_empty() || !policy.fallback_to_auto);
        let overlay_reachable = g.overlay_reachable;
        let candidates = g.candidates_by_exit.get(exit_id)?.clone();

        let all_eligible: Vec<(CandidatePath, PathBottleneckFactors)> = candidates
            .into_iter()
            .filter_map(|c| {
                if excluded.contains(&c.id) {
                    return None;
                }
                if !candidate_supports_transport(
                    &c,
                    overlay_reachable,
                    forbid_direct_udp,
                    require_udp,
                    require_ipv6,
                ) {
                    return None;
                }
                // Strictly exclude candidates with any hard-exhausted Entry hop or Exit!
                let factors = path_bottleneck_factors(&g, &c)?;
                Some((c, factors))
            })
            .collect();

        if all_eligible.is_empty() {
            return None;
        }

        let is_healthy_at = |c: &CandidatePath, metrics: &HashMap<String, PathHealthMetrics>| -> bool {
            let m = metrics.get(&c.id);
            m.map_or(true, |m| m.is_effectively_healthy(now))
        };

        // Preserve identical failover route-diversity narrowing.
        let eligible: Vec<(CandidatePath, PathBottleneckFactors)> = if !hint.avoid_route_ids.is_empty()
        {
            let distinct_healthy: Vec<(CandidatePath, PathBottleneckFactors)> = all_eligible
                .iter()
                .filter(|(c, _)| {
                    let is_avoided = c
                        .failover_route_key()
                        .is_some_and(|rid| hint.avoid_route_ids.contains(rid));
                    !is_avoided && is_healthy_at(c, &g.metrics)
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
            let healthy_direct: Vec<(CandidatePath, PathBottleneckFactors)> = all_eligible
                .iter()
                .filter(|(c, _)| c.is_direct && is_healthy_at(c, &g.metrics))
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

        let healthy_indices: Vec<usize> = eligible
            .iter()
            .enumerate()
            .filter_map(|(idx, (c, _))| is_healthy_at(c, &g.metrics).then_some(idx))
            .collect();

        let chosen_idx: usize = if healthy_indices.is_empty() {
            // Unchanged half-open retry when EVERY eligible candidate is unhealthy.
            eligible
                .iter()
                .enumerate()
                .filter_map(|(idx, (c, _))| {
                    let m = g.metrics.get(&c.id)?;
                    let updated = m.last_updated?;
                    if now.saturating_duration_since(updated) >= ALL_UNHEALTHY_RETRY_COOLDOWN {
                        Some((
                            idx,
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
                .map(|(idx, _, _, _)| idx)?
        } else {
            // 1. Honor strict chain priority tier first (Primary -> Backup -> Auto fallback).
            let min_tier = healthy_indices
                .iter()
                .map(|&idx| eligible[idx].0.chain_tier)
                .min()?;
            let mut tier_indices: Vec<usize> = healthy_indices
                .into_iter()
                .filter(|&idx| eligible[idx].0.chain_tier == min_tier)
                .collect();

            // 2. For Bulk traffic: exclude `InteractiveOnly` hops whenever ANY non-`InteractiveOnly`
            //    eligible candidate exists in this tier!
            if traffic_class == TrafficClass::Bulk
                && tier_indices.iter().any(|&idx| !eligible[idx].1.interactive_only)
            {
                tier_indices.retain(|&idx| !eligible[idx].1.interactive_only);
            }

            // 3. Cross-zone preference: when healthy same-zone (zero cross-zone penalty) candidates
            //    with usable headroom & quota exist, keep traffic inside the same-zone tier rather
            //    than leaking Bulk/Interactive directly across partitioned borders.
            if tier_indices.iter().any(|&idx| {
                eligible[idx].0.cross_zone_penalty_ms == 0
                    && eligible[idx].1.headroom > 0.10
                    && eligible[idx].1.quota_factor > 0.05
            }) {
                tier_indices.retain(|&idx| eligible[idx].0.cross_zone_penalty_ms == 0);
            }

            // 4. Compute multi-factor class weight for each candidate in `tier_indices`.
            let scored_all: Vec<(usize, f64)> = tier_indices
                .into_iter()
                .map(|idx| {
                    let (ref c, factors) = eligible[idx];
                    let m = g.metrics.get(&c.id).cloned().unwrap_or_default();
                    let local_bulk = {
                        let hops = c.distinct_transit_hop_ids();
                        if hops.is_empty() {
                            g.load_counters
                                .get(&c.id)
                                .map(|cnt| cnt.snapshot().1)
                                .unwrap_or(0)
                        } else {
                            hops.into_iter()
                                .map(|hid| {
                                    g.entry_load_counters
                                        .get(hid)
                                        .map(|cnt| cnt.snapshot().1)
                                        .unwrap_or(0)
                                })
                                .max()
                                .unwrap_or(0)
                        }
                    };
                    let w = candidate_weight(c, &m, factors, traffic_class, local_bulk);
                    (idx, w)
                })
                .collect();

            let max_weight = scored_all
                .iter()
                .map(|&(_, w)| w)
                .fold(0.0_f64, f64::max);

            let affinity_key = if traffic_class != TrafficClass::Bulk {
                dst_host
                    .map(|h| h.trim().trim_end_matches('.'))
                    .filter(|h| !h.is_empty())
                    .map(|h| {
                        (
                            hash_str_u64(exit_id),
                            traffic_class,
                            hash_host_ascii_lower_u64(h),
                        )
                    })
            } else {
                None
            };

            // 5. Destination affinity reuse (60s TTL for Interactive / RealtimeUdp, never for Bulk)
            //    as long as the cached path remains eligible and >= 50% of the best candidate weight.
            let affinity_hit = affinity_key.and_then(|key| {
                let cached = g.affinity_cache.get(&key)?;
                if now.saturating_duration_since(cached.last_used) > AFFINITY_TTL {
                    return None;
                }
                scored_all.iter().find_map(|&(idx, w)| {
                    if eligible[idx].0.id == cached.path_id
                        && w >= max_weight * AFFINITY_MIN_WEIGHT_RATIO
                    {
                        Some(idx)
                    } else {
                        None
                    }
                })
            });

            let picked_idx = if let Some(hit_idx) = affinity_hit {
                hit_idx
            } else {
                // 6. Deduplicate multiple protocols per physical node/route so an Entry exposing
                //    3 protocols does not receive 3x weight over a 1-protocol Entry.
                let mut best_by_node: HashMap<String, (usize, f64)> =
                    HashMap::with_capacity(scored_all.len());
                for &(idx, w) in &scored_all {
                    let c = &eligible[idx].0;
                    let node_key = match &c.kind {
                        CandidatePathKind::ChainTransit { route_id, .. } => {
                            format!("chain:{route_id}")
                        }
                        CandidatePathKind::EntryTransit { entry_id, .. } => {
                            format!("entry:{entry_id}")
                        }
                        CandidatePathKind::DirectOverlayMhvf { .. }
                        | CandidatePathKind::DirectExitEndpoint { .. } => "direct".to_string(),
                    };
                    match best_by_node.get_mut(&node_key) {
                        None => {
                            best_by_node.insert(node_key, (idx, w));
                        }
                        Some(cur) => {
                            let replace = w > cur.1 + 1e-12
                                || ((w - cur.1).abs() <= 1e-12
                                    && (c.policy_rank < eligible[cur.0].0.policy_rank
                                        || (c.policy_rank == eligible[cur.0].0.policy_rank
                                            && c.id < eligible[cur.0].0.id)));
                            if replace {
                                *cur = (idx, w);
                            }
                        }
                    }
                }

                // 7. Near-optimal weight pool filter.
                let pool_floor = match traffic_class {
                    TrafficClass::Bulk => BULK_POOL_WEIGHT_FLOOR,
                    TrafficClass::Interactive | TrafficClass::RealtimeUdp => {
                        INTERACTIVE_POOL_WEIGHT_FLOOR
                    }
                };
                let mut pool: Vec<(usize, f64)> = best_by_node
                    .into_values()
                    .filter(|&(_, w)| w >= max_weight * pool_floor)
                    .collect();
                if pool.is_empty() {
                    pool = scored_all;
                }
                pool.sort_by(|&(a, _), &(b, _)| {
                    eligible[a]
                        .0
                        .policy_rank
                        .cmp(&eligible[b].0.policy_rank)
                        .then_with(|| eligible[a].0.id.cmp(&eligible[b].0.id))
                });

                if pool.len() == 1 {
                    pool[0].0
                } else {
                    // 8. Efraimidis-Spirakis Weighted Rendezvous: argmin_i(-ln(U_i) / weight_i)
                    //    O(N), deterministic per flow, smooth anti-flapping across independent clients!
                    let flow_nonce = g.lb_cursor;
                    g.lb_cursor = g.lb_cursor.wrapping_add(1);
                    let dst_hash = dst_host.map(hash_host_ascii_lower_u64).unwrap_or(0)
                        ^ (dst_port as u64).rotate_left(17);
                    let seed = g.wrv_seed;

                    let mut best_idx = pool[0].0;
                    let mut best_key = f64::INFINITY;
                    for &(idx, weight) in &pool {
                        let u = wrv_uniform_open01(seed, dst_hash, flow_nonce, &eligible[idx].0.id);
                        let key = -u.ln() / weight.max(1e-12);
                        if key < best_key {
                            best_key = key;
                            best_idx = idx;
                        }
                    }
                    best_idx
                }
            };

            if let Some(key) = affinity_key {
                if !g.affinity_cache.contains_key(&key)
                    && g.affinity_cache.len() >= MAX_AFFINITY_ENTRIES
                {
                    g.affinity_cache
                        .retain(|_, v| now.saturating_duration_since(v.last_used) <= AFFINITY_TTL);
                    if g.affinity_cache.len() >= MAX_AFFINITY_ENTRIES {
                        if let Some(oldest_key) = g
                            .affinity_cache
                            .iter()
                            .min_by_key(|(_, v)| v.last_used)
                            .map(|(&k, _)| k)
                        {
                            g.affinity_cache.remove(&oldest_key);
                        }
                    }
                }
                g.affinity_cache.insert(
                    key,
                    AffinityEntry {
                        path_id: eligible[picked_idx].0.id.clone(),
                        last_used: now,
                    },
                );
            }

            picked_idx
        };

        let (path, _) = eligible.into_iter().nth(chosen_idx)?;
        g.next_flow_id = g.next_flow_id.saturating_add(1);
        let lease = if acquire_lease {
            Some(Self::acquire_lease_locked(&mut g, &path, traffic_class))
        } else {
            None
        };
        Some(StickyFlowBinding {
            flow_id: g.next_flow_id,
            path,
            credential_rev: g.topology.credential_rev,
            user_token: g.topology.user_vpn_token,
            bound_at: now,
            traffic_class,
            load_lease: lease,
            topology_epoch: g.topology_epoch,
        })
    }

    /// Return current atomic load counts `(interactive, bulk, udp, total_flows)` for `path_id`.
    pub fn load_counts_for_path(&self, path_id: &str) -> (u32, u32, u32, u64) {
        self.inner
            .read()
            .load_counters
            .get(path_id)
            .map(|c| c.snapshot())
            .unwrap_or((0, 0, 0, 0))
    }

    /// Return current aggregate atomic load counts `(interactive, bulk, udp, total_flows)` for `entry_id`.
    pub fn entry_load_counts(&self, entry_id: &str) -> (u32, u32, u32, u64) {
        self.inner
            .read()
            .entry_load_counters
            .get(entry_id)
            .map(|c| c.snapshot())
            .unwrap_or((0, 0, 0, 0))
    }

    /// Return the currently known client region code from the active topology snapshot (if any).
    pub fn client_region_code(&self) -> Option<String> {
        self.inner
            .read()
            .topology
            .client_region_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    /// Return live per-entry concurrency, RTT, and health telemetry for LocalAPI / Desktop UI.
    pub fn entry_load_summaries(&self) -> Vec<EntryLoadSummary> {
        let g = self.inner.read();
        let now = Instant::now();
        let mut out = Vec::with_capacity(g.topology.granted_entries.len());

        struct EntryCandAgg {
            best_healthy_proto: Option<(u64, String)>,
            best_any_proto: Option<(u32, String)>,
            best_healthy_rtt: Option<u32>,
            best_any_rtt: Option<u32>,
            any_candidate: bool,
            any_healthy: bool,
        }

        let mut agg_by_entry: HashMap<&str, EntryCandAgg> = HashMap::new();
        for cands in g.candidates_by_exit.values() {
            for c in cands {
                let Some(eid) = c.entry_id.as_deref() else {
                    continue;
                };
                if !g.overlay_reachable && is_overlay_mhvf_candidate(c) {
                    continue;
                }
                let agg = agg_by_entry.entry(eid).or_insert(EntryCandAgg {
                    best_healthy_proto: None,
                    best_any_proto: None,
                    best_healthy_rtt: None,
                    best_any_rtt: None,
                    any_candidate: false,
                    any_healthy: false,
                });
                agg.any_candidate = true;
                let m = g.metrics.get(&c.id);
                let eff_healthy = m.map_or(true, |m| m.is_effectively_healthy(now));
                let score = m
                    .map(|m| m.score_ms(c.policy_rank))
                    .unwrap_or_else(|| PathHealthMetrics::default().score_ms(c.policy_rank));
                let measured_rtt = m.and_then(|m| m.measured_rtt_ms);

                if agg
                    .best_any_proto
                    .as_ref()
                    .is_none_or(|(pr, _)| c.policy_rank < *pr)
                {
                    agg.best_any_proto = Some((c.policy_rank, c.protocol.clone()));
                }
                if let Some(rtt) = measured_rtt {
                    agg.best_any_rtt = Some(agg.best_any_rtt.map_or(rtt, |prev| prev.min(rtt)));
                }
                if eff_healthy {
                    agg.any_healthy = true;
                    if agg
                        .best_healthy_proto
                        .as_ref()
                        .is_none_or(|(sc, _)| score < *sc)
                    {
                        agg.best_healthy_proto = Some((score, c.protocol.clone()));
                    }
                    if let Some(rtt) = measured_rtt {
                        agg.best_healthy_rtt =
                            Some(agg.best_healthy_rtt.map_or(rtt, |prev| prev.min(rtt)));
                    }
                }
            }
        }

        for entry in &g.topology.granted_entries {
            let agg = agg_by_entry.get(entry.node_id.as_str());
            let protocol = agg
                .and_then(|a| {
                    a.best_healthy_proto
                        .as_ref()
                        .map(|(_, p)| p.clone())
                        .or_else(|| a.best_any_proto.as_ref().map(|(_, p)| p.clone()))
                })
                .or_else(|| {
                    entry
                        .endpoints
                        .iter()
                        .find(|ep| !ep.protocol.eq_ignore_ascii_case("mhgame1"))
                        .map(|ep| ep.protocol.clone())
                })
                .unwrap_or_default();
            let rtt_ms = agg.and_then(|a| a.best_healthy_rtt.or(a.best_any_rtt));
            let (active_interactive, active_bulk, active_udp, total_flows) = g
                .entry_load_counters
                .get(&entry.node_id)
                .map(|c| c.snapshot())
                .unwrap_or((0, 0, 0, 0));
            let healthy = entry.online
                && !entry.schedule_hint.is_hard_exhausted()
                && agg.map_or(true, |a| !a.any_candidate || a.any_healthy);

            out.push(EntryLoadSummary {
                entry_id: entry.node_id.clone(),
                entry_name: entry.name.clone(),
                protocol,
                rtt_ms,
                active_interactive,
                active_bulk,
                active_udp,
                total_flows,
                healthy,
            });
        }

        out
    }

    /// Return clean UI summary for `exit_id` (TCP primary path).
    ///
    /// Exposes ONLY real `measured_rtt_ms` (`None` until an actual probe or dial succeeds),
    /// and scopes `active_flows` & dominant `traffic_class` strictly to the `chosen`
    /// candidate/entry (never summing across different entries for the same exit — P2-5).
    pub fn selected_path_summary(&self, exit_id: &str) -> Option<SelectedPathSummary> {
        let now = Instant::now();
        let chosen = self.evaluate_and_select(exit_id, false, false, now)?;
        let g = self.inner.read();
        let rtt_ms = g.metrics.get(&chosen.id).and_then(|m| m.measured_rtt_ms);
        let (act_i, act_b, act_u) = if let Some(ref eid) = chosen.entry_id {
            let (mut i_sum, mut b_sum, mut u_sum) = (0u32, 0u32, 0u32);
            if let Some(cands) = g.candidates_by_exit.get(exit_id) {
                for c in cands {
                    if c.entry_id.as_deref() == Some(eid.as_str())
                        && c.chain_name == chosen.chain_name
                    {
                        if let Some(cnt) = g.load_counters.get(&c.id) {
                            let (i, b, u, _) = cnt.snapshot();
                            i_sum = i_sum.saturating_add(i);
                            b_sum = b_sum.saturating_add(b);
                            u_sum = u_sum.saturating_add(u);
                        }
                    }
                }
            }
            (i_sum, b_sum, u_sum)
        } else {
            g.load_counters
                .get(&chosen.id)
                .map(|cnt| {
                    let (i, b, u, _) = cnt.snapshot();
                    (i, b, u)
                })
                .unwrap_or((0, 0, 0))
        };
        let active_flows = act_i.saturating_add(act_b).saturating_add(act_u);
        let traffic_class = if active_flows == 0 {
            None
        } else if act_b >= act_i && act_b >= act_u && act_b > 0 {
            Some(TrafficClass::Bulk.as_str().to_string())
        } else if act_u > act_i && act_u > 0 {
            Some(TrafficClass::RealtimeUdp.as_str().to_string())
        } else {
            Some(TrafficClass::Interactive.as_str().to_string())
        };
        Some(SelectedPathSummary {
            exit_id: chosen.exit_id,
            entry_id: chosen.entry_id,
            entry_name: chosen.entry_name,
            protocol: chosen.protocol,
            rtt_ms,
            mode: chosen.mode_label,
            hop_names: chosen.hop_names,
            chain_name: chosen.chain_name,
            traffic_class,
            active_flows,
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
                if ep.protocol.eq_ignore_ascii_case("mhgame1") {
                    continue;
                }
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
            if ep.protocol.eq_ignore_ascii_case("mhgame1") {
                continue;
            }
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
                    if ep.protocol.eq_ignore_ascii_case("mhgame1") {
                        continue;
                    }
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
                schedule_hint: Default::default(),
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
                schedule_hint: Default::default(),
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
                schedule_hint: Default::default(),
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
                schedule_hint: Default::default(),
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
            schedule_hint: Default::default(),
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
                schedule_hint: Default::default(),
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
                schedule_hint: Default::default(),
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

    fn multi_entry_cn_topology(policy: AdminTransitPolicy) -> VpnTopologySnapshot {
        let mk_entry = |id: &str, name: &str, ip: &str, pub_ip: &str, rtt: u32| VpnEntryNodeInfo {
            node_id: id.into(),
            name: name.into(),
            overlay_ip: ip.into(),
            flow_port: 18443,
            region_code: "CN".into(),
            online: true,
            rtt_ms: Some(rtt),
            endpoints: vec![VpnProtocolEndpoint {
                protocol: "vless-reality".into(),
                host: pub_ip.into(),
                port: 18445,
                sni: Some("www.apple.com".into()),
                public_key: Some("pk-entry".into()),
                short_id: Some("0102".into()),
                server_ipsk_b64: None,
                obfs: None,
                obfs_password: None,
                alpn: vec![],
                skip_cert_verify: false,
                supports_ipv6: false,
                supports_udp: true,
            }],
            schedule_hint: Default::default(),
        };

        VpnTopologySnapshot {
            tenant_id: "t-lb".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-jp".into(),
                name: "Tokyo Exit".into(),
                overlay_ip: "100.64.0.90".into(),
                flow_port: 18443,
                region_code: "JP".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(70),
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![
                mk_entry("entry-gz", "po0-gz", "100.64.0.11", "198.51.100.11", 25),
                mk_entry("entry-sh", "po0-sh", "100.64.0.12", "198.51.100.12", 28),
                mk_entry("entry-sz", "po0-sz", "100.64.0.13", "198.51.100.13", 30),
            ],
            allow_direct_exit: true,
            transit_policy: policy,
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x99u8; 32],
            credential_rev: 5,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        }
    }

    #[test]
    fn traffic_class_classify_interactive_bulk_and_realtime_udp() {
        // Low-latency interactive TCP ports & AI/web APIs -> Interactive
        assert_eq!(
            TrafficClass::classify(Some("git.example.com"), 22, false),
            TrafficClass::Interactive
        );
        assert_eq!(
            TrafficClass::classify(Some("codeload.github.com"), 22, false),
            TrafficClass::Interactive
        );
        assert_eq!(
            TrafficClass::classify(Some("dns.google"), 853, false),
            TrafficClass::Interactive
        );
        assert_eq!(
            TrafficClass::classify(Some("api.openai.com"), 443, false),
            TrafficClass::Interactive
        );
        assert_eq!(
            TrafficClass::classify(Some("claude.ai"), 443, false),
            TrafficClass::Interactive
        );
        assert_eq!(
            TrafficClass::classify(None, 443, false),
            TrafficClass::Interactive
        );

        // Bulk media / CDN / GitHub release / HuggingFace / Docker / apt hosts -> Bulk
        for host in [
            "rr2---sn-4g5ednsd.googlevideo.com",
            "GOOGLEVIDEO.COM.",
            "ipv4-c001.nflxvideo.net",
            "video-weaver.ttvnw.net",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "codeload.github.com",
            "cdn-lfs.huggingface.co",
            "cdn-lfs-us-1.huggingface.co",
            "registry-1.docker.io",
            "production.cloudflare.docker.com",
            "my-bucket.s3.amazonaws.com",
            "storage.googleapis.com",
            "archive.ubuntu.com",
            "deb.debian.org",
            "dl.google.com",
        ] {
            assert_eq!(
                TrafficClass::classify(Some(host), 443, false),
                TrafficClass::Bulk,
                "expected Bulk for host {host}"
            );
        }

        // Non-dot-boundary suffix must NOT false-match Bulk
        assert_eq!(
            TrafficClass::classify(Some("notgooglevideo.com"), 443, false),
            TrafficClass::Interactive
        );

        // All UDP (including DNS UDP 53 and QUIC 443) -> RealtimeUdp
        assert_eq!(
            TrafficClass::classify(Some("1.1.1.1"), 53, true),
            TrafficClass::RealtimeUdp
        );
        assert_eq!(
            TrafficClass::classify(Some("rr2.googlevideo.com"), 443, true),
            TrafficClass::RealtimeUdp
        );
    }

    #[test]
    fn multi_entry_bulk_load_balancing_spreads_across_near_optimal_same_zone_entries() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(multi_entry_cn_topology(AdminTransitPolicy::default()));
        let t0 = Instant::now();

        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        let p_sh = "relay:exit-jp:entry-sh:vless-reality:18445";
        let p_sz = "relay:exit-jp:entry-sz:vless-reality:18445";
        sel.set_metrics(p_gz, Some(30), 0, true, t0);
        sel.set_metrics(p_sh, Some(34), 0, true, t0);
        sel.set_metrics(p_sz, Some(38), 0, true, t0);
        // Direct exit has cross-zone +400ms penalty so it stays outside the near-optimal pool.
        sel.set_metrics("direct:exit-jp:mhvf1", Some(50), 0, true, t0);

        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        let mut active_bulk_flows = Vec::new();
        let mut counts_by_entry: HashMap<String, usize> = HashMap::new();
        for _ in 0..90 {
            let b = sel
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Bulk,
                    Some("rr1.googlevideo.com"),
                    443,
                    false,
                    false,
                    &empty,
                    &hint,
                    t0,
                )
                .expect("bulk flow should bind");
            assert_eq!(b.traffic_class, TrafficClass::Bulk);
            assert!(b.load_lease.is_some());
            let eid = b.path.entry_id.clone().expect("must choose CN entry");
            *counts_by_entry.entry(eid).or_insert(0) += 1;
            active_bulk_flows.push(b);
        }

        // 90 concurrent Bulk flows to the same CDN host MUST spread cleanly across all 3 entries
        // via Weighted Rendezvous — proving Bulk NEVER sticky-pins to one entry!
        for eid in ["entry-gz", "entry-sh", "entry-sz"] {
            let c = counts_by_entry.get(eid).copied().unwrap_or(0);
            assert!(
                c >= 12,
                "expected Weighted Rendezvous to spread Bulk across {eid}, got {counts_by_entry:?}"
            );
        }
        assert_eq!(counts_by_entry.values().sum::<usize>(), 90);

        let summaries = sel.entry_load_summaries();
        assert_eq!(summaries.len(), 3);
        for s in &summaries {
            let expected = counts_by_entry.get(&s.entry_id).copied().unwrap_or(0) as u32;
            assert_eq!(s.active_bulk, expected);
            assert_eq!(s.active_interactive, 0);
            assert_eq!(s.total_flows, expected as u64);
            assert!(s.healthy);
        }

        drop(active_bulk_flows);
        for s in sel.entry_load_summaries() {
            let expected = counts_by_entry.get(&s.entry_id).copied().unwrap_or(0) as u64;
            assert_eq!(s.active_bulk, 0);
            assert_eq!(s.total_flows, expected);
        }
    }

    #[test]
    fn interactive_flows_steer_away_from_entry_carrying_bulk_downloads() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(multi_entry_cn_topology(AdminTransitPolicy::default()));
        let t0 = Instant::now();

        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        let p_sh = "relay:exit-jp:entry-sh:vless-reality:18445";
        let p_sz = "relay:exit-jp:entry-sz:vless-reality:18445";
        // entry-gz is slightly faster at idle (28ms vs 35ms vs 160ms out-of-pool)
        sel.set_metrics(p_gz, Some(28), 0, true, t0);
        sel.set_metrics(p_sh, Some(35), 0, true, t0);
        sel.set_metrics(p_sz, Some(160), 0, true, t0);

        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        // Place 6 concurrent Bulk downloads onto `entry-gz` (excluding sh & sz to pin the bulk load).
        let mut only_gz_excl = HashSet::new();
        only_gz_excl.insert(p_sh.to_string());
        only_gz_excl.insert(p_sz.to_string());
        let mut bulk_holds = Vec::new();
        for _ in 0..6 {
            let b = sel
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Bulk,
                    Some("objects.githubusercontent.com"),
                    443,
                    false,
                    false,
                    &only_gz_excl,
                    &hint,
                    t0,
                )
                .unwrap();
            assert_eq!(b.path.entry_id.as_deref(), Some("entry-gz"));
            bulk_holds.push(b);
        }

        // Now Interactive SSH / AI requests arrive:
        // entry-gz effective L = 28 + 6*20 = 148ms vs entry-sh L = 35ms ->
        // weight_gz / weight_sh = (55 / 168)^1.5 = 0.187 < 0.25 floor -> MUST steer to entry-sh!
        let ssh = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Interactive,
                Some("api.openai.com"),
                443,
                false,
                false,
                &empty,
                &hint,
                t0,
            )
            .unwrap();
        assert_eq!(
            ssh.path.entry_id.as_deref(),
            Some("entry-sh"),
            "Interactive flow must steer away from entry-gz carrying Bulk downloads"
        );
        assert_eq!(sel.entry_load_counts("entry-gz").1, 6);
        assert_eq!(sel.entry_load_counts("entry-sh").0, 1);

        drop(bulk_holds);
        assert_eq!(sel.entry_load_counts("entry-gz").1, 0);
        drop(ssh);
        assert_eq!(sel.entry_load_counts("entry-sh").0, 0);
    }

    #[test]
    fn flow_load_lease_raii_decrement_and_clone_safety() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(multi_entry_cn_topology(AdminTransitPolicy::default()));
        let t0 = Instant::now();
        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        sel.set_metrics(p_gz, Some(20), 0, true, t0);
        sel.set_metrics("relay:exit-jp:entry-sh:vless-reality:18445", Some(120), 0, true, t0);
        sel.set_metrics("relay:exit-jp:entry-sz:vless-reality:18445", Some(120), 0, true, t0);

        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        let b1 = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::RealtimeUdp,
                Some("meet.example.com"),
                3478,
                true,
                false,
                &empty,
                &hint,
                t0,
            )
            .unwrap();
        assert_eq!(b1.path.id, p_gz);
        assert_eq!(sel.load_counts_for_path(p_gz), (0, 0, 1, 1));
        assert_eq!(sel.entry_load_counts("entry-gz"), (0, 0, 1, 1));

        // Cloning StickyFlowBinding shares Arc<FlowLoadLease>: dropping clones MUST NOT decrement!
        let b1_clone_a = b1.clone();
        let b1_clone_b = b1.clone();
        drop(b1_clone_a);
        assert_eq!(sel.load_counts_for_path(p_gz), (0, 0, 1, 1));
        drop(b1_clone_b);
        assert_eq!(sel.load_counts_for_path(p_gz), (0, 0, 1, 1));

        // Dropping final owner decrements exactly once (zero underflow, total_flows preserved).
        drop(b1);
        assert_eq!(sel.load_counts_for_path(p_gz), (0, 0, 0, 1));
        assert_eq!(sel.entry_load_counts("entry-gz"), (0, 0, 0, 1));
    }

    #[test]
    fn interactive_destination_affinity_pins_same_host_and_sheds_when_degraded() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(multi_entry_cn_topology(AdminTransitPolicy::default()));
        let t0 = Instant::now();

        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        let p_sh = "relay:exit-jp:entry-sh:vless-reality:18445";
        let p_sz = "relay:exit-jp:entry-sz:vless-reality:18445";
        sel.set_metrics(p_gz, Some(30), 0, true, t0);
        sel.set_metrics(p_sh, Some(30), 0, true, t0);
        sel.set_metrics(p_sz, Some(150), 0, true, t0);

        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        // First Interactive flow to api.openai.com picks one of the tied entries and caches affinity.
        let f1 = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Interactive,
                Some("API.OpenAI.com."),
                443,
                false,
                false,
                &empty,
                &hint,
                t0,
            )
            .unwrap();
        let pinned_path = f1.path.id.clone();

        // Subsequent Interactive flows to the SAME host within 60s reuse the pinned entry
        // (even though the other entry has 0 active flows, load delta = 3ms <= 25ms margin!).
        let f2 = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Interactive,
                Some("api.openai.com"),
                443,
                false,
                false,
                &empty,
                &hint,
                t0 + Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(
            f2.path.id, pinned_path,
            "same-host Interactive flows within TTL & margin must preserve destination affinity"
        );

        // Now pinned entry degrades severely (200ms -> exits near-optimal pool) -> MUST shed immediately!
        let t1 = t0 + Duration::from_secs(15);
        sel.set_metrics(&pinned_path, Some(200), 0, true, t1);
        let f3 = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Interactive,
                Some("api.openai.com"),
                443,
                false,
                false,
                &empty,
                &hint,
                t1,
            )
            .unwrap();
        assert_ne!(
            f3.path.id, pinned_path,
            "degraded entry must immediately lose destination affinity"
        );

        // Also test unhealthy exclusion: mark f3's path unhealthy -> sheds to remaining healthy entry.
        let t2 = t1 + Duration::from_secs(1);
        sel.mark_unhealthy(&f3.path.id, t2);
        let f4 = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Interactive,
                Some("api.openai.com"),
                443,
                false,
                false,
                &empty,
                &hint,
                t2,
            )
            .unwrap();
        assert_ne!(f4.path.id, f3.path.id);
    }

    #[test]
    fn admin_pin_chain_strictly_overrides_auto_load_balancing() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let policy = AdminTransitPolicy {
            mode: TransitPolicyMode::PinChain,
            pinned_entries: vec!["entry-gz".into()],
            protocol_order: vec!["vless-reality".into()],
            forbid_direct_udp: false,
            transit_chains: vec![],
            fallback_to_auto: true,
            policy_rev: 7,
        };
        sel.update_topology(multi_entry_cn_topology(policy));
        let t0 = Instant::now();

        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        sel.set_metrics(p_gz, Some(45), 0, true, t0);
        // Even if entry-sh and entry-sz would be faster, PinChain strictly restricts candidates to entry-gz.
        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        let mut holds = Vec::new();
        for _ in 0..5 {
            let b = sel
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Bulk,
                    Some("rr1.googlevideo.com"),
                    443,
                    false,
                    false,
                    &empty,
                    &hint,
                    t0,
                )
                .unwrap();
            assert_eq!(b.path.entry_id.as_deref(), Some("entry-gz"));
            assert_eq!(b.path.mode_label, "pin_chain");
            holds.push(b);
        }
        // Even with 5 active Bulk flows on entry-gz, Interactive STILL obeys PinChain!
        let ssh = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Interactive,
                Some("api.openai.com"),
                443,
                false,
                false,
                &empty,
                &hint,
                t0,
            )
            .unwrap();
        assert_eq!(ssh.path.entry_id.as_deref(), Some("entry-gz"));
        assert_eq!(sel.entry_load_counts("entry-gz"), (1, 5, 0, 6));
        assert_eq!(sel.entry_load_counts("entry-sh"), (0, 0, 0, 0));

        // Explicit multi-hop chain priority tiers also strictly supersede load balancing:
        // Primary chain (priority 0) keeps all traffic over Backup chain (priority 1) while healthy.
        let chain_policy = AdminTransitPolicy {
            mode: TransitPolicyMode::PinChain,
            pinned_entries: vec![],
            protocol_order: vec!["vless-reality".into()],
            forbid_direct_udp: false,
            transit_chains: vec![
                VpnTransitChainSpec {
                    name: "Primary GZ".into(),
                    hop_node_ids: vec!["entry-gz".into()],
                    client_regions: vec!["CN".into()],
                    priority: 0,
                },
                VpnTransitChainSpec {
                    name: "Backup SH".into(),
                    hop_node_ids: vec!["entry-sh".into()],
                    client_regions: vec!["CN".into()],
                    priority: 1,
                },
            ],
            fallback_to_auto: false,
            policy_rev: 8,
        };
        sel.update_topology(multi_entry_cn_topology(chain_policy));
        let mut chain_holds = Vec::new();
        for _ in 0..4 {
            let b = sel
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Bulk,
                    Some("registry-1.docker.io"),
                    443,
                    false,
                    false,
                    &empty,
                    &hint,
                    t0,
                )
                .unwrap();
            assert_eq!(b.path.chain_name.as_deref(), Some("Primary GZ"));
            assert_eq!(b.path.entry_id.as_deref(), Some("entry-gz"));
            chain_holds.push(b);
        }
    }

    #[test]
    fn selected_path_summary_scopes_loads_to_chosen_entry_and_update_topology_prunes_metrics() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(multi_entry_cn_topology(AdminTransitPolicy::default()));
        let t0 = Instant::now();

        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        let p_sh = "relay:exit-jp:entry-sh:vless-reality:18445";
        let p_sz = "relay:exit-jp:entry-sz:vless-reality:18445";
        // entry-gz is strictly fastest so evaluate_and_select chooses entry-gz.
        sel.set_metrics(p_gz, Some(20), 0, true, t0);
        sel.set_metrics(p_sh, Some(22), 0, true, t0);
        sel.set_metrics(p_sz, Some(150), 0, true, t0);

        let mut excl_for_gz = HashSet::new();
        excl_for_gz.insert(p_sh.to_string());
        excl_for_gz.insert(p_sz.to_string());
        let hint = SmartFailoverHint::default();
        // Put 1 interactive flow on entry-gz, then put 3 bulk flows on entry-sh.
        let f_gz = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Interactive,
                Some("api.openai.com"),
                443,
                false,
                false,
                &excl_for_gz,
                &hint,
                t0,
            )
            .unwrap();
        assert_eq!(f_gz.path.id, p_gz);

        let mut excl_for_sh = HashSet::new();
        excl_for_sh.insert(p_gz.to_string());
        excl_for_sh.insert(p_sz.to_string());
        let mut sh_holds = Vec::new();
        for _ in 0..3 {
            let b = sel
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Bulk,
                    Some("rr1.googlevideo.com"),
                    443,
                    false,
                    false,
                    &excl_for_sh,
                    &hint,
                    t0,
                )
                .unwrap();
            assert_eq!(b.path.id, p_sh);
            sh_holds.push(b);
        }

        // P2-5: selected_path_summary("exit-jp") picks entry-gz and MUST report ONLY
        // entry-gz's 1 interactive flow (NOT summing entry-sh's 3 bulk flows!).
        let summary = sel.selected_path_summary("exit-jp").unwrap();
        assert_eq!(summary.entry_id.as_deref(), Some("entry-gz"));
        assert_eq!(summary.active_flows, 1);
        assert_eq!(summary.traffic_class.as_deref(), Some("interactive"));
        drop(f_gz);
        drop(sh_holds);

        // P2-6: update_topology removes entry-sz -> stale metric key MUST be pruned from `metrics`.
        assert!(sel.metrics_for(p_sz).is_some());
        let mut shrunk = multi_entry_cn_topology(AdminTransitPolicy::default());
        shrunk.granted_entries.retain(|e| e.node_id != "entry-sz");
        sel.update_topology(shrunk);
        assert!(
            sel.metrics_for(p_sz).is_none(),
            "removed candidate path_id must be pruned from metrics"
        );
        assert!(
            sel.metrics_for(p_gz).is_some(),
            "retained candidate path_id metrics must be preserved"
        );
    }

    #[test]
    fn peak_ewma_rtt_and_jitter_ewma_track_spikes_and_decay() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(multi_entry_cn_topology(AdminTransitPolicy::default()));
        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        let t0 = Instant::now();

        sel.record_probe(p_gz, Some(20), 0, t0);
        let m0 = sel.metrics_for(p_gz).unwrap();
        assert_eq!(m0.peak_rtt_ms, Some(20.0));
        assert_eq!(m0.jitter_ms, 0.0);

        // Spike to 200 ms: Peak-EWMA jumps immediately to 200 ms, jitter reflects |200 - 20| = 180 ms
        let t1 = t0 + Duration::from_secs(1);
        sel.record_probe(p_gz, Some(200), 0, t1);
        let m1 = sel.metrics_for(p_gz).unwrap();
        assert_eq!(m1.peak_rtt_ms, Some(200.0));
        assert!((m1.jitter_ms - 180.0).abs() < 1e-6);

        // Recovery to 20 ms after dt = 10 s (= tau): Peak-EWMA decays smoothly to ~86.2 ms
        let t2 = t1 + Duration::from_secs(10);
        sel.record_probe(p_gz, Some(20), 0, t2);
        let m2 = sel.metrics_for(p_gz).unwrap();
        let peak = m2.peak_rtt_ms.unwrap();
        let expected = 200.0 * (-1.0_f64).exp() + 20.0 * (1.0 - (-1.0_f64).exp());
        assert!(
            (peak - expected).abs() < 0.5,
            "Peak-EWMA at dt=tau=10s should be ~{expected:.2}ms, got {peak:.2}ms"
        );
        assert!(m2.jitter_ms > 100.0, "jitter EWMA should stay elevated after spike");
    }

    #[test]
    fn multifactor_scheduling_priority_bulk_policy_quota_burn_and_interactive_rtt() {
        use crate::topology::{NodeScheduleHint, TrafficPolicy};

        // 1. Priority boost on equal RTT & capacity
        let mut topo_prio = multi_entry_cn_topology(AdminTransitPolicy::default());
        topo_prio.granted_entries.retain(|e| e.node_id != "entry-sz");
        for e in &mut topo_prio.granted_entries {
            if e.node_id == "entry-gz" {
                e.schedule_hint.priority = 90;
            } else if e.node_id == "entry-sh" {
                e.schedule_hint.priority = 20;
            }
        }
        let sel_prio = SmartPathSelector::new(HysteresisConfig::default());
        sel_prio.update_topology(topo_prio);
        let t0 = Instant::now();
        let p_gz = "relay:exit-jp:entry-gz:vless-reality:18445";
        let p_sh = "relay:exit-jp:entry-sh:vless-reality:18445";
        sel_prio.set_metrics(p_gz, Some(30), 0, true, t0);
        sel_prio.set_metrics(p_sh, Some(30), 0, true, t0);
        sel_prio.set_metrics("direct:exit-jp:mhvf1", Some(80), 0, true, t0);

        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        let mut gz_hits = 0usize;
        let mut sh_hits = 0usize;
        for i in 0..200 {
            let host = format!("app-{i}.example.com");
            let b = sel_prio
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Interactive,
                    Some(&host),
                    443,
                    false,
                    false,
                    &empty,
                    &hint,
                    t0,
                )
                .unwrap();
            match b.path.entry_id.as_deref() {
                Some("entry-gz") => gz_hits += 1,
                Some("entry-sh") => sh_hits += 1,
                other => panic!("unexpected entry {other:?}"),
            }
        }
        assert!(
            gz_hits > 140 && gz_hits > sh_hits * 2,
            "priority=90 entry must dominate equal-RTT priority=20 entry: gz={gz_hits}, sh={sh_hits}"
        );

        // 2. Bulk avoids InteractiveOnly & high-burn/saturated nodes; Interactive prefers low RTT
        let mut topo = multi_entry_cn_topology(AdminTransitPolicy::default());
        for e in &mut topo.granted_entries {
            match e.node_id.as_str() {
                "entry-gz" => {
                    // Low-RTT InteractiveOnly node
                    e.schedule_hint = NodeScheduleHint {
                        traffic_policy: TrafficPolicy::InteractiveOnly,
                        max_bandwidth_mbps: Some(200),
                        ..Default::default()
                    };
                }
                "entry-sh" => {
                    // High-burn-rate + heavily utilized All node
                    e.schedule_hint = NodeScheduleHint {
                        traffic_policy: TrafficPolicy::All,
                        max_bandwidth_mbps: Some(200),
                        bw_util_pct: 90,
                        quota_used_pct: Some(85),
                        quota_elapsed_pct: 10,
                        soft_limit_pct: 80,
                        hard_limit_pct: 95,
                        ..Default::default()
                    };
                }
                "entry-sz" => {
                    // Healthy BulkPreferred high-headroom node with higher RTT
                    e.schedule_hint = NodeScheduleHint {
                        traffic_policy: TrafficPolicy::BulkPreferred,
                        max_bandwidth_mbps: Some(1000),
                        bw_util_pct: 10,
                        quota_used_pct: Some(15),
                        quota_elapsed_pct: 50,
                        soft_limit_pct: 80,
                        hard_limit_pct: 95,
                        ..Default::default()
                    };
                }
                _ => {}
            }
        }
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(topo.clone());
        let p_sz = "relay:exit-jp:entry-sz:vless-reality:18445";
        sel.set_metrics(p_gz, Some(10), 0, true, t0);
        sel.set_metrics(p_sh, Some(30), 0, true, t0);
        sel.set_metrics(p_sz, Some(90), 0, true, t0);
        sel.set_metrics("direct:exit-jp:mhvf1", Some(100), 0, true, t0);

        let mut bulk_counts: HashMap<String, usize> = HashMap::new();
        for _ in 0..100 {
            let b = sel
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Bulk,
                    Some("rr1.googlevideo.com"),
                    443,
                    false,
                    false,
                    &empty,
                    &hint,
                    t0,
                )
                .unwrap();
            *bulk_counts
                .entry(b.path.entry_id.clone().unwrap_or_default())
                .or_default() += 1;
        }
        assert_eq!(
            bulk_counts.get("entry-gz").copied().unwrap_or(0),
            0,
            "Bulk MUST avoid InteractiveOnly entry when non-InteractiveOnly entries exist"
        );
        let sz_bulk = bulk_counts.get("entry-sz").copied().unwrap_or(0);
        let sh_bulk = bulk_counts.get("entry-sh").copied().unwrap_or(0);
        assert!(
            sz_bulk > 85 && sz_bulk > sh_bulk * 5,
            "Bulk must strongly prefer high-headroom BulkPreferred entry over high-burn saturated entry: sz={sz_bulk}, sh={sh_bulk}"
        );

        let mut inter_gz = 0usize;
        for i in 0..80 {
            let host = format!("api-{i}.openai.com");
            let b = sel
                .bind_sticky_flow_classified(
                    "exit-jp",
                    TrafficClass::Interactive,
                    Some(&host),
                    443,
                    false,
                    false,
                    &empty,
                    &hint,
                    t0,
                )
                .unwrap();
            if b.path.entry_id.as_deref() == Some("entry-gz") {
                inter_gz += 1;
            }
        }
        assert!(
            inter_gz > 65,
            "Interactive traffic must strongly prefer low Peak-EWMA RTT entry-gz (10ms vs 90ms), got {inter_gz}/80"
        );

        // Fallback check: when ALL entries are InteractiveOnly, Bulk still selects cleanly!
        let mut all_inter = topo;
        for e in &mut all_inter.granted_entries {
            e.schedule_hint.traffic_policy = TrafficPolicy::InteractiveOnly;
        }
        sel.update_topology(all_inter);
        let b_fallback = sel.bind_sticky_flow_classified(
            "exit-jp",
            TrafficClass::Bulk,
            Some("rr1.googlevideo.com"),
            443,
            false,
            false,
            &empty,
            &hint,
            t0,
        );
        assert!(
            b_fallback.is_some(),
            "Bulk must fall back cleanly when every candidate is InteractiveOnly"
        );
    }

    #[test]
    fn hard_exhausted_strictly_excluded_even_for_pinned_route_and_telemetry_preserves_fingerprint() {
        let mut policy = AdminTransitPolicy::default();
        policy.mode = TransitPolicyMode::PinChain;
        policy.pinned_entries = vec!["entry-gz".to_string()];

        let base_topo = multi_entry_cn_topology(policy.clone());
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(base_topo.clone());
        let fp_initial = sel.effective_routing_fingerprint();
        let t0 = Instant::now();

        // Initially pinned entry-gz is selected
        let b0 = sel.bind_sticky_flow_decision_classified(
            "exit-jp",
            TrafficClass::Interactive,
            Some("api.example.com"),
            443,
            false,
            false,
            &HashSet::new(),
            &SmartFailoverHint::default(),
            t0,
        );
        match b0 {
            SmartRouteDecision::Selected(b) => {
                assert_eq!(b.path.entry_id.as_deref(), Some("entry-gz"));
            }
            other => panic!("expected pinned entry-gz selected, got {other:?}"),
        }

        // Update dynamic telemetry fields (utilization, quota_used_pct, soft_throttled, hard_exhausted):
        // effective_routing_fingerprint() MUST remain 100% unchanged!
        let mut exhausted_topo = base_topo.clone();
        for e in &mut exhausted_topo.granted_entries {
            if e.node_id == "entry-gz" {
                e.schedule_hint.bw_util_pct = 94;
                e.schedule_hint.cpu_util_pct = 88;
                e.schedule_hint.mem_util_pct = 75;
                e.schedule_hint.quota_used_pct = Some(95);
                e.schedule_hint.quota_elapsed_pct = 40;
                e.schedule_hint.soft_throttled = true;
                e.schedule_hint.hard_exhausted = true;
            }
        }
        sel.update_topology(exhausted_topo);
        assert_eq!(
            sel.effective_routing_fingerprint(),
            fp_initial,
            "live telemetry & quota hint updates MUST NOT alter effective_routing_fingerprint()"
        );

        // Even on PinChain, hard_exhausted hop MUST be strictly excluded!
        assert!(sel.evaluate_and_select("exit-jp", false, false, t0).is_none());
        let denied = sel.bind_sticky_flow_decision_classified(
            "exit-jp",
            TrafficClass::Interactive,
            Some("api.example.com"),
            443,
            false,
            false,
            &HashSet::new(),
            &SmartFailoverHint::default(),
            t0,
        );
        assert!(
            matches!(denied, SmartRouteDecision::Denied(_)),
            "hard_exhausted pinned entry must be strictly excluded (Denied), got {denied:?}"
        );

        // Also verify explicit transit_chain with fallback_to_auto=false excludes hard_exhausted hop!
        let mut chain_topo = base_topo.clone();
        chain_topo.transit_policy = AdminTransitPolicy {
            mode: TransitPolicyMode::Auto,
            pinned_entries: vec![],
            protocol_order: vec![],
            forbid_direct_udp: false,
            transit_chains: vec![crate::topology::VpnTransitChainSpec {
                name: "Pinned Chain".into(),
                hop_node_ids: vec!["entry-gz".into()],
                client_regions: vec![],
                priority: 0,
            }],
            fallback_to_auto: false,
            policy_rev: 2,
        };
        for e in &mut chain_topo.granted_entries {
            if e.node_id == "entry-gz" {
                e.schedule_hint.hard_exhausted = true;
            }
        }
        sel.update_topology(chain_topo);
        assert!(
            sel.evaluate_and_select("exit-jp", false, false, t0).is_none(),
            "hard_exhausted explicit transit chain hop must be strictly excluded"
        );

        // When two pinned entries exist and entry-gz is authoritatively hard_exhausted,
        // traffic MUST immediately exclude entry-gz and select entry-sh!
        let mut two_pin = base_topo;
        two_pin.transit_policy.pinned_entries =
            vec!["entry-gz".to_string(), "entry-sh".to_string()];
        for e in &mut two_pin.granted_entries {
            if e.node_id == "entry-gz" {
                e.schedule_hint.quota_used_pct = Some(95);
                e.schedule_hint.hard_limit_pct = 95;
                e.schedule_hint.hard_exhausted = true;
            }
        }
        sel.update_topology(two_pin);
        let b2 = sel.bind_sticky_flow_decision_classified(
            "exit-jp",
            TrafficClass::Interactive,
            Some("api.example.com"),
            443,
            false,
            false,
            &HashSet::new(),
            &SmartFailoverHint::default(),
            t0,
        );
        match b2 {
            SmartRouteDecision::Selected(b) => {
                assert_eq!(b.path.entry_id.as_deref(), Some("entry-sh"));
            }
            other => panic!("expected failover to non-exhausted entry-sh, got {other:?}"),
        }
    }

    #[test]
    fn rounded_95_pct_quota_bucket_without_hard_exhausted_stays_eligible() {
        let mut topo = multi_entry_cn_topology(AdminTransitPolicy {
            mode: TransitPolicyMode::PinChain,
            pinned_entries: vec!["entry-gz".to_string()],
            protocol_order: vec![],
            forbid_direct_udp: false,
            transit_chains: vec![],
            fallback_to_auto: true,
            policy_rev: 1,
        });
        for e in &mut topo.granted_entries {
            if e.node_id == "entry-gz" {
                // Simulates 94% actual usage rounded into 95% display bucket while still usable.
                e.schedule_hint.quota_used_pct = Some(95);
                e.schedule_hint.hard_limit_pct = 95;
                e.schedule_hint.hard_exhausted = false;
            }
        }
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(topo);
        let t0 = Instant::now();

        assert!(
            !sel.is_exit_hard_exhausted("exit-jp"),
            "rounded 95% bucket with hard_exhausted=false must NOT mark exit hard-exhausted"
        );
        assert!(
            sel.evaluate_and_select("exit-jp", false, false, t0).is_some(),
            "rounded 95% bucket with hard_exhausted=false must remain selectable"
        );
        match sel.bind_sticky_flow_decision_classified(
            "exit-jp",
            TrafficClass::Bulk,
            Some("dl.google.com"),
            443,
            false,
            false,
            &HashSet::new(),
            &SmartFailoverHint::default(),
            t0,
        ) {
            SmartRouteDecision::Selected(b) => {
                assert_eq!(b.path.entry_id.as_deref(), Some("entry-gz"));
            }
            other => panic!("expected usable entry-gz to stay eligible, got {other:?}"),
        }
    }

    #[test]
    fn multi_hop_chain_lease_tracks_and_releases_all_distinct_transit_hops() {
        let mut topo = multi_entry_cn_topology(AdminTransitPolicy {
            mode: TransitPolicyMode::Auto,
            pinned_entries: vec![],
            protocol_order: vec![],
            forbid_direct_udp: false,
            transit_chains: vec![crate::topology::VpnTransitChainSpec {
                name: "3-Hop Chain".into(),
                hop_node_ids: vec![
                    "entry-gz".into(),
                    "entry-sh".into(),
                    "entry-sz".into(),
                ],
                client_regions: vec![],
                priority: 0,
            }],
            fallback_to_auto: false,
            policy_rev: 1,
        });
        topo.allow_direct_exit = false;
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(topo);
        let t0 = Instant::now();

        let binding = sel
            .bind_sticky_flow_classified(
                "exit-jp",
                TrafficClass::Bulk,
                Some("dl.google.com"),
                443,
                false,
                false,
                &HashSet::new(),
                &SmartFailoverHint::default(),
                t0,
            )
            .expect("3-hop chain must be selected");
        assert!(binding.load_lease.is_some());

        // ALL THREE distinct transit hops (hop0=entry-gz, hop1=entry-sh, hop2=entry-sz)
        // must show 1 active Bulk flow while the lease is held!
        for hop in ["entry-gz", "entry-sh", "entry-sz"] {
            assert_eq!(
                sel.entry_load_counts(hop),
                (0, 1, 0, 1),
                "transit hop {hop} must acquire active Bulk flow lease"
            );
        }

        // Dropping the binding releases the lease on EVERY distinct transit hop cleanly!
        drop(binding);
        for hop in ["entry-gz", "entry-sh", "entry-sz"] {
            assert_eq!(
                sel.entry_load_counts(hop),
                (0, 0, 0, 1),
                "transit hop {hop} must release active Bulk flow lease on drop"
            );
        }
    }

    #[test]
    fn exit_hard_exhaustion_is_transport_specific_for_udp_vs_tcp() {
        let mut topo = multi_entry_cn_topology(AdminTransitPolicy {
            mode: TransitPolicyMode::Auto,
            pinned_entries: vec![],
            protocol_order: vec![],
            forbid_direct_udp: true,
            transit_chains: vec![],
            fallback_to_auto: true,
            policy_rev: 1,
        });
        topo.allow_direct_exit = true;
        // Keep a single entry (entry-gz) with a UDP-capable endpoint and mark it hard_exhausted.
        topo.granted_entries.retain(|e| e.node_id == "entry-gz");
        topo.granted_entries[0].endpoints[0].supports_udp = true;
        topo.granted_entries[0].schedule_hint.hard_exhausted = true;

        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(topo);

        // Direct path to exit-jp is healthy & TCP-capable -> TCP is NOT exhausted!
        assert!(
            !sel.is_exit_hard_exhausted_for_transport("exit-jp", false, false),
            "healthy direct TCP candidate keeps TCP non-exhausted"
        );
        // Because forbid_direct_udp=true, direct path is ineligible for UDP, and the ONLY
        // permitted UDP relay (entry-gz) is hard_exhausted -> UDP MUST report exhausted!
        assert!(
            sel.is_exit_hard_exhausted_for_transport("exit-jp", true, false),
            "TCP-capable direct candidate must NOT mask exhaustion of the only permitted UDP relay"
        );
    }

    #[test]
    fn epoch_fenced_probe_and_unhealthy_never_recreate_pruned_metrics_p2_6() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.update_topology(multi_entry_cn_topology(AdminTransitPolicy::default()));
        let p_sz = "relay:exit-jp:entry-sz:vless-reality:18445";
        let old_epoch = sel.topology_epoch();
        let t0 = Instant::now();
        assert!(sel.metrics_for(p_sz).is_some());

        // Reload topology removing entry-sz -> prunes p_sz and advances topology_epoch
        let mut shrunk = multi_entry_cn_topology(AdminTransitPolicy::default());
        shrunk.granted_entries.retain(|e| e.node_id != "entry-sz");
        sel.update_topology(shrunk);
        assert!(sel.topology_epoch() > old_epoch);
        assert!(sel.metrics_for(p_sz).is_none());

        // Late dial success & late dial failure from old_epoch MUST be dropped and NEVER recreate p_sz!
        assert!(!sel.record_probe_for_epoch(old_epoch, p_sz, Some(15), 0, t0));
        assert!(!sel.mark_unhealthy_for_epoch(old_epoch, p_sz, t0));
        // Even with the new epoch, a pruned unknown path_id MUST NOT be recreated!
        assert!(!sel.record_probe_for_epoch(sel.topology_epoch(), p_sz, Some(15), 0, t0));
        assert!(
            sel.metrics_for(p_sz).is_none(),
            "pruned path metric MUST NEVER be recreated by late dial completions"
        );
    }

    #[test]
    fn first_byte_blackhole_applies_120s_cooldown_and_on_network_roam_restores_tier1() {
        let topo = VpnTopologySnapshot {
            tenant_id: "t1".into(),
            credential_rev: 1,
            user_vpn_token: [7u8; 32],
            allow_direct_exit: true,
            client_region_code: Some("CN".into()),
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::DirectOnly,
                pinned_entries: vec![],
                protocol_order: vec!["ss2022".into(), "vless-reality".into()],
                forbid_direct_udp: false,
                transit_chains: vec![],
                fallback_to_auto: true,
                policy_rev: 1,
            },
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-houston".into(),
                name: "Houston".into(),
                overlay_ip: "100.64.0.10".into(),
                flow_port: 18443,
                online: true,
                rtt_ms: Some(180),
                region_code: "US".into(),
                region_label: None,
                supports_ipv6: false,
                direct_endpoints: vec![
                    VpnProtocolEndpoint {
                        protocol: "ss2022".into(),
                        host: "203.0.113.10".into(),
                        port: 58120,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_udp: true,
                        supports_ipv6: false,
                    },
                    VpnProtocolEndpoint {
                        protocol: "vless-reality".into(),
                        host: "203.0.113.10".into(),
                        port: 443,
                        sni: Some("www.cloudflare.com".into()),
                        public_key: Some("pubkey".into()),
                        short_id: Some("01234567".into()),
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_udp: true,
                        supports_ipv6: false,
                    },
                ],
                schedule_hint: NodeScheduleHint::default(),
            }],
            ..Default::default()
        };

        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.set_overlay_reachable(false);
        sel.update_topology(topo);

        let ss_id = "direct:exit-houston:ss2022:58120";
        let reality443_id = "direct:exit-houston:vless-reality:443";
        let t0 = Instant::now();

        assert!(sel.should_guard_first_byte_blackhole("exit-houston", ss_id));
        assert!(!sel.should_guard_first_byte_blackhole("exit-houston", reality443_id));

        // On clean network, SS2022 is preferred first (policy_rank 0).
        sel.set_metrics(ss_id, Some(40), 0, true, t0);
        sel.set_metrics(reality443_id, Some(45), 0, true, t0);
        let initial = sel
            .evaluate_and_select("exit-houston", false, false, t0)
            .expect("initial selection");
        assert_eq!(initial.id, ss_id);

        // First-byte blackhole marks SS2022 suppressed for >= 120s -> immediate failover to vless-reality :443.
        sel.record_first_byte_blackhole_at(ss_id, t0);
        let after_bh = sel
            .evaluate_and_select("exit-houston", false, false, t0 + Duration::from_secs(60))
            .expect("failover selection at 60s");
        assert_eq!(
            after_bh.id, reality443_id,
            "blackhole cooldown must still suppress SS2022 at 60s (past normal 30s dial cooldown)"
        );

        // Network roam clears blackhole marks and restores Tier-1 SS2022 immediately!
        sel.on_network_roam();
        sel.set_metrics(ss_id, Some(40), 0, true, t0 + Duration::from_secs(61));
        sel.set_metrics(reality443_id, Some(45), 0, true, t0 + Duration::from_secs(61));
        let after_roam = sel
            .evaluate_and_select("exit-houston", false, false, t0 + Duration::from_secs(61))
            .expect("post-roam selection");
        assert_eq!(
            after_roam.id, ss_id,
            "on_network_roam() must clear blackhole cooldown and recover Tier-1 SS2022"
        );

        // Dial-connect RTT alone must NEVER count as downlink activity, even on a healthy path!
        let ep_dial = sel.topology_epoch();
        let t_dial_since = Instant::now();
        assert!(sel.record_dial_rtt_for_epoch(
            ep_dial,
            ss_id,
            25,
            t_dial_since + Duration::from_millis(5)
        ));
        assert!(
            !sel.has_downlink_activity_since(ep_dial, ss_id, t_dial_since),
            "TCP dial connect / UDP socket creation must NOT count as downlink activity"
        );

        // Lock-free downlink activity handle reflects ongoing receives and detaches on roam.
        let handle_before_roam = sel
            .downlink_activity_handle_for_epoch(ep_dial, ss_id)
            .expect("handle exists for valid candidate");
        handle_before_roam.record_rx(t_dial_since + Duration::from_millis(10));
        assert!(sel.has_downlink_activity_since(ep_dial, ss_id, t_dial_since));

        // Concurrent dial-connect RTT must NEVER clear an active blackhole cooldown, whereas
        // real downlink confirmation DOES clear it; and pre-roam epoch & handle are fenced after roam.
        let ep_before = sel.topology_epoch();
        sel.record_first_byte_blackhole_at(ss_id, t0 + Duration::from_secs(70));
        assert!(
            !sel.record_dial_rtt_for_epoch(ep_before, ss_id, 25, t0 + Duration::from_secs(71)),
            "TCP dial connect without downlink bytes must NOT clear active blackhole cooldown"
        );
        assert!(
            !sel.metrics_for(ss_id)
                .unwrap()
                .is_effectively_healthy(t0 + Duration::from_secs(72))
        );
        assert!(sel.confirm_downlink_for_epoch(ep_before, ss_id, t0 + Duration::from_secs(73)));
        assert!(
            sel.metrics_for(ss_id)
                .unwrap()
                .is_effectively_healthy(t0 + Duration::from_secs(73))
        );

        sel.on_network_roam();
        let ep_after = sel.topology_epoch();
        assert!(ep_after > ep_before);
        let t_post_roam = Instant::now();
        handle_before_roam.record_rx(t_post_roam + Duration::from_millis(10));
        assert!(
            !sel.has_downlink_activity_since(ep_after, ss_id, t_post_roam),
            "detached pre-roam downlink handle must NOT pollute post-roam blackhole detection"
        );
        assert!(
            !sel.record_first_byte_blackhole_for_epoch(
                ep_before,
                ss_id,
                t0 + Duration::from_secs(74)
            ),
            "pre-roam stream timing out after on_network_roam() must be fenced by epoch"
        );
    }
}
