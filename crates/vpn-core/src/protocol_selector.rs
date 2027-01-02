//! Network-Aware Automatic Protocol Selection & Downlink-Blackhole State Machine.
//!
//! Shared pure-Rust state machine consumed by both `meshharbord` (Mihomo desktop/router
//! watchdog) and `meshharbor-vpn-core` (native/mobile smart-route engine).
//!
//! Hard Invariants:
//! - NEVER returns `DIRECT`, `REJECT`, or hidden internal outbounds as failover targets.
//! - NEVER jumps the user to an unrelated city/country while any sibling protocol exists
//!   for the same `exit_id`, `verified_exit_ip` / `exit_name`, or `city`.
//! - Requires deterministic sustained `upload > 0 && download == 0` stalls with zero
//!   downlink progress across all flows on the proxy (plus caller-side active 204 probe
//!   confirmation) before triggering failover.
//! - Learns per-network-fingerprint blackhole cooldowns (LRU <= 32) without forgetting
//!   user-preferred Tier-1 nodes, enabling automatic restore on roaming back to clean broadband.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Base cooldown applied to a confirmed blackholed proxy on the active network fingerprint.
pub const BLACKHOLE_BASE_COOLDOWN: Duration = Duration::from_secs(10 * 60);
/// Maximum exponential cooldown cap for repeated blackholes on the same network fingerprint.
pub const BLACKHOLE_MAX_COOLDOWN: Duration = Duration::from_secs(30 * 60);
/// Maximum number of distinct [`NetworkFingerprint`] buckets retained in LRU memory.
pub const MAX_NETWORK_FINGERPRINTS: usize = 32;
/// Maximum byte length of a normalized [`NetworkFingerprint`].
pub const MAX_NETWORK_FINGERPRINT_LEN: usize = 128;

/// Multi-connection downlink stall threshold (`>= 2` active stalled flows on the same proxy).
pub const DEFAULT_MULTI_CONN_STALL_THRESHOLD: Duration = Duration::from_secs(6);
/// Single-connection downlink stall threshold (`1..=2` active flows on the same proxy).
pub const DEFAULT_SINGLE_CONN_STALL_THRESHOLD: Duration = Duration::from_secs(10);
/// Per-proxy debounce between consecutive 204 confirmation probes.
pub const DEFAULT_PROBE_DEBOUNCE: Duration = Duration::from_secs(15);

/// Protocol traversal ladder ordered from lowest overhead (Tier 1) to strongest
/// firewall/DPI traversal (Tier 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ProtocolTraversalTier {
    /// Tier 1: Lowest CPU & latency on clean broadband (`SS2022`, `Shadowsocks`, `WireGuard`, `MeshFlowExit`).
    Fast = 1,
    /// Tier 2: Disguised/TLS/REALITY/QUIC on non-443 high ports (`VLESS+REALITY`, `Trojan`, `TLS`, `Hysteria2`).
    StealthHighPort = 2,
    /// Tier 3: Disguised/TLS/REALITY/QUIC/WSS on port `443` (final punch-through escape hatch).
    Escape443 = 3,
}

impl ProtocolTraversalTier {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::StealthHighPort => "stealth_high_port",
            Self::Escape443 => "escape_443",
        }
    }
}

/// Classify a proxy transport `(proto_kind, port)` onto the 3-tier traversal ladder.
///
/// - Pure high-entropy / non-TLS transports (`ss2022`, `shadowsocks`, `wireguard`, `mhvf1`,
///   `meshflowexit`, plain `vmess`, plain `vless_plain`) classify as [`ProtocolTraversalTier::Fast`].
/// - Stealth / disguised / TLS / REALITY / QUIC / WSS transports (`vless_reality`, `vless-reality`,
///   `vless`, `reality`, `trojan`, `tls`, `hysteria2`, `hy2`, `wss`, `tuic`, `anytls`) classify as
///   [`ProtocolTraversalTier::Escape443`] when `port == 443`, and
///   [`ProtocolTraversalTier::StealthHighPort`] on any non-443 port.
pub fn classify_protocol_tier(proto_kind: &str, port: u16) -> ProtocolTraversalTier {
    let norm = proto_kind.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return ProtocolTraversalTier::Fast;
    }

    // Plain / raw fast transports never disguise as TLS even if bound on port 443.
    if matches!(
        norm.as_str(),
        "ss" | "ss2022"
            | "ss-2022"
            | "ss_2022"
            | "shadowsocks"
            | "shadowsocks-2022"
            | "shadowsocks_2022"
            | "wireguard"
            | "wg"
            | "mhvf1"
            | "meshflow"
            | "meshflowexit"
            | "mesh_flow_exit"
            | "mesh-flow-exit"
            | "vless_plain"
            | "vless-plain"
            | "vmess"
            | "socks5"
            | "http"
    ) {
        return ProtocolTraversalTier::Fast;
    }

    let is_stealth = matches!(
        norm.as_str(),
        "vless"
            | "vless_reality"
            | "vless-reality"
            | "vless+reality"
            | "vless_vision"
            | "vless-vision"
            | "reality"
            | "trojan"
            | "tls"
            | "hysteria"
            | "hysteria2"
            | "hy2"
            | "wss"
            | "ws+tls"
            | "ws-tls"
            | "vmess_tls"
            | "vmess-tls"
            | "tuic"
            | "anytls"
            | "https"
    ) || norm.contains("reality")
        || norm.contains("trojan")
        || norm.contains("hysteria")
        || norm.contains("wss")
        || norm.contains("tls");

    if is_stealth {
        if port == 443 {
            ProtocolTraversalTier::Escape443
        } else {
            ProtocolTraversalTier::StealthHighPort
        }
    } else {
        ProtocolTraversalTier::Fast
    }
}

/// Returns `true` for reserved built-in targets or daemon-internal hidden outbounds that
/// MUST NEVER be tracked for blackholes or chosen as failover/restore targets.
pub fn is_non_failover_proxy_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "direct" | "reject" | "reject-drop" | "pass" | "compatible" | "global"
    ) || lower.starts_with("__mh_")
        || lower.starts_with("__meshharbor")
}

/// Normalized proxy candidate metadata used by [`ProtocolSelector`] to rank failover targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProtocolCandidate {
    pub name: String,
    #[serde(default)]
    pub exit_id: String,
    #[serde(default)]
    pub exit_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    pub tier: ProtocolTraversalTier,
    #[serde(default)]
    pub multiplier_ppm: u32,
}

/// Bounded, normalized network-environment key derived from `netwatch` roam summaries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkFingerprint(String);

impl Default for NetworkFingerprint {
    fn default() -> Self {
        Self::boot()
    }
}

impl NetworkFingerprint {
    pub fn boot() -> Self {
        Self("boot".to_string())
    }

    pub fn from_summary(raw: &str) -> Self {
        let mut norm = String::with_capacity(raw.len().min(MAX_NETWORK_FINGERPRINT_LEN));
        let mut prev_space = false;
        for ch in raw.trim().chars() {
            if ch.is_control() {
                continue;
            }
            if ch.is_whitespace() {
                if !prev_space && !norm.is_empty() {
                    if norm.len() + 1 > MAX_NETWORK_FINGERPRINT_LEN {
                        break;
                    }
                    norm.push(' ');
                    prev_space = true;
                }
            } else {
                let lower = ch.to_ascii_lowercase();
                if norm.len() + lower.len_utf8() > MAX_NETWORK_FINGERPRINT_LEN {
                    break;
                }
                norm.push(lower);
                prev_space = false;
            }
        }
        let trimmed = norm.trim_end();
        if trimmed.is_empty() {
            Self::boot()
        } else {
            Self(trimmed.to_string())
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for NetworkFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One live connection observation fed into [`BlackholeTracker::observe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StalledConnectionSample {
    pub id: String,
    pub proxy_name: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Suspected downlink-blackholed leaf proxy emitted by [`BlackholeTracker::observe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackholeSuspect {
    pub proxy_name: String,
    /// Active connection IDs on `proxy_name` currently stuck at `upload > 0 && download == 0`
    /// that should be selectively closed once a 204 probe confirms the blackhole.
    pub stalled_connection_ids: Vec<String>,
    pub stalled_count: usize,
    pub max_stall_duration: Duration,
}

#[derive(Debug, Clone)]
struct TrackedConn {
    proxy_name: String,
    first_stalled_at: Option<Instant>,
    last_download_bytes: u64,
}

#[derive(Debug, Clone, Default)]
struct TrackedProxy {
    last_rx_progress_at: Option<Instant>,
    last_probe_triggered_at: Option<Instant>,
}

/// Pure, deterministic time-injected (`Instant`) downlink-blackhole detector.
///
/// Tracks per-connection `(first_stalled_at, last_download_bytes)` and per-proxy
/// `last_rx_progress_at`, triggering a confirmation suspect ONLY when:
/// - The proxy is NOT `DIRECT` / `REJECT` / hidden internal outbound;
/// - NO connection on that proxy made downlink progress during the stall window;
/// - Either `>= 2` distinct active connections have `upload > 0 && download == 0` continuously
///   for `>= multi_stall_threshold` (default `6s`), OR `>= 1` active connection (when total
///   active connections on that proxy is `1..=2`) has `upload > 0 && download == 0` continuously
///   for `>= single_stall_threshold` (default `10s`);
/// - Per-proxy debounce (`>= probe_debounce`, default `15s`) has elapsed since the previous
///   suspect trigger for that proxy.
#[derive(Debug, Clone)]
pub struct BlackholeTracker {
    multi_stall_threshold: Duration,
    single_stall_threshold: Duration,
    probe_debounce: Duration,
    conns: HashMap<String, TrackedConn>,
    proxies: HashMap<String, TrackedProxy>,
}

impl Default for BlackholeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl BlackholeTracker {
    pub fn new() -> Self {
        Self::with_thresholds(
            DEFAULT_MULTI_CONN_STALL_THRESHOLD,
            DEFAULT_SINGLE_CONN_STALL_THRESHOLD,
            DEFAULT_PROBE_DEBOUNCE,
        )
    }

    pub fn with_thresholds(
        multi_stall_threshold: Duration,
        single_stall_threshold: Duration,
        probe_debounce: Duration,
    ) -> Self {
        Self {
            multi_stall_threshold,
            single_stall_threshold,
            probe_debounce,
            conns: HashMap::new(),
            proxies: HashMap::new(),
        }
    }

    /// Observe a snapshot of live active connections at `now` and return any leaf proxies
    /// eligible for active 204 confirmation probing (sorted deterministically by proxy name).
    pub fn observe(
        &mut self,
        samples: &[StalledConnectionSample],
        now: Instant,
    ) -> Vec<BlackholeSuspect> {
        let mut active_ids: HashSet<&str> = HashSet::with_capacity(samples.len());
        let mut by_proxy: HashMap<&str, Vec<&StalledConnectionSample>> = HashMap::new();

        for sample in samples {
            if sample.id.trim().is_empty() || is_non_failover_proxy_name(&sample.proxy_name) {
                continue;
            }
            // Deduplicate if the upstream snapshot ever repeats a connection ID.
            if !active_ids.insert(sample.id.as_str()) {
                continue;
            }
            by_proxy
                .entry(sample.proxy_name.as_str())
                .or_default()
                .push(sample);

            let proxy_state = self
                .proxies
                .entry(sample.proxy_name.clone())
                .or_default();

            match self.conns.get_mut(&sample.id) {
                Some(entry) => {
                    if entry.proxy_name != sample.proxy_name {
                        entry.proxy_name = sample.proxy_name.clone();
                        entry.first_stalled_at = None;
                        entry.last_download_bytes = 0;
                    }
                    if sample.download_bytes > entry.last_download_bytes {
                        proxy_state.last_rx_progress_at = Some(now);
                        entry.first_stalled_at = None;
                        entry.last_download_bytes = sample.download_bytes;
                    } else if sample.upload_bytes > 0 && sample.download_bytes == 0 {
                        entry.first_stalled_at.get_or_insert(now);
                    } else {
                        entry.first_stalled_at = None;
                        entry.last_download_bytes = sample.download_bytes;
                    }
                }
                None => {
                    let first_stalled_at = if sample.download_bytes > 0 {
                        proxy_state.last_rx_progress_at = Some(now);
                        None
                    } else if sample.upload_bytes > 0 {
                        Some(now)
                    } else {
                        None
                    };
                    self.conns.insert(
                        sample.id.clone(),
                        TrackedConn {
                            proxy_name: sample.proxy_name.clone(),
                            first_stalled_at,
                            last_download_bytes: sample.download_bytes,
                        },
                    );
                }
            }
        }

        // Drop closed connections so map size stays bounded by active connections.
        self.conns.retain(|id, _| active_ids.contains(id.as_str()));

        let mut suspects = Vec::new();
        let mut proxy_names: Vec<&str> = by_proxy.keys().copied().collect();
        proxy_names.sort_unstable();

        for proxy_name in proxy_names {
            let Some(proxy_samples) = by_proxy.get(proxy_name) else {
                continue;
            };
            let total_active = proxy_samples.len();
            if total_active == 0 {
                continue;
            }

            let mut stalled_ids: Vec<String> = Vec::new();
            let mut multi_ready_count = 0usize;
            let mut single_ready_count = 0usize;
            let mut max_stall = Duration::ZERO;

            for s in proxy_samples {
                if s.upload_bytes == 0 || s.download_bytes > 0 {
                    continue;
                }
                let Some(tracked) = self.conns.get(&s.id) else {
                    continue;
                };
                let Some(since) = tracked.first_stalled_at else {
                    continue;
                };
                let elapsed = now.saturating_duration_since(since);
                if elapsed > max_stall {
                    max_stall = elapsed;
                }
                stalled_ids.push(s.id.clone());
                if elapsed >= self.multi_stall_threshold {
                    multi_ready_count += 1;
                }
                if elapsed >= self.single_stall_threshold {
                    single_ready_count += 1;
                }
            }

            if stalled_ids.is_empty() {
                continue;
            }

            let proxy_state = self.proxies.entry(proxy_name.to_string()).or_default();

            let multi_no_rx = proxy_state
                .last_rx_progress_at
                .is_none_or(|rx| now.saturating_duration_since(rx) >= self.multi_stall_threshold);
            let single_no_rx = proxy_state
                .last_rx_progress_at
                .is_none_or(|rx| now.saturating_duration_since(rx) >= self.single_stall_threshold);

            let multi_triggered = multi_ready_count >= 2 && multi_no_rx;
            let single_triggered =
                (1..=2).contains(&total_active) && single_ready_count >= 1 && single_no_rx;

            if !multi_triggered && !single_triggered {
                continue;
            }

            if let Some(last_probe) = proxy_state.last_probe_triggered_at
                && now.saturating_duration_since(last_probe) < self.probe_debounce
            {
                continue;
            }

            proxy_state.last_probe_triggered_at = Some(now);
            stalled_ids.sort();
            let stalled_count = stalled_ids.len();
            suspects.push(BlackholeSuspect {
                proxy_name: proxy_name.to_string(),
                stalled_connection_ids: stalled_ids,
                stalled_count,
                max_stall_duration: max_stall,
            });
        }

        // Prune idle proxy metadata entries once their debounce and RX timestamps age out.
        let prune_window = self.probe_debounce.max(Duration::from_secs(60));
        self.proxies.retain(|name, st| {
            by_proxy.contains_key(name.as_str())
                || st
                    .last_probe_triggered_at
                    .is_some_and(|t| now.saturating_duration_since(t) < self.probe_debounce)
                || st
                    .last_rx_progress_at
                    .is_some_and(|t| now.saturating_duration_since(t) < prune_window)
        });

        suspects
    }

    /// Mark `proxy_name` healthy after a 204 confirmation probe succeeds (suppresses false alarm).
    pub fn mark_proxy_healthy(&mut self, proxy_name: &str, now: Instant) {
        let state = self.proxies.entry(proxy_name.to_string()).or_default();
        state.last_rx_progress_at = Some(now);
        for conn in self.conns.values_mut() {
            if conn.proxy_name == proxy_name {
                conn.first_stalled_at = None;
            }
        }
    }

    /// Clear stalled connection state for `proxy_name` after failover completes.
    pub fn clear_proxy(&mut self, proxy_name: &str) {
        self.conns.retain(|_, c| c.proxy_name != proxy_name);
        self.proxies.remove(proxy_name);
    }

    /// Reset all connection and proxy tracking state (e.g. on network roam or Mihomo restart).
    pub fn reset(&mut self) {
        self.conns.clear();
        self.proxies.clear();
    }
}

/// Structured failover / restore event emitted whenever automatic protocol selection switches a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoProtocolFailoverEvent {
    pub group_name: String,
    pub switched_from: String,
    pub switched_to: String,
    pub from_tier: ProtocolTraversalTier,
    pub to_tier: ProtocolTraversalTier,
    pub reason: String,
    pub network_fingerprint: String,
    pub switched_at_ms: i64,
}

/// Serializable status telemetry for automatic protocol selection & failover.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoProtocolStatus {
    pub active: bool,
    pub network_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tier: Option<ProtocolTraversalTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switched_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switched_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_switch_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switched_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_failovers: Vec<AutoProtocolFailoverEvent>,
}

/// Backwards-compatible alias matching the design contract wording.
pub type AutoProtocolFailoverStatus = AutoProtocolStatus;

#[derive(Debug, Clone)]
struct ProxyCooldownEntry {
    fail_count: u32,
    cooldown_until: Instant,
}

#[derive(Debug, Clone)]
struct NetworkProtocolMemory {
    last_seen_seq: u64,
    cooldowns: HashMap<String, ProxyCooldownEntry>,
    healthy_rtts: HashMap<String, (u32, Instant)>,
}

impl NetworkProtocolMemory {
    fn new(seq: u64) -> Self {
        Self {
            last_seen_seq: seq,
            cooldowns: HashMap::new(),
            healthy_rtts: HashMap::new(),
        }
    }
}

/// Failover tier climb preference when `current` failed:
/// - `Fast` -> try `StealthHighPort` first, then `Escape443`, then another `Fast`.
/// - `StealthHighPort` -> try `Escape443` first, then another `StealthHighPort`, then `Fast`.
/// - `Escape443` -> try another `Escape443` first, then `StealthHighPort`, then `Fast`.
fn failover_tier_priority(
    current: ProtocolTraversalTier,
    candidate: ProtocolTraversalTier,
) -> u8 {
    use ProtocolTraversalTier::{Escape443, Fast, StealthHighPort};
    match (current, candidate) {
        (Fast, StealthHighPort) => 0,
        (Fast, Escape443) => 1,
        (Fast, Fast) => 2,
        (StealthHighPort, Escape443) => 0,
        (StealthHighPort, StealthHighPort) => 1,
        (StealthHighPort, Fast) => 2,
        (Escape443, Escape443) => 0,
        (Escape443, StealthHighPort) => 1,
        (Escape443, Fast) => 2,
    }
}

fn cohort_rank(current: &ProxyProtocolCandidate, cand: &ProxyProtocolCandidate) -> Option<u8> {
    let cur_exit_id = current.exit_id.trim();
    let cand_exit_id = cand.exit_id.trim();
    let both_have_exit_id = !cur_exit_id.is_empty() && !cand_exit_id.is_empty();
    if both_have_exit_id {
        if cur_exit_id == cand_exit_id {
            return Some(0);
        }
        // Conflicting non-empty exit_ids identify distinct physical exits: NEVER match as
        // same-exit via shared display name or IP; fall through strictly to same-city cohort.
    } else {
        let cur_ip = current
            .verified_exit_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cand_ip = cand
            .verified_exit_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let (Some(a), Some(b)) = (cur_ip, cand_ip)
            && a == b
        {
            return Some(1);
        }

        let cur_exit_name = current.exit_name.trim();
        let cand_exit_name = cand.exit_name.trim();
        let cur_city = current.city.trim();
        let cand_city = cand.city.trim();
        let conflicting_cities = !cur_city.is_empty()
            && !cand_city.is_empty()
            && !cur_city.eq_ignore_ascii_case(cand_city);
        if !conflicting_cities
            && !cur_exit_name.is_empty()
            && !cand_exit_name.is_empty()
            && cur_exit_name.eq_ignore_ascii_case(cand_exit_name)
        {
            return Some(1);
        }
    }

    let cur_city = current.city.trim();
    let cand_city = cand.city.trim();
    if !cur_city.is_empty()
        && !cand_city.is_empty()
        && cur_city.eq_ignore_ascii_case(cand_city)
    {
        return Some(2);
    }

    None
}

/// Network-aware automatic protocol selector with bounded per-network LRU memory,
/// exponential blackhole cooldowns, same-exit cohort failover ranking, and clean-network
/// Tier-1 preferred-member restoration.
#[derive(Debug, Clone)]
pub struct ProtocolSelector {
    active_fingerprint: NetworkFingerprint,
    lru_seq: u64,
    manual_selection_epoch: u64,
    network_epoch: u64,
    networks: HashMap<NetworkFingerprint, NetworkProtocolMemory>,
    /// User's preferred member per selector group (seeded from initial/manual selection).
    preferred_members: HashMap<String, String>,
    /// Active auto-protocol failover records keyed by selector group name.
    active_failovers: HashMap<String, AutoProtocolFailoverEvent>,
    /// Most recent switch/restore event for status telemetry.
    last_event: Option<AutoProtocolFailoverEvent>,
}

impl Default for ProtocolSelector {
    fn default() -> Self {
        Self::new()
    }
}

/// Plan returned by [`ProtocolSelector::preferred_restore_plan_ex`] to restore a selector
/// group back to its user-preferred target (either a direct leaf proxy or a group name such as
/// `"♻️ 自动选择"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferredRestorePlan {
    /// Exact member name to select in `group_name` via `PUT /proxies/{group_name}`.
    pub target_member: String,
    /// Concrete leaf proxy candidate to health-probe and track cooldown/tier on before restoring.
    pub probe_candidate: ProxyProtocolCandidate,
}

impl ProtocolSelector {
    pub fn new() -> Self {
        let boot = NetworkFingerprint::boot();
        let mut networks = HashMap::new();
        networks.insert(boot.clone(), NetworkProtocolMemory::new(1));
        Self {
            active_fingerprint: boot,
            lru_seq: 1,
            manual_selection_epoch: 0,
            network_epoch: 1,
            networks,
            preferred_members: HashMap::new(),
            active_failovers: HashMap::new(),
            last_event: None,
        }
    }

    /// Monotonic counter incremented on every [`Self::on_network_roam`] call so pre-roam
    /// probe outcomes can never poison the new network fingerprint's cooldown table.
    pub fn network_epoch(&self) -> u64 {
        self.network_epoch
    }

    /// Monotonic counter incremented on every user manual proxy selection so in-flight
    /// automatic probes never race or overwrite an explicit user switch.
    pub fn manual_selection_epoch(&self) -> u64 {
        self.manual_selection_epoch
    }

    /// Advance [`Self::manual_selection_epoch`] when a manual selection starts so any
    /// concurrent background probe aborts before mutating Mihomo selectors.
    pub fn bump_manual_selection_epoch(&mut self) -> u64 {
        self.manual_selection_epoch = self.manual_selection_epoch.wrapping_add(1);
        self.manual_selection_epoch
    }

    pub fn active_fingerprint(&self) -> &NetworkFingerprint {
        &self.active_fingerprint
    }

    pub fn network_fingerprint_count(&self) -> usize {
        self.networks.len()
    }

    fn next_seq(&mut self) -> u64 {
        self.lru_seq = self.lru_seq.wrapping_add(1).max(1);
        self.lru_seq
    }

    fn active_memory_mut(&mut self) -> &mut NetworkProtocolMemory {
        let seq = self.next_seq();
        let fp = self.active_fingerprint.clone();
        let entry = self
            .networks
            .entry(fp)
            .or_insert_with(|| NetworkProtocolMemory::new(seq));
        entry.last_seen_seq = seq;
        entry
    }

    fn evict_lru_if_needed(&mut self) {
        while self.networks.len() > MAX_NETWORK_FINGERPRINTS {
            let victim = self
                .networks
                .iter()
                .filter(|(k, _)| *k != &self.active_fingerprint)
                .min_by_key(|(_, v)| v.last_seen_seq)
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.networks.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Switch active network fingerprint on OS network roam without discarding other
    /// fingerprints' learned blackhole preferences (bounded to LRU <= 32).
    ///
    /// Returns `true` if the active fingerprint changed.
    pub fn on_network_roam(&mut self, summary: &str, _now: Instant) -> bool {
        let next_fp = NetworkFingerprint::from_summary(summary);
        let changed = next_fp != self.active_fingerprint;
        self.network_epoch = self.network_epoch.wrapping_add(1).max(1);
        self.active_fingerprint = next_fp.clone();
        let seq = self.next_seq();
        let entry = self
            .networks
            .entry(next_fp)
            .or_insert_with(|| NetworkProtocolMemory::new(seq));
        entry.last_seen_seq = seq;
        self.evict_lru_if_needed();
        changed
    }

    /// Record an explicit user manual selection for `group_name`.
    ///
    /// Updates `preferred_members` and clears any active auto-failover state for `group_name`
    /// so automatic protocol selection always respects user intent.
    pub fn record_manual_selection(&mut self, group_name: &str, member_name: &str) {
        let g = group_name.trim();
        let m = member_name.trim();
        if g.is_empty() {
            return;
        }
        self.manual_selection_epoch = self.manual_selection_epoch.wrapping_add(1);
        self.active_failovers.remove(g);
        if is_non_failover_proxy_name(m) {
            self.preferred_members.remove(g);
        } else {
            self.preferred_members.insert(g.to_string(), m.to_string());
        }
    }

    /// Alias for [`Self::record_manual_selection`].
    pub fn set_preferred_member(&mut self, group_name: &str, member_name: &str) {
        self.record_manual_selection(group_name, member_name);
    }

    /// Seed `preferred_members[group_name]` only if not yet set and `current_member` is a valid
    /// failover-eligible proxy (so initial Tier-1 selections can be restored after roaming home).
    pub fn ensure_preferred_member(&mut self, group_name: &str, current_member: &str) {
        let g = group_name.trim();
        let m = current_member.trim();
        if g.is_empty() || is_non_failover_proxy_name(m) {
            return;
        }
        self.preferred_members
            .entry(g.to_string())
            .or_insert_with(|| m.to_string());
    }

    pub fn preferred_member(&self, group_name: &str) -> Option<&str> {
        self.preferred_members.get(group_name).map(String::as_str)
    }

    /// Record a confirmed blackhole on `proxy_name` for the active network fingerprint.
    ///
    /// Applies exponential cooldown starting at `10 min` (`10m -> 20m -> 30m` cap).
    pub fn record_blackhole(&mut self, proxy_name: &str, now: Instant) -> Duration {
        let mem = self.active_memory_mut();
        mem.healthy_rtts.remove(proxy_name);
        let entry = mem
            .cooldowns
            .entry(proxy_name.to_string())
            .or_insert(ProxyCooldownEntry {
                fail_count: 0,
                cooldown_until: now,
            });
        entry.fail_count = entry.fail_count.saturating_add(1).min(4);
        let shift = entry.fail_count.saturating_sub(1).min(2);
        let raw_secs = BLACKHOLE_BASE_COOLDOWN.as_secs().saturating_mul(1u64 << shift);
        let cooldown = Duration::from_secs(raw_secs).min(BLACKHOLE_MAX_COOLDOWN);
        entry.cooldown_until = now + cooldown;
        cooldown
    }

    /// Epoch-fenced variant of [`Self::record_blackhole`] that drops stale pre-roam failures
    /// if [`Self::on_network_roam`] advanced `network_epoch` while the probe was in flight.
    pub fn record_blackhole_for_epoch(
        &mut self,
        expected_network_epoch: u64,
        proxy_name: &str,
        now: Instant,
    ) -> Option<Duration> {
        if self.network_epoch != expected_network_epoch {
            return None;
        }
        Some(self.record_blackhole(proxy_name, now))
    }

    /// Record a successful 204 health probe on `proxy_name` for the active network fingerprint,
    /// immediately clearing any cooldown on this network.
    pub fn record_healthy(&mut self, proxy_name: &str, rtt_ms: u32, now: Instant) {
        let mem = self.active_memory_mut();
        mem.cooldowns.remove(proxy_name);
        mem.healthy_rtts.insert(proxy_name.to_string(), (rtt_ms, now));
    }

    /// Epoch-fenced variant of [`Self::record_healthy`] that drops stale pre-roam probe results.
    pub fn record_healthy_for_epoch(
        &mut self,
        expected_network_epoch: u64,
        proxy_name: &str,
        rtt_ms: u32,
        now: Instant,
    ) -> bool {
        if self.network_epoch != expected_network_epoch {
            return false;
        }
        self.record_healthy(proxy_name, rtt_ms, now);
        true
    }

    /// Returns `true` if `proxy_name` is currently in active blackhole cooldown on the
    /// active network fingerprint at `now`.
    pub fn is_in_cooldown(&self, proxy_name: &str, now: Instant) -> bool {
        self.networks
            .get(&self.active_fingerprint)
            .and_then(|m| m.cooldowns.get(proxy_name))
            .is_some_and(|cd| now < cd.cooldown_until)
    }

    pub fn cooldown_remaining(&self, proxy_name: &str, now: Instant) -> Option<Duration> {
        let cd = self
            .networks
            .get(&self.active_fingerprint)?
            .cooldowns
            .get(proxy_name)?;
        (now < cd.cooldown_until).then(|| cd.cooldown_until.saturating_duration_since(now))
    }

    /// Rank failover candidates for `current_name` on the active network fingerprint at `now`.
    ///
    /// Invariants:
    /// - Strictly excludes `current_name`, `DIRECT`, `REJECT`, and hidden internal outbounds.
    /// - Cohort priority:
    ///   1. Exact same non-empty `exit_id`
    ///   2. Same non-empty `verified_exit_ip` or `exit_name`
    ///   3. Same non-empty `city` (never returns unrelated cities/countries)
    /// - When any matched cohort candidate is NOT in cooldown on the active network fingerprint,
    ///   strictly excludes in-cooldown candidates and prefers higher traversal tiers
    ///   (`StealthHighPort` -> `Escape443` before another `Fast`) within each cohort.
    /// - When ALL matched cohort candidates are in cooldown, performs half-open retry ordering
    ///   by cohort first, then highest traversal tier (`Escape443` -> `StealthHighPort` -> `Fast`),
    ///   then earliest expiring cooldown.
    pub fn rank_failover_candidates(
        &self,
        current_name: &str,
        all_candidates: &[ProxyProtocolCandidate],
        now: Instant,
    ) -> Vec<ProxyProtocolCandidate> {
        let Some(current) = all_candidates.iter().find(|c| c.name == current_name) else {
            return Vec::new();
        };

        let mut matched: Vec<(u8, &ProxyProtocolCandidate)> = Vec::new();
        for cand in all_candidates {
            if cand.name == current_name || is_non_failover_proxy_name(&cand.name) {
                continue;
            }
            if let Some(cohort) = cohort_rank(current, cand) {
                matched.push((cohort, cand));
            }
        }
        if matched.is_empty() {
            return Vec::new();
        }

        let any_not_in_cooldown = matched
            .iter()
            .any(|(_, c)| !self.is_in_cooldown(&c.name, now));

        if any_not_in_cooldown {
            let mut eligible: Vec<(u8, &ProxyProtocolCandidate)> = matched
                .into_iter()
                .filter(|(_, c)| !self.is_in_cooldown(&c.name, now))
                .collect();
            eligible.sort_by(|(ca, a), (cb, b)| {
                ca.cmp(cb)
                    .then_with(|| {
                        failover_tier_priority(current.tier, a.tier)
                            .cmp(&failover_tier_priority(current.tier, b.tier))
                    })
                    .then_with(|| a.multiplier_ppm.cmp(&b.multiplier_ppm))
                    .then_with(|| a.name.cmp(&b.name))
            });
            eligible.into_iter().map(|(_, c)| c.clone()).collect()
        } else {
            // Half-open retry when all same-exit/same-city candidates are in cooldown:
            // prioritize highest traversal tier first (`Escape443` -> `StealthHighPort` -> `Fast`).
            let mem = self.networks.get(&self.active_fingerprint);
            matched.sort_by(|(ca, a), (cb, b)| {
                let cd_a = mem
                    .and_then(|m| m.cooldowns.get(&a.name))
                    .map(|e| e.cooldown_until);
                let cd_b = mem
                    .and_then(|m| m.cooldowns.get(&b.name))
                    .map(|e| e.cooldown_until);
                ca.cmp(cb)
                    .then_with(|| b.tier.cmp(&a.tier))
                    .then_with(|| cd_a.cmp(&cd_b))
                    .then_with(|| a.multiplier_ppm.cmp(&b.multiplier_ppm))
                    .then_with(|| a.name.cmp(&b.name))
            });
            matched.into_iter().map(|(_, c)| c.clone()).collect()
        }
    }

    /// Check whether `group_name` (currently routed through `current_name`) should probe and
    /// restore the user's preferred faster node on the current network fingerprint.
    pub fn preferred_restore_candidate(
        &self,
        group_name: &str,
        current_name: &str,
        all_candidates: &[ProxyProtocolCandidate],
        now: Instant,
    ) -> Option<ProxyProtocolCandidate> {
        self.preferred_restore_candidate_ex(group_name, current_name, all_candidates, false, now)
    }

    /// Extended restore check supporting one-shot active reprobing on explicit network roams
    /// (`allow_roam_reprobe = true`) even when two distinct Wi-Fi networks share an identical
    /// local subnet prefix (e.g. both `192.168.1.0/24`).
    pub fn preferred_restore_candidate_ex(
        &self,
        group_name: &str,
        current_name: &str,
        all_candidates: &[ProxyProtocolCandidate],
        allow_roam_reprobe: bool,
        now: Instant,
    ) -> Option<ProxyProtocolCandidate> {
        let plan = self.preferred_restore_plan_ex(
            group_name,
            Some(current_name),
            current_name,
            all_candidates,
            None,
            allow_roam_reprobe,
            now,
        )?;
        Some(plan.probe_candidate)
    }

    /// Resolve a restore plan for `group_name` that handles BOTH direct leaf preferences AND
    /// group-pointing preferred targets (e.g. `"🚀 节点选择" -> "♻️ 自动选择"`).
    ///
    /// - `current_direct_member`: the group's current direct `now` member (may be a group name
    ///   like `"♻️ 自动选择"` or a leaf proxy name). If it already equals the preferred member,
    ///   returns `None`.
    /// - `current_leaf_name`: the currently active leaf proxy name.
    /// - `resolved_preferred_leaf`: when `preferred_members[group_name]` is a group name (not in
    ///   `all_candidates`), the leaf proxy currently resolved by that group (falls back to
    ///   `active_failovers[group_name].switched_from` when unavailable).
    #[allow(clippy::too_many_arguments)]
    pub fn preferred_restore_plan_ex(
        &self,
        group_name: &str,
        current_direct_member: Option<&str>,
        current_leaf_name: &str,
        all_candidates: &[ProxyProtocolCandidate],
        resolved_preferred_leaf: Option<&str>,
        allow_roam_reprobe: bool,
        now: Instant,
    ) -> Option<PreferredRestorePlan> {
        let preferred = self.preferred_members.get(group_name)?;
        if is_non_failover_proxy_name(preferred)
            || current_direct_member.is_some_and(|cur| cur == preferred)
            || preferred == current_leaf_name
        {
            return None;
        }
        let in_active_failover = self.active_failovers.contains_key(group_name);
        let cur_cand = all_candidates.iter().find(|c| c.name == current_leaf_name);

        // Case 1: Direct leaf preferred member.
        if let Some(pref_cand) = all_candidates.iter().find(|c| c.name == *preferred) {
            if !allow_roam_reprobe && self.is_in_cooldown(&pref_cand.name, now) {
                return None;
            }
            let faster_tier = cur_cand.is_some_and(|cur| pref_cand.tier < cur.tier);
            return (in_active_failover || faster_tier).then(|| PreferredRestorePlan {
                target_member: pref_cand.name.clone(),
                probe_candidate: pref_cand.clone(),
            });
        }

        // Case 2: Group-pointing preferred target (e.g. `"🚀 节点选择" -> "♻️ 自动选择"`).
        // Require a live resolved group member (`resolved_preferred_leaf`) rather than a stale
        // historical failover leaf so we never restore an unverified group (`P2-03`).
        let probe_leaf_name = resolved_preferred_leaf?;
        let probe_cand = all_candidates.iter().find(|c| c.name == probe_leaf_name)?;
        if !allow_roam_reprobe
            && (self.is_in_cooldown(preferred, now) || self.is_in_cooldown(&probe_cand.name, now))
        {
            return None;
        }
        let faster_tier = probe_cand.name != current_leaf_name
            && cur_cand.is_some_and(|cur| probe_cand.tier < cur.tier);
        (in_active_failover || faster_tier).then(|| PreferredRestorePlan {
            target_member: preferred.clone(),
            probe_candidate: probe_cand.clone(),
        })
    }

    /// Record an active automatic protocol failover for telemetry and future roam restore.
    pub fn record_failover(&mut self, event: AutoProtocolFailoverEvent) {
        self.active_failovers
            .insert(event.group_name.clone(), event.clone());
        self.last_event = Some(event);
    }

    /// Record restoration back to the user's preferred node (e.g. after roaming to a clean network).
    pub fn record_restore(
        &mut self,
        group_name: &str,
        switched_from: &str,
        restored_to: &str,
        from_tier: ProtocolTraversalTier,
        to_tier: ProtocolTraversalTier,
        switched_at_ms: i64,
    ) {
        self.active_failovers.remove(group_name);
        self.last_event = Some(AutoProtocolFailoverEvent {
            group_name: group_name.to_string(),
            switched_from: switched_from.to_string(),
            switched_to: restored_to.to_string(),
            from_tier,
            to_tier,
            reason: "roam_restore_preferred".to_string(),
            network_fingerprint: self.active_fingerprint.to_string(),
            switched_at_ms,
        });
    }

    /// Return selector groups currently running on an automatic failover node.
    pub fn active_failover_groups(&self) -> Vec<String> {
        let mut groups: Vec<String> = self.active_failovers.keys().cloned().collect();
        groups.sort();
        groups
    }

    /// Build a lightweight serializable telemetry snapshot.
    pub fn status_snapshot(&self, active: bool) -> AutoProtocolStatus {
        let mut failovers: Vec<AutoProtocolFailoverEvent> =
            self.active_failovers.values().cloned().collect();
        failovers.sort_by(|a, b| a.group_name.cmp(&b.group_name));
        let last = self.last_event.as_ref();
        AutoProtocolStatus {
            active,
            network_fingerprint: self.active_fingerprint.to_string(),
            active_tier: last.map(|e| e.to_tier),
            switched_from: last.map(|e| e.switched_from.clone()),
            switched_to: last.map(|e| e.switched_to.clone()),
            last_switch_reason: last.map(|e| e.reason.clone()),
            switched_at_ms: last.map(|e| e.switched_at_ms),
            active_failovers: failovers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_candidate(
        name: &str,
        exit_id: &str,
        exit_name: &str,
        verified_exit_ip: Option<&str>,
        city: &str,
        proto: &str,
        port: u16,
        multiplier_ppm: u32,
    ) -> ProxyProtocolCandidate {
        ProxyProtocolCandidate {
            name: name.to_string(),
            exit_id: exit_id.to_string(),
            exit_name: exit_name.to_string(),
            verified_exit_ip: verified_exit_ip.map(str::to_string),
            city: city.to_string(),
            server: "edge.example.com".to_string(),
            port,
            tier: classify_protocol_tier(proto, port),
            multiplier_ppm,
        }
    }

    #[test]
    fn classify_protocol_tier_matches_contract_ladder() {
        // Tier 1: Fast
        assert_eq!(
            classify_protocol_tier("ss2022", 58120),
            ProtocolTraversalTier::Fast
        );
        assert_eq!(
            classify_protocol_tier("shadowsocks", 8388),
            ProtocolTraversalTier::Fast
        );
        assert_eq!(
            classify_protocol_tier("wireguard", 51820),
            ProtocolTraversalTier::Fast
        );
        assert_eq!(
            classify_protocol_tier("MeshFlowExit", 18443),
            ProtocolTraversalTier::Fast
        );
        assert_eq!(
            classify_protocol_tier("ss2022", 443),
            ProtocolTraversalTier::Fast
        );

        // Tier 2: StealthHighPort
        assert_eq!(
            classify_protocol_tier("vless_reality", 14443),
            ProtocolTraversalTier::StealthHighPort
        );
        assert_eq!(
            classify_protocol_tier("vless-reality", 20443),
            ProtocolTraversalTier::StealthHighPort
        );
        assert_eq!(
            classify_protocol_tier("trojan", 8443),
            ProtocolTraversalTier::StealthHighPort
        );
        assert_eq!(
            classify_protocol_tier("hysteria2", 18444),
            ProtocolTraversalTier::StealthHighPort
        );

        // Tier 3: Escape443
        assert_eq!(
            classify_protocol_tier("vless_reality", 443),
            ProtocolTraversalTier::Escape443
        );
        assert_eq!(
            classify_protocol_tier("hysteria2", 443),
            ProtocolTraversalTier::Escape443
        );
        assert_eq!(
            classify_protocol_tier("trojan", 443),
            ProtocolTraversalTier::Escape443
        );
        assert_eq!(
            classify_protocol_tier("wss", 443),
            ProtocolTraversalTier::Escape443
        );
    }

    #[test]
    fn blackhole_tracker_cernet_multi_conn_and_single_conn_and_debounce() {
        let mut tracker = BlackholeTracker::new();
        let t0 = Instant::now();

        // 1. Two active flows on Houston(po0-gz) with upload > 0, download == 0:
        //    at t0 -> start tracking; at t0+5s -> not yet; at t0+6s -> triggers!
        let two_stalled = vec![
            StalledConnectionSample {
                id: "c1".into(),
                proxy_name: "Houston(po0-gz)".into(),
                upload_bytes: 517,
                download_bytes: 0,
            },
            StalledConnectionSample {
                id: "c2".into(),
                proxy_name: "Houston(po0-gz)".into(),
                upload_bytes: 420,
                download_bytes: 0,
            },
            StalledConnectionSample {
                id: "direct-1".into(),
                proxy_name: "DIRECT".into(),
                upload_bytes: 512,
                download_bytes: 0,
            },
        ];
        assert!(tracker.observe(&two_stalled, t0).is_empty());
        assert!(
            tracker
                .observe(&two_stalled, t0 + Duration::from_secs(5))
                .is_empty()
        );
        let suspects = tracker.observe(&two_stalled, t0 + Duration::from_secs(6));
        assert_eq!(suspects.len(), 1);
        assert_eq!(suspects[0].proxy_name, "Houston(po0-gz)");
        assert_eq!(suspects[0].stalled_connection_ids, vec!["c1", "c2"]);
        assert_eq!(suspects[0].stalled_count, 2);

        // 2. Per-proxy debounce (15s) prevents hammering 204 probes on subsequent polls.
        assert!(
            tracker
                .observe(&two_stalled, t0 + Duration::from_secs(12))
                .is_empty()
        );
        assert!(
            tracker
                .observe(&two_stalled, t0 + Duration::from_secs(20))
                .is_empty()
        );
        // At t0+21s (15s after t0+6s trigger), debounce expires -> eligible again.
        let again = tracker.observe(&two_stalled, t0 + Duration::from_secs(21));
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].proxy_name, "Houston(po0-gz)");

        // 3. No false trigger when another active connection on the SAME proxy makes download progress.
        let mut tracker2 = BlackholeTracker::new();
        let with_healthy_flow = vec![
            StalledConnectionSample {
                id: "s1".into(),
                proxy_name: "Houston(po0-gz)".into(),
                upload_bytes: 500,
                download_bytes: 0,
            },
            StalledConnectionSample {
                id: "s2".into(),
                proxy_name: "Houston(po0-gz)".into(),
                upload_bytes: 500,
                download_bytes: 0,
            },
            StalledConnectionSample {
                id: "ok".into(),
                proxy_name: "Houston(po0-gz)".into(),
                upload_bytes: 200,
                download_bytes: 1024,
            },
        ];
        assert!(tracker2.observe(&with_healthy_flow, t0).is_empty());
        let with_healthy_flow_t4 = vec![
            with_healthy_flow[0].clone(),
            with_healthy_flow[1].clone(),
            StalledConnectionSample {
                id: "ok".into(),
                proxy_name: "Houston(po0-gz)".into(),
                upload_bytes: 250,
                download_bytes: 2048,
            },
        ];
        assert!(
            tracker2
                .observe(&with_healthy_flow_t4, t0 + Duration::from_secs(4))
                .is_empty()
        );
        // Even at t0+6s, last RX progress was only 2s ago (< 6s) -> suppressed!
        assert!(
            tracker2
                .observe(&with_healthy_flow_t4, t0 + Duration::from_secs(6))
                .is_empty()
        );

        // 4. Single-connection >= 10s trigger (when total active on proxy is 1..=2).
        let mut tracker3 = BlackholeTracker::new();
        let single_stalled = vec![StalledConnectionSample {
            id: "only-1".into(),
            proxy_name: "Houston(po0-gz)".into(),
            upload_bytes: 312,
            download_bytes: 0,
        }];
        assert!(tracker3.observe(&single_stalled, t0).is_empty());
        assert!(
            tracker3
                .observe(&single_stalled, t0 + Duration::from_secs(9))
                .is_empty()
        );
        let single_hit = tracker3.observe(&single_stalled, t0 + Duration::from_secs(10));
        assert_eq!(single_hit.len(), 1);
        assert_eq!(single_hit[0].proxy_name, "Houston(po0-gz)");
        assert_eq!(single_hit[0].stalled_connection_ids, vec!["only-1"]);
    }

    #[test]
    fn rank_failover_prefers_same_exit_higher_tier_and_never_direct_or_wrong_city() {
        let now = Instant::now();
        let selector = ProtocolSelector::new();
        let candidates = vec![
            make_candidate(
                "Houston(po0-gz)",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "ss2022",
                58120,
                1_000_000,
            ),
            make_candidate(
                "Houston(tencent-sh)",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "ss2022",
                58121,
                900_000,
            ),
            make_candidate(
                "Houston(gen2-high)",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                14443,
                1_200_000,
            ),
            make_candidate(
                "Houston(gen2-443)",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                443,
                1_300_000,
            ),
            make_candidate(
                "Houston-OtherExit(gen2)",
                "exit-houston-2",
                "houston-b",
                Some("23.133.2.2"),
                "Houston",
                "vless_reality",
                443,
                800_000,
            ),
            make_candidate(
                "Tokyo(gen2)",
                "exit-tokyo-1",
                "tokyo-a",
                Some("45.1.1.1"),
                "Tokyo",
                "vless_reality",
                443,
                500_000,
            ),
            make_candidate(
                "DIRECT",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                443,
                0,
            ),
            make_candidate(
                "REJECT",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                443,
                0,
            ),
            make_candidate(
                "__mh_game_accel__",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                443,
                0,
            ),
        ];

        let ranked = selector.rank_failover_candidates("Houston(po0-gz)", &candidates, now);
        let names: Vec<&str> = ranked.iter().map(|c| c.name.as_str()).collect();
        // Same exit_id first: StealthHighPort -> Escape443 -> another Fast; then same-city fallback.
        // Never Tokyo, never DIRECT, never REJECT, never hidden internal outbound!
        assert_eq!(
            names,
            vec![
                "Houston(gen2-high)",
                "Houston(gen2-443)",
                "Houston(tencent-sh)",
                "Houston-OtherExit(gen2)",
            ]
        );
    }

    #[test]
    fn per_network_fingerprint_memory_lru_and_clean_roam_restore() {
        let mut selector = ProtocolSelector::new();
        let t0 = Instant::now();

        let candidates = vec![
            make_candidate(
                "Houston(po0-gz)",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "ss2022",
                58120,
                1_000_000,
            ),
            make_candidate(
                "Houston(gen2)",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                14443,
                1_000_000,
            ),
            make_candidate(
                "Houston(gen2-443)",
                "exit-houston-1",
                "houston-a",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                443,
                1_000_000,
            ),
        ];

        // User prefers Tier-1 SS2022.
        selector.record_manual_selection("🚀 节点选择", "Houston(po0-gz)");

        // On campus Wi-Fi, SS2022 gets blackholed (10 min cooldown -> repeat 20 min -> 30 min cap).
        selector.on_network_roam("wifi:cernet-campus", t0);
        let cd1 = selector.record_blackhole("Houston(po0-gz)", t0);
        assert_eq!(cd1, Duration::from_secs(10 * 60));
        assert!(selector.is_in_cooldown("Houston(po0-gz)", t0 + Duration::from_secs(60)));
        // While on campus Wi-Fi in cooldown, do NOT try to restore Houston(po0-gz).
        selector.record_failover(AutoProtocolFailoverEvent {
            group_name: "🚀 节点选择".into(),
            switched_from: "Houston(po0-gz)".into(),
            switched_to: "Houston(gen2)".into(),
            from_tier: ProtocolTraversalTier::Fast,
            to_tier: ProtocolTraversalTier::StealthHighPort,
            reason: "downlink_blackhole_confirmed".into(),
            network_fingerprint: selector.active_fingerprint().to_string(),
            switched_at_ms: 1_000,
        });
        assert!(
            selector
                .preferred_restore_candidate(
                    "🚀 节点选择",
                    "Houston(gen2)",
                    &candidates,
                    t0 + Duration::from_secs(60),
                )
                .is_none()
        );

        // Roam home to clean broadband -> preferred Tier-1 SS2022 is NOT in cooldown -> restore candidate!
        let t_home = t0 + Duration::from_secs(120);
        assert!(selector.on_network_roam("wifi:home-fiber", t_home));
        assert!(!selector.is_in_cooldown("Houston(po0-gz)", t_home));
        let restore = selector
            .preferred_restore_candidate("🚀 节点选择", "Houston(gen2)", &candidates, t_home)
            .expect("must offer preferred Tier-1 restore candidate on clean network");
        assert_eq!(restore.name, "Houston(po0-gz)");

        // Roam BACK to campus Wi-Fi within the 10-minute window -> immediately remembers blackhole!
        let t_back = t0 + Duration::from_secs(180);
        assert!(selector.on_network_roam("wifi:cernet-campus", t_back));
        assert!(selector.is_in_cooldown("Houston(po0-gz)", t_back));

        // Repeat blackholes double up to 30m cap.
        let cd2 = selector.record_blackhole("Houston(po0-gz)", t_back);
        assert_eq!(cd2, Duration::from_secs(20 * 60));
        let cd3 = selector.record_blackhole("Houston(po0-gz)", t_back);
        assert_eq!(cd3, Duration::from_secs(30 * 60));
        let cd4 = selector.record_blackhole("Houston(po0-gz)", t_back);
        assert_eq!(cd4, Duration::from_secs(30 * 60));

        // Half-open retry when ALL candidates are in cooldown returns Escape443 first!
        selector.record_blackhole("Houston(gen2)", t_back);
        selector.record_blackhole("Houston(gen2-443)", t_back);
        let half_open = selector.rank_failover_candidates("Houston(po0-gz)", &candidates, t_back);
        assert_eq!(half_open[0].name, "Houston(gen2-443)");
        assert_eq!(half_open[0].tier, ProtocolTraversalTier::Escape443);

        // LRU cap strictly <= 32 fingerprints.
        for i in 0..50 {
            selector.on_network_roam(&format!("net-{i}"), t_back);
            assert!(selector.network_fingerprint_count() <= MAX_NETWORK_FINGERPRINTS);
        }
        assert_eq!(selector.network_fingerprint_count(), MAX_NETWORK_FINGERPRINTS);
    }

    #[test]
    fn conflicting_exit_ids_never_cross_cities_and_network_epoch_fences_stale_probes() {
        let mut selector = ProtocolSelector::new();
        let t0 = Instant::now();

        // Two distinct exits in different cities that happen to share the same exit_name!
        let candidates = vec![
            make_candidate(
                "Houston(po0-gz)",
                "exit-houston-1",
                "shared-display-name",
                Some("23.133.1.1"),
                "Houston",
                "ss2022",
                58120,
                1_000_000,
            ),
            make_candidate(
                "Tokyo(gen2)",
                "exit-tokyo-9",
                "shared-display-name",
                Some("23.133.1.1"),
                "Tokyo",
                "vless_reality",
                443,
                500_000,
            ),
        ];
        let ranked = selector.rank_failover_candidates("Houston(po0-gz)", &candidates, t0);
        assert!(
            ranked.is_empty(),
            "conflicting non-empty exit_ids must NEVER match across cities via shared name/IP"
        );

        // Network epoch fences pre-roam blackhole writes from poisoning a new clean network!
        selector.on_network_roam("net:wlan0:campus", t0);
        let campus_epoch = selector.network_epoch();
        selector.on_network_roam("net:wlan0:home", t0 + Duration::from_secs(1));
        assert!(
            selector
                .record_blackhole_for_epoch(
                    campus_epoch,
                    "Houston(po0-gz)",
                    t0 + Duration::from_secs(2)
                )
                .is_none(),
            "stale pre-roam epoch must be rejected"
        );
        assert!(
            !selector.is_in_cooldown("Houston(po0-gz)", t0 + Duration::from_secs(3)),
            "home network must remain clean after rejected pre-roam write"
        );
    }

    #[test]
    fn restores_group_pointing_preferred_target_after_failover_and_clean_network_roam() {
        let mut selector = ProtocolSelector::new();
        let t0 = Instant::now();
        let candidates = vec![
            make_candidate(
                "Houston(po0-gz)",
                "exit-houston",
                "Houston",
                Some("23.133.1.1"),
                "Houston",
                "ss2022",
                58120,
                1_000_000,
            ),
            make_candidate(
                "Houston(gen2)",
                "exit-houston",
                "Houston",
                Some("23.133.1.1"),
                "Houston",
                "vless_reality",
                18443,
                500_000,
            ),
        ];

        // User's persisted preference points to a sub-group (`♻️ 自动选择`), not a leaf proxy.
        selector.ensure_preferred_member("🚀 节点选择", "♻️ 自动选择");

        // When `🚀 节点选择` is already directly selecting `♻️ 自动选择`, never propose a restore!
        assert!(
            selector
                .preferred_restore_plan_ex(
                    "🚀 节点选择",
                    Some("♻️ 自动选择"),
                    "Houston(po0-gz)",
                    &candidates,
                    Some("Houston(po0-gz)"),
                    true,
                    t0,
                )
                .is_none(),
            "already-selected preferred group must not trigger redundant restore probes"
        );

        // On campus Wi-Fi, `Houston(po0-gz)` blackholes and watchdog fails `🚀 节点选择` over to `Houston(gen2)`.
        selector.on_network_roam("wifi:cernet-campus", t0);
        selector.record_blackhole("Houston(po0-gz)", t0);
        selector.record_failover(AutoProtocolFailoverEvent {
            group_name: "🚀 节点选择".into(),
            switched_from: "Houston(po0-gz)".into(),
            switched_to: "Houston(gen2)".into(),
            from_tier: ProtocolTraversalTier::Fast,
            to_tier: ProtocolTraversalTier::StealthHighPort,
            reason: "downlink_blackhole_confirmed".into(),
            network_fingerprint: selector.active_fingerprint().to_string(),
            switched_at_ms: 1_000,
        });

        // While still on campus Wi-Fi in cooldown (and not a roam reprobe), do NOT restore!
        assert!(
            selector
                .preferred_restore_plan_ex(
                    "🚀 节点选择",
                    Some("Houston(gen2)"),
                    "Houston(gen2)",
                    &candidates,
                    Some("Houston(po0-gz)"),
                    false,
                    t0 + Duration::from_secs(60),
                )
                .is_none(),
            "in-cooldown underlying leaf must suppress group restore on bad network"
        );

        // Roam to clean home broadband -> MUST restore `target_member = "♻️ 自动选择"` after probing `Houston(po0-gz)`!
        let t_home = t0 + Duration::from_secs(120);
        selector.on_network_roam("wifi:home-fiber", t_home);
        let plan = selector
            .preferred_restore_plan_ex(
                "🚀 节点选择",
                Some("Houston(gen2)"),
                "Houston(gen2)",
                &candidates,
                Some("Houston(po0-gz)"),
                true,
                t_home,
            )
            .expect("must return restore plan for group-pointing preference `♻️ 自动选择`");
        assert_eq!(plan.target_member, "♻️ 自动选择");
        assert_eq!(plan.probe_candidate.name, "Houston(po0-gz)");

        // When live `resolved_preferred_leaf` is unavailable, refuse to blindly restore an
        // unverified group based on stale failover history (`P2-03`).
        assert!(
            selector
                .preferred_restore_plan_ex(
                    "🚀 节点选择",
                    Some("Houston(gen2)"),
                    "Houston(gen2)",
                    &candidates,
                    None,
                    false,
                    t_home,
                )
                .is_none(),
            "unresolvable preferred group must not be restored without a verified live leaf"
        );
    }
}
