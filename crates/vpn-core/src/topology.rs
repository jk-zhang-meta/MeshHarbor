//! Shared VPN topology snapshot & Admin transit policy models used across
//! `templates`, `smart_route`, `policy_group`, and `VpnEngine`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum number of ordered intermediate hops in an explicit multi-hop transit chain
/// (excluding the final Exit node).
pub const MAX_TRANSIT_CHAIN_HOPS: usize = 4;

/// Named explicit multi-hop transit chain specification synced from the control plane.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnTransitChainSpec {
    pub name: String,
    /// `1..=4` ordered intermediate Entry/Both node IDs (hop 0 first, excluding Exit).
    #[serde(default)]
    pub hop_node_ids: Vec<String>,
    /// Optional normalized uppercase ISO-3166-1 alpha-2 region codes (`[]` = all regions).
    #[serde(default)]
    pub client_regions: Vec<String>,
    /// Lower priority value = higher preference (`0` primary, `1` backup, ...).
    #[serde(default)]
    pub priority: u32,
}

/// Server-compiled per-node transit route entry enforced on every participating hop
/// and final Exit node for `MHVF1` `ChainTcp`/`ChainUdp`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnCompiledTransitRoute {
    pub route_id: String,
    pub policy_rev: u64,
    pub exit_node_id: String,
    pub hop_index: u8,
    pub hop_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_prev_overlay_ip: Option<String>,
    #[serde(default)]
    pub next_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_overlay_addr: Option<String>,
    #[serde(default)]
    pub is_final_exit: bool,
}

/// Deterministically compute the immutable 32-char lowercase hex `route_id` for a
/// compiled multi-hop transit chain `(tenant_id, policy_rev, hop_node_ids, exit_node_id)`.
///
/// Matches `meshharbor_remote_control::models::compute_vpn_transit_route_id` byte-for-byte.
pub fn compute_transit_route_id(
    tenant_id: &str,
    policy_rev: u64,
    hop_node_ids: &[String],
    exit_node_id: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"mh-transit-route-v1\0");
    h.update(tenant_id.as_bytes());
    h.update(b"\0");
    h.update(policy_rev.to_be_bytes());
    h.update(b"\0");
    h.update(exit_node_id.as_bytes());
    for hop in hop_node_ids {
        h.update(b"\0");
        h.update(hop.as_bytes());
    }
    let digest = h.finalize();
    hex::encode(&digest[..16])
}

/// Scoped transit policy entry used by the shared deterministic per-exit resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedTransitPolicy {
    pub target_user_id: Option<String>,
    pub target_exit_node_id: Option<String>,
    pub policy: AdminTransitPolicy,
}

/// Shared deterministic per-exit transit policy resolver used identically by desktop
/// (`meshharbord`) and mobile (`mobile-core`).
///
/// Exact precedence:
/// 1. `(user + exit)`
/// 2. `(user)` (`target_exit_node_id == None`)
/// 3. `(exit)` (`target_user_id == None`)
/// 4. `(tenant default)` (both `None`)
///
/// Ties within the same specificity tier prefer the higher `policy_rev`.
pub fn resolve_transit_policy_for_exit<'a>(
    policies: &'a [ScopedTransitPolicy],
    user_id: &str,
    exit_node_id: &str,
) -> Option<&'a AdminTransitPolicy> {
    let uid = user_id.trim();
    let eid = exit_node_id.trim();

    let best_in = |pred: &dyn Fn(&ScopedTransitPolicy) -> bool| -> Option<&'a AdminTransitPolicy> {
        policies
            .iter()
            .filter(|p| pred(p))
            .max_by_key(|p| p.policy.policy_rev)
            .map(|p| &p.policy)
    };

    if !uid.is_empty() && !eid.is_empty() {
        if let Some(p) = best_in(&|p| {
            p.target_user_id.as_deref() == Some(uid)
                && p.target_exit_node_id.as_deref() == Some(eid)
        }) {
            return Some(p);
        }
    }
    if !uid.is_empty() {
        if let Some(p) = best_in(&|p| {
            p.target_user_id.as_deref() == Some(uid) && p.target_exit_node_id.is_none()
        }) {
            return Some(p);
        }
    }
    if !eid.is_empty() {
        if let Some(p) = best_in(&|p| {
            p.target_user_id.is_none() && p.target_exit_node_id.as_deref() == Some(eid)
        }) {
            return Some(p);
        }
    }
    best_in(&|p| p.target_user_id.is_none() && p.target_exit_node_id.is_none())
}

/// Resolve the default (non-exit-specific) transit policy for `user_id`:
/// `(user) → (tenant default)`. Never applies an exit-specific policy to unrelated exits!
pub fn resolve_default_transit_policy<'a>(
    policies: &'a [ScopedTransitPolicy],
    user_id: &str,
) -> Option<&'a AdminTransitPolicy> {
    resolve_transit_policy_for_exit(policies, user_id, "")
}

/// Admin-enforced transit policy mode controlling direct vs 2-hop Entry -> Exit paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitPolicyMode {
    /// Automatically evaluate all authorized direct and 2-hop Entry paths.
    #[default]
    Auto,
    /// Pin traffic through specific Entry node IDs and protocol priority order.
    PinChain,
    /// Only allow direct Exit paths (disable 2-hop Entry transit).
    DirectOnly,
}

/// Admin transit policy synced from the MeshHarbor control plane.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminTransitPolicy {
    #[serde(default)]
    pub mode: TransitPolicyMode,
    /// Ordered list of permitted Entry node IDs when `mode == PinChain` (or preferred when `Auto`).
    #[serde(default)]
    pub pinned_entries: Vec<String>,
    /// Preferred protocol order, e.g. `["hysteria2", "vless-reality", "ss2022", "mhvf1", "wireguard"]`.
    #[serde(default)]
    pub protocol_order: Vec<String>,
    /// If `true`, forbids direct UDP to Exit (forcing TCP/QUIC/Entry relay or rejecting UDP).
    #[serde(default)]
    pub forbid_direct_udp: bool,
    /// Explicit ordered multi-hop transit chains (`1..=4` intermediate hops each).
    #[serde(default)]
    pub transit_chains: Vec<VpnTransitChainSpec>,
    /// When explicit chains are configured (or `fallback_to_auto == false`), controls whether
    /// auto direct/2-hop fallback is authorized after explicit chains fail/exhaust.
    /// Defaults to `true` for legacy policies without explicit chains.
    #[serde(default = "default_true")]
    pub fallback_to_auto: bool,
    /// Monotonic server revision of this policy (used to compile `route_id` / fence updates).
    #[serde(default)]
    pub policy_rev: u64,
}

impl Default for AdminTransitPolicy {
    fn default() -> Self {
        Self {
            mode: TransitPolicyMode::Auto,
            pinned_entries: Vec::new(),
            protocol_order: Vec::new(),
            forbid_direct_udp: false,
            transit_chains: Vec::new(),
            fallback_to_auto: true,
            policy_rev: 0,
        }
    }
}

/// Single transport endpoint advertised by an Entry or Exit node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnProtocolEndpoint {
    /// `"mhvf1"` | `"wireguard"` | `"hysteria2"` | `"vless-reality"` | `"ss2022"`
    pub protocol: String,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// XTLS-REALITY server public key (base64url) or WireGuard peer public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// XTLS-REALITY short ID hex string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
    /// Shadowsocks-2022 server identity PSK (`iPSK`, base64) for multi-user EIH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ipsk_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub supports_ipv6: bool,
    #[serde(default = "default_true")]
    pub supports_udp: bool,
}

fn default_true() -> bool {
    true
}

fn default_mhvf_port() -> u16 {
    crate::flow_proto::DEFAULT_MHVF_PORT
}

fn default_schedule_priority() -> i32 {
    50
}

fn default_soft_limit_pct() -> u8 {
    80
}

fn default_hard_limit_pct() -> u8 {
    95
}

/// Carrier/VPS physical bandwidth billing model applied on Entry and Exit nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierBillingMode {
    /// Relay/bidirectional 2x physical billing (`2 * (uplink + downlink)`).
    #[default]
    #[serde(alias = "bidirectional_2x")]
    Bidirectional2x,
    /// Relay/node egress-only physical billing (`uplink + downlink` forwarded).
    EgressOnly,
    /// Relay/node ingress-only physical billing (`uplink + downlink` received).
    IngressOnly,
    /// Max of cumulative uplink vs downlink physical billing (`delta(max(cum_U, cum_D))`).
    MaxDirection,
    /// Single-leg egress-only billing (`downlink`).
    SingleLegEgress,
    /// Single-leg bidirectional billing (`uplink + downlink`).
    SingleLegBidirectional,
}

/// Per-node traffic-class scheduling policy hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficPolicy {
    #[default]
    All,
    InteractiveOnly,
    BulkPreferred,
}

/// Static capacity/policy + live utilization/quota telemetry hints attached to each
/// Entry and Exit node for multi-factor smart path scheduling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeScheduleHint {
    #[serde(default = "default_schedule_priority")]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bandwidth_mbps: Option<u32>,
    #[serde(default)]
    pub traffic_policy: TrafficPolicy,
    #[serde(default)]
    pub bw_util_pct: u8,
    #[serde(default)]
    pub cpu_util_pct: u8,
    #[serde(default)]
    pub mem_util_pct: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_used_pct: Option<u8>,
    #[serde(default)]
    pub quota_elapsed_pct: u8,
    #[serde(default = "default_soft_limit_pct")]
    pub soft_limit_pct: u8,
    #[serde(default = "default_hard_limit_pct")]
    pub hard_limit_pct: u8,
    #[serde(default)]
    pub soft_throttled: bool,
    #[serde(default)]
    pub hard_exhausted: bool,
}

impl Default for NodeScheduleHint {
    fn default() -> Self {
        Self {
            priority: 50,
            cpu_cores: None,
            memory_mb: None,
            max_bandwidth_mbps: None,
            traffic_policy: TrafficPolicy::All,
            bw_util_pct: 0,
            cpu_util_pct: 0,
            mem_util_pct: 0,
            quota_used_pct: None,
            quota_elapsed_pct: 0,
            soft_limit_pct: 80,
            hard_limit_pct: 95,
            soft_throttled: false,
            hard_exhausted: false,
        }
    }
}

impl NodeScheduleHint {
    /// Returns `true` ONLY when the server-authoritative `hard_exhausted` flag is set.
    ///
    /// `quota_used_pct` is rounded into coarse buckets (e.g. 5% buckets) so a node at 94%
    /// actual usage can round to `quota_used_pct == Some(95)` while still having usable
    /// remaining quota (`hard_exhausted == false`). Therefore `quota_used_pct` is used
    /// solely for soft weighting/pacing, never for hard exclusion.
    #[inline]
    pub fn is_hard_exhausted(&self) -> bool {
        self.hard_exhausted
    }

    /// Zero out live dynamic telemetry fields so periodic telemetry pushes never alter
    /// `effective_routing_fingerprint()` or trigger spurious Mihomo/TUN restarts.
    #[inline]
    pub fn clear_dynamic_telemetry(&mut self) {
        self.bw_util_pct = 0;
        self.cpu_util_pct = 0;
        self.mem_util_pct = 0;
        self.quota_used_pct = None;
        self.quota_elapsed_pct = 0;
        self.soft_throttled = false;
        self.hard_exhausted = false;
    }
}

/// Visible, granted Exit Node metadata in the user's VPN topology snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnExitNodeInfo {
    pub node_id: String,
    pub name: String,
    pub overlay_ip: String,
    #[serde(default = "default_mhvf_port")]
    pub flow_port: u16,
    /// ISO 3166-1 alpha-2 region code (e.g. `"HK"`, `"JP"`, `"SG"`, `"US"`, `"DE"`, `"AU"`).
    #[serde(default)]
    pub region_code: String,
    /// Optional explicit display label (e.g. `"🇭🇰 香港"`); derived from `region_code` if empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_label: Option<String>,
    #[serde(default = "default_true")]
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub supports_ipv6: bool,
    /// Optional direct multi-protocol endpoints exposed by this Exit node (in addition to overlay `MHVF1`).
    #[serde(default)]
    pub direct_endpoints: Vec<VpnProtocolEndpoint>,
    /// Multi-factor capacity, priority, traffic policy, utilization, and quota scheduling hints.
    #[serde(default)]
    pub schedule_hint: NodeScheduleHint,
}

/// Granted Entry (transit) Node metadata in the user's VPN topology snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnEntryNodeInfo {
    pub node_id: String,
    pub name: String,
    pub overlay_ip: String,
    #[serde(default = "default_mhvf_port")]
    pub flow_port: u16,
    /// ISO 3166-1 alpha-2 region code (e.g. `"CN"`, `"HK"`, `"JP"`, `"US"`).
    #[serde(default)]
    pub region_code: String,
    #[serde(default = "default_true")]
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub endpoints: Vec<VpnProtocolEndpoint>,
    /// Multi-factor capacity, priority, traffic policy, utilization, and quota scheduling hints.
    #[serde(default)]
    pub schedule_hint: NodeScheduleHint,
}

/// Complete zero-subscription user VPN topology snapshot synced from MeshHarbor control plane.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnTopologySnapshot {
    #[serde(default)]
    pub tenant_id: String,
    pub visible_exits: Vec<VpnExitNodeInfo>,
    pub granted_entries: Vec<VpnEntryNodeInfo>,
    pub allow_direct_exit: bool,
    #[serde(default)]
    pub transit_policy: AdminTransitPolicy,
    /// Resolved per-exit transit policy overrides (`exit_node_id -> AdminTransitPolicy`),
    /// computed via [`resolve_transit_policy_for_exit`] (`user+exit → user → exit → default`).
    #[serde(default)]
    pub exit_transit_policies: BTreeMap<String, AdminTransitPolicy>,
    pub user_vpn_token: [u8; 32],
    pub credential_rev: u64,
    /// Control-plane hostnames/IPs always prepended as non-overridable DIRECT safety bypasses.
    #[serde(default)]
    pub control_plane_hosts: Vec<String>,
    /// Active Entry/Exit public transport IPs always prepended as non-overridable DIRECT bypasses.
    #[serde(default)]
    pub transport_bypass_ips: Vec<String>,
    /// Optional advertised MeshHarbor subnet routes (kept distinct from connected LAN bypasses).
    #[serde(default)]
    pub mesh_subnet_cidrs: Vec<String>,
    /// Normalized uppercase ISO-3166-1 alpha-2 region code of the requesting client device
    /// (e.g. `"CN"`, `"JP"`, `"US"`), enabling zone-aware smart path selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_region_code: Option<String>,
}

impl VpnTopologySnapshot {
    /// Return the effective [`AdminTransitPolicy`] governing `exit_node_id`, honoring
    /// per-exit overrides before falling back to `self.transit_policy`.
    pub fn effective_transit_policy_for_exit(&self, exit_node_id: &str) -> &AdminTransitPolicy {
        self.exit_transit_policies
            .get(exit_node_id)
            .unwrap_or(&self.transit_policy)
    }
}

/// Canonical XBoard 31-region display order (empty regions are omitted dynamically).
pub const CANONICAL_REGION_ORDER: &[&str] = &[
    "🇭🇰 香港",
    "🇹🇼 台湾",
    "🇯🇵 日本",
    "🇰🇷 韩国",
    "🇸🇬 新加坡",
    "🇺🇸 美国",
    "🇨🇦 加拿大",
    "🇬🇧 英国",
    "🇩🇪 德国",
    "🇫🇷 法国",
    "🇳🇱 荷兰",
    "🇪🇸 西班牙",
    "🇮🇹 意大利",
    "🇨🇭 瑞士",
    "🇸🇪 瑞典",
    "🇫🇮 芬兰",
    "🇷🇺 俄罗斯",
    "🇹🇷 土耳其",
    "🇦🇪 阿联酋",
    "🇮🇳 印度",
    "🇵🇭 菲律宾",
    "🇲🇾 马来西亚",
    "🇮🇩 印尼",
    "🇹🇭 泰国",
    "🇻🇳 越南",
    "🇦🇺 澳大利亚",
    "🇳🇿 新西兰",
    "🇧🇷 巴西",
    "🇦🇷 阿根廷",
    "🇿🇦 南非",
    "🇪🇬 埃及",
];

/// Map an ISO region code to its canonical XBoard 31-region flag + label group name.
pub fn region_group_name(region_code: &str, explicit_label: Option<&str>) -> String {
    if let Some(lbl) = explicit_label.map(str::trim).filter(|s| !s.is_empty()) {
        return lbl.to_string();
    }
    match region_code.trim().to_ascii_uppercase().as_str() {
        "HK" => "🇭🇰 香港".to_string(),
        "TW" => "🇹🇼 台湾".to_string(),
        "JP" => "🇯🇵 日本".to_string(),
        "KR" => "🇰🇷 韩国".to_string(),
        "SG" => "🇸🇬 新加坡".to_string(),
        "US" => "🇺🇸 美国".to_string(),
        "CA" => "🇨🇦 加拿大".to_string(),
        "GB" | "UK" => "🇬🇧 英国".to_string(),
        "DE" => "🇩🇪 德国".to_string(),
        "FR" => "🇫🇷 法国".to_string(),
        "NL" => "🇳🇱 荷兰".to_string(),
        "ES" => "🇪🇸 西班牙".to_string(),
        "IT" => "🇮🇹 意大利".to_string(),
        "CH" => "🇨🇭 瑞士".to_string(),
        "SE" => "🇸🇪 瑞典".to_string(),
        "FI" => "🇫🇮 芬兰".to_string(),
        "RU" => "🇷🇺 俄罗斯".to_string(),
        "TR" => "🇹🇷 土耳其".to_string(),
        "AE" => "🇦🇪 阿联酋".to_string(),
        "IN" => "🇮🇳 印度".to_string(),
        "PH" => "🇵🇭 菲律宾".to_string(),
        "MY" => "🇲🇾 马来西亚".to_string(),
        "ID" => "🇮🇩 印尼".to_string(),
        "TH" => "🇹🇭 泰国".to_string(),
        "VN" => "🇻🇳 越南".to_string(),
        "AU" => "🇦🇺 澳大利亚".to_string(),
        "NZ" => "🇳🇿 新西兰".to_string(),
        "BR" => "🇧🇷 巴西".to_string(),
        "AR" => "🇦🇷 阿根廷".to_string(),
        "ZA" => "🇿🇦 南非".to_string(),
        "EG" => "🇪🇬 埃及".to_string(),
        "" => "🌍 其它地区".to_string(),
        other => format!("🌍 {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_transit_policy_for_exit_enforces_exact_precedence() {
        let mk_policy = |rev: u64, mode: TransitPolicyMode, fallback: bool| AdminTransitPolicy {
            mode,
            pinned_entries: vec![],
            protocol_order: vec![],
            forbid_direct_udp: false,
            transit_chains: vec![],
            fallback_to_auto: fallback,
            policy_rev: rev,
        };

        let policies = vec![
            ScopedTransitPolicy {
                target_user_id: None,
                target_exit_node_id: None,
                policy: mk_policy(1, TransitPolicyMode::Auto, true),
            },
            ScopedTransitPolicy {
                target_user_id: None,
                target_exit_node_id: Some("exit-jp".into()),
                policy: mk_policy(2, TransitPolicyMode::PinChain, false),
            },
            ScopedTransitPolicy {
                target_user_id: Some("u-alice".into()),
                target_exit_node_id: None,
                policy: mk_policy(3, TransitPolicyMode::DirectOnly, true),
            },
            ScopedTransitPolicy {
                target_user_id: Some("u-alice".into()),
                target_exit_node_id: Some("exit-jp".into()),
                policy: mk_policy(4, TransitPolicyMode::PinChain, false),
            },
        ];

        // 1. (user + exit) wins over everything else
        let p1 = resolve_transit_policy_for_exit(&policies, "u-alice", "exit-jp").unwrap();
        assert_eq!(p1.policy_rev, 4);
        assert!(!p1.fallback_to_auto);

        // 2. (user) wins for other exits belonging to u-alice
        let p2 = resolve_transit_policy_for_exit(&policies, "u-alice", "exit-hk").unwrap();
        assert_eq!(p2.policy_rev, 3);
        assert_eq!(p2.mode, TransitPolicyMode::DirectOnly);

        // 3. (exit) wins for another user targeting exit-jp
        let p3 = resolve_transit_policy_for_exit(&policies, "u-bob", "exit-jp").unwrap();
        assert_eq!(p3.policy_rev, 2);
        assert!(!p3.fallback_to_auto);

        // 4. (tenant default) wins when neither user nor exit matches
        let p4 = resolve_transit_policy_for_exit(&policies, "u-bob", "exit-hk").unwrap();
        assert_eq!(p4.policy_rev, 1);
        assert!(p4.fallback_to_auto);

        // 5. resolve_default_transit_policy never leaks an exit-specific policy
        let d_bob = resolve_default_transit_policy(&policies, "u-bob").unwrap();
        assert_eq!(d_bob.policy_rev, 1);
        let d_alice = resolve_default_transit_policy(&policies, "u-alice").unwrap();
        assert_eq!(d_alice.policy_rev, 3);
    }

    #[test]
    fn compute_transit_route_id_is_deterministic_and_sensitive_to_every_tuple_field() {
        let hops = vec!["h0".to_string(), "h1".to_string(), "h2".to_string()];
        let r1 = compute_transit_route_id("tenant-1", 5, &hops, "exit-jp");
        let r2 = compute_transit_route_id("tenant-1", 5, &hops, "exit-jp");
        assert_eq!(r1, r2);
        assert_eq!(r1.len(), 32);
        assert!(r1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        // Changing any tuple component changes route_id.
        assert_ne!(r1, compute_transit_route_id("tenant-2", 5, &hops, "exit-jp"));
        assert_ne!(r1, compute_transit_route_id("tenant-1", 6, &hops, "exit-jp"));
        assert_ne!(r1, compute_transit_route_id("tenant-1", 5, &hops, "exit-hk"));
        assert_ne!(
            r1,
            compute_transit_route_id("tenant-1", 5, &["h0".into(), "h2".into(), "h1".into()], "exit-jp")
        );
    }

    #[test]
    fn schedule_hint_hard_exhausted_uses_authoritative_flag_not_rounded_bucket() {
        let rounded_95 = NodeScheduleHint {
            quota_used_pct: Some(95),
            hard_limit_pct: 95,
            hard_exhausted: false,
            ..Default::default()
        };
        assert!(
            !rounded_95.is_hard_exhausted(),
            "rounded 95% bucket with hard_exhausted=false must remain eligible"
        );

        let rounded_100 = NodeScheduleHint {
            quota_used_pct: Some(100),
            hard_limit_pct: 95,
            hard_exhausted: false,
            ..Default::default()
        };
        assert!(
            !rounded_100.is_hard_exhausted(),
            "only authoritative hard_exhausted flag may hard-exclude a node"
        );

        let authoritative = NodeScheduleHint {
            quota_used_pct: Some(90),
            hard_limit_pct: 95,
            hard_exhausted: true,
            ..Default::default()
        };
        assert!(authoritative.is_hard_exhausted());
    }
}
