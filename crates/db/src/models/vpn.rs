// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Unified Smart Mesh VPN MongoDB models:
//! - `vpn_user_grants` — dual-dimension per-account RBAC (allowed exits, allowed entries, direct exit, credential_rev)
//! - `vpn_transit_policies` — tenant default, per-exit, or per-account smart transit policies
//! - `vpn_user_profiles` — per-account routing template selections and custom rules
//! - `vpn_gateway_configs` — declarative desired + agent-reported applied state for remote router gateways

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};

pub const DEFAULT_TEMPLATE_PRESET: &str = "xboard";
pub const NONE_TEMPLATE_PRESET: &str = "none";
pub const MAX_TEMPLATE_ID_LEN: usize = 64;
pub const MAX_TEMPLATE_YAML_BYTES: usize = 512 * 1024;
pub const DEFAULT_IPV6_POLICY: &str = "prefer_ipv4";
pub const DEFAULT_GATEWAY_DNS_PORT: u16 = 5353;
pub const DEFAULT_TRAFFIC_RESET_DAY: u8 = 1;
pub const DEFAULT_NON_ADMIN_MAX_CONCURRENT_FLOWS: u32 = 256;
pub const MAX_TRAFFIC_MULTIPLIER: f64 = 100.0;
pub const MAX_CUSTOM_RULES: usize = 512;
pub const MAX_CUSTOM_RULE_LEN: usize = 256;
pub const MAX_GROUP_SELECTIONS: usize = 128;
pub const MAX_TRANSIT_CHAIN_HOPS: usize = 4;
pub const MAX_TRANSIT_CHAINS_PER_POLICY: usize = 16;
pub const MAX_TRANSIT_CHAIN_NAME_LEN: usize = 64;
pub const DEFAULT_NODE_PRIORITY: i32 = 50;
pub const MAX_NODE_PRIORITY: i32 = 100;
pub const MIN_NODE_CPU_CORES: u32 = 1;
pub const MAX_NODE_CPU_CORES: u32 = 512;
pub const MIN_NODE_MEMORY_MB: u32 = 128;
pub const MAX_NODE_MEMORY_MB: u32 = 4_194_304;
pub const MIN_NODE_BANDWIDTH_MBPS: u32 = 1;
pub const MAX_NODE_BANDWIDTH_MBPS: u32 = 100_000;
pub const MIN_NODE_MONTHLY_QUOTA_BYTES: u64 = 1_048_576; // 1 MiB
pub const DEFAULT_NODE_SOFT_LIMIT_PCT: u8 = 80;
pub const DEFAULT_NODE_HARD_LIMIT_PCT: u8 = 95;

fn default_traffic_reset_day() -> u8 {
    DEFAULT_TRAFFIC_RESET_DAY
}

fn default_template_preset() -> String {
    DEFAULT_TEMPLATE_PRESET.to_string()
}

fn default_ipv6_policy() -> String {
    DEFAULT_IPV6_POLICY.to_string()
}

fn default_true() -> bool {
    true
}

fn default_dns_port() -> u16 {
    DEFAULT_GATEWAY_DNS_PORT
}

/// Transit policy mode persisted in `vpn_transit_policies`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnTransitModeDb {
    #[default]
    Auto,
    PinChain,
    DirectOnly,
}

/// Client/router route mode persisted in `vpn_user_profiles` and `vpn_gateway_configs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnRouteModeDb {
    #[default]
    Rule,
    Global,
    Direct,
}

/// Router gateway mode persisted in `vpn_gateway_configs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnGatewayModeDb {
    #[default]
    Off,
    Proxy,
    Tun,
    RouterMix,
}

/// Router LAN failure posture persisted in `vpn_gateway_configs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnLanFailPolicyDb {
    #[default]
    AvailabilityFirst,
    StrictVpn,
}

/// Router gateway reconciliation state reported by the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnGatewayApplyStateDb {
    #[default]
    Pending,
    Applied,
    Failed,
}

/// Dual-dimension per-account VPN RBAC grant + Xboard anti-abuse quotas
/// (`vpn_user_grants`, unique `(tenant_id, user_id)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnUserGrant {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub user_id: ObjectId,
    #[serde(default)]
    pub allowed_exit_node_ids: Vec<ObjectId>,
    #[serde(default)]
    pub allowed_entry_node_ids: Vec<ObjectId>,
    #[serde(default)]
    pub allow_direct_exit: bool,
    #[serde(default)]
    pub credential_rev: u64,
    /// Per-account speed cap in Mbps (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_limit_mbps: Option<u32>,
    /// Monthly traffic quota in bytes (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_quota_bytes: Option<u64>,
    /// Atomic `$inc` accumulated billed bytes in the active monthly billing period.
    #[serde(default)]
    pub traffic_used_bytes: u64,
    /// UTC day of month (`1..=28`, default `1`) when `traffic_used_bytes` auto-resets.
    #[serde(default = "default_traffic_reset_day")]
    pub traffic_reset_day: u8,
    /// UTC epoch ms start of the active billing period for `traffic_used_bytes`.
    #[serde(default)]
    pub traffic_period_start_ms: i64,
    /// Max simultaneous active client IPs/devices (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_limit: Option<u32>,
    /// Per-user concurrent TCP/UDP flow cap (`None` = default `Some(256)` for non-admin,
    /// unlimited for admin; `Some(0)` = explicitly unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_flows: Option<u32>,
    /// Account VPN subscription/access expiry in Unix epoch ms (`None` = permanent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    /// Admin one-click ban/suspend flag (default `false`).
    #[serde(default)]
    pub suspended: bool,
    pub updated_by: ObjectId,
    pub updated_at: DateTime<Utc>,
}

impl VpnUserGrant {
    pub const COLLECTION: &'static str = "vpn_user_grants";
}

/// Named explicit multi-hop transit chain persisted inside [`VpnTransitPolicy`].
///
/// `hop_node_ids` holds `1..=4` ordered intermediate Entry/Both nodes starting with
/// hop 0 (first entry) and excluding the final Exit node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnTransitChainSpecDb {
    pub name: String,
    #[serde(default)]
    pub hop_node_ids: Vec<ObjectId>,
    /// Optional normalized uppercase ISO-3166-1 alpha-2 region codes (e.g. `["CN"]`).
    /// Empty means the chain applies to all client regions.
    #[serde(default)]
    pub client_regions: Vec<String>,
    /// Lower priority value is preferred (e.g. `0` primary, `1` backup).
    #[serde(default)]
    pub priority: u32,
}

/// Admin transit policy (`vpn_transit_policies`, unique `(tenant_id, target_exit_node_id, target_user_id)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnTransitPolicy {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    /// `None` = tenant-wide or per-user default; `Some` = override for a specific Exit node.
    #[serde(default)]
    pub target_exit_node_id: Option<ObjectId>,
    /// `None` = tenant-wide or per-exit default; `Some` = override for a specific account.
    #[serde(default)]
    pub target_user_id: Option<ObjectId>,
    #[serde(default)]
    pub mode: VpnTransitModeDb,
    #[serde(default)]
    pub pinned_entry_node_ids: Vec<ObjectId>,
    #[serde(default)]
    pub protocol_order: Vec<String>,
    #[serde(default)]
    pub forbid_direct_udp: bool,
    /// Ordered named multi-hop transit chains (`1..=4` hops each).
    #[serde(default)]
    pub transit_chains: Vec<VpnTransitChainSpecDb>,
    /// Whether auto-routing fallback is authorized after explicit chains fail/exhaust.
    /// Defaults to `true` for legacy documents without explicit chains; API defaults to
    /// `false` whenever explicit `transit_chains` are configured.
    #[serde(default = "default_true")]
    pub fallback_to_auto: bool,
    #[serde(default)]
    pub revision: u64,
    pub updated_by: ObjectId,
    pub updated_at: DateTime<Utc>,
}

impl VpnTransitPolicy {
    pub const COLLECTION: &'static str = "vpn_transit_policies";
}

/// Per-account Smart Mesh VPN routing profile (`vpn_user_profiles`, unique `(tenant_id, user_id)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnUserProfile {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub user_id: ObjectId,
    #[serde(default)]
    pub route_mode: VpnRouteModeDb,
    #[serde(default = "default_template_preset")]
    pub template_preset: String,
    #[serde(default)]
    pub group_selections: BTreeMap<String, String>,
    #[serde(default)]
    pub custom_rules: Vec<String>,
    #[serde(default)]
    pub adblock_enabled: bool,
    #[serde(default = "default_true")]
    pub cn_bypass: bool,
    #[serde(default = "default_ipv6_policy")]
    pub ipv6_policy: String,
    #[serde(default)]
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
}

impl VpnUserProfile {
    pub const COLLECTION: &'static str = "vpn_user_profiles";

    pub fn default_for(tenant_id: ObjectId, user_id: ObjectId) -> Self {
        Self {
            id: None,
            tenant_id,
            user_id,
            route_mode: VpnRouteModeDb::Rule,
            template_preset: default_template_preset(),
            group_selections: BTreeMap::new(),
            custom_rules: Vec::new(),
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: default_ipv6_policy(),
            revision: 0,
            updated_at: meshharbor_id::now_ms_truncated(),
        }
    }
}

/// Active data-plane path status persisted inside [`VpnGatewayConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnActivePathRecord {
    pub group: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hop_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_name: Option<String>,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_class: Option<String>,
    #[serde(default)]
    pub active_flows: u32,
}

/// Snapshot of live VPN capabilities reported by a gateway agent.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VpnCapsRecord {
    #[serde(default)]
    pub protocol_version: u32,
    #[serde(default)]
    pub client: bool,
    #[serde(default)]
    pub entry: bool,
    #[serde(default)]
    pub exit: bool,
    #[serde(default)]
    pub gateway: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<String>,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_modes: Vec<String>,
    /// Supports negotiated multi-hop `MHVF1` `ChainTcp`/`ChainUdp` commands.
    #[serde(default)]
    pub chain_mhvf: bool,
}

/// Remote router gateway declarative desired state + agent-reported applied state
/// (`vpn_gateway_configs`, unique `(tenant_id, agent_id)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnGatewayConfig {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    #[serde(default)]
    pub desired_rev: u64,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub gateway_mode: VpnGatewayModeDb,
    #[serde(default)]
    pub route_mode: VpnRouteModeDb,
    #[serde(default = "default_template_preset")]
    pub template_preset: String,
    #[serde(default)]
    pub group_selections: BTreeMap<String, String>,
    #[serde(default)]
    pub custom_rules: Vec<String>,
    #[serde(default)]
    pub lan_fail_policy: VpnLanFailPolicyDb,
    #[serde(default = "default_true")]
    pub cn_bypass: bool,
    #[serde(default)]
    pub ipv6_redir: bool,
    #[serde(default)]
    pub adblock_enabled: bool,
    #[serde(default = "default_dns_port")]
    pub dns_port: u16,
    #[serde(default)]
    pub allow_lan_proxy: bool,
    /// Account whose VPN grants/credentials persistently authorize this router gateway.
    pub entitlement_user_id: ObjectId,
    /// Optional per-device Exit allowlist subset (`empty` = inherit full entitlement user
    /// grant; non-empty = strict intersection `account_allowed_exits ∩ allowed_exit_node_ids`).
    #[serde(default)]
    pub allowed_exit_node_ids: Vec<ObjectId>,
    #[serde(default)]
    pub applied_rev: u64,
    #[serde(default)]
    pub apply_state: VpnGatewayApplyStateDb,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub active_paths: Vec<VpnActivePathRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_caps: Option<VpnCapsRecord>,
    pub updated_by: ObjectId,
    pub updated_at: DateTime<Utc>,
}

impl VpnGatewayConfig {
    pub const COLLECTION: &'static str = "vpn_gateway_configs";
}

/// Server-hosted ClashMeta YAML routing template (`vpn_templates`, unique `(tenant_id, template_id)`).
///
/// Admins can upload/update a tenant's ClashMeta YAML template via
/// `PUT /api/tenant/{tid}/vpn/admin/templates/{id}`; clients download the parsed
/// compact JSON with ETag caching without rebuilding binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnTemplateDoc {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub template_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub raw_yaml: String,
    pub sha256: String,
    pub group_count: u32,
    pub rule_count: u32,
    pub updated_by: ObjectId,
    pub updated_at: DateTime<Utc>,
}

impl VpnTemplateDoc {
    pub const COLLECTION: &'static str = "vpn_templates";
}

/// Per-node carrier traffic usage accounting (`vpn_node_usage`, unique `(tenant_id, node_id)`).
///
/// Stored in a dedicated table completely separate from `overlay_nodes` so admin node
/// configuration saves NEVER race with or clobber live carrier usage counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnNodeCarrierUsageDoc {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub node_id: ObjectId,
    /// UTC epoch ms start of the active monthly carrier billing period.
    #[serde(default)]
    pub period_start_ms: i64,
    /// Cumulative client -> upstream (`U`) physical uplink bytes in the active period.
    #[serde(default)]
    pub used_tx_bytes: u64,
    /// Cumulative upstream -> client (`D`) physical downlink bytes in the active period.
    #[serde(default)]
    pub used_rx_bytes: u64,
    /// Effective billed bytes computed from `billing_mode` + signed `calibrated_offset_bytes`
    /// (clamped `>= 0`).
    #[serde(default)]
    pub used_bytes_billed: u64,
    /// Admin calibration offset applied once in the active period; resets to `0` on rollover.
    #[serde(default)]
    pub calibrated_offset_bytes: i64,
    pub updated_at: DateTime<Utc>,
}

impl VpnNodeCarrierUsageDoc {
    pub const COLLECTION: &'static str = "vpn_node_usage";
}

/// Validate built-in template preset (`"xboard"` | `"none"`), normalizing legacy aliases
/// (`"full"` | `"essential"` → `"xboard"`, `"minimal"` → `"none"`).
pub fn validate_template_preset(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "xboard" | "full" | "essential" => Ok(DEFAULT_TEMPLATE_PRESET.to_string()),
        "none" | "minimal" => Ok(NONE_TEMPLATE_PRESET.to_string()),
        _ => Err(format!(
            "unsupported template_preset {raw:?}; expected xboard or none"
        )),
    }
}

/// Validate a server-hosted template ID slug (`^[a-z0-9][a-z0-9_-]{0,63}$`), normalizing
/// legacy aliases (`"full"` | `"essential"` → `"xboard"`, `"minimal"` → `"none"`).
pub fn validate_template_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "xboard" | "full" | "essential" => return Ok(DEFAULT_TEMPLATE_PRESET.to_string()),
        "none" | "minimal" => return Ok(NONE_TEMPLATE_PRESET.to_string()),
        _ => {}
    }
    if trimmed.is_empty() || trimmed.len() > MAX_TEMPLATE_ID_LEN {
        return Err(format!(
            "template_id must be 1..={MAX_TEMPLATE_ID_LEN} characters"
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!(
            "invalid template_id {raw:?}; must start with an ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(format!(
            "invalid template_id {raw:?}; allowed characters are a-z, 0-9, '-', '_'"
        ));
    }
    Ok(trimmed)
}

/// Validate IPv6 routing policy (`"prefer_ipv4"` | `"dual_stack"` | `"disable"`),
/// accepting canonical engine aliases (`"allow_direct"` → `"prefer_ipv4"`,
/// `"proxy"` → `"dual_stack"`, `"block_on_v4_only"` → `"disable"`).
pub fn validate_ipv6_policy(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "prefer_ipv4" | "prefer-ipv4" | "allow_direct" | "allow-direct" => {
            Ok("prefer_ipv4".to_string())
        }
        "dual_stack" | "dual-stack" | "proxy" => Ok("dual_stack".to_string()),
        "disable" | "disabled" | "block_on_v4_only" | "block-on-v4-only" => {
            Ok("disable".to_string())
        }
        _ => Err(format!(
            "unsupported ipv6_policy {raw:?}; expected prefer_ipv4, dual_stack, or disable"
        )),
    }
}

/// Validate VPN protocol name for ingress endpoints or transit policy preference order.
/// Reconciled with `vpn_caps.transports` (`mhvf1`, `wireguard`, `vless_reality`, `hysteria2`, `ss2022`).
pub fn validate_vpn_protocol(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "mhvf1" | "wireguard" | "vless_reality" | "hysteria2" | "ss2022" => Ok(trimmed),
        "mhvf" => Ok("mhvf1".to_string()),
        "vless-reality" => Ok("vless_reality".to_string()),
        _ => Err(format!(
            "unsupported VPN protocol {raw:?}; expected mhvf1, wireguard, vless_reality, hysteria2, or ss2022"
        )),
    }
}

/// Validate custom rules list bounds and characters.
pub fn validate_custom_rules(rules: &[String]) -> Result<Vec<String>, String> {
    if rules.len() > MAX_CUSTOM_RULES {
        return Err(format!(
            "custom_rules exceeds maximum count of {MAX_CUSTOM_RULES}"
        ));
    }
    let mut out = Vec::with_capacity(rules.len());
    for r in rules {
        let trimmed = r.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_CUSTOM_RULE_LEN {
            return Err(format!(
                "custom rule exceeds maximum length of {MAX_CUSTOM_RULE_LEN} bytes"
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err("custom rule cannot contain control characters".to_string());
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

/// Validate group selections map bounds and characters.
pub fn validate_group_selections(
    selections: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    if selections.len() > MAX_GROUP_SELECTIONS {
        return Err(format!(
            "group_selections exceeds maximum count of {MAX_GROUP_SELECTIONS}"
        ));
    }
    let mut out = BTreeMap::new();
    for (k, v) in selections {
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
            return Err(format!("invalid group_selections key {k:?}"));
        }
        if val.is_empty() || val.len() > 128 || val.chars().any(char::is_control) {
            return Err(format!("invalid group_selections value for {key:?}"));
        }
        out.insert(key.to_string(), val.to_string());
    }
    Ok(out)
}

/// Normalize & validate a VPN region code (e.g. `"JP"`, `"US"`, `"SG"`, `"HK"`).
pub fn validate_vpn_region(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return Err("vpn_region must be 1..=16 characters".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(
            "vpn_region must contain only ASCII letters, digits, '-' or '_'".to_string(),
        );
    }
    Ok(trimmed)
}

/// Validate a per-node Xboard traffic billing multiplier (`0.0..=100.0`).
pub fn validate_traffic_multiplier(val: f64) -> Result<f64, String> {
    if !val.is_finite() || !(0.0..=MAX_TRAFFIC_MULTIPLIER).contains(&val) {
        return Err(format!(
            "vpn_traffic_multiplier must be a finite number in 0.0..={MAX_TRAFFIC_MULTIPLIER}"
        ));
    }
    Ok(val)
}

/// Validate monthly billing period reset day (`1..=28`).
pub fn validate_traffic_reset_day(day: u8) -> Result<u8, String> {
    if !(1..=28).contains(&day) {
        return Err("traffic_reset_day must be between 1 and 28".to_string());
    }
    Ok(day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_vpn_protocol_accepts_mhvf1_and_rejects_unknown() {
        assert_eq!(validate_vpn_protocol("mhvf1").as_deref(), Ok("mhvf1"));
        assert_eq!(validate_vpn_protocol("MHVF").as_deref(), Ok("mhvf1"));
        assert_eq!(
            validate_vpn_protocol("vless-reality").as_deref(),
            Ok("vless_reality")
        );
        assert_eq!(
            validate_vpn_protocol("vless_reality").as_deref(),
            Ok("vless_reality")
        );
        assert_eq!(
            validate_vpn_protocol("hysteria2").as_deref(),
            Ok("hysteria2")
        );
        assert_eq!(validate_vpn_protocol("ss2022").as_deref(), Ok("ss2022"));
        assert_eq!(
            validate_vpn_protocol("wireguard").as_deref(),
            Ok("wireguard")
        );
        assert!(validate_vpn_protocol("unknown_proto").is_err());
    }

    #[test]
    fn validate_template_preset_and_id_normalize_legacy_aliases() {
        assert_eq!(validate_template_preset("xboard").as_deref(), Ok("xboard"));
        assert_eq!(validate_template_preset("full").as_deref(), Ok("xboard"));
        assert_eq!(
            validate_template_preset("essential").as_deref(),
            Ok("xboard")
        );
        assert_eq!(validate_template_preset("none").as_deref(), Ok("none"));
        assert_eq!(validate_template_preset("minimal").as_deref(), Ok("none"));
        assert!(validate_template_preset("huge").is_err());

        assert_eq!(validate_template_id("corp-vpn_1").as_deref(), Ok("corp-vpn_1"));
        assert_eq!(validate_template_id("FULL").as_deref(), Ok("xboard"));
        assert_eq!(validate_template_id("minimal").as_deref(), Ok("none"));
        assert!(validate_template_id("../etc").is_err());
        assert!(validate_template_id("").is_err());

        assert_eq!(
            validate_ipv6_policy("prefer_ipv4").as_deref(),
            Ok("prefer_ipv4")
        );
        assert_eq!(
            validate_ipv6_policy("allow_direct").as_deref(),
            Ok("prefer_ipv4")
        );
        assert_eq!(
            validate_ipv6_policy("dual_stack").as_deref(),
            Ok("dual_stack")
        );
        assert_eq!(validate_ipv6_policy("proxy").as_deref(), Ok("dual_stack"));
        assert_eq!(validate_ipv6_policy("disable").as_deref(), Ok("disable"));
        assert_eq!(
            validate_ipv6_policy("block_on_v4_only").as_deref(),
            Ok("disable")
        );
        assert!(validate_ipv6_policy("ipv9").is_err());
    }
}
