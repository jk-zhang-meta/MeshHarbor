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

// ── Unified Ingress × Exit Matrix & Multi-Format Subscription constants ───────
pub const VPN_TRAFFIC_CLASS_INTERACTIVE: &str = "interactive";
pub const VPN_TRAFFIC_CLASS_BULK: &str = "bulk";
pub const VPN_TRAFFIC_CLASS_REALTIME_UDP: &str = "realtime_udp";
pub const DEFAULT_MULTIPLIER_PPM: u32 = 1_000_000;
pub const MAX_MULTIPLIER_PPM: u32 = 100_000_000;
/// Maximum verified exit-IP observation TTL: strictly 5 minutes (never extended by heartbeats).
pub const MAX_EXIT_OBSERVATION_TTL_SECS: i64 = 300;
/// Maximum number of user-imported Clash Verge custom subscription profiles.
pub const MAX_CUSTOM_SUBSCRIPTIONS: usize = 64;
/// Sentinel profile ID selecting the Admin-Assigned Auto-Synced Subscription.
pub const AUTO_SUBSCRIPTION_PROFILE_ID: &str = "auto";

fn default_multiplier_ppm() -> u32 {
    DEFAULT_MULTIPLIER_PPM
}

fn default_traffic_class() -> String {
    VPN_TRAFFIC_CLASS_INTERACTIVE.to_string()
}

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

// ── Unified Ingress × Exit Matrix, Permission Groups & Subscriptions ────────

/// Public ingress line entry (`vpn_lines`, unique `(tenant_id, name)`).
///
/// Represents one stable public ingress endpoint (NO intermediate hops!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnLine {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub ingress_node_id: ObjectId,
    pub name: String,
    pub public_host: String,
    /// Fixed-point default billing multiplier in parts-per-million (`1_000_000` = `1.0x`).
    #[serde(default = "default_multiplier_ppm")]
    pub default_multiplier_ppm: u32,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub updated_at: DateTime<Utc>,
}

impl VpnLine {
    pub const COLLECTION: &'static str = "vpn_lines";
}

/// Logical VPN exit endpoint (`vpn_exits`, unique `(tenant_id, node_id)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnExit {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub node_id: ObjectId,
    pub display_name: String,
    pub city: String,
    pub country: String,
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_exit_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_target_addr: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub updated_at: DateTime<Utc>,
}

impl VpnExit {
    pub const COLLECTION: &'static str = "vpn_exits";
}

/// Explicit `(line_id, exit_id)` matrix cell (`vpn_cells`, unique `(tenant_id, line_id, exit_id)`
/// and unique `(tenant_id, line_id, public_port)`).
///
/// Invariant: represents ONE explicit `(line_id, exit_id)` cell with ZERO intermediate hops.
/// Every third-party protocol endpoint binds unambiguously to one cell via `(line.public_host, public_port)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnCell {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub line_id: ObjectId,
    pub exit_id: ObjectId,
    /// Traffic class intent passed down to HarborFabric: `"interactive" | "bulk" | "realtime_udp"`.
    #[serde(default = "default_traffic_class")]
    pub traffic_class: String,
    /// Fixed-point billing multiplier in parts-per-million (`1_000_000` = `1.0x`).
    #[serde(default = "default_multiplier_ppm")]
    pub multiplier_ppm: u32,
    /// Monotonic rate revision stamped onto usage events to preserve historical rates.
    #[serde(default)]
    pub rate_rev: u64,
    /// Enabled client protocols on this cell (`"ss2022"`, `"vless-reality"`, `"vless-reality-vision"`).
    #[serde(default)]
    pub protocols: Vec<String>,
    /// Stable public TCP/UDP port on `line.public_host` exclusively owned by this cell.
    pub public_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss2022_server_psk_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_exit_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_target_addr: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub updated_at: DateTime<Utc>,
}

impl VpnCell {
    pub const COLLECTION: &'static str = "vpn_cells";
}

/// Explicit permission group granting an ordered set of matrix cells (`vpn_groups`,
/// unique `(tenant_id, name)`).
///
/// Invariant: grants EXPLICIT `ordered_cell_ids` — NEVER a Cartesian product of lines × exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPermissionGroup {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub ordered_cell_ids: Vec<ObjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_traffic_quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_speed_limit_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_device_limit: Option<u32>,
    #[serde(default = "default_traffic_reset_day")]
    pub default_reset_day: u8,
    pub updated_at: DateTime<Utc>,
}

impl VpnPermissionGroup {
    pub const COLLECTION: &'static str = "vpn_groups";
}

/// Per-user VPN subscription with stable non-rotating protocol credentials (`vpn_subscriptions`,
/// unique `(tenant_id, user_id)` and unique `token_digest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnSubscription {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub user_id: ObjectId,
    #[serde(default)]
    pub label: String,
    /// Lowercase SHA-256 hex digest of the opaque subscription token.
    pub token_digest: String,
    /// Authenticated ciphertext (`enc:v1:...`, encrypted with tenant secret) or masked preview
    /// so admins and the subscriber can display/copy the subscription URL without storing raw plaintext.
    pub token_ciphertext_or_preview: String,
    #[serde(default)]
    pub group_ids: Vec<ObjectId>,
    #[serde(default)]
    pub extra_cell_ids: Vec<ObjectId>,
    /// Stable non-rotating UUID for VLESS/Reality/Vision (independent of daily MeshHarbor tokens).
    pub protocol_uuid: String,
    /// Stable non-rotating 32-byte base64 user PSK for SS2022 (`2022-blake3-aes-256-gcm`).
    pub ss2022_user_psk_b64: String,
    /// Optional SHA-256 hex digest of a mirrored Xboard subscription token for zero-downtime URL continuity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_xboard_token_digest: Option<String>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl VpnSubscription {
    pub const COLLECTION: &'static str = "vpn_subscriptions";
}

/// Idempotent exit-attributed usage accounting event (`vpn_usage_events`,
/// unique `(exit_id, writer_epoch, seq)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnUsageEvent {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub exit_id: ObjectId,
    pub writer_epoch: u64,
    pub seq: u64,
    pub user_id: ObjectId,
    pub cell_id: ObjectId,
    pub period_ym: String,
    pub rate_rev: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub multiplier_ppm: u32,
    pub billed_bytes: u64,
    pub recorded_at: DateTime<Utc>,
}

impl VpnUsageEvent {
    pub const COLLECTION: &'static str = "vpn_usage_events";
}

/// Verified outbound exit-IP observation (`vpn_exit_observations`,
/// unique `(tenant_id, exit_id, address_family)`).
///
/// Invariant: `expires_at` is strictly `<= observed_at + 5 min` (`MAX_EXIT_OBSERVATION_TTL_SECS`)
/// and is NEVER extended by heartbeats. Expired or missing observations keep exits ungrouped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnExitObservation {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub exit_id: ObjectId,
    pub routing_rev: u64,
    /// `"ipv4"` | `"ipv6"`.
    pub address_family: String,
    pub observed_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observer_proof: Option<String>,
    pub observed_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl VpnExitObservation {
    pub const COLLECTION: &'static str = "vpn_exit_observations";

    /// Clamp an observation's expiry strictly to `<= observed_at + 5 min` (never negative or extended).
    pub fn clamped_expires_at(
        observed_at: DateTime<Utc>,
        requested_expires_at: Option<DateTime<Utc>>,
    ) -> DateTime<Utc> {
        let max_expiry = observed_at + chrono::Duration::seconds(MAX_EXIT_OBSERVATION_TTL_SECS);
        match requested_expires_at {
            Some(req) if req < observed_at => observed_at,
            Some(req) if req < max_expiry => req,
            _ => max_expiry,
        }
    }

    /// True strictly when `now` is within the verified non-extended 5-minute window.
    pub fn is_fresh_at(&self, now: DateTime<Utc>) -> bool {
        if self.observed_ip.trim().is_empty() {
            return false;
        }
        let max_expiry =
            self.observed_at + chrono::Duration::seconds(MAX_EXIT_OBSERVATION_TTL_SECS);
        let effective_expiry = self.expires_at.min(max_expiry);
        now <= effective_expiry
            && effective_expiry >= self.observed_at
            && now >= self.observed_at - chrono::Duration::seconds(30)
    }
}

/// One user-imported custom external subscription profile (Clash Verge parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnCustomSubscriptionProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub updated_at_ms: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Persisted per-user Clash Verge subscription profile list & active selection
/// (`vpn_user_subscription_prefs`, unique `(tenant_id, user_id)`).
///
/// Separated from `vpn_user_profiles` so custom subscription edits never race with
/// routing-rule saves. `active_subscription_id == None` or `Some("auto")` selects the
/// Admin-Assigned Auto-Synced Subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnUserSubscriptionPrefs {
    #[serde(rename = "_id", alias = "id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub user_id: ObjectId,
    #[serde(default)]
    pub custom_subscriptions: Vec<VpnCustomSubscriptionProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_subscription_id: Option<String>,
    #[serde(default)]
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
}

impl VpnUserSubscriptionPrefs {
    pub const COLLECTION: &'static str = "vpn_user_subscription_prefs";

    pub fn default_for(tenant_id: ObjectId, user_id: ObjectId) -> Self {
        Self {
            id: None,
            tenant_id,
            user_id,
            custom_subscriptions: Vec::new(),
            active_subscription_id: Some(AUTO_SUBSCRIPTION_PROFILE_ID.to_string()),
            revision: 0,
            updated_at: meshharbor_id::now_ms_truncated(),
        }
    }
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

/// Validate matrix cell traffic class (`"interactive" | "bulk" | "realtime_udp"`).
pub fn validate_vpn_traffic_class(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        VPN_TRAFFIC_CLASS_INTERACTIVE | VPN_TRAFFIC_CLASS_BULK | VPN_TRAFFIC_CLASS_REALTIME_UDP => {
            Ok(trimmed)
        }
        "realtime-udp" | "realtimeudp" => Ok(VPN_TRAFFIC_CLASS_REALTIME_UDP.to_string()),
        _ => Err(format!(
            "unsupported traffic_class {raw:?}; expected interactive, bulk, or realtime_udp"
        )),
    }
}

/// Validate matrix cell subscription protocol (`"ss2022" | "vless-reality" | "vless-reality-vision"`).
pub fn validate_matrix_protocol(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "ss2022" => Ok("ss2022".to_string()),
        "vless-reality" | "vless_reality" => Ok("vless-reality".to_string()),
        "vless-reality-vision" | "vless_reality_vision" | "vless-vision" => {
            Ok("vless-reality-vision".to_string())
        }
        _ => Err(format!(
            "unsupported matrix protocol {raw:?}; expected ss2022, vless-reality, or vless-reality-vision"
        )),
    }
}

/// Validate fixed-point parts-per-million billing multiplier (`0..=100_000_000`).
pub fn validate_multiplier_ppm(ppm: u32) -> Result<u32, String> {
    if ppm > MAX_MULTIPLIER_PPM {
        return Err(format!(
            "multiplier_ppm must be in 0..={MAX_MULTIPLIER_PPM} (0.0x..=100.0x)"
        ));
    }
    Ok(ppm)
}

/// Compute exact integer fixed-point billed bytes from directional bytes and `multiplier_ppm`
/// (`1_000_000` = `1.0x`), using round-half-up in `u128` with saturating `u64` output.
pub fn compute_billed_bytes_ppm(up_bytes: u64, down_bytes: u64, multiplier_ppm: u32) -> u64 {
    let raw = u128::from(up_bytes).saturating_add(u128::from(down_bytes));
    if raw == 0 || multiplier_ppm == 0 {
        return 0;
    }
    let ppm = u128::from(multiplier_ppm.min(MAX_MULTIPLIER_PPM));
    let billed = raw
        .saturating_mul(ppm)
        .saturating_add(500_000)
        / 1_000_000;
    u64::try_from(billed).unwrap_or(u64::MAX)
}

/// Validate observation address family (`"ipv4" | "ipv6"`).
pub fn validate_address_family(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "ipv4" | "v4" | "4" => Ok("ipv4".to_string()),
        "ipv6" | "v6" | "6" => Ok("ipv6".to_string()),
        _ => Err(format!(
            "unsupported address_family {raw:?}; expected ipv4 or ipv6"
        )),
    }
}

/// Validate a custom subscription URL (`http://` or `https://`, bounded length, no whitespace/control chars).
pub fn validate_custom_subscription_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("subscription url must be 1..=2048 characters".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("subscription url cannot contain whitespace or control characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err("subscription url must start with https:// or http://".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validate a user's Clash Verge custom subscription list and active subscription ID.
pub fn validate_custom_subscriptions(
    profiles: &[VpnCustomSubscriptionProfile],
    active_subscription_id: Option<&str>,
) -> Result<(Vec<VpnCustomSubscriptionProfile>, Option<String>), String> {
    if profiles.len() > MAX_CUSTOM_SUBSCRIPTIONS {
        return Err(format!(
            "custom_subscriptions exceeds maximum count of {MAX_CUSTOM_SUBSCRIPTIONS}"
        ));
    }
    let mut seen = std::collections::HashSet::with_capacity(profiles.len());
    let mut out = Vec::with_capacity(profiles.len());
    for p in profiles {
        let id = p.id.trim();
        if id.is_empty() || id.len() > 64 || id.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(format!("invalid custom subscription id {id:?}"));
        }
        if id.eq_ignore_ascii_case(AUTO_SUBSCRIPTION_PROFILE_ID) {
            return Err(format!(
                "custom subscription id {AUTO_SUBSCRIPTION_PROFILE_ID:?} is reserved for the admin-assigned auto-synced subscription"
            ));
        }
        if !seen.insert(id.to_string()) {
            return Err(format!("duplicate custom subscription id {id:?}"));
        }
        let name = p.name.trim();
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(format!("invalid custom subscription name for {id:?}"));
        }
        let url = validate_custom_subscription_url(&p.url)?;
        out.push(VpnCustomSubscriptionProfile {
            id: id.to_string(),
            name: name.to_string(),
            url,
            updated_at_ms: p.updated_at_ms.max(0),
            enabled: p.enabled,
        });
    }
    let normalized_active = match active_subscription_id.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.eq_ignore_ascii_case(AUTO_SUBSCRIPTION_PROFILE_ID) => {
            Some(AUTO_SUBSCRIPTION_PROFILE_ID.to_string())
        }
        Some(other) => {
            let matched = out.iter().find(|p| p.id == other);
            match matched {
                Some(p) if p.enabled => Some(other.to_string()),
                Some(_) => {
                    return Err(format!(
                        "active_subscription_id {other:?} references a disabled custom subscription"
                    ));
                }
                None => {
                    return Err(format!(
                        "active_subscription_id {other:?} does not match 'auto' or any configured custom subscription"
                    ));
                }
            }
        }
    };
    Ok((out, normalized_active))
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

    #[test]
    fn matrix_validators_and_fixed_point_billing_are_exact() {
        assert_eq!(
            validate_vpn_traffic_class("INTERACTIVE").as_deref(),
            Ok("interactive")
        );
        assert_eq!(validate_vpn_traffic_class("bulk").as_deref(), Ok("bulk"));
        assert_eq!(
            validate_vpn_traffic_class("realtime-udp").as_deref(),
            Ok("realtime_udp")
        );
        assert!(validate_vpn_traffic_class("p2p").is_err());

        assert_eq!(validate_matrix_protocol("ss2022").as_deref(), Ok("ss2022"));
        assert_eq!(
            validate_matrix_protocol("vless_reality").as_deref(),
            Ok("vless-reality")
        );
        assert_eq!(
            validate_matrix_protocol("vless-reality-vision").as_deref(),
            Ok("vless-reality-vision")
        );
        assert!(validate_matrix_protocol("vmess").is_err());

        assert_eq!(validate_multiplier_ppm(1_000_000), Ok(1_000_000));
        assert!(validate_multiplier_ppm(MAX_MULTIPLIER_PPM + 1).is_err());

        // 1.0x exact
        assert_eq!(compute_billed_bytes_ppm(100, 250, 1_000_000), 350);
        // 1.5x exact (1000 * 1.5 = 1500)
        assert_eq!(compute_billed_bytes_ppm(400, 600, 1_500_000), 1500);
        // 0.0x free line
        assert_eq!(compute_billed_bytes_ppm(999_999, 888_888, 0), 0);
        // 3.0x IPLC line
        assert_eq!(compute_billed_bytes_ppm(1024, 2048, 3_000_000), 9216);
    }

    #[test]
    fn exit_observation_enforces_strict_five_minute_ttl() {
        let base = Utc::now();
        let requested_too_long = base + chrono::Duration::hours(2);
        let clamped = VpnExitObservation::clamped_expires_at(base, Some(requested_too_long));
        assert_eq!(
            clamped,
            base + chrono::Duration::seconds(MAX_EXIT_OBSERVATION_TTL_SECS)
        );

        let obs = VpnExitObservation {
            id: None,
            tenant_id: ObjectId::new(),
            exit_id: ObjectId::new(),
            routing_rev: 1,
            address_family: "ipv4".to_string(),
            observed_ip: "203.0.113.10".to_string(),
            observer_proof: Some("sig".to_string()),
            observed_at: base,
            // Even if tampered with a longer expires_at, is_fresh_at caps strictly at +5 min!
            expires_at: base + chrono::Duration::hours(1),
        };
        assert!(obs.is_fresh_at(base + chrono::Duration::seconds(299)));
        assert!(obs.is_fresh_at(base + chrono::Duration::seconds(300)));
        assert!(!obs.is_fresh_at(base + chrono::Duration::seconds(301)));
    }

    #[test]
    fn validate_custom_subscriptions_guards_auto_and_urls() {
        let valid = vec![VpnCustomSubscriptionProfile {
            id: "work-1".to_string(),
            name: "Work Provider".to_string(),
            url: "https://example.com/sub/abc".to_string(),
            updated_at_ms: 1_700_000_000_000,
            enabled: true,
        }];
        let (list, active) = validate_custom_subscriptions(&valid, Some("work-1")).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(active.as_deref(), Some("work-1"));

        let (_, active_auto) = validate_custom_subscriptions(&valid, Some("auto")).unwrap();
        assert_eq!(active_auto.as_deref(), Some("auto"));

        let reserved = vec![VpnCustomSubscriptionProfile {
            id: "auto".to_string(),
            name: "Bad".to_string(),
            url: "https://example.com/sub".to_string(),
            updated_at_ms: 0,
            enabled: true,
        }];
        assert!(validate_custom_subscriptions(&reserved, None).is_err());

        let bad_url = vec![VpnCustomSubscriptionProfile {
            id: "p1".to_string(),
            name: "Bad URL".to_string(),
            url: "file:///etc/passwd".to_string(),
            updated_at_ms: 0,
            enabled: true,
        }];
        assert!(validate_custom_subscriptions(&bad_url, None).is_err());
    }
}
