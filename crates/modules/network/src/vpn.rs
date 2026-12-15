// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Unified Smart Mesh VPN server control plane:
//! - Dual-dimension per-account RBAC (`allowed_exit_node_ids`, `allowed_entry_node_ids`, `allow_direct_exit`)
//! - Automatic VPN Admin rule (`tenant.owner_id == uid || ADMINISTRATOR || MANAGE_AGENTS`)
//! - Temporary / invited device unconditional denial
//! - Transit policy entry-intersection anti-escalation
//! - Rev-fenced per-account HMAC-SHA256 credential minting & `VpnNodeAuthTable` fan-out
//! - Declarative remote router gateway reconciliation & cross-pod Redis `vpn_sync`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use bson::{doc, oid::ObjectId};
use dashmap::DashMap;
use meshharbor_core::ApiError;
use meshharbor_db::models::role::permissions;
use meshharbor_db::models::tenant::Tenant;
use meshharbor_db::models::vpn::{
    DEFAULT_TRAFFIC_RESET_DAY, MAX_TRANSIT_CHAIN_HOPS, VpnActivePathRecord, VpnCapsRecord,
    VpnGatewayApplyStateDb, VpnGatewayConfig, VpnGatewayModeDb, VpnLanFailPolicyDb, VpnRouteModeDb,
    VpnTransitChainSpecDb, VpnTransitModeDb, VpnTransitPolicy, VpnUserGrant, VpnUserProfile,
};
use meshharbor_remote_control::models::{
    Agent, AgentStatus, DeviceZoneResolution, NetworkZone, NodeRef, OverlayNode,
    VpnAccountUsageSummary, VpnActivePathInfo, VpnCaps, VpnCompiledTransitRoute,
    VpnGatewayApplyState, VpnGatewayConfigPayload, VpnGatewayMode, VpnIngressEndpointSpec,
    VpnLanFailPolicy, VpnManageableGatewaySummary, VpnNodeAuthEntry, VpnNodeAuthTablePayload,
    VpnNodeRole, VpnRegionGroup, VpnRouteMode, VpnTopologyNode, VpnTopologyPayload,
    VpnTransitChainWire, VpnTransitMode, VpnTransitPolicyWire, VpnUserProfileWire,
    VpnUserUsageDelta, ZoneSource, compute_vpn_transit_route_id, physical_egress_is_fresh,
};
use meshharbor_remote_control::signaling::ServerMsg;
use meshharbor_services::dao::vpn::{
    VPN_TOKEN_TTL_MS, compute_billed_bytes, derive_hy2_auth_token, derive_vless_uuid_hex,
    effective_max_concurrent_flows, effective_traffic_used_bytes, epoch_day_from_ms,
    mint_vpn_token, mint_vpn_token_bytes, next_billing_reset_ms, node_remaining_quota_bytes,
    vpn_token_bytes_sha256_hex,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::NetworkState;

/// Sliding window for cross-node active client IP tracking (120 seconds).
pub const ACTIVE_DEVICE_WINDOW_MS: i64 = 120_000;
const MAX_TRACKED_IPS_PER_USER: usize = 1024;

/// Cross-node active client IP sliding-window tracker keyed by `(tenant_id, user_id)`
/// -> `{ ip_str -> last_seen_ms }`.
pub struct ActiveDeviceTracker {
    entries: DashMap<(ObjectId, ObjectId), HashMap<String, i64>>,
}

impl Default for ActiveDeviceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ActiveDeviceTracker {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn record_ips(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        ips: &[String],
        now_ms: i64,
    ) {
        if ips.is_empty() {
            return;
        }
        let cutoff = now_ms.saturating_sub(ACTIVE_DEVICE_WINDOW_MS);
        let mut entry = self.entries.entry((tenant_id, user_id)).or_default();
        entry.retain(|_, ts| *ts >= cutoff);
        for raw in ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                continue;
            }
            if entry.len() < MAX_TRACKED_IPS_PER_USER || entry.contains_key(trimmed) {
                entry.insert(trimmed.to_string(), now_ms);
            }
        }
    }

    pub fn active_count(&self, tenant_id: ObjectId, user_id: ObjectId, now_ms: i64) -> u32 {
        let cutoff = now_ms.saturating_sub(ACTIVE_DEVICE_WINDOW_MS);
        let key = (tenant_id, user_id);
        let (count, should_remove) = match self.entries.get_mut(&key) {
            Some(mut map) => {
                map.retain(|_, ts| *ts >= cutoff);
                (map.len() as u32, map.is_empty())
            }
            None => return 0,
        };
        if should_remove {
            self.entries.remove_if(&key, |_, m| m.is_empty());
        }
        count
    }
}

static ACTIVE_DEVICES: LazyLock<ActiveDeviceTracker> = LazyLock::new(ActiveDeviceTracker::new);

/// Live cross-node active distinct device count for `(tenant_id, user_id)` within
/// the 120 s sliding window.
pub fn active_device_count_for_user(
    tenant_id: ObjectId,
    user_id: ObjectId,
    now_ms: i64,
) -> u32 {
    ACTIVE_DEVICES.active_count(tenant_id, user_id, now_ms)
}

/// Grace window (120 s) during which a node recently demoted from `Exit`/`Both` to
/// `Entry`/`None` can still settle its final buffered Exit usage flush against its
/// originating Exit billing multiplier instead of discarding those bytes.
pub const EXIT_DEMOTION_GRACE_MS: i64 = 120_000;

#[derive(Debug, Clone, Copy)]
struct ExitDemotionGraceEntry {
    prev_multiplier: f64,
    grace_until_ms: i64,
}

/// In-memory grace tracker for recently demoted Exit nodes (`node_id -> (prev_multiplier, grace_until_ms)`).
pub struct ExitDemotionGraceTracker {
    entries: DashMap<ObjectId, ExitDemotionGraceEntry>,
}

impl Default for ExitDemotionGraceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ExitDemotionGraceTracker {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn record_demotion(&self, node_id: ObjectId, prev_multiplier: f64, now_ms: i64) {
        let mult = if prev_multiplier.is_finite() {
            prev_multiplier.clamp(0.0, 100.0)
        } else {
            1.0
        };
        self.entries.retain(|_, v| v.grace_until_ms >= now_ms);
        self.entries.insert(
            node_id,
            ExitDemotionGraceEntry {
                prev_multiplier: mult,
                grace_until_ms: now_ms.saturating_add(EXIT_DEMOTION_GRACE_MS),
            },
        );
    }

    pub fn clear_node(&self, node_id: ObjectId) {
        self.entries.remove(&node_id);
    }

    pub fn lookup_grace_multiplier(&self, node_id: ObjectId, now_ms: i64) -> Option<f64> {
        let entry = match self.entries.get(&node_id) {
            Some(e) => *e,
            None => return None,
        };
        if now_ms <= entry.grace_until_ms {
            Some(entry.prev_multiplier)
        } else {
            self.entries
                .remove_if(&node_id, |_, v| now_ms > v.grace_until_ms);
            None
        }
    }
}

static EXIT_DEMOTION_GRACE: LazyLock<ExitDemotionGraceTracker> =
    LazyLock::new(ExitDemotionGraceTracker::new);

/// Record that `node_id` was demoted from `Exit`/`Both` so its final pending Exit usage
/// flush settles cleanly against `prev_multiplier` during [`EXIT_DEMOTION_GRACE_MS`].
pub fn record_exit_demotion_grace(node_id: ObjectId, prev_multiplier: f64, now_ms: i64) {
    EXIT_DEMOTION_GRACE.record_demotion(node_id, prev_multiplier, now_ms);
}

/// Clear any pending Exit-demotion grace entry when `node_id` is promoted back to `Exit`/`Both`.
pub fn clear_exit_demotion_grace(node_id: ObjectId) {
    EXIT_DEMOTION_GRACE.clear_node(node_id);
}

/// Pure billing multiplier resolver for an incoming `VpnUsageReport`:
/// - Active `Exit`/`Both` nodes bill at their current sanitized multiplier.
/// - Recently demoted `Entry`/`None` nodes within the 120 s grace window settle their
///   final buffered Exit bytes against their originating pre-demotion multiplier
///   (safe because non-final Entry flows set `permit.set_billable(false)` and report 0 bytes).
/// - Regular `Entry`/`None` nodes return `None` (no traffic byte billing).
pub fn resolve_usage_billing_for_node(
    node_id: ObjectId,
    current_role: VpnNodeRole,
    current_multiplier: f64,
    grace: &ExitDemotionGraceTracker,
    now_ms: i64,
) -> Option<f64> {
    if should_bill_usage_for_node_role(current_role) {
        let mult = if current_multiplier.is_finite() {
            current_multiplier.clamp(0.0, 100.0)
        } else {
            1.0
        };
        return Some(mult);
    }
    grace.lookup_grace_multiplier(node_id, now_ms)
}

/// Returns `true` iff `node` is backed by an Agent advertising both
/// `vpn_caps.chain_mhvf == true` AND `vpn_caps.entry == true` (required to
/// forward intermediate multi-hop `ChainTcp`/`ChainUdp` stages; router/client-only
/// builds lacking `vpn-ingress` advertise `entry == false` and are rejected).
pub fn node_supports_chain_intermediate(
    node: &OverlayNode,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
) -> bool {
    match node.node_ref {
        NodeRef::Agent { agent_id } => caps_by_agent
            .get(&agent_id)
            .is_some_and(|c| c.chain_mhvf && c.entry),
        NodeRef::TunnelClient { .. } => false,
    }
}

/// Returns `true` iff `node` is backed by an Agent advertising both
/// `vpn_caps.chain_mhvf == true` AND `vpn_caps.exit == true` (required to
/// terminate final multi-hop `ChainTcp`/`ChainUdp` egress; router/client-only
/// builds lacking `vpn-ingress` advertise `exit == false` and are rejected).
pub fn node_supports_chain_exit(
    node: &OverlayNode,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
) -> bool {
    match node.node_ref {
        NodeRef::Agent { agent_id } => caps_by_agent
            .get(&agent_id)
            .is_some_and(|c| c.chain_mhvf && c.exit),
        NodeRef::TunnelClient { .. } => false,
    }
}

/// Build a revisioned empty [`VpnNodeAuthTablePayload`] with `role = VpnNodeRole::None`
/// for a node demoted from `Entry`/`Exit`/`Both` to `None`, triggering immediate
/// `stop_all()` + final buffered Exit usage flush on the agent.
pub fn build_demoted_empty_node_auth_table(
    tenant_id: ObjectId,
    node_id: ObjectId,
    revision: u64,
    now_ms: u64,
) -> VpnNodeAuthTablePayload {
    VpnNodeAuthTablePayload {
        tenant_id: tenant_id.to_hex(),
        node_id: node_id.to_hex(),
        role: VpnNodeRole::None,
        revision,
        generated_at_ms: now_ms,
        entries: Vec::new(),
        node_secret_config: None,
        transit_routes: Vec::new(),
    }
}

/// Build the read-only [`VpnAccountUsageSummary`] exposed in `VpnTopologyPayload.usage`.
pub fn build_usage_summary(
    is_admin: bool,
    grant: Option<&VpnUserGrant>,
    active_devices: u32,
    now_ms: i64,
) -> VpnAccountUsageSummary {
    let reset_day = grant
        .map(|g| g.traffic_reset_day.clamp(1, 28))
        .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
    let used = grant
        .map(|g| effective_traffic_used_bytes(g, now_ms))
        .unwrap_or(0);
    let quota = grant.and_then(|g| g.traffic_quota_bytes);
    let quota_exceeded = quota.is_some_and(|q| used >= q);
    VpnAccountUsageSummary {
        speed_limit_mbps: grant.and_then(|g| g.speed_limit_mbps),
        traffic_quota_bytes: quota,
        traffic_used_bytes: used,
        traffic_reset_day: reset_day,
        next_reset_at_ms: next_billing_reset_ms(now_ms, reset_day),
        device_limit: grant.and_then(|g| g.device_limit),
        active_devices,
        max_concurrent_flows: effective_max_concurrent_flows(is_admin, grant),
        expires_at_ms: grant.and_then(|g| g.expires_at_ms),
        suspended: grant.is_some_and(|g| g.suspended),
        quota_exceeded,
    }
}

// ── Wire ↔ DB Enum / Record Conversions ─────────────────────────────────────

pub fn transit_mode_to_wire(m: VpnTransitModeDb) -> VpnTransitMode {
    match m {
        VpnTransitModeDb::Auto => VpnTransitMode::Auto,
        VpnTransitModeDb::PinChain => VpnTransitMode::PinChain,
        VpnTransitModeDb::DirectOnly => VpnTransitMode::DirectOnly,
    }
}

pub fn transit_mode_to_db(m: VpnTransitMode) -> VpnTransitModeDb {
    match m {
        VpnTransitMode::Auto => VpnTransitModeDb::Auto,
        VpnTransitMode::PinChain => VpnTransitModeDb::PinChain,
        VpnTransitMode::DirectOnly => VpnTransitModeDb::DirectOnly,
    }
}

pub fn route_mode_to_wire(m: VpnRouteModeDb) -> VpnRouteMode {
    match m {
        VpnRouteModeDb::Rule => VpnRouteMode::Rule,
        VpnRouteModeDb::Global => VpnRouteMode::Global,
        VpnRouteModeDb::Direct => VpnRouteMode::Direct,
    }
}

pub fn route_mode_to_db(m: VpnRouteMode) -> VpnRouteModeDb {
    match m {
        VpnRouteMode::Rule => VpnRouteModeDb::Rule,
        VpnRouteMode::Global => VpnRouteModeDb::Global,
        VpnRouteMode::Direct => VpnRouteModeDb::Direct,
    }
}

pub fn gateway_mode_to_wire(m: VpnGatewayModeDb) -> VpnGatewayMode {
    match m {
        VpnGatewayModeDb::Off => VpnGatewayMode::Off,
        VpnGatewayModeDb::Proxy => VpnGatewayMode::Proxy,
        VpnGatewayModeDb::Tun => VpnGatewayMode::Tun,
        VpnGatewayModeDb::RouterMix => VpnGatewayMode::RouterMix,
    }
}

pub fn gateway_mode_to_db(m: VpnGatewayMode) -> VpnGatewayModeDb {
    match m {
        VpnGatewayMode::Off => VpnGatewayModeDb::Off,
        VpnGatewayMode::Proxy => VpnGatewayModeDb::Proxy,
        VpnGatewayMode::Tun => VpnGatewayModeDb::Tun,
        VpnGatewayMode::RouterMix => VpnGatewayModeDb::RouterMix,
    }
}

pub fn lan_fail_policy_to_wire(p: VpnLanFailPolicyDb) -> VpnLanFailPolicy {
    match p {
        VpnLanFailPolicyDb::AvailabilityFirst => VpnLanFailPolicy::AvailabilityFirst,
        VpnLanFailPolicyDb::StrictVpn => VpnLanFailPolicy::StrictVpn,
    }
}

pub fn lan_fail_policy_to_db(p: VpnLanFailPolicy) -> VpnLanFailPolicyDb {
    match p {
        VpnLanFailPolicy::AvailabilityFirst => VpnLanFailPolicyDb::AvailabilityFirst,
        VpnLanFailPolicy::StrictVpn => VpnLanFailPolicyDb::StrictVpn,
    }
}

pub fn apply_state_to_wire(s: VpnGatewayApplyStateDb) -> VpnGatewayApplyState {
    match s {
        VpnGatewayApplyStateDb::Pending => VpnGatewayApplyState::Pending,
        VpnGatewayApplyStateDb::Applied => VpnGatewayApplyState::Applied,
        VpnGatewayApplyStateDb::Failed => VpnGatewayApplyState::Failed,
    }
}

pub fn apply_state_to_db(s: VpnGatewayApplyState) -> VpnGatewayApplyStateDb {
    match s {
        VpnGatewayApplyState::Pending => VpnGatewayApplyStateDb::Pending,
        VpnGatewayApplyState::Applied => VpnGatewayApplyStateDb::Applied,
        VpnGatewayApplyState::Failed => VpnGatewayApplyStateDb::Failed,
    }
}

pub fn active_path_to_db(p: VpnActivePathInfo) -> VpnActivePathRecord {
    VpnActivePathRecord {
        group: p.group,
        target: p.target,
        exit_node_id: p.exit_node_id,
        entry_node_id: p.entry_node_id,
        entry_name: p.entry_name,
        hop_names: p.hop_names,
        chain_name: p.chain_name,
        transport: p.transport,
        rtt_ms: p.rtt_ms,
        healthy: p.healthy,
    }
}

pub fn active_path_to_wire(p: VpnActivePathRecord) -> VpnActivePathInfo {
    VpnActivePathInfo {
        group: p.group,
        target: p.target,
        exit_node_id: p.exit_node_id,
        entry_node_id: p.entry_node_id,
        entry_name: p.entry_name,
        hop_names: p.hop_names,
        chain_name: p.chain_name,
        transport: p.transport,
        rtt_ms: p.rtt_ms,
        healthy: p.healthy,
    }
}

pub fn vpn_caps_to_db(c: VpnCaps) -> VpnCapsRecord {
    VpnCapsRecord {
        protocol_version: c.protocol_version,
        client: c.client,
        entry: c.entry,
        exit: c.exit,
        gateway: c.gateway,
        transports: c.transports,
        udp: c.udp,
        ipv6: c.ipv6,
        firewall_backend: c.firewall_backend,
        gateway_modes: c.gateway_modes,
        chain_mhvf: c.chain_mhvf,
    }
}

pub fn vpn_caps_to_wire(c: VpnCapsRecord) -> VpnCaps {
    VpnCaps {
        protocol_version: c.protocol_version,
        client: c.client,
        entry: c.entry,
        exit: c.exit,
        gateway: c.gateway,
        transports: c.transports,
        udp: c.udp,
        ipv6: c.ipv6,
        firewall_backend: c.firewall_backend,
        gateway_modes: c.gateway_modes,
        chain_mhvf: c.chain_mhvf,
    }
}

/// Convert a DB transit chain spec to its wire shape.
pub fn transit_chain_to_wire(c: &VpnTransitChainSpecDb) -> VpnTransitChainWire {
    VpnTransitChainWire {
        name: c.name.clone(),
        hop_node_ids: c.hop_node_ids.iter().map(|id| id.to_hex()).collect(),
        client_regions: c.client_regions.clone(),
        priority: c.priority,
    }
}

/// Single-boundary billing rule for multi-hop VPN usage accounting.
///
/// Authoritative byte billing happens ONCE at the Exit egress boundary (`Exit` / `Both`),
/// never summing forwarded bytes across intermediate `Entry` transit hops. (On `Both` nodes,
/// data-plane `ActiveFlowPermit` also marks intermediate forwarding flows non-billable so
/// only final Exit egress reports billable bytes.)
pub fn should_bill_usage_for_node_role(role: VpnNodeRole) -> bool {
    role.is_exit()
}

pub fn profile_to_wire(p: &VpnUserProfile) -> VpnUserProfileWire {
    let norm_preset = meshharbor_db::models::vpn::validate_template_id(&p.template_preset)
        .unwrap_or_else(|_| meshharbor_db::models::vpn::DEFAULT_TEMPLATE_PRESET.to_string());
    VpnUserProfileWire {
        route_mode: route_mode_to_wire(p.route_mode),
        template_preset: norm_preset,
        group_selections: p.group_selections.clone(),
        custom_rules: p.custom_rules.clone(),
        adblock_enabled: p.adblock_enabled,
        cn_bypass: p.cn_bypass,
        ipv6_policy: p.ipv6_policy.clone(),
        revision: p.revision,
    }
}

// ── Pure RBAC, Topology, Auth Table & Gateway Convergence Logic ─────────────

/// Any member who is the tenant owner OR holds `ADMINISTRATOR` OR holds
/// `MANAGE_AGENTS` is automatically a VPN Admin with effective access to ALL
/// tenant Exit & Entry nodes and `allow_direct_exit: true` (without ever
/// modifying any device's `personal_access_owner_id`).
pub fn is_vpn_admin(tenant_owner_id: ObjectId, user_id: ObjectId, member_perms: u64) -> bool {
    tenant_owner_id == user_id
        || permissions::has(member_perms, permissions::ADMINISTRATOR)
        || permissions::has(member_perms, permissions::MANAGE_AGENTS)
}

/// Separate strict permission check for managing a remote router gateway.
///
/// - Temporary/invited devices can NEVER be managed as router gateways.
/// - VPN Admins (`owner_id`, `ADMINISTRATOR`, `MANAGE_AGENTS`) can manage any
///   non-temporary gateway in the tenant.
/// - Non-admin accounts CANNOT manage shared/org routers; they may ONLY manage
///   a personal-only device (`personal_access_owner_id == Some(caller)`) that
///   they own (`agent_owner_user_id == caller`).
pub fn can_manage_vpn_gateway(
    tenant_owner_id: ObjectId,
    caller_user_id: ObjectId,
    member_perms: u64,
    agent_owner_user_id: ObjectId,
    personal_access_owner_id: Option<ObjectId>,
    is_temporary: bool,
) -> bool {
    if is_temporary {
        return false;
    }
    if is_vpn_admin(tenant_owner_id, caller_user_id, member_perms) {
        return true;
    }
    personal_access_owner_id.is_some_and(|owner| {
        owner != ObjectId::from_bytes([0; 12])
            && owner == caller_user_id
            && agent_owner_user_id == caller_user_id
    })
}

/// Whether an overlay node is considered temporary/invited and must be excluded
/// from all VPN topology and auth tables.
pub fn is_node_temporary(node: &OverlayNode, temporary_agent_ids: &HashSet<ObjectId>) -> bool {
    if node.temporary.is_some() {
        return true;
    }
    match node.node_ref {
        NodeRef::Agent { agent_id } => temporary_agent_ids.contains(&agent_id),
        NodeRef::TunnelClient { .. } => false,
    }
}

/// Resolved dual-dimension VPN entitlements for one account/caller.
#[derive(Debug, Clone)]
pub struct EffectiveVpnEntitlements {
    pub is_admin: bool,
    pub allow_direct_exit: bool,
    pub credential_rev: u64,
    pub allowed_exit_ids: HashSet<ObjectId>,
    pub allowed_entry_ids: HashSet<ObjectId>,
}

/// Compute effective VPN entitlements for one account/device against the live
/// non-temporary tenant nodes.
pub fn resolve_effective_entitlements(
    is_admin: bool,
    caller_is_temporary: bool,
    grant: Option<&VpnUserGrant>,
    live_nodes: &[OverlayNode],
    temporary_agent_ids: &HashSet<ObjectId>,
) -> EffectiveVpnEntitlements {
    if caller_is_temporary {
        return EffectiveVpnEntitlements {
            is_admin: false,
            allow_direct_exit: false,
            credential_rev: 0,
            allowed_exit_ids: HashSet::new(),
            allowed_entry_ids: HashSet::new(),
        };
    }

    let credential_rev = grant.map(|g| g.credential_rev).unwrap_or(0);
    let active_exits: HashSet<ObjectId> = live_nodes
        .iter()
        .filter(|n| {
            n.deleted_at.is_none()
                && !is_node_temporary(n, temporary_agent_ids)
                && n.vpn_role.is_exit()
        })
        .filter_map(|n| n.id)
        .collect();
    let active_entries: HashSet<ObjectId> = live_nodes
        .iter()
        .filter(|n| {
            n.deleted_at.is_none()
                && !is_node_temporary(n, temporary_agent_ids)
                && n.vpn_role.is_entry()
        })
        .filter_map(|n| n.id)
        .collect();

    if is_admin {
        return EffectiveVpnEntitlements {
            is_admin: true,
            allow_direct_exit: true,
            credential_rev,
            allowed_exit_ids: active_exits,
            allowed_entry_ids: active_entries,
        };
    }

    let Some(g) = grant else {
        return EffectiveVpnEntitlements {
            is_admin: false,
            allow_direct_exit: false,
            credential_rev: 0,
            allowed_exit_ids: HashSet::new(),
            allowed_entry_ids: HashSet::new(),
        };
    };

    let allowed_exit_ids = g
        .allowed_exit_node_ids
        .iter()
        .copied()
        .filter(|id| active_exits.contains(id))
        .collect();
    let allowed_entry_ids = g
        .allowed_entry_node_ids
        .iter()
        .copied()
        .filter(|id| active_entries.contains(id))
        .collect();

    EffectiveVpnEntitlements {
        is_admin: false,
        allow_direct_exit: g.allow_direct_exit,
        credential_rev: g.credential_rev,
        allowed_exit_ids,
        allowed_entry_ids,
    }
}

/// Deterministically derive the 32-byte Shadowsocks-2022 user PSK (`uPSK`, 64-char
/// lowercase hex) from a 32-byte VPN token, byte-for-byte identical to
/// `meshharbor_vpn_core::flow_proto::derive_ss2022_user_psk`.
pub fn derive_ss2022_user_psk_hex(token_bytes: &[u8; 32]) -> String {
    let key = blake3::derive_key("meshharbor vpn ss2022 upsk", token_bytes);
    hex::encode(key)
}

fn node_to_topology_wire(
    node: &OverlayNode,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
) -> Option<VpnTopologyNode> {
    let node_id = node.id?;
    let agent_id = match node.node_ref {
        NodeRef::Agent { agent_id } => Some(agent_id),
        NodeRef::TunnelClient { .. } => None,
    };
    let live_caps = agent_id.and_then(|aid| caps_by_agent.get(&aid));
    // Notice `reality_private_key` and `ss2022_server_psk` are NEVER touched or copied here.
    // Hysteria2 Salamander `obfs_password` is a shared transport obfuscation parameter
    // required by authorized clients when `obfs` is enabled on a Hysteria2 endpoint.
    let hy2_obfs_pw = node
        .vpn_node_secret_config
        .as_ref()
        .and_then(|s| s.hysteria2_obfs_password.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let endpoints: Vec<VpnIngressEndpointSpec> = node
        .vpn_endpoints
        .iter()
        .cloned()
        .map(|mut ep| {
            if ep.protocol.eq_ignore_ascii_case("hysteria2")
                && ep.obfs.is_some()
                && ep.obfs_password.is_none()
            {
                ep.obfs_password = hy2_obfs_pw.map(str::to_string);
            }
            ep
        })
        .collect();
    Some(VpnTopologyNode {
        node_id: node_id.to_hex(),
        agent_id: agent_id.map(|id| id.to_hex()),
        name: node.name.clone(),
        overlay_ip: node.overlay_ip.clone(),
        role: node.vpn_role,
        region: node.vpn_region.clone(),
        region_label: node.vpn_region_label.clone(),
        public_host: node.vpn_public_host.clone(),
        flow_port: node.vpn_flow_port,
        endpoints,
        online: matches!(node.status, AgentStatus::Online),
        supports_udp: live_caps.map(|c| c.udp).unwrap_or(true),
        supports_ipv6: live_caps.map(|c| c.ipv6).unwrap_or(false),
        traffic_multiplier: if node.vpn_traffic_multiplier.is_finite() {
            node.vpn_traffic_multiplier.clamp(0.0, 100.0)
        } else {
            1.0
        },
    })
}

/// Normalize an optional ISO-3166-1 alpha-2 country/region code to uppercase (e.g. `"cn"` -> `Some("CN")`).
pub fn normalize_region_code(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(trimmed.to_ascii_uppercase())
    } else {
        None
    }
}

fn zone_country_code(zone: &NetworkZone) -> Option<String> {
    if zone.auto_countries.len() == 1
        && let Some(cc) = normalize_region_code(zone.auto_countries.first().map(String::as_str))
    {
        return Some(cc);
    }
    normalize_region_code(Some(zone.id.as_str()))
}

/// Pure resolver deriving the requesting client's normalized ISO-2 region code
/// from its effective `NetworkZone` (when pinned / VPN-held / physical-matched),
/// fresh physical egress country, observed/persisted device country, or node fallback.
pub fn resolve_client_region_code_pure(
    zone_resolution: DeviceZoneResolution<'_>,
    zone_source: Option<ZoneSource>,
    fresh_physical_country: Option<&str>,
    egress_country: Option<&str>,
    node_country: Option<&str>,
) -> Option<String> {
    if let DeviceZoneResolution::Resolved(zone) = zone_resolution
        && matches!(
            zone_source,
            Some(ZoneSource::Pinned | ZoneSource::AutoVpnHeld | ZoneSource::AutoPhysical)
        )
        && let Some(cc) = zone_country_code(zone)
    {
        return Some(cc);
    }
    if let Some(cc) = normalize_region_code(fresh_physical_country) {
        return Some(cc);
    }
    if let Some(cc) = normalize_region_code(egress_country) {
        return Some(cc);
    }
    if let DeviceZoneResolution::Resolved(zone) = zone_resolution
        && let Some(cc) = zone_country_code(zone)
    {
        return Some(cc);
    }
    normalize_region_code(node_country)
}

/// Resolve the requesting client device/node's normalized uppercase ISO-2 region code
/// (e.g. `"CN"`, `"JP"`, `"US"`) from its effective network zone and GeoIP country facts.
pub async fn resolve_agent_client_region_code(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent: &Agent,
    node: Option<&OverlayNode>,
    http_fallback_cc: Option<&str>,
) -> Option<String> {
    let zones = state
        .overlay_networks
        .find_for_tenant(tenant_id)
        .await
        .ok()
        .flatten()
        .map(|n| n.zones)
        .unwrap_or_default();
    let node_cc = node.and_then(|n| {
        crate::network_zones::node_public_country(state, n)
            .or_else(|| normalize_region_code(n.vpn_region.as_deref()))
    });
    let fallback_cc = node_cc.as_deref().or(http_fallback_cc);
    let (zone_res, zone_source) = meshharbor_mod_fleet::socket::resolve_agent_zone_with_source(
        &state.fleet,
        &zones,
        agent,
        fallback_cc,
    );
    let now_ms = bson::DateTime::now().timestamp_millis();
    let fresh_phys_cc = physical_egress_is_fresh(
        agent.physical_seen_at.map(|dt| dt.timestamp_millis()),
        now_ms,
    )
    .then(|| {
        meshharbor_mod_fleet::socket::physical_ip_country(
            &state.fleet,
            agent.physical_public_ip.as_deref(),
        )
    })
    .flatten();
    let egress_cc = meshharbor_mod_fleet::socket::agent_effective_country(&state.fleet, agent)
        .or_else(|| normalize_region_code(http_fallback_cc));
    resolve_client_region_code_pure(
        zone_res,
        zone_source,
        fresh_phys_cc.as_deref(),
        egress_cc.as_deref(),
        node_cc.as_deref(),
    )
}

/// Pure, DB-free builder for [`VpnTopologyPayload`] enforcing:
/// - Dual-dimension RBAC (exit allowlist + entry allowlist + direct-exit bit)
/// - Automatic admin full-tenant visibility
/// - Unconditional empty response for temporary/invited callers
/// - Transit policy entry-intersection anti-escalation
/// - Deterministic rev-fenced HMAC-SHA256 credential minting
/// - Live Xboard usage summary (`usage`)
#[allow(clippy::too_many_arguments)]
pub fn build_topology_payload_pure(
    tenant_id: ObjectId,
    user_id: ObjectId,
    is_admin: bool,
    caller_is_temporary: bool,
    secret: &[u8; 32],
    now_ms: u64,
    grant: Option<&VpnUserGrant>,
    live_nodes: &[OverlayNode],
    temporary_agent_ids: &HashSet<ObjectId>,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    policies: &[VpnTransitPolicy],
    profile: Option<&VpnUserProfile>,
    manageable_gateways: Vec<VpnManageableGatewaySummary>,
) -> VpnTopologyPayload {
    build_topology_payload_pure_with_devices(
        tenant_id,
        user_id,
        is_admin,
        caller_is_temporary,
        secret,
        now_ms,
        grant,
        live_nodes,
        temporary_agent_ids,
        caps_by_agent,
        policies,
        profile,
        manageable_gateways,
        0,
        None,
    )
}

/// Pure builder variant accepting live `active_devices` count and optional `client_region_code`.
#[allow(clippy::too_many_arguments)]
pub fn build_topology_payload_pure_with_devices(
    tenant_id: ObjectId,
    user_id: ObjectId,
    is_admin: bool,
    caller_is_temporary: bool,
    secret: &[u8; 32],
    now_ms: u64,
    grant: Option<&VpnUserGrant>,
    live_nodes: &[OverlayNode],
    temporary_agent_ids: &HashSet<ObjectId>,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    policies: &[VpnTransitPolicy],
    profile: Option<&VpnUserProfile>,
    manageable_gateways: Vec<VpnManageableGatewaySummary>,
    active_devices: u32,
    client_region_code: Option<&str>,
) -> VpnTopologyPayload {
    let eff = resolve_effective_entitlements(
        is_admin,
        caller_is_temporary,
        grant,
        live_nodes,
        temporary_agent_ids,
    );

    if caller_is_temporary {
        return VpnTopologyPayload {
            tenant_id: tenant_id.to_hex(),
            user_id: user_id.to_hex(),
            is_admin: false,
            allow_direct_exit: false,
            exits: Vec::new(),
            entries: Vec::new(),
            regions: Vec::new(),
            transit_policies: Vec::new(),
            user_vpn_token: String::new(),
            credential_rev: 0,
            expires_at_ms: 0,
            profile: None,
            manageable_gateways: Vec::new(),
            usage: None,
            client_region_code: None,
            template_id: None,
            template_sha256: None,
            available_templates: Vec::new(),
        };
    }

    let mut exits = Vec::new();
    let mut entries = Vec::new();
    for node in live_nodes {
        let Some(nid) = node.id else { continue };
        if node.deleted_at.is_some() || is_node_temporary(node, temporary_agent_ids) {
            continue;
        }
        if eff.allowed_exit_ids.contains(&nid)
            && let Some(wire) = node_to_topology_wire(node, caps_by_agent)
        {
            exits.push(wire);
        }
        if eff.allowed_entry_ids.contains(&nid)
            && let Some(wire) = node_to_topology_wire(node, caps_by_agent)
        {
            entries.push(wire);
        }
    }

    // Aggregate visible exits into deterministic region buckets.
    let mut region_map: BTreeMap<String, (String, Vec<String>, usize)> = BTreeMap::new();
    for exit in &exits {
        let code = exit
            .region
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "OTHER".to_string());
        let label = exit
            .region_label
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| code.clone());
        let bucket = region_map
            .entry(code)
            .or_insert_with(|| (label, Vec::new(), 0));
        bucket.1.push(exit.node_id.clone());
        if exit.online {
            bucket.2 += 1;
        }
    }
    let regions: Vec<VpnRegionGroup> = region_map
        .into_iter()
        .map(|(region, (label, exit_node_ids, online_count))| VpnRegionGroup {
            region,
            label,
            exit_node_ids,
            online_count,
        })
        .collect();

    // Filter matching transit policies AND intersect `pinned_entry_node_ids`
    // with `eff.allowed_entry_ids` so a policy can NEVER escalate entry grants!
    let live_by_id: HashMap<ObjectId, &OverlayNode> = live_nodes
        .iter()
        .filter(|n| n.deleted_at.is_none() && !is_node_temporary(n, temporary_agent_ids))
        .filter_map(|n| n.id.map(|id| (id, n)))
        .collect();

    let mut transit_policies = Vec::new();
    for p in policies {
        if let Some(target_uid) = p.target_user_id
            && target_uid != user_id
        {
            continue;
        }
        if let Some(target_exit) = p.target_exit_node_id
            && !eff.allowed_exit_ids.contains(&target_exit)
        {
            continue;
        }
        let intersected_entries: Vec<String> = p
            .pinned_entry_node_ids
            .iter()
            .filter(|eid| eff.allowed_entry_ids.contains(eid))
            .map(|id| id.to_hex())
            .collect();
        // Intersect each COMPLETE explicit transit chain against BOTH the user's effective
        // `allowed_entry_ids` AND `chain_mhvf && entry` (for intermediate hops) /
        // `chain_mhvf && exit` (for final Exits). NEVER strip an unauthorized/incompatible
        // hop and silently shorten the chain — drop the whole chain if any participant fails!
        let exits_support_chain = match p.target_exit_node_id {
            Some(target_exit) => live_by_id
                .get(&target_exit)
                .is_some_and(|n| node_supports_chain_exit(n, caps_by_agent)),
            None => {
                !eff.allowed_exit_ids.is_empty()
                    && eff.allowed_exit_ids.iter().all(|eid| {
                        live_by_id
                            .get(eid)
                            .is_some_and(|n| node_supports_chain_exit(n, caps_by_agent))
                    })
            }
        };
        let mut intersected_chains: Vec<VpnTransitChainWire> = Vec::new();
        if exits_support_chain {
            for chain in &p.transit_chains {
                if chain.hop_node_ids.is_empty()
                    || chain.hop_node_ids.len() > MAX_TRANSIT_CHAIN_HOPS
                {
                    continue;
                }
                let mut seen_hops = HashSet::with_capacity(chain.hop_node_ids.len());
                let all_hops_valid = chain.hop_node_ids.iter().all(|hid| {
                    seen_hops.insert(*hid)
                        && p.target_exit_node_id != Some(*hid)
                        && eff.allowed_entry_ids.contains(hid)
                        && live_by_id
                            .get(hid)
                            .is_some_and(|n| node_supports_chain_intermediate(n, caps_by_agent))
                });
                if all_hops_valid {
                    intersected_chains.push(transit_chain_to_wire(chain));
                }
            }
        }
        let mut mode = transit_mode_to_wire(p.mode);
        if !eff.allow_direct_exit && mode == VpnTransitMode::DirectOnly {
            mode = VpnTransitMode::Auto;
        }
        transit_policies.push(VpnTransitPolicyWire {
            id: p.id.map(|id| id.to_hex()).unwrap_or_default(),
            target_exit_node_id: p.target_exit_node_id.map(|id| id.to_hex()),
            target_user_id: p.target_user_id.map(|id| id.to_hex()),
            mode,
            pinned_entry_node_ids: intersected_entries,
            protocol_order: p.protocol_order.clone(),
            forbid_direct_udp: p.forbid_direct_udp,
            transit_chains: intersected_chains,
            fallback_to_auto: p.fallback_to_auto,
            revision: p.revision,
        });
    }

    // Mint per-account deterministic HMAC-SHA256 token only when entitled to use VPN.
    let entitled = eff.is_admin || !eff.allowed_exit_ids.is_empty();
    let (user_vpn_token, expires_at_ms) = if entitled {
        let day = epoch_day_from_ms(now_ms);
        let tok = mint_vpn_token(secret, tenant_id, user_id, eff.credential_rev, day);
        (tok, now_ms.saturating_add(VPN_TOKEN_TTL_MS))
    } else {
        (String::new(), 0)
    };

    let usage = Some(build_usage_summary(
        eff.is_admin,
        grant,
        active_devices,
        now_ms as i64,
    ));

    VpnTopologyPayload {
        tenant_id: tenant_id.to_hex(),
        user_id: user_id.to_hex(),
        is_admin: eff.is_admin,
        allow_direct_exit: eff.allow_direct_exit,
        exits,
        entries,
        regions,
        transit_policies,
        user_vpn_token,
        credential_rev: eff.credential_rev,
        expires_at_ms,
        profile: profile.map(profile_to_wire),
        manageable_gateways,
        usage,
        client_region_code: normalize_region_code(client_region_code),
        template_id: None,
        template_sha256: None,
        available_templates: Vec::new(),
    }
}

/// Member entitlement input for building a node's [`VpnNodeAuthTablePayload`].
#[derive(Debug, Clone)]
pub struct TenantMemberVpnContext {
    pub user_id: ObjectId,
    pub is_admin: bool,
    pub grant: Option<VpnUserGrant>,
}

/// Compile all server-authorized [`VpnCompiledTransitRoute`] entries applicable to
/// `target_node_id` (as an intermediate hop `0..N-1` and/or final Exit `N`) across
/// the tenant's transit policies.
///
/// Enforces `vpn_caps.chain_mhvf == true` on EVERY participating intermediate hop AND
/// final Exit before compiling/publishing routes (legacy nodes lacking `chain_mhvf`
/// cannot decode `ChainTcp`/`ChainUdp` commands 5/6 and are skipped safely).
pub fn compile_transit_routes_for_node(
    tenant_id: ObjectId,
    target_node_id: ObjectId,
    live_nodes: &[OverlayNode],
    temporary_agent_ids: &HashSet<ObjectId>,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    policies: &[VpnTransitPolicy],
) -> Vec<VpnCompiledTransitRoute> {
    let live_by_id: HashMap<ObjectId, &OverlayNode> = live_nodes
        .iter()
        .filter(|n| n.deleted_at.is_none() && !is_node_temporary(n, temporary_agent_ids))
        .filter_map(|n| n.id.map(|id| (id, n)))
        .collect();

    let mut all_exit_ids: Vec<ObjectId> = live_by_id
        .iter()
        .filter(|(_, n)| n.vpn_role.is_exit() && node_supports_chain_exit(n, caps_by_agent))
        .map(|(&id, _)| id)
        .collect();
    all_exit_ids.sort();

    let tenant_hex = tenant_id.to_hex();
    let target_hex = target_node_id.to_hex();
    let mut routes = Vec::new();
    let mut seen_keys: HashSet<(String, u64, u8, String)> = HashSet::new();

    for policy in policies {
        if policy.transit_chains.is_empty() {
            continue;
        }
        let applicable_exits: Vec<ObjectId> = match policy.target_exit_node_id {
            Some(eid) => {
                if live_by_id
                    .get(&eid)
                    .is_some_and(|n| n.vpn_role.is_exit() && node_supports_chain_exit(n, caps_by_agent))
                {
                    vec![eid]
                } else {
                    continue;
                }
            }
            None => all_exit_ids.clone(),
        };

        for exit_id in applicable_exits {
            let exit_hex = exit_id.to_hex();
            for chain in &policy.transit_chains {
                let hop_count = chain.hop_node_ids.len();
                if hop_count == 0 || hop_count > MAX_TRANSIT_CHAIN_HOPS {
                    continue;
                }
                let mut dup_check = HashSet::with_capacity(hop_count);
                let chain_valid = chain.hop_node_ids.iter().all(|hid| {
                    dup_check.insert(*hid)
                        && *hid != exit_id
                        && live_by_id.get(hid).is_some_and(|n| {
                            n.vpn_role.is_entry() && node_supports_chain_intermediate(n, caps_by_agent)
                        })
                });
                if !chain_valid {
                    continue;
                }

                let hop_hexes: Vec<String> =
                    chain.hop_node_ids.iter().map(|id| id.to_hex()).collect();
                let route_id = compute_vpn_transit_route_id(
                    &tenant_hex,
                    policy.revision,
                    &hop_hexes,
                    &exit_hex,
                );

                // Intermediate hop role (hop_index 0..hop_count-1)
                for (i, &hop_id) in chain.hop_node_ids.iter().enumerate() {
                    if hop_id != target_node_id {
                        continue;
                    }
                    let hop_index = i as u8;
                    let key = (route_id.clone(), policy.revision, hop_index, exit_hex.clone());
                    if !seen_keys.insert(key) {
                        continue;
                    }
                    let expected_prev_overlay_ip = if i == 0 {
                        None
                    } else {
                        Some(live_by_id[&chain.hop_node_ids[i - 1]].overlay_ip.clone())
                    };
                    let next_id = if i + 1 < hop_count {
                        chain.hop_node_ids[i + 1]
                    } else {
                        exit_id
                    };
                    let next_node = live_by_id[&next_id];
                    let next_port = next_node.vpn_flow_port.unwrap_or(18443);
                    routes.push(VpnCompiledTransitRoute {
                        route_id: route_id.clone(),
                        policy_rev: policy.revision,
                        exit_node_id: exit_hex.clone(),
                        hop_index,
                        hop_node_id: target_hex.clone(),
                        expected_prev_overlay_ip,
                        next_node_id: next_id.to_hex(),
                        next_overlay_addr: Some(format!("{}:{next_port}", next_node.overlay_ip)),
                        is_final_exit: false,
                    });
                }

                // Final exit role (hop_index == hop_count)
                if exit_id == target_node_id {
                    let hop_index = hop_count as u8;
                    let key = (route_id.clone(), policy.revision, hop_index, exit_hex.clone());
                    if seen_keys.insert(key) {
                        let prev_hop = live_by_id[chain.hop_node_ids.last().unwrap()];
                        routes.push(VpnCompiledTransitRoute {
                            route_id,
                            policy_rev: policy.revision,
                            exit_node_id: exit_hex.clone(),
                            hop_index,
                            hop_node_id: target_hex.clone(),
                            expected_prev_overlay_ip: Some(prev_hop.overlay_ip.clone()),
                            next_node_id: String::new(),
                            next_overlay_addr: None,
                            is_final_exit: true,
                        });
                    }
                }
            }
        }
    }

    routes
}

/// Pure, DB-free builder for [`VpnNodeAuthTablePayload`] delivered to an Entry
/// or Exit node over its authenticated agent WS.
///
/// Includes `SHA256(token)` for both today (`epoch_day`) and yesterday
/// (`epoch_day - 1`, 48h overlap) at the user's current `credential_rev`. Any
/// `credential_rev` increment immediately invalidates BOTH hashes!
#[allow(clippy::too_many_arguments)]
pub fn build_node_auth_table_pure(
    tenant_id: ObjectId,
    target_node: &OverlayNode,
    revision: u64,
    secret: &[u8; 32],
    now_ms: u64,
    members: &[TenantMemberVpnContext],
    live_nodes: &[OverlayNode],
    temporary_agent_ids: &HashSet<ObjectId>,
) -> Option<VpnNodeAuthTablePayload> {
    build_node_auth_table_pure_with_policies(
        tenant_id,
        target_node,
        revision,
        secret,
        now_ms,
        members,
        live_nodes,
        temporary_agent_ids,
        &HashMap::new(),
        &[],
    )
}

/// Pure, DB-free builder for [`VpnNodeAuthTablePayload`] that also compiles
/// server-authorized multi-hop `transit_routes` from `policies` (gating every
/// participant on `vpn_caps.chain_mhvf == true`).
#[allow(clippy::too_many_arguments)]
pub fn build_node_auth_table_pure_with_policies(
    tenant_id: ObjectId,
    target_node: &OverlayNode,
    revision: u64,
    secret: &[u8; 32],
    now_ms: u64,
    members: &[TenantMemberVpnContext],
    live_nodes: &[OverlayNode],
    temporary_agent_ids: &HashSet<ObjectId>,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    policies: &[VpnTransitPolicy],
) -> Option<VpnNodeAuthTablePayload> {
    let target_node_id = target_node.id?;
    if !target_node.vpn_role.is_active() || is_node_temporary(target_node, temporary_agent_ids) {
        return None;
    }

    let overlay_ep_by_node: HashMap<ObjectId, (&str, u16)> = live_nodes
        .iter()
        .filter(|n| n.deleted_at.is_none() && !is_node_temporary(n, temporary_agent_ids))
        .filter_map(|n| {
            n.id.map(|id| (id, (n.overlay_ip.as_str(), n.vpn_flow_port.unwrap_or(18443))))
        })
        .collect();

    let today = epoch_day_from_ms(now_ms);
    let prev_day = today.saturating_sub(1);
    let expires_at_ms = now_ms.saturating_add(VPN_TOKEN_TTL_MS);

    let mut entries = Vec::new();
    for m in members {
        let eff = resolve_effective_entitlements(
            m.is_admin,
            false,
            m.grant.as_ref(),
            live_nodes,
            temporary_agent_ids,
        );

        let can_use_as_exit =
            target_node.vpn_role.is_exit() && eff.allowed_exit_ids.contains(&target_node_id);
        let can_use_as_entry = target_node.vpn_role.is_entry()
            && eff.allowed_entry_ids.contains(&target_node_id)
            && !eff.allowed_exit_ids.is_empty();

        if !can_use_as_exit && !can_use_as_entry {
            continue;
        }

        // Scope forwarding rights strictly by `can_use_as_entry` (not raw `vpn_role.is_entry()`!)
        // so a `Both` node authorized ONLY as an Exit NEVER receives entry forwarding rights
        // (`allowed_exit_ids` for other exits or `relay_token_hex`) for unauthorized users!
        let mut exit_ids: Vec<ObjectId> = if can_use_as_entry {
            eff.allowed_exit_ids.iter().copied().collect()
        } else {
            vec![target_node_id]
        };
        exit_ids.sort();

        let allowed_exit_ids: Vec<String> = exit_ids.iter().map(|id| id.to_hex()).collect();
        let allowed_exit_ips: Vec<String> = exit_ids
            .iter()
            .filter_map(|id| overlay_ep_by_node.get(id).map(|(ip, _)| (*ip).to_string()))
            .collect();
        let allowed_exit_addrs: Vec<String> = exit_ids
            .iter()
            .filter_map(|id| {
                overlay_ep_by_node
                    .get(id)
                    .map(|(ip, port)| format!("{ip}:{port}"))
            })
            .collect();

        let mut entry_ids: Vec<ObjectId> = eff.allowed_entry_ids.iter().copied().collect();
        entry_ids.sort();
        let authorized_entry_ips: Vec<String> = entry_ids
            .iter()
            .filter_map(|id| overlay_ep_by_node.get(id).map(|(ip, _)| (*ip).to_string()))
            .collect();

        let cur_bytes = mint_vpn_token_bytes(secret, tenant_id, m.user_id, eff.credential_rev, today);
        let prev_bytes =
            mint_vpn_token_bytes(secret, tenant_id, m.user_id, eff.credential_rev, prev_day);

        let grant_ref = m.grant.as_ref();
        let eff_used = grant_ref
            .map(|g| effective_traffic_used_bytes(g, now_ms as i64))
            .unwrap_or(0);
        let traffic_quota = grant_ref.and_then(|g| g.traffic_quota_bytes);
        let quota_exceeded = traffic_quota.is_some_and(|q| eff_used >= q);
        let remaining_quota_bytes =
            node_remaining_quota_bytes(traffic_quota, eff_used, target_node.vpn_traffic_multiplier);

        entries.push(VpnNodeAuthEntry {
            user_id: m.user_id.to_hex(),
            token_sha256: vpn_token_bytes_sha256_hex(&cur_bytes),
            prev_token_sha256: if prev_day != today {
                Some(vpn_token_bytes_sha256_hex(&prev_bytes))
            } else {
                None
            },
            allowed_exit_ids,
            allowed_exit_ips,
            allowed_exit_addrs,
            allow_direct_exit: eff.allow_direct_exit,
            vless_uuid_hex: Some(derive_vless_uuid_hex(&cur_bytes)),
            hy2_auth_token: Some(derive_hy2_auth_token(&cur_bytes)),
            ss2022_user_psk_hex: Some(derive_ss2022_user_psk_hex(&cur_bytes)),
            authorized_entry_ips,
            relay_token_hex: can_use_as_entry.then(|| {
                mint_vpn_token(secret, tenant_id, m.user_id, eff.credential_rev, today)
            }),
            credential_rev: eff.credential_rev,
            expires_at_ms,
            is_admin: eff.is_admin,
            speed_limit_mbps: grant_ref.and_then(|g| g.speed_limit_mbps),
            remaining_quota_bytes,
            device_limit: grant_ref.and_then(|g| g.device_limit),
            max_concurrent_flows: effective_max_concurrent_flows(eff.is_admin, grant_ref),
            suspended: grant_ref.is_some_and(|g| g.suspended),
            quota_exceeded,
            account_expires_at_ms: grant_ref.and_then(|g| g.expires_at_ms),
        });
    }

    let transit_routes = compile_transit_routes_for_node(
        tenant_id,
        target_node_id,
        live_nodes,
        temporary_agent_ids,
        caps_by_agent,
        policies,
    );

    Some(VpnNodeAuthTablePayload {
        tenant_id: tenant_id.to_hex(),
        node_id: target_node_id.to_hex(),
        role: target_node.vpn_role,
        revision,
        generated_at_ms: now_ms,
        entries,
        node_secret_config: target_node.vpn_node_secret_config.clone(),
        transit_routes,
    })
}

/// Whether the server should push `ServerMsg::VpnGatewayConfig` when a router
/// gateway agent connects (first connect or pending convergence).
pub fn should_reconcile_gateway_on_connect(cfg: &VpnGatewayConfig, is_first_connect: bool) -> bool {
    cfg.desired_rev > 0
        && (is_first_connect
            || cfg.applied_rev < cfg.desired_rev
            || cfg.apply_state != VpnGatewayApplyStateDb::Applied)
}

/// Pure monotonic guard checking whether an incoming `applied_rev` status may
/// advance stored state (`applied_rev` never regresses).
pub fn gateway_applied_rev_is_monotonic(current_applied_rev: u64, incoming_applied_rev: u64) -> bool {
    incoming_applied_rev >= current_applied_rev
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ── Async Server Control Plane Operations ───────────────────────────────────

/// Load tenant row, caller's permission bitmask, and effective VPN Admin bit.
pub async fn resolve_member_vpn_admin(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<(Tenant, u64, bool), ApiError> {
    let perms = state
        .tenants
        .get_member_permissions(tenant_id, user_id)
        .await?;
    let tenant = state
        .tenants
        .base
        .find_by_id(tenant_id)
        .await
        .map_err(|_| ApiError::NotFound("Tenant not found".to_string()))?;
    let is_admin = is_vpn_admin(tenant.owner_id, user_id, perms);
    Ok((tenant, perms, is_admin))
}

/// Look up `personal_access_owner_id` for an agent (preferring its live
/// `OverlayNode`, falling back to the raw `agents` collection document).
pub async fn lookup_agent_personal_owner(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    node: Option<&OverlayNode>,
) -> Option<ObjectId> {
    if let Some(n) = node
        && n.personal_access_owner_id.is_some()
    {
        return n.personal_access_owner_id;
    }
    state
        .db
        .collection::<bson::Document>("agents")
        .find_one(doc! { "_id": agent_id, "tenant_id": tenant_id, "deleted_at": bson::Bson::Null })
        .await
        .ok()
        .flatten()
        .and_then(|d| d.get_object_id("personal_access_owner_id").ok())
}

/// Collect the set of temporary/invited agent IDs currently active in `tenant_id`.
async fn collect_temporary_agent_ids(
    state: &NetworkState,
    tenant_id: ObjectId,
    live_nodes: &[OverlayNode],
) -> HashSet<ObjectId> {
    let mut temp = HashSet::new();
    for n in live_nodes {
        if n.temporary.is_some()
            && let NodeRef::Agent { agent_id } = n.node_ref
        {
            temp.insert(agent_id);
        }
    }
    // Also cross-check active device-invite grants for agents in this tenant so
    // an invited device that hasn't stamped `OverlayNode.temporary` yet is still rejected.
    if let Ok(agents) = state
        .fleet
        .agents
        .list_all_active_for_tenant(tenant_id)
        .await
    {
        for a in agents {
            let Some(aid) = a.id else { continue };
            if temp.contains(&aid) {
                continue;
            }
            if meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, aid)
                .await
                .ok()
                .flatten()
                .is_some()
            {
                temp.insert(aid);
            }
        }
    }
    temp
}

async fn load_tenant_secret(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Result<[u8; 32], ApiError> {
    let _ = state.overlay_networks.get_or_create(tenant_id).await?;
    Ok(state.vpn.ensure_tenant_vpn_secret(tenant_id).await?)
}

pub(crate) fn build_caps_map(
    state: &NetworkState,
    agents: &[Agent],
) -> HashMap<ObjectId, VpnCaps> {
    let mut map = HashMap::new();
    for a in agents {
        let Some(aid) = a.id else { continue };
        let live = state
            .fleet
            .rc_hub
            .agent_vpn_caps(aid)
            .or_else(|| a.capabilities.vpn.clone());
        if let Some(c) = live {
            map.insert(aid, c);
        }
    }
    map
}

/// Attach server-hosted template catalog summaries and active template ETag onto
/// `payload`. When `template_id_override` is `Some` (e.g. a router gateway's own
/// `VpnGatewayConfig.template_preset`), it takes precedence over the entitlement
/// user's profile preset. NEVER silently substitutes an unrelated template when
/// the requested ID is missing.
pub fn apply_active_template_metadata(
    payload: &mut VpnTopologyPayload,
    templates: &[meshharbor_remote_control::models::VpnTemplatePayloadWire],
    template_id_override: Option<&str>,
) {
    let summaries = crate::vpn_templates::summarize_templates(templates);
    let desired_tpl_id = template_id_override
        .and_then(|raw| meshharbor_db::models::vpn::validate_template_id(raw).ok())
        .or_else(|| {
            payload
                .profile
                .as_ref()
                .and_then(|p| {
                    meshharbor_db::models::vpn::validate_template_id(&p.template_preset).ok()
                })
        })
        .unwrap_or_else(|| meshharbor_db::models::vpn::DEFAULT_TEMPLATE_PRESET.to_string());
    let active_tpl = templates.iter().find(|t| t.id == desired_tpl_id);
    payload.template_id = Some(desired_tpl_id);
    payload.template_sha256 = active_tpl.map(|t| t.sha256.clone());
    payload.available_templates = summaries;
}

/// Build the strictly RBAC-filtered [`VpnTopologyPayload`] for `(tenant_id, user_id)`.
pub async fn build_topology_for_user(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    caller_is_temporary: bool,
    include_manageable_gateways: bool,
    client_region_code: Option<String>,
) -> Result<VpnTopologyPayload, ApiError> {
    build_topology_for_user_with_template(
        state,
        tenant_id,
        user_id,
        caller_is_temporary,
        include_manageable_gateways,
        client_region_code,
        None,
    )
    .await
}

/// Build [`VpnTopologyPayload`] for `(tenant_id, user_id)` with an optional explicit
/// template ID override (used by router gateways so they receive their own
/// `template_id`/`template_sha256` instead of their entitlement user's profile preset).
pub async fn build_topology_for_user_with_template(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    caller_is_temporary: bool,
    include_manageable_gateways: bool,
    client_region_code: Option<String>,
    template_id_override: Option<&str>,
) -> Result<VpnTopologyPayload, ApiError> {
    if caller_is_temporary {
        let zero_secret = [0u8; 32];
        return Ok(build_topology_payload_pure(
            tenant_id,
            user_id,
            false,
            true,
            &zero_secret,
            now_unix_ms(),
            None,
            &[],
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            Vec::new(),
        ));
    }

    let (tenant, perms, is_admin) = resolve_member_vpn_admin(state, tenant_id, user_id).await?;
    let secret = load_tenant_secret(state, tenant_id).await?;
    let live_nodes = state.vpn.list_live_nodes_for_tenant(tenant_id).await?;
    let temp_agents = collect_temporary_agent_ids(state, tenant_id, &live_nodes).await;
    let grant = state.vpn.find_grant(tenant_id, user_id).await?;
    let policies = state.vpn.list_transit_policies(tenant_id).await?;
    let profile = state.vpn.find_profile(tenant_id, user_id).await?;
    let active_agents = state
        .fleet
        .agents
        .list_all_active_for_tenant(tenant_id)
        .await
        .unwrap_or_default();
    let caps_by_agent = build_caps_map(state, &active_agents);

    let manageable_gateways = if include_manageable_gateways {
        build_manageable_gateways_list(
            state,
            &tenant,
            user_id,
            perms,
            &active_agents,
            &live_nodes,
            &temp_agents,
            &caps_by_agent,
        )
        .await
    } else {
        Vec::new()
    };

    let now_ms = now_unix_ms();
    let active_devices = active_device_count_for_user(tenant_id, user_id, now_ms as i64);

    let mut payload = build_topology_payload_pure_with_devices(
        tenant_id,
        user_id,
        is_admin,
        false,
        &secret,
        now_ms,
        grant.as_ref(),
        &live_nodes,
        &temp_agents,
        &caps_by_agent,
        &policies,
        profile.as_ref(),
        manageable_gateways,
        active_devices,
        client_region_code.as_deref(),
    );

    // Backfill Entry region from live agent GeoIP when admin left `vpn_region` unset
    // so zone-aware smart path selection recognizes same-zone Entries reliably.
    if payload
        .entries
        .iter()
        .any(|e| e.region.as_deref().map(str::trim).unwrap_or("").is_empty())
    {
        let agent_by_hex: HashMap<String, &Agent> = active_agents
            .iter()
            .filter_map(|a| a.id.map(|id| (id.to_hex(), a)))
            .collect();
        for entry in &mut payload.entries {
            if entry
                .region
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
                && let Some(aid_hex) = entry.agent_id.as_deref()
                && let Some(agent) = agent_by_hex.get(aid_hex)
            {
                entry.region =
                    meshharbor_mod_fleet::socket::agent_effective_country(&state.fleet, agent);
            }
        }
    }

    // Attach server-hosted template catalog summaries and active template ETag so
    // clients immediately detect template updates and download on demand.
    let templates = crate::vpn_templates::load_tenant_templates(state, tenant_id).await;
    apply_active_template_metadata(&mut payload, &templates, template_id_override);

    Ok(payload)
}

#[allow(clippy::too_many_arguments)]
async fn build_manageable_gateways_list(
    state: &NetworkState,
    tenant: &Tenant,
    caller_user_id: ObjectId,
    perms: u64,
    active_agents: &[Agent],
    live_nodes: &[OverlayNode],
    temp_agents: &HashSet<ObjectId>,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
) -> Vec<VpnManageableGatewaySummary> {
    let Some(tenant_id) = tenant.id else {
        return Vec::new();
    };
    let configs = state
        .vpn
        .list_gateway_configs(tenant_id)
        .await
        .unwrap_or_default();
    let cfg_by_agent: HashMap<ObjectId, VpnGatewayConfig> =
        configs.into_iter().map(|c| (c.agent_id, c)).collect();
    let node_by_agent: HashMap<ObjectId, &OverlayNode> = live_nodes
        .iter()
        .filter_map(|n| match n.node_ref {
            NodeRef::Agent { agent_id } => Some((agent_id, n)),
            NodeRef::TunnelClient { .. } => None,
        })
        .collect();

    let mut out = Vec::new();
    for a in active_agents {
        let Some(aid) = a.id else { continue };
        let is_temp = temp_agents.contains(&aid);
        if is_temp {
            continue;
        }
        let caps = caps_by_agent.get(&aid);
        let cfg = cfg_by_agent.get(&aid);
        let is_gateway_capable = caps.is_some_and(|c| c.gateway) || cfg.is_some();
        if !is_gateway_capable {
            continue;
        }
        let personal_owner =
            lookup_agent_personal_owner(state, tenant_id, aid, node_by_agent.get(&aid).copied())
                .await;
        if !can_manage_vpn_gateway(
            tenant.owner_id,
            caller_user_id,
            perms,
            a.owner_user_id,
            personal_owner,
            is_temp,
        ) {
            continue;
        }
        let online =
            matches!(a.status, AgentStatus::Online) || state.fleet.rc_hub.is_agent_online(aid);
        let live_caps = cfg
            .and_then(|c| c.live_caps.clone().map(vpn_caps_to_wire))
            .or_else(|| caps.cloned());
        out.push(VpnManageableGatewaySummary {
            agent_id: aid.to_hex(),
            name: a.display_name.clone().unwrap_or_else(|| a.name.clone()),
            online,
            enabled: cfg.is_some_and(|c| c.enabled),
            gateway_mode: cfg
                .map(|c| gateway_mode_to_wire(c.gateway_mode))
                .unwrap_or(VpnGatewayMode::Off),
            desired_rev: cfg.map(|c| c.desired_rev).unwrap_or(0),
            applied_rev: cfg.map(|c| c.applied_rev).unwrap_or(0),
            apply_state: cfg
                .map(|c| apply_state_to_wire(c.apply_state))
                .unwrap_or(VpnGatewayApplyState::Pending),
            firewall_backend: live_caps.as_ref().and_then(|c| c.firewall_backend.clone()),
            gateway_modes: live_caps.map(|c| c.gateway_modes).unwrap_or_default(),
        });
    }
    out
}

/// Build a full [`VpnGatewayConfigPayload`] for a router gateway, resolving its
/// topology strictly under `cfg.entitlement_user_id` (fail-closed if the bound
/// user is no longer a member of `tenant_id`).
pub async fn build_gateway_config_payload(
    state: &NetworkState,
    tenant_id: ObjectId,
    cfg: &VpnGatewayConfig,
) -> Result<VpnGatewayConfigPayload, ApiError> {
    let gw_agent = state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, cfg.agent_id)
        .await
        .ok();
    let gw_node = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, cfg.agent_id)
        .await
        .ok()
        .flatten();
    let client_region_code = match gw_agent.as_ref() {
        Some(agent) => {
            resolve_agent_client_region_code(state, tenant_id, agent, gw_node.as_ref(), None).await
        }
        None => gw_node.as_ref().and_then(|n| {
            crate::network_zones::node_public_country(state, n)
                .or_else(|| normalize_region_code(n.vpn_region.as_deref()))
        }),
    };
    let topology = match build_topology_for_user_with_template(
        state,
        tenant_id,
        cfg.entitlement_user_id,
        false,
        false,
        client_region_code,
        Some(cfg.template_preset.as_str()),
    )
    .await
    {
        Ok(topo) => topo,
        Err(ApiError::NotAMember | ApiError::NotFound(_)) => {
            // Bound entitlement user was removed from the org: fail closed with empty topology.
            VpnTopologyPayload {
                tenant_id: tenant_id.to_hex(),
                user_id: cfg.entitlement_user_id.to_hex(),
                is_admin: false,
                allow_direct_exit: false,
                exits: Vec::new(),
                entries: Vec::new(),
                regions: Vec::new(),
                transit_policies: Vec::new(),
                user_vpn_token: String::new(),
                credential_rev: 0,
                expires_at_ms: 0,
                profile: None,
                manageable_gateways: Vec::new(),
                usage: None,
                client_region_code: None,
                template_id: None,
                template_sha256: None,
                available_templates: Vec::new(),
            }
        }
        Err(e) => return Err(e),
    };

    Ok(VpnGatewayConfigPayload {
        tenant_id: tenant_id.to_hex(),
        agent_id: cfg.agent_id.to_hex(),
        desired_rev: cfg.desired_rev,
        enabled: cfg.enabled,
        gateway_mode: gateway_mode_to_wire(cfg.gateway_mode),
        route_mode: route_mode_to_wire(cfg.route_mode),
        template_preset: meshharbor_db::models::vpn::validate_template_id(&cfg.template_preset)
            .unwrap_or_else(|_| cfg.template_preset.clone()),
        group_selections: cfg.group_selections.clone(),
        custom_rules: cfg.custom_rules.clone(),
        lan_fail_policy: lan_fail_policy_to_wire(cfg.lan_fail_policy),
        cn_bypass: cfg.cn_bypass,
        ipv6_redir: cfg.ipv6_redir,
        adblock_enabled: cfg.adblock_enabled,
        dns_port: cfg.dns_port,
        allow_lan_proxy: cfg.allow_lan_proxy,
        entitlement_user_id: cfg.entitlement_user_id.to_hex(),
        topology,
    })
}

/// Load all live tenant members with their VPN Admin bit and explicit grants.
async fn load_tenant_member_contexts(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Result<Vec<TenantMemberVpnContext>, ApiError> {
    let tenant = state
        .tenants
        .base
        .find_by_id(tenant_id)
        .await
        .map_err(|_| ApiError::NotFound("Tenant not found".to_string()))?;
    let mut user_ids: HashSet<ObjectId> = state
        .tenants
        .member_user_ids(tenant_id)
        .await?
        .into_iter()
        .collect();
    user_ids.insert(tenant.owner_id);

    let grants = state.vpn.list_grants(tenant_id).await?;
    let grant_by_user: HashMap<ObjectId, VpnUserGrant> =
        grants.into_iter().map(|g| (g.user_id, g)).collect();

    let mut out = Vec::with_capacity(user_ids.len());
    for uid in user_ids {
        let perms = state
            .tenants
            .get_member_permissions(tenant_id, uid)
            .await
            .unwrap_or(0);
        let is_admin = is_vpn_admin(tenant.owner_id, uid, perms);
        out.push(TenantMemberVpnContext {
            user_id: uid,
            is_admin,
            grant: grant_by_user.get(&uid).cloned(),
        });
    }
    Ok(out)
}

/// Push fresh `ServerMsg::VpnNodeAuthTable` to every locally-connected
/// VPN-capable Entry/Exit agent in `tenant_id`.
pub async fn push_node_auth_tables_local(state: &NetworkState, tenant_id: ObjectId) {
    let connected = state
        .fleet
        .rc_hub
        .connected_vpn_agents_in_tenant(tenant_id);
    if connected.is_empty() {
        return;
    }
    let connected_ids: HashSet<ObjectId> = connected.into_iter().map(|(aid, _)| aid).collect();

    let Ok(secret) = load_tenant_secret(state, tenant_id).await else {
        return;
    };
    let Ok(live_nodes) = state.vpn.list_live_nodes_for_tenant(tenant_id).await else {
        return;
    };
    let Ok(members) = load_tenant_member_contexts(state, tenant_id).await else {
        return;
    };
    let policies = state
        .vpn
        .list_transit_policies(tenant_id)
        .await
        .unwrap_or_default();
    let revision = state
        .vpn
        .current_tenant_vpn_revision(tenant_id)
        .await
        .unwrap_or(1);
    let temp_agents = collect_temporary_agent_ids(state, tenant_id, &live_nodes).await;
    let active_agents = state
        .fleet
        .agents
        .list_all_active_for_tenant(tenant_id)
        .await
        .unwrap_or_default();
    let caps_by_agent = build_caps_map(state, &active_agents);
    let now_ms = now_unix_ms();

    for node in &live_nodes {
        if !node.vpn_role.is_active() || is_node_temporary(node, &temp_agents) {
            continue;
        }
        let NodeRef::Agent { agent_id } = node.node_ref else {
            continue;
        };
        if !connected_ids.contains(&agent_id) {
            continue;
        }
        if let Some(table) = build_node_auth_table_pure_with_policies(
            tenant_id,
            node,
            revision,
            &secret,
            now_ms,
            &members,
            &live_nodes,
            &temp_agents,
            &caps_by_agent,
            &policies,
        ) {
            let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                agent_id,
                tenant_id,
                ServerMsg::VpnNodeAuthTable {
                    payload: Box::new(table),
                },
            );
        }
    }
}

/// Push fresh `ServerMsg::VpnTopology` (or `ServerMsg::VpnGatewayConfig` for
/// configured router gateways) to locally-connected VPN-capable agents in
/// `tenant_id`, optionally filtered to `affected_users`.
pub async fn push_topology_for_users_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    affected_users: Option<&HashSet<ObjectId>>,
) {
    let connected = state
        .fleet
        .rc_hub
        .connected_vpn_agents_in_tenant(tenant_id);
    if connected.is_empty() {
        return;
    }

    let gw_configs = state
        .vpn
        .list_gateway_configs(tenant_id)
        .await
        .unwrap_or_default();
    let gw_by_agent: HashMap<ObjectId, VpnGatewayConfig> =
        gw_configs.into_iter().map(|c| (c.agent_id, c)).collect();

    for (agent_id, caps) in connected {
        if meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
            .await
            .ok()
            .flatten()
            .is_some()
        {
            continue;
        }
        let node = state
            .overlay_nodes
            .find_live_by_agent(tenant_id, agent_id)
            .await
            .ok()
            .flatten();
        if node.as_ref().is_some_and(|n| n.temporary.is_some()) {
            continue;
        }

        if let Some(cfg) = gw_by_agent.get(&agent_id) {
            if affected_users.is_none_or(|f| f.contains(&cfg.entitlement_user_id))
                && let Ok(payload) = build_gateway_config_payload(state, tenant_id, cfg).await
            {
                let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                    agent_id,
                    tenant_id,
                    ServerMsg::VpnGatewayConfig {
                        payload: Box::new(payload),
                    },
                );
            }
            continue;
        }

        if !caps.client {
            continue;
        }

        let Ok(agent) = state
            .fleet
            .agents
            .find_live_in_tenant(tenant_id, agent_id)
            .await
        else {
            continue;
        };
        if affected_users.is_some_and(|f| !f.contains(&agent.owner_user_id)) {
            continue;
        }
        let client_region_code =
            resolve_agent_client_region_code(state, tenant_id, &agent, node.as_ref(), None).await;
        if let Ok(topo) = build_topology_for_user(
            state,
            tenant_id,
            agent.owner_user_id,
            false,
            false,
            client_region_code,
        )
        .await
        {
            let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                agent_id,
                tenant_id,
                ServerMsg::VpnTopology {
                    payload: Box::new(topo),
                },
            );
        }
    }
}

/// Push the latest declarative [`VpnGatewayConfig`] to one locally-connected
/// VPN-capable gateway agent.
pub async fn push_gateway_config_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) -> bool {
    let Ok(Some(cfg)) = state.vpn.find_gateway_config(tenant_id, agent_id).await else {
        return false;
    };
    let Ok(payload) = build_gateway_config_payload(state, tenant_id, &cfg).await else {
        return false;
    };
    state
        .fleet
        .rc_hub
        .send_vpn_to_agent_in_tenant(
            agent_id,
            tenant_id,
            ServerMsg::VpnGatewayConfig {
                payload: Box::new(payload),
            },
        )
        .is_ok()
}

/// Push a revisioned empty `ServerMsg::VpnNodeAuthTable` (`role = None`) to a
/// node demoted to `VpnNodeRole::None` on THIS pod AND across all cluster pods
/// so its ingress listeners stop immediately (`stop_all()`) and any final Exit
/// usage delta flushes cleanly.
pub async fn push_demoted_node_auth_table_cluster(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
    agent_id: ObjectId,
    revision: u64,
) {
    push_demoted_node_auth_table_local(state, tenant_id, node_id, agent_id, revision);
    let payload = serde_json::json!({
        "tenant_id": tenant_id.to_hex(),
        "scope": "demote_node",
        "agent_id": agent_id.to_hex(),
        "node_id": node_id.to_hex(),
        "revision": revision,
    });
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(&state.core, "vpn_sync", payload).await;
}

fn push_demoted_node_auth_table_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
    agent_id: ObjectId,
    revision: u64,
) {
    let table = build_demoted_empty_node_auth_table(tenant_id, node_id, revision, now_unix_ms());
    let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
        agent_id,
        tenant_id,
        ServerMsg::VpnNodeAuthTable {
            payload: Box::new(table),
        },
    );
}

/// Apply VPN fan-out on THIS pod immediately AND publish a `"vpn_sync"` Redis
/// `ctrl` event so every other pod in the cluster pushes fresh state to its
/// locally connected sockets too.
pub async fn notify_vpn_sync(
    state: &NetworkState,
    tenant_id: ObjectId,
    scope: &str,
    affected_users: Option<&[ObjectId]>,
    agent_id: Option<ObjectId>,
) {
    let user_set: Option<HashSet<ObjectId>> =
        affected_users.map(|u| u.iter().copied().collect());
    apply_vpn_sync_local(state, tenant_id, scope, user_set.as_ref(), agent_id).await;

    let mut payload = serde_json::json!({
        "tenant_id": tenant_id.to_hex(),
        "scope": scope,
    });
    if let Some(users) = affected_users {
        payload["user_ids"] = serde_json::json!(
            users.iter().map(|id| id.to_hex()).collect::<Vec<_>>()
        );
    }
    if let Some(aid) = agent_id {
        payload["agent_id"] = serde_json::json!(aid.to_hex());
    }
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(&state.core, "vpn_sync", payload).await;
}

async fn apply_vpn_sync_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    scope: &str,
    user_set: Option<&HashSet<ObjectId>>,
    agent_id: Option<ObjectId>,
) {
    match scope {
        "auth" => {
            push_node_auth_tables_local(state, tenant_id).await;
        }
        "topology" => {
            push_topology_for_users_local(state, tenant_id, user_set).await;
        }
        "gateway" => {
            if let Some(aid) = agent_id {
                let _ = push_gateway_config_local(state, tenant_id, aid).await;
            }
        }
        _ => {
            push_node_auth_tables_local(state, tenant_id).await;
            push_topology_for_users_local(state, tenant_id, user_set).await;
            if let Some(aid) = agent_id {
                let _ = push_gateway_config_local(state, tenant_id, aid).await;
            }
        }
    }
}

/// Spawn the background cross-pod `"vpn_sync"` applier registered into `Hub`.
pub fn spawn_sync_applier(state: NetworkState, mut rx: mpsc::Receiver<serde_json::Value>) {
    tokio::spawn(async move {
        while let Some(ctrl) = rx.recv().await {
            // Guard against cross-database contamination when sibling DBs share Redis.
            if let Some(db) = ctrl.get("db").and_then(|v| v.as_str())
                && db != state.db.name()
            {
                continue;
            }
            let Some(tid) = ctrl
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            else {
                continue;
            };
            let scope = ctrl.get("scope").and_then(|v| v.as_str()).unwrap_or("all");
            let user_set: Option<HashSet<ObjectId>> = ctrl
                .get("user_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().and_then(|s| ObjectId::parse_str(s).ok()))
                        .collect()
                });
            let aid = ctrl
                .get("agent_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok());
            debug!(tenant = %tid, scope, ?aid, "vpn: applying cross-pod vpn_sync");
            if scope == "demote_node" {
                if let (Some(aid), Some(nid)) = (
                    aid,
                    ctrl.get("node_id")
                        .and_then(|v| v.as_str())
                        .and_then(|s| ObjectId::parse_str(s).ok()),
                ) {
                    let rev = ctrl.get("revision").and_then(|v| v.as_u64()).unwrap_or(1);
                    push_demoted_node_auth_table_local(&state, tid, nid, aid, rev);
                }
                continue;
            }
            apply_vpn_sync_local(&state, tid, scope, user_set.as_ref(), aid).await;
        }
    });
}

/// Called on agent WS connect (`NetworkAgentSocket::hello`):
/// 1. Hydrates `Hub::set_agent_vpn_caps` from the persisted `Agent.capabilities.vpn`.
/// 2. Stops immediately if `vpn: None` (older agents never receive `rc:vpn.*`).
/// 3. Rejects temporary/invited devices unconditionally.
/// 4. Pushes `VpnNodeAuthTable` if Entry/Exit, `VpnGatewayConfig` if router gateway
///    (reconciling on first connect or whenever `applied_rev < desired_rev`), and
///    `VpnTopology` if VPN client.
pub async fn reconcile_agent_on_connect(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) {
    let Ok(agent) = state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, agent_id)
        .await
    else {
        return;
    };
    let vpn_caps = agent.capabilities.vpn.clone();
    state
        .fleet
        .rc_hub
        .set_agent_vpn_caps(agent_id, vpn_caps.clone());

    let Some(vpn_caps) = vpn_caps else {
        // Pre-VPN agent: NEVER push unsupported `rc:vpn.*` frames.
        return;
    };

    // Invited/temporary devices unconditionally receive no VPN grants/configs.
    if meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return;
    }
    let node = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await
        .ok()
        .flatten();
    if node.as_ref().is_some_and(|n| n.temporary.is_some()) {
        return;
    }

    // 1. Entry/Exit node auth table.
    if let Some(ref n) = node
        && n.vpn_role.is_active()
        && let (Ok(secret), Ok(live_nodes), Ok(members)) = (
            load_tenant_secret(state, tenant_id).await,
            state.vpn.list_live_nodes_for_tenant(tenant_id).await,
            load_tenant_member_contexts(state, tenant_id).await,
        )
    {
        let policies = state
            .vpn
            .list_transit_policies(tenant_id)
            .await
            .unwrap_or_default();
        let revision = state
            .vpn
            .current_tenant_vpn_revision(tenant_id)
            .await
            .unwrap_or(1);
        let temp_agents = collect_temporary_agent_ids(state, tenant_id, &live_nodes).await;
        let active_agents = state
            .fleet
            .agents
            .list_all_active_for_tenant(tenant_id)
            .await
            .unwrap_or_default();
        let caps_by_agent = build_caps_map(state, &active_agents);
        if let Some(table) = build_node_auth_table_pure_with_policies(
            tenant_id,
            n,
            revision,
            &secret,
            now_unix_ms(),
            &members,
            &live_nodes,
            &temp_agents,
            &caps_by_agent,
            &policies,
        ) {
            let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                agent_id,
                tenant_id,
                ServerMsg::VpnNodeAuthTable {
                    payload: Box::new(table),
                },
            );
        }
    } else if let Some(ref n) = node
        && !n.vpn_role.is_active()
        && (vpn_caps.entry || vpn_caps.exit)
        && let Some(nid) = n.id
    {
        // P1-12: if an ingress-capable node was demoted to `None` while offline
        // (or reconnected mid-demotion), send a revisioned empty table so it
        // immediately stops any stale ingress listeners and flushes Exit usage.
        let revision = state
            .vpn
            .current_tenant_vpn_revision(tenant_id)
            .await
            .unwrap_or(1);
        push_demoted_node_auth_table_local(state, tenant_id, nid, agent_id, revision);
    }

    // 2. Remote router gateway declarative reconciliation (first connect or lag).
    if let Ok(Some(cfg)) = state.vpn.find_gateway_config(tenant_id, agent_id).await {
        if should_reconcile_gateway_on_connect(&cfg, true)
            && let Ok(payload) = build_gateway_config_payload(state, tenant_id, &cfg).await
        {
            info!(
                tenant = %tenant_id,
                agent = %agent_id,
                desired_rev = cfg.desired_rev,
                applied_rev = cfg.applied_rev,
                "vpn: reconciling router gateway desired config on reconnect"
            );
            let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                agent_id,
                tenant_id,
                ServerMsg::VpnGatewayConfig {
                    payload: Box::new(payload),
                },
            );
        }
        return;
    }

    // 3. Regular VPN client topology push on connect.
    if vpn_caps.client {
        let client_region_code =
            resolve_agent_client_region_code(state, tenant_id, &agent, node.as_ref(), None).await;
        if let Ok(topo) = build_topology_for_user(
            state,
            tenant_id,
            agent.owner_user_id,
            false,
            false,
            client_region_code,
        )
        .await
        {
            let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                agent_id,
                tenant_id,
                ServerMsg::VpnTopology {
                    payload: Box::new(topo),
                },
            );
        }
    }
}

/// Change-detection result for an Entry/Exit node's self-reported live endpoints
/// and `vpn_flow_port` received in `ClientMsg::VpnGatewayStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportedEndpointDiff {
    pub endpoints_changed: bool,
    pub flow_port_changed: bool,
    pub public_host_changed: bool,
}

impl ReportedEndpointDiff {
    pub fn any_changed(self) -> bool {
        self.endpoints_changed || self.flow_port_changed || self.public_host_changed
    }

    /// Determine which `notify_vpn_sync` scope to broadcast when reported metadata changes.
    ///
    /// Whenever a node's `vpn_flow_port` changes (or an Exit/Both node's ingress endpoints
    /// change), we MUST push BOTH refreshed `VpnNodeAuthTable` (so Entry nodes immediately
    /// update `allowed_exit_addrs`) AND `VpnTopology` via scope `"all"`.
    /// When nothing changed, returns `None` to prevent WS status/auth ping-pong loops.
    pub fn sync_scope(self, node_role: VpnNodeRole) -> Option<&'static str> {
        if !self.any_changed() {
            return None;
        }
        if self.flow_port_changed || (self.endpoints_changed && node_role.is_exit()) {
            Some("all")
        } else {
            Some("topology")
        }
    }
}

/// Compare incoming self-reported ingress metadata against the currently persisted `OverlayNode`.
pub fn diff_reported_vpn_endpoints(
    prev: Option<&OverlayNode>,
    vpn_endpoints: &[VpnIngressEndpointSpec],
    vpn_flow_port: Option<u16>,
    vpn_public_host: Option<&str>,
) -> ReportedEndpointDiff {
    let endpoints_changed =
        !vpn_endpoints.is_empty() && prev.is_none_or(|p| p.vpn_endpoints != vpn_endpoints);
    let flow_port_changed =
        vpn_flow_port.is_some() && prev.is_none_or(|p| p.vpn_flow_port != vpn_flow_port);
    let trimmed_host = vpn_public_host.map(str::trim).filter(|s| !s.is_empty());
    let public_host_changed = trimmed_host
        .is_some_and(|h| prev.is_none_or(|p| p.vpn_public_host.as_deref() != Some(h)));
    ReportedEndpointDiff {
        endpoints_changed,
        flow_port_changed,
        public_host_changed,
    }
}

/// Handle `ClientMsg::VpnGatewayStatus` reported by an authenticated agent WS.
#[allow(clippy::too_many_arguments)]
pub async fn handle_gateway_status(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    applied_rev: u64,
    apply_state: VpnGatewayApplyState,
    apply_error: Option<String>,
    active_paths: Vec<VpnActivePathInfo>,
    live_caps: Option<VpnCaps>,
    vpn_endpoints: Vec<VpnIngressEndpointSpec>,
    vpn_flow_port: Option<u16>,
    vpn_public_host: Option<String>,
) {
    if meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        warn!(agent = %agent_id, "vpn: ignoring gateway_status from temporary invited agent");
        return;
    }

    if let Some(ref caps) = live_caps {
        state
            .fleet
            .rc_hub
            .set_agent_vpn_caps(agent_id, Some(caps.clone()));
    }

    if applied_rev > 0 || !active_paths.is_empty() || live_caps.is_some() {
        let paths_db: Vec<VpnActivePathRecord> =
            active_paths.into_iter().map(active_path_to_db).collect();
        let caps_db = live_caps.map(vpn_caps_to_db);
        if let Err(e) = state
            .vpn
            .record_gateway_applied_status(
                tenant_id,
                agent_id,
                applied_rev,
                apply_state_to_db(apply_state),
                apply_error,
                paths_db,
                caps_db,
            )
            .await
        {
            warn!(tenant = %tenant_id, agent = %agent_id, %e, "vpn: failed to record gateway status");
        }
    }

    // Entry/Exit self-reported live public ingress endpoints & MHVF1 flow port.
    if !vpn_endpoints.is_empty() || vpn_flow_port.is_some() || vpn_public_host.is_some() {
        let prev_node = state
            .overlay_nodes
            .find_live_by_agent(tenant_id, agent_id)
            .await
            .ok()
            .flatten();
        let diff = diff_reported_vpn_endpoints(
            prev_node.as_ref(),
            &vpn_endpoints,
            vpn_flow_port,
            vpn_public_host.as_deref(),
        );
        if diff.any_changed() {
            match state
                .vpn
                .update_node_reported_vpn_endpoints(
                    tenant_id,
                    agent_id,
                    &vpn_endpoints,
                    vpn_flow_port,
                    vpn_public_host.as_deref(),
                )
                .await
            {
                Ok(Some(updated)) => {
                    if let Some(scope) = diff.sync_scope(updated.vpn_role) {
                        notify_vpn_sync(state, tenant_id, scope, None, None).await;
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(tenant = %tenant_id, agent = %agent_id, %e, "vpn: failed to persist reported ingress endpoints");
                }
            }
        }
    }
}

/// Handle `ClientMsg::VpnUsageReport` (`"rc:vpn.usage_report"`) reported periodically
/// (~30 s) by an authenticated Entry/Exit node:
/// 1. Looks up the reporting node's `vpn_traffic_multiplier` (default `1.0`).
/// 2. Tracks active client IPs per `(tenant_id, user_id)` in a 120 s sliding window.
/// 3. Auto-checks monthly billing reset, atomically `$inc`s `traffic_used_bytes` by
///    `((tx + rx) as f64 * multiplier).round() as u64`.
/// 4. If any account transitions into `traffic_used_bytes >= traffic_quota_bytes`,
///    bumps `credential_rev` and immediately refans `VpnNodeAuthTable` (`quota_exceeded = true`)
///    and `VpnTopology` across all pods so Entry/Exit nodes cut off exhausted accounts!
pub async fn handle_usage_report(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    node_id: String,
    period_ms: u64,
    records: Vec<VpnUserUsageDelta>,
) {
    if records.is_empty() {
        return;
    }
    if meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        warn!(agent = %agent_id, "vpn: ignoring usage_report from temporary invited agent");
        return;
    }

    let Ok(Some(node)) = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await
    else {
        debug!(tenant = %tenant_id, agent = %agent_id, %node_id, "vpn: usage_report from agent without live overlay node");
        return;
    };
    if node.temporary.is_some() {
        debug!(tenant = %tenant_id, agent = %agent_id, "vpn: ignoring usage_report from temporary node");
        return;
    }

    let now_ms = now_unix_ms() as i64;
    let billing_multiplier = node.id.and_then(|nid| {
        resolve_usage_billing_for_node(
            nid,
            node.vpn_role,
            node.vpn_traffic_multiplier,
            &EXIT_DEMOTION_GRACE,
            now_ms,
        )
    });
    if !node.vpn_role.is_active() && billing_multiplier.is_none() {
        debug!(tenant = %tenant_id, agent = %agent_id, "vpn: ignoring usage_report from non-active node without pending exit demotion grace");
        return;
    }

    let mut sync_users: Vec<ObjectId> = Vec::new();
    for rec in records {
        let Ok(uid) = ObjectId::parse_str(rec.user_id.trim()) else {
            continue;
        };
        if !rec.active_client_ips.is_empty() && node.vpn_role.is_active() {
            ACTIVE_DEVICES.record_ips(tenant_id, uid, &rec.active_client_ips, now_ms);
        }
        // Single-boundary billing: charge traffic bytes ONCE at the authoritative Exit
        // egress boundary (or during the 120 s Exit-demotion grace window for its final
        // buffered Exit flush, using the originating pre-demotion multiplier).
        let Some(multiplier) = billing_multiplier else {
            continue;
        };
        let billed = compute_billed_bytes(rec.tx_bytes, rec.rx_bytes, multiplier);
        if billed == 0 {
            continue;
        }
        match state
            .vpn
            .record_traffic_usage(tenant_id, uid, billed, now_ms)
            .await
        {
            Ok(outcome) => {
                if outcome.newly_exceeded_quota {
                    info!(
                        tenant = %tenant_id,
                        user = %uid,
                        used = outcome.grant.traffic_used_bytes,
                        quota = ?outcome.grant.traffic_quota_bytes,
                        multiplier,
                        period_ms,
                        "vpn: account exhausted monthly traffic quota — revoking & refanning auth tables"
                    );
                    sync_users.push(uid);
                } else if outcome.period_was_reset {
                    sync_users.push(uid);
                }
            }
            Err(e) => {
                warn!(tenant = %tenant_id, user = %uid, %e, "vpn: failed to record traffic usage");
            }
        }
    }

    if !sync_users.is_empty() {
        sync_users.sort();
        sync_users.dedup();
        let _ = state.overlay_networks.get_or_create(tenant_id).await;
        let _ = state.vpn.bump_tenant_vpn_revision(tenant_id).await;
        notify_vpn_sync(state, tenant_id, "all", Some(&sync_users), None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::DateTime;
    use meshharbor_remote_control::models::{TemporaryMark, VpnNodeRole, VpnNodeSecretConfig};

    fn mk_vpn_node(
        tenant_id: ObjectId,
        name: &str,
        overlay_ip: &str,
        role: VpnNodeRole,
        region: Option<&str>,
        temporary: bool,
    ) -> OverlayNode {
        let now = DateTime::now();
        OverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            id: Some(ObjectId::new()),
            tenant_id,
            node_ref: NodeRef::Agent {
                agent_id: ObjectId::new(),
            },
            network_id: ObjectId::new(),
            machine_id: format!("m-{name}"),
            name: name.to_string(),
            overlay_ip: overlay_ip.to_string(),
            wg_public_key: "pub".to_string(),
            key_epoch: 0,
            retired_wg_keys: vec![],
            key_issued_at: Some(now),
            key_ttl_secs: None,
            key_expires_at: None,
            key_revoked_at: None,
            reauth_required: false,
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            caps: None,
            caps_measured_at: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: true,
            supports_forced_derp: false,
            supports_server_relay_strategy: false,
            supports_derp_floor: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            advertised_routes: vec![],
            approved_routes: vec![],
            routes_zone: None,
            is_exit_node: false,
            route_offer_withheld: None,
            applied_auth_revision: 0,
            applied_netmap_epoch: 0,
            applied_auth_at: None,
            vpn_role: role,
            vpn_region: region.map(str::to_string),
            vpn_region_label: region.map(|r| format!("Region {r}")),
            vpn_public_host: Some(format!("{name}.example.com")),
            vpn_flow_port: Some(41650),
            vpn_endpoints: vec![VpnIngressEndpointSpec {
                protocol: "vless_reality".into(),
                port: 8443,
                public_key: Some("pub-x25519".into()),
                short_id: Some("1234".into()),
                sni: Some("www.apple.com".into()),
                obfs: None,
                obfs_password: None,
                cipher: None,
            }],
            vpn_node_secret_config: Some(VpnNodeSecretConfig {
                reality_private_key: Some("TOP_SECRET_PRIV_KEY".into()),
                ss2022_server_psk: Some("TOP_SECRET_SS2022_PSK".into()),
                hysteria2_obfs_password: None,
                enabled_protocols: vec!["vless_reality".into()],
            }),
            vpn_traffic_multiplier: 1.0,
            status: AgentStatus::Online,
            last_seen_at: now,
            created_at: now,
            updated_at: now,
            temporary: temporary.then(|| TemporaryMark {
                feature_grants: vec![],
                ssh_port: None,
                invite_id: ObjectId::new(),
                inviter_user_id: ObjectId::new(),
                allow_role_ids: vec![],
                also_user_ids: vec![],
            }),
            deleted_at: None,
        }
    }

    #[test]
    fn admin_auto_all_access_and_non_admin_dual_dimension_rbac() {
        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let admin_user = ObjectId::new();
        let manager_user = ObjectId::new();
        let normal_user = ObjectId::new();
        let ungranted_user = ObjectId::new();
        let secret = [0x99u8; 32];
        let now_ms = 1_750_000_000_000;

        assert!(is_vpn_admin(owner, owner, 0));
        assert!(is_vpn_admin(owner, admin_user, permissions::ADMINISTRATOR));
        assert!(is_vpn_admin(owner, manager_user, permissions::MANAGE_AGENTS));
        assert!(!is_vpn_admin(owner, normal_user, permissions::REMOTE_CONTROL));

        let jp_exit = mk_vpn_node(tid, "jp-exit", "100.64.0.10", VpnNodeRole::Exit, Some("JP"), false);
        let us_exit = mk_vpn_node(tid, "us-exit", "100.64.0.11", VpnNodeRole::Exit, Some("US"), false);
        let hk_entry = mk_vpn_node(tid, "hk-entry", "100.64.0.12", VpnNodeRole::Entry, Some("HK"), false);
        let sg_both = mk_vpn_node(tid, "sg-both", "100.64.0.13", VpnNodeRole::Both, Some("SG"), false);
        let temp_exit = mk_vpn_node(tid, "guest-exit", "100.64.0.14", VpnNodeRole::Exit, Some("XX"), true);

        let nodes = vec![
            jp_exit.clone(),
            us_exit.clone(),
            hk_entry.clone(),
            sg_both.clone(),
            temp_exit.clone(),
        ];

        // 1. Admin gets ALL non-temporary exits (jp, us, sg) and ALL non-temp entries (hk, sg),
        //    allow_direct_exit = true, without any explicit grant row.
        let admin_topo = build_topology_payload_pure(
            tid,
            admin_user,
            true,
            false,
            &secret,
            now_ms,
            None,
            &nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
        );
        assert!(admin_topo.is_admin);
        assert!(admin_topo.allow_direct_exit);
        assert_eq!(admin_topo.exits.len(), 3);
        assert_eq!(admin_topo.entries.len(), 2);
        assert!(!admin_topo.user_vpn_token.is_empty());
        // Secret config MUST NEVER appear in serialized VpnTopology JSON.
        let serialized_topo = serde_json::to_string(&admin_topo).unwrap();
        assert!(!serialized_topo.contains("TOP_SECRET_PRIV_KEY"));
        assert!(!serialized_topo.contains("TOP_SECRET_SS2022_PSK"));

        // 2. Non-admin with NO grant row defaults to ZERO exits, ZERO entries, allow_direct_exit=false, empty token.
        let empty_topo = build_topology_payload_pure(
            tid,
            ungranted_user,
            false,
            false,
            &secret,
            now_ms,
            None,
            &nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
        );
        assert!(!empty_topo.is_admin);
        assert!(!empty_topo.allow_direct_exit);
        assert!(empty_topo.exits.is_empty());
        assert!(empty_topo.entries.is_empty());
        assert!(empty_topo.user_vpn_token.is_empty());

        // 3. Non-admin with scoped dual-dimension grant (only jp_exit + hk_entry, direct=false).
        let grant = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: normal_user,
            allowed_exit_node_ids: vec![jp_exit.id.unwrap()],
            allowed_entry_node_ids: vec![hk_entry.id.unwrap()],
            allow_direct_exit: false,
            credential_rev: 4,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms: None,
            suspended: false,
            updated_by: owner,
            updated_at: DateTime::now(),
        };
        let scoped_topo = build_topology_payload_pure(
            tid,
            normal_user,
            false,
            false,
            &secret,
            now_ms,
            Some(&grant),
            &nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
        );
        assert!(!scoped_topo.allow_direct_exit);
        assert_eq!(scoped_topo.exits.len(), 1);
        assert_eq!(scoped_topo.exits[0].node_id, jp_exit.id.unwrap().to_hex());
        assert_eq!(scoped_topo.entries.len(), 1);
        assert_eq!(scoped_topo.entries[0].node_id, hk_entry.id.unwrap().to_hex());
        assert_eq!(scoped_topo.credential_rev, 4);
        assert!(!scoped_topo.user_vpn_token.is_empty());
    }

    #[test]
    fn temporary_devices_receive_unconditionally_empty_topology() {
        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let secret = [0x55u8; 32];
        let jp_exit = mk_vpn_node(tid, "jp-exit", "100.64.0.10", VpnNodeRole::Both, Some("JP"), false);

        // Even if the underlying user were an admin, a temporary/invited device gets ZERO access.
        let topo = build_topology_payload_pure(
            tid,
            owner,
            true,
            true,
            &secret,
            1_750_000_000_000,
            None,
            &[jp_exit],
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
        );
        assert!(!topo.is_admin);
        assert!(!topo.allow_direct_exit);
        assert!(topo.exits.is_empty());
        assert!(topo.entries.is_empty());
        assert!(topo.regions.is_empty());
        assert!(topo.transit_policies.is_empty());
        assert!(topo.user_vpn_token.is_empty());
        assert_eq!(topo.credential_rev, 0);
        assert_eq!(topo.expires_at_ms, 0);
    }

    #[test]
    fn transit_policy_entry_intersection_prevents_escalation() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let admin = ObjectId::new();
        let secret = [0x11u8; 32];

        let jp_exit = mk_vpn_node(tid, "jp-exit", "100.64.0.10", VpnNodeRole::Exit, Some("JP"), false);
        let us_exit = mk_vpn_node(tid, "us-exit", "100.64.0.11", VpnNodeRole::Exit, Some("US"), false);
        let hk_entry = mk_vpn_node(tid, "hk-entry", "100.64.0.12", VpnNodeRole::Entry, Some("HK"), false);
        let cn_entry = mk_vpn_node(tid, "cn-entry", "100.64.0.13", VpnNodeRole::Entry, Some("CN"), false);

        // User is ONLY granted jp_exit and hk_entry (NOT cn_entry, NOT us_exit, direct=false).
        let grant = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![jp_exit.id.unwrap()],
            allowed_entry_node_ids: vec![hk_entry.id.unwrap()],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms: None,
            suspended: false,
            updated_by: admin,
            updated_at: DateTime::now(),
        };

        // Tenant policy pins BOTH hk_entry and cn_entry (ungranted!) on jp_exit,
        // plus a second policy on us_exit (ungranted exit!),
        // plus a third DirectOnly policy (contradicts allow_direct_exit=false!).
        let policies = vec![
            VpnTransitPolicy {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                target_exit_node_id: Some(jp_exit.id.unwrap()),
                target_user_id: None,
                mode: VpnTransitModeDb::PinChain,
                pinned_entry_node_ids: vec![hk_entry.id.unwrap(), cn_entry.id.unwrap()],
                protocol_order: vec!["vless_reality".into(), "hysteria2".into()],
                forbid_direct_udp: true,
                transit_chains: vec![],
                fallback_to_auto: true,
                revision: 2,
                updated_by: admin,
                updated_at: DateTime::now(),
            },
            VpnTransitPolicy {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                target_exit_node_id: Some(us_exit.id.unwrap()),
                target_user_id: None,
                mode: VpnTransitModeDb::PinChain,
                pinned_entry_node_ids: vec![cn_entry.id.unwrap()],
                protocol_order: vec![],
                forbid_direct_udp: false,
                transit_chains: vec![],
                fallback_to_auto: true,
                revision: 1,
                updated_by: admin,
                updated_at: DateTime::now(),
            },
            VpnTransitPolicy {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                target_exit_node_id: None,
                target_user_id: Some(uid),
                mode: VpnTransitModeDb::DirectOnly,
                pinned_entry_node_ids: vec![],
                protocol_order: vec![],
                forbid_direct_udp: false,
                transit_chains: vec![],
                fallback_to_auto: true,
                revision: 1,
                updated_by: admin,
                updated_at: DateTime::now(),
            },
        ];

        let topo = build_topology_payload_pure(
            tid,
            uid,
            false,
            false,
            &secret,
            1_750_000_000_000,
            Some(&grant),
            &[jp_exit.clone(), us_exit, hk_entry.clone(), cn_entry],
            &HashSet::new(),
            &HashMap::new(),
            &policies,
            None,
            vec![],
        );

        // Policy targeting ungranted us_exit MUST be omitted.
        assert_eq!(topo.transit_policies.len(), 2);
        let jp_pol = topo
            .transit_policies
            .iter()
            .find(|p| p.target_exit_node_id == Some(jp_exit.id.unwrap().to_hex()))
            .expect("jp policy kept");
        // cn_entry MUST be stripped from pinned_entry_node_ids!
        assert_eq!(jp_pol.pinned_entry_node_ids, vec![hk_entry.id.unwrap().to_hex()]);
        // DirectOnly policy MUST NOT contradict allow_direct_exit=false.
        let user_pol = topo
            .transit_policies
            .iter()
            .find(|p| p.target_user_id == Some(uid.to_hex()))
            .expect("user policy kept");
        assert_eq!(user_pol.mode, VpnTransitMode::Auto);
    }

    #[test]
    fn credential_revocation_updates_node_auth_table_and_drops_revoked_exits() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let admin = ObjectId::new();
        let secret = [0x77u8; 32];
        let now_ms = 1_750_000_000_000;

        let jp_exit = mk_vpn_node(tid, "jp-exit", "100.64.0.10", VpnNodeRole::Exit, Some("JP"), false);
        let hk_entry = mk_vpn_node(tid, "hk-entry", "100.64.0.12", VpnNodeRole::Entry, Some("HK"), false);
        let nodes = vec![jp_exit.clone(), hk_entry.clone()];

        let grant_v1 = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![jp_exit.id.unwrap()],
            allowed_entry_node_ids: vec![hk_entry.id.unwrap()],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms: None,
            suspended: false,
            updated_by: admin,
            updated_at: DateTime::now(),
        };
        let topo_v1 = build_topology_payload_pure(
            tid,
            uid,
            false,
            false,
            &secret,
            now_ms,
            Some(&grant_v1),
            &nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
        );
        let table_v1 = build_node_auth_table_pure(
            tid,
            &hk_entry,
            1,
            &secret,
            now_ms,
            &[TenantMemberVpnContext {
                user_id: uid,
                is_admin: false,
                grant: Some(grant_v1.clone()),
            }],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        use meshharbor_services::dao::vpn::vpn_token_sha256_hex;
        assert_eq!(table_v1.entries.len(), 1);
        assert_eq!(
            table_v1.entries[0].token_sha256,
            vpn_token_sha256_hex(&topo_v1.user_vpn_token)
        );
        assert!(!table_v1.entries[0].allow_direct_exit);
        assert!(table_v1.entries[0].vless_uuid_hex.as_ref().is_some_and(|s| s.len() == 32));
        assert!(table_v1.entries[0].hy2_auth_token.as_ref().is_some_and(|s| s.len() == 64));
        assert_eq!(
            table_v1.entries[0].allowed_exit_ids,
            vec![jp_exit.id.unwrap().to_hex()]
        );
        assert_eq!(table_v1.entries[0].allowed_exit_ips, vec!["100.64.0.10"]);
        // Node-private secret config IS delivered to the owning node itself.
        assert!(table_v1.node_secret_config.is_some());

        // Revoke by bumping credential_rev to 2 -> old token hash no longer matches current OR prev!
        let mut grant_v2 = grant_v1;
        grant_v2.credential_rev = 2;
        let table_v2 = build_node_auth_table_pure(
            tid,
            &hk_entry,
            2,
            &secret,
            now_ms,
            &[TenantMemberVpnContext {
                user_id: uid,
                is_admin: false,
                grant: Some(grant_v2),
            }],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        let old_hash = vpn_token_sha256_hex(&topo_v1.user_vpn_token);
        assert_ne!(table_v2.entries[0].token_sha256, old_hash);
        assert_ne!(
            table_v2.entries[0].prev_token_sha256.as_deref(),
            Some(old_hash.as_str())
        );
    }

    #[test]
    fn gateway_permissions_and_desired_applied_convergence() {
        let owner = ObjectId::new();
        let admin = ObjectId::new();
        let user_a = ObjectId::new();
        let user_b = ObjectId::new();

        // Shared org router (personal_access_owner_id = None): admin allowed, non-admin denied.
        assert!(can_manage_vpn_gateway(
            owner,
            admin,
            permissions::MANAGE_AGENTS,
            user_a,
            None,
            false
        ));
        assert!(!can_manage_vpn_gateway(
            owner,
            user_a,
            permissions::REMOTE_CONTROL,
            user_a,
            None,
            false
        ));
        // Personal-only router owned by user_a: user_a allowed, user_b denied, temporary denied.
        assert!(can_manage_vpn_gateway(
            owner,
            user_a,
            permissions::REMOTE_CONTROL,
            user_a,
            Some(user_a),
            false
        ));
        assert!(!can_manage_vpn_gateway(
            owner,
            user_b,
            permissions::REMOTE_CONTROL,
            user_a,
            Some(user_a),
            false
        ));
        assert!(!can_manage_vpn_gateway(
            owner,
            admin,
            permissions::ADMINISTRATOR,
            user_a,
            Some(user_a),
            true
        ));

        // Desired vs applied convergence checks.
        let mut cfg = VpnGatewayConfig {
            id: Some(ObjectId::new()),
            tenant_id: ObjectId::new(),
            agent_id: ObjectId::new(),
            desired_rev: 3,
            enabled: true,
            gateway_mode: VpnGatewayModeDb::RouterMix,
            route_mode: VpnRouteModeDb::Rule,
            template_preset: "full".into(),
            group_selections: BTreeMap::new(),
            custom_rules: vec![],
            lan_fail_policy: VpnLanFailPolicyDb::AvailabilityFirst,
            cn_bypass: true,
            ipv6_redir: false,
            adblock_enabled: false,
            dns_port: 5353,
            allow_lan_proxy: true,
            entitlement_user_id: owner,
            applied_rev: 2,
            apply_state: VpnGatewayApplyStateDb::Pending,
            apply_error: None,
            applied_at: None,
            active_paths: vec![],
            live_caps: None,
            updated_by: owner,
            updated_at: DateTime::now(),
        };
        assert!(should_reconcile_gateway_on_connect(&cfg, false));
        assert!(gateway_applied_rev_is_monotonic(2, 3));
        assert!(!gateway_applied_rev_is_monotonic(3, 2));

        // Once applied_rev catches up to desired_rev and state is Applied:
        cfg.applied_rev = 3;
        cfg.apply_state = VpnGatewayApplyStateDb::Applied;
        assert!(!should_reconcile_gateway_on_connect(&cfg, false));
        // Still reconciles on first connect after router reboot!
        assert!(should_reconcile_gateway_on_connect(&cfg, true));
    }

    #[test]
    fn xboard_quota_multiplier_billing_reset_and_active_device_tracker() {
        use chrono::{TimeZone, Utc};

        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let admin_uid = ObjectId::new();
        let secret = [0x33u8; 32];

        let mut iplc_exit =
            mk_vpn_node(tid, "sh-jp-iplc", "100.64.0.20", VpnNodeRole::Exit, Some("JP"), false);
        iplc_exit.vpn_traffic_multiplier = 3.0;
        let nodes = vec![iplc_exit.clone()];

        let feb_period_start = Utc
            .with_ymd_and_hms(2026, 2, 15, 0, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        let mar_14_ms = Utc
            .with_ymd_and_hms(2026, 3, 14, 12, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis() as u64;
        let mar_15_ms = Utc
            .with_ymd_and_hms(2026, 3, 15, 0, 1, 0)
            .single()
            .unwrap()
            .timestamp_millis() as u64;

        let mut grant = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![iplc_exit.id.unwrap()],
            allowed_entry_node_ids: vec![],
            allow_direct_exit: true,
            credential_rev: 2,
            speed_limit_mbps: Some(50),
            traffic_quota_bytes: Some(1_000_000),
            traffic_used_bytes: 400_000,
            traffic_reset_day: 15,
            traffic_period_start_ms: feb_period_start,
            device_limit: Some(3),
            max_concurrent_flows: None, // Non-admin defaults to 256!
            expires_at_ms: Some(mar_15_ms as i64 + 86_400_000),
            suspended: false,
            updated_by: admin_uid,
            updated_at: DateTime::now(),
        };

        // 1. Before reset day (Mar 14): 600_000 remaining billed bytes -> 200_000 raw bytes on 3.0x IPLC node!
        let topo = build_topology_payload_pure_with_devices(
            tid,
            uid,
            false,
            false,
            &secret,
            mar_14_ms,
            Some(&grant),
            &nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
            2,
            None,
        );
        assert_eq!(topo.exits[0].traffic_multiplier, 3.0);
        let usage = topo.usage.as_ref().expect("usage summary present");
        assert_eq!(usage.speed_limit_mbps, Some(50));
        assert_eq!(usage.traffic_quota_bytes, Some(1_000_000));
        assert_eq!(usage.traffic_used_bytes, 400_000);
        assert_eq!(usage.active_devices, 2);
        assert_eq!(usage.max_concurrent_flows, Some(256));
        assert!(!usage.quota_exceeded);

        let table = build_node_auth_table_pure(
            tid,
            &iplc_exit,
            1,
            &secret,
            mar_14_ms,
            &[
                TenantMemberVpnContext {
                    user_id: uid,
                    is_admin: false,
                    grant: Some(grant.clone()),
                },
                TenantMemberVpnContext {
                    user_id: admin_uid,
                    is_admin: true,
                    grant: None,
                },
            ],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        let member_entry = table
            .entries
            .iter()
            .find(|e| e.user_id == uid.to_hex())
            .unwrap();
        assert_eq!(member_entry.speed_limit_mbps, Some(50));
        assert_eq!(member_entry.remaining_quota_bytes, Some(200_000));
        assert_eq!(member_entry.device_limit, Some(3));
        assert_eq!(member_entry.max_concurrent_flows, Some(256));
        assert!(!member_entry.quota_exceeded);
        assert!(!member_entry.suspended);

        // Admin entry defaults to unlimited concurrent flows (`None`)!
        let admin_entry = table
            .entries
            .iter()
            .find(|e| e.user_id == admin_uid.to_hex())
            .unwrap();
        assert_eq!(admin_entry.max_concurrent_flows, None);
        assert_eq!(admin_entry.remaining_quota_bytes, None);

        // 2. When traffic_used_bytes >= quota -> quota_exceeded = true & remaining = Some(0)!
        grant.traffic_used_bytes = 1_050_000;
        let table_exceeded = build_node_auth_table_pure(
            tid,
            &iplc_exit,
            2,
            &secret,
            mar_14_ms,
            &[TenantMemberVpnContext {
                user_id: uid,
                is_admin: false,
                grant: Some(grant.clone()),
            }],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        assert!(table_exceeded.entries[0].quota_exceeded);
        assert_eq!(table_exceeded.entries[0].remaining_quota_bytes, Some(0));

        // 3. Crossing reset day (Mar 15): effective used auto-resets to 0, lifting quota_exceeded!
        let table_reset = build_node_auth_table_pure(
            tid,
            &iplc_exit,
            3,
            &secret,
            mar_15_ms,
            &[TenantMemberVpnContext {
                user_id: uid,
                is_admin: false,
                grant: Some(grant),
            }],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        assert!(!table_reset.entries[0].quota_exceeded);
        assert_eq!(table_reset.entries[0].remaining_quota_bytes, Some(333_333));

        // 4. ActiveDeviceTracker cross-node deduplication & 120s sliding window expiry!
        let tracker = ActiveDeviceTracker::new();
        tracker.record_ips(tid, uid, &["1.1.1.1".into(), "2.2.2.2".into()], 1_000_000);
        // Second node reports overlapping IP 2.2.2.2 + new IP 3.3.3.3 at t+30s -> 3 distinct devices!
        tracker.record_ips(tid, uid, &["2.2.2.2".into(), "3.3.3.3".into()], 1_030_000);
        assert_eq!(tracker.active_count(tid, uid, 1_050_000), 3);
        // At t+121s: 1.1.1.1 expired (>120s since 1_000_000), 2.2.2.2 & 3.3.3.3 remain!
        assert_eq!(tracker.active_count(tid, uid, 1_121_000), 2);
        // At t+151s: all expired -> 0!
        assert_eq!(tracker.active_count(tid, uid, 1_151_000), 0);
    }

    #[test]
    fn exit_only_auth_table_populates_ss2022_psk_and_authorized_entry_ips_without_relay_token() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let admin = ObjectId::new();
        let secret = [0x5Au8; 32];
        let now_ms = 1_750_000_000_000;

        let mut jp_exit =
            mk_vpn_node(tid, "jp-exit", "100.64.0.10", VpnNodeRole::Exit, Some("JP"), false);
        jp_exit.vpn_flow_port = Some(41888);
        let hk_entry =
            mk_vpn_node(tid, "hk-entry", "100.64.0.12", VpnNodeRole::Entry, Some("HK"), false);
        let cn_entry =
            mk_vpn_node(tid, "cn-entry", "100.64.0.13", VpnNodeRole::Entry, Some("CN"), false);
        let nodes = vec![jp_exit.clone(), hk_entry.clone(), cn_entry];

        let grant = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![jp_exit.id.unwrap()],
            allowed_entry_node_ids: vec![hk_entry.id.unwrap()],
            allow_direct_exit: false,
            credential_rev: 3,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms: None,
            suspended: false,
            updated_by: admin,
            updated_at: DateTime::now(),
        };

        let topo = build_topology_payload_pure(
            tid,
            uid,
            false,
            false,
            &secret,
            now_ms,
            Some(&grant),
            &nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
        );
        let raw_token_bytes = hex::decode(&topo.user_vpn_token).unwrap();
        let expected_ss2022_psk_hex =
            hex::encode(blake3::derive_key("meshharbor vpn ss2022 upsk", &raw_token_bytes));

        // Bug #4 & Bug #7 on Exit-only node:
        // - `relay_token_hex` MUST remain `None` on Exit-only nodes!
        // - `ss2022_user_psk_hex` MUST be populated matching exact BLAKE3 KDF!
        // - `authorized_entry_ips` MUST contain ONLY granted `hk_entry` IP (not ungranted `cn_entry`)!
        let exit_table = build_node_auth_table_pure(
            tid,
            &jp_exit,
            1,
            &secret,
            now_ms,
            &[TenantMemberVpnContext {
                user_id: uid,
                is_admin: false,
                grant: Some(grant.clone()),
            }],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(exit_table.entries.len(), 1);
        let exit_entry = &exit_table.entries[0];
        assert!(
            exit_entry.relay_token_hex.is_none(),
            "Exit-only node must never receive raw relay_token_hex"
        );
        assert_eq!(
            exit_entry.ss2022_user_psk_hex.as_deref(),
            Some(expected_ss2022_psk_hex.as_str()),
            "Exit-only node must receive pre-derived ss2022_user_psk_hex"
        );
        assert_eq!(
            exit_entry.authorized_entry_ips,
            vec!["100.64.0.12".to_string()],
            "Exit-only node must receive per-user authorized Entry overlay IPs"
        );
        assert!(!exit_entry.allow_direct_exit);

        // On Entry-only node:
        // - BOTH `relay_token_hex` AND `ss2022_user_psk_hex` are populated
        // - `allowed_exit_addrs` carries Exit's live `vpn_flow_port` (41888)
        let entry_table = build_node_auth_table_pure(
            tid,
            &hk_entry,
            1,
            &secret,
            now_ms,
            &[TenantMemberVpnContext {
                user_id: uid,
                is_admin: false,
                grant: Some(grant),
            }],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(entry_table.entries.len(), 1);
        assert_eq!(
            entry_table.entries[0].relay_token_hex.as_deref(),
            Some(topo.user_vpn_token.as_str())
        );
        assert_eq!(
            entry_table.entries[0].ss2022_user_psk_hex.as_deref(),
            Some(expected_ss2022_psk_hex.as_str())
        );
        assert_eq!(
            entry_table.entries[0].allowed_exit_addrs,
            vec!["100.64.0.10:41888".to_string()]
        );
    }

    #[test]
    fn reported_endpoint_diff_triggers_all_sync_on_flow_port_change_and_propagates_obfs_password() {
        let tid = ObjectId::new();
        let mut exit_node =
            mk_vpn_node(tid, "exit-hk", "100.65.0.3", VpnNodeRole::Exit, Some("HK"), false);
        let ep_hy2 = VpnIngressEndpointSpec {
            protocol: "hysteria2".into(),
            port: 18445,
            sni: Some("hk.example.com".into()),
            public_key: None,
            short_id: None,
            cipher: None,
            obfs: Some("salamander".into()),
            obfs_password: None,
        };
        exit_node.vpn_endpoints = vec![ep_hy2.clone()];
        exit_node.vpn_flow_port = Some(18448);
        exit_node.vpn_public_host = Some("203.0.113.50".into());
        exit_node.vpn_node_secret_config = Some(VpnNodeSecretConfig {
            reality_private_key: None,
            ss2022_server_psk: None,
            hysteria2_obfs_password: Some("sal-secret-123".into()),
            enabled_protocols: vec!["hysteria2".into()],
        });

        // 1. Identical status report -> no changes, sync_scope = None (prevents WS ping-pong!)
        let same = diff_reported_vpn_endpoints(
            Some(&exit_node),
            &[ep_hy2.clone()],
            Some(18448),
            Some("203.0.113.50"),
        );
        assert!(!same.any_changed());
        assert_eq!(same.sync_scope(VpnNodeRole::Exit), None);
        assert_eq!(same.sync_scope(VpnNodeRole::Entry), None);

        // 2. Exit reports new vpn_flow_port (e.g. ephemeral fallback 41923) -> scope "all"
        //    so Entry nodes immediately receive updated VpnNodeAuthTable!
        let port_changed = diff_reported_vpn_endpoints(
            Some(&exit_node),
            &[ep_hy2.clone()],
            Some(41923),
            Some("203.0.113.50"),
        );
        assert!(port_changed.flow_port_changed);
        assert_eq!(port_changed.sync_scope(VpnNodeRole::Exit), Some("all"));
        assert_eq!(port_changed.sync_scope(VpnNodeRole::Both), Some("all"));

        // 3. Entry changes only its public endpoint port -> scope "topology"; Exit -> scope "all"
        let mut ep_hy2_new = ep_hy2;
        ep_hy2_new.port = 18499;
        let ep_changed = diff_reported_vpn_endpoints(
            Some(&exit_node),
            &[ep_hy2_new],
            Some(18448),
            Some("203.0.113.50"),
        );
        assert!(ep_changed.endpoints_changed);
        assert_eq!(ep_changed.sync_scope(VpnNodeRole::Entry), Some("topology"));
        assert_eq!(ep_changed.sync_scope(VpnNodeRole::Exit), Some("all"));

        // 4. Operational #2: node_to_topology_wire fills Hysteria2 obfs_password from node secret
        let wire = node_to_topology_wire(&exit_node, &HashMap::new()).expect("wire node");
        assert_eq!(wire.endpoints.len(), 1);
        assert_eq!(wire.endpoints[0].obfs.as_deref(), Some("salamander"));
        assert_eq!(
            wire.endpoints[0].obfs_password.as_deref(),
            Some("sal-secret-123")
        );
    }

    #[test]
    fn client_region_code_normalizes_and_resolves_zone_and_country() {
        use meshharbor_remote_control::models::CrossZoneMode;

        assert_eq!(normalize_region_code(Some(" cn ")), Some("CN".into()));
        assert_eq!(normalize_region_code(Some("jp")), Some("JP".into()));
        assert_eq!(normalize_region_code(Some("")), None);
        assert_eq!(normalize_region_code(Some("CHN")), None);
        assert_eq!(normalize_region_code(None), None);

        let cn_zone = NetworkZone {
            id: "mainland-cn".into(),
            name: "Mainland China".into(),
            auto_countries: vec!["cn".into()],
            is_default: false,
            gateway_relay_ids: vec![],
            cross_zone_mode: CrossZoneMode::RouterOnly,
            is_centre: false,
        };
        let overseas_zone = NetworkZone {
            id: "global".into(),
            name: "Global".into(),
            auto_countries: vec![],
            is_default: true,
            gateway_relay_ids: vec![],
            cross_zone_mode: CrossZoneMode::DirectPreferred,
            is_centre: false,
        };

        // Pinned or VPN-held CN zone beats a VPN-masked JP egress IP.
        assert_eq!(
            resolve_client_region_code_pure(
                DeviceZoneResolution::Resolved(&cn_zone),
                Some(ZoneSource::AutoVpnHeld),
                None,
                Some("JP"),
                None,
            ),
            Some("CN".into())
        );
        // Fresh physical country beats VPN-masked egress when zone has no single country.
        assert_eq!(
            resolve_client_region_code_pure(
                DeviceZoneResolution::Resolved(&overseas_zone),
                Some(ZoneSource::AutoEgressIp),
                Some("cn"),
                Some("JP"),
                None,
            ),
            Some("CN".into())
        );
        // Direct country fallback when no zone or physical IP is present.
        assert_eq!(
            resolve_client_region_code_pure(
                DeviceZoneResolution::Unconfigured,
                None,
                None,
                Some("us"),
                None,
            ),
            Some("US".into())
        );

        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let topo = build_topology_payload_pure_with_devices(
            tid,
            uid,
            true,
            false,
            &[0x11u8; 32],
            1_750_000_000_000,
            None,
            &[],
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
            0,
            Some("cn"),
        );
        assert_eq!(topo.client_region_code.as_deref(), Some("CN"));
        let json = serde_json::to_value(&topo).unwrap();
        assert_eq!(json["client_region_code"], "CN");

        let topo_none = build_topology_payload_pure_with_devices(
            tid,
            uid,
            true,
            false,
            &[0x11u8; 32],
            1_750_000_000_000,
            None,
            &[],
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
            0,
            None,
        );
        assert_eq!(topo_none.client_region_code, None);
        let json_none = serde_json::to_value(&topo_none).unwrap();
        assert!(json_none.get("client_region_code").is_none());
    }

    #[test]
    fn multi_hop_chain_rbac_both_role_scope_compiled_routes_and_single_boundary_billing() {
        use meshharbor_db::models::vpn::VpnTransitChainSpecDb;
        use meshharbor_remote_control::models::compute_vpn_transit_route_id;

        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let now_ms = 1_750_000_000_000u64;

        let hop0 = mk_vpn_node(tid, "po0-gz", "100.64.0.10", VpnNodeRole::Entry, Some("CN"), false);
        let hop1 = mk_vpn_node(tid, "po0-hk", "100.64.0.11", VpnNodeRole::Entry, Some("HK"), false);
        let hop2 = mk_vpn_node(tid, "hyonix-hk", "100.64.0.12", VpnNodeRole::Both, Some("HK"), false);
        let hop3 = mk_vpn_node(tid, "hyonix-jp-mid", "100.64.0.13", VpnNodeRole::Both, Some("JP"), false);
        let exit_jp = mk_vpn_node(tid, "hyonix-tokyo", "100.64.0.20", VpnNodeRole::Exit, Some("JP"), false);
        let nodes = vec![
            hop0.clone(),
            hop1.clone(),
            hop2.clone(),
            hop3.clone(),
            exit_jp.clone(),
        ];

        let h0 = hop0.id.unwrap();
        let h1 = hop1.id.unwrap();
        let h2 = hop2.id.unwrap();
        let h3 = hop3.id.unwrap();
        let ex = exit_jp.id.unwrap();

        let policy = VpnTransitPolicy {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            target_exit_node_id: Some(ex),
            target_user_id: None,
            mode: VpnTransitModeDb::Auto,
            pinned_entry_node_ids: vec![],
            protocol_order: vec!["vless_reality".into()],
            forbid_direct_udp: false,
            transit_chains: vec![
                VpnTransitChainSpecDb {
                    name: "Primary 4-hop".into(),
                    hop_node_ids: vec![h0, h1, h2, h3],
                    client_regions: vec!["CN".into()],
                    priority: 0,
                },
                VpnTransitChainSpecDb {
                    name: "Backup 2-hop".into(),
                    hop_node_ids: vec![h0, h1],
                    client_regions: vec!["CN".into()],
                    priority: 1,
                },
            ],
            fallback_to_auto: false,
            revision: 7,
            updated_at: bson::DateTime::now(),
            updated_by: uid,
        };

        // 1. Complete-chain RBAC intersection: user lacks h2 & h3, has h0 & h1.
        //    Primary 4-hop chain MUST be dropped entirely (NEVER silently shortened to [h0, h1]!),
        //    while Backup 2-hop chain [h0, h1] survives intact and fallback_to_auto stays false.
        let grant_partial = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![ex, h2], // Note: h2 is Both, authorized ONLY as Exit (NOT in allowed_entry_node_ids!)
            allowed_entry_node_ids: vec![h0, h1],
            allow_direct_exit: false,
            credential_rev: 3,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms: None,
            suspended: false,
            updated_at: bson::DateTime::now(),
            updated_by: uid,
        };

        let mut caps_by_agent = HashMap::new();
        for n in &nodes {
            if let NodeRef::Agent { agent_id } = n.node_ref {
                caps_by_agent.insert(
                    agent_id,
                    VpnCaps {
                        entry: n.vpn_role.is_entry(),
                        exit: n.vpn_role.is_exit(),
                        chain_mhvf: true,
                        ..Default::default()
                    },
                );
            }
        }

        let topo = build_topology_payload_pure_with_devices(
            tid,
            uid,
            false,
            false,
            &[0xAAu8; 32],
            now_ms,
            Some(&grant_partial),
            &nodes,
            &HashSet::new(),
            &caps_by_agent,
            &[policy.clone()],
            None,
            vec![],
            0,
            Some("CN"),
        );
        assert_eq!(topo.transit_policies.len(), 1);
        assert!(!topo.transit_policies[0].fallback_to_auto);
        assert_eq!(
            topo.transit_policies[0].transit_chains.len(),
            1,
            "chain with unauthorized intermediate hop must be dropped completely, never shortened"
        );
        assert_eq!(topo.transit_policies[0].transit_chains[0].name, "Backup 2-hop");
        assert_eq!(
            topo.transit_policies[0].transit_chains[0].hop_node_ids,
            vec![h0.to_hex(), h1.to_hex()]
        );

        // 2. Both-role forwarding scope fix: on `hop2` (VpnNodeRole::Both), user is granted
        //    hop2 ONLY as Exit (not Entry). Therefore `hop2`'s auth table entry MUST restrict
        //    allowed_exit_ids to `[hop2]` and omit `relay_token_hex`!
        let members = vec![TenantMemberVpnContext {
            user_id: uid,
            is_admin: false,
            grant: Some(grant_partial),
        }];
        let hop2_table = build_node_auth_table_pure_with_policies(
            tid,
            &hop2,
            9,
            &[0xAAu8; 32],
            now_ms,
            &members,
            &nodes,
            &HashSet::new(),
            &caps_by_agent,
            &[policy.clone()],
        )
        .expect("hop2 auth table");
        assert_eq!(hop2_table.entries.len(), 1);
        assert_eq!(hop2_table.entries[0].allowed_exit_ids, vec![h2.to_hex()]);
        assert_eq!(
            hop2_table.entries[0].relay_token_hex, None,
            "Both node granted only as Exit must NOT receive relay_token_hex or other exits"
        );

        // 3. Compiled 4-hop + final Exit transit routes for every participating hop.
        let expected_route_id = compute_vpn_transit_route_id(
            &tid.to_hex(),
            7,
            &[h0.to_hex(), h1.to_hex(), h2.to_hex(), h3.to_hex()],
            &ex.to_hex(),
        );
        let r_h0 = compile_transit_routes_for_node(
            tid,
            h0,
            &nodes,
            &HashSet::new(),
            &caps_by_agent,
            &[policy.clone()],
        );
        let primary_h0 = r_h0.iter().find(|r| r.route_id == expected_route_id).unwrap();
        assert_eq!(primary_h0.hop_index, 0);
        assert_eq!(primary_h0.expected_prev_overlay_ip, None);
        assert_eq!(primary_h0.next_node_id, h1.to_hex());
        assert_eq!(primary_h0.next_overlay_addr.as_deref(), Some("100.64.0.11:41650"));
        assert!(!primary_h0.is_final_exit);

        let r_h3 = compile_transit_routes_for_node(
            tid,
            h3,
            &nodes,
            &HashSet::new(),
            &caps_by_agent,
            &[policy.clone()],
        );
        let primary_h3 = r_h3.iter().find(|r| r.route_id == expected_route_id).unwrap();
        assert_eq!(primary_h3.hop_index, 3);
        assert_eq!(primary_h3.expected_prev_overlay_ip.as_deref(), Some("100.64.0.12"));
        assert_eq!(primary_h3.next_node_id, ex.to_hex());
        assert_eq!(primary_h3.next_overlay_addr.as_deref(), Some("100.64.0.20:41650"));
        assert!(!primary_h3.is_final_exit);

        let r_ex = compile_transit_routes_for_node(
            tid,
            ex,
            &nodes,
            &HashSet::new(),
            &caps_by_agent,
            &[policy.clone()],
        );
        let primary_ex = r_ex.iter().find(|r| r.route_id == expected_route_id).unwrap();
        assert_eq!(primary_ex.hop_index, 4);
        assert_eq!(primary_ex.expected_prev_overlay_ip.as_deref(), Some("100.64.0.13"));
        assert_eq!(primary_ex.next_node_id, "");
        assert_eq!(primary_ex.next_overlay_addr, None);
        assert!(primary_ex.is_final_exit);

        // 4. Legacy participant capability check (`chain_mhvf == false`):
        //    a) Legacy intermediate hop (`hop1`) excludes BOTH chains from compiled routes and topology.
        let mut legacy_hop_caps = caps_by_agent.clone();
        if let NodeRef::Agent { agent_id } = hop1.node_ref {
            legacy_hop_caps.insert(
                agent_id,
                VpnCaps {
                    chain_mhvf: false,
                    ..Default::default()
                },
            );
        }
        assert!(
            compile_transit_routes_for_node(
                tid,
                h0,
                &nodes,
                &HashSet::new(),
                &legacy_hop_caps,
                &[policy.clone()],
            )
            .is_empty(),
            "chain containing a legacy intermediate hop (chain_mhvf=false) must NOT compile"
        );
        let topo_legacy_hop = build_topology_payload_pure_with_devices(
            tid,
            uid,
            true,
            false,
            &[0xAAu8; 32],
            now_ms,
            None,
            &nodes,
            &HashSet::new(),
            &legacy_hop_caps,
            &[policy.clone()],
            None,
            vec![],
            0,
            Some("CN"),
        );
        assert!(
            topo_legacy_hop.transit_policies[0].transit_chains.is_empty(),
            "chain containing a legacy intermediate hop must NOT be published in topology"
        );

        //    b) Legacy final Exit (`exit_jp`) excludes ALL chains targeting it from compiled routes & topology!
        let mut legacy_exit_caps = caps_by_agent.clone();
        if let NodeRef::Agent { agent_id } = exit_jp.node_ref {
            legacy_exit_caps.insert(
                agent_id,
                VpnCaps {
                    entry: false,
                    exit: true,
                    chain_mhvf: false,
                    ..Default::default()
                },
            );
        }
        assert!(
            compile_transit_routes_for_node(
                tid,
                h0,
                &nodes,
                &HashSet::new(),
                &legacy_exit_caps,
                &[policy.clone()],
            )
            .is_empty(),
            "chain targeting a legacy final Exit (chain_mhvf=false) must NOT compile"
        );
        let topo_legacy_exit = build_topology_payload_pure_with_devices(
            tid,
            uid,
            true,
            false,
            &[0xAAu8; 32],
            now_ms,
            None,
            &nodes,
            &HashSet::new(),
            &legacy_exit_caps,
            &[policy.clone()],
            None,
            vec![],
            0,
            Some("CN"),
        );
        assert!(
            topo_legacy_exit.transit_policies[0].transit_chains.is_empty(),
            "chain targeting a legacy final Exit must NOT be published in topology"
        );

        //    c) P1-13: Router/client-only build (`chain_mhvf: true`, `entry: false`, `exit: false`)
        //       MUST NEVER qualify as either an intermediate hop or a final Exit!
        let mut router_hop_caps = caps_by_agent.clone();
        if let NodeRef::Agent { agent_id } = hop1.node_ref {
            router_hop_caps.insert(
                agent_id,
                VpnCaps {
                    client: true,
                    gateway: true,
                    entry: false,
                    exit: false,
                    chain_mhvf: true,
                    ..Default::default()
                },
            );
        }
        assert!(
            compile_transit_routes_for_node(
                tid,
                h0,
                &nodes,
                &HashSet::new(),
                &router_hop_caps,
                &[policy.clone()],
            )
            .is_empty(),
            "router/client-only intermediate hop (entry=false, chain_mhvf=true) must NOT compile"
        );
        let topo_router_hop = build_topology_payload_pure_with_devices(
            tid,
            uid,
            true,
            false,
            &[0xAAu8; 32],
            now_ms,
            None,
            &nodes,
            &HashSet::new(),
            &router_hop_caps,
            &[policy.clone()],
            None,
            vec![],
            0,
            Some("CN"),
        );
        assert!(
            topo_router_hop.transit_policies[0].transit_chains.is_empty(),
            "router/client-only intermediate hop must NOT be published in topology"
        );

        let mut router_exit_caps = caps_by_agent;
        if let NodeRef::Agent { agent_id } = exit_jp.node_ref {
            router_exit_caps.insert(
                agent_id,
                VpnCaps {
                    client: true,
                    gateway: true,
                    entry: false,
                    exit: false,
                    chain_mhvf: true,
                    ..Default::default()
                },
            );
        }
        assert!(
            compile_transit_routes_for_node(
                tid,
                h0,
                &nodes,
                &HashSet::new(),
                &router_exit_caps,
                &[policy.clone()],
            )
            .is_empty(),
            "router/client-only final Exit (exit=false, chain_mhvf=true) must NOT compile"
        );
        let topo_router_exit = build_topology_payload_pure_with_devices(
            tid,
            uid,
            true,
            false,
            &[0xAAu8; 32],
            now_ms,
            None,
            &nodes,
            &HashSet::new(),
            &router_exit_caps,
            &[policy],
            None,
            vec![],
            0,
            Some("CN"),
        );
        assert!(
            topo_router_exit.transit_policies[0].transit_chains.is_empty(),
            "router/client-only final Exit must NOT be published in topology"
        );

        //    d) P1-12: Demotion to `VpnNodeRole::None` builds a revisioned empty auth table.
        let demoted = build_demoted_empty_node_auth_table(tid, ex, 42, now_ms);
        assert_eq!(demoted.role, VpnNodeRole::None);
        assert_eq!(demoted.revision, 42);
        assert!(demoted.entries.is_empty());
        assert!(demoted.transit_routes.is_empty());

        // 5. Single-boundary billing rule by node role + Exit-demotion grace settlement.
        assert!(should_bill_usage_for_node_role(VpnNodeRole::Exit));
        assert!(should_bill_usage_for_node_role(VpnNodeRole::Both));
        assert!(!should_bill_usage_for_node_role(VpnNodeRole::Entry));
        assert!(!should_bill_usage_for_node_role(VpnNodeRole::None));

        let grace = ExitDemotionGraceTracker::new();
        let t0 = 1_750_000_000_000i64;
        // Normal Entry without demotion never bills bytes.
        assert_eq!(
            resolve_usage_billing_for_node(h0, VpnNodeRole::Entry, 1.0, &grace, t0),
            None
        );
        // Exit (2.5x) demoted to Entry settles final flush at 2.5x within 120s grace window.
        grace.record_demotion(ex, 2.5, t0);
        assert_eq!(
            resolve_usage_billing_for_node(ex, VpnNodeRole::Entry, 1.0, &grace, t0 + 30_000),
            Some(2.5)
        );
        // Exit demoted to None ALSO settles final flush within 120s grace window.
        assert_eq!(
            resolve_usage_billing_for_node(ex, VpnNodeRole::None, 1.0, &grace, t0 + 120_000),
            Some(2.5)
        );
        // After 120s grace expires, Entry/None no longer bills bytes.
        assert_eq!(
            resolve_usage_billing_for_node(ex, VpnNodeRole::Entry, 1.0, &grace, t0 + 120_001),
            None
        );
        // Re-promoting to Exit clears grace and bills at the new Exit multiplier.
        grace.record_demotion(ex, 3.0, t0);
        grace.clear_node(ex);
        assert_eq!(
            resolve_usage_billing_for_node(ex, VpnNodeRole::Exit, 1.25, &grace, t0 + 1_000),
            Some(1.25)
        );
        assert_eq!(
            resolve_usage_billing_for_node(ex, VpnNodeRole::Entry, 1.25, &grace, t0 + 1_000),
            None
        );
    }

    #[test]
    fn active_template_metadata_honors_gateway_override_and_never_substitutes_missing_template() {
        use meshharbor_remote_control::models::VpnTemplatePayloadWire;

        let none_tpl = crate::vpn_templates::builtin_none_template();
        let corp_tpl = VpnTemplatePayloadWire {
            id: "corp-edge".into(),
            name: "Corp Edge".into(),
            description: "Custom".into(),
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            updated_at: None,
            groups: vec![],
            rules: vec!["MATCH,DIRECT".into()],
        };
        let xboard_tpl = VpnTemplatePayloadWire {
            id: "xboard".into(),
            name: "XBoard".into(),
            description: "Default".into(),
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            updated_at: None,
            groups: vec![],
            rules: vec!["MATCH,DIRECT".into()],
        };
        let catalog = vec![xboard_tpl.clone(), none_tpl.clone(), corp_tpl.clone()];

        let mut payload = VpnTopologyPayload {
            tenant_id: ObjectId::new().to_hex(),
            user_id: ObjectId::new().to_hex(),
            is_admin: false,
            allow_direct_exit: true,
            exits: vec![],
            entries: vec![],
            regions: vec![],
            transit_policies: vec![],
            user_vpn_token: String::new(),
            credential_rev: 1,
            expires_at_ms: 0,
            profile: Some(VpnUserProfileWire {
                route_mode: VpnRouteMode::Rule,
                template_preset: "xboard".into(),
                group_selections: BTreeMap::new(),
                custom_rules: vec![],
                adblock_enabled: false,
                cn_bypass: true,
                ipv6_policy: "prefer_ipv4".into(),
                revision: 1,
            }),
            manageable_gateways: vec![],
            usage: None,
            client_region_code: None,
            template_id: None,
            template_sha256: None,
            available_templates: vec![],
        };

        // 1. Gateway override selects gateway's own template (`corp-edge`), NOT the entitlement user's `xboard`.
        apply_active_template_metadata(&mut payload, &catalog, Some("corp-edge"));
        assert_eq!(payload.template_id.as_deref(), Some("corp-edge"));
        assert_eq!(payload.template_sha256.as_deref(), Some(corp_tpl.sha256.as_str()));

        // 2. Missing requested template does NOT silently substitute `templates.first()` (`xboard`).
        apply_active_template_metadata(&mut payload, &catalog, Some("deleted-custom"));
        assert_eq!(payload.template_id.as_deref(), Some("deleted-custom"));
        assert_eq!(payload.template_sha256, None);

        // 3. No override falls back to user profile preset (`xboard`).
        apply_active_template_metadata(&mut payload, &catalog, None);
        assert_eq!(payload.template_id.as_deref(), Some("xboard"));
        assert_eq!(payload.template_sha256.as_deref(), Some(xboard_tpl.sha256.as_str()));
    }
}
