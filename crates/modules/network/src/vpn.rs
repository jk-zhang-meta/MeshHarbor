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
use std::sync::{Arc, LazyLock};
use std::time::{SystemTime, UNIX_EPOCH};

use meshharbor_id::{ObjectId, now_ms_truncated};
use dashmap::DashMap;
use meshharbor_core::ApiError;
use meshharbor_db::models::role::permissions;
use meshharbor_db::models::tenant::Tenant;
use meshharbor_db::models::user::{AccountApprovalState, User};
use meshharbor_db::models::vpn::{
    DEFAULT_TRAFFIC_RESET_DAY, MAX_TRANSIT_CHAIN_HOPS, VpnActivePathRecord, VpnCapsRecord,
    VpnGatewayApplyStateDb, VpnGatewayConfig, VpnGatewayModeDb, VpnLanFailPolicyDb,
    VpnNodeCarrierUsageDoc, VpnRouteModeDb, VpnTransitChainSpecDb, VpnTransitModeDb,
    VpnTransitPolicy, VpnUserGrant, VpnUserProfile,
};
use meshharbor_remote_control::models::{
    Agent, AgentStatus, CarrierBillingMode, DeviceZoneResolution, EntryLoadSummaryWire,
    NetworkZone, NodeRef, OverlayNode, VpnAccountUsageSummary, VpnActivePathInfo, VpnCaps,
    VpnCompiledTransitRoute, VpnGatewayApplyState, VpnGatewayConfigPayload, VpnGatewayMode,
    VpnIngressEndpointSpec, VpnLanFailPolicy, VpnManageableGatewaySummary, VpnNodeAuthEntry,
    VpnNodeAuthTablePayload, VpnNodeCapacity, VpnNodeCarrierDelta, VpnNodeRole,
    VpnNodeScheduleHint, VpnRegionGroup, VpnRouteMode, VpnTopologyNode, VpnTopologyPayload,
    VpnTransitChainWire, VpnTransitMode, VpnTransitPolicyWire, VpnUserProfileWire,
    VpnUserUsageDelta, ZoneSource, compute_vpn_transit_route_id, physical_egress_is_fresh,
};
use meshharbor_remote_control::signaling::ServerMsg;
use meshharbor_services::dao::vpn::{
    EffectiveNodeCarrierUsage, VPN_TOKEN_TTL_MS, billing_period_start_ms,
    carrier_hard_remaining_and_exhausted, compute_billed_bytes, compute_carrier_billed_bytes,
    derive_hy2_auth_token, derive_vless_uuid_hex, effective_max_concurrent_flows,
    effective_node_carrier_usage, effective_traffic_used_bytes, epoch_day_from_ms, mint_vpn_token,
    mint_vpn_token_bytes, next_billing_reset_ms, node_remaining_quota_bytes,
    vpn_token_bytes_sha256_hex,
};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, info, warn};

use crate::NetworkState;

#[path = "vpn_fabric.rs"]
pub mod vpn_fabric;

/// Sliding window for cross-node active client IP tracking (120 seconds).
pub const ACTIVE_DEVICE_WINDOW_MS: i64 = 120_000;
const MAX_TRACKED_IPS_PER_USER: usize = 1024;

/// Entry/Exit node auth table grant validity window (48 hours = 2x `VPN_TOKEN_TTL_MS`).
/// Gives ample headroom beyond the 6-hour background refresh cadence and minor clock skew,
/// while `credential_rev` bumps continue to revoke immediately via monotonic fencing.
pub const VPN_NODE_AUTH_TABLE_TTL_MS: u64 = VPN_TOKEN_TTL_MS.saturating_mul(2);

/// Periodic refresh cadence for connected VPN auth tables and client/gateway topologies (6 hours).
pub const VPN_AUTH_REFRESH_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(6 * 60 * 60);

/// Post-midnight UTC best-effort grace window (3 minutes) during which client `VpnTopology`
/// continues minting yesterday's (`today - 1`) token while Entry/Exit nodes roll forward at
/// `00:00 UTC` to accept `{prev=today-1, cur=today, next=today+1}`.
///
/// Gives legacy Entry/Exit agents (which ignore `next_token_sha256`) across pods a bounded
/// window to apply new-day MHVF1 tables before clients cut over. Seamless rollover across
/// all four protocols (MHVF1, VLESS, Hysteria2, SS2022) and across severe pod/DB delays
/// requires upgraded agents that ingest the 3-day overlap fields.
pub const VPN_CLIENT_TOKEN_ROLLOVER_GRACE_MS: u64 = 3 * 60 * 1_000;

/// Effective UTC epoch day for client `VpnTopology` token minting.
/// During the first [`VPN_CLIENT_TOKEN_ROLLOVER_GRACE_MS`] after UTC midnight (when `day > 0`),
/// clients stay on `day - 1` (accepted by both pre-rollover and post-rollover Entry/Exit nodes
/// for MHVF1, and by upgraded Entry/Exit nodes for VLESS/Hysteria2/SS2022).
pub fn client_token_epoch_day_from_ms(now_ms: u64) -> u64 {
    let day = epoch_day_from_ms(now_ms);
    let ms_into_day = now_ms % (86_400 * 1_000);
    if day > 0 && ms_into_day < VPN_CLIENT_TOKEN_ROLLOVER_GRACE_MS {
        day - 1
    } else {
        day
    }
}

/// Per-tenant async mutex map serializing `VpnNodeAuthTable` DB snapshots and Hub enqueues
/// on this pod so concurrent background refreshes, admin updates, demotions, and reconnects
/// cannot enqueue an older snapshot after a newer revision. Idle entries are reclaimed when
/// tenants disconnect.
static TENANT_AUTH_PUSH_LOCKS: LazyLock<DashMap<ObjectId, Arc<Mutex<()>>>> =
    LazyLock::new(DashMap::new);

fn tenant_auth_push_lock(tenant_id: ObjectId) -> Arc<Mutex<()>> {
    TENANT_AUTH_PUSH_LOCKS
        .entry(tenant_id)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn sweep_idle_tenant_auth_push_locks(live_tenants: &HashSet<ObjectId>) {
    TENANT_AUTH_PUSH_LOCKS
        .retain(|tid, lock| live_tenants.contains(tid) || Arc::strong_count(lock) > 1);
}

/// Agents whose initial `reconcile_agent_on_connect` failed before hydrating `vpn_caps`
/// in `Hub`, keyed by `agent_id -> tenant_id` so the 60 s background loop retries full
/// connect reconciliation while the socket remains online.
static PENDING_RECONCILE_AGENTS: LazyLock<DashMap<ObjectId, ObjectId>> =
    LazyLock::new(DashMap::new);

fn mark_agent_connect_reconcile_pending(agent_id: ObjectId, tenant_id: ObjectId) {
    PENDING_RECONCILE_AGENTS.insert(agent_id, tenant_id);
}

fn drain_pending_connect_reconcile_agents() -> Vec<(ObjectId, ObjectId)> {
    let keys: Vec<ObjectId> = PENDING_RECONCILE_AGENTS
        .iter()
        .map(|entry| *entry.key())
        .collect();
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some(pair) = PENDING_RECONCILE_AGENTS.remove(&key) {
            out.push(pair);
        }
    }
    out
}

/// Tenants whose connect-time or event-driven VPN push failed with a retryable error
/// `(dirty_auth, dirty_topo)`, drained on the next 60 s background tick so transient
/// failures heal within 1 minute instead of waiting for the 6-hour periodic interval.
static DIRTY_VPN_REFRESH_TENANTS: LazyLock<DashMap<ObjectId, (bool, bool)>> =
    LazyLock::new(DashMap::new);

fn mark_vpn_tenant_refresh_dirty(tenant_id: ObjectId, auth: bool, topo: bool) {
    if !auth && !topo {
        return;
    }
    DIRTY_VPN_REFRESH_TENANTS
        .entry(tenant_id)
        .and_modify(|(a, t)| {
            *a |= auth;
            *t |= topo;
        })
        .or_insert((auth, topo));
}

fn drain_dirty_vpn_refresh_tenants() -> Vec<(ObjectId, (bool, bool))> {
    let keys: Vec<ObjectId> = DIRTY_VPN_REFRESH_TENANTS
        .iter()
        .map(|entry| *entry.key())
        .collect();
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some((tid, flags)) = DIRTY_VPN_REFRESH_TENANTS.remove(&key) {
            out.push((tid, flags));
        }
    }
    out
}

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

/// Record active client IPs reported by an exit/ingress worker into the shared
/// 120 s sliding-window active device tracker.
pub fn record_active_device_ips(
    tenant_id: ObjectId,
    user_id: ObjectId,
    ips: &[String],
    now_ms: i64,
) {
    ACTIVE_DEVICES.record_ips(tenant_id, user_id, ips, now_ms);
}

/// Tenant-scoped (`/api/tenant/{tenant_id}/vpn/*`) routes for the unified
/// Ingress × Exit VPN Matrix, Permission Groups, Subscriptions, Usage Summary,
/// Xboard Mirroring, and Clash Verge Custom Subscription Profiles.
pub fn matrix_tenant_routes() -> axum::Router<NetworkState> {
    use axum::routing::{get, post, put};
    axum::Router::new()
        .route("/matrix", get(crate::vpn_matrix::get_tenant_matrix))
        .route(
            "/admin/matrix",
            get(crate::vpn_matrix::get_tenant_admin_matrix)
                .put(crate::vpn_matrix::put_tenant_admin_matrix),
        )
        .route(
            "/admin/groups",
            get(crate::vpn_matrix::list_tenant_admin_groups),
        )
        .route(
            "/admin/groups/{id}",
            put(crate::vpn_matrix::upsert_tenant_admin_group)
                .delete(crate::vpn_matrix::delete_tenant_admin_group),
        )
        .route(
            "/admin/subscriptions",
            get(crate::vpn_matrix::list_tenant_admin_subscriptions),
        )
        .route(
            "/admin/subscriptions/{user_id}",
            put(crate::vpn_matrix::upsert_tenant_admin_subscription),
        )
        .route(
            "/admin/subscriptions/{user_id}/rotate",
            post(crate::vpn_matrix::rotate_tenant_admin_subscription),
        )
        .route(
            "/admin/subscriptions/{user_id}/rotate-token",
            post(crate::vpn_matrix::rotate_tenant_admin_subscription),
        )
        .route(
            "/admin/mirror-xboard",
            post(crate::vpn_matrix::mirror_tenant_xboard),
        )
        .route(
            "/admin/fabric/reconcile",
            post(crate::vpn_matrix::post_tenant_admin_fabric_reconcile),
        )
        .route(
            "/admin/usage-summary",
            get(crate::vpn_matrix::get_tenant_admin_usage_summary),
        )
        .route(
            "/profiles/subscriptions",
            get(crate::vpn_matrix::get_tenant_profile_subscriptions)
                .put(crate::vpn_matrix::put_tenant_profile_subscriptions),
        )
}

/// Top-level (`/api/vpn/*` and `/api/agent/self/vpn/*`) routes for the unified
/// Matrix API, Agent usage/observation ingestion, and Multi-Format Subscription Engine.
pub fn matrix_top_level_routes() -> axum::Router<NetworkState> {
    use axum::routing::{get, post, put};
    axum::Router::new()
        .route("/vpn/matrix", get(crate::vpn_matrix::get_matrix))
        .route(
            "/vpn/admin/matrix",
            get(crate::vpn_matrix::get_admin_matrix).put(crate::vpn_matrix::put_admin_matrix),
        )
        .route(
            "/vpn/admin/groups",
            get(crate::vpn_matrix::list_admin_groups),
        )
        .route(
            "/vpn/admin/groups/{id}",
            put(crate::vpn_matrix::upsert_admin_group)
                .delete(crate::vpn_matrix::delete_admin_group),
        )
        .route(
            "/vpn/admin/subscriptions",
            get(crate::vpn_matrix::list_admin_subscriptions),
        )
        .route(
            "/vpn/admin/subscriptions/{user_id}",
            put(crate::vpn_matrix::upsert_admin_subscription),
        )
        .route(
            "/vpn/admin/subscriptions/{user_id}/rotate",
            post(crate::vpn_matrix::rotate_admin_subscription),
        )
        .route(
            "/vpn/admin/subscriptions/{user_id}/rotate-token",
            post(crate::vpn_matrix::rotate_admin_subscription),
        )
        .route(
            "/vpn/admin/mirror-xboard",
            post(crate::vpn_matrix::mirror_xboard),
        )
        .route(
            "/vpn/admin/fabric/reconcile",
            post(crate::vpn_matrix::post_admin_fabric_reconcile),
        )
        .route(
            "/vpn/admin/usage-summary",
            get(crate::vpn_matrix::get_admin_usage_summary),
        )
        .route(
            "/vpn/profiles/subscriptions",
            get(crate::vpn_matrix::get_profile_subscriptions)
                .put(crate::vpn_matrix::put_profile_subscriptions),
        )
        .route(
            "/vpn/sub/{token}",
            get(crate::vpn_subscribe::subscribe_by_path_token),
        )
        .route(
            "/vpn/client/subscribe",
            get(crate::vpn_subscribe::subscribe_by_query_token),
        )
        .route(
            "/agent/self/vpn/subscriptions",
            get(crate::routes::vpn::get_agent_self_subscriptions)
                .put(crate::routes::vpn::put_agent_self_subscriptions),
        )
        .route(
            "/agent/self/vpn/usage-batches",
            post(crate::vpn_matrix::post_agent_usage_batches),
        )
        .route(
            "/agent/self/vpn/exit-observations",
            post(crate::vpn_matrix::post_agent_exit_observations),
        )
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

/// Grace window (120 s) during which a recently demoted Entry/Exit/Both node can
/// settle its final buffered carrier byte delta after transitioning to `VpnNodeRole::None`.
pub const CARRIER_DEMOTION_GRACE_MS: i64 = EXIT_DEMOTION_GRACE_MS;

/// In-memory grace tracker for recently demoted VPN carrier nodes (`node_id -> grace_until_ms`).
pub struct CarrierDemotionGraceTracker {
    entries: DashMap<ObjectId, i64>,
}

impl Default for CarrierDemotionGraceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl CarrierDemotionGraceTracker {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn record_demotion(&self, node_id: ObjectId, now_ms: i64) {
        self.entries.retain(|_, until| *until >= now_ms);
        self.entries
            .insert(node_id, now_ms.saturating_add(CARRIER_DEMOTION_GRACE_MS));
    }

    pub fn clear_node(&self, node_id: ObjectId) {
        self.entries.remove(&node_id);
    }

    pub fn is_within_grace(&self, node_id: ObjectId, now_ms: i64) -> bool {
        let Some(until) = self.entries.get(&node_id).map(|v| *v) else {
            return false;
        };
        if now_ms <= until {
            true
        } else {
            self.entries.remove_if(&node_id, |_, v| now_ms > *v);
            false
        }
    }
}

static CARRIER_DEMOTION_GRACE: LazyLock<CarrierDemotionGraceTracker> =
    LazyLock::new(CarrierDemotionGraceTracker::new);

/// Record that `node_id` was demoted from an active VPN role (`Entry`/`Exit`/`Both`) to `None`
/// so its final buffered carrier usage delta settles cleanly within [`CARRIER_DEMOTION_GRACE_MS`].
pub fn record_carrier_demotion_grace(node_id: ObjectId, now_ms: i64) {
    CARRIER_DEMOTION_GRACE.record_demotion(node_id, now_ms);
}

/// Clear any pending carrier-demotion grace entry when `node_id` is re-activated.
pub fn clear_carrier_demotion_grace(node_id: ObjectId) {
    CARRIER_DEMOTION_GRACE.clear_node(node_id);
}

/// Pure bounded-settlement gate deciding whether a non-active (`VpnNodeRole::None`) node
/// may settle a final carrier usage delta:
/// - Rejects zero-byte idle reports.
/// - Accepts non-zero deltas only within a bounded 120 s window after demotion (via in-memory
///   carrier/exit demotion grace, recent pod-local active telemetry, or cross-pod/post-restart
///   `node.updated_at` within 120 s when the node has persisted VPN config/usage history).
#[allow(clippy::too_many_arguments)]
pub fn allow_demoted_carrier_settlement(
    node_id: ObjectId,
    node_updated_at_ms: i64,
    has_persisted_usage_or_secret: bool,
    delta: &VpnNodeCarrierDelta,
    carrier_grace: &CarrierDemotionGraceTracker,
    exit_grace: &ExitDemotionGraceTracker,
    last_active_sample_ms: Option<i64>,
    now_ms: i64,
) -> bool {
    if delta.uplink_bytes == 0 && delta.downlink_bytes == 0 {
        return false;
    }
    if carrier_grace.is_within_grace(node_id, now_ms)
        || exit_grace.lookup_grace_multiplier(node_id, now_ms).is_some()
    {
        return true;
    }
    if last_active_sample_ms
        .is_some_and(|ts| ts > 0 && now_ms.saturating_sub(ts) <= CARRIER_DEMOTION_GRACE_MS)
    {
        return true;
    }
    has_persisted_usage_or_secret
        && node_updated_at_ms > 0
        && now_ms.saturating_sub(node_updated_at_ms) <= CARRIER_DEMOTION_GRACE_MS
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
        transit_relay_ips: Vec::new(),
        carrier_billing_mode: CarrierBillingMode::default(),
        carrier_hard_remaining_bytes: None,
        carrier_hard_exhausted: false,
        carrier_period_uplink_bytes: 0,
        carrier_period_downlink_bytes: 0,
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

/// Ephemeral live VPN gateway telemetry reported by an online agent over its WS
/// (kept in-memory to avoid unnecessary DB writes on every heartbeat).
#[derive(Debug, Clone, Default)]
pub struct VpnGatewayLiveTelemetry {
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub entry_loads: Vec<EntryLoadSummaryWire>,
    pub core_engine: Option<String>,
    pub core_version: Option<String>,
    pub tls_fallback_enabled: bool,
    /// MeshHarbor 8.0.0 — authoritative `DeviceVPNService.revision` reported by
    /// the device's command / snapshot replies (distinct from Mihomo `applied_rev`).
    pub device_vpn_revision: Option<u64>,
    /// Monotonic `DeviceVPNService.revision_epoch` (`>= 1`).
    pub revision_epoch: Option<u64>,
}

static GATEWAY_LIVE_TELEMETRY: LazyLock<DashMap<ObjectId, VpnGatewayLiveTelemetry>> =
    LazyLock::new(DashMap::new);

pub fn get_gateway_live_telemetry(agent_id: ObjectId) -> VpnGatewayLiveTelemetry {
    GATEWAY_LIVE_TELEMETRY
        .get(&agent_id)
        .map(|entry| entry.clone())
        .unwrap_or_default()
}

/// Monotonically merge incoming `(device_vpn_revision, revision_epoch)` into an existing
/// pair so older epochs/revisions and empty heartbeat frames never regress newer state.
fn merge_device_vpn_revision_monotonic(
    cur_rev: Option<u64>,
    cur_epoch: Option<u64>,
    inc_rev: Option<u64>,
    inc_epoch: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let inc_epoch = inc_epoch.filter(|&e| e >= 1);
    let cur_epoch_val = cur_epoch.unwrap_or(0);
    match inc_epoch {
        Some(epoch) if epoch > cur_epoch_val => (inc_rev.or(cur_rev), Some(epoch)),
        Some(epoch) if epoch < cur_epoch_val => (cur_rev, cur_epoch),
        Some(epoch) => {
            let next_rev = match (cur_rev, inc_rev) {
                (Some(c), Some(n)) => Some(c.max(n)),
                (None, Some(n)) => Some(n),
                (Some(c), None) => Some(c),
                (None, None) => None,
            };
            (next_rev, Some(epoch))
        }
        None => {
            let next_rev = match (cur_rev, inc_rev) {
                (Some(c), Some(n)) => Some(c.max(n)),
                (None, Some(n)) => Some(n),
                (Some(c), None) => Some(c),
                (None, None) => None,
            };
            (next_rev, cur_epoch)
        }
    }
}

pub fn set_gateway_live_telemetry(agent_id: ObjectId, telemetry: VpnGatewayLiveTelemetry) {
    // Atomically update under the DashMap shard write lock so a concurrent
    // `record_device_vpn_revision` from a command/proxy response can NEVER be
    // overwritten or erased by a racing `VpnGatewayStatus` heartbeat.
    GATEWAY_LIVE_TELEMETRY
        .entry(agent_id)
        .and_modify(|existing| {
            let (next_rev, next_epoch) = merge_device_vpn_revision_monotonic(
                existing.device_vpn_revision,
                existing.revision_epoch,
                telemetry.device_vpn_revision,
                telemetry.revision_epoch,
            );
            existing.tx_bps = telemetry.tx_bps;
            existing.rx_bps = telemetry.rx_bps;
            existing.entry_loads = telemetry.entry_loads.clone();
            existing.core_engine = telemetry.core_engine.clone();
            existing.core_version = telemetry.core_version.clone();
            existing.tls_fallback_enabled = telemetry.tls_fallback_enabled;
            existing.device_vpn_revision = next_rev;
            existing.revision_epoch = next_epoch;
        })
        .or_insert_with(|| {
            let mut initial = telemetry;
            initial.revision_epoch = initial.revision_epoch.filter(|&e| e >= 1);
            initial
        });
}

/// Extract `(device_vpn_revision, revision_epoch)` from a `DeviceVpnCommandResponse`
/// or `LocalVpnSnapshot` JSON payload.
pub fn extract_device_vpn_revision_from_json(val: &serde_json::Value) -> (Option<u64>, Option<u64>) {
    let rev = val
        .get("device_vpn_revision")
        .or_else(|| val.get("command_revision"))
        .or_else(|| val.get("revision"))
        .or_else(|| val.pointer("/snapshot/device_vpn_revision"))
        .or_else(|| val.pointer("/snapshot/command_revision"))
        .or_else(|| val.pointer("/snapshot/revision"))
        .and_then(|v| v.as_u64());
    let epoch = val
        .get("revision_epoch")
        .or_else(|| val.pointer("/snapshot/revision_epoch"))
        .and_then(|v| v.as_u64())
        .filter(|&e| e >= 1);
    (rev, epoch)
}

/// Record the latest `DeviceVPNService` `(revision, revision_epoch)` observed from
/// an agent command result or local-API snapshot reply without clobbering live throughput.
pub fn record_device_vpn_revision(
    agent_id: ObjectId,
    device_vpn_revision: Option<u64>,
    revision_epoch: Option<u64>,
) {
    if device_vpn_revision.is_none() && revision_epoch.filter(|&e| e >= 1).is_none() {
        return;
    }
    GATEWAY_LIVE_TELEMETRY
        .entry(agent_id)
        .and_modify(|existing| {
            let (next_rev, next_epoch) = merge_device_vpn_revision_monotonic(
                existing.device_vpn_revision,
                existing.revision_epoch,
                device_vpn_revision,
                revision_epoch,
            );
            existing.device_vpn_revision = next_rev;
            existing.revision_epoch = next_epoch;
        })
        .or_insert_with(|| VpnGatewayLiveTelemetry {
            device_vpn_revision,
            revision_epoch: revision_epoch.filter(|&e| e >= 1),
            ..Default::default()
        });
}

// ── Per-Node Carrier Quota & Capacity Live Telemetry (Zero-Storm) ───────────

/// Time constant for 60 s exponential moving average of live node BW/CPU/MEM.
pub const CARRIER_EMA_WINDOW_MS: f64 = 60_000.0;
/// Periodic PostgreSQL flush interval for dirty carrier byte accumulators (60 s).
pub const CARRIER_FLUSH_INTERVAL_MS: i64 = 60_000;
/// Minimum per-node cooldown between quantized telemetry topology broadcasts (30 s).
pub const CARRIER_SYNC_COOLDOWN_MS: i64 = 30_000;
/// Live utilization telemetry staleness expiry (3 min without sample -> decay to 0%).
pub const CARRIER_TELEMETRY_STALE_MS: i64 = 180_000;

/// Quantize a percentage (`0.0..=100.0`) into deterministic 5% buckets (`0, 5, ..., 100`).
pub fn quantize_pct_5(raw_pct: f64) -> u8 {
    if !raw_pct.is_finite() || raw_pct <= 0.0 {
        return 0;
    }
    let clamped = raw_pct.clamp(0.0, 100.0);
    (((clamped / 5.0).round() as u8) * 5).min(100)
}

/// Quantize elapsed fraction of the active UTC monthly billing period (`0..=100`, 5% buckets)
/// for client burn-rate pacing (`t`).
pub fn compute_quota_elapsed_pct(now_ms: i64, reset_day: u8) -> u8 {
    let start = billing_period_start_ms(now_ms, reset_day);
    let end = next_billing_reset_ms(now_ms, reset_day);
    let total = end.saturating_sub(start);
    if total <= 0 {
        return 0;
    }
    let elapsed = now_ms.saturating_sub(start).clamp(0, total);
    quantize_pct_5(((elapsed as f64) * 100.0) / (total as f64))
}

#[inline]
fn util_tier_15(pct: u8) -> u8 {
    pct.min(100) / 15
}

/// Extract a node's configured [`VpnNodeCapacity`] from `vpn_node_secret_config`
/// (falling back to defaults when unconfigured).
pub fn node_carrier_config(node: &OverlayNode) -> VpnNodeCapacity {
    node.vpn_node_secret_config
        .as_ref()
        .and_then(|s| s.carrier_config.clone())
        .unwrap_or_default()
}

/// Period- and epoch-tagged dirty carrier usage batch drained for PostgreSQL persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarrierDirtyBatch {
    pub period_start_ms: i64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub billing_mode: CarrierBillingMode,
    pub reset_day: u8,
    /// Monotonic calibration/reset epoch at the time this batch was drained.
    pub calibration_epoch: u64,
    /// Whether this batch originated from a rolled-over prior billing period.
    pub is_rollover: bool,
}

/// Pre-calibration snapshot of buffered dirty bytes captured right before a DB reset,
/// so only pre-cutpoint bytes are discarded and concurrent post-cutpoint reports are preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CarrierCalibrationSnapshot {
    pub dirty_period_start_ms: i64,
    pub dirty_tx_bytes: u64,
    pub dirty_rx_bytes: u64,
    pub rollover_period_start_ms: i64,
    pub rollover_tx_bytes: u64,
    pub rollover_rx_bytes: u64,
}

/// Per-node pod-local telemetry, 60 s utilization EMA, dirty PG flush accumulator,
/// and quantized topology-sync change state.
#[derive(Debug, Clone)]
pub struct LiveNodeTelemetry {
    /// 60 s EMA of directional peak bandwidth (`max(live_tx_bps, live_rx_bps)` bytes/sec).
    pub ema_bw_bps: f64,
    pub ema_tx_bps: f64,
    pub ema_rx_bps: f64,
    /// 60 s EMA of host CPU utilization (`0.0..=100.0`).
    pub ema_cpu_pct: f64,
    /// 60 s EMA of host memory utilization (`0.0..=100.0`).
    pub ema_mem_pct: f64,
    pub has_cpu_sample: bool,
    pub has_mem_sample: bool,
    /// Latest live host hardware specs reported by the node agent.
    pub host_cores: Option<u32>,
    pub host_ram_mb: Option<u32>,
    pub last_sample_ms: i64,

    // Dirty byte deltas waiting for periodic 60 s (or immediate threshold) PG flush,
    // plus bytes currently in flight to PG so live reads never dip mid-flush.
    // Every accumulator is tagged with its UTC `period_start_ms` so month rollover
    // never bleeds prior-period bytes into the new period.
    pub dirty_period_start_ms: i64,
    pub dirty_tx_bytes: u64,
    pub dirty_rx_bytes: u64,
    pub in_flight_period_start_ms: i64,
    pub in_flight_tx_bytes: u64,
    pub in_flight_rx_bytes: u64,
    /// Prior-period dirty bytes separated on UTC rollover so they settle against
    /// the prior period (or are ignored monotonically by PG if already rolled over)
    /// without ever bleeding into the new billing period.
    pub rollover_dirty_batch: Option<CarrierDirtyBatch>,
    pub dirty_billing_mode: CarrierBillingMode,
    pub dirty_reset_day: u8,
    pub last_flush_ms: i64,
    /// Monotonic counter incremented on every admin calibration/reset so stale
    /// flush completions or failed-flush restorations cannot overwrite newer calibration.
    pub calibration_epoch: u64,

    // Cached PG baseline so threshold crossings are detected locally without per-report reads.
    pub persisted_period_start_ms: i64,
    pub persisted_tx_bytes: u64,
    pub persisted_rx_bytes: u64,
    pub persisted_offset_bytes: i64,
    pub persisted_hydrated: bool,

    // Quantized broadcast baseline for zero-storm change detection + 30 s cooldown.
    pub last_sync_ms: i64,
    pub last_sync_quota_bucket: Option<u8>,
    pub last_sync_soft_throttled: bool,
    pub last_sync_hard_exhausted: bool,
    pub last_sync_bw_tier: u8,
    pub last_sync_cpu_tier: u8,
    pub has_synced_once: bool,
}

impl Default for LiveNodeTelemetry {
    fn default() -> Self {
        Self {
            ema_bw_bps: 0.0,
            ema_tx_bps: 0.0,
            ema_rx_bps: 0.0,
            ema_cpu_pct: 0.0,
            ema_mem_pct: 0.0,
            has_cpu_sample: false,
            has_mem_sample: false,
            host_cores: None,
            host_ram_mb: None,
            last_sample_ms: 0,
            dirty_period_start_ms: 0,
            dirty_tx_bytes: 0,
            dirty_rx_bytes: 0,
            in_flight_period_start_ms: 0,
            in_flight_tx_bytes: 0,
            in_flight_rx_bytes: 0,
            rollover_dirty_batch: None,
            dirty_billing_mode: CarrierBillingMode::default(),
            dirty_reset_day: DEFAULT_TRAFFIC_RESET_DAY,
            last_flush_ms: 0,
            calibration_epoch: 0,
            persisted_period_start_ms: 0,
            persisted_tx_bytes: 0,
            persisted_rx_bytes: 0,
            persisted_offset_bytes: 0,
            persisted_hydrated: false,
            last_sync_ms: 0,
            last_sync_quota_bucket: None,
            last_sync_soft_throttled: false,
            last_sync_hard_exhausted: false,
            last_sync_bw_tier: 0,
            last_sync_cpu_tier: 0,
            has_synced_once: false,
        }
    }
}

impl LiveNodeTelemetry {
    /// Return unflushed + in-flight `(tx_bytes, rx_bytes)` belonging ONLY to the active
    /// billing period (`period_start_ms >= cur_period_start_ms`). Prior-period dirty or
    /// in-flight bytes are strictly excluded so they NEVER bleed across UTC rollover.
    pub fn current_period_pending_deltas(&self, cur_period_start_ms: i64) -> (u64, u64) {
        let (d_tx, d_rx) = if self.dirty_period_start_ms > 0
            && self.dirty_period_start_ms >= cur_period_start_ms
        {
            (self.dirty_tx_bytes, self.dirty_rx_bytes)
        } else {
            (0, 0)
        };
        let (f_tx, f_rx) = if self.in_flight_period_start_ms > 0
            && self.in_flight_period_start_ms >= cur_period_start_ms
        {
            (self.in_flight_tx_bytes, self.in_flight_rx_bytes)
        } else {
            (0, 0)
        };
        (d_tx.saturating_add(f_tx), d_rx.saturating_add(f_rx))
    }

    /// Roll cached persisted baseline and dirty accumulator forward if `cur_start` is newer
    /// than their stored period tags, moving prior-period dirty bytes into `rollover_dirty_batch`
    /// so they settle separately without bleeding into the new month.
    ///
    /// Returns `(active_period_start, prev_period_was_hard_exhausted)`.
    fn advance_period_and_accumulate_dirty(
        &mut self,
        capacity: &VpnNodeCapacity,
        uplink_bytes: u64,
        downlink_bytes: u64,
        cur_start: i64,
    ) -> (i64, bool) {
        let prev_period_was_hard_exhausted = if self.persisted_period_start_ms > 0
            && self.persisted_period_start_ms < cur_start
        {
            let prev_billed = compute_carrier_billed_bytes(
                capacity.billing_mode,
                self.persisted_tx_bytes,
                self.persisted_rx_bytes,
                self.persisted_offset_bytes,
            );
            carrier_hard_remaining_and_exhausted(capacity, prev_billed).1
        } else {
            false
        };

        if self.persisted_period_start_ms > 0 && self.persisted_period_start_ms < cur_start {
            self.persisted_period_start_ms = cur_start;
            self.persisted_tx_bytes = 0;
            self.persisted_rx_bytes = 0;
            self.persisted_offset_bytes = 0;
        }

        if self.dirty_period_start_ms > 0 && self.dirty_period_start_ms < cur_start {
            let old_tx = std::mem::take(&mut self.dirty_tx_bytes);
            let old_rx = std::mem::take(&mut self.dirty_rx_bytes);
            let old_period = self.dirty_period_start_ms;
            if old_tx > 0 || old_rx > 0 {
                match &mut self.rollover_dirty_batch {
                    Some(existing) if existing.period_start_ms == old_period => {
                        existing.tx_bytes = existing.tx_bytes.saturating_add(old_tx);
                        existing.rx_bytes = existing.rx_bytes.saturating_add(old_rx);
                        existing.billing_mode = self.dirty_billing_mode;
                        existing.reset_day = self.dirty_reset_day;
                        existing.calibration_epoch = self.calibration_epoch;
                    }
                    _ => {
                        self.rollover_dirty_batch = Some(CarrierDirtyBatch {
                            period_start_ms: old_period,
                            tx_bytes: old_tx,
                            rx_bytes: old_rx,
                            billing_mode: self.dirty_billing_mode,
                            reset_day: self.dirty_reset_day,
                            calibration_epoch: self.calibration_epoch,
                            is_rollover: true,
                        });
                    }
                }
            }
            self.dirty_period_start_ms = cur_start;
        }

        if self.dirty_period_start_ms == 0 {
            self.dirty_period_start_ms = cur_start;
        }
        let active_period_start = self.dirty_period_start_ms.max(cur_start);
        if uplink_bytes > 0 || downlink_bytes > 0 {
            self.dirty_period_start_ms = active_period_start;
            self.dirty_tx_bytes = self.dirty_tx_bytes.saturating_add(uplink_bytes);
            self.dirty_rx_bytes = self.dirty_rx_bytes.saturating_add(downlink_bytes);
        }
        self.dirty_billing_mode = capacity.billing_mode;
        self.dirty_reset_day = capacity.quota_reset_day;
        (active_period_start, prev_period_was_hard_exhausted)
    }
}

/// Control-plane actions decided by ingesting one `VpnNodeCarrierDelta` sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CarrierTelemetrySyncDecision {
    pub flush_pg_now: bool,
    pub notify_topology: bool,
    pub push_node_auth_now: bool,
    pub hard_exhausted: bool,
}

/// Build the quantized [`VpnNodeScheduleHint`] attached to a [`VpnTopologyNode`].
pub fn build_node_schedule_hint(
    capacity: &VpnNodeCapacity,
    eff: EffectiveNodeCarrierUsage,
    live_tel: Option<&LiveNodeTelemetry>,
    now_ms: i64,
) -> VpnNodeScheduleHint {
    let tel_fresh = live_tel.is_some_and(|t| {
        t.last_sample_ms > 0 && now_ms.saturating_sub(t.last_sample_ms) <= CARRIER_TELEMETRY_STALE_MS
    });

    let bw_util_pct = if tel_fresh
        && let Some(max_mbps) = capacity.max_bandwidth_mbps.filter(|&m| m > 0)
        && let Some(t) = live_tel
    {
        let cap_bytes_per_sec = (max_mbps as f64) * 125_000.0;
        quantize_pct_5((t.ema_bw_bps / cap_bytes_per_sec) * 100.0)
    } else {
        0
    };
    let cpu_util_pct = if tel_fresh && let Some(t) = live_tel && t.has_cpu_sample {
        quantize_pct_5(t.ema_cpu_pct)
    } else {
        0
    };
    let mem_util_pct = if tel_fresh && let Some(t) = live_tel && t.has_mem_sample {
        quantize_pct_5(t.ema_mem_pct)
    } else {
        0
    };

    // `quota_used_pct` is quantized to 5% buckets strictly as a weighting/pacing hint.
    // `soft_throttled` and `hard_exhausted` MUST stay authoritative against exact unrounded
    // integer byte thresholds (`eff.used_bytes_billed >= soft_bytes / hard_bytes`), NEVER
    // derived from rounded `quota_used_pct` (e.g. 94% rounds to 95% bucket yet is NOT hard_exhausted).
    let quota_used_pct = capacity
        .monthly_quota_bytes
        .filter(|&q| q > 0)
        .map(|q| quantize_pct_5(((eff.used_bytes_billed as f64) * 100.0) / (q as f64)));
    let (soft_throttled, hard_exhausted) = match capacity.quota_threshold_bytes() {
        Some((soft_bytes, hard_bytes)) => (
            eff.used_bytes_billed >= soft_bytes,
            eff.used_bytes_billed >= hard_bytes,
        ),
        None => (false, false),
    };

    VpnNodeScheduleHint {
        priority: capacity.priority.clamp(0, 100),
        cpu_cores: capacity
            .cpu_cores
            .or_else(|| live_tel.and_then(|t| t.host_cores)),
        memory_mb: capacity
            .memory_mb
            .or_else(|| live_tel.and_then(|t| t.host_ram_mb)),
        max_bandwidth_mbps: capacity.max_bandwidth_mbps,
        traffic_policy: capacity.traffic_policy,
        bw_util_pct,
        cpu_util_pct,
        mem_util_pct,
        quota_used_pct,
        quota_elapsed_pct: compute_quota_elapsed_pct(now_ms, capacity.quota_reset_day),
        soft_limit_pct: capacity.soft_limit_pct,
        hard_limit_pct: capacity.hard_limit_pct,
        soft_throttled,
        hard_exhausted,
    }
}

/// Pod-local carrier telemetry, 60 s EMA, period-tagged dirty accumulator, per-node
/// PG flush/calibration serialization lock, and quantized sync tracker keyed by `(tenant_id, node_id)`.
pub struct NodeCarrierTelemetryTracker {
    entries: DashMap<(ObjectId, ObjectId), LiveNodeTelemetry>,
    node_locks: DashMap<(ObjectId, ObjectId), Arc<Mutex<()>>>,
}

impl Default for NodeCarrierTelemetryTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeCarrierTelemetryTracker {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            node_locks: DashMap::new(),
        }
    }

    /// Return the per-node async mutex serializing PG flushes and admin calibrations/resets
    /// for `(tenant_id, node_id)`. Always drop DashMap guards before `.await` on the returned lock.
    pub fn node_lock(&self, tenant_id: ObjectId, node_id: ObjectId) -> Arc<Mutex<()>> {
        self.node_locks
            .entry((tenant_id, node_id))
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn is_persisted_hydrated(&self, tenant_id: ObjectId, node_id: ObjectId) -> bool {
        self.entries
            .get(&(tenant_id, node_id))
            .is_some_and(|e| e.persisted_hydrated)
    }

    /// Seed the persisted PG snapshot on first report after pod startup without
    /// clobbering any concurrent dirty deltas.
    pub fn hydrate_persisted_if_absent(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        doc: Option<&VpnNodeCarrierUsageDoc>,
    ) {
        let mut entry = self.entries.entry((tenant_id, node_id)).or_default();
        if entry.persisted_hydrated {
            return;
        }
        if let Some(d) = doc {
            entry.persisted_period_start_ms = d.period_start_ms;
            entry.persisted_tx_bytes = d.used_tx_bytes;
            entry.persisted_rx_bytes = d.used_rx_bytes;
            entry.persisted_offset_bytes = d.calibrated_offset_bytes;
        }
        entry.persisted_hydrated = true;
    }

    /// Update the cached persisted PG snapshot after a successful flush and release
    /// the corresponding in-flight byte counts, guarding monotonically against stale
    /// periods or superseded calibration epochs.
    pub fn complete_flush_success(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        batch: CarrierDirtyBatch,
        doc: &VpnNodeCarrierUsageDoc,
    ) {
        let mut entry = self.entries.entry((tenant_id, node_id)).or_default();
        if entry.in_flight_period_start_ms == batch.period_start_ms {
            entry.in_flight_tx_bytes = entry.in_flight_tx_bytes.saturating_sub(batch.tx_bytes);
            entry.in_flight_rx_bytes = entry.in_flight_rx_bytes.saturating_sub(batch.rx_bytes);
            if entry.in_flight_tx_bytes == 0 && entry.in_flight_rx_bytes == 0 {
                entry.in_flight_period_start_ms = 0;
            }
        }
        if batch.calibration_epoch == entry.calibration_epoch
            && doc.period_start_ms >= entry.persisted_period_start_ms
        {
            entry.persisted_period_start_ms = doc.period_start_ms;
            entry.persisted_tx_bytes = doc.used_tx_bytes;
            entry.persisted_rx_bytes = doc.used_rx_bytes;
            entry.persisted_offset_bytes = doc.calibrated_offset_bytes;
            entry.persisted_hydrated = true;
        }
    }

    /// Snapshot pending pre-cutpoint dirty/rollover bytes right before a DB calibration/reset
    /// so `apply_calibration_snapshot` can discard ONLY pre-reset bytes while preserving any
    /// reports arriving concurrently during the DB transaction.
    pub fn snapshot_dirty_for_calibration(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
    ) -> CarrierCalibrationSnapshot {
        self.entries
            .get(&(tenant_id, node_id))
            .map(|e| CarrierCalibrationSnapshot {
                dirty_period_start_ms: e.dirty_period_start_ms,
                dirty_tx_bytes: e.dirty_tx_bytes,
                dirty_rx_bytes: e.dirty_rx_bytes,
                rollover_period_start_ms: e
                    .rollover_dirty_batch
                    .map(|b| b.period_start_ms)
                    .unwrap_or(0),
                rollover_tx_bytes: e.rollover_dirty_batch.map(|b| b.tx_bytes).unwrap_or(0),
                rollover_rx_bytes: e.rollover_dirty_batch.map(|b| b.rx_bytes).unwrap_or(0),
            })
            .unwrap_or_default()
    }

    /// Adopt the authoritative post-calibration/reset PG snapshot while preserving any
    /// carrier usage deltas that arrived concurrently during the DB calibration transaction.
    ///
    /// - `subtract_reset_snapshot = Some(snap)` (`reset == true`): subtracts only the
    ///   pre-cutpoint bytes captured in `snap`; concurrent post-cutpoint deltas stay intact.
    /// - `subtract_reset_snapshot = None` (target calibration `reset == false`): preserves
    ///   all unflushed dirty bytes that arrived after the pre-calibration flush.
    ///
    /// Increments `calibration_epoch` so stale flush completions/restorations cannot clobber
    /// this calibration. Returns `true` if `hard_exhausted` changed.
    pub fn apply_calibration_snapshot(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        doc: &VpnNodeCarrierUsageDoc,
        capacity: &VpnNodeCapacity,
        subtract_reset_snapshot: Option<CarrierCalibrationSnapshot>,
        now_ms: i64,
    ) -> bool {
        let mut entry = self.entries.entry((tenant_id, node_id)).or_default();
        let prev_hard_exhausted = entry.last_sync_hard_exhausted;
        entry.calibration_epoch = entry.calibration_epoch.saturating_add(1);

        if let Some(snap) = subtract_reset_snapshot {
            if snap.dirty_period_start_ms > 0 {
                if entry.dirty_period_start_ms == snap.dirty_period_start_ms {
                    entry.dirty_tx_bytes = entry.dirty_tx_bytes.saturating_sub(snap.dirty_tx_bytes);
                    entry.dirty_rx_bytes = entry.dirty_rx_bytes.saturating_sub(snap.dirty_rx_bytes);
                } else if let Some(rb) = &mut entry.rollover_dirty_batch
                    && rb.period_start_ms == snap.dirty_period_start_ms
                {
                    rb.tx_bytes = rb.tx_bytes.saturating_sub(snap.dirty_tx_bytes);
                    rb.rx_bytes = rb.rx_bytes.saturating_sub(snap.dirty_rx_bytes);
                    if rb.tx_bytes == 0 && rb.rx_bytes == 0 {
                        entry.rollover_dirty_batch = None;
                    }
                }
            }
            if snap.rollover_period_start_ms > 0
                && let Some(rb) = &mut entry.rollover_dirty_batch
                && rb.period_start_ms == snap.rollover_period_start_ms
            {
                rb.tx_bytes = rb.tx_bytes.saturating_sub(snap.rollover_tx_bytes);
                rb.rx_bytes = rb.rx_bytes.saturating_sub(snap.rollover_rx_bytes);
                if rb.tx_bytes == 0 && rb.rx_bytes == 0 {
                    entry.rollover_dirty_batch = None;
                }
            }
        }

        // Drop any prior-period rollover batch strictly older than the calibrated DB period.
        if let Some(rb) = &entry.rollover_dirty_batch
            && rb.period_start_ms < doc.period_start_ms
        {
            entry.rollover_dirty_batch = None;
        }
        // Clear any stale in-flight accounting belonging to an older period/epoch.
        if entry.in_flight_period_start_ms > 0 {
            entry.in_flight_period_start_ms = 0;
            entry.in_flight_tx_bytes = 0;
            entry.in_flight_rx_bytes = 0;
        }

        entry.dirty_billing_mode = capacity.billing_mode;
        entry.dirty_reset_day = capacity.quota_reset_day;
        entry.last_flush_ms = now_ms;
        entry.persisted_period_start_ms = doc.period_start_ms;
        entry.persisted_tx_bytes = doc.used_tx_bytes;
        entry.persisted_rx_bytes = doc.used_rx_bytes;
        entry.persisted_offset_bytes = doc.calibrated_offset_bytes;
        entry.persisted_hydrated = true;

        let cur_start =
            billing_period_start_ms(now_ms, capacity.quota_reset_day).max(doc.period_start_ms);
        let (pending_tx, pending_rx) = entry.current_period_pending_deltas(cur_start);
        let eff = effective_node_carrier_usage(
            Some(doc),
            pending_tx,
            pending_rx,
            capacity.billing_mode,
            capacity.quota_reset_day,
            now_ms,
        );
        let hint = build_node_schedule_hint(capacity, eff, Some(&entry), now_ms);
        entry.last_sync_ms = now_ms;
        entry.last_sync_quota_bucket = hint.quota_used_pct;
        entry.last_sync_soft_throttled = hint.soft_throttled;
        entry.last_sync_hard_exhausted = hint.hard_exhausted;
        entry.last_sync_bw_tier = util_tier_15(hint.bw_util_pct);
        entry.last_sync_cpu_tier = util_tier_15(hint.cpu_util_pct);
        entry.has_synced_once = true;
        hint.hard_exhausted != prev_hard_exhausted
    }

    /// Update the billing mode / reset day stored alongside pending dirty deltas when
    /// an admin updates `carrier_config`.
    pub fn update_node_capacity_hint(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        capacity: &VpnNodeCapacity,
    ) {
        if let Some(mut entry) = self.entries.get_mut(&(tenant_id, node_id)) {
            entry.dirty_billing_mode = capacity.billing_mode;
            entry.dirty_reset_day = capacity.quota_reset_day;
        }
    }

    /// Total unflushed + in-flight byte deltas belonging to `cur_period_start_ms`
    /// (excluding prior-period bytes so UTC rollover never bleeds old traffic into a new month).
    pub fn dirty_deltas_for_period(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        cur_period_start_ms: i64,
    ) -> (u64, u64) {
        self.entries
            .get(&(tenant_id, node_id))
            .map(|e| e.current_period_pending_deltas(cur_period_start_ms))
            .unwrap_or((0, 0))
    }

    /// Total unflushed + in-flight byte deltas for the active period at `now_unix_ms()`.
    pub fn dirty_deltas(&self, tenant_id: ObjectId, node_id: ObjectId) -> (u64, u64) {
        let now_ms = now_unix_ms() as i64;
        self.entries
            .get(&(tenant_id, node_id))
            .map(|e| {
                let cur_start = billing_period_start_ms(now_ms, e.dirty_reset_day);
                e.current_period_pending_deltas(cur_start)
            })
            .unwrap_or((0, 0))
    }

    pub fn snapshot(&self, tenant_id: ObjectId, node_id: ObjectId) -> Option<LiveNodeTelemetry> {
        self.entries
            .get(&(tenant_id, node_id))
            .map(|e| e.value().clone())
    }

    /// Atomically drain the next period-tagged dirty batch into the in-flight slot before
    /// flushing to PostgreSQL. Any rolled-over prior-period batch drains FIRST so prior-month
    /// bytes settle against the prior period before the new period advances PG.
    pub fn take_dirty_for_node(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        now_ms: i64,
    ) -> Option<CarrierDirtyBatch> {
        let mut entry = self.entries.get_mut(&(tenant_id, node_id))?;
        if let Some(batch) = entry.rollover_dirty_batch.take()
            && (batch.tx_bytes > 0 || batch.rx_bytes > 0)
        {
            if entry.in_flight_period_start_ms == batch.period_start_ms {
                entry.in_flight_tx_bytes = entry.in_flight_tx_bytes.saturating_add(batch.tx_bytes);
                entry.in_flight_rx_bytes = entry.in_flight_rx_bytes.saturating_add(batch.rx_bytes);
            } else {
                entry.in_flight_period_start_ms = batch.period_start_ms;
                entry.in_flight_tx_bytes = batch.tx_bytes;
                entry.in_flight_rx_bytes = batch.rx_bytes;
            }
            return Some(batch);
        }
        if entry.dirty_tx_bytes == 0 && entry.dirty_rx_bytes == 0 {
            return None;
        }
        let tx = std::mem::take(&mut entry.dirty_tx_bytes);
        let rx = std::mem::take(&mut entry.dirty_rx_bytes);
        let period_start_ms = if entry.dirty_period_start_ms > 0 {
            entry.dirty_period_start_ms
        } else {
            billing_period_start_ms(now_ms, entry.dirty_reset_day)
        };
        if entry.in_flight_period_start_ms == period_start_ms {
            entry.in_flight_tx_bytes = entry.in_flight_tx_bytes.saturating_add(tx);
            entry.in_flight_rx_bytes = entry.in_flight_rx_bytes.saturating_add(rx);
        } else {
            entry.in_flight_period_start_ms = period_start_ms;
            entry.in_flight_tx_bytes = tx;
            entry.in_flight_rx_bytes = rx;
        }
        entry.last_flush_ms = now_ms;
        Some(CarrierDirtyBatch {
            period_start_ms,
            tx_bytes: tx,
            rx_bytes: rx,
            billing_mode: entry.dirty_billing_mode,
            reset_day: entry.dirty_reset_day,
            calibration_epoch: entry.calibration_epoch,
            is_rollover: false,
        })
    }

    /// Restore drained dirty bytes if a PostgreSQL flush failed transiently.
    /// Rejects batches from a superseded `calibration_epoch` and keeps prior-period
    /// batches isolated in `rollover_dirty_batch` so they never bleed into a newer period.
    pub fn restore_dirty_for_node(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        batch: CarrierDirtyBatch,
    ) {
        let mut entry = self.entries.entry((tenant_id, node_id)).or_default();
        if entry.in_flight_period_start_ms == batch.period_start_ms {
            entry.in_flight_tx_bytes = entry.in_flight_tx_bytes.saturating_sub(batch.tx_bytes);
            entry.in_flight_rx_bytes = entry.in_flight_rx_bytes.saturating_sub(batch.rx_bytes);
            if entry.in_flight_tx_bytes == 0 && entry.in_flight_rx_bytes == 0 {
                entry.in_flight_period_start_ms = 0;
            }
        }
        // Never restore bytes from a superseded calibration/reset epoch.
        if batch.calibration_epoch != entry.calibration_epoch {
            return;
        }
        if batch.is_rollover
            || (entry.dirty_period_start_ms > 0
                && batch.period_start_ms < entry.dirty_period_start_ms)
        {
            match &mut entry.rollover_dirty_batch {
                Some(existing) if existing.period_start_ms == batch.period_start_ms => {
                    existing.tx_bytes = existing.tx_bytes.saturating_add(batch.tx_bytes);
                    existing.rx_bytes = existing.rx_bytes.saturating_add(batch.rx_bytes);
                }
                Some(existing) if existing.period_start_ms > batch.period_start_ms => {
                    // Already tracking a newer prior-period rollover batch; drop stale older batch.
                }
                _ => {
                    entry.rollover_dirty_batch = Some(CarrierDirtyBatch {
                        is_rollover: true,
                        ..batch
                    });
                }
            }
            return;
        }
        if entry.dirty_period_start_ms == 0 || entry.dirty_period_start_ms == batch.period_start_ms
        {
            entry.dirty_period_start_ms = batch.period_start_ms;
            entry.dirty_tx_bytes = entry.dirty_tx_bytes.saturating_add(batch.tx_bytes);
            entry.dirty_rx_bytes = entry.dirty_rx_bytes.saturating_add(batch.rx_bytes);
        }
    }

    /// Snapshot all `(tenant_id, node_id)` keys currently holding unflushed dirty bytes
    /// (current period OR rolled-over prior period), dropping DashMap shard locks before `.await`.
    pub fn list_dirty_keys(&self) -> Vec<(ObjectId, ObjectId)> {
        self.entries
            .iter()
            .filter(|e| {
                e.dirty_tx_bytes > 0
                    || e.dirty_rx_bytes > 0
                    || e.rollover_dirty_batch
                        .is_some_and(|b| b.tx_bytes > 0 || b.rx_bytes > 0)
            })
            .map(|e| *e.key())
            .collect()
    }

    /// Find any node whose cached `last_sync_hard_exhausted` is `true` from a prior UTC
    /// billing period, roll its cached baseline cleanly into the new period, and return
    /// `(tenant_id, node_id)` so the control plane proactively pushes an unblocked
    /// `VpnNodeAuthTable` + `VpnTopology` even before the next telemetry frame arrives.
    pub fn take_rolled_over_hard_exhausted(&self, now_ms: i64) -> Vec<(ObjectId, ObjectId)> {
        let mut rolled = Vec::new();
        for mut entry in self.entries.iter_mut() {
            if !entry.last_sync_hard_exhausted || entry.persisted_period_start_ms <= 0 {
                continue;
            }
            let cur_start = billing_period_start_ms(now_ms, entry.dirty_reset_day);
            if entry.persisted_period_start_ms < cur_start {
                entry.persisted_period_start_ms = cur_start;
                entry.persisted_tx_bytes = 0;
                entry.persisted_rx_bytes = 0;
                entry.persisted_offset_bytes = 0;
                if entry.dirty_period_start_ms > 0 && entry.dirty_period_start_ms < cur_start {
                    let old_tx = std::mem::take(&mut entry.dirty_tx_bytes);
                    let old_rx = std::mem::take(&mut entry.dirty_rx_bytes);
                    let old_period = entry.dirty_period_start_ms;
                    if old_tx > 0 || old_rx > 0 {
                        entry.rollover_dirty_batch = Some(CarrierDirtyBatch {
                            period_start_ms: old_period,
                            tx_bytes: old_tx,
                            rx_bytes: old_rx,
                            billing_mode: entry.dirty_billing_mode,
                            reset_day: entry.dirty_reset_day,
                            calibration_epoch: entry.calibration_epoch,
                            is_rollover: true,
                        });
                    }
                    entry.dirty_period_start_ms = cur_start;
                }
                entry.last_sync_hard_exhausted = false;
                entry.last_sync_soft_throttled = false;
                entry.last_sync_quota_bucket = Some(0);
                entry.last_sync_ms = now_ms;
                rolled.push(*entry.key());
            }
        }
        rolled
    }

    /// Accumulate a bounded final carrier byte delta for a recently demoted node
    /// (`VpnNodeRole::None`) without advancing `last_sample_ms` (so the 120 s grace window
    /// cannot be extended indefinitely by repeated reports).
    pub fn record_demoted_carrier_settlement(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        capacity: &VpnNodeCapacity,
        delta: &VpnNodeCarrierDelta,
        now_ms: i64,
    ) {
        if delta.uplink_bytes == 0 && delta.downlink_bytes == 0 {
            return;
        }
        let mut entry = self.entries.entry((tenant_id, node_id)).or_default();
        let cur_start = billing_period_start_ms(now_ms, capacity.quota_reset_day);
        let _ = entry.advance_period_and_accumulate_dirty(
            capacity,
            delta.uplink_bytes,
            delta.downlink_bytes,
            cur_start,
        );
    }

    /// Ingest one `VpnNodeCarrierDelta` sample, update 60 s EMAs and period-tagged dirty byte
    /// accumulators, and evaluate whether PG flush / quantized topology sync /
    /// immediate `VpnNodeAuthTable` push should fire.
    pub fn record_carrier_sample(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        capacity: &VpnNodeCapacity,
        delta: &VpnNodeCarrierDelta,
        now_ms: i64,
    ) -> CarrierTelemetrySyncDecision {
        let mut entry = self.entries.entry((tenant_id, node_id)).or_default();

        let alpha = if entry.last_sample_ms == 0
            || now_ms.saturating_sub(entry.last_sample_ms) > 300_000
        {
            1.0
        } else {
            let dt = now_ms.saturating_sub(entry.last_sample_ms);
            if dt <= 0 {
                1.0 - (-30_000.0_f64 / CARRIER_EMA_WINDOW_MS).exp()
            } else {
                (1.0 - (-(dt as f64) / CARRIER_EMA_WINDOW_MS).exp()).clamp(0.05, 1.0)
            }
        };

        let sample_bw = delta.live_tx_bps.max(delta.live_rx_bps) as f64;
        entry.ema_bw_bps = alpha * sample_bw + (1.0 - alpha) * entry.ema_bw_bps;
        entry.ema_tx_bps = alpha * (delta.live_tx_bps as f64) + (1.0 - alpha) * entry.ema_tx_bps;
        entry.ema_rx_bps = alpha * (delta.live_rx_bps as f64) + (1.0 - alpha) * entry.ema_rx_bps;

        if let Some(cpu) = delta.host_cpu_pct {
            let v = cpu.min(100) as f64;
            if !entry.has_cpu_sample || alpha >= 0.999 {
                entry.ema_cpu_pct = v;
                entry.has_cpu_sample = true;
            } else {
                entry.ema_cpu_pct = alpha * v + (1.0 - alpha) * entry.ema_cpu_pct;
            }
        }
        if let Some(mem) = delta.host_mem_pct {
            let v = mem.min(100) as f64;
            if !entry.has_mem_sample || alpha >= 0.999 {
                entry.ema_mem_pct = v;
                entry.has_mem_sample = true;
            } else {
                entry.ema_mem_pct = alpha * v + (1.0 - alpha) * entry.ema_mem_pct;
            }
        }
        if let Some(cores) = delta.host_cpu_cores.filter(|&c| c > 0) {
            entry.host_cores = Some(cores);
        }
        if let Some(ram) = delta.host_memory_mb.filter(|&m| m > 0) {
            entry.host_ram_mb = Some(ram);
        }
        entry.last_sample_ms = now_ms;

        // Period rollover on cached persisted baseline AND period-tagged dirty accumulator
        // so prior-period dirty/in-flight bytes NEVER bleed into the new billing period.
        let cur_start = billing_period_start_ms(now_ms, capacity.quota_reset_day);
        let (active_period_start, prev_period_was_hard_exhausted) = entry
            .advance_period_and_accumulate_dirty(
                capacity,
                delta.uplink_bytes,
                delta.downlink_bytes,
                cur_start,
            );

        let (pending_tx, pending_rx) = entry.current_period_pending_deltas(active_period_start);
        let persisted_doc = VpnNodeCarrierUsageDoc {
            id: None,
            tenant_id,
            node_id,
            period_start_ms: if entry.persisted_period_start_ms > 0 {
                entry.persisted_period_start_ms
            } else {
                active_period_start
            },
            used_tx_bytes: entry.persisted_tx_bytes,
            used_rx_bytes: entry.persisted_rx_bytes,
            used_bytes_billed: 0,
            calibrated_offset_bytes: entry.persisted_offset_bytes,
            updated_at: now_ms_truncated(),
        };
        let eff = effective_node_carrier_usage(
            Some(&persisted_doc),
            pending_tx,
            pending_rx,
            capacity.billing_mode,
            capacity.quota_reset_day,
            now_ms,
        );
        let hint = build_node_schedule_hint(capacity, eff, Some(&entry), now_ms);
        let bw_tier = util_tier_15(hint.bw_util_pct);
        let cpu_tier = util_tier_15(hint.cpu_util_pct);

        let soft_changed = if entry.has_synced_once {
            hint.soft_throttled != entry.last_sync_soft_throttled
        } else {
            hint.soft_throttled
        };
        let hard_changed = if entry.has_synced_once {
            hint.hard_exhausted != entry.last_sync_hard_exhausted
        } else {
            hint.hard_exhausted || prev_period_was_hard_exhausted
        };
        let quota_bucket_changed = if entry.has_synced_once {
            hint.quota_used_pct != entry.last_sync_quota_bucket
        } else {
            hint.quota_used_pct.is_some_and(|p| p > 0)
        };
        let bw_tier_changed = if entry.has_synced_once {
            bw_tier != entry.last_sync_bw_tier
        } else {
            bw_tier > 0
        };
        let cpu_tier_changed = if entry.has_synced_once {
            cpu_tier != entry.last_sync_cpu_tier
        } else {
            cpu_tier > 0
        };

        let cooldown_ok = entry.last_sync_ms == 0
            || now_ms.saturating_sub(entry.last_sync_ms) >= CARRIER_SYNC_COOLDOWN_MS;
        let has_rollover = entry.rollover_dirty_batch.is_some();
        let has_dirty = entry.dirty_tx_bytes > 0 || entry.dirty_rx_bytes > 0;
        let flush_interval_elapsed = entry.last_flush_ms == 0
            || now_ms.saturating_sub(entry.last_flush_ms) >= CARRIER_FLUSH_INTERVAL_MS;

        let flush_pg_now = soft_changed
            || hard_changed
            || has_rollover
            || (has_dirty && flush_interval_elapsed);
        // Push `VpnNodeAuthTable` on BOTH `false -> true` AND `true -> false` transitions
        // (e.g. hard limit tripped OR cleared by UTC rollover) so the VPS never stays stuck blocked.
        let push_node_auth_now = hard_changed;
        let notify_topology = (soft_changed || hard_changed)
            || ((quota_bucket_changed || bw_tier_changed || cpu_tier_changed) && cooldown_ok);

        if !entry.has_synced_once {
            entry.has_synced_once = true;
            entry.last_sync_quota_bucket = hint.quota_used_pct;
            entry.last_sync_soft_throttled = hint.soft_throttled;
            entry.last_sync_hard_exhausted = hint.hard_exhausted;
            entry.last_sync_bw_tier = bw_tier;
            entry.last_sync_cpu_tier = cpu_tier;
            if notify_topology {
                entry.last_sync_ms = now_ms;
            }
        } else if notify_topology {
            entry.last_sync_ms = now_ms;
            entry.last_sync_quota_bucket = hint.quota_used_pct;
            entry.last_sync_soft_throttled = hint.soft_throttled;
            entry.last_sync_hard_exhausted = hint.hard_exhausted;
            entry.last_sync_bw_tier = bw_tier;
            entry.last_sync_cpu_tier = cpu_tier;
        }

        CarrierTelemetrySyncDecision {
            flush_pg_now,
            notify_topology,
            push_node_auth_now,
            hard_exhausted: hint.hard_exhausted,
        }
    }
}

static NODE_CARRIER_TELEMETRY: LazyLock<NodeCarrierTelemetryTracker> =
    LazyLock::new(NodeCarrierTelemetryTracker::new);

/// Access the pod-local [`NodeCarrierTelemetryTracker`].
pub fn node_carrier_telemetry() -> &'static NodeCarrierTelemetryTracker {
    &NODE_CARRIER_TELEMETRY
}

/// Flush pending dirty carrier usage batches (prior-period rollover batch first, then
/// current-period batch) for one `(tenant_id, node_id)` while holding its per-node lock.
async fn flush_node_carrier_usage_locked(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
) -> Result<Option<VpnNodeCarrierUsageDoc>, meshharbor_services::dao::base::DaoError> {
    let mut last_doc = None;
    for _ in 0..2 {
        let now_ms = now_unix_ms() as i64;
        let Some(batch) = NODE_CARRIER_TELEMETRY.take_dirty_for_node(tenant_id, node_id, now_ms)
        else {
            break;
        };
        match state
            .vpn
            .record_node_carrier_usage_for_period(
                tenant_id,
                node_id,
                batch.tx_bytes,
                batch.rx_bytes,
                batch.billing_mode,
                batch.period_start_ms,
            )
            .await
        {
            Ok(doc) => {
                NODE_CARRIER_TELEMETRY.complete_flush_success(tenant_id, node_id, batch, &doc);
                last_doc = Some(doc);
            }
            Err(e) => {
                NODE_CARRIER_TELEMETRY.restore_dirty_for_node(tenant_id, node_id, batch);
                warn!(
                    tenant = %tenant_id,
                    node = %node_id,
                    period_start_ms = batch.period_start_ms,
                    %e,
                    "vpn: failed to flush dirty node carrier usage to PostgreSQL; retained in buffer"
                );
                return Err(e);
            }
        }
    }
    Ok(last_doc)
}

/// Flush pending dirty carrier usage bytes for one `(tenant_id, node_id)` to PostgreSQL,
/// serialized per node against concurrent flushes and admin calibrations.
/// Restores drained bytes on transient error so zero carrier traffic is dropped.
pub async fn flush_node_carrier_usage(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
) -> Option<VpnNodeCarrierUsageDoc> {
    let lock = NODE_CARRIER_TELEMETRY.node_lock(tenant_id, node_id);
    let _guard = lock.lock().await;
    flush_node_carrier_usage_locked(state, tenant_id, node_id)
        .await
        .ok()
        .flatten()
}

/// Serialize admin carrier quota calibration/reset with per-node PG flushing,
/// preserving any carrier usage deltas arriving concurrently during the DB transaction.
pub async fn calibrate_node_carrier_usage_coordinated(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
    target_used_bytes_billed: Option<u64>,
    reset: bool,
    capacity: &VpnNodeCapacity,
) -> Result<(VpnNodeCarrierUsageDoc, i64), meshharbor_services::dao::base::DaoError> {
    let lock = NODE_CARRIER_TELEMETRY.node_lock(tenant_id, node_id);
    let _guard = lock.lock().await;

    // Flush unflushed pod-local bytes BEFORE target calibration so the computed offset
    // accounts for all already-forwarded physical bytes; propagate DB errors rather than
    // calibrating against stale counters and losing unflushed bytes.
    if !reset {
        flush_node_carrier_usage_locked(state, tenant_id, node_id).await?;
    }

    // Capture pre-cutpoint bytes for `reset == true` so only pre-reset bytes are subtracted
    // after DB commit and concurrent reports arriving during the DB transaction are preserved.
    let pre_reset_snapshot = if reset {
        Some(NODE_CARRIER_TELEMETRY.snapshot_dirty_for_calibration(tenant_id, node_id))
    } else {
        None
    };

    let now_ms = now_unix_ms() as i64;
    let saved_usage = state
        .vpn
        .calibrate_node_carrier_usage(
            tenant_id,
            node_id,
            target_used_bytes_billed,
            reset,
            capacity.billing_mode,
            capacity.quota_reset_day,
            now_ms,
        )
        .await?;

    NODE_CARRIER_TELEMETRY.apply_calibration_snapshot(
        tenant_id,
        node_id,
        &saved_usage,
        capacity,
        pre_reset_snapshot,
        now_ms,
    );
    Ok((saved_usage, now_ms))
}

/// Flush all pending dirty node carrier byte accumulators on this pod to PostgreSQL.
pub async fn flush_pending_carrier_usage(state: &NetworkState) {
    let keys = NODE_CARRIER_TELEMETRY.list_dirty_keys();
    for (tid, nid) in keys {
        let _ = flush_node_carrier_usage(state, tid, nid).await;
    }
}

/// Proactively unblock any hard-exhausted nodes whose UTC billing period just rolled over,
/// pushing fresh `VpnNodeAuthTable` + `VpnTopology` so neither the VPS nor clients stay blocked.
pub async fn reconcile_rolled_over_hard_exhausted_nodes(state: &NetworkState) {
    let now_ms = now_unix_ms() as i64;
    let rolled = NODE_CARRIER_TELEMETRY.take_rolled_over_hard_exhausted(now_ms);
    if rolled.is_empty() {
        return;
    }
    let mut tenants_to_sync: HashSet<ObjectId> = HashSet::new();
    for (tid, nid) in rolled {
        if let Ok(node) = state.vpn.find_live_node_in_tenant(tid, nid).await
            && node.vpn_role.is_active()
            && let NodeRef::Agent { agent_id } = node.node_ref
        {
            info!(
                tenant = %tid,
                node = %nid,
                agent = %agent_id,
                "vpn: UTC billing rollover cleared carrier hard_exhausted — pushing unblocked node auth table"
            );
            push_single_node_auth_table_cluster(state, tid, nid, agent_id).await;
            tenants_to_sync.insert(tid);
        }
    }
    for tid in tenants_to_sync {
        notify_vpn_sync(state, tid, "topology", None, None).await;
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
        traffic_class: p.traffic_class,
        active_flows: p.active_flows,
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
        traffic_class: p.traffic_class,
        active_flows: p.active_flows,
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

/// Whether an agent is eligible for authenticated Web UI remote VPN control
/// (`manageable_gateways` list and `PUT /vpn/gateway/{agent_id}/config`).
///
/// Includes all VPN-capable client and gateway devices (headless Linux servers,
/// WSL, macOS, Windows, OpenWrt routers) as well as devices with an existing
/// saved gateway configuration. Authorization is still strictly enforced by
/// [`can_manage_vpn_gateway`].
pub fn is_remote_vpn_manageable(caps: Option<&VpnCaps>, has_saved_config: bool) -> bool {
    caps.is_some_and(|c| c.gateway || c.client) || has_saved_config
}

/// Whether the agent's advertised VPN capabilities allow transparent LAN
/// `router_mix` gateway mode.
///
/// Requires `caps.gateway` and `"router_mix"` in `caps.gateway_modes` (or an
/// empty `gateway_modes` list for legacy routers that advertised `gateway: true`
/// before per-mode capability lists existed). Headless client-only devices
/// (`caps.client = true, caps.gateway = false`) are strictly rejected.
pub fn supports_router_mix(caps: Option<&VpnCaps>) -> bool {
    let Some(c) = caps else {
        return false;
    };
    if !c.gateway {
        return false;
    }
    if c.gateway_modes.is_empty() {
        return true;
    }
    c.gateway_modes
        .iter()
        .any(|m| m.eq_ignore_ascii_case("router_mix"))
}

/// Deterministically sort manageable VPN devices: online first, then enabled
/// first, then case-insensitive name ascending, then `agent_id` ascending.
pub fn sort_manageable_gateways(list: &mut [VpnManageableGatewaySummary]) {
    list.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| b.enabled.cmp(&a.enabled))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.agent_id.cmp(&b.agent_id))
    });
}

/// Separate strict permission check for managing a remote VPN device / router gateway.
///
/// - Temporary/invited devices can NEVER be managed as remote VPN gateways.
/// - VPN Admins (`owner_id`, `ADMINISTRATOR`, `MANAGE_AGENTS`) can manage any
///   non-temporary VPN-capable device in the tenant.
/// - Non-admin accounts CANNOT manage shared/org devices; they may ONLY manage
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

/// Normalize an optional `agents.display_name` relative to `node_name`.
///
/// Trims surrounding whitespace and returns `None` when unset, empty, or identical
/// to `node_name` so wire payloads stay compact and backwards compatible.
pub fn normalize_node_display_name(
    raw_display_name: Option<&str>,
    node_name: &str,
) -> Option<String> {
    let trimmed = raw_display_name?.trim();
    if trimmed.is_empty() || trimmed == node_name.trim() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Extract trimmed non-empty `agents.display_name` entries keyed by `agent.id`
/// for VPN topology and admin node payloads.
pub fn build_display_name_map(agents: &[Agent]) -> HashMap<ObjectId, String> {
    let mut out = HashMap::new();
    for agent in agents {
        if let Some(aid) = agent.id
            && let Some(raw) = agent.display_name.as_deref()
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                out.insert(aid, trimmed.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
fn node_to_topology_wire(
    node: &OverlayNode,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
) -> Option<VpnTopologyNode> {
    node_to_topology_wire_with_carrier(
        node,
        caps_by_agent,
        &HashMap::new(),
        &HashMap::new(),
        None,
        now_unix_ms() as i64,
    )
}

fn node_to_topology_wire_with_carrier(
    node: &OverlayNode,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    display_names_by_agent: &HashMap<ObjectId, String>,
    usage_by_node: &HashMap<ObjectId, VpnNodeCarrierUsageDoc>,
    telemetry: Option<&NodeCarrierTelemetryTracker>,
    now_ms: i64,
) -> Option<VpnTopologyNode> {
    let node_id = node.id?;
    let agent_id = match node.node_ref {
        NodeRef::Agent { agent_id } => Some(agent_id),
        NodeRef::TunnelClient { .. } => None,
    };
    let live_caps = agent_id.and_then(|aid| caps_by_agent.get(&aid));
    let display_name = normalize_node_display_name(
        agent_id.and_then(|aid| display_names_by_agent.get(&aid).map(String::as_str)),
        &node.name,
    );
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
    let capacity = node_carrier_config(node);
    let cur_period_start = billing_period_start_ms(now_ms, capacity.quota_reset_day);
    let live_tel = telemetry.and_then(|t| t.snapshot(node.tenant_id, node_id));
    let (dirty_tx, dirty_rx) = live_tel
        .as_ref()
        .map(|t| t.current_period_pending_deltas(cur_period_start))
        .unwrap_or((0, 0));
    let eff = effective_node_carrier_usage(
        usage_by_node.get(&node_id),
        dirty_tx,
        dirty_rx,
        capacity.billing_mode,
        capacity.quota_reset_day,
        now_ms,
    );
    let schedule_hint = Some(build_node_schedule_hint(
        &capacity,
        eff,
        live_tel.as_ref(),
        now_ms,
    ));
    Some(VpnTopologyNode {
        node_id: node_id.to_hex(),
        agent_id: agent_id.map(|id| id.to_hex()),
        name: node.name.clone(),
        display_name,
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
        schedule_hint,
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
    let now_ms = now_ms_truncated().timestamp_millis();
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
    build_topology_payload_pure_with_carrier(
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
        active_devices,
        client_region_code,
        &HashMap::new(),
        None,
    )
}

/// Pure builder variant accepting per-node carrier usage & live telemetry to populate
/// [`VpnTopologyNode::schedule_hint`].
#[allow(clippy::too_many_arguments)]
pub fn build_topology_payload_pure_with_carrier(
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
    usage_by_node: &HashMap<ObjectId, VpnNodeCarrierUsageDoc>,
    telemetry: Option<&NodeCarrierTelemetryTracker>,
) -> VpnTopologyPayload {
    build_topology_payload_pure_with_carrier_and_names(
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
        &HashMap::new(),
        policies,
        profile,
        manageable_gateways,
        active_devices,
        client_region_code,
        usage_by_node,
        telemetry,
    )
}

/// Pure builder variant accepting per-agent `display_name` metadata alongside carrier usage & live telemetry.
#[allow(clippy::too_many_arguments)]
pub fn build_topology_payload_pure_with_carrier_and_names(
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
    display_names_by_agent: &HashMap<ObjectId, String>,
    policies: &[VpnTransitPolicy],
    profile: Option<&VpnUserProfile>,
    manageable_gateways: Vec<VpnManageableGatewaySummary>,
    active_devices: u32,
    client_region_code: Option<&str>,
    usage_by_node: &HashMap<ObjectId, VpnNodeCarrierUsageDoc>,
    telemetry: Option<&NodeCarrierTelemetryTracker>,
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
            can_manage_admin: None,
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
            scope_rev: 0,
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
            && let Some(wire) = node_to_topology_wire_with_carrier(
                node,
                caps_by_agent,
                display_names_by_agent,
                usage_by_node,
                telemetry,
                now_ms as i64,
            )
        {
            exits.push(wire);
        }
        if eff.allowed_entry_ids.contains(&nid)
            && let Some(wire) = node_to_topology_wire_with_carrier(
                node,
                caps_by_agent,
                display_names_by_agent,
                usage_by_node,
                telemetry,
                now_ms as i64,
            )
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
        let day = client_token_epoch_day_from_ms(now_ms);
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
        can_manage_admin: None,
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
        scope_rev: 0,
    }
}

/// Member entitlement input for building a node's [`VpnNodeAuthTablePayload`].
#[derive(Debug, Clone)]
pub struct TenantMemberVpnContext {
    pub user_id: ObjectId,
    pub is_admin: bool,
    pub grant: Option<VpnUserGrant>,
}

/// Whether a [`VpnUserGrant`] is currently active (not suspended, not expired, and
/// grants at least one exit node).
pub fn is_grant_active_at(grant: &VpnUserGrant, now_ms: i64) -> bool {
    !grant.suspended
        && grant.expires_at_ms.is_none_or(|exp| exp > now_ms)
        && !grant.allowed_exit_node_ids.is_empty()
}

/// Whether a platform user account is active and eligible to receive or use a
/// cross-tenant VPN hub grant.
pub fn is_eligible_cross_tenant_vpn_user(user: &User, approval_required: bool) -> bool {
    if user.deleted_at.is_some() {
        return false;
    }
    if approval_required {
        user.account_approval.state == AccountApprovalState::Approved
    } else {
        !matches!(
            user.account_approval.state,
            AccountApprovalState::Rejected | AccountApprovalState::Suspended
        )
    }
}

/// Combine tenant members and active cross-tenant VPN grantees into the unified
/// context list fed into `build_node_auth_table_pure_with_carrier`.
///
/// Security invariants:
/// - Tenant members keep their existing VPN Admin bit and optional grant.
/// - Cross-tenant grantees (non-members with a `vpn_user_grants` row in this hub
///   tenant) ALWAYS have `is_admin = false`, and are included ONLY when their grant
///   is active (`!suspended`, unexpired, non-empty exit allowlist) AND their user
///   account is active & approved.
pub fn build_member_and_cross_tenant_contexts(
    tenant_owner_id: ObjectId,
    member_perms: &[(ObjectId, u64)],
    grants: &[VpnUserGrant],
    cross_tenant_users: &HashMap<ObjectId, User>,
    approval_required: bool,
    now_ms: i64,
) -> Vec<TenantMemberVpnContext> {
    let grant_by_user: HashMap<ObjectId, &VpnUserGrant> =
        grants.iter().map(|g| (g.user_id, g)).collect();
    let mut member_set: HashSet<ObjectId> = HashSet::with_capacity(member_perms.len());
    let mut out = Vec::with_capacity(member_perms.len() + grants.len());

    for &(uid, perms) in member_perms {
        if !member_set.insert(uid) {
            continue;
        }
        let is_admin = is_vpn_admin(tenant_owner_id, uid, perms);
        out.push(TenantMemberVpnContext {
            user_id: uid,
            is_admin,
            grant: grant_by_user.get(&uid).copied().cloned(),
        });
    }

    for g in grants {
        if member_set.contains(&g.user_id) {
            continue;
        }
        if !is_grant_active_at(g, now_ms) {
            continue;
        }
        let Some(user) = cross_tenant_users.get(&g.user_id) else {
            continue;
        };
        if !is_eligible_cross_tenant_vpn_user(user, approval_required) {
            continue;
        }
        out.push(TenantMemberVpnContext {
            user_id: g.user_id,
            is_admin: false,
            grant: Some(g.clone()),
        });
    }

    out
}

/// Resolution result for which tenant serves a user's Smart Mesh VPN topology,
/// routing profile, and templates when queried from `own_tenant_id`.
#[derive(Debug, Clone)]
pub enum EffectiveVpnTenant {
    /// Serve VPN directly from the caller's own tenant (`own_tenant_id`).
    Local { tenant_id: ObjectId },
    /// Caller's `own_tenant_id` has NO explicit grant and NO active VPN nodes,
    /// and `user_id` holds an active cross-tenant hub grant in `hub_tenant_id`.
    /// Strictly scoped to `grant` (`is_admin` is ALWAYS `false` in `hub_tenant_id`).
    HubGrant {
        hub_tenant_id: ObjectId,
        grant: VpnUserGrant,
    },
}

impl EffectiveVpnTenant {
    pub fn tenant_id(&self) -> ObjectId {
        match self {
            Self::Local { tenant_id } => *tenant_id,
            Self::HubGrant { hub_tenant_id, .. } => *hub_tenant_id,
        }
    }
}

/// Pure selection rule for cross-tenant VPN hub fallback:
/// - If `own_tenant_id` already has a grant row for `user_id` OR has at least one
///   active (non-deleted, non-temporary, `vpn_role.is_active()`) VPN node, return `None`
///   so resolution stays strictly in `own_tenant_id`.
/// - Otherwise, select the first active cross-tenant grant in `cross_tenant_grants`
///   (`g.tenant_id != own_tenant_id && is_grant_active_at(g, now_ms)`).
pub fn select_effective_vpn_hub_grant<'a>(
    own_tenant_id: ObjectId,
    own_grant: Option<&VpnUserGrant>,
    own_live_nodes: &[OverlayNode],
    own_temp_agents: &HashSet<ObjectId>,
    cross_tenant_grants: &'a [VpnUserGrant],
    now_ms: i64,
) -> Option<&'a VpnUserGrant> {
    if own_grant.is_some() {
        return None;
    }
    let own_has_active_vpn_nodes = own_live_nodes.iter().any(|n| {
        n.deleted_at.is_none()
            && !is_node_temporary(n, own_temp_agents)
            && n.vpn_role.is_active()
    });
    if own_has_active_vpn_nodes {
        return None;
    }
    cross_tenant_grants
        .iter()
        .find(|g| g.tenant_id != own_tenant_id && is_grant_active_at(g, now_ms))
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

/// Collect the first enabled `ss2022` cell's `ss2022_server_psk_b64` per node
/// (`ingress_node_id` or `exit.node_id`) so ingress servers automatically share
/// the exact server iPSK published in live matrix subscriptions when no manual
/// `node_secret_config.ss2022_server_psk` override is set.
pub fn collect_cell_ss2022_psk_by_node(
    lines: &[meshharbor_db::models::vpn::VpnLine],
    exits: &[meshharbor_db::models::vpn::VpnExit],
    cells: &[meshharbor_db::models::vpn::VpnCell],
) -> HashMap<ObjectId, String> {
    let line_node: HashMap<ObjectId, ObjectId> = lines
        .iter()
        .filter(|l| l.enabled)
        .filter_map(|l| l.id.map(|id| (id, l.ingress_node_id)))
        .collect();
    let exit_node: HashMap<ObjectId, ObjectId> = exits
        .iter()
        .filter(|e| e.enabled)
        .filter_map(|e| e.id.map(|id| (id, e.node_id)))
        .collect();
    let mut out = HashMap::new();
    for c in cells {
        if !c.enabled || !c.protocols.iter().any(|p| p == "ss2022") {
            continue;
        }
        let Some(psk) = c
            .ss2022_server_psk_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if let Some(&lnid) = line_node.get(&c.line_id) {
            out.entry(lnid).or_insert_with(|| psk.to_string());
        }
        if let Some(&enid) = exit_node.get(&c.exit_id) {
            out.entry(enid).or_insert_with(|| psk.to_string());
        }
    }
    out
}

/// Overlay each subscriber's stable, non-rotating `VpnSubscription` credentials
/// (`protocol_uuid` and `ss2022_user_psk_b64`) onto the pushed `VpnNodeAuthTablePayload`
/// while preserving the daily HMAC credentials in `prev_*` for backward compatibility.
pub fn apply_subscription_credentials_to_auth_table(
    table: &mut VpnNodeAuthTablePayload,
    subs_by_user: &HashMap<ObjectId, meshharbor_db::models::vpn::VpnSubscription>,
    cell_ss2022_server_psk_b64: Option<&str>,
    now_ms: i64,
) {
    use base64::Engine as _;
    if let Some(psk) = cell_ss2022_server_psk_b64.filter(|s| !s.is_empty())
        && let Some(sec) = table.node_secret_config.as_mut()
        && sec
            .ss2022_server_psk
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
    {
        sec.ss2022_server_psk = Some(psk.to_string());
    }
    for entry in &mut table.entries {
        let Ok(uid) = ObjectId::parse_str(&entry.user_id) else {
            continue;
        };
        let Some(sub) = subs_by_user.get(&uid) else {
            continue;
        };

        // Propagate the earliest non-zero expiry of `min(grant.expires_at_ms, sub.expires_at_ms)`
        // into the Exit `VpnNodeAuthEntry` so subscription expiry is strictly enforced on live
        // Exit data planes too (even when `grant.expires_at_ms` is unset or later).
        let sub_exp = sub.expires_at_ms.filter(|&e| e > 0);
        let grant_exp = entry.account_expires_at_ms.filter(|&e| e > 0);
        let effective_exp = match (grant_exp, sub_exp) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        entry.account_expires_at_ms = effective_exp;
        if let Some(exp) = effective_exp {
            let exp_u64 = exp as u64;
            if entry.expires_at_ms == 0 || exp_u64 < entry.expires_at_ms {
                entry.expires_at_ms = exp_u64;
            }
        }
        if sub.suspended || sub.revoked_at.is_some() {
            entry.suspended = true;
        }

        if sub.revoked_at.is_some()
            || sub.suspended
            || sub.expires_at_ms.is_some_and(|exp| exp <= now_ms)
        {
            continue;
        }
        if let Ok(parsed_uuid) = uuid::Uuid::parse_str(sub.protocol_uuid.trim()) {
            let stable_hex = hex::encode(parsed_uuid.as_bytes());
            if entry.vless_uuid_hex.as_deref() != Some(stable_hex.as_str()) {
                entry.prev_vless_uuid_hex = entry.vless_uuid_hex.take();
                entry.vless_uuid_hex = Some(stable_hex);
            }
        }
        if !sub.ss2022_user_psk_b64.trim().is_empty()
            && let Ok(decoded) =
                base64::engine::general_purpose::STANDARD.decode(sub.ss2022_user_psk_b64.trim())
            && (decoded.len() == 16 || decoded.len() == 32)
        {
            let stable_psk_hex = hex::encode(&decoded);
            if entry.ss2022_user_psk_hex.as_deref() != Some(stable_psk_hex.as_str()) {
                entry.prev_ss2022_user_psk_hex = entry.ss2022_user_psk_hex.take();
                entry.ss2022_user_psk_hex = Some(stable_psk_hex);
            }
        }
    }
}

/// Pure, DB-free builder for [`VpnNodeAuthTablePayload`] delivered to an Entry
/// or Exit node over its authenticated agent WS.
///
/// Includes `SHA256(token)` and derived VLESS/Hysteria2/SS2022 credentials for
/// yesterday (`epoch_day - 1`), today (`epoch_day`), and tomorrow (`epoch_day + 1`)
/// at the user's current `credential_rev` with a 48h `expires_at_ms` grant TTL. Any
/// `credential_rev` increment immediately invalidates all three days' credentials.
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
    build_node_auth_table_pure_with_carrier(
        tenant_id,
        target_node,
        revision,
        secret,
        now_ms,
        members,
        live_nodes,
        temporary_agent_ids,
        caps_by_agent,
        policies,
        None,
        None,
    )
}

/// Pure, DB-free builder for [`VpnNodeAuthTablePayload`] including per-node carrier
/// quota hard-limit enforcement parameters (`carrier_billing_mode`,
/// `carrier_hard_remaining_bytes`, `carrier_hard_exhausted`).
#[allow(clippy::too_many_arguments)]
pub fn build_node_auth_table_pure_with_carrier(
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
    carrier_usage: Option<&VpnNodeCarrierUsageDoc>,
    telemetry: Option<&NodeCarrierTelemetryTracker>,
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
    let next_day = today.saturating_add(1);
    let expires_at_ms = now_ms.saturating_add(VPN_NODE_AUTH_TABLE_TTL_MS);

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
        let next_bytes =
            mint_vpn_token_bytes(secret, tenant_id, m.user_id, eff.credential_rev, next_day);

        let grant_ref = m.grant.as_ref();
        let eff_used = grant_ref
            .map(|g| effective_traffic_used_bytes(g, now_ms as i64))
            .unwrap_or(0);
        let traffic_quota = grant_ref.and_then(|g| g.traffic_quota_bytes);
        let quota_exceeded = traffic_quota.is_some_and(|q| eff_used >= q);
        let remaining_quota_bytes =
            node_remaining_quota_bytes(traffic_quota, eff_used, target_node.vpn_traffic_multiplier);

        let has_prev = prev_day != today;
        let has_next = next_day != today;
        entries.push(VpnNodeAuthEntry {
            user_id: m.user_id.to_hex(),
            token_sha256: vpn_token_bytes_sha256_hex(&cur_bytes),
            prev_token_sha256: has_prev.then(|| vpn_token_bytes_sha256_hex(&prev_bytes)),
            next_token_sha256: has_next.then(|| vpn_token_bytes_sha256_hex(&next_bytes)),
            allowed_exit_ids,
            allowed_exit_ips,
            allowed_exit_addrs,
            allow_direct_exit: eff.allow_direct_exit,
            vless_uuid_hex: Some(derive_vless_uuid_hex(&cur_bytes)),
            prev_vless_uuid_hex: has_prev.then(|| derive_vless_uuid_hex(&prev_bytes)),
            next_vless_uuid_hex: has_next.then(|| derive_vless_uuid_hex(&next_bytes)),
            hy2_auth_token: Some(derive_hy2_auth_token(&cur_bytes)),
            prev_hy2_auth_token: has_prev.then(|| derive_hy2_auth_token(&prev_bytes)),
            next_hy2_auth_token: has_next.then(|| derive_hy2_auth_token(&next_bytes)),
            ss2022_user_psk_hex: Some(derive_ss2022_user_psk_hex(&cur_bytes)),
            prev_ss2022_user_psk_hex: has_prev.then(|| derive_ss2022_user_psk_hex(&prev_bytes)),
            next_ss2022_user_psk_hex: has_next.then(|| derive_ss2022_user_psk_hex(&next_bytes)),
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
    let mut transit_relay_ip_set: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    for n in live_nodes {
        if n.deleted_at.is_some()
            || is_node_temporary(n, temporary_agent_ids)
            || !n.vpn_role.is_entry()
        {
            continue;
        }
        let ov = n.overlay_ip.trim();
        if ov.parse::<std::net::IpAddr>().is_ok() {
            transit_relay_ip_set.insert(ov.to_string());
        }
        if let Some(pub_host) = n.vpn_public_host.as_deref().map(str::trim)
            && pub_host.parse::<std::net::IpAddr>().is_ok()
        {
            transit_relay_ip_set.insert(pub_host.to_string());
        }
    }
    if target_node.vpn_role.is_exit() && !transit_relay_ip_set.is_empty() {
        // Local HarborFabric (`fabricd`) delivers forwarded Entry->Exit flows to
        // this Exit node's SS2022/VLESS-REALITY listeners over loopback (127.0.0.1 / ::1).
        // Per-user `allowed_entry_ips.is_empty()` still fails closed before checking
        // `transit_relay_ips`, and external direct connections cannot spoof TCP loopback.
        transit_relay_ip_set.insert("127.0.0.1".to_string());
        transit_relay_ip_set.insert("::1".to_string());
    }
    let transit_relay_ips: Vec<String> = transit_relay_ip_set.into_iter().collect();

    let capacity = node_carrier_config(target_node);
    let cur_period_start = billing_period_start_ms(now_ms as i64, capacity.quota_reset_day);
    let (dirty_tx, dirty_rx) = telemetry
        .map(|t| t.dirty_deltas_for_period(tenant_id, target_node_id, cur_period_start))
        .unwrap_or((0, 0));
    let eff_carrier = effective_node_carrier_usage(
        carrier_usage,
        dirty_tx,
        dirty_rx,
        capacity.billing_mode,
        capacity.quota_reset_day,
        now_ms as i64,
    );
    let (carrier_hard_remaining_bytes, carrier_hard_exhausted) =
        carrier_hard_remaining_and_exhausted(&capacity, eff_carrier.used_bytes_billed);

    Some(VpnNodeAuthTablePayload {
        tenant_id: tenant_id.to_hex(),
        node_id: target_node_id.to_hex(),
        role: target_node.vpn_role,
        revision,
        generated_at_ms: now_ms,
        entries,
        node_secret_config: target_node.vpn_node_secret_config.clone(),
        transit_routes,
        transit_relay_ips,
        carrier_billing_mode: capacity.billing_mode,
        carrier_hard_remaining_bytes,
        carrier_hard_exhausted,
        carrier_period_uplink_bytes: eff_carrier.used_tx_bytes,
        carrier_period_downlink_bytes: eff_carrier.used_rx_bytes,
    })
}

/// Whether the server should push `ServerMsg::VpnGatewayConfig` when a router
/// gateway agent connects (first connect or pending convergence).
pub fn should_reconcile_gateway_on_connect(cfg: &VpnGatewayConfig, is_first_connect: bool) -> bool {
    should_push_gateway_config(cfg)
        && (is_first_connect
            || cfg.applied_rev < cfg.desired_rev
            || cfg.apply_state != VpnGatewayApplyStateDb::Applied)
}

/// Whether a [`VpnGatewayConfig`] row represents an active declarative gateway
/// configuration that may emit `ServerMsg::VpnGatewayConfig` (`desired_rev > 0`).
///
/// When `desired_rev == 0`, the row ONLY stores non-disruptive per-device
/// metadata (such as `allowed_exit_node_ids`) for a locally-managed client
/// device; the server MUST emit `ServerMsg::VpnTopology` ONLY so the device's
/// locally running VPN state is NEVER overwritten or stopped.
pub fn should_push_gateway_config(cfg: &VpnGatewayConfig) -> bool {
    cfg.desired_rev > 0
}

fn canonical_region_group_name(region_code: &str) -> String {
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
        "" | "OTHER" => "🌍 其它地区".to_string(),
        other => format!("🌍 {other}"),
    }
}

fn split_name_prefix_and_paren(raw: &str) -> (&str, Option<&str>) {
    let trimmed = raw.trim().trim_start_matches("📍").trim();
    if let Some(idx) = trimmed.find(['(', '（']) {
        let prefix = trimmed[..idx].trim();
        let rest = &trimmed[idx..];
        let inner = rest
            .strip_prefix('(')
            .or_else(|| rest.strip_prefix('（'))
            .unwrap_or(rest);
        let paren = inner
            .split([')', '）'])
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        (prefix, paren)
    } else {
        (trimmed, None)
    }
}

fn ascii_tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

fn compact_alnum_lower(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn match_city_segment(segment: &str) -> Option<&'static str> {
    if segment.is_empty() {
        return None;
    }

    let cjk_cities: &[(&str, &[&str])] = &[
        ("HongKong", &["香港", "九龙", "中环", "新界"]),
        ("Taipei", &["台北"]),
        ("Tokyo", &["東京", "东京"]),
        ("Osaka", &["大阪"]),
        ("Seoul", &["首尔"]),
        ("Singapore", &["新加坡", "狮城"]),
        ("LosAngeles", &["洛杉矶"]),
        ("Houston", &["休斯顿", "休士顿"]),
        ("SanJose", &["圣何塞"]),
        ("Seattle", &["西雅图"]),
        ("NewYork", &["纽约"]),
        ("Dallas", &["达拉斯"]),
        ("Miami", &["迈阿密"]),
        ("Phoenix", &["凤凰城"]),
        ("Ashburn", &["阿什本"]),
        ("Toronto", &["多伦多"]),
        ("Montreal", &["蒙特利尔"]),
        ("Vancouver", &["温哥华"]),
        ("London", &["伦敦"]),
        ("Frankfurt", &["法兰克福"]),
        ("Berlin", &["柏林"]),
        ("Munich", &["慕尼黑"]),
        ("Nuremberg", &["纽伦堡"]),
        ("Paris", &["巴黎"]),
        ("Amsterdam", &["阿姆斯特丹"]),
        ("Sydney", &["悉尼"]),
        ("Melbourne", &["墨尔本"]),
        ("Zurich", &["苏黎世"]),
        ("Moscow", &["莫斯科"]),
        ("Dubai", &["迪拜"]),
        ("Bangkok", &["曼谷"]),
        ("Auckland", &["奥克兰"]),
    ];
    for &(city, needles) in cjk_cities {
        if needles.iter().any(|n| segment.contains(n)) {
            return Some(city);
        }
    }

    let compact = compact_alnum_lower(segment);
    let compact_cities: &[(&str, &[&str])] = &[
        ("HongKong", &["hongkong"]),
        ("LosAngeles", &["losangeles"]),
        ("SanJose", &["sanjose"]),
        ("NewYork", &["newyork"]),
        ("KualaLumpur", &["kualalumpur"]),
        ("SaoPaulo", &["saopaulo"]),
        ("BuenosAires", &["buenosaires"]),
        ("CapeTown", &["capetown"]),
    ];
    for &(city, needles) in compact_cities {
        if needles.iter().any(|n| compact.contains(n)) {
            return Some(city);
        }
    }

    for tok in ascii_tokens(segment) {
        let matched = match tok.as_str() {
            "hk" | "hkg" | "hongkong" => Some("HongKong"),
            "tpe" | "taipei" => Some("Taipei"),
            "tyo" | "tokyo" | "nrt" | "hnd" => Some("Tokyo"),
            "osa" | "osaka" | "kix" => Some("Osaka"),
            "sel" | "icn" | "seoul" => Some("Seoul"),
            "sg" | "sgp" | "sin" | "singapore" => Some("Singapore"),
            "la" | "lax" | "losangeles" => Some("LosAngeles"),
            "houston" | "huston" | "iah" | "hou" => Some("Houston"),
            "sjc" | "sanjose" => Some("SanJose"),
            "sea" | "seattle" => Some("Seattle"),
            "nyc" | "jfk" | "ewr" | "newyork" => Some("NewYork"),
            "dfw" | "dallas" => Some("Dallas"),
            "mia" | "miami" => Some("Miami"),
            "ord" | "chicago" => Some("Chicago"),
            "phx" | "phoenix" => Some("Phoenix"),
            "iad" | "ashburn" => Some("Ashburn"),
            "sfo" => Some("SanFrancisco"),
            "yyz" | "toronto" => Some("Toronto"),
            "yul" | "montreal" => Some("Montreal"),
            "yvr" | "vancouver" => Some("Vancouver"),
            "lon" | "lhr" | "london" => Some("London"),
            "fra" | "frankfurt" => Some("Frankfurt"),
            "ber" | "berlin" => Some("Berlin"),
            "muc" | "munich" => Some("Munich"),
            "nue" | "nuremberg" | "nuernberg" => Some("Nuremberg"),
            "par" | "cdg" | "paris" => Some("Paris"),
            "ams" | "amsterdam" => Some("Amsterdam"),
            "syd" | "sydney" => Some("Sydney"),
            "mel" | "melbourne" => Some("Melbourne"),
            "bne" | "brisbane" => Some("Brisbane"),
            "zrh" | "zurich" => Some("Zurich"),
            "arn" | "stockholm" => Some("Stockholm"),
            "hel" | "helsinki" => Some("Helsinki"),
            "mow" | "svo" | "moscow" => Some("Moscow"),
            "ist" | "istanbul" => Some("Istanbul"),
            "dxb" | "dubai" => Some("Dubai"),
            "bom" | "mumbai" => Some("Mumbai"),
            "mnl" | "manila" => Some("Manila"),
            "kul" => Some("KualaLumpur"),
            "cgk" | "jakarta" => Some("Jakarta"),
            "bkk" | "bangkok" => Some("Bangkok"),
            "akl" | "auckland" => Some("Auckland"),
            "jnb" | "johannesburg" => Some("Johannesburg"),
            "cai" | "cairo" => Some("Cairo"),
            _ => None,
        };
        if matched.is_some() {
            return matched;
        }
    }
    None
}

/// Canonical city group name inference matching `meshharbor_vpn_core::templates::infer_exit_city_name`.
fn infer_exit_city_name(exit_name: &str) -> Option<String> {
    let (prefix, paren) = split_name_prefix_and_paren(exit_name);
    if let Some(city) = match_city_segment(prefix) {
        return Some(city.to_string());
    }
    if let Some(inner) = paren
        && let Some(city) = match_city_segment(inner)
    {
        return Some(city.to_string());
    }
    None
}

struct RemovedExitScope {
    removed_exit_ids: HashSet<String>,
    removed_exit_names: HashSet<String>,
    kept_exit_names: HashSet<String>,
    removed_city_names: HashSet<String>,
    kept_city_names: HashSet<String>,
    removed_region_targets: HashSet<String>,
    removed_region_codes_upper: HashSet<String>,
    kept_region_codes_upper: HashSet<String>,
    kept_region_labels: HashSet<String>,
}

impl RemovedExitScope {
    fn is_removed_target(&self, raw_target: &str) -> bool {
        let trimmed = raw_target.trim();
        if trimmed.is_empty() {
            return false;
        }
        if self.removed_exit_ids.contains(trimmed) {
            return true;
        }
        if self.removed_exit_names.contains(trimmed) && !self.kept_exit_names.contains(trimmed) {
            return true;
        }
        if let Some(stripped) = trimmed.strip_prefix("📍").map(str::trim)
            && !stripped.is_empty()
        {
            if self.removed_exit_names.contains(stripped)
                && !self.kept_exit_names.contains(stripped)
                && !self.kept_city_names.contains(stripped)
            {
                return true;
            }
            if self.removed_city_names.contains(stripped)
                && !self.kept_city_names.contains(stripped)
                && !self.kept_exit_names.contains(stripped)
            {
                return true;
            }
        }
        if self.removed_region_targets.contains(trimmed)
            && !self.kept_region_labels.contains(trimmed)
        {
            return true;
        }
        let upper = trimmed.to_ascii_uppercase();
        if self.removed_region_codes_upper.contains(&upper)
            && !self.kept_region_codes_upper.contains(&upper)
        {
            return true;
        }
        false
    }

    fn prune_selections(&self, selections: &mut BTreeMap<String, String>) {
        selections.retain(|_, target| !self.is_removed_target(target));
    }
}

fn apply_device_exit_scope_inner(
    topo: &mut VpnTopologyPayload,
    allowed_exit_node_ids: &[ObjectId],
) -> Option<RemovedExitScope> {
    if allowed_exit_node_ids.is_empty() {
        return None;
    }

    let allowed_hex: HashSet<String> = allowed_exit_node_ids.iter().map(|id| id.to_hex()).collect();

    let mut removed_exit_ids = HashSet::new();
    let mut removed_exit_names = HashSet::new();
    let mut kept_exit_names = HashSet::new();
    let mut removed_city_names = HashSet::new();
    let mut kept_city_names = HashSet::new();
    let mut removed_exit_regions: Vec<(String, Option<String>)> = Vec::new();

    for exit in &topo.exits {
        if allowed_hex.contains(&exit.node_id) {
            kept_exit_names.insert(exit.name.trim().to_string());
            if let Some(city) = infer_exit_city_name(&exit.name) {
                kept_city_names.insert(city);
            }
        } else {
            removed_exit_ids.insert(exit.node_id.clone());
            removed_exit_names.insert(exit.name.trim().to_string());
            if let Some(city) = infer_exit_city_name(&exit.name) {
                removed_city_names.insert(city);
            }
            if let Some(code) = exit
                .region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                removed_exit_regions.push((
                    code.to_string(),
                    exit.region_label
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                ));
            }
        }
    }

    topo.exits.retain(|exit| allowed_hex.contains(&exit.node_id));

    let online_by_exit_id: HashMap<String, bool> = topo
        .exits
        .iter()
        .map(|exit| (exit.node_id.clone(), exit.online))
        .collect();

    let orig_regions: Vec<(String, String)> = topo
        .regions
        .iter()
        .map(|r| (r.region.clone(), r.label.clone()))
        .collect();

    for region in &mut topo.regions {
        region
            .exit_node_ids
            .retain(|id| online_by_exit_id.contains_key(id));
        region.online_count = region
            .exit_node_ids
            .iter()
            .filter(|id| online_by_exit_id.get(*id).copied().unwrap_or(false))
            .count();
    }
    topo.regions.retain(|region| !region.exit_node_ids.is_empty());

    let mut kept_region_codes_upper = HashSet::new();
    let mut kept_region_labels = HashSet::new();
    for region in &topo.regions {
        let code_upper = region.region.trim().to_ascii_uppercase();
        if !code_upper.is_empty() {
            kept_region_labels.insert(canonical_region_group_name(&code_upper));
            kept_region_codes_upper.insert(code_upper);
        }
        let lbl = region.label.trim();
        if !lbl.is_empty() {
            kept_region_labels.insert(lbl.to_string());
        }
    }
    for exit in &topo.exits {
        if let Some(code) = exit
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let code_upper = code.to_ascii_uppercase();
            kept_region_labels.insert(canonical_region_group_name(&code_upper));
            kept_region_codes_upper.insert(code_upper);
        }
        if let Some(lbl) = exit
            .region_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            kept_region_labels.insert(lbl.to_string());
        }
    }

    let mut removed_region_codes_upper = HashSet::new();
    let mut removed_region_targets = HashSet::new();
    for (orig_code, orig_label) in orig_regions {
        let code_upper = orig_code.trim().to_ascii_uppercase();
        if !code_upper.is_empty() && !kept_region_codes_upper.contains(&code_upper) {
            removed_region_codes_upper.insert(code_upper.clone());
            removed_region_targets.insert(orig_code.trim().to_string());
            removed_region_targets.insert(canonical_region_group_name(&code_upper));
            let lbl = orig_label.trim();
            if !lbl.is_empty() {
                removed_region_targets.insert(lbl.to_string());
            }
        }
    }
    for (code, opt_label) in removed_exit_regions {
        let code_upper = code.to_ascii_uppercase();
        if !kept_region_codes_upper.contains(&code_upper) {
            removed_region_codes_upper.insert(code_upper.clone());
            removed_region_targets.insert(code);
            removed_region_targets.insert(canonical_region_group_name(&code_upper));
            if let Some(lbl) = opt_label {
                removed_region_targets.insert(lbl);
            }
        }
    }

    topo.transit_policies.retain(|policy| {
        policy
            .target_exit_node_id
            .as_deref()
            .is_none_or(|id| online_by_exit_id.contains_key(id))
    });

    let scope = RemovedExitScope {
        removed_exit_ids,
        removed_exit_names,
        kept_exit_names,
        removed_city_names,
        kept_city_names,
        removed_region_targets,
        removed_region_codes_upper,
        kept_region_codes_upper,
        kept_region_labels,
    };

    if let Some(ref mut profile) = topo.profile {
        scope.prune_selections(&mut profile.group_selections);
    }

    Some(scope)
}

/// Apply optional per-device Exit node allowlist scoping (`allowed_exit_node_ids`)
/// onto a user-authorized [`VpnTopologyPayload`].
///
/// - When `allowed_exit_node_ids` is empty: no-op (inherits full account grant).
/// - When non-empty:
///   1. Retains ONLY `topo.exits` whose `node_id` is in `allowed_exit_node_ids`.
///   2. Filters each `VpnRegionGroup`'s `exit_node_ids` & `online_count` to match
///      remaining exits and removes regions with 0 remaining exits.
///   3. Prunes exit-targeted `topo.transit_policies` for removed exits.
///   4. Prunes `topo.profile.group_selections` entries pointing at removed exits
///      (`📍 <removed>`, `<removed>`, or exit ID) or removed regions so templates
///      cleanly fall back to remaining authorized exits.
pub fn apply_device_exit_scope(
    topo: &mut VpnTopologyPayload,
    allowed_exit_node_ids: &[ObjectId],
) {
    let _ = apply_device_exit_scope_inner(topo, allowed_exit_node_ids);
}

/// Derive a strictly monotonic `scope_rev` (Unix ms) from a persisted
/// [`VpnGatewayConfig`]'s `updated_at` timestamp.
pub fn gateway_config_scope_rev(cfg: &VpnGatewayConfig) -> u64 {
    cfg.updated_at.timestamp_millis().max(0) as u64
}

/// Prepare a `ServerMsg::VpnTopology` payload for a scope-only (`desired_rev == 0`)
/// per-device update:
/// - Applies `cfg.allowed_exit_node_ids` (if `cfg` is present),
/// - Stamps `topo.scope_rev` monotonically from `cfg.updated_at`,
/// - Clears `topo.profile = None` so an exit-scope edit NEVER overwrites the
///   agent's locally configured routing mode, template, custom rules, or bypasses.
pub fn prepare_scope_only_topology_push(
    topo: &mut VpnTopologyPayload,
    cfg: Option<&VpnGatewayConfig>,
) {
    if let Some(c) = cfg {
        apply_device_exit_scope(topo, &c.allowed_exit_node_ids);
        topo.scope_rev = gateway_config_scope_rev(c);
    } else {
        topo.scope_rev = 0;
    }
    topo.profile = None;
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
/// Platform admins hold effective `ADMINISTRATOR` on every active (non-deleted,
/// non-archived) tenant; non-platform-admins are strictly membership-gated.
pub async fn resolve_member_vpn_admin(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<(Tenant, u64, bool), ApiError> {
    if meshharbor_core::guards::is_platform_admin(&state.core, user_id) {
        let tenant = state.tenants.find_by_id(tenant_id).await?;
        if tenant.deleted_at.is_some() {
            return Err(ApiError::NotFound("Tenant not found".to_string()));
        }
        if tenant.is_archived {
            return Err(ApiError::Forbidden("Organization is archived".to_string()));
        }
        let perms = state
            .tenants
            .get_member_permissions(tenant_id, user_id)
            .await
            .unwrap_or(permissions::ADMINISTRATOR)
            | permissions::ADMINISTRATOR;
        return Ok((tenant, perms, true));
    }
    let perms = state
        .tenants
        .get_member_permissions(tenant_id, user_id)
        .await?;
    let tenant = state.tenants.find_by_id(tenant_id).await?;
    let is_admin = is_vpn_admin(tenant.owner_id, user_id, perms);
    Ok((tenant, perms, is_admin))
}

/// Find the active cross-tenant VPN hub grant for `user_id` outside `own_tenant_id`.
/// When multiple active hub grants exist, prefers the first whose hub tenant currently
/// has at least one live non-temporary exit node matching `allowed_exit_node_ids`.
async fn find_active_hub_grant_for_user(
    state: &NetworkState,
    own_tenant_id: ObjectId,
    user_id: ObjectId,
    now_ms: i64,
    strict_db: bool,
) -> Result<Option<VpnUserGrant>, ApiError> {
    let candidates: Vec<VpnUserGrant> = state
        .vpn
        .list_active_grants_for_user(user_id, now_ms)
        .await?
        .into_iter()
        .filter(|g| g.tenant_id != own_tenant_id && is_grant_active_at(g, now_ms))
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    if candidates.len() == 1 {
        return Ok(candidates.into_iter().next());
    }
    for grant in &candidates {
        let nodes = if strict_db {
            state.vpn.list_live_nodes_for_tenant(grant.tenant_id).await?
        } else {
            match state.vpn.list_live_nodes_for_tenant(grant.tenant_id).await {
                Ok(n) => n,
                Err(_) => continue,
            }
        };
        let has_live_exit = nodes.iter().any(|n| {
            n.deleted_at.is_none()
                && n.temporary.is_none()
                && n.vpn_role.is_exit()
                && n.id
                    .is_some_and(|nid| grant.allowed_exit_node_ids.contains(&nid))
        });
        if has_live_exit {
            return Ok(Some(grant.clone()));
        }
    }
    Ok(candidates.into_iter().next())
}

/// Resolve whether `(own_tenant_id, user_id)` should serve VPN locally from
/// `own_tenant_id` or transparently fall back to a cross-tenant VPN hub grant.
pub async fn resolve_effective_vpn_tenant(
    state: &NetworkState,
    own_tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<EffectiveVpnTenant, ApiError> {
    let own_grant = state.vpn.find_grant(own_tenant_id, user_id).await?;
    if own_grant.is_some() {
        return Ok(EffectiveVpnTenant::Local {
            tenant_id: own_tenant_id,
        });
    }
    let own_live_nodes = state.vpn.list_live_nodes_for_tenant(own_tenant_id).await?;
    let own_temp_agents = collect_temporary_agent_ids(state, own_tenant_id, &own_live_nodes).await;
    let own_has_active_vpn_nodes = own_live_nodes.iter().any(|n| {
        n.deleted_at.is_none()
            && !is_node_temporary(n, &own_temp_agents)
            && n.vpn_role.is_active()
    });
    if own_has_active_vpn_nodes {
        return Ok(EffectiveVpnTenant::Local {
            tenant_id: own_tenant_id,
        });
    }
    let now_ms = now_unix_ms() as i64;
    if let Some(grant) =
        find_active_hub_grant_for_user(state, own_tenant_id, user_id, now_ms, false).await?
    {
        return Ok(EffectiveVpnTenant::HubGrant {
            hub_tenant_id: grant.tenant_id,
            grant,
        });
    }
    Ok(EffectiveVpnTenant::Local {
        tenant_id: own_tenant_id,
    })
}

/// Resolve the exact set of active, permanent, approved Exit node IDs that
/// `entitlement_user_id` is authorized to use in `tenant_id` (including
/// cross-tenant VPN hub grants when applicable).
pub async fn resolve_entitlement_allowed_exit_ids(
    state: &NetworkState,
    tenant_id: ObjectId,
    entitlement_user_id: ObjectId,
) -> Result<HashSet<ObjectId>, ApiError> {
    let eff_tenant = resolve_effective_vpn_tenant(state, tenant_id, entitlement_user_id).await?;
    match eff_tenant {
        EffectiveVpnTenant::HubGrant {
            hub_tenant_id,
            grant,
        } => {
            let live_nodes = state.vpn.list_live_nodes_for_tenant(hub_tenant_id).await?;
            let temp_agents =
                collect_temporary_agent_ids(state, hub_tenant_id, &live_nodes).await;
            let eff = resolve_effective_entitlements(
                false,
                false,
                Some(&grant),
                &live_nodes,
                &temp_agents,
            );
            Ok(eff.allowed_exit_ids)
        }
        EffectiveVpnTenant::Local { tenant_id: tid } => {
            let ent_is_admin = match resolve_member_vpn_admin(state, tid, entitlement_user_id).await
            {
                Ok((_, _, is_admin)) => is_admin,
                Err(ApiError::NotAMember | ApiError::NotFound(_)) => {
                    return Ok(HashSet::new());
                }
                Err(e) => return Err(e),
            };
            let live_nodes = state.vpn.list_live_nodes_for_tenant(tid).await?;
            let temp_agents = collect_temporary_agent_ids(state, tid, &live_nodes).await;
            let grant = state.vpn.find_grant(tid, entitlement_user_id).await?;
            let eff = resolve_effective_entitlements(
                ent_is_admin,
                false,
                grant.as_ref(),
                &live_nodes,
                &temp_agents,
            );
            Ok(eff.allowed_exit_ids)
        }
    }
}

/// Resolve the entitlement user's grant-authorized Exit node hex IDs for UI
/// device-scope editors (`VpnManageableGatewaySummary.grant_exit_node_ids` and
/// `VpnGatewayStatusResponse.grant_exit_node_ids`).
///
/// - Returns an empty `Vec` when the entitlement user is an unrestricted VPN
///   admin (so Desktop/Web clients display all exits).
/// - Returns a sorted non-empty list of authorized Exit node hex IDs when the
///   entitlement user has a restricted local or cross-tenant hub grant.
pub async fn resolve_entitlement_grant_exit_node_ids(
    state: &NetworkState,
    tenant_id: ObjectId,
    entitlement_user_id: ObjectId,
) -> Result<Vec<String>, ApiError> {
    let eff_tenant = resolve_effective_vpn_tenant(state, tenant_id, entitlement_user_id).await?;
    match eff_tenant {
        EffectiveVpnTenant::HubGrant {
            hub_tenant_id,
            grant,
        } => {
            let live_nodes = state.vpn.list_live_nodes_for_tenant(hub_tenant_id).await?;
            let temp_agents =
                collect_temporary_agent_ids(state, hub_tenant_id, &live_nodes).await;
            let eff = resolve_effective_entitlements(
                false,
                false,
                Some(&grant),
                &live_nodes,
                &temp_agents,
            );
            let mut ids: Vec<String> = eff
                .allowed_exit_ids
                .into_iter()
                .map(|id| id.to_hex())
                .collect();
            ids.sort();
            Ok(ids)
        }
        EffectiveVpnTenant::Local { tenant_id: tid } => {
            let ent_is_admin = match resolve_member_vpn_admin(state, tid, entitlement_user_id).await
            {
                Ok((_, _, is_admin)) => is_admin,
                Err(ApiError::NotAMember | ApiError::NotFound(_)) => {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            };
            if ent_is_admin {
                return Ok(Vec::new());
            }
            let live_nodes = state.vpn.list_live_nodes_for_tenant(tid).await?;
            let temp_agents = collect_temporary_agent_ids(state, tid, &live_nodes).await;
            let grant = state.vpn.find_grant(tid, entitlement_user_id).await?;
            let eff = resolve_effective_entitlements(
                false,
                false,
                grant.as_ref(),
                &live_nodes,
                &temp_agents,
            );
            let mut ids: Vec<String> = eff
                .allowed_exit_ids
                .into_iter()
                .map(|id| id.to_hex())
                .collect();
            ids.sort();
            Ok(ids)
        }
    }
}

/// Look up `personal_access_owner_id` for an agent (preferring its live
/// `OverlayNode`, falling back to the `agents` table).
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
    sqlx::query_scalar::<_, Option<ObjectId>>(
        "SELECT personal_access_owner_id FROM agents \
         WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
    )
    .bind(agent_id)
    .bind(tenant_id)
    .fetch_optional(state.core.db.pool())
    .await
    .ok()
    .flatten()
    .flatten()
}

/// Strict variant of [`is_agent_vpn_restricted`] that propagates transient DB errors
/// instead of silently treating an agent as restricted (used by periodic refreshes so
/// transient DB blips preserve existing client topologies and retry cleanly).
async fn try_is_agent_vpn_restricted(
    state: &NetworkState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    let has_invite = meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .map_err(|e| ApiError::Internal(format!("device invite lookup failed: {e}")))?
        .is_some();
    if has_invite {
        return Ok(true);
    }
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        agent_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await
    .map_err(|e| ApiError::Internal(format!("containment lookup failed: {e}")))?;
    Ok(contained)
}

/// Fail-closed check for whether `agent_id` is forbidden from Smart Mesh VPN
/// roles (temporary/invited OR persistently externally contained).
pub(crate) async fn is_agent_vpn_restricted(state: &NetworkState, agent_id: ObjectId) -> bool {
    !matches!(try_is_agent_vpn_restricted(state, agent_id).await, Ok(false))
}

/// Pure fail-closed predicate combining restriction state with the DB-backed
/// `vpn_gateway_configs.superadmin_provisioned` flag (writable ONLY by
/// `trusted_superadmin_home`).
///
/// Unprovisioned contained/guest/temp devices ALWAYS remain blocked (`true`);
/// only devices explicitly provisioned by `trusted_superadmin_home` are allowed.
pub fn is_restricted_for_vpn_delivery(restricted: bool, superadmin_provisioned: bool) -> bool {
    restricted && !superadmin_provisioned
}

/// Strict variant of [`is_agent_vpn_restricted_for_delivery`] propagating DB
/// errors so periodic refreshes preserve existing state on transient errors.
pub(crate) async fn try_is_agent_vpn_restricted_for_delivery(
    state: &NetworkState,
    agent_id: ObjectId,
) -> Result<bool, ApiError> {
    let restricted = try_is_agent_vpn_restricted(state, agent_id).await?;
    if !restricted {
        return Ok(false);
    }
    let provisioned = state
        .vpn
        .is_gateway_superadmin_provisioned(agent_id)
        .await
        .map_err(|e| ApiError::Internal(format!("superadmin VPN provisioning lookup failed: {e}")))?;
    Ok(is_restricted_for_vpn_delivery(restricted, provisioned))
}

/// Fail-closed check for agent VPN self-fetch, server push, gateway status,
/// and usage reporting: allows contained/guest/temp agents **iff**
/// `vpn_gateway_configs.superadmin_provisioned == true`.
pub(crate) async fn is_agent_vpn_restricted_for_delivery(
    state: &NetworkState,
    agent_id: ObjectId,
) -> bool {
    !matches!(
        try_is_agent_vpn_restricted_for_delivery(state, agent_id).await,
        Ok(false)
    )
}

/// Collect the set of temporary/invited AND externally contained agent IDs
/// currently active in `tenant_id`. Fails closed on containment query errors.
/// Strict variant of [`collect_temporary_agent_ids`] that propagates transient DB errors
/// instead of silently marking all nodes as temporary (used by auth-table push paths so
/// a transient DB blip preserves the existing auth table on agents and retries).
async fn try_collect_temporary_agent_ids(
    state: &NetworkState,
    tenant_id: ObjectId,
    live_nodes: &[OverlayNode],
    active_agents: &[Agent],
) -> Result<HashSet<ObjectId>, ApiError> {
    let mut temp = HashSet::new();
    for n in live_nodes {
        if n.temporary.is_some()
            && let NodeRef::Agent { agent_id } = n.node_ref
        {
            temp.insert(agent_id);
        }
    }
    let facts = meshharbor_core::containment::contained_agents_in_tenant(
        &state.core,
        tenant_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await
    .map_err(|e| ApiError::Internal(format!("containment lookup failed: {e}")))?;
    for (aid, fact) in facts {
        if fact.contained {
            temp.insert(aid);
        }
    }
    for a in active_agents {
        let Some(aid) = a.id else { continue };
        if a.external_contained {
            temp.insert(aid);
            continue;
        }
        if temp.contains(&aid) {
            continue;
        }
        if meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, aid)
            .await
            .map_err(|e| ApiError::Internal(format!("device invite lookup failed: {e}")))?
            .is_some()
        {
            temp.insert(aid);
        }
    }
    Ok(temp)
}

pub(crate) async fn collect_temporary_agent_ids(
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
    // External-Access Zero-Trust Containment: exclude all externally contained
    // (receive-only) devices from Smart Mesh VPN roles, topology, and transit.
    match meshharbor_core::containment::contained_agents_in_tenant(
        &state.core,
        tenant_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await
    {
        Ok(facts) => {
            for (aid, fact) in facts {
                if fact.contained {
                    temp.insert(aid);
                }
            }
        }
        Err(_) => {
            // Fail closed: treat every agent node in `live_nodes` as restricted.
            for n in live_nodes {
                if let NodeRef::Agent { agent_id } = n.node_ref {
                    temp.insert(agent_id);
                }
            }
            return temp;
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
            if a.external_contained {
                temp.insert(aid);
                continue;
            }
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
    build_topology_for_user_inner(
        state,
        tenant_id,
        user_id,
        caller_is_temporary,
        include_manageable_gateways,
        client_region_code,
        template_id_override,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn build_topology_for_user_inner(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
    caller_is_temporary: bool,
    include_manageable_gateways: bool,
    client_region_code: Option<String>,
    template_id_override: Option<&str>,
    strict_db: bool,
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

    let (own_tenant, own_perms, own_is_admin) =
        resolve_member_vpn_admin(state, tenant_id, user_id).await?;
    let own_live_nodes = state.vpn.list_live_nodes_for_tenant(tenant_id).await?;
    let own_active_agents_opt = if strict_db {
        Some(
            state
                .fleet
                .agents
                .list_all_active_for_tenant(tenant_id)
                .await?,
        )
    } else {
        None
    };
    let own_temp_agents = if let Some(ref own_agents) = own_active_agents_opt {
        try_collect_temporary_agent_ids(state, tenant_id, &own_live_nodes, own_agents).await?
    } else {
        collect_temporary_agent_ids(state, tenant_id, &own_live_nodes).await
    };
    let own_grant = state.vpn.find_grant(tenant_id, user_id).await?;
    let now_ms = now_unix_ms();

    let own_has_active_vpn_nodes = own_live_nodes.iter().any(|n| {
        n.deleted_at.is_none()
            && !is_node_temporary(n, &own_temp_agents)
            && n.vpn_role.is_active()
    });
    let hub_grant = if own_grant.is_none() && !own_has_active_vpn_nodes {
        find_active_hub_grant_for_user(state, tenant_id, user_id, now_ms as i64, strict_db).await?
    } else {
        None
    };

    let (
        effective_tid,
        effective_is_admin,
        effective_grant,
        live_nodes,
        temp_agents,
        active_agents,
        caps_by_agent,
        manageable_gateways,
    ) = if let Some(hg) = hub_grant {
        let hub_tid = hg.tenant_id;
        // Manageable gateways ALWAYS come strictly from the caller's own tenant —
        // NEVER expose any devices or gateways from `hub_tid`!
        let manageable_gateways = if include_manageable_gateways {
            let own_active_agents = match own_active_agents_opt {
                Some(a) => a,
                None => state
                    .fleet
                    .agents
                    .list_all_active_for_tenant(tenant_id)
                    .await
                    .unwrap_or_default(),
            };
            let own_caps_by_agent = build_caps_map(state, &own_active_agents);
            build_manageable_gateways_list(
                state,
                &own_tenant,
                user_id,
                own_perms,
                &own_active_agents,
                &own_live_nodes,
                &own_temp_agents,
                &own_caps_by_agent,
            )
            .await
        } else {
            Vec::new()
        };
        let hub_live_nodes = state.vpn.list_live_nodes_for_tenant(hub_tid).await?;
        let hub_active_agents = if strict_db {
            state
                .fleet
                .agents
                .list_all_active_for_tenant(hub_tid)
                .await?
        } else {
            state
                .fleet
                .agents
                .list_all_active_for_tenant(hub_tid)
                .await
                .unwrap_or_default()
        };
        let hub_temp_agents = if strict_db {
            try_collect_temporary_agent_ids(state, hub_tid, &hub_live_nodes, &hub_active_agents)
                .await?
        } else {
            collect_temporary_agent_ids(state, hub_tid, &hub_live_nodes).await
        };
        let hub_caps_by_agent = build_caps_map(state, &hub_active_agents);
        (
            hub_tid,
            false,
            Some(hg),
            hub_live_nodes,
            hub_temp_agents,
            hub_active_agents,
            hub_caps_by_agent,
            manageable_gateways,
        )
    } else {
        let own_active_agents = match own_active_agents_opt {
            Some(a) => a,
            None => state
                .fleet
                .agents
                .list_all_active_for_tenant(tenant_id)
                .await
                .unwrap_or_default(),
        };
        let own_caps_by_agent = build_caps_map(state, &own_active_agents);
        let manageable_gateways = if include_manageable_gateways {
            build_manageable_gateways_list(
                state,
                &own_tenant,
                user_id,
                own_perms,
                &own_active_agents,
                &own_live_nodes,
                &own_temp_agents,
                &own_caps_by_agent,
            )
            .await
        } else {
            Vec::new()
        };
        (
            tenant_id,
            own_is_admin,
            own_grant,
            own_live_nodes,
            own_temp_agents,
            own_active_agents,
            own_caps_by_agent,
            manageable_gateways,
        )
    };

    let secret = load_tenant_secret(state, effective_tid).await?;
    let policies = state.vpn.list_transit_policies(effective_tid).await?;
    let profile = state.vpn.find_profile(effective_tid, user_id).await?;
    let active_devices = active_device_count_for_user(effective_tid, user_id, now_ms as i64);
    let usage_rows = if strict_db {
        state.vpn.find_all_tenant_node_usage(effective_tid).await?
    } else {
        state
            .vpn
            .find_all_tenant_node_usage(effective_tid)
            .await
            .unwrap_or_default()
    };
    let usage_by_node: HashMap<ObjectId, VpnNodeCarrierUsageDoc> = usage_rows
        .into_iter()
        .map(|u| (u.node_id, u))
        .collect();

    let display_names_by_agent = build_display_name_map(&active_agents);
    let mut payload = build_topology_payload_pure_with_carrier_and_names(
        effective_tid,
        user_id,
        effective_is_admin,
        false,
        &secret,
        now_ms,
        effective_grant.as_ref(),
        &live_nodes,
        &temp_agents,
        &caps_by_agent,
        &display_names_by_agent,
        &policies,
        profile.as_ref(),
        manageable_gateways,
        active_devices,
        client_region_code.as_deref(),
        &usage_by_node,
        Some(&NODE_CARRIER_TELEMETRY),
    );

    // Backfill Entry region (GeoIP) and Entry/Exit `public_host` (physical_public_ip / public_ip)
    // when admin left those fields unset so zone-aware routing and direct public UDP Game Boost
    // endpoints (`mhgame1`) resolve to reachable public IPs instead of unroutable overlay IPs.
    let need_region = payload
        .entries
        .iter()
        .any(|e| e.region.as_deref().map(str::trim).unwrap_or("").is_empty());
    let need_public_host = payload
        .entries
        .iter()
        .chain(payload.exits.iter())
        .any(|n| n.public_host.as_deref().map(str::trim).unwrap_or("").is_empty());
    if need_region || need_public_host {
        let agent_by_hex: HashMap<String, &Agent> = active_agents
            .iter()
            .filter_map(|a| a.id.map(|id| (id.to_hex(), a)))
            .collect();
        for entry in &mut payload.entries {
            if let Some(aid_hex) = entry.agent_id.as_deref()
                && let Some(agent) = agent_by_hex.get(aid_hex)
            {
                if entry
                    .region
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    entry.region =
                        meshharbor_mod_fleet::socket::agent_effective_country(&state.fleet, agent);
                }
                if entry
                    .public_host
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    entry.public_host = agent
                        .physical_public_ip
                        .as_deref()
                        .or(agent.public_ip.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                }
            }
        }
        for exit in &mut payload.exits {
            if exit
                .public_host
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
                && let Some(aid_hex) = exit.agent_id.as_deref()
                && let Some(agent) = agent_by_hex.get(aid_hex)
            {
                exit.public_host = agent
                    .physical_public_ip
                    .as_deref()
                    .or(agent.public_ip.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
        }
    }

    // Attach server-hosted template catalog summaries and active template ETag so
    // clients immediately detect template updates and download on demand.
    let templates = crate::vpn_templates::load_tenant_templates(state, effective_tid).await;
    apply_active_template_metadata(&mut payload, &templates, template_id_override);

    Ok(payload)
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn build_manageable_gateways_pure(
    tenant_owner_id: ObjectId,
    caller_user_id: ObjectId,
    perms: u64,
    active_agents: &[Agent],
    temp_agents: &HashSet<ObjectId>,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    cfg_by_agent: &HashMap<ObjectId, VpnGatewayConfig>,
    personal_owner_by_agent: &HashMap<ObjectId, Option<ObjectId>>,
    live_online_agents: &HashSet<ObjectId>,
    grant_exit_node_ids_by_user: &HashMap<ObjectId, Vec<String>>,
) -> Vec<VpnManageableGatewaySummary> {
    build_manageable_gateways_pure_opts(
        tenant_owner_id,
        caller_user_id,
        perms,
        active_agents,
        temp_agents,
        caps_by_agent,
        cfg_by_agent,
        personal_owner_by_agent,
        live_online_agents,
        grant_exit_node_ids_by_user,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_manageable_gateways_pure_opts(
    tenant_owner_id: ObjectId,
    caller_user_id: ObjectId,
    perms: u64,
    active_agents: &[Agent],
    temp_agents: &HashSet<ObjectId>,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    cfg_by_agent: &HashMap<ObjectId, VpnGatewayConfig>,
    personal_owner_by_agent: &HashMap<ObjectId, Option<ObjectId>>,
    live_online_agents: &HashSet<ObjectId>,
    grant_exit_node_ids_by_user: &HashMap<ObjectId, Vec<String>>,
    include_temp_for_superadmin: bool,
) -> Vec<VpnManageableGatewaySummary> {
    let mut out = Vec::new();
    for a in active_agents {
        let Some(aid) = a.id else { continue };
        let is_temp = temp_agents.contains(&aid);
        if is_temp && !include_temp_for_superadmin {
            continue;
        }
        let caps = caps_by_agent.get(&aid);
        let cfg = cfg_by_agent.get(&aid);
        let is_gateway_capable = is_remote_vpn_manageable(caps, cfg.is_some());
        if !is_gateway_capable {
            continue;
        }
        let personal_owner = personal_owner_by_agent.get(&aid).copied().flatten();
        if !can_manage_vpn_gateway(
            tenant_owner_id,
            caller_user_id,
            perms,
            a.owner_user_id,
            personal_owner,
            is_temp && !include_temp_for_superadmin,
        ) {
            continue;
        }
        let online = matches!(a.status, AgentStatus::Online) || live_online_agents.contains(&aid);
        let live_caps = cfg
            .and_then(|c| c.live_caps.clone().map(vpn_caps_to_wire))
            .or_else(|| caps.cloned());
        let entitlement_uid = cfg.map(|c| c.entitlement_user_id).unwrap_or(a.owner_user_id);
        let grant_exit_node_ids = grant_exit_node_ids_by_user
            .get(&entitlement_uid)
            .cloned()
            .unwrap_or_default();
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
            allowed_exit_node_ids: cfg
                .map(|c| {
                    c.allowed_exit_node_ids
                        .iter()
                        .map(|id| id.to_hex())
                        .collect()
                })
                .unwrap_or_default(),
            grant_exit_node_ids,
        });
    }
    sort_manageable_gateways(&mut out);
    out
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
    let configs = match state.vpn.list_gateway_configs(tenant_id).await {
        Ok(c) => c,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: omitting manageable gateways because loading vpn_gateway_configs failed"
            );
            return Vec::new();
        }
    };
    let cfg_by_agent: HashMap<ObjectId, VpnGatewayConfig> =
        configs.into_iter().map(|c| (c.agent_id, c)).collect();
    let node_by_agent: HashMap<ObjectId, &OverlayNode> = live_nodes
        .iter()
        .filter_map(|n| match n.node_ref {
            NodeRef::Agent { agent_id } => Some((agent_id, n)),
            NodeRef::TunnelClient { .. } => None,
        })
        .collect();

    let include_temp_for_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, caller_user_id)
            .await
            .is_some();

    let mut personal_owner_by_agent = HashMap::new();
    let mut live_online_agents = HashSet::new();
    let mut entitlement_uids = HashSet::new();
    for a in active_agents {
        let Some(aid) = a.id else { continue };
        let is_temp = temp_agents.contains(&aid);
        if is_temp && !include_temp_for_superadmin {
            continue;
        }
        let caps = caps_by_agent.get(&aid);
        let cfg = cfg_by_agent.get(&aid);
        if !is_remote_vpn_manageable(caps, cfg.is_some()) {
            continue;
        }
        let personal_owner =
            lookup_agent_personal_owner(state, tenant_id, aid, node_by_agent.get(&aid).copied())
                .await;
        personal_owner_by_agent.insert(aid, personal_owner);
        if state.fleet.rc_hub.is_agent_online(aid) {
            live_online_agents.insert(aid);
        }
        if can_manage_vpn_gateway(
            tenant.owner_id,
            caller_user_id,
            perms,
            a.owner_user_id,
            personal_owner,
            is_temp && !include_temp_for_superadmin,
        ) {
            let ent_uid = cfg.map(|c| c.entitlement_user_id).unwrap_or(a.owner_user_id);
            entitlement_uids.insert(ent_uid);
        }
    }

    let own_has_active_vpn_nodes = live_nodes.iter().any(|n| {
        n.deleted_at.is_none()
            && !is_node_temporary(n, temp_agents)
            && n.vpn_role.is_active()
    });
    let mut grant_exit_node_ids_by_user: HashMap<ObjectId, Vec<String>> = HashMap::new();
    if !entitlement_uids.is_empty() {
        if own_has_active_vpn_nodes {
            let grants_by_user: HashMap<ObjectId, VpnUserGrant> = match state
                .vpn
                .list_grants(tenant_id)
                .await
            {
                Ok(gs) => gs.into_iter().map(|g| (g.user_id, g)).collect(),
                Err(e) => {
                    warn!(
                        tenant = %tenant_id,
                        error = %e,
                        "vpn: failed to load grants while resolving manageable gateway scopes"
                    );
                    HashMap::new()
                }
            };
            for ent_uid in entitlement_uids {
                let is_admin = match resolve_member_vpn_admin(state, tenant_id, ent_uid).await {
                    Ok((_, _, admin)) => admin,
                    Err(_) => continue,
                };
                if is_admin {
                    grant_exit_node_ids_by_user.insert(ent_uid, Vec::new());
                    continue;
                }
                let eff = resolve_effective_entitlements(
                    false,
                    false,
                    grants_by_user.get(&ent_uid),
                    live_nodes,
                    temp_agents,
                );
                let mut ids: Vec<String> = eff
                    .allowed_exit_ids
                    .into_iter()
                    .map(|id| id.to_hex())
                    .collect();
                ids.sort();
                grant_exit_node_ids_by_user.insert(ent_uid, ids);
            }
        } else {
            for ent_uid in entitlement_uids {
                match resolve_entitlement_grant_exit_node_ids(state, tenant_id, ent_uid).await {
                    Ok(ids) => {
                        grant_exit_node_ids_by_user.insert(ent_uid, ids);
                    }
                    Err(e) => {
                        warn!(
                            tenant = %tenant_id,
                            user = %ent_uid,
                            error = %e,
                            "vpn: failed to resolve entitlement grant exit scope for manageable gateway"
                        );
                    }
                }
            }
        }
    }

    build_manageable_gateways_pure_opts(
        tenant.owner_id,
        caller_user_id,
        perms,
        active_agents,
        temp_agents,
        caps_by_agent,
        &cfg_by_agent,
        &personal_owner_by_agent,
        &live_online_agents,
        &grant_exit_node_ids_by_user,
        include_temp_for_superadmin,
    )
}

/// Build a full [`VpnGatewayConfigPayload`] for a router gateway, resolving its
/// topology strictly under `cfg.entitlement_user_id` (fail-closed if the bound
/// user is no longer a member of `tenant_id`).
pub async fn build_gateway_config_payload(
    state: &NetworkState,
    tenant_id: ObjectId,
    cfg: &VpnGatewayConfig,
) -> Result<VpnGatewayConfigPayload, ApiError> {
    build_gateway_config_payload_inner(state, tenant_id, cfg, false).await
}

async fn build_gateway_config_payload_inner(
    state: &NetworkState,
    tenant_id: ObjectId,
    cfg: &VpnGatewayConfig,
    strict_db: bool,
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
    let mut topology = match build_topology_for_user_inner(
        state,
        tenant_id,
        cfg.entitlement_user_id,
        false,
        false,
        client_region_code,
        Some(cfg.template_preset.as_str()),
        strict_db,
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
                can_manage_admin: None,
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
                scope_rev: 0,
            }
        }
        Err(e) => return Err(e),
    };

    let mut group_selections = cfg.group_selections.clone();
    if let Some(removed_scope) =
        apply_device_exit_scope_inner(&mut topology, &cfg.allowed_exit_node_ids)
    {
        removed_scope.prune_selections(&mut group_selections);
    }
    let scope_rev = gateway_config_scope_rev(cfg);
    topology.scope_rev = scope_rev;

    Ok(VpnGatewayConfigPayload {
        tenant_id: tenant_id.to_hex(),
        agent_id: cfg.agent_id.to_hex(),
        desired_rev: cfg.desired_rev,
        enabled: cfg.enabled,
        gateway_mode: gateway_mode_to_wire(cfg.gateway_mode),
        route_mode: route_mode_to_wire(cfg.route_mode),
        template_preset: meshharbor_db::models::vpn::validate_template_id(&cfg.template_preset)
            .unwrap_or_else(|_| cfg.template_preset.clone()),
        group_selections,
        custom_rules: cfg.custom_rules.clone(),
        lan_fail_policy: lan_fail_policy_to_wire(cfg.lan_fail_policy),
        cn_bypass: cfg.cn_bypass,
        ipv6_redir: cfg.ipv6_redir,
        adblock_enabled: cfg.adblock_enabled,
        dns_port: cfg.dns_port,
        allow_lan_proxy: cfg.allow_lan_proxy,
        entitlement_user_id: cfg.entitlement_user_id.to_hex(),
        scope_rev,
        topology,
    })
}

/// Load all live tenant members PLUS any active cross-tenant VPN grantees in
/// `tenant_id` with their VPN Admin bit and explicit grants.
async fn load_tenant_member_contexts(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Result<Vec<TenantMemberVpnContext>, ApiError> {
    let tenant = state.tenants.find_by_id(tenant_id).await?;
    let mut member_ids: HashSet<ObjectId> = state
        .tenants
        .member_user_ids(tenant_id)
        .await?
        .into_iter()
        .collect();
    member_ids.insert(tenant.owner_id);

    let grants = state.vpn.list_grants(tenant_id).await?;

    let mut member_perms = Vec::with_capacity(member_ids.len());
    for &uid in &member_ids {
        match state.tenants.get_member_permissions(tenant_id, uid).await {
            Ok(perms) => member_perms.push((uid, perms)),
            Err(
                meshharbor_services::dao::base::DaoError::NotAMember
                | meshharbor_services::dao::base::DaoError::NotFound,
            ) => {
                // Member left concurrently between listing `member_ids` and loading permissions.
                continue;
            }
            Err(e) => return Err(ApiError::from(e)),
        }
    }

    let now_ms = now_unix_ms() as i64;
    let cross_tenant_uids: Vec<ObjectId> = grants
        .iter()
        .filter(|g| !member_ids.contains(&g.user_id) && is_grant_active_at(g, now_ms))
        .map(|g| g.user_id)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let cross_tenant_users: HashMap<ObjectId, User> = if cross_tenant_uids.is_empty() {
        HashMap::new()
    } else {
        state
            .users
            .find_by_ids(&cross_tenant_uids)
            .await?
            .into_iter()
            .filter_map(|u| u.id.map(|id| (id, u)))
            .collect()
    };

    Ok(build_member_and_cross_tenant_contexts(
        tenant.owner_id,
        &member_perms,
        &grants,
        &cross_tenant_users,
        state.core.settings.auth.account_approval.enabled,
        now_ms,
    ))
}

/// Whether a Hub VPN frame delivery error is transient/retryable (e.g. channel backpressure)
/// as opposed to an offline or pre-VPN legacy agent.
pub fn is_retryable_vpn_send_err(err: &meshharbor_remote_control::error::Error) -> bool {
    !matches!(
        err,
        meshharbor_remote_control::error::Error::AgentOffline(_)
            | meshharbor_remote_control::error::Error::ExecUnsupported(_)
    )
}

/// Whether an [`ApiError`] during periodic VPN build/refresh is transient/retryable
/// (e.g. database error) rather than an expected non-member / missing-resource condition.
pub fn is_retryable_vpn_api_err(err: &ApiError) -> bool {
    !matches!(
        err,
        ApiError::NotFound(_)
            | ApiError::NotAMember
            | ApiError::Forbidden(_)
            | ApiError::BadRequest(_)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthTablePushOutcome {
    /// Auth table(s) were built and enqueued to all connected active Entry/Exit nodes.
    Pushed,
    /// Tenant has no connected active Entry/Exit nodes (or tenant was deleted).
    NoActiveNodes,
    /// Transient DB or Hub channel error occurred; preserve existing agent snapshot and retry.
    RetryableError,
}

/// Push fresh `ServerMsg::VpnNodeAuthTable` to every locally-connected
/// VPN-capable Entry/Exit agent in `tenant_id`.
pub async fn push_node_auth_tables_local(state: &NetworkState, tenant_id: ObjectId) {
    if push_node_auth_tables_local_inner(state, tenant_id).await
        == AuthTablePushOutcome::RetryableError
    {
        mark_vpn_tenant_refresh_dirty(tenant_id, true, false);
    }
}

/// Serialized, fail-safe implementation of [`push_node_auth_tables_local`]:
/// - Holds per-tenant push lock so concurrent refreshes cannot overtake newer revisions.
/// - Reads `revision` before member grants so stale grants never claim a newer revision.
/// - Propagates all authorization-critical DB errors (never pushes truncated grants/policies/usage).
/// - Tracks retryable Hub `SendFailed` backpressure errors so the ticker retries cleanly.
async fn push_node_auth_tables_local_inner(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> AuthTablePushOutcome {
    let tenant_lock = tenant_auth_push_lock(tenant_id);
    let _guard = tenant_lock.lock().await;

    let connected = state
        .fleet
        .rc_hub
        .connected_vpn_agents_in_tenant(tenant_id);
    if connected.is_empty() {
        return AuthTablePushOutcome::NoActiveNodes;
    }
    let connected_ids: HashSet<ObjectId> = connected.into_iter().map(|(aid, _)| aid).collect();

    let live_nodes = match state.vpn.list_live_nodes_for_tenant(tenant_id).await {
        Ok(nodes) => nodes,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: skipping node auth table push because loading live overlay nodes failed"
            );
            return AuthTablePushOutcome::RetryableError;
        }
    };
    let has_connected_active_vpn_node = live_nodes.iter().any(|node| {
        node.vpn_role.is_active()
            && matches!(node.node_ref, NodeRef::Agent { agent_id } if connected_ids.contains(&agent_id))
    });
    if !has_connected_active_vpn_node {
        return AuthTablePushOutcome::NoActiveNodes;
    }

    // Read tenant revision BEFORE loading member grants so an older grant snapshot can
    // never be stamped with a newer revision.
    let revision = match state.vpn.current_tenant_vpn_revision(tenant_id).await {
        Ok(rev) => rev,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: skipping node auth table push because loading tenant VPN revision failed"
            );
            return AuthTablePushOutcome::RetryableError;
        }
    };
    let secret = match load_tenant_secret(state, tenant_id).await {
        Ok(secret) => secret,
        Err(e) if !is_retryable_vpn_api_err(&e) => return AuthTablePushOutcome::NoActiveNodes,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: skipping node auth table push because loading tenant VPN secret failed"
            );
            return AuthTablePushOutcome::RetryableError;
        }
    };
    let members = match load_tenant_member_contexts(state, tenant_id).await {
        Ok(members) => members,
        Err(e) if !is_retryable_vpn_api_err(&e) => return AuthTablePushOutcome::NoActiveNodes,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: skipping node auth table push because loading tenant member contexts failed"
            );
            return AuthTablePushOutcome::RetryableError;
        }
    };
    let policies = match state.vpn.list_transit_policies(tenant_id).await {
        Ok(policies) => policies,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: skipping node auth table push because loading transit policies failed"
            );
            return AuthTablePushOutcome::RetryableError;
        }
    };
    let active_agents = match state.fleet.agents.list_all_active_for_tenant(tenant_id).await {
        Ok(agents) => agents,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: skipping node auth table push because loading active agents failed"
            );
            return AuthTablePushOutcome::RetryableError;
        }
    };
    let temp_agents =
        match try_collect_temporary_agent_ids(state, tenant_id, &live_nodes, &active_agents).await {
            Ok(temp) => temp,
            Err(e) => {
                warn!(
                    tenant = %tenant_id,
                    error = %e,
                    "vpn: skipping node auth table push because containment/invite lookup failed"
                );
                return AuthTablePushOutcome::RetryableError;
            }
        };
    let caps_by_agent = build_caps_map(state, &active_agents);
    let usage_by_node: HashMap<ObjectId, VpnNodeCarrierUsageDoc> =
        match state.vpn.find_all_tenant_node_usage(tenant_id).await {
            Ok(rows) => rows.into_iter().map(|u| (u.node_id, u)).collect(),
            Err(e) => {
                warn!(
                    tenant = %tenant_id,
                    error = %e,
                    "vpn: skipping node auth table push because loading node carrier usage failed"
                );
                return AuthTablePushOutcome::RetryableError;
            }
        };
    let now_ms = now_unix_ms();

    let mut all_sent = true;
    let subs_by_user: HashMap<ObjectId, meshharbor_db::models::vpn::VpnSubscription> =
        crate::vpn_matrix::load_tenant_subscriptions(&state.db, tenant_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.user_id, s))
            .collect();
    let cell_ss2022_psk_by_node: HashMap<ObjectId, String> =
        match crate::vpn_matrix::load_tenant_matrix(&state.db, tenant_id).await {
            Ok((lines, exits, cells)) => {
                collect_cell_ss2022_psk_by_node(&lines, &exits, &cells)
            }
            Err(_) => HashMap::new(),
        };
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
        let carrier_usage = node.id.and_then(|nid| usage_by_node.get(&nid));
        if let Some(mut table) = build_node_auth_table_pure_with_carrier(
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
            carrier_usage,
            Some(&NODE_CARRIER_TELEMETRY),
        ) {
            let cell_psk = node.id.and_then(|nid| cell_ss2022_psk_by_node.get(&nid).map(String::as_str));
            apply_subscription_credentials_to_auth_table(&mut table, &subs_by_user, cell_psk, now_ms as i64);
            if let Err(e) = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                agent_id,
                tenant_id,
                ServerMsg::VpnNodeAuthTable {
                    payload: Box::new(table),
                },
            ) && is_retryable_vpn_send_err(&e)
            {
                warn!(
                    tenant = %tenant_id,
                    agent = %agent_id,
                    error = %e,
                    "vpn: retryable failure enqueueing VpnNodeAuthTable"
                );
                all_sent = false;
            }
        }
    }
    if all_sent {
        AuthTablePushOutcome::Pushed
    } else {
        AuthTablePushOutcome::RetryableError
    }
}

/// Push a fresh `ServerMsg::VpnNodeAuthTable` to ONE locally connected Entry/Exit node
/// (used on carrier `hard_exhausted` transitions in either direction and on agent connect).
/// Returns `true` if delivered on this pod.
pub async fn push_single_node_auth_table_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
    agent_id: ObjectId,
) -> bool {
    let tenant_lock = tenant_auth_push_lock(tenant_id);
    let _guard = tenant_lock.lock().await;

    if !state
        .fleet
        .rc_hub
        .connected_vpn_agents_in_tenant(tenant_id)
        .iter()
        .any(|(aid, _)| *aid == agent_id)
    {
        return false;
    }
    let Ok(revision) = state.vpn.current_tenant_vpn_revision(tenant_id).await else {
        return false;
    };
    let Ok(secret) = load_tenant_secret(state, tenant_id).await else {
        return false;
    };
    let Ok(live_nodes) = state.vpn.list_live_nodes_for_tenant(tenant_id).await else {
        return false;
    };
    let Some(target_node) = live_nodes.iter().find(|n| n.id == Some(node_id)) else {
        return false;
    };
    if !target_node.vpn_role.is_active() {
        return false;
    }
    let Ok(members) = load_tenant_member_contexts(state, tenant_id).await else {
        return false;
    };
    let Ok(policies) = state.vpn.list_transit_policies(tenant_id).await else {
        return false;
    };
    let Ok(active_agents) = state.fleet.agents.list_all_active_for_tenant(tenant_id).await else {
        return false;
    };
    let Ok(temp_agents) =
        try_collect_temporary_agent_ids(state, tenant_id, &live_nodes, &active_agents).await
    else {
        return false;
    };
    if is_node_temporary(target_node, &temp_agents) {
        return false;
    }
    let caps_by_agent = build_caps_map(state, &active_agents);
    let Ok(carrier_usage) = state.vpn.find_node_usage(tenant_id, node_id).await else {
        return false;
    };
    let now_ms = now_unix_ms();
    if let Some(mut table) = build_node_auth_table_pure_with_carrier(
        tenant_id,
        target_node,
        revision,
        &secret,
        now_ms,
        &members,
        &live_nodes,
        &temp_agents,
        &caps_by_agent,
        &policies,
        carrier_usage.as_ref(),
        Some(&NODE_CARRIER_TELEMETRY),
    ) {
        let subs_by_user: HashMap<ObjectId, meshharbor_db::models::vpn::VpnSubscription> =
            crate::vpn_matrix::load_tenant_subscriptions(&state.db, tenant_id)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|s| (s.user_id, s))
                .collect();
        let cell_psk_map: HashMap<ObjectId, String> =
            match crate::vpn_matrix::load_tenant_matrix(&state.db, tenant_id).await {
                Ok((lines, exits, cells)) => {
                    collect_cell_ss2022_psk_by_node(&lines, &exits, &cells)
                }
                Err(_) => HashMap::new(),
            };
        let cell_psk = cell_psk_map.get(&node_id).map(String::as_str);
        apply_subscription_credentials_to_auth_table(&mut table, &subs_by_user, cell_psk, now_ms as i64);
        return state
            .fleet
            .rc_hub
            .send_vpn_to_agent_in_tenant(
                agent_id,
                tenant_id,
                ServerMsg::VpnNodeAuthTable {
                    payload: Box::new(table),
                },
            )
            .is_ok();
    }
    false
}

/// Push a fresh `ServerMsg::VpnNodeAuthTable` to ONE Entry/Exit node on this pod, falling
/// back to a targeted cross-pod `"node_auth"` Redis `vpn_sync` event if the agent is connected
/// to a sibling pod.
pub async fn push_single_node_auth_table_cluster(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
    agent_id: ObjectId,
) {
    if push_single_node_auth_table_local(state, tenant_id, node_id, agent_id).await {
        return;
    }
    let payload = serde_json::json!({
        "tenant_id": tenant_id.to_hex(),
        "scope": "node_auth",
        "agent_id": agent_id.to_hex(),
        "node_id": node_id.to_hex(),
    });
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(&state.core, "vpn_sync", payload).await;
}

/// Push fresh `ServerMsg::VpnTopology` (or `ServerMsg::VpnGatewayConfig` for
/// configured router gateways) to locally-connected VPN-capable agents in
/// `tenant_id`, PLUS any locally-connected cross-tenant grantee agents in other
/// (e.g. personal) tenants, optionally filtered to `affected_users`.
pub async fn push_topology_for_users_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    affected_users: Option<&HashSet<ObjectId>>,
) {
    if push_same_tenant_topology_local(state, tenant_id, affected_users, None, false).await
        != TopologyPushOutcome::AllSucceeded
    {
        mark_vpn_tenant_refresh_dirty(tenant_id, false, true);
    }

    // Cross-tenant VPN hub fan-out: push updated topology / gateway configs to
    // connected agents owned by cross-tenant grantees even though those agents
    // belong to the grantee's own isolated personal tenant.
    let cross_tenant_targets: HashSet<ObjectId> = match affected_users {
        Some(users) => users.clone(),
        None => state
            .vpn
            .list_grants(tenant_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|g| g.user_id)
            .collect(),
    };
    if cross_tenant_targets.is_empty() {
        return;
    }

    let other_connected: Vec<(ObjectId, ObjectId, VpnCaps)> = state
        .fleet
        .rc_hub
        .connected_vpn_agents_all()
        .into_iter()
        .filter(|(_, agent_tid, caps)| *agent_tid != tenant_id && (caps.client || caps.gateway))
        .collect();
    if other_connected.is_empty() {
        return;
    }

    let other_aids: Vec<ObjectId> = other_connected.iter().map(|(aid, _, _)| *aid).collect();
    let agents_by_id: HashMap<ObjectId, Agent> = state
        .fleet
        .agents
        .list_active_by_ids(&other_aids)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| a.id.map(|id| (id, a)))
        .collect();

    for (agent_id, agent_tid, caps) in other_connected {
        let Some(agent) = agents_by_id.get(&agent_id) else {
            continue;
        };
        if agent.tenant_id != agent_tid {
            continue;
        }
        // Fast skip before any per-agent DB queries when this non-gateway agent is
        // owned by an unrelated user.
        if !caps.gateway && !cross_tenant_targets.contains(&agent.owner_user_id) {
            continue;
        }
        if is_agent_vpn_restricted_for_delivery(state, agent_id).await {
            continue;
        }
        let node = state
            .overlay_nodes
            .find_live_by_agent(agent_tid, agent_id)
            .await
            .ok()
            .flatten();
        if node.as_ref().is_some_and(|n| n.temporary.is_some())
            && !state
                .vpn
                .is_gateway_superadmin_provisioned(agent_id)
                .await
                .unwrap_or(false)
        {
            continue;
        }

        let gw_cfg = match state.vpn.find_gateway_config(agent_tid, agent_id).await {
            Ok(cfg) => cfg,
            Err(e) => {
                warn!(
                    tenant = %agent_tid,
                    agent = %agent_id,
                    error = %e,
                    "vpn: skipping cross-tenant topology push because loading vpn_gateway_config failed"
                );
                continue;
            }
        };
        if let Some(ref cfg) = gw_cfg
            && should_push_gateway_config(cfg)
        {
            if cross_tenant_targets.contains(&cfg.entitlement_user_id)
                && let Ok(payload) = build_gateway_config_payload(state, agent_tid, cfg).await
            {
                let mut topo_only = payload.topology.clone();
                topo_only.profile = None;
                let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                    agent_id,
                    agent_tid,
                    ServerMsg::VpnTopology {
                        payload: Box::new(topo_only),
                    },
                );
                let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                    agent_id,
                    agent_tid,
                    ServerMsg::VpnGatewayConfig {
                        payload: Box::new(payload),
                    },
                );
            }
            continue;
        }

        let entitlement_uid = gw_cfg
            .as_ref()
            .map(|c| c.entitlement_user_id)
            .unwrap_or(agent.owner_user_id);
        if !caps.client || !cross_tenant_targets.contains(&entitlement_uid) {
            continue;
        }
        let client_region_code =
            resolve_agent_client_region_code(state, agent_tid, agent, node.as_ref(), None).await;
        if let Ok(mut topo) = build_topology_for_user(
            state,
            agent_tid,
            entitlement_uid,
            false,
            false,
            client_region_code,
        )
        .await
        {
            if let Some(ref cfg) = gw_cfg {
                apply_device_exit_scope(&mut topo, &cfg.allowed_exit_node_ids);
                topo.scope_rev = gateway_config_scope_rev(cfg);
            }
            let _ = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                agent_id,
                agent_tid,
                ServerMsg::VpnTopology {
                    payload: Box::new(topo),
                },
            );
        }
    }
}

/// Push a fresh scoped `ServerMsg::VpnTopology` to one locally-connected agent
/// without touching its declarative gateway config or running VPN state.
pub async fn push_vpn_topology_to_agent(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    cfg: Option<&VpnGatewayConfig>,
) -> bool {
    let Ok(agent) = state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, agent_id)
        .await
    else {
        return false;
    };
    if is_agent_vpn_restricted_for_delivery(state, agent_id).await {
        return false;
    }
    let node = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await
        .ok()
        .flatten();
    if node.as_ref().is_some_and(|n| n.temporary.is_some())
        && !state
            .vpn
            .is_gateway_superadmin_provisioned(agent_id)
            .await
            .unwrap_or(false)
    {
        return false;
    }
    let client_region_code =
        resolve_agent_client_region_code(state, tenant_id, &agent, node.as_ref(), None).await;
    let entitlement_uid = cfg
        .map(|c| c.entitlement_user_id)
        .unwrap_or(agent.owner_user_id);
    let template_override = cfg
        .filter(|c| should_push_gateway_config(c))
        .map(|c| c.template_preset.as_str());
    let Ok(mut topo) = build_topology_for_user_with_template(
        state,
        tenant_id,
        entitlement_uid,
        false,
        false,
        client_region_code,
        template_override,
    )
    .await
    else {
        return false;
    };
    prepare_scope_only_topology_push(&mut topo, cfg);
    state
        .fleet
        .rc_hub
        .send_vpn_to_agent_in_tenant(
            agent_id,
            tenant_id,
            ServerMsg::VpnTopology {
                payload: Box::new(topo),
            },
        )
        .is_ok()
}

/// Push the latest per-device VPN update to one locally-connected agent.
///
/// - When `cfg.desired_rev == 0`: pushes `ServerMsg::VpnTopology` ONLY (scoped
///   by `cfg.allowed_exit_node_ids`, with `profile: None`) so locally-running
///   VPN clients are NEVER disrupted or overwritten.
/// - When `cfg.desired_rev > 0`: pushes BOTH scoped `ServerMsg::VpnTopology`
///   (with `profile: None` so concurrent WS delivery never overwrites gateway
///   settings) AND `ServerMsg::VpnGatewayConfig`.
pub async fn push_gateway_config_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) -> bool {
    let cfg = match state.vpn.find_gateway_config(tenant_id, agent_id).await {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return false,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                agent = %agent_id,
                error = %e,
                "vpn: skipping gateway config push because loading vpn_gateway_config failed"
            );
            return false;
        }
    };
    if !should_push_gateway_config(&cfg) {
        return push_vpn_topology_to_agent(state, tenant_id, agent_id, Some(&cfg)).await;
    }
    let Ok(payload) = build_gateway_config_payload(state, tenant_id, &cfg).await else {
        return false;
    };
    let mut topo_only = payload.topology.clone();
    topo_only.profile = None;
    let topo_ok = state
        .fleet
        .rc_hub
        .send_vpn_to_agent_in_tenant(
            agent_id,
            tenant_id,
            ServerMsg::VpnTopology {
                payload: Box::new(topo_only),
            },
        )
        .is_ok();
    let gw_ok = state
        .fleet
        .rc_hub
        .send_vpn_to_agent_in_tenant(
            agent_id,
            tenant_id,
            ServerMsg::VpnGatewayConfig {
                payload: Box::new(payload),
            },
        )
        .is_ok();
    topo_ok || gw_ok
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
    push_demoted_node_auth_table_local(state, tenant_id, node_id, agent_id, revision).await;
    let payload = serde_json::json!({
        "tenant_id": tenant_id.to_hex(),
        "scope": "demote_node",
        "agent_id": agent_id.to_hex(),
        "node_id": node_id.to_hex(),
        "revision": revision,
    });
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(&state.core, "vpn_sync", payload).await;
}

async fn push_demoted_node_auth_table_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    node_id: ObjectId,
    agent_id: ObjectId,
    revision: u64,
) {
    let tenant_lock = tenant_auth_push_lock(tenant_id);
    let _guard = tenant_lock.lock().await;
    let table = build_demoted_empty_node_auth_table(tenant_id, node_id, revision, now_unix_ms());
    if let Err(e) = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
        agent_id,
        tenant_id,
        ServerMsg::VpnNodeAuthTable {
            payload: Box::new(table),
        },
    ) && is_retryable_vpn_send_err(&e)
    {
        warn!(
            tenant = %tenant_id,
            agent = %agent_id,
            error = %e,
            "vpn: retryable failure enqueueing demoted VpnNodeAuthTable"
        );
        mark_vpn_tenant_refresh_dirty(tenant_id, true, false);
    }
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

/// Pure predicate deciding whether the background sync ticker should proactively
/// refresh `VpnNodeAuthTable` or `VpnTopology` snapshots for connected VPN tenants.
///
/// Triggers immediately on UTC `epoch_day` rollover OR whenever
/// `elapsed_since_refresh >= interval` (so long-lived Entry/Exit auth tables never reach
/// `expires_at_ms`).
pub fn should_refresh_vpn_auth_tables(
    last_epoch_day: u64,
    now_epoch_day: u64,
    elapsed_since_refresh: std::time::Duration,
    interval: std::time::Duration,
) -> bool {
    now_epoch_day != last_epoch_day || elapsed_since_refresh >= interval
}

/// Planned background refresh actions for one connected tenant on a ticker tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VpnRefreshPlan {
    pub refresh_auth: bool,
    pub refresh_topology: bool,
}

/// Compute independent auth-table vs client-topology refresh flags for a tenant.
///
/// `now_auth_day` rolls at `00:00:00 UTC` while `now_client_day` rolls after the best-effort
/// [`VPN_CLIENT_TOKEN_ROLLOVER_GRACE_MS`] window, giving pods time to enqueue and apply
/// new-day auth tables before clients switch to the new day's token.
pub fn plan_vpn_tenant_refresh(
    last_auth_day: u64,
    now_auth_day: u64,
    last_client_day: u64,
    now_client_day: u64,
    elapsed_since_auth: std::time::Duration,
    elapsed_since_topo: std::time::Duration,
    interval: std::time::Duration,
) -> VpnRefreshPlan {
    VpnRefreshPlan {
        refresh_auth: should_refresh_vpn_auth_tables(
            last_auth_day,
            now_auth_day,
            elapsed_since_auth,
            interval,
        ),
        refresh_topology: should_refresh_vpn_auth_tables(
            last_client_day,
            now_client_day,
            elapsed_since_topo,
            interval,
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TopologyPushOutcome {
    /// Every eligible connected agent in this tenant was pushed without retryable error.
    AllSucceeded,
    /// Tenant-wide DB load failed; retry the full tenant on the next tick.
    TenantRetryableError,
    /// Specific agents hit retryable DB or Hub send errors; retry ONLY these agents on the
    /// next tick so already-updated healthy gateways in the same tenant are not reloaded again.
    PartialAgentFailures(HashSet<ObjectId>),
}

/// Push fresh `ServerMsg::VpnTopology` (or `ServerMsg::VpnGatewayConfig`) strictly to
/// locally-connected VPN-capable agents in `tenant_id` (same-tenant leg only).
///
/// When `periodic_refresh` is `true`:
/// - Uses strict DB reads (`strict_db = true`) so transient DB errors abort that recipient
///   and schedule a retry instead of pushing a truncated topology that could prune local
///   group selections.
/// - Managed router gateways (`desired_rev > 0`) receive a single coalesced
///   `ServerMsg::VpnGatewayConfig` (which already embeds `payload.topology`).
/// - Locally managed devices (`desired_rev == 0`) use [`prepare_scope_only_topology_push`]
///   (`profile = None`) to preserve local routing preferences, templates, custom rules,
///   and bypasses.
async fn push_same_tenant_topology_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    affected_users: Option<&HashSet<ObjectId>>,
    only_agents: Option<&HashSet<ObjectId>>,
    periodic_refresh: bool,
) -> TopologyPushOutcome {
    let connected = state
        .fleet
        .rc_hub
        .connected_vpn_agents_in_tenant(tenant_id);
    if connected.is_empty() {
        return TopologyPushOutcome::AllSucceeded;
    }
    let gw_configs = match state.vpn.list_gateway_configs(tenant_id).await {
        Ok(cfgs) => cfgs,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                error = %e,
                "vpn: skipping same-tenant topology push because loading vpn_gateway_configs failed"
            );
            return TopologyPushOutcome::TenantRetryableError;
        }
    };
    let gw_by_agent: HashMap<ObjectId, VpnGatewayConfig> =
        gw_configs.into_iter().map(|c| (c.agent_id, c)).collect();

    let mut failed_agents: HashSet<ObjectId> = HashSet::new();
    for (agent_id, caps) in connected {
        if only_agents.is_some_and(|set| !set.contains(&agent_id)) {
            continue;
        }
        let restricted = if periodic_refresh {
            match try_is_agent_vpn_restricted_for_delivery(state, agent_id).await {
                Ok(v) => v,
                Err(e) => {
                    warn!(
                        tenant = %tenant_id,
                        agent = %agent_id,
                        error = %e,
                        "vpn: retryable failure checking agent VPN restriction during periodic refresh"
                    );
                    failed_agents.insert(agent_id);
                    continue;
                }
            }
        } else {
            is_agent_vpn_restricted_for_delivery(state, agent_id).await
        };
        if restricted {
            continue;
        }
        let node = match state.overlay_nodes.find_live_by_agent(tenant_id, agent_id).await {
            Ok(n) => n,
            Err(e) => {
                warn!(
                    tenant = %tenant_id,
                    agent = %agent_id,
                    error = %e,
                    "vpn: retryable failure loading overlay node during topology push"
                );
                failed_agents.insert(agent_id);
                continue;
            }
        };
        if node.as_ref().is_some_and(|n| n.temporary.is_some())
            && !state
                .vpn
                .is_gateway_superadmin_provisioned(agent_id)
                .await
                .unwrap_or(false)
        {
            continue;
        }

        let gw_cfg = gw_by_agent.get(&agent_id);
        if let Some(cfg) = gw_cfg
            && should_push_gateway_config(cfg)
        {
            if affected_users.is_none_or(|f| f.contains(&cfg.entitlement_user_id)) {
                match build_gateway_config_payload_inner(state, tenant_id, cfg, periodic_refresh)
                    .await
                {
                    Ok(payload) => {
                        if !periodic_refresh {
                            let mut topo_only = payload.topology.clone();
                            topo_only.profile = None;
                            if let Err(e) = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                                agent_id,
                                tenant_id,
                                ServerMsg::VpnTopology {
                                    payload: Box::new(topo_only),
                                },
                            ) && is_retryable_vpn_send_err(&e)
                            {
                                warn!(
                                    tenant = %tenant_id,
                                    agent = %agent_id,
                                    error = %e,
                                    "vpn: retryable failure enqueueing gateway VpnTopology"
                                );
                                failed_agents.insert(agent_id);
                            }
                        }
                        if let Err(e) = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                            agent_id,
                            tenant_id,
                            ServerMsg::VpnGatewayConfig {
                                payload: Box::new(payload),
                            },
                        ) && is_retryable_vpn_send_err(&e)
                        {
                            warn!(
                                tenant = %tenant_id,
                                agent = %agent_id,
                                error = %e,
                                "vpn: retryable failure enqueueing VpnGatewayConfig"
                            );
                            failed_agents.insert(agent_id);
                        }
                    }
                    Err(e) if is_retryable_vpn_api_err(&e) => {
                        warn!(
                            tenant = %tenant_id,
                            agent = %agent_id,
                            error = %e,
                            "vpn: retryable failure building VpnGatewayConfig payload"
                        );
                        failed_agents.insert(agent_id);
                    }
                    Err(_) => {}
                }
            }
            continue;
        }

        if !caps.client {
            continue;
        }

        let agent = match state
            .fleet
            .agents
            .find_live_in_tenant(tenant_id, agent_id)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                let api_err = ApiError::from(e);
                if is_retryable_vpn_api_err(&api_err) {
                    warn!(
                        tenant = %tenant_id,
                        agent = %agent_id,
                        error = %api_err,
                        "vpn: retryable failure loading agent during topology push"
                    );
                    failed_agents.insert(agent_id);
                }
                continue;
            }
        };
        let entitlement_uid = gw_cfg
            .map(|c| c.entitlement_user_id)
            .unwrap_or(agent.owner_user_id);
        if affected_users.is_some_and(|f| !f.contains(&entitlement_uid)) {
            continue;
        }
        let client_region_code =
            resolve_agent_client_region_code(state, tenant_id, &agent, node.as_ref(), None).await;
        match build_topology_for_user_inner(
            state,
            tenant_id,
            entitlement_uid,
            false,
            false,
            client_region_code,
            None,
            periodic_refresh,
        )
        .await
        {
            Ok(mut topo) => {
                if periodic_refresh {
                    prepare_scope_only_topology_push(&mut topo, gw_cfg);
                } else if let Some(cfg) = gw_cfg {
                    apply_device_exit_scope(&mut topo, &cfg.allowed_exit_node_ids);
                    topo.scope_rev = gateway_config_scope_rev(cfg);
                }
                if let Err(e) = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                    agent_id,
                    tenant_id,
                    ServerMsg::VpnTopology {
                        payload: Box::new(topo),
                    },
                ) && is_retryable_vpn_send_err(&e)
                {
                    warn!(
                        tenant = %tenant_id,
                        agent = %agent_id,
                        error = %e,
                        "vpn: retryable failure enqueueing client VpnTopology"
                    );
                    failed_agents.insert(agent_id);
                }
            }
            Err(e) if is_retryable_vpn_api_err(&e) => {
                warn!(
                    tenant = %tenant_id,
                    agent = %agent_id,
                    error = %e,
                    "vpn: retryable failure building client VpnTopology"
                );
                failed_agents.insert(agent_id);
            }
            Err(_) => {}
        }
    }
    if failed_agents.is_empty() {
        TopologyPushOutcome::AllSucceeded
    } else {
        TopologyPushOutcome::PartialAgentFailures(failed_agents)
    }
}

/// Proactively refresh `VpnNodeAuthTable` and `VpnTopology` / `VpnGatewayConfig` for every
/// tenant with locally-connected VPN agents on this pod (one-shot local enqueue ordering:
/// Phase 1 auth tables across connected tenants, then Phase 2 topologies).
/// Returns `true` when every connected tenant enqueued without retryable errors.
pub async fn refresh_all_connected_vpn_tenants_local(state: &NetworkState) -> bool {
    let tenant_ids = state.fleet.rc_hub.connected_vpn_tenant_ids();
    if tenant_ids.is_empty() {
        return true;
    }

    let mut auth_outcomes: HashMap<ObjectId, AuthTablePushOutcome> =
        HashMap::with_capacity(tenant_ids.len());
    let mut any_auth_failed = false;
    for &tid in &tenant_ids {
        let outcome = push_node_auth_tables_local_inner(state, tid).await;
        if outcome == AuthTablePushOutcome::RetryableError {
            any_auth_failed = true;
        }
        auth_outcomes.insert(tid, outcome);
    }

    let mut topo_failed = 0usize;
    let mut topo_deferred = 0usize;
    for &tid in &tenant_ids {
        match auth_outcomes.get(&tid).copied() {
            Some(AuthTablePushOutcome::RetryableError) => {
                topo_deferred += 1;
                continue;
            }
            Some(AuthTablePushOutcome::NoActiveNodes) if any_auth_failed => {
                topo_deferred += 1;
                continue;
            }
            _ => {}
        }
        if push_same_tenant_topology_local(state, tid, None, None, true).await
            != TopologyPushOutcome::AllSucceeded
        {
            topo_failed += 1;
        }
    }

    let all_ok = !any_auth_failed && topo_failed == 0 && topo_deferred == 0;
    if all_ok {
        info!(
            tenants = tenant_ids.len(),
            epoch_day = epoch_day_from_ms(now_unix_ms()),
            "vpn: refreshed auth tables and topologies for connected tenants"
        );
    } else {
        warn!(
            tenants = tenant_ids.len(),
            any_auth_failed,
            topo_failed,
            topo_deferred,
            epoch_day = epoch_day_from_ms(now_unix_ms()),
            "vpn: scheduled auth-table/topology refresh had retryable errors"
        );
    }
    all_ok
}

#[derive(Debug, Clone)]
struct TenantRefreshCursor {
    auth_day: u64,
    client_day: u64,
    last_auth_at: tokio::time::Instant,
    last_topo_at: tokio::time::Instant,
    /// `Some(true)` once Phase 1 pushed active Entry/Exit nodes, `Some(false)` when this
    /// tenant is client-only (may depend on a cross-tenant hub), `None` before first check.
    has_active_nodes: Option<bool>,
    dirty_auth: bool,
    dirty_topo: bool,
    /// Specific agents that failed a prior periodic topology push so retry avoids reloading
    /// healthy gateways in the same tenant.
    retry_topo_agents: HashSet<ObjectId>,
}

/// Pure, unit-testable per-tenant background refresh scheduler used by [`spawn_sync_applier`].
#[derive(Default)]
struct VpnRefreshScheduler {
    cursors: HashMap<ObjectId, TenantRefreshCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TopoDueBatch {
    ready: Vec<(ObjectId, Option<HashSet<ObjectId>>)>,
    deferred: usize,
}

impl VpnRefreshScheduler {
    /// Synchronize live connected tenants, seeding unseen tenants and returning any
    /// disconnected tenant IDs for lock reclamation.
    fn sync_connected(
        &mut self,
        connected_tenants: &[ObjectId],
        now_auth_day: u64,
        now_client_day: u64,
        now_inst: tokio::time::Instant,
    ) -> Vec<ObjectId> {
        let live_set: HashSet<ObjectId> = connected_tenants.iter().copied().collect();
        let mut disconnected = Vec::new();
        self.cursors.retain(|tid, _| {
            if live_set.contains(tid) {
                true
            } else {
                disconnected.push(*tid);
                false
            }
        });
        for &tid in connected_tenants {
            // Seed newly observed tenants with `dirty_auth: true` so a node that connected
            // just before UTC midnight (e.g. 23:59:30, receiving yesterday's table) and is
            // first observed after midnight (00:00:15) immediately gets today's auth table
            // before clients roll over at 00:03:00 — and so `has_active_nodes` is classified
            // on the first tick.
            self.cursors.entry(tid).or_insert_with(|| TenantRefreshCursor {
                auth_day: now_auth_day,
                client_day: now_client_day,
                last_auth_at: now_inst,
                last_topo_at: now_inst,
                has_active_nodes: None,
                dirty_auth: true,
                dirty_topo: false,
                retry_topo_agents: HashSet::new(),
            });
        }
        disconnected
    }

    fn apply_dirty(&mut self, dirty: impl IntoIterator<Item = (ObjectId, (bool, bool))>) {
        for (tid, (auth, topo)) in dirty {
            if let Some(c) = self.cursors.get_mut(&tid) {
                c.dirty_auth |= auth;
                c.dirty_topo |= topo;
            }
        }
    }

    fn plan_auth_due(
        &self,
        connected_tenants: &[ObjectId],
        now_auth_day: u64,
        now_inst: tokio::time::Instant,
        interval: std::time::Duration,
    ) -> Vec<ObjectId> {
        let mut due = Vec::new();
        for &tid in connected_tenants {
            if let Some(c) = self.cursors.get(&tid)
                && (c.dirty_auth
                    || should_refresh_vpn_auth_tables(
                        c.auth_day,
                        now_auth_day,
                        now_inst.saturating_duration_since(c.last_auth_at),
                        interval,
                    ))
            {
                due.push(tid);
            }
        }
        due
    }

    fn record_auth_outcome(
        &mut self,
        tid: ObjectId,
        outcome: AuthTablePushOutcome,
        now_auth_day: u64,
        started_at: tokio::time::Instant,
    ) {
        if let Some(c) = self.cursors.get_mut(&tid) {
            match outcome {
                AuthTablePushOutcome::Pushed => {
                    c.auth_day = now_auth_day;
                    c.last_auth_at = started_at;
                    c.has_active_nodes = Some(true);
                    c.dirty_auth = false;
                }
                AuthTablePushOutcome::NoActiveNodes => {
                    c.auth_day = now_auth_day;
                    c.last_auth_at = started_at;
                    c.has_active_nodes = Some(false);
                    c.dirty_auth = false;
                }
                AuthTablePushOutcome::RetryableError => {
                    c.dirty_auth = true;
                }
            }
        }
    }

    /// Return `(due_with_filter, deferred_count)`.
    ///
    /// - Independent orgs with active nodes (`has_active_nodes == Some(true)`) are NEVER
    ///   deferred by an unrelated tenant's auth failure.
    /// - A tenant whose own auth refresh is unready is always deferred until its auth
    ///   table catches up to `now_auth_day`.
    /// - Client-only tenants (`has_active_nodes == Some(false)`) defer ONLY while another
    ///   potential hub tenant still has unready auth for `now_auth_day`.
    fn plan_topo_due(
        &self,
        connected_tenants: &[ObjectId],
        now_auth_day: u64,
        now_client_day: u64,
        now_inst: tokio::time::Instant,
        interval: std::time::Duration,
    ) -> TopoDueBatch {
        let any_hub_auth_unready = self.cursors.values().any(|c| {
            c.has_active_nodes != Some(false) && (c.dirty_auth || c.auth_day != now_auth_day)
        });

        let mut ready = Vec::new();
        let mut deferred = 0usize;
        for &tid in connected_tenants {
            let Some(c) = self.cursors.get(&tid) else {
                continue;
            };
            let full_due = c.dirty_topo
                || should_refresh_vpn_auth_tables(
                    c.client_day,
                    now_client_day,
                    now_inst.saturating_duration_since(c.last_topo_at),
                    interval,
                );
            let partial_due = !c.retry_topo_agents.is_empty();
            if !full_due && !partial_due {
                continue;
            }

            let own_auth_unready =
                c.has_active_nodes != Some(false) && (c.dirty_auth || c.auth_day != now_auth_day);
            let client_only_blocked_by_hub =
                c.has_active_nodes == Some(false) && any_hub_auth_unready;
            if own_auth_unready || client_only_blocked_by_hub {
                deferred += 1;
                continue;
            }

            let filter = if full_due {
                None
            } else {
                Some(c.retry_topo_agents.clone())
            };
            ready.push((tid, filter));
        }
        TopoDueBatch { ready, deferred }
    }

    fn record_topo_outcome(
        &mut self,
        tid: ObjectId,
        outcome: TopologyPushOutcome,
        was_full_batch: bool,
        now_client_day: u64,
        started_at: tokio::time::Instant,
    ) {
        if let Some(c) = self.cursors.get_mut(&tid) {
            match outcome {
                TopologyPushOutcome::AllSucceeded => {
                    if was_full_batch {
                        c.client_day = now_client_day;
                        c.last_topo_at = started_at;
                        c.dirty_topo = false;
                    }
                    c.retry_topo_agents.clear();
                }
                TopologyPushOutcome::TenantRetryableError => {
                    if was_full_batch {
                        c.dirty_topo = true;
                        c.retry_topo_agents.clear();
                    }
                }
                TopologyPushOutcome::PartialAgentFailures(failed_agents) => {
                    // Advance full-tenant cursor ONLY on a full batch; repeated filtered
                    // retries of one failing agent MUST NOT postpone healthy recipients'
                    // scheduled 6-hour refresh!
                    if was_full_batch {
                        c.client_day = now_client_day;
                        c.last_topo_at = started_at;
                        c.dirty_topo = false;
                    }
                    c.retry_topo_agents = failed_agents;
                }
            }
        }
    }
}

/// Spawn the background cross-pod `"vpn_sync"` applier registered into `Hub`,
/// plus the 60 s background maintenance loop for dirty per-node carrier byte
/// accumulators, billing-period rollovers, and per-tenant periodic / UTC-midnight
/// VPN auth table & topology refreshes.
pub fn spawn_sync_applier(state: NetworkState, mut rx: mpsc::Receiver<serde_json::Value>) {
    vpn_fabric::spawn_periodic_reconciler(state.clone());
    let flusher_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut scheduler = VpnRefreshScheduler::default();
        ticker.tick().await;
        loop {
            ticker.tick().await;
            flush_pending_carrier_usage(&flusher_state).await;
            reconcile_rolled_over_hard_exhausted_nodes(&flusher_state).await;

            // Retry agents whose initial connect reconciliation failed before hydrating
            // `vpn_caps` in Hub (so they aren't invisible to `connected_vpn_tenant_ids()`).
            for (aid, tid) in drain_pending_connect_reconcile_agents() {
                if flusher_state.fleet.rc_hub.is_agent_online(aid) {
                    reconcile_agent_on_connect(&flusher_state, tid, aid).await;
                }
            }

            let now_ms = now_unix_ms();
            let now_auth_day = epoch_day_from_ms(now_ms);
            let now_client_day = client_token_epoch_day_from_ms(now_ms);
            let now_inst = tokio::time::Instant::now();

            let connected_tenants = flusher_state.fleet.rc_hub.connected_vpn_tenant_ids();
            let live_set: HashSet<ObjectId> = connected_tenants.iter().copied().collect();
            let _ = scheduler.sync_connected(
                &connected_tenants,
                now_auth_day,
                now_client_day,
                now_inst,
            );
            sweep_idle_tenant_auth_push_locks(&live_set);
            scheduler.apply_dirty(drain_dirty_vpn_refresh_tenants());

            let auth_due = scheduler.plan_auth_due(
                &connected_tenants,
                now_auth_day,
                now_inst,
                VPN_AUTH_REFRESH_INTERVAL,
            );
            let mut auth_pushed = 0usize;
            let mut auth_failed = 0usize;
            for &tid in &auth_due {
                let started = tokio::time::Instant::now();
                let outcome = push_node_auth_tables_local_inner(&flusher_state, tid).await;
                match outcome {
                    AuthTablePushOutcome::Pushed => auth_pushed += 1,
                    AuthTablePushOutcome::NoActiveNodes => {}
                    AuthTablePushOutcome::RetryableError => auth_failed += 1,
                }
                scheduler.record_auth_outcome(tid, outcome, now_auth_day, started);
            }

            let TopoDueBatch {
                ready: topo_due,
                deferred: topo_deferred,
            } = scheduler.plan_topo_due(
                &connected_tenants,
                now_auth_day,
                now_client_day,
                now_inst,
                VPN_AUTH_REFRESH_INTERVAL,
            );
            if auth_due.is_empty() && topo_due.is_empty() && topo_deferred == 0 {
                continue;
            }

            let mut topo_pushed = 0usize;
            let mut topo_failed = 0usize;
            for (tid, only_agents) in &topo_due {
                let was_full_batch = only_agents.is_none();
                let started = tokio::time::Instant::now();
                let outcome = push_same_tenant_topology_local(
                    &flusher_state,
                    *tid,
                    None,
                    only_agents.as_ref(),
                    true,
                )
                .await;
                if outcome == TopologyPushOutcome::AllSucceeded {
                    topo_pushed += 1;
                } else {
                    topo_failed += 1;
                }
                scheduler.record_topo_outcome(
                    *tid,
                    outcome,
                    was_full_batch,
                    now_client_day,
                    started,
                );
            }

            if auth_failed > 0 || topo_failed > 0 || topo_deferred > 0 {
                warn!(
                    auth_due = auth_due.len(),
                    auth_pushed,
                    auth_failed,
                    topo_due = topo_due.len(),
                    topo_pushed,
                    topo_failed,
                    topo_deferred,
                    auth_day = now_auth_day,
                    client_day = now_client_day,
                    "vpn: scheduled refresh completed with retryable failures; failed tenants will retry on next tick"
                );
            } else {
                info!(
                    auth_tenants = auth_due.len(),
                    auth_pushed,
                    topo_tenants = topo_due.len(),
                    topo_pushed,
                    auth_day = now_auth_day,
                    client_day = now_client_day,
                    "vpn: refreshed auth tables and topologies for connected tenants"
                );
            }
        }
    });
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
                    push_demoted_node_auth_table_local(&state, tid, nid, aid, rev).await;
                }
                continue;
            }
            if scope == "node_auth" {
                if let (Some(aid), Some(nid)) = (
                    aid,
                    ctrl.get("node_id")
                        .and_then(|v| v.as_str())
                        .and_then(|s| ObjectId::parse_str(s).ok()),
                ) && !push_single_node_auth_table_local(&state, tid, nid, aid).await
                    && state.fleet.rc_hub.is_agent_online(aid)
                {
                    mark_vpn_tenant_refresh_dirty(tid, true, false);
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
    let agent = match state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, agent_id)
        .await
    {
        Ok(agent) => agent,
        Err(e) => {
            if is_retryable_vpn_api_err(&ApiError::from(e)) {
                mark_agent_connect_reconcile_pending(agent_id, tenant_id);
            }
            return;
        }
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

    // Invited/temporary and externally contained devices remain fail-closed unless
    // explicitly provisioned by `trusted_superadmin_home` (`superadmin_provisioned = TRUE`).
    match try_is_agent_vpn_restricted_for_delivery(state, agent_id).await {
        Ok(true) => return,
        Ok(false) => {}
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                agent = %agent_id,
                error = %e,
                "vpn: retryable failure checking restriction on connect; marking tenant dirty"
            );
            mark_vpn_tenant_refresh_dirty(tenant_id, true, true);
            return;
        }
    }
    let node = match state.overlay_nodes.find_live_by_agent(tenant_id, agent_id).await {
        Ok(n) => n,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                agent = %agent_id,
                error = %e,
                "vpn: retryable failure loading overlay node on connect; marking tenant dirty"
            );
            mark_vpn_tenant_refresh_dirty(tenant_id, true, true);
            return;
        }
    };
    if node.as_ref().is_some_and(|n| n.temporary.is_some())
        && !state
            .vpn
            .is_gateway_superadmin_provisioned(agent_id)
            .await
            .unwrap_or(false)
    {
        return;
    }

    // 1. Entry/Exit node auth table (serialized under per-tenant lock with strict DB reads).
    if let Some(ref n) = node
        && n.vpn_role.is_active()
        && let Some(nid) = n.id
    {
        if !push_single_node_auth_table_local(state, tenant_id, nid, agent_id).await
            && state.fleet.rc_hub.is_agent_online(agent_id)
        {
            mark_vpn_tenant_refresh_dirty(tenant_id, true, false);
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
        push_demoted_node_auth_table_local(state, tenant_id, nid, agent_id, revision).await;
    }

    // 2. Remote router gateway declarative reconciliation (ONLY when `desired_rev > 0`).
    let gw_cfg = match state.vpn.find_gateway_config(tenant_id, agent_id).await {
        Ok(cfg) => cfg,
        Err(e) => {
            warn!(
                tenant = %tenant_id,
                agent = %agent_id,
                error = %e,
                "vpn: skipping topology/gateway reconcile on connect because loading vpn_gateway_config failed"
            );
            mark_vpn_tenant_refresh_dirty(tenant_id, false, true);
            return;
        }
    };
    if let Some(ref cfg) = gw_cfg
        && should_push_gateway_config(cfg)
    {
        if should_reconcile_gateway_on_connect(cfg, true) {
            match build_gateway_config_payload_inner(state, tenant_id, cfg, true).await {
                Ok(payload) => {
                    info!(
                        tenant = %tenant_id,
                        agent = %agent_id,
                        desired_rev = cfg.desired_rev,
                        applied_rev = cfg.applied_rev,
                        "vpn: reconciling router gateway desired config on reconnect"
                    );
                    if let Err(e) = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                        agent_id,
                        tenant_id,
                        ServerMsg::VpnGatewayConfig {
                            payload: Box::new(payload),
                        },
                    ) && is_retryable_vpn_send_err(&e)
                    {
                        mark_vpn_tenant_refresh_dirty(tenant_id, false, true);
                    }
                }
                Err(e) if is_retryable_vpn_api_err(&e) => {
                    mark_vpn_tenant_refresh_dirty(tenant_id, false, true);
                }
                Err(_) => {}
            }
        }
        return;
    }

    // 3. Regular VPN client topology push on connect (applying any `desired_rev == 0`
    //    per-device `allowed_exit_node_ids` scope without touching local VPN runtime state).
    if vpn_caps.client {
        let client_region_code =
            resolve_agent_client_region_code(state, tenant_id, &agent, node.as_ref(), None).await;
        let entitlement_uid = gw_cfg
            .as_ref()
            .map(|c| c.entitlement_user_id)
            .unwrap_or(agent.owner_user_id);
        match build_topology_for_user_inner(
            state,
            tenant_id,
            entitlement_uid,
            false,
            false,
            client_region_code,
            None,
            true,
        )
        .await
        {
            Ok(mut topo) => {
                if let Some(ref cfg) = gw_cfg {
                    apply_device_exit_scope(&mut topo, &cfg.allowed_exit_node_ids);
                    topo.scope_rev = gateway_config_scope_rev(cfg);
                }
                if let Err(e) = state.fleet.rc_hub.send_vpn_to_agent_in_tenant(
                    agent_id,
                    tenant_id,
                    ServerMsg::VpnTopology {
                        payload: Box::new(topo),
                    },
                ) && is_retryable_vpn_send_err(&e)
                {
                    mark_vpn_tenant_refresh_dirty(tenant_id, false, true);
                }
            }
            Err(e) if is_retryable_vpn_api_err(&e) => {
                mark_vpn_tenant_refresh_dirty(tenant_id, false, true);
            }
            Err(_) => {}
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
    tx_bps: u64,
    rx_bps: u64,
    entry_loads: Vec<EntryLoadSummaryWire>,
    core_engine: Option<String>,
    core_version: Option<String>,
    tls_fallback_enabled: bool,
) {
    if is_agent_vpn_restricted_for_delivery(state, agent_id).await {
        warn!(agent = %agent_id, "vpn: ignoring gateway_status from temporary or externally contained agent");
        return;
    }

    set_gateway_live_telemetry(
        agent_id,
        VpnGatewayLiveTelemetry {
            tx_bps,
            rx_bps,
            entry_loads,
            core_engine,
            core_version,
            tls_fallback_enabled,
            device_vpn_revision: None,
            revision_epoch: None,
        },
    );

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
    node_carrier: Option<VpnNodeCarrierDelta>,
) {
    if records.is_empty() && node_carrier.is_none() {
        return;
    }
    if is_agent_vpn_restricted_for_delivery(state, agent_id).await {
        warn!(agent = %agent_id, "vpn: ignoring usage_report from temporary or externally contained agent");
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
    if node.temporary.is_some()
        && !state
            .vpn
            .is_gateway_superadmin_provisioned(agent_id)
            .await
            .unwrap_or(false)
    {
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

    // Bounded final carrier settlement for recently demoted (`VpnNodeRole::None`) nodes.
    let mut demoted_carrier_persisted: Option<VpnNodeCarrierUsageDoc> = None;
    let allow_demoted_carrier = if !node.vpn_role.is_active() {
        if let (Some(carrier_delta), Some(nid)) = (&node_carrier, node.id) {
            let last_active_sample_ms = NODE_CARRIER_TELEMETRY
                .snapshot(tenant_id, nid)
                .map(|s| s.last_sample_ms);
            let node_updated_at_ms = node.updated_at.timestamp_millis();
            let fast_allowed = allow_demoted_carrier_settlement(
                nid,
                node_updated_at_ms,
                node.vpn_node_secret_config.is_some(),
                carrier_delta,
                &CARRIER_DEMOTION_GRACE,
                &EXIT_DEMOTION_GRACE,
                last_active_sample_ms,
                now_ms,
            );
            if fast_allowed {
                true
            } else if (carrier_delta.uplink_bytes > 0 || carrier_delta.downlink_bytes > 0)
                && node_updated_at_ms > 0
                && now_ms.saturating_sub(node_updated_at_ms) <= CARRIER_DEMOTION_GRACE_MS
            {
                demoted_carrier_persisted = state
                    .vpn
                    .find_node_usage(tenant_id, nid)
                    .await
                    .ok()
                    .flatten();
                demoted_carrier_persisted.is_some()
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    if !node.vpn_role.is_active() && billing_multiplier.is_none() && !allow_demoted_carrier {
        debug!(tenant = %tenant_id, agent = %agent_id, "vpn: ignoring usage_report from non-active node without pending demotion grace");
        return;
    }

    // 1. Per-node carrier traffic quota & capacity telemetry (Entry, Exit, Both, plus bounded
    //    final carrier settlement for recently demoted nodes).
    if let (Some(carrier_delta), Some(nid)) = (node_carrier, node.id) {
        if node.vpn_role.is_active() {
            if !NODE_CARRIER_TELEMETRY.is_persisted_hydrated(tenant_id, nid) {
                let persisted = state
                    .vpn
                    .find_node_usage(tenant_id, nid)
                    .await
                    .ok()
                    .flatten();
                NODE_CARRIER_TELEMETRY.hydrate_persisted_if_absent(
                    tenant_id,
                    nid,
                    persisted.as_ref(),
                );
            }
            let capacity = node_carrier_config(&node);
            let decision = NODE_CARRIER_TELEMETRY.record_carrier_sample(
                tenant_id,
                nid,
                &capacity,
                &carrier_delta,
                now_ms,
            );
            if decision.flush_pg_now {
                let _ = flush_node_carrier_usage(state, tenant_id, nid).await;
            }
            // NEVER bump `overlay_networks` revision for VPN telemetry!
            if decision.push_node_auth_now {
                info!(
                    tenant = %tenant_id,
                    node = %nid,
                    agent = %agent_id,
                    hard_exhausted = decision.hard_exhausted,
                    "vpn: node carrier hard_exhausted transitioned — pushing immediate node auth table"
                );
                push_single_node_auth_table_cluster(state, tenant_id, nid, agent_id).await;
            }
            if decision.notify_topology {
                notify_vpn_sync(state, tenant_id, "topology", None, None).await;
            }
        } else if allow_demoted_carrier {
            if !NODE_CARRIER_TELEMETRY.is_persisted_hydrated(tenant_id, nid) {
                let persisted = match demoted_carrier_persisted {
                    Some(doc) => Some(doc),
                    None => state
                        .vpn
                        .find_node_usage(tenant_id, nid)
                        .await
                        .ok()
                        .flatten(),
                };
                NODE_CARRIER_TELEMETRY.hydrate_persisted_if_absent(
                    tenant_id,
                    nid,
                    persisted.as_ref(),
                );
            }
            let capacity = node_carrier_config(&node);
            NODE_CARRIER_TELEMETRY.record_demoted_carrier_settlement(
                tenant_id,
                nid,
                &capacity,
                &carrier_delta,
                now_ms,
            );
            let _ = flush_node_carrier_usage(state, tenant_id, nid).await;
        }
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
    use meshharbor_remote_control::models::{TemporaryMark, VpnNodeRole, VpnNodeSecretConfig};

    fn mk_vpn_node(
        tenant_id: ObjectId,
        name: &str,
        overlay_ip: &str,
        role: VpnNodeRole,
        region: Option<&str>,
        temporary: bool,
    ) -> OverlayNode {
        let now = now_ms_truncated();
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
                carrier_config: None,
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
            updated_at: now_ms_truncated(),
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
            updated_at: now_ms_truncated(),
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
                updated_at: now_ms_truncated(),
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
                updated_at: now_ms_truncated(),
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
                updated_at: now_ms_truncated(),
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
            updated_at: now_ms_truncated(),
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
            allowed_exit_node_ids: vec![],
            applied_rev: 2,
            apply_state: VpnGatewayApplyStateDb::Pending,
            apply_error: None,
            applied_at: None,
            active_paths: vec![],
            live_caps: None,
            updated_by: owner,
            updated_at: now_ms_truncated(),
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
    fn headless_clients_appear_in_manageable_gateways_sorted_and_router_mix_is_strictly_gated() {
        let tid = ObjectId::new();
        let tenant_owner = ObjectId::new();
        let admin_user = ObjectId::new();
        let user_a = ObjectId::new();
        let user_b = ObjectId::new();

        let mk_agent = |id: ObjectId, owner: ObjectId, name: &str, online: bool| -> Agent {
            let now = now_ms_truncated();
            let mut a: Agent = serde_json::from_value(serde_json::json!({
                "_id": id,
                "tenant_id": tid,
                "owner_user_id": owner,
                "name": name,
                "machine_id": format!("mach-{name}"),
                "os": "linux",
                "agent_version": "7.0.0",
                "agent_token_hash": "hash",
                "status": if online { "online" } else { "offline" },
                "last_seen_at": now,
                "created_at": now,
                "updated_at": now,
            }))
            .expect("test Agent fixture deserializes");
            a.id = Some(id);
            a
        };

        let aid_headless_on_off = ObjectId::new(); // online, enabled=false, "Beta-wsl"
        let aid_headless_on_en = ObjectId::new(); // online, enabled=true,  "alpha-linux"
        let aid_router_on_en = ObjectId::new(); // online, enabled=true,  "Zeta-router"
        let aid_headless_offline = ObjectId::new(); // offline, enabled=true, "aaa-offline"
        let aid_shared_headless = ObjectId::new(); // org-shared headless client (personal_owner=None)
        let aid_temp_headless = ObjectId::new(); // temporary invited device (NEVER manageable)
        let aid_exit_only = ObjectId::new(); // exit=true, client=false, gateway=false (excluded)

        let agents = vec![
            mk_agent(aid_headless_offline, user_a, "aaa-offline", false),
            mk_agent(aid_router_on_en, user_a, "Zeta-router", true),
            mk_agent(aid_headless_on_off, user_a, "Beta-wsl", true),
            mk_agent(aid_headless_on_en, user_a, "alpha-linux", true),
            mk_agent(aid_shared_headless, user_a, "shared-gpu-srv", true),
            mk_agent(aid_temp_headless, user_a, "temp-guest", true),
            mk_agent(aid_exit_only, user_a, "pure-exit", true),
        ];

        let headless_caps = VpnCaps {
            protocol_version: 1,
            client: true,
            entry: false,
            exit: false,
            gateway: false,
            transports: vec!["vless_reality".into()],
            udp: true,
            ipv6: true,
            firewall_backend: None,
            gateway_modes: vec!["off".into(), "proxy".into(), "tun".into()],
            chain_mhvf: true,
        };
        let router_caps = VpnCaps {
            protocol_version: 1,
            client: true,
            entry: false,
            exit: false,
            gateway: true,
            transports: vec!["vless_reality".into()],
            udp: true,
            ipv6: true,
            firewall_backend: Some("nftables".into()),
            gateway_modes: vec!["off".into(), "proxy".into(), "tun".into(), "router_mix".into()],
            chain_mhvf: true,
        };
        let exit_only_caps = VpnCaps {
            protocol_version: 1,
            client: false,
            entry: false,
            exit: true,
            gateway: false,
            ..Default::default()
        };

        // Capability gates: headless client IS manageable, NEVER router_mix; router supports router_mix.
        assert!(is_remote_vpn_manageable(Some(&headless_caps), false));
        assert!(!supports_router_mix(Some(&headless_caps)));
        assert!(is_remote_vpn_manageable(Some(&router_caps), false));
        assert!(supports_router_mix(Some(&router_caps)));
        assert!(!is_remote_vpn_manageable(Some(&exit_only_caps), false));
        assert!(!supports_router_mix(Some(&exit_only_caps)));
        assert!(!supports_router_mix(None));
        // Even with gateway=true, omitting "router_mix" from non-empty gateway_modes rejects router_mix!
        let mac_caps = VpnCaps {
            gateway: true,
            client: true,
            gateway_modes: vec!["off".into(), "proxy".into(), "tun".into()],
            ..Default::default()
        };
        assert!(is_remote_vpn_manageable(Some(&mac_caps), false));
        assert!(!supports_router_mix(Some(&mac_caps)));

        let mut caps_by_agent = HashMap::new();
        caps_by_agent.insert(aid_headless_on_off, headless_caps.clone());
        caps_by_agent.insert(aid_headless_on_en, headless_caps.clone());
        caps_by_agent.insert(aid_headless_offline, headless_caps.clone());
        caps_by_agent.insert(aid_shared_headless, headless_caps.clone());
        caps_by_agent.insert(aid_temp_headless, headless_caps.clone());
        caps_by_agent.insert(aid_router_on_en, router_caps);
        caps_by_agent.insert(aid_exit_only, exit_only_caps);

        let mk_cfg = |aid: ObjectId, enabled: bool, mode: VpnGatewayModeDb| VpnGatewayConfig {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            agent_id: aid,
            desired_rev: 2,
            enabled,
            gateway_mode: mode,
            route_mode: VpnRouteModeDb::Rule,
            template_preset: "xboard".into(),
            group_selections: BTreeMap::new(),
            custom_rules: vec![],
            lan_fail_policy: VpnLanFailPolicyDb::AvailabilityFirst,
            cn_bypass: true,
            ipv6_redir: false,
            adblock_enabled: false,
            dns_port: 5353,
            allow_lan_proxy: false,
            entitlement_user_id: user_a,
            allowed_exit_node_ids: vec![],
            applied_rev: 2,
            apply_state: VpnGatewayApplyStateDb::Applied,
            apply_error: None,
            applied_at: None,
            active_paths: vec![],
            live_caps: None,
            updated_by: user_a,
            updated_at: now_ms_truncated(),
        };
        let mut cfg_by_agent = HashMap::new();
        cfg_by_agent.insert(
            aid_headless_on_en,
            mk_cfg(aid_headless_on_en, true, VpnGatewayModeDb::Proxy),
        );
        cfg_by_agent.insert(
            aid_router_on_en,
            mk_cfg(aid_router_on_en, true, VpnGatewayModeDb::RouterMix),
        );
        cfg_by_agent.insert(
            aid_headless_offline,
            mk_cfg(aid_headless_offline, true, VpnGatewayModeDb::Tun),
        );

        let mut personal_owners = HashMap::new();
        personal_owners.insert(aid_headless_on_off, Some(user_a));
        personal_owners.insert(aid_headless_on_en, Some(user_a));
        personal_owners.insert(aid_router_on_en, Some(user_a));
        personal_owners.insert(aid_headless_offline, Some(user_a));
        personal_owners.insert(aid_shared_headless, None);
        personal_owners.insert(aid_temp_headless, Some(user_a));

        let mut temp_agents = HashSet::new();
        temp_agents.insert(aid_temp_headless);

        // 1. Non-admin owner (`user_a`) sees personal headless clients + personal router sorted deterministically:
        //    online+enabled (`alpha-linux`, `Zeta-router`), then online+disabled (`Beta-wsl`), then offline (`aaa-offline`).
        //    Shared org server, temporary guest, and pure-exit node MUST NOT appear.
        let owner_list = build_manageable_gateways_pure(
            tenant_owner,
            user_a,
            permissions::REMOTE_CONTROL,
            &agents,
            &temp_agents,
            &caps_by_agent,
            &cfg_by_agent,
            &personal_owners,
            &HashSet::new(),
            &HashMap::new(),
        );
        let owner_names: Vec<&str> = owner_list.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            owner_names,
            vec!["alpha-linux", "Zeta-router", "Beta-wsl", "aaa-offline"]
        );

        // 2. Different non-admin (`user_b`) sees ZERO devices (no privilege loosening!).
        let other_list = build_manageable_gateways_pure(
            tenant_owner,
            user_b,
            permissions::REMOTE_CONTROL,
            &agents,
            &temp_agents,
            &caps_by_agent,
            &cfg_by_agent,
            &personal_owners,
            &HashSet::new(),
            &HashMap::new(),
        );
        assert!(other_list.is_empty());

        // 3. Admin (`MANAGE_AGENTS`) sees shared org headless client too, still excluding temporary & pure-exit.
        let admin_list = build_manageable_gateways_pure(
            tenant_owner,
            admin_user,
            permissions::MANAGE_AGENTS,
            &agents,
            &temp_agents,
            &caps_by_agent,
            &cfg_by_agent,
            &personal_owners,
            &HashSet::new(),
            &HashMap::new(),
        );
        let admin_names: Vec<&str> = admin_list.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            admin_names,
            vec![
                "alpha-linux",
                "Zeta-router",
                "Beta-wsl",
                "shared-gpu-srv",
                "aaa-offline",
            ]
        );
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
            updated_at: now_ms_truncated(),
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
            updated_at: now_ms_truncated(),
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
            carrier_config: None,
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
            updated_at: now_ms_truncated(),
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
            updated_at: now_ms_truncated(),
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
            ..Default::default()
        };
        let xboard_tpl = VpnTemplatePayloadWire {
            id: "xboard".into(),
            name: "XBoard".into(),
            description: "Default".into(),
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            updated_at: None,
            groups: vec![],
            rules: vec!["MATCH,DIRECT".into()],
            ..Default::default()
        };
        let catalog = vec![xboard_tpl.clone(), none_tpl.clone(), corp_tpl.clone()];

        let mut payload = VpnTopologyPayload {
            tenant_id: ObjectId::new().to_hex(),
            user_id: ObjectId::new().to_hex(),
            is_admin: false,
            can_manage_admin: None,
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
            scope_rev: 0,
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

    #[test]
    fn carrier_quota_hard_exhausted_propagates_to_auth_table_and_topology_schedule_hint() {
        use chrono::{TimeZone, Utc};
        use meshharbor_remote_control::models::TrafficPolicy;

        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let secret = [0x33u8; 32];
        let now_ms = Utc
            .with_ymd_and_hms(2026, 4, 16, 0, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        let period_start_ms = billing_period_start_ms(now_ms, 1);

        let mut exit_node =
            mk_vpn_node(tid, "hk-iplc", "100.64.0.50", VpnNodeRole::Exit, Some("HK"), false);
        let nid = exit_node.id.unwrap();
        let capacity = VpnNodeCapacity {
            priority: 85,
            cpu_cores: Some(8),
            memory_mb: None, // fall back to live host_ram_mb
            max_bandwidth_mbps: Some(100), // 12.5 MB/s
            billing_mode: CarrierBillingMode::Bidirectional2x,
            monthly_quota_bytes: Some(1_000_000_000), // 1 GB
            quota_reset_day: 1,
            soft_limit_pct: 80,
            hard_limit_pct: 95,
            traffic_policy: TrafficPolicy::InteractiveOnly,
        };
        exit_node
            .vpn_node_secret_config
            .as_mut()
            .unwrap()
            .carrier_config = Some(capacity.clone());

        let tracker = NodeCarrierTelemetryTracker::new();
        // Start with 450 MB physical (2x = 900 MB billed = 90% -> soft_throttled, NOT hard_exhausted)
        let persisted = VpnNodeCarrierUsageDoc {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: nid,
            period_start_ms,
            used_tx_bytes: 150_000_000,
            used_rx_bytes: 300_000_000,
            used_bytes_billed: 900_000_000,
            calibrated_offset_bytes: 0,
            updated_at: now_ms_truncated(),
        };
        tracker.hydrate_persisted_if_absent(tid, nid, Some(&persisted));

        // Sample 1: 10 MB TX + 10 MB RX -> +40 MB billed => 940 MB (94%, soft only; 10 MB left before 950 MB hard)
        let d1 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 10_000_000,
                downlink_bytes: 10_000_000,
                live_tx_bps: 3_125_000, // 25% of 100 Mbps
                live_rx_bps: 6_250_000, // 50% of 100 Mbps -> peak 50%
                host_cpu_cores: Some(4), // overridden by configured cpu_cores = 8
                host_memory_mb: Some(16_384), // adopted since configured memory_mb = None
                host_cpu_pct: Some(32), // quantizes to 30%
                host_mem_pct: Some(48), // quantizes to 50%
            },
            now_ms,
        );
        assert!(d1.flush_pg_now);
        assert!(d1.notify_topology);
        assert!(!d1.push_node_auth_now);

        let mut usage_map = HashMap::new();
        usage_map.insert(nid, persisted.clone());
        let topo_soft = build_topology_payload_pure_with_carrier(
            tid,
            uid,
            true,
            false,
            &secret,
            now_ms as u64,
            None,
            std::slice::from_ref(&exit_node),
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
            0,
            None,
            &usage_map,
            Some(&tracker),
        );
        let hint_soft = topo_soft.exits[0]
            .schedule_hint
            .as_ref()
            .expect("schedule_hint present");
        assert_eq!(hint_soft.priority, 85);
        assert_eq!(hint_soft.cpu_cores, Some(8)); // configured override wins
        assert_eq!(hint_soft.memory_mb, Some(16_384)); // live fallback wins
        assert_eq!(hint_soft.max_bandwidth_mbps, Some(100));
        assert_eq!(hint_soft.traffic_policy, TrafficPolicy::InteractiveOnly);
        assert_eq!(hint_soft.bw_util_pct, 50);
        assert_eq!(hint_soft.cpu_util_pct, 30);
        assert_eq!(hint_soft.mem_util_pct, 50);
        assert_eq!(hint_soft.quota_used_pct, Some(95)); // 94% rounds to 95% 5%-bucket
        assert_eq!(hint_soft.quota_elapsed_pct, 50); // Apr 16 of 30-day Apr = 50%
        assert!(hint_soft.soft_throttled);
        assert!(!hint_soft.hard_exhausted);

        let members = vec![TenantMemberVpnContext {
            user_id: uid,
            is_admin: true,
            grant: None,
        }];
        let auth_soft = build_node_auth_table_pure_with_carrier(
            tid,
            &exit_node,
            1,
            &secret,
            now_ms as u64,
            &members,
            std::slice::from_ref(&exit_node),
            &HashSet::new(),
            &HashMap::new(),
            &[],
            Some(&persisted),
            Some(&tracker),
        )
        .unwrap();
        assert_eq!(
            auth_soft.carrier_billing_mode,
            CarrierBillingMode::Bidirectional2x
        );
        assert_eq!(auth_soft.carrier_hard_remaining_bytes, Some(10_000_000));
        assert!(!auth_soft.carrier_hard_exhausted);
        assert_eq!(auth_soft.carrier_period_uplink_bytes, 160_000_000);
        assert_eq!(auth_soft.carrier_period_downlink_bytes, 310_000_000);

        // Sample 2 (only 10 s later, INSIDE 30 s cooldown!): +5 MB TX + 5 MB RX => +20 MB billed = 960 MB (>= 950 MB hard!)
        // Crossing hard_exhausted MUST bypass cooldown, flush PG, push auth table, AND notify topology!
        let d2 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 5_000_000,
                downlink_bytes: 5_000_000,
                live_tx_bps: 3_125_000,
                live_rx_bps: 6_250_000,
                host_cpu_cores: Some(4),
                host_memory_mb: Some(16_384),
                host_cpu_pct: Some(32),
                host_mem_pct: Some(48),
            },
            now_ms + 10_000,
        );
        assert!(d2.flush_pg_now);
        assert!(d2.notify_topology);
        assert!(d2.push_node_auth_now);
        assert!(d2.hard_exhausted);

        let auth_hard = build_node_auth_table_pure_with_carrier(
            tid,
            &exit_node,
            1,
            &secret,
            (now_ms + 10_000) as u64,
            &members,
            std::slice::from_ref(&exit_node),
            &HashSet::new(),
            &HashMap::new(),
            &[],
            Some(&persisted),
            Some(&tracker),
        )
        .unwrap();
        assert_eq!(auth_hard.carrier_hard_remaining_bytes, Some(0));
        assert!(auth_hard.carrier_hard_exhausted);
        assert_eq!(auth_hard.carrier_period_uplink_bytes, 165_000_000);
        assert_eq!(auth_hard.carrier_period_downlink_bytes, 315_000_000);

        let topo_hard = build_topology_payload_pure_with_carrier(
            tid,
            uid,
            true,
            false,
            &secret,
            (now_ms + 10_000) as u64,
            None,
            std::slice::from_ref(&exit_node),
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
            0,
            None,
            &usage_map,
            Some(&tracker),
        );
        let hint_hard = topo_hard.exits[0].schedule_hint.as_ref().unwrap();
        assert!(hint_hard.soft_throttled);
        assert!(hint_hard.hard_exhausted);
        // Secret keys MUST still NEVER appear in VpnTopology JSON.
        let topo_json = serde_json::to_string(&topo_hard).unwrap();
        assert!(!topo_json.contains("TOP_SECRET_PRIV_KEY"));
        assert!(!topo_json.contains("TOP_SECRET_SS2022_PSK"));

        // Sample 3 (5 s later, unchanged state): zero storm -> no flush (before 60s), no topology, no auth push!
        let _ = tracker.take_dirty_for_node(tid, nid, now_ms + 10_000);
        let d3 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 1_000,
                downlink_bytes: 1_000,
                live_tx_bps: 3_125_000,
                live_rx_bps: 6_250_000,
                host_cpu_cores: Some(4),
                host_memory_mb: Some(16_384),
                host_cpu_pct: Some(32),
                host_mem_pct: Some(48),
            },
            now_ms + 15_000,
        );
        assert!(!d3.flush_pg_now);
        assert!(!d3.notify_topology);
        assert!(!d3.push_node_auth_now);
    }

    #[test]
    fn quantized_telemetry_sync_enforces_30s_cooldown_and_60s_flush_cadence() {
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let capacity = VpnNodeCapacity {
            max_bandwidth_mbps: Some(100), // 12.5 MB/s
            monthly_quota_bytes: Some(10_000_000_000),
            quota_reset_day: 1,
            soft_limit_pct: 80,
            hard_limit_pct: 95,
            ..Default::default()
        };
        let tracker = NodeCarrierTelemetryTracker::new();
        let t0 = 1_750_000_000_000i64;

        // Initial idle baseline (0% bw, 0% cpu, 0% quota) -> no topology storm!
        let d0 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 0,
                downlink_bytes: 0,
                live_tx_bps: 0,
                live_rx_bps: 0,
                host_cpu_cores: Some(2),
                host_memory_mb: Some(2048),
                host_cpu_pct: Some(5),
                host_mem_pct: Some(20),
            },
            t0,
        );
        assert!(!d0.notify_topology);
        assert!(!d0.push_node_auth_now);

        // At t+10s: CPU spikes to 95% (crosses 15% tier!) -> fires topology sync, starts 30s cooldown.
        let d1 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 100_000,
                downlink_bytes: 100_000,
                live_tx_bps: 0,
                live_rx_bps: 0,
                host_cpu_cores: Some(2),
                host_memory_mb: Some(2048),
                host_cpu_pct: Some(100),
                host_mem_pct: Some(20),
            },
            t0 + 10_000,
        );
        // EMA after 10s (alpha ~0.153): 0.153 * 100 + 0.847 * 5 = 19.6% -> quantizes to 20% (tier 1 != tier 0!)
        assert!(d1.notify_topology);
        assert!(d1.flush_pg_now); // first dirty flush (last_flush_ms == 0)
        let _ = tracker.take_dirty_for_node(tid, nid, t0 + 10_000);

        // At t+20s (only 10s since last sync -> inside 30s cooldown!): CPU rises further -> suppressed!
        let d2 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 50_000,
                downlink_bytes: 50_000,
                live_tx_bps: 0,
                live_rx_bps: 10_000_000, // 80% BW spike
                host_cpu_cores: Some(2),
                host_memory_mb: Some(2048),
                host_cpu_pct: Some(100),
                host_mem_pct: Some(20),
            },
            t0 + 20_000,
        );
        assert!(!d2.notify_topology, "30s cooldown must suppress storm");
        assert!(!d2.flush_pg_now, "60s flush interval not yet elapsed");

        // At t+45s (35s since last sync >= 30s cooldown!): suppressed tier change now fires!
        let d3 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 50_000,
                downlink_bytes: 50_000,
                live_tx_bps: 0,
                live_rx_bps: 10_000_000,
                host_cpu_cores: Some(2),
                host_memory_mb: Some(2048),
                host_cpu_pct: Some(100),
                host_mem_pct: Some(20),
            },
            t0 + 45_000,
        );
        assert!(d3.notify_topology, "delayed tier change fires after 30s cooldown");
        assert!(!d3.flush_pg_now, "only 35s since last PG flush");

        // At t+75s (65s since last PG flush >= 60s!): dirty accumulator triggers PG flush!
        let d4 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 50_000,
                downlink_bytes: 50_000,
                live_tx_bps: 0,
                live_rx_bps: 10_000_000,
                host_cpu_cores: Some(2),
                host_memory_mb: Some(2048),
                host_cpu_pct: Some(100),
                host_mem_pct: Some(20),
            },
            t0 + 75_000,
        );
        assert!(d4.flush_pg_now, "60s flush interval triggers PG flush");
    }

    #[test]
    fn carrier_utc_rollover_isolates_prior_period_bytes_and_pushes_unblock_auth() {
        use chrono::{TimeZone, Utc};

        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let secret = [0x44u8; 32];
        let apr_30_ms = Utc
            .with_ymd_and_hms(2026, 4, 30, 23, 59, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        let may_1_ms = Utc
            .with_ymd_and_hms(2026, 5, 1, 0, 0, 5)
            .single()
            .unwrap()
            .timestamp_millis();
        let apr_start = billing_period_start_ms(apr_30_ms, 1);
        let may_start = billing_period_start_ms(may_1_ms, 1);
        assert!(apr_start < may_start);

        let mut exit_node =
            mk_vpn_node(tid, "jp-roll", "100.64.0.60", VpnNodeRole::Exit, Some("JP"), false);
        let nid = exit_node.id.unwrap();
        let capacity = VpnNodeCapacity {
            billing_mode: CarrierBillingMode::Bidirectional2x,
            monthly_quota_bytes: Some(1_000_000_000),
            quota_reset_day: 1,
            soft_limit_pct: 80,
            hard_limit_pct: 95,
            ..Default::default()
        };
        exit_node
            .vpn_node_secret_config
            .as_mut()
            .unwrap()
            .carrier_config = Some(capacity.clone());

        let tracker = NodeCarrierTelemetryTracker::new();
        let apr_persisted = VpnNodeCarrierUsageDoc {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: nid,
            period_start_ms: apr_start,
            used_tx_bytes: 200_000_000,
            used_rx_bytes: 250_000_000,
            used_bytes_billed: 900_000_000,
            calibrated_offset_bytes: 0,
            updated_at: now_ms_truncated(),
        };
        tracker.hydrate_persisted_if_absent(tid, nid, Some(&apr_persisted));

        // Late April: push over 95% hard limit (`false -> true`), leaving both in-flight AND dirty April bytes!
        let d_apr1 = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 20_000_000,
                downlink_bytes: 20_000_000,
                ..Default::default()
            },
            apr_30_ms,
        );
        assert!(d_apr1.push_node_auth_now);
        assert!(d_apr1.hard_exhausted);

        // Drain first April batch into in-flight (simulating an in-flight PG flush across midnight).
        let apr_in_flight = tracker
            .take_dirty_for_node(tid, nid, apr_30_ms)
            .expect("april in-flight batch");
        assert_eq!(apr_in_flight.period_start_ms, apr_start);
        assert!(!apr_in_flight.is_rollover);

        // Accumulate another unflushed April dirty batch right before midnight.
        let _ = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 15_000_000,
                downlink_bytes: 25_000_000,
                ..Default::default()
            },
            apr_30_ms + 30_000,
        );

        // Even BEFORE any May sample arrives, reading May deltas MUST exclude April dirty + in-flight bytes!
        assert_eq!(tracker.dirty_deltas_for_period(tid, nid, may_start), (0, 0));

        // Now UTC rolls over to May 1 and a small May sample arrives:
        // - MUST trigger `push_node_auth_now` (`true -> false` unblock!) + `notify_topology` + `flush_pg_now`.
        // - MUST keep April dirty & in-flight bytes completely out of May!
        let d_may = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 1_000_000,
                downlink_bytes: 2_000_000,
                ..Default::default()
            },
            may_1_ms,
        );
        assert!(d_may.push_node_auth_now, "true -> false rollover MUST push node_auth");
        assert!(!d_may.hard_exhausted);
        assert!(d_may.notify_topology);
        assert!(d_may.flush_pg_now);

        // Current-period deltas for May contain ONLY the May sample.
        assert_eq!(
            tracker.dirty_deltas_for_period(tid, nid, may_start),
            (1_000_000, 2_000_000)
        );

        // Auth table & topology built at May 1 reflect ONLY May traffic and unblocked state.
        let members = vec![TenantMemberVpnContext {
            user_id: uid,
            is_admin: true,
            grant: None,
        }];
        let auth_may = build_node_auth_table_pure_with_carrier(
            tid,
            &exit_node,
            1,
            &secret,
            may_1_ms as u64,
            &members,
            std::slice::from_ref(&exit_node),
            &HashSet::new(),
            &HashMap::new(),
            &[],
            Some(&apr_persisted),
            Some(&tracker),
        )
        .unwrap();
        assert!(!auth_may.carrier_hard_exhausted);
        assert_eq!(auth_may.carrier_period_uplink_bytes, 1_000_000);
        assert_eq!(auth_may.carrier_period_downlink_bytes, 2_000_000);
        assert_eq!(
            auth_may.carrier_hard_remaining_bytes,
            Some(950_000_000 - 6_000_000)
        );

        // Late completion of the in-flight April flush returning an April PG doc MUST NOT
        // regress May's in-memory persisted baseline!
        tracker.complete_flush_success(tid, nid, apr_in_flight, &apr_persisted);
        let snap_after_apr_done = tracker.snapshot(tid, nid).unwrap();
        assert_eq!(snap_after_apr_done.persisted_period_start_ms, may_start);
        assert_eq!(snap_after_apr_done.persisted_tx_bytes, 0);
        assert_eq!(snap_after_apr_done.persisted_rx_bytes, 0);

        // Draining dirty batches MUST yield the April rollover batch FIRST, then May's batch SECOND.
        let b1 = tracker
            .take_dirty_for_node(tid, nid, may_1_ms)
            .expect("rollover april batch first");
        assert!(b1.is_rollover);
        assert_eq!(b1.period_start_ms, apr_start);
        assert_eq!((b1.tx_bytes, b1.rx_bytes), (15_000_000, 25_000_000));

        let b2 = tracker
            .take_dirty_for_node(tid, nid, may_1_ms)
            .expect("may batch second");
        assert!(!b2.is_rollover);
        assert_eq!(b2.period_start_ms, may_start);
        assert_eq!((b2.tx_bytes, b2.rx_bytes), (1_000_000, 2_000_000));

        // Also test silent-node proactive rollover sweep (`take_rolled_over_hard_exhausted`).
        let tracker2 = NodeCarrierTelemetryTracker::new();
        tracker2.hydrate_persisted_if_absent(tid, nid, Some(&apr_persisted));
        let d_trip = tracker2.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 30_000_000,
                downlink_bytes: 30_000_000,
                ..Default::default()
            },
            apr_30_ms,
        );
        assert!(d_trip.hard_exhausted);
        assert!(tracker2.take_rolled_over_hard_exhausted(apr_30_ms + 1_000).is_empty());
        assert_eq!(
            tracker2.take_rolled_over_hard_exhausted(may_1_ms),
            vec![(tid, nid)]
        );
        // Second sweep is idempotent (already unblocked).
        assert!(tracker2.take_rolled_over_hard_exhausted(may_1_ms + 60_000).is_empty());
    }

    #[test]
    fn carrier_calibration_preserves_concurrent_deltas_and_rejects_stale_flush_restore() {
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let now_ms = 1_750_000_000_000i64;
        let period_start_ms = billing_period_start_ms(now_ms, 1);
        let capacity = VpnNodeCapacity {
            billing_mode: CarrierBillingMode::Bidirectional2x,
            monthly_quota_bytes: Some(1_000_000_000),
            quota_reset_day: 1,
            soft_limit_pct: 80,
            hard_limit_pct: 95,
            ..Default::default()
        };

        let tracker = NodeCarrierTelemetryTracker::new();
        // 1. Pre-reset dirty bytes arrive, plus a stale in-flight batch is drained.
        let _ = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 100_000,
                downlink_bytes: 200_000,
                ..Default::default()
            },
            now_ms,
        );
        let stale_in_flight = tracker
            .take_dirty_for_node(tid, nid, now_ms)
            .expect("stale batch");

        let _ = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 200_000_000,
                downlink_bytes: 300_000_000,
                ..Default::default()
            },
            now_ms + 1_000,
        );
        let reset_snap = tracker.snapshot_dirty_for_calibration(tid, nid);
        assert_eq!(reset_snap.dirty_tx_bytes, 200_000_000);
        assert_eq!(reset_snap.dirty_rx_bytes, 300_000_000);

        // Concurrent report arrives WHILE the DB reset transaction is in flight!
        let _ = tracker.record_carrier_sample(
            tid,
            nid,
            &capacity,
            &VpnNodeCarrierDelta {
                uplink_bytes: 5_000_000,
                downlink_bytes: 7_000_000,
                ..Default::default()
            },
            now_ms + 2_000,
        );

        let reset_doc = VpnNodeCarrierUsageDoc {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: nid,
            period_start_ms,
            used_tx_bytes: 0,
            used_rx_bytes: 0,
            used_bytes_billed: 0,
            calibrated_offset_bytes: 0,
            updated_at: now_ms_truncated(),
        };
        let _ = tracker.apply_calibration_snapshot(
            tid,
            nid,
            &reset_doc,
            &capacity,
            Some(reset_snap),
            now_ms + 2_500,
        );

        // Pre-reset (200M, 300M) were subtracted, while concurrent (5M, 7M) survived intact!
        assert_eq!(
            tracker.dirty_deltas_for_period(tid, nid, period_start_ms),
            (5_000_000, 7_000_000)
        );

        // A stale pre-reset flush failing afterwards MUST NOT restore over the newer calibration!
        tracker.restore_dirty_for_node(tid, nid, stale_in_flight);
        assert_eq!(
            tracker.dirty_deltas_for_period(tid, nid, period_start_ms),
            (5_000_000, 7_000_000)
        );

        // 2. Target calibration (`subtract_reset_snapshot = None`) preserves ALL post-flush deltas.
        let target_doc = VpnNodeCarrierUsageDoc {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: nid,
            period_start_ms,
            used_tx_bytes: 100_000_000,
            used_rx_bytes: 100_000_000,
            used_bytes_billed: 500_000_000,
            calibrated_offset_bytes: 100_000_000,
            updated_at: now_ms_truncated(),
        };
        let _ = tracker.apply_calibration_snapshot(
            tid,
            nid,
            &target_doc,
            &capacity,
            None,
            now_ms + 3_000,
        );
        assert_eq!(
            tracker.dirty_deltas_for_period(tid, nid, period_start_ms),
            (5_000_000, 7_000_000)
        );
    }

    #[test]
    fn schedule_hint_hard_exhausted_uses_unrounded_authoritative_threshold() {
        let now_ms = 1_750_000_000_000i64;
        let period_start_ms = billing_period_start_ms(now_ms, 1);
        let capacity = VpnNodeCapacity {
            monthly_quota_bytes: Some(1_000_000_000),
            quota_reset_day: 1,
            soft_limit_pct: 80,
            hard_limit_pct: 95, // exact hard_bytes = 950_000_000
            ..Default::default()
        };

        // 92.6% and 94.9999999% both round to `quota_used_pct == Some(95)`,
        // yet authoritative `hard_exhausted` MUST stay `false` until `>= 950_000_000`!
        for billed in [926_000_000u64, 949_999_999u64] {
            let hint = build_node_schedule_hint(
                &capacity,
                EffectiveNodeCarrierUsage {
                    period_start_ms,
                    used_tx_bytes: 0,
                    used_rx_bytes: 0,
                    calibrated_offset_bytes: 0,
                    used_bytes_billed: billed,
                },
                None,
                now_ms,
            );
            assert_eq!(hint.quota_used_pct, Some(95));
            assert!(hint.soft_throttled);
            assert!(
                !hint.hard_exhausted,
                "billed={billed} < 950_000_000 must NOT set hard_exhausted despite 95% bucket"
            );
        }

        let hint_exact = build_node_schedule_hint(
            &capacity,
            EffectiveNodeCarrierUsage {
                period_start_ms,
                used_tx_bytes: 0,
                used_rx_bytes: 0,
                calibrated_offset_bytes: 0,
                used_bytes_billed: 950_000_000,
            },
            None,
            now_ms,
        );
        assert_eq!(hint_exact.quota_used_pct, Some(95));
        assert!(hint_exact.hard_exhausted);
    }

    #[test]
    fn demoted_node_carrier_settlement_is_bounded_to_grace_window() {
        let tid = ObjectId::new();
        let entry_nid = ObjectId::new();
        let exit_nid = ObjectId::new();
        let plain_nid = ObjectId::new();
        let t0 = 1_750_000_000_000i64;

        let carrier_grace = CarrierDemotionGraceTracker::new();
        let exit_grace = ExitDemotionGraceTracker::new();
        let nonzero = VpnNodeCarrierDelta {
            uplink_bytes: 4_000_000,
            downlink_bytes: 8_000_000,
            ..Default::default()
        };
        let zero = VpnNodeCarrierDelta::default();

        // Entry-only node demoted to None gets bounded carrier settlement within 120 s.
        carrier_grace.record_demotion(entry_nid, t0);
        assert!(allow_demoted_carrier_settlement(
            entry_nid,
            t0,
            false,
            &nonzero,
            &carrier_grace,
            &exit_grace,
            None,
            t0 + 30_000,
        ));
        assert!(
            !allow_demoted_carrier_settlement(
                entry_nid,
                t0,
                false,
                &zero,
                &carrier_grace,
                &exit_grace,
                None,
                t0 + 30_000,
            ),
            "zero-byte idle reports from demoted nodes are ignored"
        );
        assert!(
            !allow_demoted_carrier_settlement(
                entry_nid,
                t0,
                false,
                &nonzero,
                &carrier_grace,
                &exit_grace,
                None,
                t0 + CARRIER_DEMOTION_GRACE_MS + 1,
            ),
            "grace window must expire strictly after 120 s"
        );

        // Exit node demoted to None also settles carrier bytes via exit demotion grace.
        exit_grace.record_demotion(exit_nid, 1.5, t0);
        assert!(allow_demoted_carrier_settlement(
            exit_nid,
            t0,
            false,
            &nonzero,
            &carrier_grace,
            &exit_grace,
            None,
            t0 + 60_000,
        ));

        // Cross-pod fallback: recent `updated_at` with persisted VPN config/usage is allowed
        // within 120 s, but a plain non-VPN node with no VPN config/usage is rejected.
        assert!(allow_demoted_carrier_settlement(
            plain_nid,
            t0,
            true,
            &nonzero,
            &carrier_grace,
            &exit_grace,
            None,
            t0 + 15_000,
        ));
        assert!(!allow_demoted_carrier_settlement(
            plain_nid,
            t0,
            false,
            &nonzero,
            &carrier_grace,
            &exit_grace,
            None,
            t0 + 15_000,
        ));
        assert!(!allow_demoted_carrier_settlement(
            plain_nid,
            t0,
            true,
            &nonzero,
            &carrier_grace,
            &exit_grace,
            None,
            t0 + CARRIER_DEMOTION_GRACE_MS + 1,
        ));

        // Recording a demoted settlement must accumulate dirty bytes WITHOUT sliding `last_sample_ms`.
        let tracker = NodeCarrierTelemetryTracker::new();
        let cap = VpnNodeCapacity::default();
        let _ = tracker.record_carrier_sample(tid, entry_nid, &cap, &nonzero, t0);
        assert_eq!(tracker.snapshot(tid, entry_nid).unwrap().last_sample_ms, t0);
        tracker.record_demoted_carrier_settlement(tid, entry_nid, &cap, &nonzero, t0 + 90_000);
        let snap = tracker.snapshot(tid, entry_nid).unwrap();
        assert_eq!(
            snap.last_sample_ms, t0,
            "demoted settlement must not extend last_sample_ms"
        );
        assert_eq!(
            tracker.dirty_deltas_for_period(tid, entry_nid, billing_period_start_ms(t0, 1)),
            (8_000_000, 16_000_000)
        );
    }

    fn mk_test_user(
        id: ObjectId,
        state: AccountApprovalState,
        deleted: bool,
    ) -> User {
        let now = now_ms_truncated();
        User {
            id: Some(id),
            security_rev: Some(1),
            email: format!("u-{}@itachi.fans", id.to_hex()),
            unverified_email: None,
            username: format!("u_{}", &id.to_hex()[..6]),
            display_name: "Test User".into(),
            avatar: None,
            bio: None,
            password_hash: None,
            status: Default::default(),
            presence: Default::default(),
            locale: "en-US".into(),
            timezone: "UTC".into(),
            is_verified: true,
            account_approval: meshharbor_db::models::user::AccountApproval {
                state,
                reviewed_by: None,
                reviewed_at: None,
                revision: 1,
            },
            is_mfa_enabled: false,
            last_active_at: None,
            oauth_providers: Vec::new(),
            notification_preferences: Default::default(),
            tutorial: Default::default(),
            signup_attribution: None,
            created_at: now,
            updated_at: now,
            deleted_at: deleted.then_some(now),
        }
    }

    fn mk_test_grant(
        tenant_id: ObjectId,
        user_id: ObjectId,
        exits: Vec<ObjectId>,
        entries: Vec<ObjectId>,
        allow_direct_exit: bool,
        credential_rev: u64,
        suspended: bool,
        expires_at_ms: Option<i64>,
    ) -> VpnUserGrant {
        let now = now_ms_truncated();
        VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id,
            user_id,
            allowed_exit_node_ids: exits,
            allowed_entry_node_ids: entries,
            allow_direct_exit,
            credential_rev,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: None,
            expires_at_ms,
            suspended,
            updated_by: ObjectId::new(),
            updated_at: now,
        }
    }

    #[test]
    fn cross_tenant_auth_table_mints_credentials_matching_hub_topology_and_excludes_inactive() {
        let hub_tid = ObjectId::new();
        let admin_uid = ObjectId::new();
        let chentao_uid = ObjectId::new();
        let suspended_uid = ObjectId::new();
        let expired_uid = ObjectId::new();
        let deleted_uid = ObjectId::new();
        let pending_uid = ObjectId::new();
        let secret = [0x42u8; 32];
        let now_ms: u64 = 1_760_000_000_000;
        let now_i64 = now_ms as i64;

        let exit_chentao = mk_vpn_node(
            hub_tid,
            "houston-chentao",
            "100.64.0.10",
            VpnNodeRole::Exit,
            Some("US"),
            false,
        );
        let exit_zhida = mk_vpn_node(
            hub_tid,
            "houston-zhida",
            "100.64.0.11",
            VpnNodeRole::Exit,
            Some("US"),
            false,
        );
        let entry_gz = mk_vpn_node(
            hub_tid,
            "po0-gz",
            "100.64.0.20",
            VpnNodeRole::Entry,
            Some("CN"),
            false,
        );
        let live_nodes = vec![exit_chentao.clone(), exit_zhida.clone(), entry_gz.clone()];
        let exit_chentao_id = exit_chentao.id.unwrap();
        let entry_gz_id = entry_gz.id.unwrap();

        let chentao_grant = mk_test_grant(
            hub_tid,
            chentao_uid,
            vec![exit_chentao_id],
            vec![entry_gz_id],
            false,
            3,
            false,
            Some(now_i64 + 86_400_000),
        );
        let grants = vec![
            chentao_grant.clone(),
            mk_test_grant(
                hub_tid,
                suspended_uid,
                vec![exit_chentao_id],
                vec![entry_gz_id],
                false,
                1,
                true,
                None,
            ),
            mk_test_grant(
                hub_tid,
                expired_uid,
                vec![exit_chentao_id],
                vec![entry_gz_id],
                false,
                1,
                false,
                Some(now_i64 - 1_000),
            ),
            mk_test_grant(
                hub_tid,
                deleted_uid,
                vec![exit_chentao_id],
                vec![entry_gz_id],
                false,
                1,
                false,
                None,
            ),
            mk_test_grant(
                hub_tid,
                pending_uid,
                vec![exit_chentao_id],
                vec![entry_gz_id],
                false,
                1,
                false,
                None,
            ),
        ];

        let cross_users = HashMap::from([
            (chentao_uid, mk_test_user(chentao_uid, AccountApprovalState::Approved, false)),
            (suspended_uid, mk_test_user(suspended_uid, AccountApprovalState::Approved, false)),
            (expired_uid, mk_test_user(expired_uid, AccountApprovalState::Approved, false)),
            (deleted_uid, mk_test_user(deleted_uid, AccountApprovalState::Approved, true)),
            (pending_uid, mk_test_user(pending_uid, AccountApprovalState::Pending, false)),
        ]);

        // Only `admin` is a member of `hub_tid`; `chentao` is a cross-tenant grantee.
        let contexts = build_member_and_cross_tenant_contexts(
            admin_uid,
            &[(admin_uid, permissions::ADMINISTRATOR)],
            &grants,
            &cross_users,
            true,
            now_i64,
        );
        assert_eq!(contexts.len(), 2, "must include admin + active approved chentao only");
        let chentao_ctx = contexts.iter().find(|c| c.user_id == chentao_uid).unwrap();
        assert!(!chentao_ctx.is_admin, "cross-tenant grantee must NEVER be admin");

        // 1. Exit node `houston-chentao` auth table recognizes chentao and matches topology token!
        let exit_table = build_node_auth_table_pure(
            hub_tid,
            &exit_chentao,
            10,
            &secret,
            now_ms,
            &contexts,
            &live_nodes,
            &HashSet::new(),
        )
        .unwrap();
        let exit_entry = exit_table
            .entries
            .iter()
            .find(|e| e.user_id == chentao_uid.to_hex())
            .expect("houston-chentao must authenticate cross-tenant grantee chentao");
        assert!(!exit_entry.is_admin);
        assert!(!exit_entry.allow_direct_exit);
        assert_eq!(exit_entry.credential_rev, 3);
        assert_eq!(exit_entry.authorized_entry_ips, vec!["100.64.0.20".to_string()]);

        // 2. Entry node `po0-gz` auth table authorizes chentao strictly to `houston-chentao` (NOT `houston-zhida`).
        let entry_table = build_node_auth_table_pure(
            hub_tid,
            &entry_gz,
            10,
            &secret,
            now_ms,
            &contexts,
            &live_nodes,
            &HashSet::new(),
        )
        .unwrap();
        let gz_entry = entry_table
            .entries
            .iter()
            .find(|e| e.user_id == chentao_uid.to_hex())
            .expect("po0-gz must authenticate cross-tenant grantee chentao");
        assert_eq!(gz_entry.allowed_exit_ids, vec![exit_chentao_id.to_hex()]);
        assert_eq!(gz_entry.allowed_exit_ips, vec!["100.64.0.10".to_string()]);
        assert!(gz_entry.relay_token_hex.is_some());

        // 3. Unrelated exit `houston-zhida` MUST NOT include chentao!
        let zhida_table = build_node_auth_table_pure(
            hub_tid,
            &exit_zhida,
            10,
            &secret,
            now_ms,
            &contexts,
            &live_nodes,
            &HashSet::new(),
        )
        .unwrap();
        assert!(
            zhida_table.entries.iter().all(|e| e.user_id != chentao_uid.to_hex()),
            "unauthorized exit must not receive cross-tenant grantee credentials"
        );

        // 4. Hub-resolved topology token matches node auth table SHA-256 hash byte-for-byte.
        let topo = build_topology_payload_pure(
            hub_tid,
            chentao_uid,
            false,
            false,
            &secret,
            now_ms,
            Some(&chentao_grant),
            &live_nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            Vec::new(),
        );
        assert_eq!(topo.tenant_id, hub_tid.to_hex());
        assert!(!topo.is_admin);
        assert_eq!(topo.exits.len(), 1);
        assert_eq!(topo.exits[0].node_id, exit_chentao_id.to_hex());
        assert_eq!(topo.entries.len(), 1);
        assert_eq!(topo.entries[0].node_id, entry_gz_id.to_hex());
        assert_eq!(
            meshharbor_services::dao::vpn::vpn_token_sha256_hex(&topo.user_vpn_token),
            exit_entry.token_sha256
        );
        assert_eq!(
            gz_entry.relay_token_hex.as_deref(),
            Some(topo.user_vpn_token.as_str())
        );
    }

    #[test]
    fn hub_tenant_fallback_resolves_only_when_own_tenant_has_no_grant_and_no_active_vpn_nodes() {
        let own_tid = ObjectId::new();
        let hub_tid = ObjectId::new();
        let uid = ObjectId::new();
        let exit_id = ObjectId::new();
        let now_ms: i64 = 1_760_000_000_000;

        let client_only_node = mk_vpn_node(
            own_tid,
            "Chentaos-Mac-mini",
            "100.64.1.2",
            VpnNodeRole::None,
            None,
            false,
        );
        let own_active_exit = mk_vpn_node(
            own_tid,
            "own-vps",
            "100.64.1.3",
            VpnNodeRole::Exit,
            Some("US"),
            false,
        );
        let own_temp_exit = mk_vpn_node(
            own_tid,
            "guest-vps",
            "100.64.1.4",
            VpnNodeRole::Exit,
            Some("US"),
            true,
        );

        let active_hub_grant = mk_test_grant(
            hub_tid,
            uid,
            vec![exit_id],
            vec![],
            true,
            1,
            false,
            None,
        );
        let suspended_hub_grant = mk_test_grant(
            hub_tid,
            uid,
            vec![exit_id],
            vec![],
            true,
            2,
            true,
            None,
        );
        let expired_hub_grant = mk_test_grant(
            hub_tid,
            uid,
            vec![exit_id],
            vec![],
            true,
            2,
            false,
            Some(now_ms - 1),
        );
        let own_grant = mk_test_grant(own_tid, uid, vec![], vec![], false, 1, false, None);

        // 1. Personal tenant with only client node (role=None) and no grant -> resolves hub grant!
        let mixed_hub_grants = [
            suspended_hub_grant.clone(),
            expired_hub_grant.clone(),
            active_hub_grant.clone(),
        ];
        let picked = select_effective_vpn_hub_grant(
            own_tid,
            None,
            std::slice::from_ref(&client_only_node),
            &HashSet::new(),
            &mixed_hub_grants,
            now_ms,
        );
        assert_eq!(picked.map(|g| g.tenant_id), Some(hub_tid));

        // 2. Only suspended/expired hub grants -> returns None (fail-closed).
        let inactive_hub_grants = [suspended_hub_grant, expired_hub_grant];
        assert!(
            select_effective_vpn_hub_grant(
                own_tid,
                None,
                std::slice::from_ref(&client_only_node),
                &HashSet::new(),
                &inactive_hub_grants,
                now_ms,
            )
            .is_none()
        );

        // 3. Own tenant HAS an active permanent VPN node -> stays local (returns None).
        assert!(
            select_effective_vpn_hub_grant(
                own_tid,
                None,
                &[client_only_node.clone(), own_active_exit],
                &HashSet::new(),
                std::slice::from_ref(&active_hub_grant),
                now_ms,
            )
            .is_none()
        );

        // 4. Own tenant HAS an explicit grant row -> stays local (returns None).
        assert!(
            select_effective_vpn_hub_grant(
                own_tid,
                Some(&own_grant),
                std::slice::from_ref(&client_only_node),
                &HashSet::new(),
                std::slice::from_ref(&active_hub_grant),
                now_ms,
            )
            .is_none()
        );

        // 5. Own tenant with only a temporary/invited VPN node still falls back cleanly.
        let picked_with_temp = select_effective_vpn_hub_grant(
            own_tid,
            None,
            &[client_only_node, own_temp_exit],
            &HashSet::new(),
            std::slice::from_ref(&active_hub_grant),
            now_ms,
        );
        assert_eq!(picked_with_temp.map(|g| g.tenant_id), Some(hub_tid));
    }

    #[test]
    fn apply_device_exit_scope_filters_exits_regions_policies_and_stale_selections() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let hk_1 = ObjectId::new();
        let hk_2 = ObjectId::new();
        let jp_1 = ObjectId::new();
        let us_1 = ObjectId::new();
        let unauthorized_exit = ObjectId::new();

        let mk_exit = |id: ObjectId, name: &str, region: &str, label: &str, online: bool| {
            VpnTopologyNode {
                node_id: id.to_hex(),
                agent_id: Some(ObjectId::new().to_hex()),
                name: name.to_string(),
                display_name: None,
                overlay_ip: "100.64.0.10".to_string(),
                role: VpnNodeRole::Exit,
                region: Some(region.to_string()),
                region_label: Some(label.to_string()),
                public_host: Some("1.2.3.4".to_string()),
                flow_port: Some(443),
                endpoints: vec![],
                online,
                supports_udp: true,
                supports_ipv6: false,
                traffic_multiplier: 1.0,
                schedule_hint: None,
            }
        };

        let mut selections = BTreeMap::new();
        selections.insert("🚀 节点选择".to_string(), "🇭🇰 香港".to_string());
        selections.insert("🤖 OpenAI".to_string(), "📍 US-01".to_string());
        selections.insert("🎬 Streaming".to_string(), "📍 HK-01".to_string());
        selections.insert("🧪 PlainName".to_string(), "HK-02".to_string());
        selections.insert("🧭 KeptExit".to_string(), "📍 JP-01".to_string());
        selections.insert("🌏 KeptRegion".to_string(), "🇯🇵 日本".to_string());
        selections.insert("🎯 Direct".to_string(), "DIRECT".to_string());

        let base_topo = VpnTopologyPayload {
            tenant_id: tid.to_hex(),
            user_id: uid.to_hex(),
            is_admin: false,
            can_manage_admin: None,
            allow_direct_exit: true,
            exits: vec![
                mk_exit(hk_1, "HK-01", "HK", "🇭🇰 香港", true),
                mk_exit(hk_2, "HK-02", "HK", "🇭🇰 香港", false),
                mk_exit(jp_1, "JP-01", "JP", "🇯🇵 日本", true),
                mk_exit(us_1, "US-01", "US", "🇺🇸 美国", true),
            ],
            entries: vec![],
            regions: vec![
                VpnRegionGroup {
                    region: "HK".to_string(),
                    label: "🇭🇰 香港".to_string(),
                    exit_node_ids: vec![hk_1.to_hex(), hk_2.to_hex()],
                    online_count: 1,
                },
                VpnRegionGroup {
                    region: "JP".to_string(),
                    label: "🇯🇵 日本".to_string(),
                    exit_node_ids: vec![jp_1.to_hex()],
                    online_count: 1,
                },
                VpnRegionGroup {
                    region: "US".to_string(),
                    label: "🇺🇸 美国".to_string(),
                    exit_node_ids: vec![us_1.to_hex()],
                    online_count: 1,
                },
            ],
            transit_policies: vec![
                VpnTransitPolicyWire {
                    id: ObjectId::new().to_hex(),
                    target_exit_node_id: Some(us_1.to_hex()),
                    target_user_id: None,
                    mode: VpnTransitMode::Auto,
                    pinned_entry_node_ids: vec![],
                    protocol_order: vec![],
                    forbid_direct_udp: false,
                    transit_chains: vec![],
                    fallback_to_auto: true,
                    revision: 1,
                },
                VpnTransitPolicyWire {
                    id: ObjectId::new().to_hex(),
                    target_exit_node_id: Some(jp_1.to_hex()),
                    target_user_id: None,
                    mode: VpnTransitMode::Auto,
                    pinned_entry_node_ids: vec![],
                    protocol_order: vec![],
                    forbid_direct_udp: false,
                    transit_chains: vec![],
                    fallback_to_auto: true,
                    revision: 1,
                },
                VpnTransitPolicyWire {
                    id: ObjectId::new().to_hex(),
                    target_exit_node_id: None,
                    target_user_id: None,
                    mode: VpnTransitMode::Auto,
                    pinned_entry_node_ids: vec![],
                    protocol_order: vec![],
                    forbid_direct_udp: false,
                    transit_chains: vec![],
                    fallback_to_auto: true,
                    revision: 1,
                },
            ],
            user_vpn_token: "tok".to_string(),
            credential_rev: 1,
            expires_at_ms: 9999,
            profile: Some(VpnUserProfileWire {
                route_mode: VpnRouteMode::Rule,
                template_preset: "xboard".to_string(),
                group_selections: selections,
                custom_rules: vec![],
                adblock_enabled: false,
                cn_bypass: true,
                ipv6_policy: "prefer_ipv4".to_string(),
                revision: 1,
            }),
            manageable_gateways: vec![],
            usage: None,
            client_region_code: Some("CN".to_string()),
            template_id: Some("xboard".to_string()),
            template_sha256: None,
            available_templates: vec![],
            scope_rev: 0,
        };

        // 1. Empty allowlist is an exact no-op (inherits full account grant).
        let mut noop = base_topo.clone();
        apply_device_exit_scope(&mut noop, &[]);
        assert_eq!(noop, base_topo);

        // 2. Partial region scope: keep `hk_1` (online) + `jp_1` (online), drop `hk_2` & `us_1`,
        //    and verify an unauthorized ID outside `topo.exits` cannot expand exits.
        let mut partial = base_topo.clone();
        apply_device_exit_scope(&mut partial, &[hk_1, jp_1, unauthorized_exit]);
        let kept_ids: Vec<&str> = partial.exits.iter().map(|e| e.node_id.as_str()).collect();
        assert_eq!(kept_ids, vec![hk_1.to_hex().as_str(), jp_1.to_hex().as_str()]);
        // HK survives with 1 exit (online_count = 1), JP survives with 1 exit, US is pruned.
        assert_eq!(partial.regions.len(), 2);
        let hk_region = partial.regions.iter().find(|r| r.region == "HK").unwrap();
        assert_eq!(hk_region.exit_node_ids, vec![hk_1.to_hex()]);
        assert_eq!(hk_region.online_count, 1);
        let jp_region = partial.regions.iter().find(|r| r.region == "JP").unwrap();
        assert_eq!(jp_region.exit_node_ids, vec![jp_1.to_hex()]);
        assert_eq!(jp_region.online_count, 1);
        assert!(partial.regions.iter().all(|r| r.region != "US"));
        // US-targeted policy pruned; JP-targeted and global policies kept.
        assert_eq!(partial.transit_policies.len(), 2);
        let sel = &partial.profile.as_ref().unwrap().group_selections;
        assert_eq!(sel.get("🚀 节点选择").map(String::as_str), Some("🇭🇰 香港"));
        assert!(!sel.contains_key("🤖 OpenAI"), "removed exit 📍 US-01 must be pruned");
        assert_eq!(sel.get("🎬 Streaming").map(String::as_str), Some("📍 HK-01"));
        assert!(!sel.contains_key("🧪 PlainName"), "removed exit plain name HK-02 must be pruned");
        assert_eq!(sel.get("🧭 KeptExit").map(String::as_str), Some("📍 JP-01"));
        assert_eq!(sel.get("🌏 KeptRegion").map(String::as_str), Some("🇯🇵 日本"));
        assert_eq!(sel.get("🎯 Direct").map(String::as_str), Some("DIRECT"));

        // 3. Remove ALL HK exits (keep only `jp_1`): HK region & `🇭🇰 香港` selection are pruned!
        let mut jp_only = base_topo.clone();
        apply_device_exit_scope(&mut jp_only, &[jp_1]);
        assert_eq!(jp_only.exits.len(), 1);
        assert_eq!(jp_only.regions.len(), 1);
        assert_eq!(jp_only.regions[0].region, "JP");
        let sel_jp = &jp_only.profile.as_ref().unwrap().group_selections;
        assert!(!sel_jp.contains_key("🚀 节点选择"), "removed region 🇭🇰 香港 must be pruned");
        assert!(!sel_jp.contains_key("🤖 OpenAI"));
        assert!(!sel_jp.contains_key("🎬 Streaming"));
        assert!(!sel_jp.contains_key("🧪 PlainName"));
        assert_eq!(sel_jp.get("🧭 KeptExit").map(String::as_str), Some("📍 JP-01"));
        assert_eq!(sel_jp.get("🌏 KeptRegion").map(String::as_str), Some("🇯🇵 日本"));
        assert_eq!(sel_jp.get("🎯 Direct").map(String::as_str), Some("DIRECT"));

        // 4. Keep only offline `hk_2`: HK region survives with `online_count == 0`.
        let mut offline_only = base_topo;
        apply_device_exit_scope(&mut offline_only, &[hk_2]);
        assert_eq!(offline_only.regions.len(), 1);
        assert_eq!(offline_only.regions[0].region, "HK");
        assert_eq!(offline_only.regions[0].exit_node_ids, vec![hk_2.to_hex()]);
        assert_eq!(offline_only.regions[0].online_count, 0);
    }

    #[test]
    fn desired_rev_zero_config_never_emits_gateway_config_overwrite() {
        let owner = ObjectId::new();
        let exit_a = ObjectId::new();
        let mut cfg = VpnGatewayConfig {
            id: Some(ObjectId::new()),
            tenant_id: ObjectId::new(),
            agent_id: ObjectId::new(),
            desired_rev: 0,
            enabled: false,
            gateway_mode: VpnGatewayModeDb::Off,
            route_mode: VpnRouteModeDb::Rule,
            template_preset: "xboard".into(),
            group_selections: BTreeMap::new(),
            custom_rules: vec![],
            lan_fail_policy: VpnLanFailPolicyDb::AvailabilityFirst,
            cn_bypass: true,
            ipv6_redir: false,
            adblock_enabled: false,
            dns_port: 5353,
            allow_lan_proxy: false,
            entitlement_user_id: owner,
            allowed_exit_node_ids: vec![exit_a],
            applied_rev: 0,
            apply_state: VpnGatewayApplyStateDb::Pending,
            apply_error: None,
            applied_at: None,
            active_paths: vec![],
            live_caps: None,
            updated_by: owner,
            updated_at: now_ms_truncated(),
        };

        assert!(!should_push_gateway_config(&cfg));
        assert!(!should_reconcile_gateway_on_connect(&cfg, true));
        assert!(!should_reconcile_gateway_on_connect(&cfg, false));

        cfg.desired_rev = 1;
        assert!(should_push_gateway_config(&cfg));
        assert!(should_reconcile_gateway_on_connect(&cfg, true));
    }

    #[test]
    fn build_manageable_gateways_pure_surfaces_allowed_exit_node_ids() {
        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let aid_scoped = ObjectId::new();
        let aid_default = ObjectId::new();
        let exit_a = ObjectId::new();
        let exit_b = ObjectId::new();
        let now = now_ms_truncated();

        let mk_agent = |id: ObjectId, name: &str| -> Agent {
            let mut a: Agent = serde_json::from_value(serde_json::json!({
                "_id": id,
                "tenant_id": tid,
                "owner_user_id": owner,
                "name": name,
                "machine_id": format!("mach-{name}"),
                "os": "macos",
                "agent_version": "7.0.0",
                "agent_token_hash": "hash",
                "status": "online",
                "last_seen_at": now,
                "created_at": now,
                "updated_at": now,
            }))
            .expect("agent fixture");
            a.id = Some(id);
            a
        };

        let agents = vec![
            mk_agent(aid_scoped, "MacBook-Pro"),
            mk_agent(aid_default, "Algorithm"),
        ];
        let client_caps = VpnCaps {
            protocol_version: 1,
            client: true,
            gateway: false,
            ..Default::default()
        };
        let mut caps_by_agent = HashMap::new();
        caps_by_agent.insert(aid_scoped, client_caps.clone());
        caps_by_agent.insert(aid_default, client_caps);

        // `desired_rev == 0` scope-only row on MacBook-Pro.
        let mut cfg_by_agent = HashMap::new();
        cfg_by_agent.insert(
            aid_scoped,
            VpnGatewayConfig {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                agent_id: aid_scoped,
                desired_rev: 0,
                enabled: false,
                gateway_mode: VpnGatewayModeDb::Off,
                route_mode: VpnRouteModeDb::Rule,
                template_preset: "xboard".into(),
                group_selections: BTreeMap::new(),
                custom_rules: vec![],
                lan_fail_policy: VpnLanFailPolicyDb::AvailabilityFirst,
                cn_bypass: true,
                ipv6_redir: false,
                adblock_enabled: false,
                dns_port: 5353,
                allow_lan_proxy: false,
                entitlement_user_id: owner,
                allowed_exit_node_ids: vec![exit_a, exit_b],
                applied_rev: 0,
                apply_state: VpnGatewayApplyStateDb::Pending,
                apply_error: None,
                applied_at: None,
                active_paths: vec![],
                live_caps: None,
                updated_by: owner,
                updated_at: now,
            },
        );

        let mut personal_owners = HashMap::new();
        personal_owners.insert(aid_scoped, Some(owner));
        personal_owners.insert(aid_default, Some(owner));

        let mut grant_exits_by_user = HashMap::new();
        grant_exits_by_user.insert(owner, vec![exit_a.to_hex(), exit_b.to_hex()]);

        let list = build_manageable_gateways_pure(
            owner,
            owner,
            permissions::ADMINISTRATOR,
            &agents,
            &HashSet::new(),
            &caps_by_agent,
            &cfg_by_agent,
            &personal_owners,
            &HashSet::new(),
            &grant_exits_by_user,
        );
        let mac = list.iter().find(|g| g.agent_id == aid_scoped.to_hex()).unwrap();
        assert_eq!(mac.desired_rev, 0);
        assert_eq!(
            mac.allowed_exit_node_ids,
            vec![exit_a.to_hex(), exit_b.to_hex()]
        );
        assert_eq!(
            mac.grant_exit_node_ids,
            vec![exit_a.to_hex(), exit_b.to_hex()]
        );
        let algo = list.iter().find(|g| g.agent_id == aid_default.to_hex()).unwrap();
        assert!(algo.allowed_exit_node_ids.is_empty());
        assert_eq!(
            algo.grant_exit_node_ids,
            vec![exit_a.to_hex(), exit_b.to_hex()]
        );

        // Unrestricted/admin entitlement user has empty `grant_exit_node_ids` omitted on wire.
        let unrestricted = build_manageable_gateways_pure(
            owner,
            owner,
            permissions::ADMINISTRATOR,
            &agents,
            &HashSet::new(),
            &caps_by_agent,
            &cfg_by_agent,
            &personal_owners,
            &HashSet::new(),
            &HashMap::new(),
        );
        let algo_unrestricted = unrestricted
            .iter()
            .find(|g| g.agent_id == aid_default.to_hex())
            .unwrap();
        assert!(algo_unrestricted.grant_exit_node_ids.is_empty());
        let wire = serde_json::to_value(algo_unrestricted).unwrap();
        assert!(wire.get("grant_exit_node_ids").is_none());
    }

    #[test]
    fn apply_device_exit_scope_prunes_city_groups_when_last_city_exit_removed_and_matches_vpn_core() {
        // 1. Parity check with `meshharbor_vpn_core::templates::infer_exit_city_name`.
        for sample in [
            "JP-Tokyo-01",
            "V.PS(TYO)",
            "Tokyo(Home)",
            "Hyonix(LA)",
            "RuVDS(FRA)",
            "Isvoro(HK)",
            "Houston(沪日IPLC)",
            "LegendVPS(SG)",
            "台北-01",
            "法兰克福(01)",
            "RandomNode-01",
        ] {
            assert_eq!(
                infer_exit_city_name(sample),
                meshharbor_vpn_core::templates::infer_exit_city_name(sample),
                "city inference parity mismatch for {sample}"
            );
        }

        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let tyo_1 = ObjectId::new();
        let tyo_2 = ObjectId::new();
        let osa_1 = ObjectId::new();
        let fra_1 = ObjectId::new();

        let mk_exit = |id: ObjectId, name: &str, region: &str, label: &str| VpnTopologyNode {
            node_id: id.to_hex(),
            agent_id: Some(ObjectId::new().to_hex()),
            name: name.to_string(),
            display_name: None,
            overlay_ip: "100.64.0.10".to_string(),
            role: VpnNodeRole::Exit,
            region: Some(region.to_string()),
            region_label: Some(label.to_string()),
            public_host: Some("1.2.3.4".to_string()),
            flow_port: Some(443),
            endpoints: vec![],
            online: true,
            supports_udp: true,
            supports_ipv6: false,
            traffic_multiplier: 1.0,
            schedule_hint: None,
        };

        let mut selections = BTreeMap::new();
        selections.insert("🚀 节点选择".to_string(), "📍 Tokyo".to_string());
        selections.insert("🤖 OpenAI".to_string(), "📍 Frankfurt".to_string());
        selections.insert("🎬 Streaming".to_string(), "📍 Osaka".to_string());
        selections.insert("🧪 ExactExit".to_string(), "📍 JP-Tokyo-01".to_string());
        selections.insert("🎯 Direct".to_string(), "DIRECT".to_string());

        let base_topo = VpnTopologyPayload {
            tenant_id: tid.to_hex(),
            user_id: uid.to_hex(),
            is_admin: false,
            can_manage_admin: None,
            allow_direct_exit: true,
            exits: vec![
                mk_exit(tyo_1, "JP-Tokyo-01", "JP", "🇯🇵 日本"),
                mk_exit(tyo_2, "V.PS(TYO)", "JP", "🇯🇵 日本"),
                mk_exit(osa_1, "JP-Osaka-01", "JP", "🇯🇵 日本"),
                mk_exit(fra_1, "RuVDS(FRA)", "DE", "🇩🇪 德国"),
            ],
            entries: vec![],
            regions: vec![
                VpnRegionGroup {
                    region: "JP".to_string(),
                    label: "🇯🇵 日本".to_string(),
                    exit_node_ids: vec![tyo_1.to_hex(), tyo_2.to_hex(), osa_1.to_hex()],
                    online_count: 3,
                },
                VpnRegionGroup {
                    region: "DE".to_string(),
                    label: "🇩🇪 德国".to_string(),
                    exit_node_ids: vec![fra_1.to_hex()],
                    online_count: 1,
                },
            ],
            transit_policies: vec![],
            user_vpn_token: "tok".to_string(),
            credential_rev: 1,
            expires_at_ms: 9999,
            profile: Some(VpnUserProfileWire {
                route_mode: VpnRouteMode::Rule,
                template_preset: "xboard".to_string(),
                group_selections: selections,
                custom_rules: vec![],
                adblock_enabled: false,
                cn_bypass: true,
                ipv6_policy: "prefer_ipv4".to_string(),
                revision: 1,
            }),
            manageable_gateways: vec![],
            usage: None,
            client_region_code: Some("CN".to_string()),
            template_id: Some("xboard".to_string()),
            template_sha256: None,
            available_templates: vec![],
            scope_rev: 0,
        };

        // 2. Remove `JP-Tokyo-01` and `RuVDS(FRA)` while keeping `V.PS(TYO)` and `JP-Osaka-01`:
        //    `📍 Tokyo` MUST be KEPT (V.PS(TYO) is still in Tokyo!), `📍 JP-Tokyo-01` and `📍 Frankfurt` MUST be PRUNED!
        let mut partial = base_topo.clone();
        apply_device_exit_scope(&mut partial, &[tyo_2, osa_1]);
        let sel_partial = &partial.profile.as_ref().unwrap().group_selections;
        assert_eq!(sel_partial.get("🚀 节点选择").map(String::as_str), Some("📍 Tokyo"));
        assert_eq!(sel_partial.get("🎬 Streaming").map(String::as_str), Some("📍 Osaka"));
        assert!(!sel_partial.contains_key("🤖 OpenAI"), "removed last Frankfurt exit must prune 📍 Frankfurt");
        assert!(!sel_partial.contains_key("🧪 ExactExit"), "removed exit 📍 JP-Tokyo-01 must be pruned");
        assert_eq!(sel_partial.get("🎯 Direct").map(String::as_str), Some("DIRECT"));

        // 3. Remove ALL Tokyo exits (keep only `JP-Osaka-01`):
        //    `📍 Tokyo` MUST be PRUNED even though JP region still exists via Osaka!
        let mut osaka_only = base_topo;
        apply_device_exit_scope(&mut osaka_only, &[osa_1]);
        let sel_osaka = &osaka_only.profile.as_ref().unwrap().group_selections;
        assert!(!sel_osaka.contains_key("🚀 节点选择"), "removing last Tokyo exit must prune 📍 Tokyo");
        assert!(!sel_osaka.contains_key("🤖 OpenAI"));
        assert_eq!(sel_osaka.get("🎬 Streaming").map(String::as_str), Some("📍 Osaka"));
        assert_eq!(sel_osaka.get("🎯 Direct").map(String::as_str), Some("DIRECT"));
    }

    #[test]
    fn scope_only_topology_push_clears_profile_and_stamps_scope_rev() {
        let tid = ObjectId::new();
        let aid = ObjectId::new();
        let uid = ObjectId::new();
        let hk_1 = ObjectId::new();
        let us_1 = ObjectId::new();
        let updated_at = meshharbor_id::from_millis(1_760_000_123_456);

        let cfg = VpnGatewayConfig {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            agent_id: aid,
            desired_rev: 0,
            enabled: false,
            gateway_mode: VpnGatewayModeDb::Off,
            route_mode: VpnRouteModeDb::Rule,
            template_preset: "xboard".into(),
            group_selections: BTreeMap::new(),
            custom_rules: vec![],
            lan_fail_policy: VpnLanFailPolicyDb::AvailabilityFirst,
            cn_bypass: true,
            ipv6_redir: false,
            adblock_enabled: false,
            dns_port: 5353,
            allow_lan_proxy: false,
            entitlement_user_id: uid,
            allowed_exit_node_ids: vec![hk_1],
            applied_rev: 0,
            apply_state: VpnGatewayApplyStateDb::Pending,
            apply_error: None,
            applied_at: None,
            active_paths: vec![],
            live_caps: None,
            updated_by: uid,
            updated_at,
        };

        let mut topo = VpnTopologyPayload {
            tenant_id: tid.to_hex(),
            user_id: uid.to_hex(),
            is_admin: false,
            can_manage_admin: None,
            allow_direct_exit: true,
            exits: vec![
                VpnTopologyNode {
                    node_id: hk_1.to_hex(),
                    agent_id: None,
                    name: "HK-01".into(),
                    display_name: None,
                    overlay_ip: "100.64.0.10".into(),
                    role: VpnNodeRole::Exit,
                    region: Some("HK".into()),
                    region_label: Some("🇭🇰 香港".into()),
                    public_host: None,
                    flow_port: Some(443),
                    endpoints: vec![],
                    online: true,
                    supports_udp: true,
                    supports_ipv6: false,
                    traffic_multiplier: 1.0,
                    schedule_hint: None,
                },
                VpnTopologyNode {
                    node_id: us_1.to_hex(),
                    agent_id: None,
                    name: "US-01".into(),
                    display_name: None,
                    overlay_ip: "100.64.0.11".into(),
                    role: VpnNodeRole::Exit,
                    region: Some("US".into()),
                    region_label: Some("🇺🇸 美国".into()),
                    public_host: None,
                    flow_port: Some(443),
                    endpoints: vec![],
                    online: true,
                    supports_udp: true,
                    supports_ipv6: false,
                    traffic_multiplier: 1.0,
                    schedule_hint: None,
                },
            ],
            entries: vec![],
            regions: vec![],
            transit_policies: vec![],
            user_vpn_token: "tok".into(),
            credential_rev: 1,
            expires_at_ms: 9999,
            profile: Some(VpnUserProfileWire {
                route_mode: VpnRouteMode::Global,
                template_preset: "none".into(),
                group_selections: BTreeMap::new(),
                custom_rules: vec!["DOMAIN-SUFFIX,example.com,DIRECT".into()],
                adblock_enabled: true,
                cn_bypass: false,
                ipv6_policy: "prefer_ipv6".into(),
                revision: 5,
            }),
            manageable_gateways: vec![],
            usage: None,
            client_region_code: None,
            template_id: Some("xboard".into()),
            template_sha256: None,
            available_templates: vec![],
            scope_rev: 0,
        };

        prepare_scope_only_topology_push(&mut topo, Some(&cfg));
        assert!(
            topo.profile.is_none(),
            "desired_rev == 0 scope-only topology push MUST clear topo.profile"
        );
        assert_eq!(topo.scope_rev, 1_760_000_123_456);
        assert_eq!(topo.exits.len(), 1);
        assert_eq!(topo.exits[0].node_id, hk_1.to_hex());
    }

    #[test]
    fn topology_node_display_name_normalizes_and_preserves_canonical_name() {
        // 1. Normalization trims whitespace and omits blank or duplicate names.
        assert_eq!(normalize_node_display_name(None, "jp-1"), None);
        assert_eq!(normalize_node_display_name(Some("   "), "jp-1"), None);
        assert_eq!(normalize_node_display_name(Some("jp-1"), "jp-1"), None);
        assert_eq!(normalize_node_display_name(Some("  jp-1  "), "jp-1"), None);
        assert_eq!(
            normalize_node_display_name(Some("  V.PS(TYO)  "), "jp-1"),
            Some("V.PS(TYO)".to_string())
        );

        // 2. Topology builder populates `display_name` from `agents.display_name`
        //    on both exits and entries while keeping `name = node.name` intact.
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let exit_nid = ObjectId::new();
        let exit_aid = ObjectId::new();
        let entry_nid = ObjectId::new();
        let entry_aid = ObjectId::new();
        let same_nid = ObjectId::new();
        let same_aid = ObjectId::new();

        let mk_node = |nid: ObjectId, aid: ObjectId, name: &str, role: VpnNodeRole| {
            let mut n = mk_vpn_node(tid, name, "100.64.0.10", role, Some("JP"), false);
            n.id = Some(nid);
            n.node_ref = NodeRef::Agent { agent_id: aid };
            n
        };

        let live_nodes = vec![
            mk_node(exit_nid, exit_aid, "jp-vps-01", VpnNodeRole::Exit),
            mk_node(entry_nid, entry_aid, "sh-iplc-01", VpnNodeRole::Entry),
            mk_node(same_nid, same_aid, "RuVDS(FRA)", VpnNodeRole::Exit),
        ];
        let mut display_names = HashMap::new();
        display_names.insert(exit_aid, "  V.PS(TYO) ".to_string());
        display_names.insert(entry_aid, "IPLC(SH-TYO)".to_string());
        display_names.insert(same_aid, " RuVDS(FRA) ".to_string());

        let secret = [0x11u8; 32];
        let topo = build_topology_payload_pure_with_carrier_and_names(
            tid,
            uid,
            true,
            false,
            &secret,
            1_760_000_000_000,
            None,
            &live_nodes,
            &HashSet::new(),
            &HashMap::new(),
            &display_names,
            &[],
            None,
            vec![],
            0,
            Some("CN"),
            &HashMap::new(),
            None,
        );

        let jp_exit = topo
            .exits
            .iter()
            .find(|n| n.node_id == exit_nid.to_hex())
            .expect("jp exit");
        assert_eq!(jp_exit.name, "jp-vps-01");
        assert_eq!(jp_exit.display_name.as_deref(), Some("V.PS(TYO)"));

        let same_exit = topo
            .exits
            .iter()
            .find(|n| n.node_id == same_nid.to_hex())
            .expect("same exit");
        assert_eq!(same_exit.name, "RuVDS(FRA)");
        assert_eq!(same_exit.display_name, None);
        let same_json = serde_json::to_value(same_exit).unwrap();
        assert!(
            same_json.get("display_name").is_none(),
            "duplicate display_name must be omitted from wire JSON"
        );

        let sh_entry = topo
            .entries
            .iter()
            .find(|n| n.node_id == entry_nid.to_hex())
            .expect("sh entry");
        assert_eq!(sh_entry.name, "sh-iplc-01");
        assert_eq!(sh_entry.display_name.as_deref(), Some("IPLC(SH-TYO)"));
    }

    #[test]
    fn external_contained_permanent_agent_is_excluded_from_vpn_topology_and_gateway_mgmt() {
        let tid = ObjectId::new();
        let admin_uid = ObjectId::new();

        let trusted_exit_nid = ObjectId::new();
        let trusted_exit_aid = ObjectId::new();
        let contained_exit_nid = ObjectId::new();
        let contained_exit_aid = ObjectId::new();

        let mut trusted_exit =
            mk_vpn_node(tid, "hk-exit", "100.64.0.20", VpnNodeRole::Exit, Some("HK"), false);
        trusted_exit.id = Some(trusted_exit_nid);
        trusted_exit.node_ref = NodeRef::Agent {
            agent_id: trusted_exit_aid,
        };

        let mut contained_exit =
            mk_vpn_node(tid, "shared-exit", "100.64.0.21", VpnNodeRole::Exit, Some("US"), false);
        contained_exit.id = Some(contained_exit_nid);
        contained_exit.node_ref = NodeRef::Agent {
            agent_id: contained_exit_aid,
        };

        let live_nodes = vec![trusted_exit, contained_exit];
        // `collect_temporary_agent_ids` unions externally contained agent IDs into this set.
        let restricted_agents = HashSet::from([contained_exit_aid]);
        let secret = [0x22u8; 32];

        // 1. Trusted admin gets only the trusted exit; contained exit is excluded.
        let trusted_topo = build_topology_payload_pure_with_carrier_and_names(
            tid,
            admin_uid,
            true,
            false,
            &secret,
            1_760_000_000_000,
            None,
            &live_nodes,
            &restricted_agents,
            &HashMap::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
            0,
            Some("CN"),
            &HashMap::new(),
            None,
        );
        assert_eq!(trusted_topo.exits.len(), 1);
        assert_eq!(trusted_topo.exits[0].node_id, trusted_exit_nid.to_hex());

        // 2. Contained caller (even VPN admin!) gets zero VPN exits/entries and empty entitlements.
        let contained_caller_topo = build_topology_payload_pure_with_carrier_and_names(
            tid,
            admin_uid,
            true,
            true, // caller_is_temporary / restricted
            &secret,
            1_760_000_000_000,
            None,
            &live_nodes,
            &restricted_agents,
            &HashMap::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
            0,
            Some("CN"),
            &HashMap::new(),
            None,
        );
        assert!(contained_caller_topo.exits.is_empty());
        assert!(contained_caller_topo.entries.is_empty());

        // 3. Contained device can NEVER be managed as a remote VPN gateway even by tenant owner.
        assert!(!can_manage_vpn_gateway(
            admin_uid,
            admin_uid,
            permissions::ADMINISTRATOR,
            admin_uid,
            Some(admin_uid),
            true,
        ));
    }

    #[test]
    fn should_refresh_vpn_auth_tables_triggers_on_utc_day_rollover_and_interval() {
        use std::time::Duration;
        let interval = VPN_AUTH_REFRESH_INTERVAL;
        assert_eq!(interval, Duration::from_secs(6 * 60 * 60));

        // Same UTC day and below the 6-hour cadence -> no refresh needed.
        assert!(!should_refresh_vpn_auth_tables(
            20_500,
            20_500,
            Duration::from_secs(0),
            interval,
        ));
        assert!(!should_refresh_vpn_auth_tables(
            20_500,
            20_500,
            interval - Duration::from_secs(1),
            interval,
        ));

        // UTC midnight rollover -> immediate refresh even if just refreshed seconds ago.
        assert!(should_refresh_vpn_auth_tables(
            20_500,
            20_501,
            Duration::from_secs(1),
            interval,
        ));
        // Clock step backward across UTC day boundary -> also refresh.
        assert!(should_refresh_vpn_auth_tables(
            20_500,
            20_499,
            Duration::from_secs(1),
            interval,
        ));

        // Same UTC day once periodic interval elapses -> refresh to extend expires_at_ms.
        assert!(should_refresh_vpn_auth_tables(
            20_500,
            20_500,
            interval,
            interval,
        ));
        assert!(should_refresh_vpn_auth_tables(
            20_500,
            20_500,
            interval + Duration::from_secs(60),
            interval,
        ));

        // Post-midnight client token rollover grace window:
        // At 00:00:00..00:02:59 UTC, auth table day is D+1 while client day remains D!
        let midnight_ms = 20_501u64 * 86_400 * 1_000;
        assert_eq!(epoch_day_from_ms(midnight_ms), 20_501);
        assert_eq!(client_token_epoch_day_from_ms(midnight_ms), 20_500);
        assert_eq!(
            client_token_epoch_day_from_ms(midnight_ms + VPN_CLIENT_TOKEN_ROLLOVER_GRACE_MS - 1),
            20_500
        );
        assert_eq!(
            client_token_epoch_day_from_ms(midnight_ms + VPN_CLIENT_TOKEN_ROLLOVER_GRACE_MS),
            20_501
        );
        assert_eq!(client_token_epoch_day_from_ms(0), 0);

        // Two-step midnight cutover plan:
        // Step 1 (00:00:30 UTC): refresh auth table ONLY (clients stay on D).
        assert_eq!(
            plan_vpn_tenant_refresh(
                20_500,
                20_501,
                20_500,
                20_500,
                Duration::from_secs(60),
                Duration::from_secs(60),
                interval,
            ),
            VpnRefreshPlan {
                refresh_auth: true,
                refresh_topology: false,
            }
        );
        // Step 2 (00:03:00 UTC): refresh client topology ONLY (nodes already applied D+1).
        assert_eq!(
            plan_vpn_tenant_refresh(
                20_501,
                20_501,
                20_500,
                20_501,
                Duration::from_secs(180),
                Duration::from_secs(240),
                interval,
            ),
            VpnRefreshPlan {
                refresh_auth: false,
                refresh_topology: true,
            }
        );

        // Retryable error classifiers distinguish transient backpressure/DB errors from offline/missing.
        assert!(!is_retryable_vpn_send_err(
            &meshharbor_remote_control::error::Error::AgentOffline("a1".into())
        ));
        assert!(!is_retryable_vpn_send_err(
            &meshharbor_remote_control::error::Error::ExecUnsupported("a1".into())
        ));
        assert!(is_retryable_vpn_send_err(
            &meshharbor_remote_control::error::Error::SendFailed
        ));
        assert!(!is_retryable_vpn_api_err(&ApiError::NotFound("gone".into())));
        assert!(!is_retryable_vpn_api_err(&ApiError::NotAMember));
        assert!(is_retryable_vpn_api_err(&ApiError::Internal("db timeout".into())));
    }

    #[test]
    fn node_auth_table_covers_72h_day_window_48h_ttl_and_rev_bump_rejects_all_three_days() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let admin = ObjectId::new();
        let secret = [0x5Au8; 32];
        let now_ms = 1_798_070_400_000u64 + VPN_CLIENT_TOKEN_ROLLOVER_GRACE_MS + 1_000;
        let today = epoch_day_from_ms(now_ms);
        let prev_day = today - 1;
        let next_day = today + 1;

        let exit = mk_vpn_node(tid, "jp-exit", "100.64.0.10", VpnNodeRole::Exit, Some("JP"), false);
        let entry = mk_vpn_node(tid, "hk-entry", "100.64.0.11", VpnNodeRole::Entry, Some("HK"), false);
        let nodes = vec![exit.clone(), entry.clone()];
        let grant_v1 = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![exit.id.unwrap()],
            allowed_entry_node_ids: vec![entry.id.unwrap()],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: DEFAULT_TRAFFIC_RESET_DAY,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: None,
            suspended: false,
            expires_at_ms: None,
            updated_by: admin,
            updated_at: now_ms_truncated(),
        };

        let table_v1 = build_node_auth_table_pure(
            tid,
            &entry,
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
        assert_eq!(table_v1.entries.len(), 1);
        let e1 = &table_v1.entries[0];

        let prev_b1 = mint_vpn_token_bytes(&secret, tid, uid, 1, prev_day);
        let cur_b1 = mint_vpn_token_bytes(&secret, tid, uid, 1, today);
        let next_b1 = mint_vpn_token_bytes(&secret, tid, uid, 1, next_day);
        let prev_h1 = vpn_token_bytes_sha256_hex(&prev_b1);
        let cur_h1 = vpn_token_bytes_sha256_hex(&cur_b1);
        let next_h1 = vpn_token_bytes_sha256_hex(&next_b1);
        assert_ne!(prev_h1, cur_h1);
        assert_ne!(cur_h1, next_h1);
        assert_ne!(prev_h1, next_h1);
        assert_eq!(e1.prev_token_sha256.as_deref(), Some(prev_h1.as_str()));
        assert_eq!(e1.token_sha256, cur_h1);
        assert_eq!(e1.next_token_sha256.as_deref(), Some(next_h1.as_str()));
        assert_eq!(e1.prev_vless_uuid_hex.as_deref(), Some(derive_vless_uuid_hex(&prev_b1).as_str()));
        assert_eq!(e1.vless_uuid_hex.as_deref(), Some(derive_vless_uuid_hex(&cur_b1).as_str()));
        assert_eq!(e1.next_vless_uuid_hex.as_deref(), Some(derive_vless_uuid_hex(&next_b1).as_str()));
        assert_eq!(e1.prev_hy2_auth_token.as_deref(), Some(derive_hy2_auth_token(&prev_b1).as_str()));
        assert_eq!(e1.hy2_auth_token.as_deref(), Some(derive_hy2_auth_token(&cur_b1).as_str()));
        assert_eq!(e1.next_hy2_auth_token.as_deref(), Some(derive_hy2_auth_token(&next_b1).as_str()));
        assert_eq!(e1.prev_ss2022_user_psk_hex.as_deref(), Some(derive_ss2022_user_psk_hex(&prev_b1).as_str()));
        assert_eq!(e1.ss2022_user_psk_hex.as_deref(), Some(derive_ss2022_user_psk_hex(&cur_b1).as_str()));
        assert_eq!(e1.next_ss2022_user_psk_hex.as_deref(), Some(derive_ss2022_user_psk_hex(&next_b1).as_str()));
        assert_eq!(e1.expires_at_ms, now_ms + VPN_NODE_AUTH_TABLE_TTL_MS);
        assert_eq!(VPN_NODE_AUTH_TABLE_TTL_MS, 2 * VPN_TOKEN_TTL_MS);

        // During the post-midnight grace window, client topology mints `prev_day` which
        // matches BOTH pre-rollover nodes (token_sha256) and post-rollover nodes (prev_token_sha256).
        let midnight_ms = 1_798_070_400_000u64;
        let grace_topo = build_topology_payload_pure(
            tid,
            uid,
            false,
            false,
            &secret,
            midnight_ms + 30_000,
            Some(&grant_v1),
            &nodes,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            None,
            vec![],
        );
        assert_eq!(
            meshharbor_services::dao::vpn::vpn_token_sha256_hex(&grace_topo.user_vpn_token),
            prev_h1
        );

        // Epoch day 0: prev_day saturates to 0 == today (omitted), next_day is 1 (present).
        let table_day0 = build_node_auth_table_pure(
            tid,
            &entry,
            1,
            &secret,
            0,
            &[TenantMemberVpnContext {
                user_id: uid,
                is_admin: false,
                grant: Some(grant_v1.clone()),
            }],
            &nodes,
            &HashSet::new(),
        )
        .unwrap();
        assert!(table_day0.entries[0].prev_token_sha256.is_none());
        assert!(table_day0.entries[0].prev_vless_uuid_hex.is_none());
        assert!(table_day0.entries[0].next_token_sha256.is_some());
        assert!(table_day0.entries[0].next_vless_uuid_hex.is_some());

        // Bumping credential_rev from 1 -> 2 immediately invalidates ALL THREE prior-rev day hashes
        // and all three days' derived VLESS/Hy2/SS2022 credentials.
        let mut grant_v2 = grant_v1;
        grant_v2.credential_rev = 2;
        let table_v2 = build_node_auth_table_pure(
            tid,
            &entry,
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
        let e2 = &table_v2.entries[0];
        let v2_hashes: HashSet<&str> = [
            Some(e2.token_sha256.as_str()),
            e2.prev_token_sha256.as_deref(),
            e2.next_token_sha256.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(v2_hashes.len(), 3);
        for old_hash in [prev_h1.as_str(), cur_h1.as_str(), next_h1.as_str()] {
            assert!(
                !v2_hashes.contains(old_hash),
                "prior credential_rev token hash must be absent after rev bump"
            );
        }
        let v2_vless: HashSet<&str> = [
            e2.vless_uuid_hex.as_deref(),
            e2.prev_vless_uuid_hex.as_deref(),
            e2.next_vless_uuid_hex.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(v2_vless.len(), 3);
        for old_b in [&prev_b1, &cur_b1, &next_b1] {
            assert!(!v2_vless.contains(derive_vless_uuid_hex(old_b).as_str()));
        }
    }

    #[test]
    fn vpn_refresh_scheduler_handles_dirty_connect_isolation_partial_retry_and_delayed_midnight() {
        use std::time::Duration;

        let t_a = ObjectId::new(); // Hub org A (will experience transient DB failure)
        let t_b = ObjectId::new(); // Independent healthy org B with its own active nodes
        let t_c = ObjectId::new(); // Client-only personal tenant C (potential cross-tenant grantee)
        let connected = vec![t_a, t_b, t_c];
        let interval = VPN_AUTH_REFRESH_INTERVAL;
        let t0 = tokio::time::Instant::now();

        let mut sched = VpnRefreshScheduler::default();
        assert!(sched.sync_connected(&connected, 20_500, 20_500, t0).is_empty());

        // 0. Newly observed tenants start with `dirty_auth = true` so a node that connected
        //    at 23:59:30 (yesterday's table) and is first seen at 00:00:15 immediately gets
        //    today's auth table BEFORE clients roll at 00:03:00!
        assert_eq!(
            sched.plan_auth_due(&connected, 20_500, t0, interval),
            vec![t_a, t_b, t_c]
        );
        sched.record_auth_outcome(t_a, AuthTablePushOutcome::Pushed, 20_500, t0);
        sched.record_auth_outcome(t_b, AuthTablePushOutcome::Pushed, 20_500, t0);
        sched.record_auth_outcome(t_c, AuthTablePushOutcome::NoActiveNodes, 20_500, t0);

        // 1. Failed connect/admin push marks `t_b` dirty -> next tick immediately retries
        //    instead of waiting 6 hours!
        sched.apply_dirty(vec![(t_b, (true, true))]);
        assert_eq!(
            sched.plan_auth_due(&connected, 20_500, t0 + Duration::from_secs(60), interval),
            vec![t_b]
        );
        sched.record_auth_outcome(
            t_b,
            AuthTablePushOutcome::Pushed,
            20_500,
            t0 + Duration::from_secs(60),
        );
        let batch = sched.plan_topo_due(
            &connected,
            20_500,
            20_500,
            t0 + Duration::from_secs(60),
            interval,
        );
        assert_eq!(batch.deferred, 0);
        assert_eq!(batch.ready, vec![(t_b, None)]);
        // Partial recipient failure on `t_b`: only failed agent `a_bad` is retried on next tick.
        let a_bad = ObjectId::new();
        sched.record_topo_outcome(
            t_b,
            TopologyPushOutcome::PartialAgentFailures(HashSet::from([a_bad])),
            true,
            20_500,
            t0 + Duration::from_secs(60),
        );
        let retry_batch = sched.plan_topo_due(
            &connected,
            20_500,
            20_500,
            t0 + Duration::from_secs(120),
            interval,
        );
        assert_eq!(retry_batch.deferred, 0);
        assert_eq!(retry_batch.ready, vec![(t_b, Some(HashSet::from([a_bad])))]);
        // Repeated filtered failure MUST NOT postpone the full 6-hour refresh for healthy agents!
        sched.record_topo_outcome(
            t_b,
            TopologyPushOutcome::PartialAgentFailures(HashSet::from([a_bad])),
            false,
            20_500,
            t0 + Duration::from_secs(120),
        );
        let six_h_batch = sched.plan_topo_due(
            &connected,
            20_500,
            20_500,
            t0 + Duration::from_secs(60) + interval,
            interval,
        );
        assert!(
            six_h_batch.ready.contains(&(t_b, None)),
            "filtered retries must not postpone full 6h tenant topology refresh"
        );
        sched.record_topo_outcome(
            t_b,
            TopologyPushOutcome::AllSucceeded,
            false,
            20_500,
            t0 + Duration::from_secs(180),
        );

        // 2. UTC midnight (00:00:30): auth_day rolls 20_500 -> 20_501; client_day stays 20_500.
        let t_mid = t0 + Duration::from_secs(300);
        let auth_due = sched.plan_auth_due(&connected, 20_501, t_mid, interval);
        assert_eq!(auth_due, vec![t_a, t_b, t_c]);
        // Hub A fails transiently; independent org B succeeds; client-only C has no active nodes.
        sched.record_auth_outcome(t_a, AuthTablePushOutcome::RetryableError, 20_501, t_mid);
        sched.record_auth_outcome(t_b, AuthTablePushOutcome::Pushed, 20_501, t_mid);
        sched.record_auth_outcome(t_c, AuthTablePushOutcome::NoActiveNodes, 20_501, t_mid);

        // 3. Grace window ends (00:03:30): client_day rolls 20_500 -> 20_501 while Hub A STILL fails!
        let t_grace_end = t_mid + Duration::from_secs(200);
        // Only Hub A retries auth (B and C already succeeded for day 20_501).
        assert_eq!(
            sched.plan_auth_due(&connected, 20_501, t_grace_end, interval),
            vec![t_a]
        );
        sched.record_auth_outcome(
            t_a,
            AuthTablePushOutcome::RetryableError,
            20_501,
            t_grace_end,
        );
        // Independent healthy org B MUST proceed with topology cutover (NEVER starved by A!),
        // while A (own auth unready) and client-only C (potential grantee of unready hub A) defer!
        let grace_batch =
            sched.plan_topo_due(&connected, 20_501, 20_501, t_grace_end, interval);
        assert_eq!(grace_batch.ready, vec![(t_b, None)]);
        assert_eq!(grace_batch.deferred, 2);
        sched.record_topo_outcome(
            t_b,
            TopologyPushOutcome::AllSucceeded,
            true,
            20_501,
            t_grace_end,
        );

        // 4. Hub A recovers on the next tick -> A and C immediately catch up without touching B!
        let t_recover = t_grace_end + Duration::from_secs(60);
        assert_eq!(
            sched.plan_auth_due(&connected, 20_501, t_recover, interval),
            vec![t_a]
        );
        sched.record_auth_outcome(t_a, AuthTablePushOutcome::Pushed, 20_501, t_recover);
        let recover_batch =
            sched.plan_topo_due(&connected, 20_501, 20_501, t_recover, interval);
        assert_eq!(recover_batch.deferred, 0);
        assert_eq!(recover_batch.ready, vec![(t_a, None), (t_c, None)]);
        sched.record_topo_outcome(
            t_a,
            TopologyPushOutcome::AllSucceeded,
            true,
            20_501,
            t_recover,
        );
        sched.record_topo_outcome(
            t_c,
            TopologyPushOutcome::AllSucceeded,
            true,
            20_501,
            t_recover,
        );

        // 5. Disconnecting `t_c` returns `t_c` for cleanup.
        let disconnected = sched.sync_connected(&[t_a, t_b], 20_501, 20_501, t_recover);
        assert_eq!(disconnected, vec![t_c]);
    }

    #[test]
    fn apply_subscription_credentials_propagates_earliest_expiry_and_suspend_into_exit_auth_table()
    {
        use meshharbor_db::models::vpn::VpnSubscription;

        let tid = ObjectId::new();
        let uid_sub_earlier = ObjectId::new();
        let uid_grant_earlier = ObjectId::new();
        let uid_sub_only = ObjectId::new();
        let uid_suspended = ObjectId::new();
        let now_ms: i64 = 1_800_000_000_000;

        let mk_entry = |uid: ObjectId, grant_exp: Option<i64>| VpnNodeAuthEntry {
            user_id: uid.to_hex(),
            token_sha256: "00".repeat(32),
            prev_token_sha256: None,
            next_token_sha256: None,
            allowed_exit_ids: vec![ObjectId::new().to_hex()],
            allowed_exit_ips: vec!["100.65.72.27".into()],
            allowed_exit_addrs: vec!["100.65.72.27:18443".into()],
            allow_direct_exit: false,
            vless_uuid_hex: Some("11".repeat(16)),
            prev_vless_uuid_hex: None,
            next_vless_uuid_hex: None,
            hy2_auth_token: None,
            prev_hy2_auth_token: None,
            next_hy2_auth_token: None,
            ss2022_user_psk_hex: Some("22".repeat(32)),
            prev_ss2022_user_psk_hex: None,
            next_ss2022_user_psk_hex: None,
            authorized_entry_ips: vec![],
            relay_token_hex: None,
            credential_rev: 1,
            expires_at_ms: (now_ms + 48 * 3_600_000) as u64,
            is_admin: false,
            speed_limit_mbps: None,
            remaining_quota_bytes: None,
            device_limit: None,
            max_concurrent_flows: Some(256),
            suspended: false,
            quota_exceeded: false,
            account_expires_at_ms: grant_exp,
        };

        let mk_sub = |uid: ObjectId, sub_exp: Option<i64>, suspended: bool| VpnSubscription {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            label: "user".into(),
            token_digest: "aa".repeat(32),
            token_ciphertext_or_preview: String::new(),
            group_ids: vec![],
            extra_cell_ids: vec![],
            protocol_uuid: "11111111-2222-4333-8444-555555555555".into(),
            ss2022_user_psk_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            legacy_xboard_token_digest: None,
            revision: 1,
            suspended,
            expires_at_ms: sub_exp,
            revoked_at: None,
            updated_at: now_ms_truncated(),
        };

        let mut table = VpnNodeAuthTablePayload {
            tenant_id: tid.to_hex(),
            node_id: ObjectId::new().to_hex(),
            role: VpnNodeRole::Exit,
            revision: 5,
            generated_at_ms: now_ms as u64,
            entries: vec![
                mk_entry(uid_sub_earlier, Some(now_ms + 20 * 3_600_000)),
                mk_entry(uid_grant_earlier, Some(now_ms + 2 * 3_600_000)),
                mk_entry(uid_sub_only, None),
                mk_entry(uid_suspended, None),
            ],
            node_secret_config: None,
            transit_routes: vec![],
            transit_relay_ips: vec![],
            carrier_billing_mode: CarrierBillingMode::default(),
            carrier_hard_remaining_bytes: None,
            carrier_hard_exhausted: false,
            carrier_period_uplink_bytes: 0,
            carrier_period_downlink_bytes: 0,
        };

        let mut subs = HashMap::new();
        // Sub expires earlier (+1h) than grant (+20h) -> MUST clamp to +1h!
        subs.insert(uid_sub_earlier, mk_sub(uid_sub_earlier, Some(now_ms + 3_600_000), false));
        // Grant expires earlier (+2h) than sub (+10h) -> MUST keep +2h!
        subs.insert(
            uid_grant_earlier,
            mk_sub(uid_grant_earlier, Some(now_ms + 10 * 3_600_000), false),
        );
        // Grant has None, sub expires in +30m -> MUST propagate +30m into both account_expires_at_ms & expires_at_ms!
        subs.insert(uid_sub_only, mk_sub(uid_sub_only, Some(now_ms + 1_800_000), false));
        // Sub is suspended -> MUST set entry.suspended = true and NOT install stable credentials!
        subs.insert(uid_suspended, mk_sub(uid_suspended, None, true));

        apply_subscription_credentials_to_auth_table(&mut table, &subs, None, now_ms);

        let e1 = table
            .entries
            .iter()
            .find(|e| e.user_id == uid_sub_earlier.to_hex())
            .unwrap();
        assert_eq!(e1.account_expires_at_ms, Some(now_ms + 3_600_000));
        assert_eq!(e1.expires_at_ms, (now_ms + 3_600_000) as u64);
        assert_eq!(
            e1.vless_uuid_hex.as_deref(),
            Some("11111111222243338444555555555555")
        );

        let e2 = table
            .entries
            .iter()
            .find(|e| e.user_id == uid_grant_earlier.to_hex())
            .unwrap();
        assert_eq!(e2.account_expires_at_ms, Some(now_ms + 2 * 3_600_000));
        assert_eq!(e2.expires_at_ms, (now_ms + 2 * 3_600_000) as u64);

        let e3 = table
            .entries
            .iter()
            .find(|e| e.user_id == uid_sub_only.to_hex())
            .unwrap();
        assert_eq!(e3.account_expires_at_ms, Some(now_ms + 1_800_000));
        assert_eq!(e3.expires_at_ms, (now_ms + 1_800_000) as u64);

        let e4 = table
            .entries
            .iter()
            .find(|e| e.user_id == uid_suspended.to_hex())
            .unwrap();
        assert!(e4.suspended);
        assert_ne!(
            e4.vless_uuid_hex.as_deref(),
            Some("11111111222243338444555555555555")
        );
    }

    #[test]
    fn exit_node_auth_table_includes_loopback_transit_relay_ips_for_harborfabric_delivery() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let admin = ObjectId::new();
        let secret = [0x55u8; 32];
        let now_ms = 1_798_180_000_000u64;

        let mut entry = mk_vpn_node(tid, "po0-gz", "100.65.72.10", VpnNodeRole::Entry, Some("CN"), false);
        entry.vpn_public_host = Some("81.71.126.162".to_string());
        let exit = mk_vpn_node(tid, "legend-sg", "100.65.72.20", VpnNodeRole::Exit, Some("SG"), false);
        let nodes = vec![entry.clone(), exit.clone()];

        let grant = VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![exit.id.unwrap()],
            allowed_entry_node_ids: vec![entry.id.unwrap()],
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
            updated_at: now_ms_truncated(),
        };
        let members = [TenantMemberVpnContext {
            user_id: uid,
            is_admin: false,
            grant: Some(grant),
        }];
        let table = build_node_auth_table_pure(
            tid,
            &exit,
            1,
            &secret,
            now_ms,
            &members,
            &nodes,
            &HashSet::new(),
        )
        .expect("exit node auth table must be generated");

        assert!(
            table.transit_relay_ips.iter().any(|ip| ip == "127.0.0.1"),
            "exit node must trust local HarborFabric loopback IPv4 delivery: {:?}",
            table.transit_relay_ips
        );
        assert!(
            table.transit_relay_ips.iter().any(|ip| ip == "::1"),
            "exit node must trust local HarborFabric loopback IPv6 delivery: {:?}",
            table.transit_relay_ips
        );
        // Entry-only node with no Exit role must NOT include loopback transit IPs
        let entry_table = build_node_auth_table_pure(
            tid,
            &entry,
            1,
            &secret,
            now_ms,
            &members,
            &nodes,
            &HashSet::new(),
        )
        .expect("entry node auth table");
        assert!(!entry_table.transit_relay_ips.iter().any(|ip| ip == "127.0.0.1"));
    }

    #[test]
    fn superadmin_provisioned_gate_keeps_unprovisioned_guests_fail_closed() {
        // Unprovisioned contained/guest/temp device -> BLOCKED (true)!
        assert!(is_restricted_for_vpn_delivery(true, false));
        // Explicitly provisioned by trusted_superadmin_home -> ALLOWED (false)!
        assert!(!is_restricted_for_vpn_delivery(true, true));
        // Ordinary non-contained permanent device -> ALLOWED (false)!
        assert!(!is_restricted_for_vpn_delivery(false, false));
        assert!(!is_restricted_for_vpn_delivery(false, true));
    }

    #[test]
    fn build_manageable_gateways_includes_temp_only_for_superadmin() {
        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let guest_aid = ObjectId::new();
        let mut guest = meshharbor_services::dao::agent::AgentDao::new_row(
            tid,
            owner,
            "guest-box".into(),
            "guest-mid".into(),
            meshharbor_remote_control::models::OsKind::Linux,
            "8.0.0".into(),
            String::new(),
            None,
        );
        guest.id = Some(guest_aid);
        guest.is_guest = true;
        guest.external_contained = true;
        guest.status = AgentStatus::Online;

        let mut caps_by_agent = HashMap::new();
        caps_by_agent.insert(
            guest_aid,
            VpnCaps {
                client: true,
                gateway: true,
                entry: false,
                exit: false,
                gateway_modes: vec!["client_tun".into()],
                firewall_backend: None,
                ..Default::default()
            },
        );
        let temp_agents = HashSet::from([guest_aid]);
        let empty_cfgs = HashMap::new();
        let empty_personal = HashMap::new();
        let online = HashSet::from([guest_aid]);
        let empty_grants = HashMap::new();

        // Ordinary caller: temp/guest is strictly EXCLUDED!
        let ordinary = build_manageable_gateways_pure_opts(
            owner,
            owner,
            meshharbor_db::models::role::permissions::ADMINISTRATOR,
            std::slice::from_ref(&guest),
            &temp_agents,
            &caps_by_agent,
            &empty_cfgs,
            &empty_personal,
            &online,
            &empty_grants,
            false,
        );
        assert!(ordinary.is_empty());

        // Trusted-workspace super-admin: temp/guest is INCLUDED!
        let superadmin = build_manageable_gateways_pure_opts(
            owner,
            owner,
            meshharbor_db::models::role::permissions::ADMINISTRATOR,
            std::slice::from_ref(&guest),
            &temp_agents,
            &caps_by_agent,
            &empty_cfgs,
            &empty_personal,
            &online,
            &empty_grants,
            true,
        );
        assert_eq!(superadmin.len(), 1);
        assert_eq!(superadmin[0].agent_id, guest_aid.to_hex());
    }

    #[test]
    fn device_vpn_revision_extracted_and_preserved_across_gateway_heartbeats() {
        let aid = ObjectId::new();
        let resp = serde_json::json!({
            "ok": true,
            "revision": 7,
            "revision_epoch": 2,
            "conflict": false,
            "snapshot": { "revision": 7, "revision_epoch": 2 }
        });
        let (rev, epoch) = extract_device_vpn_revision_from_json(&resp);
        assert_eq!(rev, Some(7));
        assert_eq!(epoch, Some(2));
        record_device_vpn_revision(aid, rev, epoch);

        // Subsequent gateway heartbeat with None MUST preserve device_vpn_revision & revision_epoch.
        set_gateway_live_telemetry(
            aid,
            VpnGatewayLiveTelemetry {
                tx_bps: 1234,
                rx_bps: 5678,
                ..Default::default()
            },
        );
        let tel = get_gateway_live_telemetry(aid);
        assert_eq!(tel.tx_bps, 1234);
        assert_eq!(tel.device_vpn_revision, Some(7));
        assert_eq!(tel.revision_epoch, Some(2));

        // Older epoch must not regress revision; newer epoch resets revision cleanly.
        record_device_vpn_revision(aid, Some(99), Some(1));
        assert_eq!(get_gateway_live_telemetry(aid).device_vpn_revision, Some(7));
        record_device_vpn_revision(aid, Some(1), Some(3));
        let tel2 = get_gateway_live_telemetry(aid);
        assert_eq!(tel2.device_vpn_revision, Some(1));
        assert_eq!(tel2.revision_epoch, Some(3));

        // Heartbeat carrying a stale (epoch, rev) MUST also never regress newer state.
        set_gateway_live_telemetry(
            aid,
            VpnGatewayLiveTelemetry {
                tx_bps: 9999,
                device_vpn_revision: Some(50),
                revision_epoch: Some(2),
                ..Default::default()
            },
        );
        let tel3 = get_gateway_live_telemetry(aid);
        assert_eq!(tel3.tx_bps, 9999);
        assert_eq!(tel3.device_vpn_revision, Some(1));
        assert_eq!(tel3.revision_epoch, Some(3));
    }

    #[test]
    fn concurrent_gateway_heartbeats_never_erase_device_vpn_revisions() {
        use std::sync::{Arc, Barrier};

        let aid = ObjectId::new();
        let barrier = Arc::new(Barrier::new(5));
        let mut handles = Vec::new();

        // 4 concurrent heartbeat threads hammering `set_gateway_live_telemetry`
        // with None or stale revisions while a writer advances `(epoch, rev)`.
        for worker in 0..4u64 {
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for i in 0..2_000u64 {
                    set_gateway_live_telemetry(
                        aid,
                        VpnGatewayLiveTelemetry {
                            tx_bps: worker * 10_000 + i,
                            rx_bps: i,
                            device_vpn_revision: if i % 5 == 0 { Some(1) } else { None },
                            revision_epoch: if i % 5 == 0 { Some(1) } else { None },
                            ..Default::default()
                        },
                    );
                }
            }));
        }

        // Concurrent command/proxy response thread advancing revision monotonically
        // across epochs 1 -> 2 -> 3 ending at (epoch=3, rev=500).
        let b_rev = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b_rev.wait();
            for rev in 1..=500u64 {
                record_device_vpn_revision(aid, Some(rev), Some(1));
            }
            for rev in 1..=500u64 {
                record_device_vpn_revision(aid, Some(rev), Some(2));
            }
            for rev in 1..=500u64 {
                record_device_vpn_revision(aid, Some(rev), Some(3));
            }
        }));

        for h in handles {
            h.join().expect("thread panicked");
        }

        let final_tel = get_gateway_live_telemetry(aid);
        assert_eq!(
            final_tel.revision_epoch,
            Some(3),
            "concurrent heartbeats must never erase or regress revision_epoch"
        );
        assert_eq!(
            final_tel.device_vpn_revision,
            Some(500),
            "concurrent heartbeats must never erase or regress device_vpn_revision"
        );
    }

    #[test]
    fn nuremberg_city_tokens_and_cjk_needles_resolve_to_nuremberg() {
        assert_eq!(match_city_segment("NUE"), Some("Nuremberg"));
        assert_eq!(match_city_segment("Netcup(NUE)"), Some("Nuremberg"));
        assert_eq!(match_city_segment("Nuremberg(po0-gz)"), Some("Nuremberg"));
        assert_eq!(match_city_segment("nuernberg"), Some("Nuremberg"));
        assert_eq!(match_city_segment("纽伦堡"), Some("Nuremberg"));
        assert_eq!(match_city_segment("纽伦堡(直连)"), Some("Nuremberg"));
    }
}
