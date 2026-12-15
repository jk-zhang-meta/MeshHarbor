// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Postgres, Row, Transaction},
};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use meshharbor_remote_control::models::{
    AgentStatus, DEFAULT_ROUTE_V4, NodeRef, OverlayNode, RetiredWgKey, TemporaryMark,
    VpnIngressEndpointSpec, VpnNodeRole, VpnNodeSecretConfig,
};
use meshharbor_remote_control::signaling::CapVectorWire;

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

/// Overlay membership rows — one per host (agent or tunnel-client) that
/// has joined a tenant's virtual LAN. Keyed for rehydrate by
/// `(tenant_id, machine_id)` like `agents` / `tunnel_clients`.
#[derive(Clone)]
pub struct OverlayNodeDao {
    db: Database,
}

/// Outcome of [`OverlayNodeDao::record_ack_and_receipt_atomic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AckReceiptOutcome {
    /// `true` iff the exact-connection access barrier predicate matched and
    /// `access_applied_*` columns were stamped.
    pub receipt_matched: bool,
    /// `true` iff the lexicographic `(auth_revision, netmap_epoch)` watermark
    /// strictly advanced.
    pub watermark_advanced: bool,
}

/// One coalesced `(node_id, netmap_epoch, auth_revision)` watermark entry for
/// [`OverlayNodeDao::batch_record_applied_watermarks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedWatermarkUpdate {
    pub node_id: ObjectId,
    pub netmap_epoch: u64,
    pub auth_revision: u64,
}

const SELECT_COLS: &str = "\
    id, tenant_id, network_id, node_ref_kind, node_ref_id, machine_id, name, \
    overlay_ip, wg_public_key, key_epoch, key_issued_at, key_ttl_secs, \
    key_expires_at, key_revoked_at, reauth_required, applied_auth_revision, \
    applied_netmap_epoch, applied_auth_at, endpoints, lan_endpoints, \
    srflx_endpoints, srflx_nat, caps, caps_measured_at, udp_dialer_ok, \
    relay_home, warm_relay_endpoint, supports_quic, supports_relay_single, \
    supports_derp, supports_forced_derp, supports_server_relay_strategy, \
    supports_derp_floor, supports_overlay_echo, supports_p2pctl, \
    supports_org_relay, supports_invite_deadlines, personal_access_owner_id, \
    advertised_routes, approved_routes, routes_zone, is_exit_node, \
    route_offer_withheld, vpn_role, vpn_region, vpn_region_label, \
    vpn_public_host, vpn_flow_port, vpn_endpoints, vpn_node_secret_config, \
    vpn_traffic_multiplier, status, last_seen_at, temporary, created_at, \
    updated_at, deleted_at";

fn node_ref_parts(node_ref: &NodeRef) -> (&'static str, ObjectId) {
    match *node_ref {
        NodeRef::Agent { agent_id } => ("agent", agent_id),
        NodeRef::TunnelClient { tunnel_client_id } => ("tunnel_client", tunnel_client_id),
    }
}

fn parse_node_ref(kind: &str, id: ObjectId) -> DaoResult<NodeRef> {
    match kind {
        "agent" => Ok(NodeRef::Agent { agent_id: id }),
        "tunnel_client" => Ok(NodeRef::TunnelClient {
            tunnel_client_id: id,
        }),
        other => Err(DaoError::Other(format!(
            "unknown overlay_nodes.node_ref_kind value: {other:?}"
        ))),
    }
}

fn status_to_str(status: AgentStatus) -> &'static str {
    match status {
        AgentStatus::Online => "online",
        AgentStatus::Offline => "offline",
        AgentStatus::Unenrolled => "unenrolled",
        AgentStatus::Quarantined => "quarantined",
    }
}

fn str_to_status(raw: &str) -> DaoResult<AgentStatus> {
    match raw {
        "online" => Ok(AgentStatus::Online),
        "offline" => Ok(AgentStatus::Offline),
        "unenrolled" => Ok(AgentStatus::Unenrolled),
        "quarantined" => Ok(AgentStatus::Quarantined),
        other => Err(DaoError::Other(format!(
            "unknown overlay_nodes.status value: {other:?}"
        ))),
    }
}

fn str_to_vpn_role(raw: &str) -> DaoResult<VpnNodeRole> {
    match raw {
        "none" => Ok(VpnNodeRole::None),
        "exit" => Ok(VpnNodeRole::Exit),
        "entry" => Ok(VpnNodeRole::Entry),
        "both" => Ok(VpnNodeRole::Both),
        other => Err(DaoError::Other(format!(
            "unknown overlay_nodes.vpn_role value: {other:?}"
        ))),
    }
}

fn row_to_node(row: &sqlx::postgres::PgRow) -> DaoResult<OverlayNode> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let network_id: ObjectId = row.try_get("network_id").map_err(map_pg_err)?;
    let node_ref_kind: String = row.try_get("node_ref_kind").map_err(map_pg_err)?;
    let node_ref_id: ObjectId = row.try_get("node_ref_id").map_err(map_pg_err)?;
    let node_ref = parse_node_ref(&node_ref_kind, node_ref_id)?;
    let machine_id: String = row.try_get("machine_id").map_err(map_pg_err)?;
    let name: String = row.try_get("name").map_err(map_pg_err)?;
    let overlay_ip: String = row.try_get("overlay_ip").map_err(map_pg_err)?;
    let wg_public_key: String = row.try_get("wg_public_key").map_err(map_pg_err)?;
    let key_epoch_i64: i64 = row.try_get("key_epoch").map_err(map_pg_err)?;
    let key_epoch = u32::try_from(key_epoch_i64).unwrap_or(0);
    let retired_wg_keys: Vec<RetiredWgKey> = Vec::new();
    let key_issued_at: Option<DateTime<Utc>> = row.try_get("key_issued_at").map_err(map_pg_err)?;
    let key_ttl_secs_i64: Option<i64> = row.try_get("key_ttl_secs").map_err(map_pg_err)?;
    let key_ttl_secs = key_ttl_secs_i64.and_then(|v| u64::try_from(v).ok());
    let key_expires_at: Option<DateTime<Utc>> =
        row.try_get("key_expires_at").map_err(map_pg_err)?;
    let key_revoked_at: Option<DateTime<Utc>> =
        row.try_get("key_revoked_at").map_err(map_pg_err)?;
    let reauth_required: bool = row.try_get("reauth_required").map_err(map_pg_err)?;
    let applied_auth_rev_i64: i64 = row.try_get("applied_auth_revision").map_err(map_pg_err)?;
    let applied_netmap_epoch_i64: i64 =
        row.try_get("applied_netmap_epoch").map_err(map_pg_err)?;
    let applied_auth_at: Option<DateTime<Utc>> =
        row.try_get("applied_auth_at").map_err(map_pg_err)?;
    let endpoints: Vec<String> = row.try_get("endpoints").map_err(map_pg_err)?;
    let lan_endpoints: Vec<String> = row.try_get("lan_endpoints").map_err(map_pg_err)?;
    let srflx_endpoints: Vec<String> = row.try_get("srflx_endpoints").map_err(map_pg_err)?;
    let srflx_nat: Option<String> = row.try_get("srflx_nat").map_err(map_pg_err)?;
    let caps_val: Option<serde_json::Value> = row.try_get("caps").map_err(map_pg_err)?;
    let caps: Option<CapVectorWire> = PgDaoHelpers::from_opt_jsonb(caps_val)?;
    let caps_measured_at: Option<DateTime<Utc>> =
        row.try_get("caps_measured_at").map_err(map_pg_err)?;
    let udp_dialer_ok: Option<bool> = row.try_get("udp_dialer_ok").map_err(map_pg_err)?;
    let relay_home: Option<String> = row.try_get("relay_home").map_err(map_pg_err)?;
    let warm_relay_endpoint: Option<String> =
        row.try_get("warm_relay_endpoint").map_err(map_pg_err)?;
    let supports_quic: bool = row.try_get("supports_quic").map_err(map_pg_err)?;
    let supports_relay_single: bool = row.try_get("supports_relay_single").map_err(map_pg_err)?;
    let supports_derp: bool = row.try_get("supports_derp").map_err(map_pg_err)?;
    let supports_forced_derp: bool = row.try_get("supports_forced_derp").map_err(map_pg_err)?;
    let supports_server_relay_strategy: bool = row
        .try_get("supports_server_relay_strategy")
        .map_err(map_pg_err)?;
    let supports_derp_floor: bool = row.try_get("supports_derp_floor").map_err(map_pg_err)?;
    let supports_overlay_echo: bool = row.try_get("supports_overlay_echo").map_err(map_pg_err)?;
    let supports_p2pctl: bool = row.try_get("supports_p2pctl").map_err(map_pg_err)?;
    let supports_org_relay: bool = row.try_get("supports_org_relay").map_err(map_pg_err)?;
    let supports_invite_deadlines: bool = row
        .try_get("supports_invite_deadlines")
        .map_err(map_pg_err)?;
    let personal_access_owner_id: Option<ObjectId> = row
        .try_get("personal_access_owner_id")
        .map_err(map_pg_err)?;
    let advertised_routes: Vec<String> = row.try_get("advertised_routes").map_err(map_pg_err)?;
    let approved_routes: Vec<String> = row.try_get("approved_routes").map_err(map_pg_err)?;
    let routes_zone: Option<String> = row.try_get("routes_zone").map_err(map_pg_err)?;
    let is_exit_node: bool = row.try_get("is_exit_node").map_err(map_pg_err)?;
    let route_offer_withheld: Option<String> =
        row.try_get("route_offer_withheld").map_err(map_pg_err)?;
    let vpn_role_raw: String = row.try_get("vpn_role").map_err(map_pg_err)?;
    let vpn_role = str_to_vpn_role(&vpn_role_raw)?;
    let vpn_region: Option<String> = row.try_get("vpn_region").map_err(map_pg_err)?;
    let vpn_region_label: Option<String> = row.try_get("vpn_region_label").map_err(map_pg_err)?;
    let vpn_public_host: Option<String> = row.try_get("vpn_public_host").map_err(map_pg_err)?;
    let vpn_flow_port_i32: Option<i32> = row.try_get("vpn_flow_port").map_err(map_pg_err)?;
    let vpn_flow_port = vpn_flow_port_i32.and_then(|v| u16::try_from(v).ok());
    let vpn_endpoints_val: serde_json::Value = row.try_get("vpn_endpoints").map_err(map_pg_err)?;
    let vpn_endpoints: Vec<VpnIngressEndpointSpec> = PgDaoHelpers::from_jsonb(vpn_endpoints_val)?;
    let vpn_secret_val: Option<serde_json::Value> =
        row.try_get("vpn_node_secret_config").map_err(map_pg_err)?;
    let vpn_node_secret_config: Option<VpnNodeSecretConfig> =
        PgDaoHelpers::from_opt_jsonb(vpn_secret_val)?;
    let vpn_traffic_multiplier: f64 = row.try_get("vpn_traffic_multiplier").map_err(map_pg_err)?;
    let status_raw: String = row.try_get("status").map_err(map_pg_err)?;
    let status = str_to_status(&status_raw)?;
    let last_seen_at: DateTime<Utc> = row.try_get("last_seen_at").map_err(map_pg_err)?;
    let temporary_val: Option<serde_json::Value> = row.try_get("temporary").map_err(map_pg_err)?;
    let temporary: Option<TemporaryMark> = PgDaoHelpers::from_opt_jsonb(temporary_val)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;
    let deleted_at: Option<DateTime<Utc>> = row.try_get("deleted_at").map_err(map_pg_err)?;

    Ok(OverlayNode {
        supports_invite_deadlines,
        personal_access_owner_id,
        id: Some(id),
        tenant_id,
        node_ref,
        network_id,
        machine_id,
        name,
        overlay_ip,
        wg_public_key,
        key_epoch,
        retired_wg_keys,
        key_issued_at,
        key_ttl_secs,
        key_expires_at,
        key_revoked_at,
        reauth_required,
        endpoints,
        lan_endpoints,
        srflx_endpoints,
        srflx_nat,
        caps,
        caps_measured_at,
        udp_dialer_ok,
        relay_home,
        warm_relay_endpoint,
        supports_quic,
        supports_relay_single,
        supports_derp,
        supports_forced_derp,
        supports_server_relay_strategy,
        supports_derp_floor,
        supports_overlay_echo,
        supports_p2pctl,
        supports_org_relay,
        advertised_routes,
        approved_routes,
        routes_zone,
        is_exit_node,
        route_offer_withheld,
        applied_auth_revision: u64::try_from(applied_auth_rev_i64).unwrap_or(0),
        applied_netmap_epoch: u64::try_from(applied_netmap_epoch_i64).unwrap_or(0),
        applied_auth_at,
        vpn_role,
        vpn_region,
        vpn_region_label,
        vpn_public_host,
        vpn_flow_port,
        vpn_endpoints,
        vpn_node_secret_config,
        vpn_traffic_multiplier,
        status,
        last_seen_at,
        created_at,
        updated_at,
        temporary,
        deleted_at,
    })
}

/// Single batched query hydrating `OverlayNode::retired_wg_keys` for any slice
/// of nodes (`WHERE node_id = ANY($1::text[])`), replacing the former per-row
/// correlated subquery in `SELECT_COLS`. Keeps at most [`MAX_RETIRED_WG_KEYS`]
/// (64) most-recent entries per node, ordered ascending by `(key_epoch, retired_at)`.
async fn hydrate_retired_keys_with<'e, E>(
    executor: E,
    nodes: &mut [OverlayNode],
) -> DaoResult<()>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    if nodes.is_empty() {
        return Ok(());
    }
    let node_ids: Vec<ObjectId> = nodes.iter().filter_map(|n| n.id).collect();
    if node_ids.is_empty() {
        return Ok(());
    }

    let rows = sqlx::query(
        "SELECT node_id, public_key, key_epoch, retired_at, COALESCE(reason, '') AS reason \
         FROM overlay_node_retired_keys \
         WHERE node_id = ANY($1::text[]) \
         ORDER BY key_epoch ASC, retired_at ASC",
    )
    .bind(&node_ids)
    .fetch_all(executor)
    .await
    .map_err(map_pg_err)?;

    if rows.is_empty() {
        return Ok(());
    }

    let mut by_node: HashMap<ObjectId, Vec<RetiredWgKey>> = HashMap::new();
    for row in rows {
        let node_id: ObjectId = row.try_get("node_id").map_err(map_pg_err)?;
        let public_key: String = row.try_get("public_key").map_err(map_pg_err)?;
        let key_epoch_i64: i64 = row.try_get("key_epoch").map_err(map_pg_err)?;
        let retired_at: DateTime<Utc> = row.try_get("retired_at").map_err(map_pg_err)?;
        let reason: String = row.try_get("reason").map_err(map_pg_err)?;
        by_node.entry(node_id).or_default().push(RetiredWgKey {
            public_key,
            key_epoch: u32::try_from(key_epoch_i64).unwrap_or(0),
            retired_at,
            reason,
        });
    }

    for node in nodes.iter_mut() {
        if let Some(id) = node.id
            && let Some(mut keys) = by_node.remove(&id)
        {
            if keys.len() > MAX_RETIRED_WG_KEYS {
                let drop_count = keys.len() - MAX_RETIRED_WG_KEYS;
                keys.drain(..drop_count);
            }
            node.retired_wg_keys = keys;
        }
    }
    Ok(())
}

impl OverlayNodeDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Hydrate `retired_wg_keys` for `nodes` in one single batched SQL query.
    pub async fn hydrate_retired_keys(&self, nodes: &mut [OverlayNode]) -> DaoResult<()> {
        hydrate_retired_keys_with(self.db.pool(), nodes).await
    }

    pub async fn find_by_id(&self, node_id: ObjectId) -> DaoResult<OverlayNode> {
        let sql = format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(node_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        let mut node = row_to_node(&row)?;
        self.hydrate_retired_keys(std::slice::from_mut(&mut node))
            .await?;
        Ok(node)
    }

    pub async fn find_by_ids(&self, ids: &[ObjectId]) -> DaoResult<Vec<OverlayNode>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = ANY($1::text[])");
        let rows = sqlx::query(&sql)
            .bind(ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut nodes = rows.iter().map(row_to_node).collect::<DaoResult<Vec<_>>>()?;
        self.hydrate_retired_keys(&mut nodes).await?;
        Ok(nodes)
    }

    pub async fn soft_delete(&self, node_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes SET deleted_at = $2, updated_at = $2 WHERE id = $1",
        )
        .bind(node_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Locate the LIVE overlay node for `(tenant_id, machine_id)`. The join
    /// path calls this first and rehydrates (keeping the leased overlay IP)
    /// instead of allocating a new one.
    pub async fn find_live_by_tenant_and_machine(
        &self,
        tenant_id: ObjectId,
        machine_id: &str,
    ) -> DaoResult<Option<OverlayNode>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE tenant_id = $1 AND machine_id = $2 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(machine_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut node = row.as_ref().map(row_to_node).transpose()?;
        if let Some(ref mut n) = node {
            self.hydrate_retired_keys(std::slice::from_mut(n)).await?;
        }
        Ok(node)
    }

    /// Batch twin of [`Self::find_live_by_tenant_and_machine`]: one indexed
    /// `ANY($2::text[])` query over `(tenant_id, machine_id, deleted_at IS NULL)`.
    pub async fn find_live_by_tenant_and_machines(
        &self,
        tenant_id: ObjectId,
        machine_ids: &[String],
    ) -> DaoResult<HashMap<String, OverlayNode>> {
        if machine_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE tenant_id = $1 \
               AND machine_id = ANY($2::text[]) \
               AND deleted_at IS NULL"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(machine_ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut nodes = rows.iter().map(row_to_node).collect::<DaoResult<Vec<_>>>()?;
        self.hydrate_retired_keys(&mut nodes).await?;
        let mut out = HashMap::with_capacity(nodes.len());
        for node in nodes {
            out.insert(node.machine_id.clone(), node);
        }
        Ok(out)
    }
}

/// Everything [`OverlayNodeDao::create`] needs, by NAME.
///
/// Deliberately NO `Default`: a new field must break every call site, because
/// the whole point is that someone decides what it should be there.
pub struct NewOverlayNode {
    pub supports_invite_deadlines: bool,
    pub personal_access_owner_id: Option<ObjectId>,
    pub tenant_id: ObjectId,
    pub node_ref: NodeRef,
    pub network_id: ObjectId,
    /// MUST be the id the agent/tunnel-client enrolled with — `current_node`
    /// resolves a socket to its node by `{tenant_id, machine_id}`, so a row
    /// under any other machine id is invisible to the overlay and `/derp`.
    pub machine_id: String,
    /// Display name. NOT an identity — see `machine_id`.
    pub name: String,
    pub overlay_ip: String,
    pub wg_public_key: String,
    pub key_epoch: u32,
    pub endpoints: Vec<String>,
    pub supports_quic: bool,
    pub supports_relay_single: bool,
    pub supports_derp: bool,
    pub supports_forced_derp: bool,
    pub supports_server_relay_strategy: bool,
    pub supports_derp_floor: bool,
    pub supports_overlay_echo: bool,
    pub supports_p2pctl: bool,
    pub supports_org_relay: bool,
    pub advertised_routes: Vec<String>,
    /// FR-97 P0b — the join's word on why `advertised_routes` is empty
    /// although the device was configured to offer routes. `None` = offering
    /// as configured.
    pub route_offer_withheld: Option<String>,
    /// Temporary devices — the invitation's mark, inserted WITH the node.
    pub temporary: Option<TemporaryMark>,
}

/// B4 — Minimum allowed key authorization TTL (seconds).
pub const MIN_KEY_TTL_SECS: u64 = 60;

/// B4 — Maximum number of historical `RetiredWgKey` entries hydrated onto
/// `OverlayNode::retired_wg_keys`. Full history is retained permanently in
/// `overlay_node_retired_keys` for network-wide replay protection.
pub const MAX_RETIRED_WG_KEYS: usize = 64;

/// B4 — Pre-expiry scan horizon (seconds) for proactive make-before-break key
/// rotation (`list_keys_expiring_soon`).
pub const KEY_PRE_EXPIRY_ROTATE_HORIZON_SECS: u64 = 300;

impl OverlayNodeDao {
    /// Is `wg_public_key` explicitly retired, revoked, or expired anywhere in
    /// `network_id` (inside the indexed `overlay_node_retired_keys` table, or
    /// as the active `wg_public_key` of a row with `reauth_required = TRUE`,
    /// `key_revoked_at IS NOT NULL`, or `key_expires_at <= now`)?
    pub async fn wg_key_retired_in_network(
        &self,
        network_id: ObjectId,
        wg_public_key: &str,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let retired: bool = sqlx::query_scalar(
            "SELECT ( \
                 EXISTS ( \
                     SELECT 1 FROM overlay_node_retired_keys \
                     WHERE network_id = $1 AND public_key = $2 \
                 ) \
                 OR EXISTS ( \
                     SELECT 1 FROM overlay_nodes \
                     WHERE network_id = $1 \
                       AND wg_public_key = $2 \
                       AND ( \
                           reauth_required = TRUE \
                           OR key_revoked_at IS NOT NULL \
                           OR (key_expires_at IS NOT NULL AND key_expires_at <= $3) \
                       ) \
                 ) \
             )",
        )
        .bind(network_id)
        .bind(wg_public_key)
        .bind(now)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(retired)
    }

    /// Is `wg_public_key` already held by a LIVE or TOMBSTONED node in this
    /// network that is NOT `machine_id`, OR already retired/revoked/expired
    /// anywhere in `network_id`?
    pub async fn wg_key_taken_by_other(
        &self,
        network_id: ObjectId,
        wg_public_key: &str,
        machine_id: &str,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let taken: bool = sqlx::query_scalar(
            "SELECT ( \
                 EXISTS ( \
                     SELECT 1 FROM overlay_nodes \
                     WHERE network_id = $1 \
                       AND wg_public_key = $2 \
                       AND machine_id <> $3 \
                 ) \
                 OR EXISTS ( \
                     SELECT 1 FROM overlay_node_retired_keys \
                     WHERE network_id = $1 AND public_key = $2 \
                 ) \
                 OR EXISTS ( \
                     SELECT 1 FROM overlay_nodes \
                     WHERE network_id = $1 \
                       AND wg_public_key = $2 \
                       AND ( \
                           reauth_required = TRUE \
                           OR key_revoked_at IS NOT NULL \
                           OR (key_expires_at IS NOT NULL AND key_expires_at <= $4) \
                       ) \
                 ) \
             )",
        )
        .bind(network_id)
        .bind(wg_public_key)
        .bind(machine_id)
        .bind(now)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(taken)
    }

    /// Transaction-scoped variant of [`Self::wg_key_taken_by_other`].
    async fn wg_key_taken_by_other_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        network_id: ObjectId,
        wg_public_key: &str,
        machine_id: &str,
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let taken: bool = sqlx::query_scalar(
            "SELECT ( \
                 EXISTS ( \
                     SELECT 1 FROM overlay_nodes \
                     WHERE network_id = $1 \
                       AND wg_public_key = $2 \
                       AND machine_id <> $3 \
                 ) \
                 OR EXISTS ( \
                     SELECT 1 FROM overlay_node_retired_keys \
                     WHERE network_id = $1 AND public_key = $2 \
                 ) \
                 OR EXISTS ( \
                     SELECT 1 FROM overlay_nodes \
                     WHERE network_id = $1 \
                       AND wg_public_key = $2 \
                       AND ( \
                           reauth_required = TRUE \
                           OR key_revoked_at IS NOT NULL \
                           OR (key_expires_at IS NOT NULL AND key_expires_at <= $4) \
                       ) \
                 ) \
             )",
        )
        .bind(network_id)
        .bind(wg_public_key)
        .bind(machine_id)
        .bind(now)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        Ok(taken)
    }

    /// When `wg_key_taken_by_other(network_id, wg_public_key, machine_id)`
    /// returns `true`, determine whether the rejection matched `machine_id`'s
    /// OWN row (live or tombstoned) rather than another machine's key.
    ///
    /// Returns `Ok(Some(node))` only when no other machine in `network_id` has
    /// ever held `wg_public_key` (active or retired) and `machine_id` itself
    /// has a live or tombstoned row matching `wg_public_key` (active or
    /// retired). Prefers a live row if one exists, otherwise the most recently
    /// updated tombstone.
    pub async fn find_same_machine_rejected_key_node(
        &self,
        network_id: ObjectId,
        machine_id: &str,
        wg_public_key: &str,
    ) -> DaoResult<Option<OverlayNode>> {
        let other_machine_match: bool = sqlx::query_scalar(
            "SELECT ( \
                 EXISTS ( \
                     SELECT 1 FROM overlay_nodes n \
                     WHERE n.network_id = $1 \
                       AND n.machine_id <> $2 \
                       AND n.wg_public_key = $3 \
                 ) \
                 OR EXISTS ( \
                     SELECT 1 FROM overlay_node_retired_keys rk \
                     LEFT JOIN overlay_nodes n ON n.id = rk.node_id \
                     WHERE rk.network_id = $1 \
                       AND rk.public_key = $3 \
                       AND (n.id IS NULL OR n.machine_id <> $2) \
                 ) \
             )",
        )
        .bind(network_id)
        .bind(machine_id)
        .bind(wg_public_key)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        if other_machine_match {
            return Ok(None);
        }

        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE network_id = $1 \
               AND machine_id = $2 \
               AND ( \
                   wg_public_key = $3 \
                   OR EXISTS ( \
                       SELECT 1 FROM overlay_node_retired_keys rk \
                       WHERE rk.node_id = overlay_nodes.id \
                         AND rk.public_key = $3 \
                   ) \
               ) \
             ORDER BY (deleted_at IS NULL) DESC, updated_at DESC \
             LIMIT 1"
        );
        let row = sqlx::query(&sql)
            .bind(network_id)
            .bind(machine_id)
            .bind(wg_public_key)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut node = row.as_ref().map(row_to_node).transpose()?;
        if let Some(ref mut n) = node {
            self.hydrate_retired_keys(std::slice::from_mut(n)).await?;
        }
        Ok(node)
    }

    /// Insert a fresh node with a freshly-allocated overlay IP.
    pub async fn create(&self, new: NewOverlayNode) -> DaoResult<OverlayNode> {
        let NewOverlayNode {
            supports_invite_deadlines,
            personal_access_owner_id,
            tenant_id,
            node_ref,
            network_id,
            machine_id,
            name,
            overlay_ip,
            wg_public_key,
            key_epoch,
            endpoints,
            supports_quic,
            supports_relay_single,
            supports_derp,
            supports_forced_derp,
            supports_server_relay_strategy,
            supports_derp_floor,
            supports_overlay_echo,
            supports_p2pctl,
            supports_org_relay,
            advertised_routes,
            route_offer_withheld,
            temporary,
        } = new;

        if wg_public_key.trim().is_empty() {
            return Err(DaoError::Validation("wg_public_key_empty".into()));
        }
        if key_epoch == u32::MAX {
            return Err(DaoError::Validation("key_epoch_overflow".into()));
        }
        if self
            .wg_key_taken_by_other(network_id, &wg_public_key, &machine_id)
            .await?
        {
            return Err(DaoError::Forbidden(
                "key_retired_or_taken_in_network".into(),
            ));
        }

        let now = now_ms_truncated();
        let prior_rows = sqlx::query(
            "SELECT key_issued_at, key_ttl_secs, key_expires_at \
             FROM overlay_nodes \
             WHERE network_id = $1 AND machine_id = $2 AND wg_public_key = $3",
        )
        .bind(network_id)
        .bind(&machine_id)
        .bind(&wg_public_key)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let default_ttl = default_key_ttl_secs();
        let (key_issued_at, key_ttl_secs, key_expires_at) = if prior_rows.is_empty() {
            let latest_ttl_i64: Option<Option<i64>> = sqlx::query_scalar(
                "SELECT key_ttl_secs FROM overlay_nodes \
                 WHERE network_id = $1 AND machine_id = $2 \
                 ORDER BY updated_at DESC \
                 LIMIT 1",
            )
            .bind(network_id)
            .bind(&machine_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

            let mut ttl = default_ttl;
            if let Some(Some(pt_i64)) = latest_ttl_i64
                && let Ok(pt) = u64::try_from(pt_i64)
            {
                ttl = Some(ttl.map_or(pt, |cur| cur.min(pt)));
            }
            let expires = ttl.map(|t| compute_expiry(now, t));
            (Some(now), ttl, expires)
        } else {
            let mut issued = now;
            let mut ttl: Option<u64> = default_ttl;
            let mut expires: Option<DateTime<Utc>> = None;
            for prev in &prior_rows {
                let prev_issued: Option<DateTime<Utc>> =
                    prev.try_get("key_issued_at").map_err(map_pg_err)?;
                let prev_ttl_i64: Option<i64> =
                    prev.try_get("key_ttl_secs").map_err(map_pg_err)?;
                let prev_expires: Option<DateTime<Utc>> =
                    prev.try_get("key_expires_at").map_err(map_pg_err)?;

                if let Some(pi) = prev_issued
                    && pi.timestamp_millis() < issued.timestamp_millis()
                {
                    issued = pi;
                }
                if let Some(pt_i64) = prev_ttl_i64
                    && let Ok(pt) = u64::try_from(pt_i64)
                {
                    ttl = Some(ttl.map_or(pt, |cur| cur.min(pt)));
                }
                if let Some(pe) = prev_expires {
                    expires = Some(match expires {
                        Some(cur) if cur.timestamp_millis() <= pe.timestamp_millis() => cur,
                        _ => pe,
                    });
                }
            }
            if let Some(computed_exp) = ttl.map(|t| compute_expiry(issued, t)) {
                expires = Some(match expires {
                    Some(cur) if cur.timestamp_millis() <= computed_exp.timestamp_millis() => cur,
                    _ => computed_exp,
                });
            }
            (Some(issued), ttl, expires)
        };

        let id = ObjectId::new();
        let (node_ref_kind, node_ref_id) = node_ref_parts(&node_ref);
        let key_ttl_secs_i64 = key_ttl_secs.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        let temporary_val = match temporary.as_ref() {
            Some(mark) => Some(PgDaoHelpers::to_jsonb(mark)?),
            None => None,
        };
        let empty_strings: Vec<String> = Vec::new();

        sqlx::query(
            "INSERT INTO overlay_nodes ( \
                 id, tenant_id, network_id, node_ref_kind, node_ref_id, machine_id, name, \
                 overlay_ip, wg_public_key, key_epoch, key_issued_at, key_ttl_secs, \
                 key_expires_at, key_revoked_at, reauth_required, applied_auth_revision, \
                 applied_netmap_epoch, applied_auth_at, connection_seq, endpoints, \
                 lan_endpoints, srflx_endpoints, srflx_nat, caps, caps_measured_at, \
                 udp_dialer_ok, relay_home, warm_relay_endpoint, supports_quic, \
                 supports_relay_single, supports_derp, supports_forced_derp, \
                 supports_server_relay_strategy, supports_derp_floor, \
                 supports_overlay_echo, supports_p2pctl, supports_org_relay, \
                 supports_invite_deadlines, personal_access_owner_id, advertised_routes, \
                 approved_routes, routes_zone, is_exit_node, route_offer_withheld, \
                 vpn_role, vpn_region, vpn_region_label, vpn_public_host, vpn_flow_port, \
                 vpn_endpoints, vpn_node_secret_config, vpn_traffic_multiplier, status, \
                 last_seen_at, temporary, created_at, updated_at, deleted_at \
             ) VALUES ( \
                 $1, $2, $3, $4, $5, $6, $7, \
                 $8, $9, $10, $11, $12, \
                 $13, NULL, FALSE, 0, \
                 0, NULL, 0, $14, \
                 $14, $15, NULL, NULL, NULL, \
                 NULL, NULL, NULL, $16, \
                 $17, $18, $19, \
                 $20, $21, \
                 $22, $23, $24, \
                 $25, $26, $27, \
                 $15, NULL, FALSE, $28, \
                 'none', NULL, NULL, NULL, NULL, \
                 '[]'::jsonb, NULL, 1.0, $29, \
                 $30, $31, $30, $30, NULL \
             )",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(network_id)
        .bind(node_ref_kind)
        .bind(node_ref_id)
        .bind(&machine_id)
        .bind(&name)
        .bind(&overlay_ip)
        .bind(&wg_public_key)
        .bind(i64::from(key_epoch))
        .bind(key_issued_at)
        .bind(key_ttl_secs_i64)
        .bind(key_expires_at)
        .bind(&endpoints)
        .bind(&empty_strings)
        .bind(supports_quic)
        .bind(supports_relay_single)
        .bind(supports_derp)
        .bind(supports_forced_derp)
        .bind(supports_server_relay_strategy)
        .bind(supports_derp_floor)
        .bind(supports_overlay_echo)
        .bind(supports_p2pctl)
        .bind(supports_org_relay)
        .bind(supports_invite_deadlines)
        .bind(personal_access_owner_id)
        .bind(&advertised_routes)
        .bind(route_offer_withheld.as_deref())
        .bind(status_to_str(AgentStatus::Online))
        .bind(now)
        .bind(temporary_val)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        self.find_by_id(id).await
    }

    /// Re-join: refresh the WG key + endpoints + node_ref, atomically increment
    /// `connection_seq`, and mark Online. Keeps the existing `overlay_ip`.
    ///
    /// Runs inside a single PostgreSQL row-locked transaction (`FOR UPDATE`) so
    /// key retirement in `overlay_node_retired_keys` and identity replacement on
    /// `overlay_nodes` commit or roll back atomically.
    #[allow(clippy::too_many_arguments)]
    pub async fn rehydrate(
        &self,
        node_id: ObjectId,
        node_ref: &NodeRef,
        name: &str,
        wg_public_key: &str,
        key_epoch: u32,
        endpoints: &[String],
        supports_quic: bool,
        supports_relay_single: bool,
        supports_derp: bool,
        supports_forced_derp: bool,
        supports_server_relay_strategy: bool,
        supports_derp_floor: bool,
        supports_overlay_echo: bool,
        supports_p2pctl: bool,
        supports_org_relay: bool,
        advertised_routes: &[String],
        route_offer_withheld: Option<&str>,
    ) -> DaoResult<OverlayNode> {
        if wg_public_key.trim().is_empty() {
            return Err(DaoError::Validation("wg_public_key_empty".into()));
        }

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let select_sql =
            format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1 FOR UPDATE");
        let row = sqlx::query(&select_sql)
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        let current = row_to_node(&row)?;
        let now = now_ms_truncated();

        let has_any_retired: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM overlay_node_retired_keys WHERE node_id = $1)",
        )
        .bind(node_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let unversioned_epoch0_rekey = wg_public_key != current.wg_public_key
            && current.key_epoch == 0
            && key_epoch == 0
            && !has_any_retired
            && current.key_ttl_secs.is_none()
            && default_key_ttl_secs().is_none()
            && current.is_key_authorized_at(now);

        if current.deleted_at.is_some()
            || key_epoch < current.key_epoch
            || (wg_public_key != current.wg_public_key
                && key_epoch == current.key_epoch
                && !unversioned_epoch0_rekey)
            || (wg_public_key == current.wg_public_key && key_epoch != current.key_epoch)
        {
            return Err(DaoError::Forbidden("key_identity_stale".into()));
        }
        if wg_public_key != current.wg_public_key && current.key_epoch == u32::MAX {
            return Err(DaoError::Validation("key_epoch_overflow".into()));
        }
        if wg_public_key == current.wg_public_key && !current.is_key_authorized_at(now) {
            return Err(DaoError::Forbidden("key_expired_or_reauth_required".into()));
        }
        if Self::wg_key_taken_by_other_in_tx(
            &mut tx,
            current.network_id,
            wg_public_key,
            &current.machine_id,
            now,
        )
        .await?
        {
            return Err(DaoError::Forbidden(
                "key_retired_or_taken_in_network".into(),
            ));
        }

        let current_already_retired: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM overlay_node_retired_keys \
                 WHERE node_id = $1 AND public_key = $2 \
             )",
        )
        .bind(node_id)
        .bind(&current.wg_public_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let should_retire_current = wg_public_key != current.wg_public_key
            && !unversioned_epoch0_rekey
            && !current_already_retired;

        let (new_key_issued_at, new_key_expires_at, new_key_revoked_at, new_reauth_required) =
            if wg_public_key != current.wg_public_key {
                let effective_ttl = current.key_ttl_secs.or_else(default_key_ttl_secs);
                (
                    Some(now),
                    effective_ttl.map(|ttl| compute_expiry(now, ttl)),
                    None,
                    false,
                )
            } else {
                (
                    current.key_issued_at,
                    current.key_expires_at,
                    current.key_revoked_at,
                    current.reauth_required,
                )
            };

        let (node_ref_kind, node_ref_id) = node_ref_parts(node_ref);
        let empty_strings: Vec<String> = Vec::new();

        // Update the node row FIRST so any check/constraint error aborts the TX
        // before inserting into `overlay_node_retired_keys` (and PG rolls back
        // the entire TX either way).
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET node_ref_kind = $2, \
                 node_ref_id = $3, \
                 advertised_routes = $4, \
                 route_offer_withheld = $5, \
                 wg_public_key = $6, \
                 key_epoch = $7, \
                 endpoints = $8, \
                 lan_endpoints = $8, \
                 srflx_endpoints = $9, \
                 srflx_nat = NULL, \
                 udp_dialer_ok = NULL, \
                 caps = NULL, \
                 caps_measured_at = NULL, \
                 warm_relay_endpoint = NULL, \
                 supports_quic = $10, \
                 supports_relay_single = $11, \
                 supports_derp = $12, \
                 supports_forced_derp = $13, \
                 supports_server_relay_strategy = $14, \
                 supports_derp_floor = $15, \
                 supports_overlay_echo = $16, \
                 supports_p2pctl = $17, \
                 supports_org_relay = $18, \
                 status = $19, \
                 connection_seq = connection_seq + 1, \
                 name = CASE WHEN name = '' THEN $20 ELSE name END, \
                 key_issued_at = $21, \
                 key_expires_at = $22, \
                 key_revoked_at = $23, \
                 reauth_required = $24, \
                 last_seen_at = $25, \
                 updated_at = $25 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND wg_public_key = $26 \
               AND key_epoch = $27",
        )
        .bind(node_id)
        .bind(node_ref_kind)
        .bind(node_ref_id)
        .bind(advertised_routes)
        .bind(route_offer_withheld)
        .bind(wg_public_key)
        .bind(i64::from(key_epoch))
        .bind(endpoints)
        .bind(&empty_strings)
        .bind(supports_quic)
        .bind(supports_relay_single)
        .bind(supports_derp)
        .bind(supports_forced_derp)
        .bind(supports_server_relay_strategy)
        .bind(supports_derp_floor)
        .bind(supports_overlay_echo)
        .bind(supports_p2pctl)
        .bind(supports_org_relay)
        .bind(status_to_str(AgentStatus::Online))
        .bind(name)
        .bind(new_key_issued_at)
        .bind(new_key_expires_at)
        .bind(new_key_revoked_at)
        .bind(new_reauth_required)
        .bind(now)
        .bind(&current.wg_public_key)
        .bind(i64::from(current.key_epoch))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if res.rows_affected() != 1 {
            return Err(DaoError::Forbidden(
                "key_retired_or_identity_changed".into(),
            ));
        }

        if should_retire_current {
            sqlx::query(
                "INSERT INTO overlay_node_retired_keys \
                     (node_id, network_id, public_key, key_epoch, retired_at, reason) \
                 VALUES ($1, $2, $3, $4, $5, 'rotate') \
                 ON CONFLICT (node_id, public_key, key_epoch) DO NOTHING",
            )
            .bind(node_id)
            .bind(current.network_id)
            .bind(&current.wg_public_key)
            .bind(i64::from(current.key_epoch))
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        }

        let reread_sql = format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1");
        let updated_row = sqlx::query(&reread_sql)
            .bind(node_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let mut updated = row_to_node(&updated_row)?;
        hydrate_retired_keys_with(&mut *tx, std::slice::from_mut(&mut updated)).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(updated)
    }

    /// CodexDesign-1 P0.12 — atomically increment `connection_seq` on a live
    /// node reconnect so semantic `auth_revision` stays quiet on idempotent
    /// reconnects.
    pub async fn bump_connection_seq(&self, node_id: ObjectId) -> DaoResult<u64> {
        let now = now_ms_truncated();
        let seq: i64 = sqlx::query_scalar(
            "UPDATE overlay_nodes \
             SET connection_seq = connection_seq + 1, \
                 updated_at = $2 \
             WHERE id = $1 AND deleted_at IS NULL \
             RETURNING connection_seq",
        )
        .bind(node_id)
        .bind(now)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?
        .ok_or(DaoError::NotFound)?;
        Ok(u64::try_from(seq).unwrap_or(0))
    }

    /// Fresh admission read for a DERP registration or post-join operation at `now`.
    pub async fn accepts_current_key_at(
        &self,
        node_id: ObjectId,
        public_key: &str,
        epoch: u32,
        now: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let accepted: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 \
                 FROM overlay_nodes n \
                 WHERE n.id = $1 \
                   AND n.deleted_at IS NULL \
                   AND n.wg_public_key = $2 \
                   AND n.key_epoch = $3 \
                   AND n.reauth_required = FALSE \
                   AND n.key_revoked_at IS NULL \
                   AND (n.key_expires_at IS NULL OR n.key_expires_at > $4) \
                   AND NOT EXISTS ( \
                       SELECT 1 \
                       FROM overlay_node_retired_keys rk \
                       WHERE rk.network_id = n.network_id \
                         AND rk.public_key = $2 \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT 1 \
                       FROM overlay_nodes other \
                       WHERE other.network_id = n.network_id \
                         AND other.wg_public_key = $2 \
                         AND ( \
                             other.reauth_required = TRUE \
                             OR other.key_revoked_at IS NOT NULL \
                             OR (other.key_expires_at IS NOT NULL AND other.key_expires_at <= $4) \
                         ) \
                   ) \
             )",
        )
        .bind(node_id)
        .bind(public_key)
        .bind(i64::from(epoch))
        .bind(now)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(accepted)
    }

    /// Fresh admission read for a DERP registration, not its earlier node snapshot.
    pub async fn accepts_current_key(
        &self,
        node_id: ObjectId,
        public_key: &str,
        epoch: u32,
    ) -> DaoResult<bool> {
        self.accepts_current_key_at(node_id, public_key, epoch, now_ms_truncated())
            .await
    }

    /// Batched active-key admission check powering the single 5 s DERP
    /// reconciler. Returns the subset of `(node_id, wg_public_key)` pairs from
    /// `checks` whose keys are currently live, unrevoked, unexpired, and
    /// unretired in their network at `now`.
    pub async fn check_active_keys_batch_at(
        &self,
        checks: &[(ObjectId, String)],
        now: DateTime<Utc>,
    ) -> DaoResult<HashSet<(ObjectId, String)>> {
        if checks.is_empty() {
            return Ok(HashSet::new());
        }

        let mut unique_ids: Vec<ObjectId> = Vec::with_capacity(checks.len());
        let mut seen = HashSet::with_capacity(checks.len());
        for (node_id, _) in checks {
            if seen.insert(*node_id) {
                unique_ids.push(*node_id);
            }
        }

        let rows = sqlx::query(
            "SELECT n.id, n.wg_public_key \
             FROM overlay_nodes n \
             WHERE n.id = ANY($1::text[]) \
               AND n.deleted_at IS NULL \
               AND n.reauth_required = FALSE \
               AND n.key_revoked_at IS NULL \
               AND (n.key_expires_at IS NULL OR n.key_expires_at > $2) \
               AND NOT EXISTS ( \
                   SELECT 1 \
                   FROM overlay_node_retired_keys rk \
                   WHERE rk.network_id = n.network_id \
                     AND rk.public_key = n.wg_public_key \
               ) \
               AND NOT EXISTS ( \
                   SELECT 1 \
                   FROM overlay_nodes other \
                   WHERE other.network_id = n.network_id \
                     AND other.wg_public_key = n.wg_public_key \
                     AND ( \
                         other.reauth_required = TRUE \
                         OR other.key_revoked_at IS NOT NULL \
                         OR (other.key_expires_at IS NOT NULL AND other.key_expires_at <= $2) \
                     ) \
               )",
        )
        .bind(&unique_ids)
        .bind(now)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut active_by_node: HashMap<ObjectId, String> = HashMap::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let pk: String = row.try_get("wg_public_key").map_err(map_pg_err)?;
            active_by_node.insert(id, pk);
        }

        let mut valid = HashSet::with_capacity(active_by_node.len());
        for (node_id, pk) in checks {
            if active_by_node.get(node_id).is_some_and(|cur| cur == pk) {
                valid.insert((*node_id, pk.clone()));
            }
        }
        Ok(valid)
    }

    /// Batched active-key admission check at current UTC time (`ANY($1::text[])`).
    pub async fn check_active_keys_batch(
        &self,
        checks: &[(ObjectId, String)],
    ) -> DaoResult<HashSet<(ObjectId, String)>> {
        self.check_active_keys_batch_at(checks, now_ms_truncated())
            .await
    }

    /// B4 — Configure per-node key authorization TTL (`key_ttl_secs`) and recompute
    /// `key_expires_at` from the current key's `key_issued_at` (or `created_at`).
    /// Does NOT slide `key_issued_at`, and never resurrects an already-expired or
    /// revoked key.
    pub async fn set_key_ttl(
        &self,
        node_id: ObjectId,
        key_ttl_secs: Option<u64>,
    ) -> DaoResult<OverlayNode> {
        let mut current = self.find_by_id(node_id).await?;
        if current.deleted_at.is_some() {
            return Err(DaoError::Forbidden("node_released".into()));
        }
        let now = now_ms_truncated();
        if !current.is_key_authorized_at(now) && !current.reauth_required {
            current = self.revoke_current_key(node_id, "expired").await?;
        }
        let issued = current.key_issued_at.unwrap_or(current.created_at);
        let ttl_i64 = key_ttl_secs.map(|t| i64::try_from(t).unwrap_or(i64::MAX));

        let rows_affected = if !current.is_key_authorized_at(now) {
            // Current key is already expired/revoked: only stage `key_ttl_secs`
            // for future key rotations without un-expiring the current key.
            sqlx::query(
                "UPDATE overlay_nodes \
                 SET key_ttl_secs = $2, \
                     updated_at = $3 \
                 WHERE id = $1 \
                   AND deleted_at IS NULL \
                   AND wg_public_key = $4 \
                   AND key_epoch = $5",
            )
            .bind(node_id)
            .bind(ttl_i64)
            .bind(now)
            .bind(&current.wg_public_key)
            .bind(i64::from(current.key_epoch))
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .rows_affected()
        } else {
            let exp = key_ttl_secs.map(|ttl| compute_expiry(issued, ttl));
            sqlx::query(
                "UPDATE overlay_nodes \
                 SET key_issued_at = $2, \
                     key_ttl_secs = $3, \
                     key_expires_at = $4, \
                     updated_at = $5 \
                 WHERE id = $1 \
                   AND deleted_at IS NULL \
                   AND wg_public_key = $6 \
                   AND key_epoch = $7",
            )
            .bind(node_id)
            .bind(issued)
            .bind(ttl_i64)
            .bind(exp)
            .bind(now)
            .bind(&current.wg_public_key)
            .bind(i64::from(current.key_epoch))
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .rows_affected()
        };

        if rows_affected != 1 {
            return Err(DaoError::Forbidden("key_identity_changed".into()));
        }
        self.find_by_id(node_id).await
    }

    /// B4 — Explicitly set or clear `key_expires_at` on a live node row.
    pub async fn set_key_expires_at(
        &self,
        node_id: ObjectId,
        expires_at: Option<DateTime<Utc>>,
    ) -> DaoResult<OverlayNode> {
        let current = self.find_by_id(node_id).await?;
        if current.deleted_at.is_some() {
            return Err(DaoError::Forbidden("node_released".into()));
        }
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET key_expires_at = $2, \
                 updated_at = $3 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND wg_public_key = $4 \
               AND key_epoch = $5",
        )
        .bind(node_id)
        .bind(expires_at)
        .bind(now)
        .bind(&current.wg_public_key)
        .bind(i64::from(current.key_epoch))
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        if res.rows_affected() != 1 {
            return Err(DaoError::Forbidden("key_identity_changed".into()));
        }
        self.find_by_id(node_id).await
    }

    /// B4 — Immediately revoke the node's current `wg_public_key`, retire it into
    /// `overlay_node_retired_keys` (`reason`), and set `reauth_required = TRUE`
    /// so the node cannot use or rehydrate with the revoked key and must rotate
    /// (`key_epoch + 1`).
    pub async fn revoke_current_key(
        &self,
        node_id: ObjectId,
        reason: &str,
    ) -> DaoResult<OverlayNode> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let select_sql =
            format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1 FOR UPDATE");
        let row = sqlx::query(&select_sql)
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        let current = row_to_node(&row)?;
        if current.deleted_at.is_some() {
            return Err(DaoError::Forbidden("node_released".into()));
        }

        let now = now_ms_truncated();
        let revoked_at = current.key_revoked_at.unwrap_or(now);

        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET key_revoked_at = $2, \
                 reauth_required = TRUE, \
                 updated_at = $3 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND wg_public_key = $4 \
               AND key_epoch = $5",
        )
        .bind(node_id)
        .bind(revoked_at)
        .bind(now)
        .bind(&current.wg_public_key)
        .bind(i64::from(current.key_epoch))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if res.rows_affected() != 1 {
            return Err(DaoError::Forbidden("key_identity_changed".into()));
        }

        let already_retired: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM overlay_node_retired_keys \
                 WHERE node_id = $1 AND public_key = $2 \
             )",
        )
        .bind(node_id)
        .bind(&current.wg_public_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if !already_retired {
            sqlx::query(
                "INSERT INTO overlay_node_retired_keys \
                     (node_id, network_id, public_key, key_epoch, retired_at, reason) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (node_id, public_key, key_epoch) DO NOTHING",
            )
            .bind(node_id)
            .bind(current.network_id)
            .bind(&current.wg_public_key)
            .bind(i64::from(current.key_epoch))
            .bind(now)
            .bind(reason)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        }

        let reread_sql = format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1");
        let updated_row = sqlx::query(&reread_sql)
            .bind(node_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let mut updated = row_to_node(&updated_row)?;
        hydrate_retired_keys_with(&mut *tx, std::slice::from_mut(&mut updated)).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(updated)
    }

    /// B4 — Return all live, currently-authorized nodes in `network_id` that
    /// have entered their pre-expiry key rotation lead window at `now`.
    pub async fn list_keys_expiring_soon(
        &self,
        network_id: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<Vec<OverlayNode>> {
        let horizon = compute_expiry(now, KEY_PRE_EXPIRY_ROTATE_HORIZON_SECS);
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE network_id = $1 \
               AND deleted_at IS NULL \
               AND reauth_required = FALSE \
               AND key_revoked_at IS NULL \
               AND key_expires_at IS NOT NULL \
               AND key_expires_at > $2 \
               AND key_expires_at <= $3"
        );
        let rows = sqlx::query(&sql)
            .bind(network_id)
            .bind(now)
            .bind(horizon)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let candidates = rows
            .iter()
            .map(row_to_node)
            .collect::<DaoResult<Vec<_>>>()?;
        let mut expiring: Vec<OverlayNode> = candidates
            .into_iter()
            .filter(|node| node.should_pre_rotate_key_at(now))
            .collect();
        self.hydrate_retired_keys(&mut expiring).await?;
        Ok(expiring)
    }

    /// B4 — Read-only query listing live nodes in `network_id` whose
    /// `key_expires_at <= now` and are not yet marked `reauth_required`.
    pub async fn list_keys_expired_due(
        &self,
        network_id: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<Vec<OverlayNode>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE network_id = $1 \
               AND deleted_at IS NULL \
               AND reauth_required = FALSE \
               AND key_expires_at IS NOT NULL \
               AND key_expires_at <= $2"
        );
        let rows = sqlx::query(&sql)
            .bind(network_id)
            .bind(now)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut nodes = rows.iter().map(row_to_node).collect::<DaoResult<Vec<_>>>()?;
        self.hydrate_retired_keys(&mut nodes).await?;
        Ok(nodes)
    }

    /// B4 — Sweep all live nodes in `network_id` whose `key_expires_at <= now` and
    /// atomically mark them `reauth_required = true` while retiring the expired key.
    pub async fn expire_keys_due(
        &self,
        network_id: ObjectId,
        now: DateTime<Utc>,
    ) -> DaoResult<Vec<OverlayNode>> {
        let due = self.list_keys_expired_due(network_id, now).await?;
        let mut expired_nodes = Vec::new();
        for node in due {
            let Some(node_id) = node.id else { continue };
            if let Ok(updated) = self.revoke_current_key(node_id, "expired").await {
                expired_nodes.push(updated);
            }
        }
        Ok(expired_nodes)
    }

    /// Every live node's overlay address, across ALL tenants.
    ///
    /// Cross-tenant on purpose: the block registry is global, so "is this
    /// range still occupied?" is a global question.
    pub async fn all_live_overlay_ips(&self) -> DaoResult<Vec<String>> {
        sqlx::query_scalar("SELECT overlay_ip FROM overlay_nodes WHERE deleted_at IS NULL")
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)
    }

    /// Compare-and-swap tombstone: mark the node released ONLY if it is still
    /// live, returning the atomic PRE-image (so the caller can recover the
    /// overlay IP it was holding). NEVER deletes from `overlay_node_retired_keys`.
    pub async fn release(&self, node_id: ObjectId) -> DaoResult<Option<OverlayNode>> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let select_sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE id = $1 AND deleted_at IS NULL \
             FOR UPDATE"
        );
        let row = sqlx::query(&select_sql)
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut pre_image = row_to_node(&row)?;
        hydrate_retired_keys_with(&mut *tx, std::slice::from_mut(&mut pre_image)).await?;

        let now = now_ms_truncated();
        let empty_routes: Vec<String> = Vec::new();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET status = $2, \
                 approved_routes = $3, \
                 is_exit_node = FALSE, \
                 deleted_at = $4, \
                 updated_at = $4 \
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(node_id)
        .bind(status_to_str(AgentStatus::Unenrolled))
        .bind(&empty_routes)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if res.rows_affected() != 1 {
            return Ok(None);
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(Some(pre_image))
    }

    /// All active (non-deleted) nodes in a network — the netmap source.
    pub async fn list_active_in_network(
        &self,
        tenant_id: ObjectId,
        network_id: ObjectId,
    ) -> DaoResult<Vec<OverlayNode>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE tenant_id = $1 AND network_id = $2 AND deleted_at IS NULL \
             ORDER BY created_at ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(network_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut nodes = rows.iter().map(row_to_node).collect::<DaoResult<Vec<_>>>()?;
        self.hydrate_retired_keys(&mut nodes).await?;
        Ok(nodes)
    }

    /// Replace the node's trickled connectivity candidates. Returns the atomic
    /// PRE-image (`None`: no such row) so a caller can tell a change from a
    /// re-advert without a separate read.
    pub async fn update_endpoints(
        &self,
        node_id: ObjectId,
        endpoints: &[String],
    ) -> DaoResult<Option<OverlayNode>> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let select_sql =
            format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1 FOR UPDATE");
        let row = sqlx::query(&select_sql)
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut pre_image = row_to_node(&row)?;
        hydrate_retired_keys_with(&mut *tx, std::slice::from_mut(&mut pre_image)).await?;

        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET endpoints = $2, \
                 last_seen_at = $3, \
                 updated_at = $3 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(endpoints)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;
        Ok(Some(pre_image))
    }

    /// The LIVE agent-backed node whose MagicDNS label is `label` in `tenant_id`.
    pub async fn find_live_agent_by_label(
        &self,
        tenant_id: ObjectId,
        label: &str,
    ) -> DaoResult<Option<OverlayNode>> {
        let normalized = label.trim().to_ascii_lowercase();
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE tenant_id = $1 \
               AND node_ref_kind = 'agent' \
               AND name = $2 \
               AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(&normalized)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut node = row.as_ref().map(row_to_node).transpose()?;
        if let Some(ref mut n) = node {
            self.hydrate_retired_keys(std::slice::from_mut(n)).await?;
        }
        Ok(node)
    }

    pub async fn find_live_by_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Option<OverlayNode>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE tenant_id = $1 \
               AND node_ref_kind = 'agent' \
               AND node_ref_id = $2 \
               AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(agent_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut node = row.as_ref().map(row_to_node).transpose()?;
        if let Some(ref mut n) = node {
            self.hydrate_retired_keys(std::slice::from_mut(n)).await?;
        }
        Ok(node)
    }

    /// Twin of [`Self::find_live_by_agent`] for tunnel-client-backed nodes.
    pub async fn find_live_by_tunnel_client(
        &self,
        tenant_id: ObjectId,
        tunnel_client_id: ObjectId,
    ) -> DaoResult<Option<OverlayNode>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE tenant_id = $1 \
               AND node_ref_kind = 'tunnel_client' \
               AND node_ref_id = $2 \
               AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(tunnel_client_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut node = row.as_ref().map(row_to_node).transpose()?;
        if let Some(ref mut n) = node {
            self.hydrate_retired_keys(std::slice::from_mut(n)).await?;
        }
        Ok(node)
    }

    pub async fn set_relay_home_for_agent(
        &self,
        agent_id: ObjectId,
        relay_home: Option<&str>,
    ) -> DaoResult<u64> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET relay_home = $2, \
                 updated_at = $3 \
             WHERE node_ref_kind = 'agent' \
               AND node_ref_id = $1 \
               AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(relay_home)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    /// C4 stage 2 (PR-B) — mirror an agent's STANDING warm-leg relayed address
    /// onto its live overlay-node row(s), writing only when the stored value
    /// actually differs so steady-state heartbeats do not churn writes.
    pub async fn set_warm_relay_for_agent(
        &self,
        agent_id: ObjectId,
        warm_relay: Option<&str>,
    ) -> DaoResult<u64> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET warm_relay_endpoint = $2, \
                 updated_at = $3 \
             WHERE node_ref_kind = 'agent' \
               AND node_ref_id = $1 \
               AND deleted_at IS NULL \
               AND warm_relay_endpoint IS DISTINCT FROM $2",
        )
        .bind(agent_id)
        .bind(warm_relay)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    /// Phase B/C — replace the node's server-reflexive (srflx) candidates and
    /// its probed NAT type, returning the atomic PRE-image.
    pub async fn update_srflx_endpoints(
        &self,
        node_id: ObjectId,
        srflx_endpoints: &[String],
        nat: Option<&str>,
        udp_dialer_ok: Option<bool>,
    ) -> DaoResult<Option<OverlayNode>> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let select_sql =
            format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1 FOR UPDATE");
        let row = sqlx::query(&select_sql)
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut pre_image = row_to_node(&row)?;
        hydrate_retired_keys_with(&mut *tx, std::slice::from_mut(&mut pre_image)).await?;

        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET srflx_endpoints = $2, \
                 srflx_nat = $3, \
                 udp_dialer_ok = $4, \
                 last_seen_at = $5, \
                 updated_at = $5 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(srflx_endpoints)
        .bind(nat)
        .bind(udp_dialer_ok)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;
        Ok(Some(pre_image))
    }

    /// Phase B (overlay v3) — store a freshly-measured capability vector with
    /// its receipt stamp, returning the atomic PRE-image.
    pub async fn update_netcheck_caps(
        &self,
        node_id: ObjectId,
        caps: CapVectorWire,
    ) -> DaoResult<Option<OverlayNode>> {
        let caps_val = PgDaoHelpers::to_jsonb(&caps)?;
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let select_sql =
            format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1 FOR UPDATE");
        let row = sqlx::query(&select_sql)
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut pre_image = row_to_node(&row)?;
        hydrate_retired_keys_with(&mut *tx, std::slice::from_mut(&mut pre_image)).await?;

        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET caps = $2, \
                 caps_measured_at = $3, \
                 updated_at = $3 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(caps_val)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;
        Ok(Some(pre_image))
    }

    pub async fn mark_status(&self, node_id: ObjectId, status: AgentStatus) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET status = $2, \
                 last_seen_at = $3, \
                 updated_at = $3 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(status_to_str(status))
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// P2b — move a LIVE node to a new overlay address as part of a tenant
    /// renumber. Scoped to `(node_id, network_id)`.
    pub async fn set_overlay_ip(
        &self,
        node_id: ObjectId,
        network_id: ObjectId,
        overlay_ip: &str,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET overlay_ip = $3, \
                 updated_at = $4 \
             WHERE id = $1 AND network_id = $2 AND deleted_at IS NULL",
        )
        .bind(node_id)
        .bind(network_id)
        .bind(overlay_ip)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Rename the node's MagicDNS label. The unique partial `(tenant_id, network_id, name)`
    /// index is the final arbiter — a lost race surfaces as `DaoError::DuplicateKey`.
    pub async fn set_name(&self, node_id: ObjectId, name: &str) -> DaoResult<OverlayNode> {
        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET name = $2, \
                 updated_at = $3 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(name)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        self.find_by_id(node_id).await
    }

    /// One read binds the DNS label to its actual projected revision. Never
    /// pair a captured node name with a newer canonical Agent revision.
    pub async fn name_projection(
        &self,
        node: &OverlayNode,
    ) -> DaoResult<Option<(String, Option<i64>)>> {
        let id = node.id.ok_or(DaoError::NotFound)?;
        let (node_ref_kind, node_ref_id) = node_ref_parts(&node.node_ref);
        let row = sqlx::query(
            "SELECT name, name_sync_revision \
             FROM overlay_nodes \
             WHERE id = $1 \
               AND tenant_id = $2 \
               AND node_ref_kind = $3 \
               AND node_ref_id = $4 \
               AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(node.tenant_id)
        .bind(node_ref_kind)
        .bind(node_ref_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        match row {
            Some(r) => {
                let name: String = r.try_get("name").map_err(map_pg_err)?;
                let rev: Option<i64> = r.try_get("name_sync_revision").map_err(map_pg_err)?;
                Ok(Some((name, rev)))
            }
            None => Ok(None),
        }
    }

    /// Return a completed name projection without re-running collision naming.
    /// Missing legacy revisions (`NULL`) are deliberately not treated as revision zero.
    pub async fn name_projected_at_least(
        &self,
        node_id: ObjectId,
        revision: i64,
    ) -> DaoResult<Option<OverlayNode>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_nodes \
             WHERE id = $1 \
               AND name_sync_revision IS NOT NULL \
               AND name_sync_revision >= $2"
        );
        let row = sqlx::query(&sql)
            .bind(node_id)
            .bind(revision)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let mut node = row.as_ref().map(row_to_node).transpose()?;
        if let Some(ref mut n) = node {
            self.hydrate_retired_keys(std::slice::from_mut(n)).await?;
        }
        Ok(node)
    }

    /// Canonical agent-name revisions cannot be projected backwards by a
    /// delayed admin request. Tunnel-client names retain their original path.
    pub async fn set_name_revision(
        &self,
        node_id: ObjectId,
        name: &str,
        revision: i64,
    ) -> DaoResult<OverlayNode> {
        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET name = $2, \
                 name_sync_revision = $3, \
                 updated_at = $4 \
             WHERE id = $1 \
               AND (name_sync_revision IS NULL OR name_sync_revision < $3)",
        )
        .bind(node_id)
        .bind(name)
        .bind(revision)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        self.find_by_id(node_id).await
    }

    /// Temporary devices — mark (or unmark) an existing node.
    pub async fn set_temporary(
        &self,
        node_id: ObjectId,
        mark: Option<&TemporaryMark>,
    ) -> DaoResult<OverlayNode> {
        let mark_val = match mark {
            Some(m) => Some(PgDaoHelpers::to_jsonb(m)?),
            None => None,
        };
        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET temporary = $2, \
                 updated_at = $3 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(mark_val)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        self.find_by_id(node_id).await
    }

    /// Atomically mark an unmarked overlay node as temporary, fenced by an
    /// optional monotonic `access_projection_revision`.
    pub async fn set_temporary_if_unmarked(
        &self,
        node_id: ObjectId,
        mark: &TemporaryMark,
        projection_revision: Option<u64>,
    ) -> DaoResult<bool> {
        let mark_val = PgDaoHelpers::to_jsonb(mark)?;
        let now = now_ms_truncated();
        let rows_affected = if let Some(rev) = projection_revision {
            let rev_i64 = i64::try_from(rev).unwrap_or(i64::MAX);
            sqlx::query(
                "UPDATE overlay_nodes \
                 SET temporary = $2, \
                     access_projection_revision = $3, \
                     updated_at = $4 \
                 WHERE id = $1 \
                   AND deleted_at IS NULL \
                   AND temporary IS NULL \
                   AND (access_projection_revision IS NULL OR access_projection_revision < $3)",
            )
            .bind(node_id)
            .bind(mark_val)
            .bind(rev_i64)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .rows_affected()
        } else {
            sqlx::query(
                "UPDATE overlay_nodes \
                 SET temporary = $2, \
                     updated_at = $3 \
                 WHERE id = $1 \
                   AND deleted_at IS NULL \
                   AND temporary IS NULL",
            )
            .bind(node_id)
            .bind(mark_val)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .rows_affected()
        };
        Ok(rows_affected == 1)
    }

    /// Atomically clear `temporary` ONLY when it currently carries `invite_id`.
    pub async fn clear_temporary_if_invite(
        &self,
        node_id: ObjectId,
        invite_id: ObjectId,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET temporary = NULL, \
                 updated_at = $3 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND temporary->>'invite_id' = $2",
        )
        .bind(node_id)
        .bind(invite_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    /// Atomically clear `temporary` ONLY when it currently carries one of
    /// `invite_ids`.
    pub async fn clear_temporary_if_any_invite(
        &self,
        node_id: ObjectId,
        invite_ids: &[ObjectId],
    ) -> DaoResult<bool> {
        if invite_ids.is_empty() {
            return Ok(false);
        }
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET temporary = NULL, \
                 updated_at = $3 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND temporary->>'invite_id' = ANY($2::text[])",
        )
        .bind(node_id)
        .bind(invite_ids)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn set_approved_routes(
        &self,
        node_id: ObjectId,
        approved_routes: &[String],
        routes_zone: Option<&str>,
    ) -> DaoResult<OverlayNode> {
        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET approved_routes = $2, \
                 routes_zone = $3, \
                 updated_at = $4 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(approved_routes)
        .bind(routes_zone)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        self.find_by_id(node_id).await
    }

    /// P5 — designate (or un-designate) a node as an exit node. Sets
    /// `is_exit_node` AND adds/removes `0.0.0.0/0` in `approved_routes`
    /// inside a row-locked transaction so concurrent route edits are preserved.
    pub async fn set_exit_node(&self, node_id: ObjectId, enabled: bool) -> DaoResult<OverlayNode> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let current_routes: Vec<String> = sqlx::query_scalar(
            "SELECT approved_routes FROM overlay_nodes WHERE id = $1 FOR UPDATE",
        )
        .bind(node_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .ok_or(DaoError::NotFound)?;

        let mut approved: Vec<String> = current_routes
            .into_iter()
            .filter(|r| r != DEFAULT_ROUTE_V4)
            .collect();
        if enabled {
            approved.push(DEFAULT_ROUTE_V4.to_string());
        }

        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET is_exit_node = $2, \
                 approved_routes = $3, \
                 updated_at = $4 \
             WHERE id = $1",
        )
        .bind(node_id)
        .bind(enabled)
        .bind(&approved)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let reread_sql = format!("SELECT {SELECT_COLS} FROM overlay_nodes WHERE id = $1");
        let row = sqlx::query(&reread_sql)
            .bind(node_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let mut node = row_to_node(&row)?;
        hydrate_retired_keys_with(&mut *tx, std::slice::from_mut(&mut node)).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(node)
    }

    pub async fn touch_heartbeat(&self, node_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query("UPDATE overlay_nodes SET last_seen_at = $2 WHERE id = $1")
            .bind(node_id)
            .bind(now)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// B3 — monotonically record the `(auth_revision, netmap_epoch)` watermark
    /// acknowledged by `node_id` via `rc:overlay.netmap_ack`.
    ///
    /// Uses PostgreSQL lexicographic tuple comparison
    /// `($2, $3) > (applied_auth_revision, COALESCE(applied_netmap_epoch, 0))`
    /// — NEVER per-column `GREATEST()` — so a higher `auth_revision` paired
    /// with a reset full-netmap `epoch = 0` advances cleanly while out-of-order
    /// acks with lower `(auth_revision, netmap_epoch)` never regress.
    pub async fn record_applied_auth_revision(
        &self,
        node_id: ObjectId,
        netmap_epoch: u64,
        auth_revision: u64,
    ) -> DaoResult<bool> {
        if netmap_epoch == 0 && auth_revision == 0 {
            return Ok(false);
        }
        let now = now_ms_truncated();
        let rev_i64 = i64::try_from(auth_revision).unwrap_or(i64::MAX);
        let epoch_i64 = i64::try_from(netmap_epoch).unwrap_or(i64::MAX);
        let res = sqlx::query(
            "UPDATE overlay_nodes \
             SET applied_auth_revision = $2, \
                 applied_netmap_epoch = $3, \
                 applied_auth_at = $4, \
                 last_seen_at = $4, \
                 updated_at = $4 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND ( \
                   applied_auth_revision IS NULL \
                   OR ($2, $3) > (applied_auth_revision, COALESCE(applied_netmap_epoch, 0)) \
               )",
        )
        .bind(node_id)
        .bind(rev_i64)
        .bind(epoch_i64)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// CodexDesign-1 P0.13 — atomically merge the exact-connection access
    /// receipt (`overlay.rs:452`) and the lexicographic `(auth_revision,
    /// netmap_epoch)` watermark (`overlay.rs:461`) into ONE single SQL `UPDATE`
    /// with independent `CASE` predicates for active barriers.
    ///
    /// Either branch may fire without the other:
    /// - an active barrier receipt still commits even if `(auth_revision, epoch)`
    ///   did not strictly exceed the stored watermark (e.g. full-netmap `epoch = 0`);
    /// - a normal watermark advance still commits when no barrier is pending.
    pub async fn record_ack_and_receipt_atomic(
        &self,
        node_id: ObjectId,
        connection_id: &str,
        pod_origin: &str,
        netmap_epoch: u64,
        auth_revision: u64,
    ) -> DaoResult<AckReceiptOutcome> {
        let now = now_ms_truncated();
        let rev_i64 = i64::try_from(auth_revision).unwrap_or(i64::MAX);
        let epoch_i64 = i64::try_from(netmap_epoch).unwrap_or(i64::MAX);

        let row = sqlx::query(
            "UPDATE overlay_nodes \
             SET access_applied_connection_id = CASE \
                     WHEN access_connection_id = $4 \
                      AND access_connection_origin = $5 \
                      AND access_sent_auth_revision = $2 \
                      AND ($3 = 0 OR access_sent_epoch = $3) \
                     THEN $4 \
                     ELSE access_applied_connection_id \
                 END, \
                 access_applied_origin = CASE \
                     WHEN access_connection_id = $4 \
                      AND access_connection_origin = $5 \
                      AND access_sent_auth_revision = $2 \
                      AND ($3 = 0 OR access_sent_epoch = $3) \
                     THEN $5 \
                     ELSE access_applied_origin \
                 END, \
                 access_applied_auth_revision = CASE \
                     WHEN access_connection_id = $4 \
                      AND access_connection_origin = $5 \
                      AND access_sent_auth_revision = $2 \
                      AND ($3 = 0 OR access_sent_epoch = $3) \
                     THEN $2 \
                     ELSE access_applied_auth_revision \
                 END, \
                 access_applied_epoch = CASE \
                     WHEN access_connection_id = $4 \
                      AND access_connection_origin = $5 \
                      AND access_sent_auth_revision = $2 \
                      AND ($3 = 0 OR access_sent_epoch = $3) \
                     THEN $3 \
                     ELSE access_applied_epoch \
                 END, \
                 applied_auth_revision = CASE \
                     WHEN NOT ($2 = 0 AND $3 = 0) \
                      AND ( \
                          applied_auth_revision IS NULL \
                          OR ($2, $3) > (applied_auth_revision, COALESCE(applied_netmap_epoch, 0)) \
                      ) \
                     THEN $2 \
                     ELSE applied_auth_revision \
                 END, \
                 applied_netmap_epoch = CASE \
                     WHEN NOT ($2 = 0 AND $3 = 0) \
                      AND ( \
                          applied_auth_revision IS NULL \
                          OR ($2, $3) > (applied_auth_revision, COALESCE(applied_netmap_epoch, 0)) \
                      ) \
                     THEN $3 \
                     ELSE applied_netmap_epoch \
                 END, \
                 applied_auth_at = CASE \
                     WHEN NOT ($2 = 0 AND $3 = 0) \
                      AND ( \
                          applied_auth_revision IS NULL \
                          OR ($2, $3) > (applied_auth_revision, COALESCE(applied_netmap_epoch, 0)) \
                      ) \
                     THEN $6 \
                     ELSE applied_auth_at \
                 END, \
                 last_seen_at = CASE \
                     WHEN NOT ($2 = 0 AND $3 = 0) \
                      AND ( \
                          applied_auth_revision IS NULL \
                          OR ($2, $3) > (applied_auth_revision, COALESCE(applied_netmap_epoch, 0)) \
                      ) \
                     THEN $6 \
                     ELSE last_seen_at \
                 END, \
                 updated_at = $6 \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND ( \
                   ( \
                       access_connection_id = $4 \
                       AND access_connection_origin = $5 \
                       AND access_sent_auth_revision = $2 \
                       AND ($3 = 0 OR access_sent_epoch = $3) \
                   ) \
                   OR ( \
                       NOT ($2 = 0 AND $3 = 0) \
                       AND ( \
                           applied_auth_revision IS NULL \
                           OR ($2, $3) > (applied_auth_revision, COALESCE(applied_netmap_epoch, 0)) \
                       ) \
                   ) \
               ) \
             RETURNING \
                 COALESCE( \
                     access_connection_id = $4 \
                     AND access_connection_origin = $5 \
                     AND access_sent_auth_revision = $2 \
                     AND ($3 = 0 OR access_sent_epoch = $3), \
                     FALSE \
                 ) AS receipt_matched, \
                 COALESCE( \
                     NOT ($2 = 0 AND $3 = 0) \
                     AND applied_auth_revision = $2 \
                     AND applied_netmap_epoch = $3 \
                     AND applied_auth_at = $6, \
                     FALSE \
                 ) AS watermark_advanced",
        )
        .bind(node_id)
        .bind(rev_i64)
        .bind(epoch_i64)
        .bind(connection_id)
        .bind(pod_origin)
        .bind(now)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let Some(row) = row else {
            return Ok(AckReceiptOutcome::default());
        };
        Ok(AckReceiptOutcome {
            receipt_matched: row.try_get("receipt_matched").map_err(map_pg_err)?,
            watermark_advanced: row.try_get("watermark_advanced").map_err(map_pg_err)?,
        })
    }

    /// CodexDesign-1 P0.13 — bulk-update coalesced pure netmap ack watermarks
    /// in a single PostgreSQL `UNNEST` statement using lexicographic tuple
    /// comparison `(v.rev, v.epoch) > (n.applied_auth_revision, COALESCE(n.applied_netmap_epoch, 0))`.
    ///
    /// Duplicate `node_id` entries in `updates` are deterministically coalesced
    /// to their lexicographic maximum before hitting PostgreSQL.
    pub async fn batch_record_applied_watermarks(
        &self,
        updates: &[AppliedWatermarkUpdate],
    ) -> DaoResult<u64> {
        let coalesced = coalesce_watermarks(updates);
        if coalesced.is_empty() {
            return Ok(0);
        }

        let mut node_ids: Vec<ObjectId> = Vec::with_capacity(coalesced.len());
        let mut revs: Vec<i64> = Vec::with_capacity(coalesced.len());
        let mut epochs: Vec<i64> = Vec::with_capacity(coalesced.len());
        for (node_id, (auth_revision, netmap_epoch)) in coalesced {
            node_ids.push(node_id);
            revs.push(i64::try_from(auth_revision).unwrap_or(i64::MAX));
            epochs.push(i64::try_from(netmap_epoch).unwrap_or(i64::MAX));
        }

        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_nodes n \
             SET applied_auth_revision = v.rev, \
                 applied_netmap_epoch = v.epoch, \
                 applied_auth_at = $4, \
                 last_seen_at = $4, \
                 updated_at = $4 \
             FROM UNNEST($1::text[], $2::bigint[], $3::bigint[]) AS v(node_id, rev, epoch) \
             WHERE n.id = v.node_id \
               AND n.deleted_at IS NULL \
               AND ( \
                   n.applied_auth_revision IS NULL \
                   OR (v.rev, v.epoch) > (n.applied_auth_revision, COALESCE(n.applied_netmap_epoch, 0)) \
               )",
        )
        .bind(&node_ids)
        .bind(&revs)
        .bind(&epochs)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected())
    }
}

/// Coalesce duplicate `node_id` watermark entries by lexicographic maximum
/// `(auth_revision, netmap_epoch)`, discarding `(0, 0)` no-ops.
fn coalesce_watermarks(updates: &[AppliedWatermarkUpdate]) -> HashMap<ObjectId, (u64, u64)> {
    let mut best: HashMap<ObjectId, (u64, u64)> = HashMap::with_capacity(updates.len());
    for u in updates {
        if u.auth_revision == 0 && u.netmap_epoch == 0 {
            continue;
        }
        let candidate = (u.auth_revision, u.netmap_epoch);
        best.entry(u.node_id)
            .and_modify(|cur| {
                if candidate > *cur {
                    *cur = candidate;
                }
            })
            .or_insert(candidate);
    }
    best
}

pub fn clamp_default_key_ttl_secs(raw: u64) -> Option<u64> {
    (raw > 0).then(|| raw.max(MIN_KEY_TTL_SECS))
}

fn default_key_ttl_secs() -> Option<u64> {
    std::env::var("MESHHARBOR_OVERLAY_KEY_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .and_then(clamp_default_key_ttl_secs)
}

fn compute_expiry(issued_at: DateTime<Utc>, ttl_secs: u64) -> DateTime<Utc> {
    let delta_ms = i64::try_from(ttl_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000);
    from_millis(issued_at.timestamp_millis().saturating_add(delta_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesce_watermarks_uses_lexicographic_tuple_order_not_per_column_max() {
        let a = ObjectId::new();
        let b = ObjectId::new();
        let updates = vec![
            AppliedWatermarkUpdate {
                node_id: a,
                netmap_epoch: 100,
                auth_revision: 5,
            },
            // Higher auth_revision with reset full-netmap epoch=0 MUST win over (5, 100)
            // and MUST NOT retain epoch=100.
            AppliedWatermarkUpdate {
                node_id: a,
                netmap_epoch: 0,
                auth_revision: 6,
            },
            // Out-of-order older auth_revision with larger epoch MUST lose.
            AppliedWatermarkUpdate {
                node_id: a,
                netmap_epoch: 250,
                auth_revision: 5,
            },
            // (0, 0) no-op MUST be discarded.
            AppliedWatermarkUpdate {
                node_id: b,
                netmap_epoch: 0,
                auth_revision: 0,
            },
        ];

        let coalesced = coalesce_watermarks(&updates);
        assert_eq!(coalesced.get(&a), Some(&(6, 0)));
        assert!(!coalesced.contains_key(&b));
    }

    #[test]
    fn default_key_ttl_clamps_to_min_floor() {
        assert_eq!(clamp_default_key_ttl_secs(0), None);
        assert_eq!(clamp_default_key_ttl_secs(1), Some(MIN_KEY_TTL_SECS));
        assert_eq!(clamp_default_key_ttl_secs(59), Some(MIN_KEY_TTL_SECS));
        assert_eq!(clamp_default_key_ttl_secs(60), Some(60));
        assert_eq!(clamp_default_key_ttl_secs(3600), Some(3600));
    }
}
