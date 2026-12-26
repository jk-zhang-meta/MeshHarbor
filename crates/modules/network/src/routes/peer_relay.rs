// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-19 peer relays — the ADMIN surface (`docs/fr/FR-19-peer-relays.md`):
//! the org switch (gate 1), per-device approval (gate 3) and the audit reader.
//! The mint itself — gate 2 and the session push — lives in `ws::overlay`
//! (P3c) and writes into the same `peer_relay_audit`.
//!
//! ## Permissions — and why there is no `RELAY_DEVICE` bit
//!
//! The spec assumed a dedicated bit. There is none to take: the UI mirror
//! checks masks with JavaScript's signed 32-bit bitwise ops, and bit 30 is the
//! ceiling by design (`role.rs`, #888). Approval therefore rides
//! `MANAGE_AGENTS` **and** `EXEC_DEVICE`, which is coherent rather than a
//! stand-in: an `EXEC_DEVICE` holder can already run
//! `mh config set relay_server_enabled true` on any exec-enabled device
//! as root, so the coupling grants nothing new. What it cannot express —
//! relay approvers who may NOT run root commands — waits on the BigInt
//! migration. The audit reads behind `VIEW_EXEC_AUDIT` for the same reason.
//!
//! The org switch is `MANAGE_TENANT`, like `exec-settings`: it decides whether
//! the org's devices carry each other's traffic at all — an org-owner
//! decision, not a fleet-admin one. Reading the settings is `MANAGE_AGENTS`,
//! like every other device-fleet view.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use meshharbor_id::{DateTimeExt, ObjectId, now_ms_truncated};
use meshharbor_db::models::role::permissions;
use meshharbor_remote_control::models::{
    Agent, AgentStatus, DeviceZoneResolution, MAX_PEER_RELAY_BACKBONE_EDGES, NetworkZone,
    PeerRelayAuditAction, PeerRelayAuditEvent, PeerRelayDenyReason, PeerRelayMode, PeerRelayPolicy,
    RpcCap,
};
use meshharbor_services::dao::base::PaginationParams;
use serde::{Deserialize, Serialize};
use tracing::warn;

use meshharbor_core::guards::require_permission;
use meshharbor_core::{ApiError, extractors::auth::AuthUser};

use crate::NetworkState;

/// The whole approval policy as one pure function, so it can be tested without
/// a database and every refusal has exactly one place to come from — the shape
/// of `remote_config::decide`.
///
/// Every router-policy mutation (`serve`, `static_endpoints`, and
/// `approved_backbone_edges` additions/edits/removals) requires `ADMINISTRATOR`.
pub fn decide_approval(
    caller_permissions: u64,
    _current: &PeerRelayPolicy,
    _requested: &PeerRelayPolicy,
) -> Result<(), PeerRelayDenyReason> {
    if !permissions::has(caller_permissions, permissions::MANAGE_AGENTS) {
        return Err(PeerRelayDenyReason::NotDeviceAdmin);
    }
    if !permissions::has(caller_permissions, permissions::ADMINISTRATOR) {
        return Err(PeerRelayDenyReason::CannotGrantRelay);
    }
    Ok(())
}

fn tenant_of(tenant_id: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".to_string()))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerRelayModeBody {
    pub mode: PeerRelayMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressBucketQualityView {
    pub bucket: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    pub ewma_loss_permille: u16,
    pub confidence_permille: u16,
    pub distinct_reporters: u32,
    pub escape_count: u64,
    pub penalty_ms: u32,
    pub age_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayIngressQualityView {
    pub max_penalty_ms: u32,
    pub worst_loss_permille: u16,
    pub total_escapes: u64,
    pub penalized_buckets: usize,
    pub buckets: Vec<IngressBucketQualityView>,
}

impl From<crate::org_relay::ingress_quality::IngressBucketQualitySnapshot>
    for IngressBucketQualityView
{
    fn from(s: crate::org_relay::ingress_quality::IngressBucketQualitySnapshot) -> Self {
        Self {
            bucket: s.bucket,
            country_code: s.country_code,
            ewma_loss_permille: s.ewma_loss_permille,
            confidence_permille: s.confidence_permille,
            distinct_reporters: s.distinct_reporters,
            escape_count: s.escape_count,
            penalty_ms: s.penalty_ms,
            age_secs: s.age_secs,
        }
    }
}

impl From<crate::org_relay::ingress_quality::RelayIngressQualitySnapshot>
    for RelayIngressQualityView
{
    fn from(s: crate::org_relay::ingress_quality::RelayIngressQualitySnapshot) -> Self {
        Self {
            max_penalty_ms: s.max_penalty_ms,
            worst_loss_permille: s.worst_loss_permille,
            total_escapes: s.total_escapes,
            penalized_buckets: s.penalized_buckets,
            buckets: s.buckets.into_iter().map(Into::into).collect(),
        }
    }
}

/// One approved relay device, as the settings view lists it.
#[derive(Debug, Serialize)]
pub struct RelayDeviceView {
    pub id: String,
    pub name: String,
    pub status: AgentStatus,
    /// Gate 4 as the device last advertised it: `true` only when its hello
    /// carried the `relay-server` capability, i.e. the device itself opted in
    /// with `relay_server_enabled`. An approved device that is not serving is
    /// the most common "why is nothing relayed?" answer, so it is on screen.
    pub serving: bool,
    pub static_endpoints: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub approved_backbone_edges: Vec<meshharbor_remote_control::models::PeerRelayBackboneEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_same_zone_relay_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_zone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_zone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_zone_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_source: Option<meshharbor_remote_control::models::ZoneSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_quality: Option<RelayIngressQualityView>,
}

impl RelayDeviceView {
    fn from_agent(state: &NetworkState, zones: &[NetworkZone], a: Agent) -> Self {
        let country_code = meshharbor_mod_fleet::socket::agent_effective_country(&state.fleet, &a);
        let (zone_res, zone_source) = meshharbor_mod_fleet::socket::resolve_agent_zone_with_source(
            &state.fleet,
            zones,
            &a,
            None,
        );
        let pinned_zone_id = a.pinned_zone_id.filter(|s| !s.trim().is_empty());
        let (effective_zone_id, effective_zone_name) = match zone_res {
            DeviceZoneResolution::Resolved(z) => (Some(z.id.clone()), Some(z.name.clone())),
            _ => (None, None),
        };
        let ingress_quality =
            a.id.and_then(|aid| state.org_relay.ingress_quality_for_agent(aid))
                .map(RelayIngressQualityView::from);
        Self {
            id: a.id.map(|i| i.to_hex()).unwrap_or_default(),
            name: a.name,
            status: a.status,
            serving: a.capabilities.has_rpc(RpcCap::RelayServer),
            static_endpoints: a.peer_relay_policy.static_endpoints,
            approved_backbone_edges: a.peer_relay_policy.approved_backbone_edges,
            allowed_same_zone_relay_ids: a.peer_relay_policy.allowed_same_zone_relay_ids,
            country_code,
            pinned_zone_id,
            effective_zone_id,
            effective_zone_name,
            zone_source,
            ingress_quality,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PeerRelaySettings {
    pub mode: PeerRelayMode,
    /// Devices approved under gate 3, whether or not they are serving.
    pub relays: Vec<RelayDeviceView>,
}

/// `GET /api/tenant/{tenant_id}/peer-relay`
pub async fn get_settings(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<PeerRelaySettings>, ApiError> {
    let tid = tenant_of(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let net = state.overlay_networks.get_or_create(tid).await?;
    let mode = net.peer_relay_mode;
    let approved = state.fleet.agents.list_relay_approved(tid).await?;
    let has_quality = !state.org_relay.ingress_quality.is_empty();
    let mut relays = Vec::with_capacity(approved.len());
    for a in approved {
        if has_quality
            && let Some(aid) = a.id
            && !state.org_relay.has_relay_agent_node(aid)
            && let Ok(Some(node)) = state
                .overlay_nodes
                .find_live_by_tenant_and_machine(tid, &a.machine_id)
                .await
            && let Some(node_id) = node.id
        {
            state.org_relay.note_relay_agent_node(aid, node_id);
        }
        relays.push(RelayDeviceView::from_agent(&state, &net.zones, a));
    }
    Ok(Json(PeerRelaySettings { mode, relays }))
}

/// `PUT /api/tenant/{tenant_id}/peer-relay` — gate 1.
pub async fn set_mode(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<PeerRelayModeBody>,
) -> Result<Json<PeerRelayModeBody>, ApiError> {
    let tid = tenant_of(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::ADMINISTRATOR,
        "ADMINISTRATOR",
    )
    .await?;
    state
        .overlay_networks
        .set_peer_relay_mode(tid, body.mode)
        .await?;
    state.org_relay.invalidate_mode(tid);
    if body.mode == PeerRelayMode::Off {
        // §7 trigger 1 — off means off NOW, not at the next expiry.
        let n = crate::org_relay::revoke_tenant(&state, tid, "mode_off").await;
        if n > 0 {
            warn!(tenant = %tenant_id, revoked = n, "peer-relay: live sessions revoked by the org switch");
        }
    } else if body.mode != PeerRelayMode::Auto {
        // MeshHarbor: leaving `auto` withdraws the implicit grant itself;
        // what an overlay policy grants stays.
        let n = crate::org_relay::revoke_where(&state, "mode_not_auto", |s| {
            s.tenant_id == tid && s.implicit
        })
        .await;
        if n > 0 {
            warn!(tenant = %tenant_id, revoked = n, "peer-relay: implicit sessions revoked by leaving auto");
        }
    }
    warn!(
        tenant = %tenant_id, admin = %auth.user_id, mode = ?body.mode,
        "peer-relay: org switch changed"
    );
    crate::overlay::publish_and_refan_tenant_authority(&state, tid, false, "peer_relay_mode").await;
    Ok(Json(PeerRelayModeBody { mode: body.mode }))
}

fn deserialize_optional_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// Update body for `PUT /api/tenant/{tenant_id}/agent/{agent_id}/peer-relay-policy`.
///
/// Uses explicit presence semantics on `allowed_same_zone_relay_ids` so older
/// clients submitting only the legacy 3 fields never wipe an existing allowlist:
/// - field omitted -> preserve existing DB value
/// - `null` -> clear to `None` (unrestricted)
/// - `[]` -> deny ALL same-zone relay peering
/// - `[ids]` -> allow same-zone relay peering only with listed relay ObjectIds
#[derive(Debug, Deserialize)]
pub struct PeerRelayPolicyUpdateBody {
    #[serde(default)]
    pub serve: bool,
    #[serde(default)]
    pub static_endpoints: Vec<String>,
    #[serde(default)]
    pub approved_backbone_edges: Vec<meshharbor_remote_control::models::PeerRelayBackboneEdge>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub allowed_same_zone_relay_ids: Option<Option<Vec<String>>>,
}

/// Merge and validate `allowed_same_zone_relay_ids` against the existing DB policy.
pub fn resolve_allowed_same_zone_relay_ids(
    agent_id: ObjectId,
    existing: &Option<Vec<String>>,
    incoming: Option<Option<Vec<String>>>,
) -> Result<Option<Vec<String>>, ApiError> {
    let Some(maybe_ids) = incoming else {
        return Ok(existing.clone());
    };
    let Some(raw_ids) = maybe_ids else {
        return Ok(None);
    };
    if raw_ids.len() > MAX_PEER_RELAY_BACKBONE_EDGES {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_PEER_RELAY_BACKBONE_EDGES} allowed same-zone relay IDs"
        )));
    }
    let mut seen = std::collections::HashSet::with_capacity(raw_ids.len());
    let mut normalized = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let parsed = ObjectId::parse_str(raw.trim()).map_err(|_| {
            ApiError::BadRequest("invalid allowed same-zone relay agent id".to_string())
        })?;
        if parsed == agent_id {
            return Err(ApiError::BadRequest(
                "allowed same-zone relay list cannot include self".to_string(),
            ));
        }
        if !seen.insert(parsed) {
            return Err(ApiError::BadRequest(
                "duplicate allowed same-zone relay agent id".to_string(),
            ));
        }
        normalized.push(parsed.to_hex());
    }
    Ok(Some(normalized))
}

/// `PUT /api/tenant/{tenant_id}/agent/{agent_id}/peer-relay-policy` — gate 3.
///
/// Audited on BOTH arms from one call site, so a new refusal cannot forget to
/// audit itself; a refused caller gets a 403 that names the gate.
pub async fn set_policy(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<PeerRelayPolicyUpdateBody>,
) -> Result<Json<PeerRelayPolicy>, ApiError> {
    let tid = tenant_of(&tenant_id)?;
    let aid = ObjectId::parse_str(&agent_id)
        .map_err(|_| ApiError::BadRequest("Invalid agent_id".to_string()))?;

    // Membership first (platform admins hold effective ADMINISTRATOR on any
    // active tenant), so a non-member never reaches the policy below.
    let perms = if meshharbor_core::guards::is_platform_admin(&state.core, auth.user_id) {
        meshharbor_core::guards::require_member_or_platform_admin(&state.core, tid, auth.user_id)
            .await?;
        permissions::ADMINISTRATOR
    } else {
        state
            .tenants
            .get_member_permissions(tid, auth.user_id)
            .await?
    };

    let (agent, is_superadmin) = meshharbor_core::guards::load_live_agent_for_caller_opts(
        &state.core,
        &state.fleet.agents,
        tid,
        aid,
        auth.user_id,
        true,
    )
    .await?;
    let target_tid = agent.tenant_id;
    let preserve_same_zone_allowlist = body.allowed_same_zone_relay_ids.is_none();
    let allowed_same_zone_relay_ids = resolve_allowed_same_zone_relay_ids(
        aid,
        &agent.peer_relay_policy.allowed_same_zone_relay_ids,
        body.allowed_same_zone_relay_ids,
    )?;
    let requested = PeerRelayPolicy {
        serve: body.serve,
        static_endpoints: body.static_endpoints,
        approved_backbone_edges: body.approved_backbone_edges,
        allowed_same_zone_relay_ids,
    };
    if requested.serve
        && meshharbor_core::containment::is_agent_contained(&state.core, aid, now_ms_truncated())
            .await?
    {
        if !is_superadmin {
            return Err(ApiError::Conflict(
                "Externally contained (receive-only) devices cannot serve as org or backbone relays; \
                 restore device trust after all external shares and invitations end"
                    .into(),
            ));
        }
        warn!(
            operator = %auth.user_id,
            agent = %aid,
            tenant = %target_tid,
            is_guest = agent.is_guest,
            "platform superadmin: enabling peer-relay serve on contained/guest device"
        );
    }
    // Static endpoints are server-pushed probe targets that every device in
    // the tenant will dial as SYSTEM/root: public `ip:port` literals only
    // (spec §5, SSRF). Checked before the decision so a refused body never
    // leaves a granted-looking audit row behind.
    if let Some(bad) = requested
        .static_endpoints
        .iter()
        .find(|e| !crate::org_relay::valid_static_endpoint(e))
    {
        return Err(ApiError::BadRequest(format!(
            "static endpoint {bad} is not a public ip:port"
        )));
    }

    // A backbone edge is never a general private-network probe target. It
    // names a live approved relay in THIS tenant and one exact unicast socket.
    if requested.approved_backbone_edges.len() > MAX_PEER_RELAY_BACKBONE_EDGES
        || (!requested.serve && !requested.approved_backbone_edges.is_empty())
    {
        return Err(ApiError::BadRequest(format!(
            "backbone edges require an approved source relay and at most {MAX_PEER_RELAY_BACKBONE_EDGES} edges"
        )));
    }
    let overlay_cidr = if requested.approved_backbone_edges.is_empty() {
        None
    } else {
        Some(state.overlay_networks.get_or_create(target_tid).await?.cidr)
    };
    let mut seen = std::collections::HashSet::new();
    for edge in &requested.approved_backbone_edges {
        let target = ObjectId::parse_str(&edge.relay_agent_id)
            .map_err(|_| ApiError::BadRequest("invalid backbone relay agent id".into()))?;
        if target == aid
            || !seen.insert(target)
            || !valid_backbone_endpoint(&edge.endpoint)
            || !overlay_cidr
                .as_ref()
                .is_some_and(|cidr| backbone_endpoint_outside_overlay(&edge.endpoint, cidr))
        {
            return Err(ApiError::BadRequest(
                "backbone edges must be distinct other relays with a unicast ip:port".into(),
            ));
        }
        let target = state
            .fleet
            .agents
            .find_live_in_tenant(target_tid, target)
            .await?;
        if !target.peer_relay_policy.serve {
            return Err(ApiError::BadRequest(
                "backbone target is not relay-approved".into(),
            ));
        }
    }
    let verdict = decide_approval(perms, &agent.peer_relay_policy, &requested);
    let event = PeerRelayAuditEvent {
        id: None,
        tenant_id: target_tid,
        action: PeerRelayAuditAction::Approve,
        agent_id: Some(aid),
        user_id: Some(auth.user_id),
        requester_node_id: None,
        peer_node_id: None,
        relay_node_id: None,
        serve: Some(requested.serve),
        vni: None,
        warn_only: false,
        at: now_ms_truncated(),
        denied: verdict.err(),
        reason: None,
    };
    if let Err(e) = state.peer_relay_audit.record(event).await {
        // Best-effort, like the other decision logs: an audit insert must
        // never be what stops a legitimate change.
        warn!(%e, "peer-relay audit write failed");
    }
    if let Err(reason) = verdict {
        return Err(ApiError::Forbidden(reason.message().to_string()));
    }

    let Some((_revision, persisted)) = state
        .fleet
        .agents
        .update_peer_relay_policy_atomic(target_tid, aid, &requested, preserve_same_zone_allowlist)
        .await?
    else {
        return Err(ApiError::NotFound("Agent not found".to_string()));
    };
    let serve_changed = agent.peer_relay_policy.serve != persisted.serve;
    let allowlist_changed = agent.peer_relay_policy.allowed_same_zone_relay_ids
        != persisted.allowed_same_zone_relay_ids;
    let updated_net = state.overlay_networks.bump_zone_revision(target_tid).await?;
    crate::network_zones::invalidate_tenant_cache(&state, target_tid);
    crate::org_relay::invalidate_relay_approved_cache(target_tid);
    let zones_configured = !updated_net.zones.is_empty();
    state.org_relay.note_probe_policy_change(aid);
    // Remove all affected live multi-hop sessions/trials synchronously before audit IO;
    // adding an unrelated edge leaves existing paths and direct peers alone.
    let mut revoked = crate::org_relay::revoke_removed_backbone_edges_sync_with_zones(
        &state,
        target_tid,
        aid,
        &persisted.approved_backbone_edges,
        zones_configured,
    );
    if !persisted.serve {
        // §7 trigger 3 — clearing the approval tears down what it carried.
        let n =
            crate::org_relay::revoke_relay_agent(&state, target_tid, aid, "policy_revoked").await;
        if n > 0 {
            warn!(tenant = %target_tid, agent = %agent_id, revoked = n,
                "peer-relay: live sessions revoked with the approval");
        }
    }
    let snapshot =
        crate::network_zones::TenantZoneSnapshot::load_consistent(&state, target_tid).await;
    if (allowlist_changed || serve_changed)
        && let Ok(relays) = crate::org_relay::list_relay_approved_cached(&state, target_tid).await
    {
        revoked.extend(crate::org_relay::revoke_disallowed_same_zone_relays_sync(
            &state,
            target_tid,
            &snapshot,
            &relays,
        ));
    }
    if zones_configured {
        snapshot.sync_hub_policies_for_tenant(&state, tid).await;
    }
    snapshot
        .sync_relay_backbone_endpoints_at_current_revision(&state, tid, Some(aid))
        .await;
    if zones_configured || allowlist_changed || serve_changed {
        crate::org_relay::recheck_tenant_zones(&state, tid, "peer_relay_policy").await;
    }
    if zones_configured {
        // FR-134 — gateway approval/revocation or static endpoint changes affect management
        // entry keys and zone management paths live.
        meshharbor_mod_fleet::management_path::sync_tenant_management_paths(&state.fleet, tid)
            .await;
    }
    for event in revoked {
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            state.peer_relay_audit.record(event),
        )
        .await;
    }
    warn!(
        tenant = %tenant_id, agent = %agent_id, admin = %auth.user_id,
        serve = persisted.serve, "peer-relay: device approval changed"
    );
    // `peer_relay_policy` does not re-fan `OverlayNetmapDelta` (it only
    // invalidates mode/eligibility caches and reconciles org-relay ACL), so we
    // leave `auth_revision` unchanged (`bump_revision = false`) while carrying
    // `Some(aid)` so other control-plane pods record `note_probe_policy_change`
    // specifically for this agent.
    crate::overlay::publish_and_refan_tenant_authority_for_agent(
        &state,
        tid,
        false,
        "peer_relay_policy",
        Some(aid),
    )
    .await;
    if serve_changed {
        crate::public_ingress::invalidate_default_edge_cache(&state);
        crate::public_ingress::broadcast_public_ingress_map_for_edge(&state, aid).await;
    }
    Ok(Json(persisted))
}

/// Fail closed for malformed tenant ranges and overlay destinations. Kept
/// separate from local NIC pinning: both center and native gates must pass.
pub fn backbone_endpoint_outside_overlay(endpoint: &str, tenant_cidr: &str) -> bool {
    let Ok(endpoint) = endpoint.parse::<std::net::SocketAddr>() else {
        return false;
    };
    let Ok(network) = tenant_cidr.parse::<ipnet::IpNet>() else {
        return false;
    };
    valid_backbone_endpoint(&endpoint.to_string()) && !network.contains(&endpoint.ip())
}

/// Dedicated server-to-server endpoint validator. Keep the existing public
/// client endpoint validator unchanged; this does not authorize a bridge.
pub fn valid_backbone_endpoint(s: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    let Ok(endpoint) = s.parse::<SocketAddr>() else {
        return false;
    };
    if endpoint.port() == 0 {
        return false;
    }
    match endpoint.ip() {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 240
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default = "default_audit_page")]
    pub page: u64,
    #[serde(default = "default_audit_per_page")]
    pub per_page: u64,
    #[serde(default)]
    pub before: Option<String>,
}

fn default_audit_page() -> u64 {
    1
}

fn default_audit_per_page() -> u64 {
    25
}

/// The DTO the audit route returns. Deliberately NOT [`PeerRelayAuditEvent`]
/// straight off the wire: projecting IDs and timestamps to plain strings avoids
/// extended-JSON object representations on the client.
#[derive(Debug, Serialize)]
pub struct PeerRelayAuditRow {
    pub id: String,
    pub tenant_id: String,
    pub action: PeerRelayAuditAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requester_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vni: Option<u32>,
    pub warn_only: bool,
    pub at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied: Option<PeerRelayDenyReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<PeerRelayAuditEvent> for PeerRelayAuditRow {
    fn from(e: PeerRelayAuditEvent) -> Self {
        let hex = |o: Option<ObjectId>| o.map(|i| i.to_hex());
        Self {
            id: e.id.map(|i| i.to_hex()).unwrap_or_default(),
            tenant_id: e.tenant_id.to_hex(),
            action: e.action,
            agent_id: hex(e.agent_id),
            user_id: hex(e.user_id),
            requester_node_id: hex(e.requester_node_id),
            peer_node_id: hex(e.peer_node_id),
            relay_node_id: hex(e.relay_node_id),
            serve: e.serve,
            vni: e.vni,
            warn_only: e.warn_only,
            at: e.at.to_rfc3339_utc(),
            denied: e.denied,
            reason: e.reason,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PeerRelayAuditResponse {
    pub items: Vec<PeerRelayAuditRow>,
    pub total: u64,
    pub page: u64,
    pub per_page: u64,
}

/// `GET /api/tenant/{tenant_id}/peer-relay-audit`
pub async fn audit(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<PeerRelayAuditResponse>, ApiError> {
    let tid = tenant_of(&tenant_id)?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::VIEW_EXEC_AUDIT,
        "VIEW_EXEC_AUDIT",
    )
    .await?;
    let pg = PaginationParams {
        page: q.page,
        per_page: q.per_page,
        before: q.before.clone(),
    };
    // Flush any buffered best-effort denial rows before reading so admins and
    // tests observe fresh denials immediately.
    let _ = crate::org_relay::flush_pending_denial_audits(&state).await;
    let page = match &q.agent_id {
        Some(a) => {
            let aid = ObjectId::parse_str(a)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
            state.peer_relay_audit.list_for_agent(tid, aid, &pg).await?
        }
        None => state.peer_relay_audit.list_for_tenant(tid, &pg).await?,
    };
    Ok(Json(PeerRelayAuditResponse {
        items: page.items.into_iter().map(Into::into).collect(),
        total: page.total,
        page: page.page,
        per_page: page.per_page,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use permissions::*;

    fn p(serve: bool) -> PeerRelayPolicy {
        PeerRelayPolicy {
            serve,
            static_endpoints: Vec::new(),
            approved_backbone_edges: Vec::new(),
            allowed_same_zone_relay_ids: None,
        }
    }

    #[test]
    fn policy_update_preserves_clears_denies_and_validates_same_zone_allowlist() {
        let self_id = ObjectId::new();
        let tencent_sh = ObjectId::new();
        let existing = Some(vec![tencent_sh.to_hex()]);

        // 1. Legacy payload omitting `allowed_same_zone_relay_ids` preserves existing DB value.
        let legacy: PeerRelayPolicyUpdateBody =
            serde_json::from_str(r#"{"serve":true,"static_endpoints":[],"approved_backbone_edges":[]}"#)
                .unwrap();
        assert!(legacy.allowed_same_zone_relay_ids.is_none());
        assert_eq!(
            resolve_allowed_same_zone_relay_ids(self_id, &existing, legacy.allowed_same_zone_relay_ids)
                .unwrap(),
            existing
        );

        // 2. Explicit `null` clears back to `None` (unrestricted).
        let cleared: PeerRelayPolicyUpdateBody =
            serde_json::from_str(r#"{"serve":true,"allowed_same_zone_relay_ids":null}"#).unwrap();
        assert_eq!(cleared.allowed_same_zone_relay_ids, Some(None));
        assert_eq!(
            resolve_allowed_same_zone_relay_ids(
                self_id,
                &existing,
                cleared.allowed_same_zone_relay_ids
            )
            .unwrap(),
            None
        );

        // 3. Explicit `[]` denies ALL same-zone peering (`Some(vec![])`).
        let deny_all: PeerRelayPolicyUpdateBody =
            serde_json::from_str(r#"{"serve":true,"allowed_same_zone_relay_ids":[]}"#).unwrap();
        assert_eq!(
            resolve_allowed_same_zone_relay_ids(
                self_id,
                &None,
                deny_all.allowed_same_zone_relay_ids
            )
            .unwrap(),
            Some(vec![])
        );

        // 4. Valid list trims and normalizes ObjectId hex.
        let upper_padded = format!("  {}  ", tencent_sh.to_hex().to_ascii_uppercase());
        let set_one: PeerRelayPolicyUpdateBody = serde_json::from_value(serde_json::json!({
            "serve": true,
            "allowed_same_zone_relay_ids": [upper_padded],
        }))
        .unwrap();
        assert_eq!(
            resolve_allowed_same_zone_relay_ids(self_id, &None, set_one.allowed_same_zone_relay_ids)
                .unwrap(),
            Some(vec![tencent_sh.to_hex()])
        );

        // 5. Reject self-ID, invalid hex, duplicates, and oversized list.
        assert!(
            resolve_allowed_same_zone_relay_ids(self_id, &None, Some(Some(vec![self_id.to_hex()])))
                .is_err()
        );
        assert!(
            resolve_allowed_same_zone_relay_ids(self_id, &None, Some(Some(vec!["not-oid".into()])))
                .is_err()
        );
        assert!(
            resolve_allowed_same_zone_relay_ids(
                self_id,
                &None,
                Some(Some(vec![tencent_sh.to_hex(), tencent_sh.to_hex()]))
            )
            .is_err()
        );
        let too_many: Vec<String> = (0..=MAX_PEER_RELAY_BACKBONE_EDGES)
            .map(|_| ObjectId::new().to_hex())
            .collect();
        assert!(resolve_allowed_same_zone_relay_ids(self_id, &None, Some(Some(too_many))).is_err());
    }

    #[test]
    fn non_administrator_cannot_approve_even_with_exec_device() {
        assert_eq!(
            decide_approval(DEFAULT_ADMIN, &p(false), &p(true)),
            Err(PeerRelayDenyReason::CannotGrantRelay)
        );
        assert_eq!(
            decide_approval(DEFAULT_ADMIN | EXEC_DEVICE, &p(false), &p(true)),
            Err(PeerRelayDenyReason::CannotGrantRelay)
        );
    }

    #[test]
    fn administrator_can_approve() {
        assert_eq!(decide_approval(ADMINISTRATOR, &p(false), &p(true)), Ok(()));
    }

    #[test]
    fn clearing_or_restating_an_approval_also_requires_administrator() {
        assert_eq!(
            decide_approval(DEFAULT_ADMIN, &p(true), &p(false)),
            Err(PeerRelayDenyReason::CannotGrantRelay)
        );
        assert_eq!(
            decide_approval(DEFAULT_ADMIN | EXEC_DEVICE, &p(true), &p(true)),
            Err(PeerRelayDenyReason::CannotGrantRelay)
        );
        assert_eq!(decide_approval(ADMINISTRATOR, &p(true), &p(false)), Ok(()));
        assert_eq!(decide_approval(ADMINISTRATOR, &p(true), &p(true)), Ok(()));
    }

    #[test]
    fn a_member_is_not_a_device_admin_even_to_clear() {
        assert_eq!(
            decide_approval(DEFAULT_MEMBER, &p(true), &p(false)),
            Err(PeerRelayDenyReason::NotDeviceAdmin)
        );
    }

    /// EXEC_DEVICE without MANAGE_AGENTS is "may run commands", not "may
    /// manage the fleet" — the first gate still applies.
    #[test]
    fn exec_device_alone_is_not_a_device_admin() {
        assert_eq!(
            decide_approval(EXEC_DEVICE, &p(false), &p(true)),
            Err(PeerRelayDenyReason::NotDeviceAdmin)
        );
    }

    #[test]
    fn administrator_bypasses_as_everywhere_else() {
        assert_eq!(decide_approval(ADMINISTRATOR, &p(false), &p(true)), Ok(()));
    }
    #[test]
    fn new_backbone_edge_needs_administrator_but_removal_does_not() {
        let mut old = p(true);
        let mut requested = old.clone();
        requested.approved_backbone_edges.push(
            meshharbor_remote_control::models::PeerRelayBackboneEdge {
                relay_agent_id: ObjectId::new().to_hex(),
                endpoint: "10.20.30.40:3478".into(),
                cross_border: false,
            },
        );
        assert_eq!(
            decide_approval(DEFAULT_ADMIN, &old, &requested),
            Err(PeerRelayDenyReason::CannotGrantRelay)
        );
        assert_eq!(
            decide_approval(DEFAULT_ADMIN | EXEC_DEVICE, &old, &requested),
            Err(PeerRelayDenyReason::CannotGrantRelay)
        );
        assert_eq!(decide_approval(ADMINISTRATOR, &old, &requested), Ok(()));
        old = requested;
        assert_eq!(
            decide_approval(DEFAULT_ADMIN, &old, &p(true)),
            Err(PeerRelayDenyReason::CannotGrantRelay)
        );
        assert_eq!(decide_approval(ADMINISTRATOR, &old, &p(true)), Ok(()));
    }

    #[test]
    fn only_an_administrator_opens_a_cross_border_line() {
        let mut old = p(true);
        old.approved_backbone_edges.push(
            meshharbor_remote_control::models::PeerRelayBackboneEdge {
                relay_agent_id: ObjectId::new().to_hex(),
                endpoint: "172.31.8.41:3478".into(),
                cross_border: false,
            },
        );
        let mut line = old.clone();
        line.approved_backbone_edges[0].cross_border = true;
        assert_eq!(
            decide_approval(DEFAULT_ADMIN | EXEC_DEVICE, &old, &line),
            Err(PeerRelayDenyReason::CannotGrantRelay),
            "flagging an existing edge is opening a line"
        );
        assert_eq!(decide_approval(ADMINISTRATOR, &old, &line), Ok(()));
        assert_eq!(
            decide_approval(DEFAULT_ADMIN, &line, &p(true)),
            Err(PeerRelayDenyReason::CannotGrantRelay),
            "removing a line also requires ADMINISTRATOR"
        );
        assert_eq!(decide_approval(ADMINISTRATOR, &line, &p(true)), Ok(()));
    }
    #[test]
    fn backbone_endpoint_is_exact_unicast_but_not_the_client_public_policy() {
        assert!(valid_backbone_endpoint("10.20.30.40:3478"));
        assert!(valid_backbone_endpoint("[fd00::2]:3478"));
        for s in [
            "localhost:3478",
            "127.0.0.1:3478",
            "169.254.169.254:80",
            "0.0.0.0:3478",
            "224.0.0.1:3478",
            "255.255.255.255:3478",
            "[::1]:3478",
            "[fe80::1]:3478",
            "10.0.0.2:0",
        ] {
            assert!(!valid_backbone_endpoint(s), "{s}");
        }
        assert!(!crate::org_relay::valid_static_endpoint("10.20.30.40:3478"));
    }
    #[test]
    fn backbone_endpoint_must_not_be_in_current_tenant_overlay() {
        assert!(backbone_endpoint_outside_overlay(
            "10.20.0.2:3478",
            "100.64.0.0/10"
        ));
        assert!(!backbone_endpoint_outside_overlay(
            "10.20.0.2:3478",
            "10.0.0.0/8"
        ));
        assert!(!backbone_endpoint_outside_overlay(
            "[fd00::2]:3478",
            "fd00::/64"
        ));
        assert!(!backbone_endpoint_outside_overlay(
            "10.20.0.2:3478",
            "invalid"
        ));
    }

    #[test]
    fn relay_ingress_quality_view_matches_frozen_json_contract() {
        let view = RelayIngressQualityView {
            max_penalty_ms: 240,
            worst_loss_permille: 250,
            total_escapes: 3,
            penalized_buckets: 1,
            buckets: vec![
                IngressBucketQualityView {
                    bucket: "XA:45.33.12.0/24".into(),
                    country_code: Some("XA".into()),
                    ewma_loss_permille: 250,
                    confidence_permille: 750,
                    distinct_reporters: 3,
                    escape_count: 3,
                    penalty_ms: 240,
                    age_secs: 15,
                },
                IngressBucketQualityView {
                    bucket: "93.184.216.0/24".into(),
                    country_code: None,
                    ewma_loss_permille: 0,
                    confidence_permille: 350,
                    distinct_reporters: 1,
                    escape_count: 0,
                    penalty_ms: 0,
                    age_secs: 42,
                },
            ],
        };
        let encoded = serde_json::to_value(&view).expect("serialize");
        assert_eq!(encoded["max_penalty_ms"], 240);
        assert_eq!(encoded["worst_loss_permille"], 250);
        assert_eq!(encoded["total_escapes"], 3);
        assert_eq!(encoded["penalized_buckets"], 1);
        assert_eq!(encoded["buckets"][0]["bucket"], "XA:45.33.12.0/24");
        assert_eq!(encoded["buckets"][0]["country_code"], "XA");
        assert_eq!(encoded["buckets"][0]["ewma_loss_permille"], 250);
        assert_eq!(encoded["buckets"][0]["confidence_permille"], 750);
        assert_eq!(encoded["buckets"][0]["distinct_reporters"], 3);
        assert_eq!(encoded["buckets"][0]["escape_count"], 3);
        assert_eq!(encoded["buckets"][0]["penalty_ms"], 240);
        assert_eq!(encoded["buckets"][0]["age_secs"], 15);
        assert!(encoded["buckets"][1].get("country_code").is_none());
        let roundtrip: RelayIngressQualityView =
            serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(roundtrip.buckets.len(), 2);
        assert_eq!(roundtrip.buckets[0].penalty_ms, 240);
        assert_eq!(roundtrip.buckets[1].country_code, None);
    }
}
