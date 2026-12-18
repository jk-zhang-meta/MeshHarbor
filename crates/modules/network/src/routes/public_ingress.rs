// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Control-plane REST API for MeshHarbor Public Ingress (`/api/public-ingress/*`
//! and `/api/agent/self/public-ingress`).

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use chrono::{DateTime, Duration, Utc};
use meshharbor_core::{ApiError, extractors::auth::AuthUser, guards};
use meshharbor_db::models::{
    overlay_service::{
        OverlayService, OverlayServiceBackend, ServiceProto, ServiceTargetModel,
        validate_service_target_for_proto,
    },
    public_ingress::{
        DEFAULT_INGRESS_RATE_LIMIT_RPM, IngressAccessMode, PublicIngressRoute, UpstreamScheme,
        ingress_backing_service_name, validate_custom_domain, validate_ingress_slug,
        validate_ip_allowlist,
    },
    role::permissions,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{Agent, AgentStatus, NodeRef, OsKind, OverlayNode};
use meshharbor_services::dao::base::{DaoError, map_pg_err};
use serde::{Deserialize, Deserializer, Serialize};

use crate::NetworkState;
use crate::public_ingress::{
    broadcast_public_ingress_map_for_edge, hash_ingress_password, is_default_edge_agent,
};
use crate::service_registry::{broadcast_service_map_for_tenant, check_gateway_service_support};

const MAX_RATE_LIMIT_RPM: u32 = 60_000;
const MAX_EXPIRY_SECS: u64 = 10 * 365 * 86_400;

fn default_true() -> bool {
    true
}

fn default_rate_limit_rpm() -> u32 {
    DEFAULT_INGRESS_RATE_LIMIT_RPM
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

fn agent_display_name(agent: &Agent) -> String {
    agent
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&agent.name)
        .to_string()
}

fn agent_public_ip(agent: &Agent) -> Option<String> {
    agent
        .public_ip
        .as_deref()
        .or(agent.physical_public_ip.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn is_agent_online(state: &NetworkState, agent: &Agent) -> bool {
    agent
        .id
        .is_some_and(|id| state.fleet.rc_hub.is_agent_online(id))
        || agent.status == AgentStatus::Online
}

fn os_kind_str(os: OsKind) -> &'static str {
    match os {
        OsKind::Linux => "linux",
        OsKind::Macos => "macos",
        OsKind::Windows => "windows",
        OsKind::Android => "android",
        OsKind::Ios => "ios",
    }
}

fn base_public_url(state: &NetworkState) -> String {
    state
        .settings
        .public_ingress
        .base_public_url
        .trim()
        .trim_end_matches('/')
        .to_string()
}

pub(crate) fn validate_edge_and_domain_consistency_pure(
    is_default_edge: bool,
    default_edge_name: &str,
    edge_name: &str,
    custom_domain: Option<&str>,
) -> Result<(), String> {
    if !is_default_edge && custom_domain.is_none() {
        let default_label = if default_edge_name.is_empty() {
            "the default gateway edge"
        } else {
            default_edge_name
        };
        return Err(format!(
            "edge '{edge_name}' is not the default gateway edge ('{default_label}'); path-based /s/<slug>/ links are routed through '{default_label}', and non-default edges require a custom_domain pointed at that edge"
        ));
    }
    Ok(())
}

fn validate_edge_and_domain_consistency(
    state: &NetworkState,
    edge_agent: &Agent,
    custom_domain: Option<&str>,
) -> Result<(), ApiError> {
    validate_edge_and_domain_consistency_pure(
        is_default_edge_agent(state, edge_agent),
        state.settings.public_ingress.default_edge_name.trim(),
        &edge_agent.name,
        custom_domain,
    )
    .map_err(ApiError::BadRequest)
}

pub(crate) fn resolve_expected_revision(
    requested: Option<i64>,
    current: u64,
) -> Result<u64, ApiError> {
    match requested {
        Some(rev) => {
            let parsed = u64::try_from(rev).map_err(|_| {
                ApiError::Conflict(format!(
                    "public ingress route revision mismatch (expected {rev}, current {current}); reload and retry"
                ))
            })?;
            if parsed != current {
                return Err(ApiError::Conflict(format!(
                    "public ingress route changed concurrently (expected revision {parsed}, current {current}); reload and retry"
                )));
            }
            Ok(parsed)
        }
        None => Ok(current),
    }
}

/// RAII lease guard for a freshly allocated overlay service VIP.
///
/// Explicitly call [`Self::release_now`] on any rollback / pre-commit failure,
/// or [`Self::disarm`] once the transaction commits. If the handler future is
/// dropped/cancelled mid-flight while armed, `Drop` spawns an async host
/// release so the VIP is never leaked.
struct VipLeaseGuard {
    state: NetworkState,
    network_id: ObjectId,
    host: u32,
    armed: bool,
}

impl VipLeaseGuard {
    fn new(state: &NetworkState, network_id: ObjectId, host: u32) -> Self {
        Self {
            state: state.clone(),
            network_id,
            host,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    async fn release_now(mut self) {
        if self.armed {
            self.armed = false;
            let _ = self
                .state
                .overlay_networks
                .release_host(self.network_id, self.host)
                .await;
        }
    }
}

impl Drop for VipLeaseGuard {
    fn drop(&mut self) {
        if self.armed {
            let state = self.state.clone();
            let network_id = self.network_id;
            let host = self.host;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = state.overlay_networks.release_host(network_id, host).await;
                });
            }
        }
    }
}

fn is_eligible_edge_candidate(
    state: &NetworkState,
    agent: &Agent,
    online: bool,
    referenced_edges: &HashSet<ObjectId>,
) -> bool {
    if is_default_edge_agent(state, agent) {
        return true;
    }
    if agent.id.is_some_and(|id| referenced_edges.contains(&id)) {
        return true;
    }
    if agent.peer_relay_policy.serve {
        return true;
    }
    online && agent.os == OsKind::Linux && agent_public_ip(agent).is_some()
}

#[derive(Debug, Deserialize, Default)]
pub struct EdgesQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ListRoutesQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub all: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct EdgeCandidateResponse {
    pub agent_id: String,
    pub node_id: String,
    pub name: String,
    pub display_name: String,
    pub overlay_ip: String,
    pub public_ip: Option<String>,
    pub online: bool,
    pub is_default: bool,
}

#[derive(Debug, Serialize)]
pub struct TargetDeviceResponse {
    pub agent_id: String,
    pub node_id: String,
    pub tenant_id: String,
    pub name: String,
    pub display_name: String,
    pub os: &'static str,
    pub overlay_ip: String,
    pub online: bool,
    pub supports_service_gateway: bool,
}

#[derive(Debug, Serialize)]
pub struct PublicIngressEdgesResponse {
    pub base_public_url: String,
    pub default_edge_agent_id: Option<String>,
    pub edges: Vec<EdgeCandidateResponse>,
    pub devices: Vec<TargetDeviceResponse>,
}

#[derive(Debug, Serialize)]
pub struct PublicIngressRouteResponse {
    pub id: String,
    pub tenant_id: String,
    pub service_id: String,
    pub service_name: String,
    pub display_name: String,
    pub slug: String,
    pub public_url: String,
    pub custom_domain: Option<String>,
    pub custom_domain_url: Option<String>,
    pub target_agent_id: String,
    pub target_node_id: String,
    pub target_device_name: String,
    pub target_device_display_name: String,
    pub target_device_online: bool,
    pub target_summary: String,
    pub target: ServiceTargetModel,
    pub vip_v4: String,
    pub listen_port: u16,
    pub edge_agent_id: String,
    pub edge_node_id: String,
    pub edge_name: String,
    pub edge_display_name: String,
    pub edge_public_ip: Option<String>,
    pub edge_online: bool,
    pub upstream_scheme: UpstreamScheme,
    pub strip_prefix: bool,
    pub access_mode: IngressAccessMode,
    pub has_password: bool,
    pub ip_allowlist: Vec<String>,
    pub rate_limit_rpm: u32,
    pub enabled: bool,
    pub expired: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub requests_total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub active_connections: u32,
    pub last_access_at: Option<DateTime<Utc>>,
    pub revision: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct PublicIngressRoutesResponse {
    pub base_public_url: String,
    pub routes: Vec<PublicIngressRouteResponse>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePublicIngressRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub target_agent_id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub slug: String,
    #[serde(default)]
    pub custom_domain: Option<String>,
    pub target: ServiceTargetModel,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub edge_agent_id: Option<String>,
    #[serde(default)]
    pub upstream_scheme: UpstreamScheme,
    #[serde(default = "default_true")]
    pub strip_prefix: bool,
    #[serde(default)]
    pub access_mode: IngressAccessMode,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    #[serde(default = "default_rate_limit_rpm")]
    pub rate_limit_rpm: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePublicIngressRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub custom_domain: Option<Option<String>>,
    #[serde(default)]
    pub target: Option<ServiceTargetModel>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub edge_agent_id: Option<String>,
    #[serde(default)]
    pub upstream_scheme: Option<UpstreamScheme>,
    #[serde(default)]
    pub strip_prefix: Option<bool>,
    #[serde(default)]
    pub access_mode: Option<IngressAccessMode>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub ip_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub rate_limit_rpm: Option<u32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
    #[serde(default)]
    pub clear_expiry: bool,
    /// Optional optimistic concurrency fence. When provided, must match the
    /// route's current `revision` or the request fails with `409 Conflict`.
    #[serde(default)]
    pub expected_revision: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AgentSelfPublicIngressRequest {
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    pub slug: String,
    #[serde(default)]
    pub custom_domain: Option<String>,
    pub target: ServiceTargetModel,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub edge: Option<String>,
    #[serde(default)]
    pub upstream_scheme: UpstreamScheme,
    #[serde(default = "default_true")]
    pub strip_prefix: bool,
    #[serde(default)]
    pub access_mode: IngressAccessMode,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    #[serde(default = "default_rate_limit_rpm")]
    pub rate_limit_rpm: u32,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct DeletePublicIngressResponse {
    pub deleted: bool,
    pub id: String,
    pub slug: String,
}

fn header_tenant_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn default_listen_port_for_target(target: &ServiceTargetModel) -> u16 {
    match target {
        ServiceTargetModel::Loopback { port, .. } => *port,
        ServiceTargetModel::Lan { port, .. } => *port,
        ServiceTargetModel::UnixSocket { .. } => 80,
    }
}

fn resolve_expires_at(
    now: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    expires_in_secs: Option<u64>,
) -> Result<Option<DateTime<Utc>>, ApiError> {
    if let Some(ts) = expires_at {
        if ts <= now {
            return Err(ApiError::BadRequest(
                "expires_at must be in the future".to_string(),
            ));
        }
        return Ok(Some(ts));
    }
    if let Some(secs) = expires_in_secs {
        if secs == 0 {
            return Ok(None);
        }
        let clamped = secs.min(MAX_EXPIRY_SECS) as i64;
        return Ok(Some(now + Duration::seconds(clamped)));
    }
    Ok(None)
}

fn normalize_optional_domain(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(domain) => validate_custom_domain(domain)
            .map(Some)
            .map_err(ApiError::BadRequest),
    }
}

fn map_duplicate_ingress_err(err: DaoError) -> ApiError {
    if err.is_duplicate_key_on("uq_public_ingress_slug") || err.is_duplicate_key_on("slug") {
        return ApiError::Conflict("Public ingress slug is already in use".to_string());
    }
    if err.is_duplicate_key_on("uq_public_ingress_domain")
        || err.is_duplicate_key_on("custom_domain")
    {
        return ApiError::Conflict("Custom domain is already assigned to another route".to_string());
    }
    if err.is_duplicate_key() {
        return ApiError::Conflict("Public ingress route conflicts with an existing route".to_string());
    }
    err.into()
}

async fn allocate_unique_vip(
    state: &NetworkState,
    tenant_id: ObjectId,
    network: &meshharbor_remote_control::models::OverlayNetwork,
    network_id: ObjectId,
) -> Result<(u32, String), ApiError> {
    for _ in 0..16 {
        let blocks = state.overlay_networks.block_list(network).await;
        let host = if state.settings.overlay.multi_block_enabled {
            state
                .overlay_networks
                .allocate_host_or_grow(network, state.settings.overlay.block_prefix)
                .await?
        } else {
            state
                .overlay_networks
                .allocate_host(network_id, blocks.capacity())
                .await?
        };
        let blocks = state.overlay_networks.block_list(network).await;
        let Some(vip) = blocks.ip_for_ordinal(host) else {
            let _ = state.overlay_networks.release_host(network_id, host).await;
            return Err(ApiError::ServiceUnavailable(
                "overlay address space cannot express allocated service VIP".to_string(),
            ));
        };
        let active_nodes = state
            .overlay_nodes
            .list_active_in_network(tenant_id, network_id)
            .await?;
        let existing_services = state.overlay_services.list_for_tenant(tenant_id).await?;
        let mut occupied: HashSet<String> = active_nodes
            .into_iter()
            .map(|n| n.overlay_ip)
            .collect();
        for s in existing_services {
            occupied.insert(s.vip_v4);
        }
        if !occupied.contains(&vip) {
            return Ok((host, vip));
        }
    }
    Err(ApiError::Conflict(
        "could not allocate a collision-free service VIP".to_string(),
    ))
}

async fn release_service_vip(state: &NetworkState, svc: &OverlayService) {
    if let Ok(Some(net)) = state.overlay_networks.find_for_tenant(svc.tenant_id).await {
        let blocks = state.overlay_networks.block_list(&net).await;
        if let Some(ordinal) = blocks.ordinal_for_ip(&svc.vip_v4) {
            let _ = state
                .overlay_networks
                .release_host(svc.network_id, ordinal)
                .await;
        }
    }
}

async fn ensure_permanent_agent_and_node(
    state: &NetworkState,
    agent_id: ObjectId,
    role_label: &str,
) -> Result<(Agent, OverlayNode), ApiError> {
    let agent = state
        .fleet
        .agents
        .find_by_id(agent_id)
        .await
        .map_err(|e| match e {
            DaoError::NotFound => ApiError::NotFound(format!("{role_label} device not found")),
            other => other.into(),
        })?;
    if agent.deleted_at.is_some() {
        return Err(ApiError::NotFound(format!("{role_label} device not found")));
    }
    let grant = meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        agent_id,
        now_ms_truncated(),
    )
    .await?;
    let node = state
        .overlay_nodes
        .find_live_by_agent(agent.tenant_id, agent_id)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict(format!(
                "{role_label} device '{}' has no active overlay node yet; connect it to the mesh first",
                agent.name
            ))
        })?;
    if grant.is_some()
        || contained
        || agent.external_contained
        || node.temporary.is_some()
        || agent.ephemeral
    {
        return Err(ApiError::Forbidden(format!(
            "temporary/guest or externally contained (receive-only) device '{}' cannot be used as a {role_label}",
            agent.name
        )));
    }
    Ok((agent, node))
}

/// Resolve an explicit or default forwarding Edge Ingress `(Agent, OverlayNode)`.
async fn resolve_edge_agent_and_node(
    state: &NetworkState,
    target_tenant_id: ObjectId,
    requested_edge: Option<&str>,
    is_platform_admin: bool,
) -> Result<(Agent, OverlayNode), ApiError> {
    if let Some(selector) = requested_edge.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(oid) = ObjectId::parse_str(selector) {
            // Try as agent_id first, then as overlay node_id.
            let agent_id = if state.fleet.agents.find_by_id(oid).await.is_ok() {
                oid
            } else if let Ok(node) = state.overlay_nodes.find_by_id(oid).await {
                match node.node_ref {
                    NodeRef::Agent { agent_id } => agent_id,
                    _ => {
                        return Err(ApiError::BadRequest(
                            "edge must be an enrolled agent device".to_string(),
                        ));
                    }
                }
            } else {
                return Err(ApiError::NotFound(format!("edge device '{selector}' not found")));
            };
            let (edge_agent, edge_node) =
                ensure_permanent_agent_and_node(state, agent_id, "edge").await?;
            if !is_platform_admin
                && edge_agent.tenant_id != target_tenant_id
                && !is_default_edge_agent(state, &edge_agent)
            {
                return Err(ApiError::Forbidden(
                    "edge device belongs to a different organization".to_string(),
                ));
            }
            return Ok((edge_agent, edge_node));
        }

        // Selector is a name or display_name.
        let tenant_agents = state
            .fleet
            .agents
            .list_all_active_for_tenant(target_tenant_id)
            .await?;
        let found = tenant_agents
            .into_iter()
            .find(|a| {
                a.name.eq_ignore_ascii_case(selector)
                    || agent_display_name(a).eq_ignore_ascii_case(selector)
            });
        let matched = match found {
            Some(a) => Some(a),
            None if is_platform_admin
                || selector.eq_ignore_ascii_case(
                    state.settings.public_ingress.default_edge_name.trim(),
                ) =>
            {
                state
                    .fleet
                    .agents
                    .list_all_active()
                    .await?
                    .into_iter()
                    .find(|a| {
                        a.name.eq_ignore_ascii_case(selector)
                            || agent_display_name(a).eq_ignore_ascii_case(selector)
                    })
            }
            None => None,
        };
        let edge_agent = matched.ok_or_else(|| {
            ApiError::NotFound(format!("edge device '{selector}' not found"))
        })?;
        let edge_id = edge_agent
            .id
            .ok_or_else(|| ApiError::Internal("edge agent missing _id".to_string()))?;
        return ensure_permanent_agent_and_node(state, edge_id, "edge").await;
    }

    // Default edge resolution: prefer default_edge_name in target tenant, then
    // global default_edge_name, then best online eligible edge in target tenant.
    let tenant_agents = state
        .fleet
        .agents
        .list_all_active_for_tenant(target_tenant_id)
        .await?;
    let mut ranked: Vec<(bool, bool, bool, Agent)> = tenant_agents
        .into_iter()
        .filter(|a| !a.ephemeral && a.deleted_at.is_none())
        .map(|a| {
            let is_def = is_default_edge_agent(state, &a);
            let online = is_agent_online(state, &a);
            let relay = a.peer_relay_policy.serve;
            (is_def, online, relay, a)
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.name.cmp(&b.3.name))
    });

    for (is_def, online, relay, agent) in ranked {
        if !(is_def || relay || (online && agent.os == OsKind::Linux && agent_public_ip(&agent).is_some())) {
            continue;
        }
        if let Some(aid) = agent.id
            && let Ok(pair) = ensure_permanent_agent_and_node(state, aid, "edge").await
        {
            return Ok(pair);
        }
    }

    // Fallback to global default_edge_name across active tenants (e.g. `isvoro-hk`).
    let default_name = state.settings.public_ingress.default_edge_name.trim();
    if !default_name.is_empty() {
        let all_agents = state.fleet.agents.list_all_active().await?;
        for agent in all_agents {
            if is_default_edge_agent(state, &agent)
                && let Some(aid) = agent.id
                && let Ok(pair) = ensure_permanent_agent_and_node(state, aid, "edge").await
            {
                return Ok(pair);
            }
        }
    }

    Err(ApiError::Conflict(
        "no eligible forwarding edge ingress node is available".to_string(),
    ))
}

fn build_managed_backing_service_doc(
    tenant_id: ObjectId,
    network_id: ObjectId,
    service_id: ObjectId,
    route_id: ObjectId,
    vip_v4: String,
    target_node: &OverlayNode,
    target_agent: &Agent,
    listen_port: u16,
    target: ServiceTargetModel,
    now: DateTime<Utc>,
) -> Result<OverlayService, ApiError> {
    let target_node_id = target_node
        .id
        .ok_or_else(|| ApiError::Internal("target overlay node missing _id".to_string()))?;
    let target_agent_id = target_agent
        .id
        .ok_or_else(|| ApiError::Internal("target agent missing _id".to_string()))?;

    Ok(OverlayService {
        id: Some(service_id),
        tenant_id,
        network_id,
        name: ingress_backing_service_name(route_id),
        vip_v4,
        listen_port,
        proto: ServiceProto::Tcp,
        backends: vec![OverlayServiceBackend {
            gateway_node_id: target_node_id,
            gateway_agent_id: target_agent_id,
            target,
            enabled: true,
            owner_user_id: Some(target_agent.owner_user_id),
        }],
        revision: 1,
        ingress_managed: true,
        created_at: now,
        updated_at: now,
    })
}

async fn hydrate_routes(
    state: &NetworkState,
    routes: Vec<PublicIngressRoute>,
) -> Result<Vec<PublicIngressRouteResponse>, ApiError> {
    if routes.is_empty() {
        return Ok(Vec::new());
    }
    let base = base_public_url(state);
    let now = now_ms_truncated();

    let mut tenant_ids: HashSet<ObjectId> = HashSet::new();
    let mut agent_ids: HashSet<ObjectId> = HashSet::new();
    for r in &routes {
        tenant_ids.insert(r.tenant_id);
        agent_ids.insert(r.edge_agent_id);
    }

    let mut services_by_id: HashMap<ObjectId, OverlayService> = HashMap::new();
    for tid in tenant_ids {
        if let Ok(svcs) = state.overlay_services.list_for_tenant(tid).await {
            for svc in svcs {
                for b in &svc.backends {
                    agent_ids.insert(b.gateway_agent_id);
                }
                if let Some(sid) = svc.id {
                    services_by_id.insert(sid, svc);
                }
            }
        }
    }

    let agent_id_vec: Vec<ObjectId> = agent_ids.into_iter().collect();
    let agents = state
        .fleet
        .agents
        .list_active_by_ids(&agent_id_vec)
        .await
        .unwrap_or_default();
    let agents_by_id: HashMap<ObjectId, Agent> = agents
        .into_iter()
        .filter_map(|a| a.id.map(|id| (id, a)))
        .collect();

    let mut out = Vec::with_capacity(routes.len());
    for route in routes {
        let route_id = route.id.map(|id| id.to_hex()).unwrap_or_default();
        let svc = services_by_id.get(&route.service_id);
        let backend = svc.and_then(|s| s.backends.first());

        let (service_name, vip_v4, listen_port, target_agent_id, target_node_id, target) =
            match (svc, backend) {
                (Some(s), Some(b)) => (
                    s.name.clone(),
                    s.vip_v4.clone(),
                    s.listen_port,
                    b.gateway_agent_id,
                    b.gateway_node_id,
                    b.target.clone(),
                ),
                (Some(s), None) => (
                    s.name.clone(),
                    s.vip_v4.clone(),
                    s.listen_port,
                    ObjectId::from_bytes([0; 12]),
                    ObjectId::from_bytes([0; 12]),
                    ServiceTargetModel::Loopback {
                        port: s.listen_port,
                        bind_ip: None,
                    },
                ),
                (None, _) => (
                    format!("ing-{route_id}"),
                    String::new(),
                    0,
                    ObjectId::from_bytes([0; 12]),
                    ObjectId::from_bytes([0; 12]),
                    ServiceTargetModel::Loopback {
                        port: 80,
                        bind_ip: None,
                    },
                ),
            };

        let (target_device_name, target_device_display_name, target_device_online) =
            match agents_by_id.get(&target_agent_id) {
                Some(a) => (
                    a.name.clone(),
                    agent_display_name(a),
                    is_agent_online(state, a),
                ),
                None => (String::new(), String::new(), false),
            };

        let (edge_name, edge_display_name, edge_public_ip, edge_online) =
            match agents_by_id.get(&route.edge_agent_id) {
                Some(a) => (
                    a.name.clone(),
                    agent_display_name(a),
                    agent_public_ip(a),
                    is_agent_online(state, a),
                ),
                None => (String::new(), String::new(), None, false),
            };

        let public_url = format!("{base}/s/{}/", route.slug);
        let custom_domain_url = route
            .custom_domain
            .as_deref()
            .map(|d| format!("https://{d}/"));
        let target_summary = target.summary();
        let has_password = route.password_hash.is_some();
        let expired = route.is_expired_at(now);

        out.push(PublicIngressRouteResponse {
            id: route_id,
            tenant_id: route.tenant_id.to_hex(),
            service_id: route.service_id.to_hex(),
            service_name,
            display_name: route.display_name,
            slug: route.slug,
            public_url,
            custom_domain: route.custom_domain,
            custom_domain_url,
            target_agent_id: target_agent_id.to_hex(),
            target_node_id: target_node_id.to_hex(),
            target_device_name,
            target_device_display_name,
            target_device_online,
            target_summary,
            target,
            vip_v4,
            listen_port,
            edge_agent_id: route.edge_agent_id.to_hex(),
            edge_node_id: route.edge_node_id.to_hex(),
            edge_name,
            edge_display_name,
            edge_public_ip,
            edge_online,
            upstream_scheme: route.upstream_scheme,
            strip_prefix: route.strip_prefix,
            access_mode: route.access_mode,
            has_password,
            ip_allowlist: route.ip_allowlist,
            rate_limit_rpm: route.rate_limit_rpm,
            enabled: route.enabled,
            expired,
            expires_at: route.expires_at,
            requests_total: route.requests_total,
            bytes_in: route.bytes_in,
            bytes_out: route.bytes_out,
            active_connections: route.active_connections,
            last_access_at: route.last_access_at,
            revision: route.revision,
            created_at: route.created_at,
            updated_at: route.updated_at,
        });
    }
    Ok(out)
}

async fn authorize_route_mutation(
    state: &NetworkState,
    auth: &AuthUser,
    route: &PublicIngressRoute,
    require_lan_admin: bool,
) -> Result<(), ApiError> {
    if guards::is_platform_admin(&state.core, auth.user_id) {
        guards::require_member_or_platform_admin(&state.core, route.tenant_id, auth.user_id)
            .await?;
        return Ok(());
    }
    let perms = state
        .tenants
        .get_member_permissions(route.tenant_id, auth.user_id)
        .await?;
    let is_admin = permissions::has(perms, permissions::MANAGE_AGENTS);
    if is_admin {
        return Ok(());
    }
    if require_lan_admin {
        return Err(ApiError::Forbidden(
            "LAN service exposure requires organization administrator permissions".to_string(),
        ));
    }
    if route.created_by == auth.user_id {
        return Ok(());
    }
    let svcs = state.overlay_services.list_for_tenant(route.tenant_id).await?;
    let owns_target = svcs
        .into_iter()
        .find(|s| s.id == Some(route.service_id))
        .is_some_and(|s| {
            s.backends
                .iter()
                .any(|b| b.owner_user_id == Some(auth.user_id))
        });
    if owns_target {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "only the route owner, target device owner, or an organization administrator may modify this route"
            .to_string(),
    ))
}

/// `GET /api/public-ingress/edges`
pub async fn list_edges(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(query): Query<EdgesQuery>,
) -> Result<Json<PublicIngressEdgesResponse>, ApiError> {
    let is_padmin = guards::is_platform_admin(&state.core, auth.user_id);
    let requested_tid = query
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| header_tenant_id(&headers));
    let scope_all = query
        .scope
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("all"));

    let (agents, tenant_admin_map, referenced_edges): (
        Vec<Agent>,
        HashMap<ObjectId, bool>,
        HashSet<ObjectId>,
    ) = if is_padmin {
        if scope_all || requested_tid.is_none() {
            let agents = state.fleet.agents.list_all_active().await?;
            let refs = state
                .public_ingress
                .list_all_active()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.edge_agent_id)
                .collect();
            (agents, HashMap::new(), refs)
        } else {
            let tid = guards::parse_tid(requested_tid.unwrap())?;
            guards::require_member_or_platform_admin(&state.core, tid, auth.user_id).await?;
            let agents = state.fleet.agents.list_all_active_for_tenant(tid).await?;
            let refs = state
                .public_ingress
                .list_by_tenant(tid)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.edge_agent_id)
                .collect();
            (agents, HashMap::from([(tid, true)]), refs)
        }
    } else {
        let mut target_tenants = Vec::new();
        let mut admin_map = HashMap::new();
        if let Some(raw_tid) = requested_tid {
            let tid = guards::parse_tid(raw_tid)?;
            let perms = state.tenants.get_member_permissions(tid, auth.user_id).await?;
            admin_map.insert(tid, permissions::has(perms, permissions::MANAGE_AGENTS));
            target_tenants.push(tid);
        } else {
            let live_tenants: Vec<_> = state
                .tenants
                .find_user_tenants(auth.user_id)
                .await?
                .into_iter()
                .filter(|t| !t.is_archived && t.deleted_at.is_none())
                .collect();
            for t in live_tenants {
                if let Some(tid) = t.id
                    && let Ok(perms) = state.tenants.get_member_permissions(tid, auth.user_id).await
                {
                    admin_map.insert(tid, permissions::has(perms, permissions::MANAGE_AGENTS));
                    target_tenants.push(tid);
                }
            }
        }
        let mut agents = Vec::new();
        let mut refs = HashSet::new();
        for tid in target_tenants {
            if let Ok(list) = state.fleet.agents.list_all_active_for_tenant(tid).await {
                agents.extend(list);
            }
            if let Ok(routes) = state.public_ingress.list_by_tenant(tid).await {
                for r in routes {
                    refs.insert(r.edge_agent_id);
                }
            }
        }
        (agents, admin_map, refs)
    };

    let mut temp_by_tenant: HashMap<ObjectId, HashSet<ObjectId>> = HashMap::new();
    let mut edges = Vec::new();
    let mut devices = Vec::new();
    let mut seen_edge_ids = HashSet::new();

    for agent in &agents {
        let Some(agent_id) = agent.id else { continue };
        if agent.ephemeral || agent.external_contained || agent.deleted_at.is_some() {
            continue;
        }
        let temp_set = if let Some(existing) = temp_by_tenant.get(&agent.tenant_id) {
            existing
        } else {
            let mut fetched = meshharbor_mod_fleet::device_invite::temporary_agent_ids_in_tenant(
                &state.fleet,
                agent.tenant_id,
            )
            .await
            .unwrap_or_default();
            if let Ok(facts) = meshharbor_core::containment::contained_agents_in_tenant(
                &state.core,
                agent.tenant_id,
                now_ms_truncated(),
            )
            .await
            {
                for (aid, fact) in facts {
                    if fact.contained {
                        fetched.insert(aid);
                    }
                }
            }
            temp_by_tenant.insert(agent.tenant_id, fetched);
            temp_by_tenant.get(&agent.tenant_id).unwrap()
        };
        if temp_set.contains(&agent_id) {
            continue;
        }
        let Ok(Some(node)) = state
            .overlay_nodes
            .find_live_by_agent(agent.tenant_id, agent_id)
            .await
        else {
            continue;
        };
        if node.temporary.is_some() {
            continue;
        }
        let Some(node_id) = node.id else { continue };
        let online = is_agent_online(&state, agent);
        let disp = agent_display_name(agent);
        let is_default = is_default_edge_agent(&state, agent);

        if is_eligible_edge_candidate(&state, agent, online, &referenced_edges)
            && seen_edge_ids.insert(agent_id)
        {
            edges.push(EdgeCandidateResponse {
                agent_id: agent_id.to_hex(),
                node_id: node_id.to_hex(),
                name: agent.name.clone(),
                display_name: disp.clone(),
                overlay_ip: node.overlay_ip.clone(),
                public_ip: agent_public_ip(agent),
                online,
                is_default,
            });
        }

        let can_target_device = is_padmin
            || tenant_admin_map
                .get(&agent.tenant_id)
                .copied()
                .unwrap_or(false)
            || agent.owner_user_id == auth.user_id;
        if can_target_device {
            devices.push(TargetDeviceResponse {
                agent_id: agent_id.to_hex(),
                node_id: node_id.to_hex(),
                tenant_id: agent.tenant_id.to_hex(),
                name: agent.name.clone(),
                display_name: disp,
                os: os_kind_str(agent.os),
                overlay_ip: node.overlay_ip,
                online,
                supports_service_gateway: agent.capabilities.supports_service_gateway,
            });
        }
    }

    // If a tenant-scoped view has no default edge yet, surface the configured
    // global default edge (e.g. `isvoro-hk`) when online.
    if !edges.iter().any(|e| e.is_default) {
        let default_name = state.settings.public_ingress.default_edge_name.trim();
        if !default_name.is_empty()
            && let Ok(all_agents) = state.fleet.agents.list_all_active().await
        {
            for agent in all_agents {
                if is_default_edge_agent(&state, &agent)
                    && !agent.external_contained
                    && let Some(aid) = agent.id
                    && seen_edge_ids.insert(aid)
                    && let Ok(Some(node)) = state
                        .overlay_nodes
                        .find_live_by_agent(agent.tenant_id, aid)
                        .await
                    && node.temporary.is_none()
                    && let Some(nid) = node.id
                {
                    edges.push(EdgeCandidateResponse {
                        agent_id: aid.to_hex(),
                        node_id: nid.to_hex(),
                        name: agent.name.clone(),
                        display_name: agent_display_name(&agent),
                        overlay_ip: node.overlay_ip,
                        public_ip: agent_public_ip(&agent),
                        online: is_agent_online(&state, &agent),
                        is_default: true,
                    });
                    break;
                }
            }
        }
    }

    edges.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| b.online.cmp(&a.online))
            .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
    });
    devices.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
    });

    let default_edge_agent_id = edges
        .iter()
        .find(|e| e.is_default)
        .or_else(|| edges.iter().find(|e| e.online))
        .or_else(|| edges.first())
        .map(|e| e.agent_id.clone());

    Ok(Json(PublicIngressEdgesResponse {
        base_public_url: base_public_url(&state),
        default_edge_agent_id,
        edges,
        devices,
    }))
}

/// `GET /api/public-ingress/routes`
pub async fn list_routes(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(query): Query<ListRoutesQuery>,
) -> Result<Json<PublicIngressRoutesResponse>, ApiError> {
    let is_padmin = guards::is_platform_admin(&state.core, auth.user_id);
    let requested_tid = query
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| header_tenant_id(&headers));
    let scope_all = query.all == Some(true)
        || query
            .scope
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("all"));

    let raw_routes = if is_padmin {
        if scope_all || requested_tid.is_none() {
            state.public_ingress.list_all_active().await?
        } else {
            let tid = guards::parse_tid(requested_tid.unwrap())?;
            guards::require_member_or_platform_admin(&state.core, tid, auth.user_id).await?;
            state.public_ingress.list_by_tenant(tid).await?
        }
    } else if let Some(raw_tid) = requested_tid {
        let tid = guards::parse_tid(raw_tid)?;
        let perms = state.tenants.get_member_permissions(tid, auth.user_id).await?;
        let is_admin = permissions::has(perms, permissions::MANAGE_AGENTS);
        let routes = state.public_ingress.list_by_tenant(tid).await?;
        if is_admin {
            routes
        } else {
            let svcs = state.overlay_services.list_for_tenant(tid).await?;
            let owned_service_ids: HashSet<ObjectId> = svcs
                .into_iter()
                .filter(|s| {
                    s.backends
                        .iter()
                        .any(|b| b.owner_user_id == Some(auth.user_id))
                })
                .filter_map(|s| s.id)
                .collect();
            routes
                .into_iter()
                .filter(|r| r.created_by == auth.user_id || owned_service_ids.contains(&r.service_id))
                .collect()
        }
    } else {
        let live_tenants: Vec<_> = state
            .tenants
            .find_user_tenants(auth.user_id)
            .await?
            .into_iter()
            .filter(|t| !t.is_archived && t.deleted_at.is_none())
            .collect();
        let mut combined = Vec::new();
        for t in live_tenants {
            let Some(tid) = t.id else { continue };
            let Ok(perms) = state.tenants.get_member_permissions(tid, auth.user_id).await else {
                continue;
            };
            let is_admin = permissions::has(perms, permissions::MANAGE_AGENTS);
            let routes = state.public_ingress.list_by_tenant(tid).await?;
            if is_admin {
                combined.extend(routes);
            } else {
                let svcs = state.overlay_services.list_for_tenant(tid).await?;
                let owned_service_ids: HashSet<ObjectId> = svcs
                    .into_iter()
                    .filter(|s| {
                        s.backends
                            .iter()
                            .any(|b| b.owner_user_id == Some(auth.user_id))
                    })
                    .filter_map(|s| s.id)
                    .collect();
                combined.extend(routes.into_iter().filter(|r| {
                    r.created_by == auth.user_id || owned_service_ids.contains(&r.service_id)
                }));
            }
        }
        combined.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        combined
    };

    let routes = hydrate_routes(&state, raw_routes).await?;
    Ok(Json(PublicIngressRoutesResponse {
        base_public_url: base_public_url(&state),
        routes,
    }))
}

/// `POST /api/public-ingress/routes`
pub async fn create_route(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Json(body): Json<CreatePublicIngressRequest>,
) -> Result<Json<PublicIngressRouteResponse>, ApiError> {
    let is_padmin = guards::is_platform_admin(&state.core, auth.user_id);
    let slug = validate_ingress_slug(body.slug.trim()).map_err(ApiError::BadRequest)?;
    let custom_domain = normalize_optional_domain(body.custom_domain.as_deref())?;
    let ip_allowlist = validate_ip_allowlist(&body.ip_allowlist).map_err(ApiError::BadRequest)?;
    if body.rate_limit_rpm > MAX_RATE_LIMIT_RPM {
        return Err(ApiError::BadRequest(format!(
            "rate_limit_rpm must be <= {MAX_RATE_LIMIT_RPM}"
        )));
    }
    let validated_target = validate_service_target_for_proto(ServiceProto::Tcp, &body.target)
        .map_err(ApiError::BadRequest)?;
    let listen_port = body
        .listen_port
        .unwrap_or_else(|| default_listen_port_for_target(&validated_target));
    if listen_port == 0 {
        return Err(ApiError::BadRequest(
            "listen_port must be between 1 and 65535".to_string(),
        ));
    }

    let password_hash = match body.access_mode {
        IngressAccessMode::Password => {
            let pw = body
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::BadRequest(
                        "password is required when access_mode is 'password'".to_string(),
                    )
                })?;
            Some(hash_ingress_password(pw).map_err(ApiError::BadRequest)?)
        }
        IngressAccessMode::Public | IngressAccessMode::Account => None,
    };

    let now = now_ms_truncated();
    let expires_at = resolve_expires_at(now, body.expires_at, body.expires_in_secs)?;

    let target_agent_id = ObjectId::parse_str(body.target_agent_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid target_agent_id".to_string()))?;
    let (target_agent, target_node) =
        ensure_permanent_agent_and_node(&state, target_agent_id, "target").await?;
    let tenant_id = target_agent.tenant_id;

    // Validate optional explicit tenant_id matches target device's tenant.
    if let Some(raw_tid) = body
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| (!is_padmin).then(|| header_tenant_id(&headers)).flatten())
    {
        let parsed = guards::parse_tid(raw_tid)?;
        if parsed != tenant_id {
            return Err(ApiError::BadRequest(
                "tenant_id does not match target device's organization".to_string(),
            ));
        }
    }

    // Authorize caller against target tenant & target device.
    let is_admin = if is_padmin {
        guards::require_member_or_platform_admin(&state.core, tenant_id, auth.user_id).await?;
        true
    } else {
        let perms = state
            .tenants
            .get_member_permissions(tenant_id, auth.user_id)
            .await?;
        permissions::has(perms, permissions::MANAGE_AGENTS)
    };
    if !is_admin && target_agent.owner_user_id != auth.user_id {
        return Err(ApiError::Forbidden(
            "only organization administrators can expose services on another member's device"
                .to_string(),
        ));
    }
    if matches!(validated_target, ServiceTargetModel::Lan { .. }) && !is_admin {
        return Err(ApiError::Forbidden(
            "LAN service exposure requires organization administrator permissions".to_string(),
        ));
    }
    check_gateway_service_support(
        &target_node.name,
        target_agent.capabilities.supports_service_gateway,
    )
    .map_err(ApiError::BadRequest)?;

    // Reject duplicate slug/domain upfront before allocating a VIP.
    if state.public_ingress.find_by_slug(&slug).await?.is_some() {
        return Err(ApiError::Conflict(format!(
            "Public ingress slug '{slug}' is already in use"
        )));
    }
    if let Some(ref domain) = custom_domain
        && state.public_ingress.find_by_domain(domain).await?.is_some()
    {
        return Err(ApiError::Conflict(format!(
            "Custom domain '{domain}' is already in use"
        )));
    }

    let (edge_agent, edge_node) = resolve_edge_agent_and_node(
        &state,
        tenant_id,
        body.edge_agent_id.as_deref(),
        is_padmin,
    )
    .await?;
    validate_edge_and_domain_consistency(&state, &edge_agent, custom_domain.as_deref())?;
    let edge_agent_id = edge_agent
        .id
        .ok_or_else(|| ApiError::Internal("edge agent missing _id".to_string()))?;
    let edge_node_id = edge_node
        .id
        .ok_or_else(|| ApiError::Internal("edge overlay node missing _id".to_string()))?;

    let display_name = body
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&slug)
        .to_string();

    let route_id = ObjectId::new();
    let service_id = ObjectId::new();
    let network = state.overlay_networks.get_or_create(tenant_id).await?;
    let network_id = network
        .id
        .ok_or_else(|| ApiError::Internal("overlay network missing _id".to_string()))?;
    let (host, vip_v4) = allocate_unique_vip(&state, tenant_id, &network, network_id).await?;
    let mut vip_guard = VipLeaseGuard::new(&state, network_id, host);

    let svc_doc = match build_managed_backing_service_doc(
        tenant_id,
        network_id,
        service_id,
        route_id,
        vip_v4,
        &target_node,
        &target_agent,
        listen_port,
        validated_target,
        now,
    ) {
        Ok(doc) => doc,
        Err(err) => {
            vip_guard.release_now().await;
            return Err(err);
        }
    };

    let draft = PublicIngressRoute {
        id: Some(route_id),
        tenant_id,
        service_id,
        display_name,
        slug,
        custom_domain,
        edge_agent_id,
        edge_node_id,
        upstream_scheme: body.upstream_scheme,
        strip_prefix: body.strip_prefix,
        access_mode: body.access_mode,
        password_hash,
        ip_allowlist,
        rate_limit_rpm: body.rate_limit_rpm,
        enabled: body.enabled,
        expires_at,
        requests_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        active_connections: 0,
        last_access_at: None,
        revision: 1,
        created_by: auth.user_id,
        created_at: now,
        updated_at: now,
    };

    let mut tx = match state.core.db.pool().begin().await {
        Ok(tx) => tx,
        Err(e) => {
            vip_guard.release_now().await;
            return Err(map_pg_err(e).into());
        }
    };
    let write_res: Result<PublicIngressRoute, ApiError> = async {
        state.overlay_services.insert_tx(&mut tx, &svc_doc).await?;
        let created = state
            .public_ingress
            .create_tx(&mut tx, &draft)
            .await
            .map_err(map_duplicate_ingress_err)?;
        Ok(created)
    }
    .await;

    let created = match write_res {
        Ok(created) => match tx.commit().await {
            Ok(()) => {
                vip_guard.disarm();
                created
            }
            Err(e) => {
                if matches!(e, sqlx::Error::Database(_)) {
                    vip_guard.release_now().await;
                } else {
                    vip_guard.disarm();
                }
                return Err(map_duplicate_ingress_err(map_pg_err(e)));
            }
        },
        Err(err) => {
            let _ = tx.rollback().await;
            vip_guard.release_now().await;
            return Err(err);
        }
    };

    let _ = state.overlay_networks.bump_auth_revision(tenant_id).await;
    broadcast_service_map_for_tenant(&state, tenant_id).await;
    broadcast_public_ingress_map_for_edge(&state, edge_agent_id).await;

    let mut hydrated = hydrate_routes(&state, vec![created]).await?;
    let resp = hydrated
        .pop()
        .ok_or_else(|| ApiError::Internal("failed to hydrate created route".to_string()))?;
    Ok(Json(resp))
}

/// `PATCH /api/public-ingress/routes/{id}`
pub async fn update_route(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
    Json(body): Json<UpdatePublicIngressRequest>,
) -> Result<Json<PublicIngressRouteResponse>, ApiError> {
    let route_id = ObjectId::parse_str(raw_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid route id".to_string()))?;
    let mut route = state
        .public_ingress
        .find_by_id(route_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("Public ingress route not found".to_string()))?;

    let is_padmin = guards::is_platform_admin(&state.core, auth.user_id);
    let wants_lan = body
        .target
        .as_ref()
        .is_some_and(|t| matches!(t, ServiceTargetModel::Lan { .. }));
    authorize_route_mutation(&state, &auth, &route, wants_lan).await?;

    let expected_revision = resolve_expected_revision(body.expected_revision, route.revision)?;

    let old_edge_agent_id = route.edge_agent_id;
    let now = now_ms_truncated();

    if let Some(dn) = body.display_name {
        let trimmed = dn.trim();
        if trimmed.is_empty() {
            return Err(ApiError::BadRequest(
                "display_name cannot be empty".to_string(),
            ));
        }
        route.display_name = trimmed.to_string();
    }
    if let Some(raw_slug) = body.slug {
        route.slug = validate_ingress_slug(raw_slug.trim()).map_err(ApiError::BadRequest)?;
    }
    if let Some(domain_opt) = body.custom_domain {
        route.custom_domain = normalize_optional_domain(domain_opt.as_deref())?;
    }
    let mut resolved_edge_agent: Option<Agent> = None;
    if let Some(ref edge_sel) = body.edge_agent_id {
        let (edge_agent, edge_node) = resolve_edge_agent_and_node(
            &state,
            route.tenant_id,
            Some(edge_sel.as_str()),
            is_padmin,
        )
        .await?;
        route.edge_agent_id = edge_agent
            .id
            .ok_or_else(|| ApiError::Internal("edge agent missing _id".to_string()))?;
        route.edge_node_id = edge_node
            .id
            .ok_or_else(|| ApiError::Internal("edge overlay node missing _id".to_string()))?;
        resolved_edge_agent = Some(edge_agent);
    }
    // Enforce multi-edge routing consistency against the FINAL effective
    // `(edge_agent, custom_domain)` pair before any DB writes.
    if route.custom_domain.is_none() {
        let edge_agent = match resolved_edge_agent {
            Some(a) => a,
            None => state
                .fleet
                .agents
                .find_by_id(route.edge_agent_id)
                .await
                .map_err(|e| match e {
                    DaoError::NotFound => ApiError::BadRequest(
                        "route edge device no longer exists; select a valid forwarding edge"
                            .to_string(),
                    ),
                    other => other.into(),
                })?,
        };
        validate_edge_and_domain_consistency(&state, &edge_agent, None)?;
    }
    if let Some(scheme) = body.upstream_scheme {
        route.upstream_scheme = scheme;
    }
    if let Some(strip) = body.strip_prefix {
        route.strip_prefix = strip;
    }
    if let Some(list) = body.ip_allowlist {
        route.ip_allowlist = validate_ip_allowlist(&list).map_err(ApiError::BadRequest)?;
    }
    if let Some(rpm) = body.rate_limit_rpm {
        if rpm > MAX_RATE_LIMIT_RPM {
            return Err(ApiError::BadRequest(format!(
                "rate_limit_rpm must be <= {MAX_RATE_LIMIT_RPM}"
            )));
        }
        route.rate_limit_rpm = rpm;
    }
    if let Some(en) = body.enabled {
        route.enabled = en;
    }
    if let Some(mode) = body.access_mode {
        route.access_mode = mode;
    }
    if let Some(pw) = body.password.as_deref().filter(|s| !s.is_empty()) {
        route.password_hash = Some(hash_ingress_password(pw).map_err(ApiError::BadRequest)?);
    }
    match route.access_mode {
        IngressAccessMode::Password => {
            if route.password_hash.is_none() {
                return Err(ApiError::BadRequest(
                    "password is required when access_mode is 'password'".to_string(),
                ));
            }
        }
        IngressAccessMode::Public | IngressAccessMode::Account => {
            route.password_hash = None;
        }
    }

    if body.clear_expiry {
        route.expires_at = None;
    } else if body.expires_at.is_some() || body.expires_in_secs.is_some() {
        route.expires_at = resolve_expires_at(now, body.expires_at, body.expires_in_secs)?;
    }

    // Validate service target / port updates BEFORE opening the DB transaction.
    let validated_target = match body.target {
        Some(raw_target) => Some(
            validate_service_target_for_proto(ServiceProto::Tcp, &raw_target)
                .map_err(ApiError::BadRequest)?,
        ),
        None => None,
    };
    if let Some(port) = body.listen_port
        && port == 0
    {
        return Err(ApiError::BadRequest(
            "listen_port must be between 1 and 65535".to_string(),
        ));
    }

    let mut tx = state
        .core
        .db
        .pool()
        .begin()
        .await
        .map_err(map_pg_err)?;

    let write_res: Result<PublicIngressRoute, ApiError> = async {
        if validated_target.is_some() || body.listen_port.is_some() {
            let svc = state
                .overlay_services
                .find_by_id_tx(&mut tx, route.tenant_id, route.service_id)
                .await?
                .ok_or_else(|| {
                    ApiError::NotFound("linked overlay service for route not found".to_string())
                })?;
            if !svc.ingress_managed {
                return Err(ApiError::Conflict(
                    "linked overlay service is not managed by public ingress; update the private service directly"
                        .to_string(),
                ));
            }
            let next_port = body.listen_port.unwrap_or(svc.listen_port);
            let mut next_backends = svc.backends.clone();
            if let Some(target) = validated_target
                && let Some(first) = next_backends.first_mut()
            {
                first.target = target;
            }
            state
                .overlay_services
                .update_backends_and_spec_tx(
                    &mut tx,
                    route.tenant_id,
                    route.service_id,
                    svc.revision,
                    svc.proto,
                    next_port,
                    next_backends,
                )
                .await?
                .ok_or_else(|| {
                    ApiError::Conflict(
                        "linked overlay service changed concurrently; retry".to_string(),
                    )
                })?;
        }

        let updated = state
            .public_ingress
            .update_tx(&mut tx, &route, expected_revision)
            .await
            .map_err(map_duplicate_ingress_err)?
            .ok_or_else(|| {
                ApiError::Conflict(
                    "public ingress route changed concurrently; reload and retry".to_string(),
                )
            })?;
        Ok(updated)
    }
    .await;

    let updated = match write_res {
        Ok(updated) => {
            tx.commit()
                .await
                .map_err(|e| map_duplicate_ingress_err(map_pg_err(e)))?;
            updated
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    let _ = state
        .overlay_networks
        .bump_auth_revision(updated.tenant_id)
        .await;
    broadcast_service_map_for_tenant(&state, updated.tenant_id).await;
    broadcast_public_ingress_map_for_edge(&state, updated.edge_agent_id).await;
    if old_edge_agent_id != updated.edge_agent_id {
        // Immediately evict the route from the previous edge node.
        broadcast_public_ingress_map_for_edge(&state, old_edge_agent_id).await;
    }

    let mut hydrated = hydrate_routes(&state, vec![updated]).await?;
    let resp = hydrated
        .pop()
        .ok_or_else(|| ApiError::Internal("failed to hydrate updated route".to_string()))?;
    Ok(Json(resp))
}

/// `DELETE /api/public-ingress/routes/{id}`
pub async fn delete_route(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
) -> Result<Json<DeletePublicIngressResponse>, ApiError> {
    let route_id = ObjectId::parse_str(raw_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid route id".to_string()))?;
    let route = state
        .public_ingress
        .find_by_id(route_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("Public ingress route not found".to_string()))?;

    authorize_route_mutation(&state, &auth, &route, false).await?;

    let mut tx = state
        .core
        .db
        .pool()
        .begin()
        .await
        .map_err(map_pg_err)?;

    let tx_res: Result<(PublicIngressRoute, Option<OverlayService>), ApiError> = async {
        let deleted = state
            .public_ingress
            .delete_by_id_tx(&mut tx, route_id)
            .await?
            .ok_or_else(|| ApiError::NotFound("Public ingress route not found".to_string()))?;

        // Delete the backing OverlayService ONLY when it is explicitly marked
        // `ingress_managed == true` and no other Public Ingress route binds it.
        let mut deleted_managed_svc = None;
        if state
            .public_ingress
            .find_by_service_id_tx(&mut tx, deleted.service_id)
            .await?
            .is_none()
            && let Some(svc) = state
                .overlay_services
                .find_by_id_tx(&mut tx, deleted.tenant_id, deleted.service_id)
                .await?
            && svc.ingress_managed
        {
            let sid = svc
                .id
                .ok_or_else(|| ApiError::Internal("overlay service missing _id".to_string()))?;
            let svc_deleted = state
                .overlay_services
                .delete_by_id_and_revision_tx(&mut tx, deleted.tenant_id, sid, svc.revision)
                .await?;
            if !svc_deleted {
                return Err(ApiError::Conflict(
                    "backing overlay service changed concurrently; retry".to_string(),
                ));
            }
            deleted_managed_svc = Some(svc);
        }

        Ok((deleted, deleted_managed_svc))
    }
    .await;

    let (deleted, deleted_managed_svc) = match tx_res {
        Ok(pair) => {
            tx.commit().await.map_err(map_pg_err)?;
            pair
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    // Release the backing VIP ONLY after the delete transaction has committed.
    if let Some(svc) = deleted_managed_svc {
        release_service_vip(&state, &svc).await;
    }

    let _ = state
        .overlay_networks
        .bump_auth_revision(deleted.tenant_id)
        .await;
    broadcast_service_map_for_tenant(&state, deleted.tenant_id).await;
    broadcast_public_ingress_map_for_edge(&state, deleted.edge_agent_id).await;

    Ok(Json(DeletePublicIngressResponse {
        deleted: true,
        id: route_id.to_hex(),
        slug: deleted.slug,
    }))
}

/// `POST /api/agent/self/public-ingress` — agent bearer-token endpoint used by
/// `mh expose --public`, strictly scoped to the calling permanent agent.
pub async fn expose_self_public_ingress(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Json(body): Json<AgentSelfPublicIngressRequest>,
) -> Result<Json<PublicIngressRouteResponse>, ApiError> {
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, &headers).await?;
    let (target_agent, target_node) =
        ensure_permanent_agent_and_node(&state, auth_agent.agent_id, "target").await?;
    let tenant_id = auth_agent.tenant_id;

    let perms = state
        .tenants
        .get_member_permissions(tenant_id, target_agent.owner_user_id)
        .await?;
    let owner_is_admin = permissions::has(perms, permissions::MANAGE_AGENTS)
        || guards::is_platform_admin(&state.core, target_agent.owner_user_id);

    let slug = validate_ingress_slug(body.slug.trim()).map_err(ApiError::BadRequest)?;
    let custom_domain = normalize_optional_domain(body.custom_domain.as_deref())?;
    let ip_allowlist = validate_ip_allowlist(&body.ip_allowlist).map_err(ApiError::BadRequest)?;
    if body.rate_limit_rpm > MAX_RATE_LIMIT_RPM {
        return Err(ApiError::BadRequest(format!(
            "rate_limit_rpm must be <= {MAX_RATE_LIMIT_RPM}"
        )));
    }
    let validated_target = validate_service_target_for_proto(ServiceProto::Tcp, &body.target)
        .map_err(ApiError::BadRequest)?;
    if matches!(validated_target, ServiceTargetModel::Lan { .. }) && !owner_is_admin {
        return Err(ApiError::Forbidden(
            "LAN service exposure requires organization administrator permissions".to_string(),
        ));
    }
    check_gateway_service_support(
        &target_node.name,
        target_agent.capabilities.supports_service_gateway,
    )
    .map_err(ApiError::BadRequest)?;

    let listen_port = body
        .listen_port
        .unwrap_or_else(|| default_listen_port_for_target(&validated_target));
    if listen_port == 0 {
        return Err(ApiError::BadRequest(
            "listen_port must be between 1 and 65535".to_string(),
        ));
    }

    let now = now_ms_truncated();
    let expires_at = resolve_expires_at(now, body.expires_at, body.expires_in_secs)?;
    let (edge_agent, edge_node) = resolve_edge_agent_and_node(
        &state,
        tenant_id,
        body.edge.as_deref(),
        guards::is_platform_admin(&state.core, target_agent.owner_user_id),
    )
    .await?;
    validate_edge_and_domain_consistency(&state, &edge_agent, custom_domain.as_deref())?;
    let edge_agent_id = edge_agent
        .id
        .ok_or_else(|| ApiError::Internal("edge agent missing _id".to_string()))?;
    let edge_node_id = edge_node
        .id
        .ok_or_else(|| ApiError::Internal("edge overlay node missing _id".to_string()))?;

    let display_name = body
        .display_name
        .as_deref()
        .or(body.service_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&slug)
        .to_string();

    // Upsert if `slug` already exists on this calling device/owner; reject if owned elsewhere.
    // NEVER overwrite an arbitrary existing user OverlayService by `service_name`.
    if let Some(mut existing) = state.public_ingress.find_by_slug(&slug).await? {
        if existing.tenant_id != tenant_id {
            return Err(ApiError::Conflict(format!(
                "Public ingress slug '{slug}' is already in use"
            )));
        }
        let existing_route_id = existing
            .id
            .ok_or_else(|| ApiError::Internal("existing public ingress route missing _id".to_string()))?;
        let existing_revision = existing.revision;
        let existing_svc = state
            .overlay_services
            .find_by_id(tenant_id, existing.service_id)
            .await?;
        let caller_owns_route = existing.created_by == target_agent.owner_user_id
            || owner_is_admin
            || existing_svc.as_ref().is_some_and(|s| {
                s.backends
                    .iter()
                    .any(|b| b.gateway_agent_id == auth_agent.agent_id)
            });
        if !caller_owns_route {
            return Err(ApiError::Conflict(format!(
                "Public ingress slug '{slug}' is already owned by another member"
            )));
        }

        // Validate password / access_mode BEFORE any VIP allocation or DB write.
        let mut next_password_hash = existing.password_hash.clone();
        if let Some(pw) = body.password.as_deref().filter(|s| !s.is_empty()) {
            next_password_hash = Some(hash_ingress_password(pw).map_err(ApiError::BadRequest)?);
        }
        match body.access_mode {
            IngressAccessMode::Password => {
                if next_password_hash.is_none() {
                    return Err(ApiError::BadRequest(
                        "password is required when access_mode is 'password'".to_string(),
                    ));
                }
            }
            IngressAccessMode::Public | IngressAccessMode::Account => {
                next_password_hash = None;
            }
        }

        let old_edge_agent_id = existing.edge_agent_id;
        let target_node_id = target_node
            .id
            .ok_or_else(|| ApiError::Internal("target overlay node missing _id".to_string()))?;

        existing.display_name = display_name;
        existing.custom_domain = custom_domain;
        existing.edge_agent_id = edge_agent_id;
        existing.edge_node_id = edge_node_id;
        existing.upstream_scheme = body.upstream_scheme;
        existing.strip_prefix = body.strip_prefix;
        existing.access_mode = body.access_mode;
        existing.password_hash = next_password_hash;
        existing.ip_allowlist = ip_allowlist;
        existing.rate_limit_rpm = body.rate_limit_rpm;
        existing.enabled = true;
        existing.expires_at = expires_at;

        // If the existing backing service is explicitly `ingress_managed`, update
        // it in place inside the transaction. Otherwise allocate a fresh dedicated
        // `ing-<id>` backing service so user-owned OverlayServices are NEVER touched.
        let managed_svc_to_update = existing_svc.filter(|s| s.ingress_managed);
        let mut new_svc_and_guard: Option<(OverlayService, VipLeaseGuard)> = None;
        if managed_svc_to_update.is_none() {
            let network = state.overlay_networks.get_or_create(tenant_id).await?;
            let network_id = network
                .id
                .ok_or_else(|| ApiError::Internal("overlay network missing _id".to_string()))?;
            let (host, vip_v4) =
                allocate_unique_vip(&state, tenant_id, &network, network_id).await?;
            let guard = VipLeaseGuard::new(&state, network_id, host);
            let new_svc_id = ObjectId::new();
            let doc = match build_managed_backing_service_doc(
                tenant_id,
                network_id,
                new_svc_id,
                existing_route_id,
                vip_v4,
                &target_node,
                &target_agent,
                listen_port,
                validated_target.clone(),
                now,
            ) {
                Ok(doc) => doc,
                Err(err) => {
                    guard.release_now().await;
                    return Err(err);
                }
            };
            existing.service_id = new_svc_id;
            new_svc_and_guard = Some((doc, guard));
        }

        let mut tx = match state.core.db.pool().begin().await {
            Ok(tx) => tx,
            Err(e) => {
                if let Some((_, guard)) = new_svc_and_guard {
                    guard.release_now().await;
                }
                return Err(map_pg_err(e).into());
            }
        };

        let write_res: Result<PublicIngressRoute, ApiError> = async {
            if let Some(svc) = managed_svc_to_update {
                let sid = svc
                    .id
                    .ok_or_else(|| ApiError::Internal("overlay service missing _id".to_string()))?;
                let backend = OverlayServiceBackend {
                    gateway_node_id: target_node_id,
                    gateway_agent_id: auth_agent.agent_id,
                    target: validated_target,
                    enabled: true,
                    owner_user_id: Some(target_agent.owner_user_id),
                };
                state
                    .overlay_services
                    .update_backends_and_spec_tx(
                        &mut tx,
                        tenant_id,
                        sid,
                        svc.revision,
                        ServiceProto::Tcp,
                        listen_port,
                        vec![backend],
                    )
                    .await?
                    .ok_or_else(|| {
                        ApiError::Conflict(
                            "backing overlay service changed concurrently; retry".to_string(),
                        )
                    })?;
            } else if let Some((ref doc, _)) = new_svc_and_guard {
                state.overlay_services.insert_tx(&mut tx, doc).await?;
            }

            let updated = state
                .public_ingress
                .update_tx(&mut tx, &existing, existing_revision)
                .await
                .map_err(map_duplicate_ingress_err)?
                .ok_or_else(|| {
                    ApiError::Conflict(
                        "public ingress route changed concurrently; reload and retry".to_string(),
                    )
                })?;
            Ok(updated)
        }
        .await;

        let updated = match write_res {
            Ok(updated) => match tx.commit().await {
                Ok(()) => {
                    if let Some((_, mut guard)) = new_svc_and_guard {
                        guard.disarm();
                    }
                    updated
                }
                Err(e) => {
                    if let Some((_, mut guard)) = new_svc_and_guard {
                        if matches!(e, sqlx::Error::Database(_)) {
                            guard.release_now().await;
                        } else {
                            guard.disarm();
                        }
                    }
                    return Err(map_duplicate_ingress_err(map_pg_err(e)));
                }
            },
            Err(err) => {
                let _ = tx.rollback().await;
                if let Some((_, guard)) = new_svc_and_guard {
                    guard.release_now().await;
                }
                return Err(err);
            }
        };

        let _ = state.overlay_networks.bump_auth_revision(tenant_id).await;
        broadcast_service_map_for_tenant(&state, tenant_id).await;
        broadcast_public_ingress_map_for_edge(&state, updated.edge_agent_id).await;
        if old_edge_agent_id != updated.edge_agent_id {
            broadcast_public_ingress_map_for_edge(&state, old_edge_agent_id).await;
        }

        let mut hydrated = hydrate_routes(&state, vec![updated]).await?;
        let resp = hydrated
            .pop()
            .ok_or_else(|| ApiError::Internal("failed to hydrate updated route".to_string()))?;
        return Ok(Json(resp));
    }

    // Create new route + dedicated immutable `ing-<route_id>` OverlayService
    // (`ingress_managed = true`). Never touch any user service by `service_name`.
    let password_hash = match body.access_mode {
        IngressAccessMode::Password => {
            let pw = body
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::BadRequest(
                        "password is required when access_mode is 'password'".to_string(),
                    )
                })?;
            Some(hash_ingress_password(pw).map_err(ApiError::BadRequest)?)
        }
        IngressAccessMode::Public | IngressAccessMode::Account => None,
    };

    if let Some(ref domain) = custom_domain
        && state.public_ingress.find_by_domain(domain).await?.is_some()
    {
        return Err(ApiError::Conflict(format!(
            "Custom domain '{domain}' is already in use"
        )));
    }

    let route_id = ObjectId::new();
    let service_id = ObjectId::new();
    let network = state.overlay_networks.get_or_create(tenant_id).await?;
    let network_id = network
        .id
        .ok_or_else(|| ApiError::Internal("overlay network missing _id".to_string()))?;
    let (host, vip_v4) = allocate_unique_vip(&state, tenant_id, &network, network_id).await?;
    let mut vip_guard = VipLeaseGuard::new(&state, network_id, host);

    let svc_doc = match build_managed_backing_service_doc(
        tenant_id,
        network_id,
        service_id,
        route_id,
        vip_v4,
        &target_node,
        &target_agent,
        listen_port,
        validated_target,
        now,
    ) {
        Ok(doc) => doc,
        Err(err) => {
            vip_guard.release_now().await;
            return Err(err);
        }
    };

    let draft = PublicIngressRoute {
        id: Some(route_id),
        tenant_id,
        service_id,
        display_name,
        slug,
        custom_domain,
        edge_agent_id,
        edge_node_id,
        upstream_scheme: body.upstream_scheme,
        strip_prefix: body.strip_prefix,
        access_mode: body.access_mode,
        password_hash,
        ip_allowlist,
        rate_limit_rpm: body.rate_limit_rpm,
        enabled: true,
        expires_at,
        requests_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        active_connections: 0,
        last_access_at: None,
        revision: 1,
        created_by: target_agent.owner_user_id,
        created_at: now,
        updated_at: now,
    };

    let mut tx = match state.core.db.pool().begin().await {
        Ok(tx) => tx,
        Err(e) => {
            vip_guard.release_now().await;
            return Err(map_pg_err(e).into());
        }
    };
    let write_res: Result<PublicIngressRoute, ApiError> = async {
        state.overlay_services.insert_tx(&mut tx, &svc_doc).await?;
        let created = state
            .public_ingress
            .create_tx(&mut tx, &draft)
            .await
            .map_err(map_duplicate_ingress_err)?;
        Ok(created)
    }
    .await;

    let created = match write_res {
        Ok(created) => match tx.commit().await {
            Ok(()) => {
                vip_guard.disarm();
                created
            }
            Err(e) => {
                if matches!(e, sqlx::Error::Database(_)) {
                    vip_guard.release_now().await;
                } else {
                    vip_guard.disarm();
                }
                return Err(map_duplicate_ingress_err(map_pg_err(e)));
            }
        },
        Err(err) => {
            let _ = tx.rollback().await;
            vip_guard.release_now().await;
            return Err(err);
        }
    };

    let _ = state.overlay_networks.bump_auth_revision(tenant_id).await;
    broadcast_service_map_for_tenant(&state, tenant_id).await;
    broadcast_public_ingress_map_for_edge(&state, edge_agent_id).await;

    let mut hydrated = hydrate_routes(&state, vec![created]).await?;
    let resp = hydrated
        .pop()
        .ok_or_else(|| ApiError::Internal("failed to hydrate created route".to_string()))?;
    Ok(Json(resp))
}

#[cfg(test)]
mod public_ingress_route_tests {
    use super::*;

    #[test]
    fn multi_edge_consistency_requires_custom_domain_for_non_default_edge() {
        // Default edge allows path-based /s/<slug>/ links without a custom domain.
        assert!(
            validate_edge_and_domain_consistency_pure(true, "isvoro-hk", "isvoro-hk", None).is_ok()
        );
        // Non-default edge WITH custom domain is allowed.
        assert!(
            validate_edge_and_domain_consistency_pure(
                false,
                "isvoro-hk",
                "edge-eu",
                Some("app.example.com")
            )
            .is_ok()
        );
        // Non-default edge WITHOUT custom domain MUST be rejected with clear guidance.
        let err = validate_edge_and_domain_consistency_pure(false, "isvoro-hk", "edge-eu", None)
            .unwrap_err();
        assert!(err.contains("isvoro-hk"), "{err}");
        assert!(err.contains("custom_domain"), "{err}");
    }

    #[test]
    fn expected_revision_optimistic_concurrency_checks() {
        assert_eq!(resolve_expected_revision(None, 5).unwrap(), 5);
        assert_eq!(resolve_expected_revision(Some(5), 5).unwrap(), 5);
        assert!(matches!(
            resolve_expected_revision(Some(4), 5),
            Err(ApiError::Conflict(_))
        ));
        assert!(matches!(
            resolve_expected_revision(Some(-1), 5),
            Err(ApiError::Conflict(_))
        ));
    }

    #[test]
    fn update_request_deserializes_with_and_without_expected_revision() {
        let without: UpdatePublicIngressRequest =
            serde_json::from_str(r#"{"enabled":false}"#).expect("without expected_revision");
        assert_eq!(without.expected_revision, None);
        assert_eq!(without.enabled, Some(false));

        let with: UpdatePublicIngressRequest =
            serde_json::from_str(r#"{"enabled":true,"expected_revision":7}"#)
                .expect("with expected_revision");
        assert_eq!(with.expected_revision, Some(7));
        assert_eq!(with.enabled, Some(true));
    }
}
