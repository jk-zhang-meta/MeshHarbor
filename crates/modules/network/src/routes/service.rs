// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! HTTP routes for Private Service Publishing (`overlay_services`).
//!
//! - Agent self-authenticated routes (`/api/agent/self/services*`):
//!   used by `meshharbord` / `mh expose` / `mh service` on enrolled permanent devices.
//! - Admin/User routes (`/api/overlay/services*`):
//!   used by admins/users (and `--via <node>`) to publish and manage org services.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_core::{ApiError, extractors::auth::AuthUser};
use meshharbor_db::models::overlay_service::{
    OverlayService, OverlayServiceBackend, ServiceProto, ServiceTargetModel, derive_service_v6,
    service_fqdn, validate_service_name, validate_service_target_for_proto,
};
use meshharbor_db::models::role::permissions;
use meshharbor_remote_control::models::{NodeRef, OverlayNode};
use meshharbor_services::dao::base::DaoError;
use serde::{Deserialize, Serialize};

use crate::NetworkState;
use crate::service_registry::{
    ServiceCallerKind, ServiceOp, TenantServiceSnapshot, authorize_service_op,
    broadcast_service_map_for_tenant, check_gateway_service_support,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfExposeServiceRequest {
    pub name: String,
    pub proto: ServiceProto,
    pub listen_port: u16,
    pub target: ServiceTargetModel,
}

#[derive(Debug, Deserialize)]
pub struct AdminExposeServiceRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub name: String,
    pub proto: ServiceProto,
    pub listen_port: u16,
    pub target: ServiceTargetModel,
    #[serde(
        default,
        alias = "gateway",
        alias = "node",
        alias = "node_id",
        alias = "gateway_node_id",
        alias = "agent_id",
        alias = "gateway_agent_id"
    )]
    pub via: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct TenantScopeQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ServiceExposeResponse {
    pub service_id: String,
    pub name: String,
    pub fqdn: String,
    pub vip_v4: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vip_v6: Option<String>,
    pub listen_port: u16,
    pub proto: &'static str,
    pub revision: u64,
}

#[derive(Debug, Serialize)]
pub struct ServiceSummaryResponse {
    pub service_id: String,
    pub name: String,
    pub fqdn: String,
    pub vip_v4: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vip_v6: Option<String>,
    pub listen_port: u16,
    pub proto: &'static str,
    pub gateway_count: usize,
    pub healthy: bool,
    pub revision: u64,
    pub is_local_gateway: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_summary: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ServiceListResponse {
    pub services: Vec<ServiceSummaryResponse>,
}

#[derive(Debug, Serialize)]
pub struct ServiceEndpointResponse {
    pub gateway_node_id: String,
    pub gateway_name: String,
    pub gateway_overlay_ip: String,
    pub enabled: bool,
    pub online: bool,
}

#[derive(Debug, Serialize)]
pub struct ServiceDetailResponse {
    pub service_id: String,
    pub name: String,
    pub fqdn: String,
    pub vip_v4: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vip_v6: Option<String>,
    pub listen_port: u16,
    pub proto: &'static str,
    pub revision: u64,
    pub endpoints: Vec<ServiceEndpointResponse>,
}

#[derive(Debug, Serialize)]
pub struct ServiceRemoveResponse {
    pub removed: bool,
    pub name: String,
}

async fn resolve_agent_caller(
    state: &NetworkState,
    headers: &HeaderMap,
) -> Result<(meshharbor_mod_fleet::auth_agent::AuthAgent, Option<OverlayNode>, bool), ApiError> {
    let agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, headers).await?;
    let grant = meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent.agent_id)
        .await
        .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        agent.agent_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    let node = state
        .overlay_nodes
        .find_live_by_agent(agent.tenant_id, agent.agent_id)
        .await?;
    if grant.is_some() || contained || node.as_ref().is_some_and(|n| n.temporary.is_some()) {
        return Err(ApiError::Forbidden(
            "invited/guest or externally contained (receive-only) devices are forbidden from accessing org services"
                .to_string(),
        ));
    }
    let perms = state
        .tenants
        .get_member_permissions(agent.tenant_id, agent.agent.owner_user_id)
        .await?;
    let owner_is_admin = permissions::has(perms, permissions::MANAGE_AGENTS);
    Ok((agent, node, owner_is_admin))
}

async fn resolve_user_tenant(
    state: &NetworkState,
    auth: &AuthUser,
    headers: &HeaderMap,
    query_tid: Option<&str>,
    body_tid: Option<&str>,
) -> Result<(ObjectId, u64), ApiError> {
    let header_tid = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut chosen: Option<&str> = None;
    for candidate in [
        query_tid.map(str::trim).filter(|s| !s.is_empty()),
        header_tid,
        body_tid.map(str::trim).filter(|s| !s.is_empty()),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(prev) = chosen
            && prev != candidate
        {
            return Err(ApiError::BadRequest(
                "conflicting tenant_id values in request".to_string(),
            ));
        }
        chosen = Some(candidate);
    }

    let tid = match chosen {
        Some(raw) => ObjectId::parse_str(raw)
            .map_err(|_| ApiError::BadRequest("Invalid tenant_id".to_string()))?,
        None => {
            let live: Vec<_> = state
                .tenants
                .find_user_tenants(auth.user_id)
                .await?
                .into_iter()
                .filter(|t| !t.is_archived && t.deleted_at.is_none())
                .collect();
            match live.as_slice() {
                [] => return Err(ApiError::NotAMember),
                [single] => single
                    .id
                    .ok_or_else(|| ApiError::Internal("tenant missing _id".to_string()))?,
                _ => {
                    return Err(ApiError::BadRequest(
                        "tenant_id query parameter or X-Tenant-Id header is required for multi-organization accounts"
                            .to_string(),
                    ));
                }
            }
        }
    };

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
    Ok((tid, perms))
}

async fn tenant_magic_domain(state: &NetworkState, tenant_id: ObjectId) -> Option<String> {
    state
        .tenants
        .find_by_id(tenant_id)
        .await
        .ok()
        .and_then(|t| t.settings.magic_dns_domain)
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
        // Collision with an already-live node or service: do NOT release `host`
        // back into `free_hosts` (leave the poisoned slot drained).
    }
    Err(ApiError::Conflict(
        "could not allocate a collision-free service VIP".to_string(),
    ))
}

fn should_release_vip_on_insert_error(err: &DaoError) -> bool {
    matches!(err, DaoError::DuplicateKey { .. })
}

fn ensure_revision_fenced_deleted(deleted: bool, name: &str) -> Result<(), ApiError> {
    if deleted {
        Ok(())
    } else {
        Err(ApiError::Conflict(format!(
            "service '{name}' changed concurrently; retry"
        )))
    }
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

#[allow(clippy::too_many_arguments)]
async fn publish_or_update_service(
    state: &NetworkState,
    tenant_id: ObjectId,
    caller: &ServiceCallerKind,
    gateway_node: &OverlayNode,
    gateway_agent_id: ObjectId,
    gateway_owner_user_id: Option<ObjectId>,
    gateway_is_temporary: bool,
    gateway_supports_service_gateway: bool,
    raw_name: &str,
    proto: ServiceProto,
    listen_port: u16,
    target: ServiceTargetModel,
) -> Result<ServiceExposeResponse, ApiError> {
    let name = validate_service_name(raw_name.trim()).map_err(ApiError::BadRequest)?;
    if listen_port == 0 {
        return Err(ApiError::BadRequest(
            "listen_port must be between 1 and 65535".to_string(),
        ));
    }
    let target = validate_service_target_for_proto(proto, &target).map_err(ApiError::BadRequest)?;
    let gateway_node_id = gateway_node
        .id
        .ok_or_else(|| ApiError::Internal("gateway overlay node missing _id".to_string()))?;

    let existing = state
        .overlay_services
        .find_by_tenant_and_name(tenant_id, &name)
        .await?;

    if let Some(ref svc) = existing
        && svc.ingress_managed
    {
        return Err(ApiError::Conflict(format!(
            "service '{name}' is managed by a public ingress route and cannot be modified directly"
        )));
    }

    let (existing_owners, caller_is_existing_gateway) = match &existing {
        Some(svc) => (
            svc.backends
                .iter()
                .filter_map(|b| b.owner_user_id)
                .collect::<Vec<_>>(),
            svc.backends
                .iter()
                .any(|b| b.gateway_node_id == gateway_node_id || b.gateway_agent_id == gateway_agent_id),
        ),
        None => (Vec::new(), false),
    };

    authorize_service_op(
        caller,
        &ServiceOp::Publish {
            target: target.clone(),
            via_owner_user_id: gateway_owner_user_id,
            via_is_temporary: gateway_is_temporary,
            existing_owners,
            caller_is_existing_gateway,
        },
    )
    .map_err(ApiError::Forbidden)?;

    check_gateway_service_support(&gateway_node.name, gateway_supports_service_gateway)
        .map_err(ApiError::BadRequest)?;

    let saved = match existing {
        None => {
            let network = state.overlay_networks.get_or_create(tenant_id).await?;
            let network_id = network
                .id
                .ok_or_else(|| ApiError::Internal("overlay network missing _id".to_string()))?;
            let (host, vip_v4) =
                allocate_unique_vip(state, tenant_id, &network, network_id).await?;
            let now = now_ms_truncated();
            let doc = OverlayService {
                id: None,
                tenant_id,
                network_id,
                name: name.clone(),
                vip_v4,
                listen_port,
                proto,
                backends: vec![OverlayServiceBackend {
                    gateway_node_id,
                    gateway_agent_id,
                    target: target.clone(),
                    enabled: true,
                    owner_user_id: gateway_owner_user_id,
                }],
                revision: 1,
                ingress_managed: false,
                created_at: now,
                updated_at: now,
            };
            match state.overlay_services.insert(&doc).await {
                Ok(inserted) => inserted,
                Err(e) => {
                    if should_release_vip_on_insert_error(&e) {
                        let _ = state.overlay_networks.release_host(network_id, host).await;
                        return Err(ApiError::Conflict(format!(
                            "service '{name}' was created concurrently; retry"
                        )));
                    }
                    // Ambiguous DB outcome: never release a newly allocated VIP
                    // when insertion may have already committed.
                    return Err(e.into());
                }
            }
        }
        Some(cur) => {
            let sid = cur
                .id
                .ok_or_else(|| ApiError::Internal("overlay service missing _id".to_string()))?;
            let other_backends_exist = cur.backends.iter().any(|b| {
                b.gateway_node_id != gateway_node_id && b.gateway_agent_id != gateway_agent_id
            });
            let caller_is_admin = matches!(
                caller,
                ServiceCallerKind::Agent {
                    owner_is_admin: true,
                    ..
                } | ServiceCallerKind::User { is_admin: true, .. }
            );
            if other_backends_exist
                && !caller_is_admin
                && (cur.proto != proto || cur.listen_port != listen_port)
            {
                return Err(ApiError::Conflict(format!(
                    "service '{name}' already exists with proto {} port {}",
                    cur.proto.as_str(),
                    cur.listen_port
                )));
            }

            let mut next_backends = cur.backends.clone();
            if let Some(slot) = next_backends.iter_mut().find(|b| {
                b.gateway_node_id == gateway_node_id || b.gateway_agent_id == gateway_agent_id
            }) {
                slot.gateway_node_id = gateway_node_id;
                slot.gateway_agent_id = gateway_agent_id;
                slot.target = target.clone();
                slot.enabled = true;
                slot.owner_user_id = gateway_owner_user_id;
            } else {
                next_backends.push(OverlayServiceBackend {
                    gateway_node_id,
                    gateway_agent_id,
                    target: target.clone(),
                    enabled: true,
                    owner_user_id: gateway_owner_user_id,
                });
            }

            state
                .overlay_services
                .update_backends_and_spec(
                    tenant_id,
                    sid,
                    cur.revision,
                    proto,
                    listen_port,
                    next_backends,
                )
                .await?
                .ok_or_else(|| {
                    ApiError::Conflict(format!(
                        "service '{name}' was updated concurrently; retry"
                    ))
                })?
        }
    };

    let _ = state.overlay_networks.bump_auth_revision(tenant_id).await;
    broadcast_service_map_for_tenant(state, tenant_id).await;

    let domain = tenant_magic_domain(state, tenant_id).await;
    Ok(ServiceExposeResponse {
        service_id: saved.id.map(|id| id.to_hex()).unwrap_or_default(),
        fqdn: service_fqdn(&saved.name, domain.as_deref()),
        vip_v6: derive_service_v6(&saved.vip_v4),
        name: saved.name,
        vip_v4: saved.vip_v4,
        listen_port: saved.listen_port,
        proto: saved.proto.as_str(),
        revision: saved.revision,
    })
}

/// `POST /api/agent/self/services`
pub async fn expose_self(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Json(body): Json<SelfExposeServiceRequest>,
) -> Result<Json<ServiceExposeResponse>, ApiError> {
    let (auth_agent, maybe_node, owner_is_admin) = resolve_agent_caller(&state, &headers).await?;
    let gateway_node = maybe_node.ok_or_else(|| {
        ApiError::Conflict(
            "device has no active overlay node yet; connect to the overlay before exposing services"
                .to_string(),
        )
    })?;

    let caller = ServiceCallerKind::Agent {
        owner_user_id: auth_agent.agent.owner_user_id,
        owner_is_admin,
        gateway_lan_authorized: false,
        is_temporary: false,
    };
    let resp = publish_or_update_service(
        &state,
        auth_agent.tenant_id,
        &caller,
        &gateway_node,
        auth_agent.agent_id,
        Some(auth_agent.agent.owner_user_id),
        false,
        auth_agent.agent.capabilities.supports_service_gateway,
        &body.name,
        body.proto,
        body.listen_port,
        body.target,
    )
    .await?;
    Ok(Json(resp))
}

/// `GET /api/agent/self/services`
pub async fn list_self(
    State(state): State<NetworkState>,
    headers: HeaderMap,
) -> Result<Json<ServiceListResponse>, ApiError> {
    let (auth_agent, maybe_node, _) = resolve_agent_caller(&state, &headers).await?;
    let caller = ServiceCallerKind::Agent {
        owner_user_id: auth_agent.agent.owner_user_id,
        owner_is_admin: false,
        gateway_lan_authorized: false,
        is_temporary: false,
    };
    authorize_service_op(&caller, &ServiceOp::List).map_err(ApiError::Forbidden)?;

    let tid = auth_agent.tenant_id;
    let domain = tenant_magic_domain(&state, tid).await;
    let Some(snapshot) = TenantServiceSnapshot::load(&state, tid)
        .await
        .map_err(ApiError::ServiceUnavailable)?
    else {
        return Ok(Json(ServiceListResponse {
            services: Vec::new(),
        }));
    };

    let viewer = maybe_node.as_ref();
    let caller_node_id = viewer.and_then(|n| n.id);
    let mut rows = Vec::new();

    for svc in &snapshot.services {
        let Some(endpoints) = snapshot.agent_endpoints(svc, viewer) else {
            continue;
        };
        let local_backend = caller_node_id
            .and_then(|nid| TenantServiceSnapshot::find_backend_target_for_node(svc, nid))
            .or_else(|| {
                svc.backends
                    .iter()
                    .find(|b| b.enabled && b.gateway_agent_id == auth_agent.agent_id)
            });
        let is_local_gateway = local_backend.is_some();
        let healthy = endpoints
            .iter()
            .any(|e| e.enabled && e.online && e.gateway_capable);
        rows.push(ServiceSummaryResponse {
            service_id: svc.id.map(|id| id.to_hex()).unwrap_or_default(),
            name: svc.name.clone(),
            fqdn: service_fqdn(&svc.name, domain.as_deref()),
            vip_v6: derive_service_v6(&svc.vip_v4),
            vip_v4: svc.vip_v4.clone(),
            listen_port: svc.listen_port,
            proto: svc.proto.as_str(),
            gateway_count: endpoints.len(),
            healthy,
            revision: svc.revision,
            is_local_gateway,
            // Never leak backend LAN targets to non-gateway consumers.
            target_summary: local_backend.map(|b| b.target.summary()),
        });
    }

    Ok(Json(ServiceListResponse { services: rows }))
}

/// `GET /api/agent/self/services/{name}`
pub async fn get_self(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
) -> Result<Json<ServiceDetailResponse>, ApiError> {
    let (auth_agent, maybe_node, _) = resolve_agent_caller(&state, &headers).await?;
    let caller = ServiceCallerKind::Agent {
        owner_user_id: auth_agent.agent.owner_user_id,
        owner_is_admin: false,
        gateway_lan_authorized: false,
        is_temporary: false,
    };
    authorize_service_op(&caller, &ServiceOp::Inspect).map_err(ApiError::Forbidden)?;

    let name = validate_service_name(raw_name.trim()).map_err(ApiError::BadRequest)?;
    let tid = auth_agent.tenant_id;
    let domain = tenant_magic_domain(&state, tid).await;
    let Some(snapshot) = TenantServiceSnapshot::load(&state, tid)
        .await
        .map_err(ApiError::ServiceUnavailable)?
    else {
        return Err(ApiError::NotFound(format!("service '{name}' not found")));
    };
    let svc = snapshot
        .services
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| ApiError::NotFound(format!("service '{name}' not found")))?;

    let endpoints = snapshot
        .agent_endpoints(svc, maybe_node.as_ref())
        .ok_or_else(|| ApiError::NotFound(format!("service '{name}' not found")))?;

    Ok(Json(ServiceDetailResponse {
        service_id: svc.id.map(|id| id.to_hex()).unwrap_or_default(),
        name: svc.name.clone(),
        fqdn: service_fqdn(&svc.name, domain.as_deref()),
        vip_v6: derive_service_v6(&svc.vip_v4),
        vip_v4: svc.vip_v4.clone(),
        listen_port: svc.listen_port,
        proto: svc.proto.as_str(),
        revision: svc.revision,
        endpoints: endpoints
            .into_iter()
            .map(|e| ServiceEndpointResponse {
                gateway_node_id: e.gateway_node_id.to_hex(),
                gateway_name: e.gateway_name,
                gateway_overlay_ip: e.gateway_overlay_ip,
                enabled: e.enabled,
                online: e.online,
            })
            .collect(),
    }))
}

/// `DELETE /api/agent/self/services/{name}`
pub async fn delete_self(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
) -> Result<Json<ServiceRemoveResponse>, ApiError> {
    let (auth_agent, maybe_node, owner_is_admin) = resolve_agent_caller(&state, &headers).await?;
    let name = validate_service_name(raw_name.trim()).map_err(ApiError::BadRequest)?;
    let tid = auth_agent.tenant_id;

    let svc = state
        .overlay_services
        .find_by_tenant_and_name(tid, &name)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("service '{name}' not found")))?;

    let caller_node_id = maybe_node.as_ref().and_then(|n| n.id);
    let caller_is_gateway_backend = svc.backends.iter().any(|b| {
        b.gateway_agent_id == auth_agent.agent_id
            || caller_node_id.is_some_and(|nid| b.gateway_node_id == nid)
    });
    let existing_owners: Vec<ObjectId> = svc.backends.iter().filter_map(|b| b.owner_user_id).collect();
    let caller = ServiceCallerKind::Agent {
        owner_user_id: auth_agent.agent.owner_user_id,
        owner_is_admin,
        gateway_lan_authorized: false,
        is_temporary: false,
    };
    authorize_service_op(
        &caller,
        &ServiceOp::Delete {
            existing_owners,
            caller_is_gateway_backend,
        },
    )
    .map_err(ApiError::Forbidden)?;

    let remaining_backends: Vec<OverlayServiceBackend> = svc
        .backends
        .iter()
        .filter(|b| {
            b.gateway_agent_id != auth_agent.agent_id
                && caller_node_id.is_none_or(|nid| b.gateway_node_id != nid)
        })
        .cloned()
        .collect();

    if !owner_is_admin
        && caller_is_gateway_backend
        && !remaining_backends.is_empty()
        && remaining_backends
            .iter()
            .any(|b| b.owner_user_id != Some(auth_agent.agent.owner_user_id))
    {
        let sid = svc
            .id
            .ok_or_else(|| ApiError::Internal("overlay service missing _id".to_string()))?;
        state
            .overlay_services
            .update_backends_and_spec(
                tid,
                sid,
                svc.revision,
                svc.proto,
                svc.listen_port,
                remaining_backends,
            )
            .await?
            .ok_or_else(|| {
                ApiError::Conflict(format!(
                    "service '{name}' changed concurrently; retry"
                ))
            })?;
    } else {
        let sid = svc
            .id
            .ok_or_else(|| ApiError::Internal("overlay service missing _id".to_string()))?;
        if let Some(route) = state.public_ingress.find_by_service_id(sid).await? {
            return Err(ApiError::Conflict(format!(
                "service '{name}' is referenced by public ingress route '{}'; delete the public ingress route first",
                route.slug
            )));
        }
        let deleted = state
            .overlay_services
            .delete_by_id_and_revision(tid, sid, svc.revision)
            .await?;
        ensure_revision_fenced_deleted(deleted, &name)?;
        release_service_vip(&state, &svc).await;
    }

    let _ = state.overlay_networks.bump_auth_revision(tid).await;
    broadcast_service_map_for_tenant(&state, tid).await;

    Ok(Json(ServiceRemoveResponse {
        removed: true,
        name,
    }))
}

async fn resolve_via_gateway(
    state: &NetworkState,
    tenant_id: ObjectId,
    via: &str,
) -> Result<(OverlayNode, ObjectId, Option<ObjectId>, bool, bool), ApiError> {
    let trimmed = via.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest(
            "via gateway node id, agent id, or name is required".to_string(),
        ));
    }
    let network = state.overlay_networks.get_or_create(tenant_id).await?;
    let network_id = network
        .id
        .ok_or_else(|| ApiError::Internal("overlay network missing _id".to_string()))?;
    let nodes = state
        .overlay_nodes
        .list_active_in_network(tenant_id, network_id)
        .await?;

    let mut matched_node = if let Ok(oid) = ObjectId::parse_str(trimmed) {
        nodes.into_iter().find(|n| {
            n.id == Some(oid)
                || matches!(n.node_ref, NodeRef::Agent { agent_id } if agent_id == oid)
                || matches!(n.node_ref, NodeRef::TunnelClient { tunnel_client_id } if tunnel_client_id == oid)
        })
    } else {
        nodes
            .into_iter()
            .find(|n| n.name.eq_ignore_ascii_case(trimmed))
    };

    if matched_node.is_none()
        && ObjectId::parse_str(trimmed).is_err()
        && let Ok(agents) = state.fleet.agents.list_all_active_for_tenant(tenant_id).await
        && let Some(agent) = agents
            .into_iter()
            .find(|a| a.name.eq_ignore_ascii_case(trimmed))
        && let Some(aid) = agent.id
    {
        matched_node = state
            .overlay_nodes
            .find_live_by_agent(tenant_id, aid)
            .await?;
    }

    let node = matched_node.ok_or_else(|| {
        ApiError::NotFound(format!("gateway overlay node '{trimmed}' not found"))
    })?;
    let agent_id = match node.node_ref {
        NodeRef::Agent { agent_id } => agent_id,
        NodeRef::TunnelClient { .. } => {
            return Err(ApiError::BadRequest(
                "service gateway must be an enrolled agent device, not a tunnel client"
                    .to_string(),
            ));
        }
    };
    let agent = state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, agent_id)
        .await?;
    let grant = meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        agent_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    let is_temporary = node.temporary.is_some() || grant.is_some() || contained;
    Ok((
        node,
        agent_id,
        Some(agent.owner_user_id),
        is_temporary,
        agent.capabilities.supports_service_gateway,
    ))
}

/// `POST /api/overlay/services`
pub async fn expose_admin(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(query): Query<TenantScopeQuery>,
    Json(body): Json<AdminExposeServiceRequest>,
) -> Result<Json<ServiceExposeResponse>, ApiError> {
    let (tid, perms) = resolve_user_tenant(
        &state,
        &auth,
        &headers,
        query.tenant_id.as_deref(),
        body.tenant_id.as_deref(),
    )
    .await?;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    let is_admin = is_superadmin || permissions::has(perms, permissions::MANAGE_AGENTS);

    let via = body.via.as_deref().unwrap_or("").trim();
    if via.is_empty() {
        return Err(ApiError::BadRequest(
            "via (gateway node id, agent id, or node name) is required".to_string(),
        ));
    }
    let (
        gateway_node,
        gateway_agent_id,
        gateway_owner,
        gateway_is_temporary,
        gateway_supports_service_gateway,
    ) = resolve_via_gateway(&state, tid, via).await?;

    let caller = ServiceCallerKind::User {
        user_id: auth.user_id,
        is_admin,
    };
    let resp = publish_or_update_service(
        &state,
        tid,
        &caller,
        &gateway_node,
        gateway_agent_id,
        gateway_owner,
        gateway_is_temporary && !is_superadmin,
        gateway_supports_service_gateway,
        &body.name,
        body.proto,
        body.listen_port,
        body.target,
    )
    .await?;
    if is_superadmin
        && gateway_is_temporary
        && let Ok(sid) = ObjectId::parse_str(&resp.service_id)
    {
        crate::service_registry::set_service_superadmin_authorized(
            state.core.db.pool(),
            sid,
            true,
        )
        .await?;
        tracing::warn!(
            operator = %auth.user_id,
            service_id = %sid,
            gateway_agent = %gateway_agent_id,
            tenant = %tid,
            "platform superadmin: authorized overlay service on contained/guest gateway"
        );
    }
    Ok(Json(resp))
}

/// `GET /api/overlay/services`
pub async fn list_admin(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(query): Query<TenantScopeQuery>,
) -> Result<Json<ServiceListResponse>, ApiError> {
    let (tid, perms) = resolve_user_tenant(
        &state,
        &auth,
        &headers,
        query.tenant_id.as_deref(),
        None,
    )
    .await?;
    let is_admin = permissions::has(perms, permissions::MANAGE_AGENTS);
    let domain = tenant_magic_domain(&state, tid).await;
    let Some(snapshot) = TenantServiceSnapshot::load(&state, tid)
        .await
        .map_err(ApiError::ServiceUnavailable)?
    else {
        return Ok(Json(ServiceListResponse {
            services: Vec::new(),
        }));
    };

    let services = snapshot
        .services
        .iter()
        .map(|svc| {
            let endpoints = snapshot.visible_endpoints_for(svc, None);
            let healthy = endpoints
                .iter()
                .any(|e| e.enabled && e.online && e.gateway_capable);
            let target_summary = if is_admin {
                svc.backends.first().map(|b| b.target.summary())
            } else {
                svc.backends
                    .iter()
                    .find(|b| b.owner_user_id == Some(auth.user_id))
                    .map(|b| b.target.summary())
            };
            ServiceSummaryResponse {
                service_id: svc.id.map(|id| id.to_hex()).unwrap_or_default(),
                name: svc.name.clone(),
                fqdn: service_fqdn(&svc.name, domain.as_deref()),
                vip_v6: derive_service_v6(&svc.vip_v4),
                vip_v4: svc.vip_v4.clone(),
                listen_port: svc.listen_port,
                proto: svc.proto.as_str(),
                gateway_count: endpoints.len(),
                healthy,
                revision: svc.revision,
                is_local_gateway: false,
                target_summary,
            }
        })
        .collect();

    Ok(Json(ServiceListResponse { services }))
}

/// `GET /api/overlay/services/{name}`
pub async fn get_admin(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(query): Query<TenantScopeQuery>,
    Path(raw_name): Path<String>,
) -> Result<Json<ServiceDetailResponse>, ApiError> {
    let (tid, _) = resolve_user_tenant(
        &state,
        &auth,
        &headers,
        query.tenant_id.as_deref(),
        None,
    )
    .await?;
    let name = validate_service_name(raw_name.trim()).map_err(ApiError::BadRequest)?;
    let domain = tenant_magic_domain(&state, tid).await;
    let Some(snapshot) = TenantServiceSnapshot::load(&state, tid)
        .await
        .map_err(ApiError::ServiceUnavailable)?
    else {
        return Err(ApiError::NotFound(format!("service '{name}' not found")));
    };
    let svc = snapshot
        .services
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| ApiError::NotFound(format!("service '{name}' not found")))?;
    let endpoints = snapshot.visible_endpoints_for(svc, None);

    Ok(Json(ServiceDetailResponse {
        service_id: svc.id.map(|id| id.to_hex()).unwrap_or_default(),
        name: svc.name.clone(),
        fqdn: service_fqdn(&svc.name, domain.as_deref()),
        vip_v6: derive_service_v6(&svc.vip_v4),
        vip_v4: svc.vip_v4.clone(),
        listen_port: svc.listen_port,
        proto: svc.proto.as_str(),
        revision: svc.revision,
        endpoints: endpoints
            .into_iter()
            .map(|e| ServiceEndpointResponse {
                gateway_node_id: e.gateway_node_id.to_hex(),
                gateway_name: e.gateway_name,
                gateway_overlay_ip: e.gateway_overlay_ip,
                enabled: e.enabled,
                online: e.online,
            })
            .collect(),
    }))
}

/// `DELETE /api/overlay/services/{name}`
pub async fn delete_admin(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(query): Query<TenantScopeQuery>,
    Path(raw_name): Path<String>,
) -> Result<Json<ServiceRemoveResponse>, ApiError> {
    let (tid, perms) = resolve_user_tenant(
        &state,
        &auth,
        &headers,
        query.tenant_id.as_deref(),
        None,
    )
    .await?;
    let is_admin = permissions::has(perms, permissions::MANAGE_AGENTS);
    let name = validate_service_name(raw_name.trim()).map_err(ApiError::BadRequest)?;

    let svc = state
        .overlay_services
        .find_by_tenant_and_name(tid, &name)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("service '{name}' not found")))?;

    let existing_owners: Vec<ObjectId> = svc.backends.iter().filter_map(|b| b.owner_user_id).collect();
    let caller = ServiceCallerKind::User {
        user_id: auth.user_id,
        is_admin,
    };
    authorize_service_op(
        &caller,
        &ServiceOp::Delete {
            existing_owners,
            caller_is_gateway_backend: false,
        },
    )
    .map_err(ApiError::Forbidden)?;

    let sid = svc
        .id
        .ok_or_else(|| ApiError::Internal("overlay service missing _id".to_string()))?;
    if let Some(route) = state.public_ingress.find_by_service_id(sid).await? {
        return Err(ApiError::Conflict(format!(
            "service '{name}' is referenced by public ingress route '{}'; delete the public ingress route first",
            route.slug
        )));
    }
    let deleted = state
        .overlay_services
        .delete_by_id_and_revision(tid, sid, svc.revision)
        .await?;
    ensure_revision_fenced_deleted(deleted, &name)?;
    release_service_vip(&state, &svc).await;

    let _ = state.overlay_networks.bump_auth_revision(tid).await;
    broadcast_service_map_for_tenant(&state, tid).await;

    Ok(Json(ServiceRemoveResponse {
        removed: true,
        name,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_proven_duplicate_key_error_releases_newly_allocated_vip() {
        assert!(should_release_vip_on_insert_error(&DaoError::DuplicateKey {
            constraint: Some("uq_overlay_services_tenant_name".into()),
            detail: "Key (tenant_id, name) already exists.".into(),
        }));
        assert!(!should_release_vip_on_insert_error(&DaoError::NotFound));
        assert!(!should_release_vip_on_insert_error(&DaoError::Validation(
            "ambiguous write outcome".into()
        )));
        assert!(!should_release_vip_on_insert_error(&DaoError::Other(
            "bad".into()
        )));
    }

    #[test]
    fn revision_fenced_delete_returns_conflict_when_stale() {
        assert!(ensure_revision_fenced_deleted(true, "pg").is_ok());
        match ensure_revision_fenced_deleted(false, "pg") {
            Err(ApiError::Conflict(msg)) => assert!(msg.contains("pg"), "{msg}"),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }
}
