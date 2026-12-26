// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Private Service Publishing (`overlay_services`) — authorization,
//! per-recipient `OverlayServiceMap` compilation, and 5-layer guest isolation.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use meshharbor_id::{ObjectId, now_ms_truncated};
use ipnet::IpNet;
use meshharbor_core::business_authority::BusinessZone;
use meshharbor_db::models::overlay_service::{
    OverlayService, OverlayServiceBackend, ServiceProto as DbServiceProto, ServiceTargetModel,
};
use meshharbor_remote_control::models::{
    NodeRef, OverlayNode, OverlayPolicy, ProtocolKind,
};
use meshharbor_remote_control::signaling::{
    NetmapService, NetmapServiceEndpoint, ServerMsg, ServiceProto as WireServiceProto,
    ServiceTargetWire,
};
use tracing::{debug, warn};
use tunnel_core::policy::{OverlaySource, evaluate_overlay_ingress};

use crate::NetworkState;
use crate::business_isolation;
use crate::overlay::{AclCtx, load_acl, reachability, resolve_peer_sources_batch, send_to_node};

/// Convert DB [`DbServiceProto`] to wire [`WireServiceProto`].
pub fn db_proto_to_wire(proto: DbServiceProto) -> WireServiceProto {
    match proto {
        DbServiceProto::Tcp => WireServiceProto::Tcp,
        DbServiceProto::Udp => WireServiceProto::Udp,
    }
}

/// Convert DB [`ServiceTargetModel`] to wire [`ServiceTargetWire`].
pub fn db_target_to_wire(target: &ServiceTargetModel) -> ServiceTargetWire {
    match target {
        ServiceTargetModel::Loopback { port, bind_ip } => ServiceTargetWire::Loopback {
            port: *port,
            bind_ip: bind_ip.clone(),
        },
        ServiceTargetModel::UnixSocket { path } => {
            ServiceTargetWire::UnixSocket { path: path.clone() }
        }
        ServiceTargetModel::Lan { host, port } => ServiceTargetWire::Lan {
            host: host.clone(),
            port: *port,
        },
    }
}

/// Ensure a gateway device has advertised `AgentCaps::supports_service_gateway`
/// (i.e. an `overlay-netstack` build with `ServiceIntercept` + `rc:overlay.service_map`).
pub fn check_gateway_service_support(
    gateway_name: &str,
    supports_service_gateway: bool,
) -> Result<(), String> {
    if supports_service_gateway {
        Ok(())
    } else {
        Err(format!(
            "gateway device '{}' does not support overlay service gateway routing; upgrade meshharbord on that device to a build with overlay-netstack service support",
            gateway_name
        ))
    }
}

/// Caller identity for service control-plane authorization checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceCallerKind {
    Agent {
        owner_user_id: ObjectId,
        owner_is_admin: bool,
        gateway_lan_authorized: bool,
        is_temporary: bool,
    },
    User {
        user_id: ObjectId,
        is_admin: bool,
    },
}

/// Operation being authorized in the service control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOp {
    Publish {
        target: ServiceTargetModel,
        via_owner_user_id: Option<ObjectId>,
        via_is_temporary: bool,
        existing_owners: Vec<ObjectId>,
        caller_is_existing_gateway: bool,
    },
    List,
    Inspect,
    Delete {
        existing_owners: Vec<ObjectId>,
        caller_is_gateway_backend: bool,
    },
}

static OVERLAY_SERVICES_SA_COL_READY: tokio::sync::OnceCell<()> =
    tokio::sync::OnceCell::const_new();

/// Idempotently ensure `overlay_services.superadmin_authorized` exists.
/// Writable ONLY by `trusted_superadmin_home` when targeting a contained/guest host.
async fn ensure_overlay_services_sa_col(pool: &sqlx::PgPool) -> Result<(), meshharbor_core::ApiError> {
    OVERLAY_SERVICES_SA_COL_READY
        .get_or_try_init(|| async {
            let mut tx = pool
                .begin()
                .await
                .map_err(meshharbor_services::dao::base::map_pg_err)?;
            sqlx::query(
                "SELECT pg_advisory_xact_lock(hashtext(current_schema() || '.ovl_svc_sa_auth_ddl'))",
            )
            .execute(&mut *tx)
            .await
            .map_err(meshharbor_services::dao::base::map_pg_err)?;
            sqlx::query(
                "ALTER TABLE overlay_services \
                 ADD COLUMN IF NOT EXISTS superadmin_authorized BOOLEAN NOT NULL DEFAULT FALSE",
            )
            .execute(&mut *tx)
            .await
            .map_err(meshharbor_services::dao::base::map_pg_err)?;
            tx.commit()
                .await
                .map_err(meshharbor_services::dao::base::map_pg_err)?;
            Ok::<(), meshharbor_core::ApiError>(())
        })
        .await
        .copied()
}

pub async fn set_service_superadmin_authorized(
    pool: &sqlx::PgPool,
    service_id: ObjectId,
    authorized: bool,
) -> Result<(), meshharbor_core::ApiError> {
    ensure_overlay_services_sa_col(pool).await?;
    sqlx::query("UPDATE overlay_services SET superadmin_authorized = $2 WHERE id = $1")
        .bind(service_id)
        .bind(authorized)
        .execute(pool)
        .await
        .map_err(meshharbor_services::dao::base::map_pg_err)?;
    Ok(())
}

/// Pure authorization verdict for service publish/list/inspect/delete.
///
/// Enforces:
/// 1. Unconditional 5-layer guest isolation (`temporary.is_some()` forbidden
///    from all operations regardless of `OverlayAclMode`).
/// 2. Case A (`Loopback` / `UnixSocket`): allowed for any permanent org member
///    on their own enrolled device, or any org Admin.
/// 3. Case B (`Lan`): allowed only for org Admins (note: personal single-owner
///    org owners are Admins) or explicitly authorized gateways (`lan_expose`).
pub fn authorize_service_op(
    caller: &ServiceCallerKind,
    op: &ServiceOp,
) -> Result<(), String> {
    if matches!(
        caller,
        ServiceCallerKind::Agent {
            is_temporary: true,
            ..
        }
    ) {
        return Err(
            "invited/guest (temporary) devices are forbidden from accessing org services"
                .to_string(),
        );
    }

    match op {
        ServiceOp::List | ServiceOp::Inspect => Ok(()),
        ServiceOp::Publish {
            target,
            via_owner_user_id,
            via_is_temporary,
            existing_owners,
            caller_is_existing_gateway,
        } => {
            if *via_is_temporary {
                return Err(
                    "invited/guest (temporary) devices cannot publish org services".to_string(),
                );
            }
            let (caller_uid, caller_is_admin, lan_authorized) = match caller {
                ServiceCallerKind::Agent {
                    owner_user_id,
                    owner_is_admin,
                    gateway_lan_authorized,
                    ..
                } => (
                    *owner_user_id,
                    *owner_is_admin,
                    *owner_is_admin || *gateway_lan_authorized,
                ),
                ServiceCallerKind::User { user_id, is_admin } => (*user_id, *is_admin, *is_admin),
            };

            if !caller_is_admin
                && let Some(via_owner) = via_owner_user_id
                && *via_owner != caller_uid
            {
                return Err(
                    "only organization administrators can publish services on another member's device"
                        .to_string(),
                );
            }

            // Prevent a non-admin member from hijacking an existing service name owned
            // by a different member's gateway.
            if !caller_is_admin
                && !*caller_is_existing_gateway
                && existing_owners.iter().any(|o| *o != caller_uid)
            {
                return Err(
                    "service name is already owned by another member; only an administrator or service owner may modify it"
                        .to_string(),
                );
            }

            match target {
                ServiceTargetModel::Loopback { .. } | ServiceTargetModel::UnixSocket { .. } => {
                    Ok(())
                }
                ServiceTargetModel::Lan { .. } => {
                    if lan_authorized {
                        Ok(())
                    } else {
                        Err(
                            "LAN service exposure requires organization administrator permissions or explicit gateway authorization"
                                .to_string(),
                        )
                    }
                }
            }
        }
        ServiceOp::Delete {
            existing_owners,
            caller_is_gateway_backend,
        } => match caller {
            ServiceCallerKind::Agent {
                owner_user_id,
                owner_is_admin,
                ..
            } => {
                if *owner_is_admin
                    || *caller_is_gateway_backend
                    || (!existing_owners.is_empty()
                        && existing_owners.iter().all(|o| o == owner_user_id))
                {
                    Ok(())
                } else {
                    Err(
                        "only the owning gateway device or an organization administrator may delete this service"
                            .to_string(),
                    )
                }
            }
            ServiceCallerKind::User { user_id, is_admin } => {
                if *is_admin
                    || (!existing_owners.is_empty()
                        && existing_owners.iter().all(|o| o == user_id))
                {
                    Ok(())
                } else {
                    Err(
                        "only the service owner or an organization administrator may delete this service"
                            .to_string(),
                    )
                }
            }
        },
    }
}

/// Inputs required to compile a per-recipient `ServerMsg::OverlayServiceMap`.
pub struct ServiceCompileContext<'a> {
    pub recipient: &'a OverlayNode,
    pub recipient_src: &'a OverlaySource,
    pub recipient_zone: Option<BusinessZone>,
    pub recipient_rides_lines: bool,
    pub services: &'a [OverlayService],
    pub active_nodes: &'a [OverlayNode],
    pub node_sources: &'a HashMap<ObjectId, OverlaySource>,
    pub node_zones: &'a HashMap<ObjectId, Option<BusinessZone>>,
    pub node_rides_lines: &'a HashMap<ObjectId, bool>,
    pub acl: &'a AclCtx,
    pub iso: business_isolation::Mode,
    pub lines: &'a business_isolation::Lines,
    pub temporary_agent_ids: &'a HashSet<ObjectId>,
    pub management_devices: &'a BTreeSet<ObjectId>,
    pub gateway_capable_agent_ids: &'a HashSet<ObjectId>,
    /// Active (enabled, non-expired) Public Ingress forwarding edges keyed by
    /// `service_id`, each entry storing `(edge_node_id, edge_overlay_ipv4)`.
    /// Only these designated edge overlay IPs are granted ingress access to
    /// ingress-backed services on the target gateway node.
    pub public_ingress_edges: &'a HashMap<ObjectId, Vec<(ObjectId, String)>>,
    pub revision: u64,
    pub now: DateTime<Utc>,
}

fn is_node_temporary(node: &OverlayNode, temporary_agent_ids: &HashSet<ObjectId>) -> bool {
    node.temporary.is_some()
        || matches!(&node.node_ref, NodeRef::Agent { agent_id } if temporary_agent_ids.contains(agent_id))
}

fn rule_covers_service(
    rule: &meshharbor_remote_control::models::OverlayRule,
    gw_ip: IpAddr,
    vip_ip: IpAddr,
    listen_port: u16,
    proto: DbServiceProto,
) -> bool {
    let proto_ok = match rule.proto {
        ProtocolKind::Any => true,
        ProtocolKind::Tcp => proto == DbServiceProto::Tcp,
        ProtocolKind::Udp => proto == DbServiceProto::Udp,
    };
    if !proto_ok {
        return false;
    }
    if !(rule.port_range.low..=rule.port_range.high).contains(&listen_port) {
        return false;
    }
    let Ok(net) = rule.cidr.trim().parse::<IpNet>() else {
        return false;
    };
    net.contains(&vip_ip) || net.contains(&gw_ip)
}

fn acl_allows_service_access(
    policies: &[OverlayPolicy],
    source: &OverlaySource,
    gateway: &OverlayNode,
    svc: &OverlayService,
) -> bool {
    let Some(gw_id) = gateway.id else {
        return false;
    };
    let Ok(gw_ip) = gateway.overlay_ip.parse::<IpAddr>() else {
        return false;
    };
    let Ok(vip_ip) = svc.vip_v4.parse::<IpAddr>() else {
        return false;
    };
    evaluate_overlay_ingress(policies, source, gw_id)
        .iter()
        .any(|rule| rule_covers_service(rule, gw_ip, vip_ip, svc.listen_port, svc.proto))
}

fn personal_ceiling_allows(gateway: &OverlayNode, peer_src: Option<&OverlaySource>) -> bool {
    match gateway.personal_access_owner_id {
        None => true,
        Some(owner) => {
            owner != ObjectId::from_bytes([0; 12])
                && peer_src.and_then(|s| s.owner_user_id) == Some(owner)
        }
    }
}

/// Whether `consumer` may reach service `svc` hosted by `gateway` under:
/// - 5-layer guest isolation (`temporary.is_some()` never allowed)
/// - key authorization
/// - `business_isolation` + `network_zones` strict cross-zone boundaries
/// - personal-device ceiling
/// - `OverlayAclMode::Enforce` policies
#[allow(clippy::too_many_arguments)]
pub fn consumer_can_reach_service_gateway(
    consumer: &OverlayNode,
    consumer_src: Option<&OverlaySource>,
    consumer_zone: Option<BusinessZone>,
    consumer_rides_lines: bool,
    gateway: &OverlayNode,
    gateway_zone: Option<BusinessZone>,
    svc: &OverlayService,
    acl: &AclCtx,
    iso: business_isolation::Mode,
    lines: &business_isolation::Lines,
    temporary_agent_ids: &HashSet<ObjectId>,
    management_devices: &BTreeSet<ObjectId>,
    now: DateTime<Utc>,
) -> bool {
    if crate::overlay::is_management_device(management_devices, &gateway.node_ref)
        && !crate::overlay::is_management_device(management_devices, &consumer.node_ref)
    {
        return false;
    }
    if is_node_temporary(consumer, temporary_agent_ids)
        || is_node_temporary(gateway, temporary_agent_ids)
    {
        return false;
    }
    if !consumer.is_key_authorized_at(now) || !gateway.is_key_authorized_at(now) {
        return false;
    }
    if consumer.id.is_some() && consumer.id == gateway.id {
        return true;
    }

    let zones = lines.zones_for(
        iso,
        consumer,
        consumer_zone,
        gateway,
        gateway_zone,
        consumer_rides_lines,
    );
    if zones.withholds() || zones.restricted_cross_border {
        return false;
    }

    if !personal_ceiling_allows(gateway, consumer_src) {
        return false;
    }

    if acl.enforcing() {
        let Some(src) = consumer_src else {
            return false;
        };
        if !acl_allows_service_access(&acl.policies, src, gateway, svc) {
            return false;
        }
    }

    true
}

/// Compile `ServerMsg::OverlayServiceMap` for a single `recipient` node.
///
/// Guarantees:
/// - Returns `None` if `recipient.temporary.is_some()` (or backed by a temporary
///   invite) or its WireGuard key is revoked/expired — regardless of `OverlayAclMode`.
/// - Filters endpoints against `business_isolation`, `network_zones`, and `OverlayAclMode`.
/// - Populates `endpoint.target` and `service.allowed_source_ips` **ONLY** when
///   `gateway_node_id == recipient.id`.
/// - `allowed_source_ips` NEVER includes any `temporary.is_some()` node, even
///   when `OverlayAclMode::Off`.
pub fn compile_service_map_for_node(ctx: &ServiceCompileContext<'_>) -> Option<ServerMsg> {
    if is_node_temporary(ctx.recipient, ctx.temporary_agent_ids) {
        return None;
    }
    if !ctx.recipient.is_key_authorized_at(ctx.now) {
        return None;
    }
    let recipient_id = ctx.recipient.id?;

    let mut active_by_id: HashMap<ObjectId, &OverlayNode> =
        HashMap::with_capacity(ctx.active_nodes.len());
    for node in ctx.active_nodes {
        let Some(nid) = node.id else { continue };
        if is_node_temporary(node, ctx.temporary_agent_ids) {
            continue;
        }
        if !node.is_key_authorized_at(ctx.now) {
            continue;
        }
        active_by_id.insert(nid, node);
    }

    let mut compiled = Vec::new();
    let active_ids_all: HashSet<ObjectId> = ctx.active_nodes.iter().filter_map(|n| n.id).collect();
    for svc in ctx.services {
        let Some(service_id) = svc.id else { continue };
        let is_ingress_managed = svc.ingress_managed;
        let active_ingress_edges: Vec<(ObjectId, &str)> = ctx
            .public_ingress_edges
            .get(&service_id)
            .map(|edges| {
                edges
                    .iter()
                    .filter(|(edge_nid, edge_ip)| {
                        // Never accept wildcard/CIDR or non-IPv4 entries.
                        if edge_ip.parse::<std::net::Ipv4Addr>().is_err() {
                            return false;
                        }
                        // If the edge node is present in this tenant's node list,
                        // enforce the exact same permanent + key-authorized gate.
                        if active_ids_all.contains(edge_nid) {
                            active_by_id.contains_key(edge_nid)
                        } else {
                            true
                        }
                    })
                    .map(|(edge_nid, edge_ip)| (*edge_nid, edge_ip.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        let recipient_is_designated_ingress_edge = active_ingress_edges
            .iter()
            .any(|(edge_nid, _)| *edge_nid == recipient_id);

        let mut endpoints = Vec::new();
        let mut recipient_is_gateway = false;

        for backend in &svc.backends {
            if !backend.enabled {
                continue;
            }
            let Some(gw_node) = active_by_id.get(&backend.gateway_node_id).copied() else {
                continue;
            };
            let gw_capable = matches!(
                gw_node.node_ref,
                NodeRef::Agent { agent_id }
                    if agent_id == backend.gateway_agent_id
                        && ctx.gateway_capable_agent_ids.contains(&agent_id)
            );
            if !gw_capable {
                continue;
            }
            let is_gw = backend.gateway_node_id == recipient_id;
            if is_gw {
                recipient_is_gateway = true;
            } else if recipient_is_designated_ingress_edge
                && !crate::overlay::is_management_device(ctx.management_devices, &gw_node.node_ref)
            {
                // Designated Edge Ingress forwarding node for an active route
                // receives the overlay VIP -> gateway endpoint mapping so it
                // can dial the service strictly over the encrypted overlay.
            } else if is_ingress_managed {
                // Dedicated ingress-managed backing services are strictly
                // scoped to the target gateway and its designated edge node(s).
                continue;
            } else {
                let gw_zone = if ctx.iso == business_isolation::Mode::Off {
                    None
                } else {
                    ctx.node_zones
                        .get(&backend.gateway_node_id)
                        .copied()
                        .flatten()
                };
                if !consumer_can_reach_service_gateway(
                    ctx.recipient,
                    Some(ctx.recipient_src),
                    ctx.recipient_zone,
                    ctx.recipient_rides_lines,
                    gw_node,
                    gw_zone,
                    svc,
                    ctx.acl,
                    ctx.iso,
                    ctx.lines,
                    ctx.temporary_agent_ids,
                    ctx.management_devices,
                    ctx.now,
                ) {
                    continue;
                }
            }

            endpoints.push(NetmapServiceEndpoint {
                gateway_node_id: backend.gateway_node_id,
                gateway_wg_public_key: gw_node.wg_public_key.clone(),
                gateway_overlay_ip: gw_node.overlay_ip.clone(),
                target: if is_gw {
                    Some(db_target_to_wire(&backend.target))
                } else {
                    None
                },
                enabled: backend.enabled,
            });
        }

        if endpoints.is_empty() {
            continue;
        }

        let allowed_source_ips = if recipient_is_gateway {
            let mut ips = BTreeSet::new();
            // Dedicated ingress-managed services NEVER allow arbitrary overlay
            // peers; only active designated Public Ingress edge overlay IPv4s
            // are permitted on the target gateway's SplitTun.
            if !is_ingress_managed {
                for peer in ctx.active_nodes {
                    let Some(peer_id) = peer.id else { continue };
                    if is_node_temporary(peer, ctx.temporary_agent_ids) {
                        continue;
                    }
                    if !peer.is_key_authorized_at(ctx.now) {
                        continue;
                    }
                    let peer_src = if peer_id == recipient_id {
                        Some(ctx.recipient_src)
                    } else {
                        ctx.node_sources.get(&peer_id)
                    };
                    let peer_zone = if ctx.iso == business_isolation::Mode::Off {
                        None
                    } else if peer_id == recipient_id {
                        ctx.recipient_zone
                    } else {
                        ctx.node_zones.get(&peer_id).copied().flatten()
                    };
                    let peer_rides = if peer_id == recipient_id {
                        ctx.recipient_rides_lines
                    } else {
                        ctx.node_rides_lines
                            .get(&peer_id)
                            .copied()
                            .unwrap_or(false)
                    };
                    if consumer_can_reach_service_gateway(
                        peer,
                        peer_src,
                        peer_zone,
                        peer_rides,
                        ctx.recipient,
                        ctx.recipient_zone,
                        svc,
                        ctx.acl,
                        ctx.iso,
                        ctx.lines,
                        ctx.temporary_agent_ids,
                        ctx.management_devices,
                        ctx.now,
                    ) {
                        ips.insert(peer.overlay_ip.clone());
                    }
                }
            }
            // Public forwarding identities are never management devices.
            if !crate::overlay::is_management_device(
                ctx.management_devices,
                &ctx.recipient.node_ref,
            ) {
                for (_, edge_ip) in &active_ingress_edges {
                    ips.insert((*edge_ip).to_string());
                }
            }
            ips.into_iter().collect()
        } else {
            Vec::new()
        };

        compiled.push(NetmapService {
            service_id,
            name: svc.name.clone(),
            vip_v4: svc.vip_v4.clone(),
            listen_port: svc.listen_port,
            proto: db_proto_to_wire(svc.proto),
            endpoints,
            allowed_source_ips,
            revision: svc.revision,
        });
    }

    Some(ServerMsg::OverlayServiceMap {
        revision: ctx.revision,
        services: compiled,
    })
}

/// Active endpoint snapshot used by HTTP service listing/detail handlers so
/// HTTP visibility and netmap service compilation never drift.
#[derive(Debug, Clone)]
pub struct ResolvedEndpointView {
    pub gateway_node_id: ObjectId,
    pub gateway_agent_id: ObjectId,
    pub gateway_name: String,
    pub gateway_overlay_ip: String,
    pub target: ServiceTargetModel,
    pub enabled: bool,
    pub online: bool,
    pub gateway_capable: bool,
}

/// Loaded tenant snapshot for compiling or inspecting org services.
pub struct TenantServiceSnapshot {
    pub revision: u64,
    pub services: Vec<OverlayService>,
    pub active_nodes: Vec<OverlayNode>,
    pub node_sources: HashMap<ObjectId, OverlaySource>,
    pub node_zones: HashMap<ObjectId, Option<BusinessZone>>,
    pub node_rides_lines: HashMap<ObjectId, bool>,
    pub acl: AclCtx,
    pub iso: business_isolation::Mode,
    pub lines: business_isolation::Lines,
    pub temporary_agent_ids: HashSet<ObjectId>,
    pub management_devices: BTreeSet<ObjectId>,
    pub gateway_capable_agent_ids: HashSet<ObjectId>,
    pub public_ingress_edges: HashMap<ObjectId, Vec<(ObjectId, String)>>,
    pub reach: HashMap<ObjectId, bool>,
    pub now: DateTime<Utc>,
}

async fn load_service_gateway_capable_agents(
    state: &NetworkState,
    tenant_id: ObjectId,
    active_nodes: &[OverlayNode],
) -> Result<HashSet<ObjectId>, String> {
    let mut agent_ids = Vec::new();
    let mut seen = HashSet::new();
    for node in active_nodes {
        if let NodeRef::Agent { agent_id } = node.node_ref
            && seen.insert(agent_id)
        {
            agent_ids.push(agent_id);
        }
    }
    if agent_ids.is_empty() {
        return Ok(HashSet::new());
    }

    let ids: Vec<ObjectId> = sqlx::query_scalar(
        "SELECT id FROM agents \
         WHERE id = ANY($1::text[]) \
           AND tenant_id = $2 \
           AND deleted_at IS NULL \
           AND COALESCE((capabilities->>'supports_service_gateway')::boolean, FALSE) = TRUE",
    )
    .bind(&agent_ids)
    .bind(tenant_id)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(|e| format!("gateway capability check failed: {e}"))?;

    Ok(ids.into_iter().collect())
}

impl TenantServiceSnapshot {
    /// Load all tenant service inputs, failing closed if temporary invite state
    /// cannot be verified.
    pub async fn load(state: &NetworkState, tenant_id: ObjectId) -> Result<Option<Self>, String> {
        let network = state
            .overlay_networks
            .find_for_tenant(tenant_id)
            .await
            .map_err(|e| format!("overlay network read failed: {e}"))?;
        let Some(network) = network else {
            return Ok(None);
        };
        let Some(network_id) = network.id else {
            return Ok(None);
        };
        let management_devices =
            meshharbor_core::grants::management_devices(&state.core, tenant_id)
                .await
                .map_err(|e| format!("management device check failed: {e}"))?
                .unwrap_or_default();
        let mut temporary_agent_ids =
            meshharbor_mod_fleet::device_invite::temporary_agent_ids_in_tenant(
                &state.fleet,
                tenant_id,
            )
            .await
            .map_err(|e| format!("temporary device check failed: {e:?}"))?;
        // External-Access Zero-Trust Containment: treat externally contained
        // (receive-only) devices identically to temporary devices — excluded
        // from org service discovery, consumption, publishing, and gateways.
        let containment = meshharbor_core::containment::contained_agents_in_tenant(
            &state.core,
            tenant_id,
            now_ms_truncated(),
        )
        .await
        .map_err(|e| format!("containment check failed: {e:?}"))?;
        for (aid, fact) in containment {
            if fact.contained {
                temporary_agent_ids.insert(aid);
            }
        }
        let services = state
            .overlay_services
            .list_for_tenant(tenant_id)
            .await
            .map_err(|e| format!("overlay services read failed: {e}"))?;
        let active_nodes = state
            .overlay_nodes
            .list_active_in_network(tenant_id, network_id)
            .await
            .map_err(|e| format!("overlay nodes read failed: {e}"))?;
        let acl = load_acl(state, tenant_id).await;
        let iso = business_isolation::mode(state);
        let lines = business_isolation::lines(state, iso, tenant_id).await;
        let node_sources = resolve_peer_sources_batch(state, tenant_id, &active_nodes).await;
        let node_zones =
            business_isolation::zones_of_batch(state, iso, tenant_id, &active_nodes).await;
        let mut node_rides_lines = HashMap::with_capacity(active_nodes.len());
        for node in &active_nodes {
            if let Some(nid) = node.id {
                node_rides_lines.insert(nid, business_isolation::rides_lines(state, node));
            }
        }
        let reach = reachability(state, &active_nodes).await;
        let gateway_capable_agent_ids =
            load_service_gateway_capable_agents(state, tenant_id, &active_nodes).await?;
        let now = now_ms_truncated();
        let mut public_ingress_edges: HashMap<ObjectId, Vec<(ObjectId, String)>> = HashMap::new();
        let ingress_routes = state
            .public_ingress
            .list_by_tenant(tenant_id)
            .await
            .map_err(|e| format!("public ingress routes read failed: {e}"))?;
        if !ingress_routes.is_empty() {
            let active_by_id: HashMap<ObjectId, &OverlayNode> = active_nodes
                .iter()
                .filter_map(|n| n.id.map(|id| (id, n)))
                .collect();
            let active_by_agent_id: HashMap<ObjectId, &OverlayNode> = active_nodes
                .iter()
                .filter_map(|n| match n.node_ref {
                    NodeRef::Agent { agent_id } => Some((agent_id, n)),
                    _ => None,
                })
                .collect();
            let (default_edge_opt, platform_pool_edges) =
                match crate::public_ingress::list_platform_forwarding_edges(state).await {
                    Ok(Some((def, edges))) => (Some(def), edges),
                    Ok(None) => (None, Vec::new()),
                    Err(e) => {
                        tracing::warn!(
                            tenant = %tenant_id.to_hex(),
                            error = %e,
                            "service_registry: failed to list platform forwarding edges for public ingress"
                        );
                        (None, Vec::new())
                    }
                };
            let default_edge_id = default_edge_opt.as_ref().and_then(|a| a.id);
            for route in ingress_routes {
                if !route.is_active_at(now) {
                    continue;
                }
                // v7.21 — when a same-tenant route binds to the platform global
                // forwarding pool (`route.edge_agent_id == default_edge_id`),
                // every active forwarding edge in that pool needs the backing
                // service VIP route + gateway `allowed_source_ips` entry so
                // regional edges (CN/HK/SG/JP/US/AU/EU) can dial the service
                // directly over the encrypted overlay.
                if default_edge_id == Some(route.edge_agent_id)
                    && default_edge_opt
                        .as_ref()
                        .is_some_and(|d| d.tenant_id == tenant_id)
                {
                    for pool_edge in &platform_pool_edges {
                        let Some(pool_aid) = pool_edge.id else {
                            continue;
                        };
                        let Some(edge_node) = active_by_agent_id.get(&pool_aid) else {
                            continue;
                        };
                        let Some(edge_nid) = edge_node.id else {
                            continue;
                        };
                        if is_node_temporary(edge_node, &temporary_agent_ids)
                            || !edge_node.is_key_authorized_at(now)
                        {
                            continue;
                        }
                        if edge_node.overlay_ip.parse::<std::net::Ipv4Addr>().is_ok() {
                            let entry = public_ingress_edges.entry(route.service_id).or_default();
                            if !entry.iter().any(|(nid, _)| *nid == edge_nid) {
                                entry.push((edge_nid, edge_node.overlay_ip.clone()));
                            }
                        }
                    }
                }
                let edge_ip = if let Some(edge_node) = active_by_id.get(&route.edge_node_id) {
                    if is_node_temporary(edge_node, &temporary_agent_ids)
                        || !edge_node.is_key_authorized_at(now)
                    {
                        continue;
                    }
                    edge_node.overlay_ip.clone()
                } else {
                    match state.overlay_nodes.find_by_id(route.edge_node_id).await {
                        Ok(edge_node)
                            if edge_node.deleted_at.is_none()
                                && edge_node.temporary.is_none()
                                && edge_node.is_key_authorized_at(now) =>
                        {
                            edge_node.overlay_ip
                        }
                        _ => continue,
                    }
                };
                if edge_ip.parse::<std::net::Ipv4Addr>().is_ok() {
                    let entry = public_ingress_edges.entry(route.service_id).or_default();
                    if !entry.iter().any(|(nid, _)| *nid == route.edge_node_id) {
                        entry.push((route.edge_node_id, edge_ip));
                    }
                }
            }
        }
        Ok(Some(Self {
            revision: network.auth_revision.max(1),
            services,
            active_nodes,
            node_sources,
            node_zones,
            node_rides_lines,
            acl,
            iso,
            lines,
            temporary_agent_ids,
            management_devices,
            gateway_capable_agent_ids,
            public_ingress_edges,
            reach,
            now,
        }))
    }

    pub fn compile_for_node(&self, recipient: &OverlayNode) -> Option<ServerMsg> {
        let recipient_id = recipient.id?;
        let recipient_src = self.node_sources.get(&recipient_id).cloned().unwrap_or(
            OverlaySource {
                node_id: recipient_id,
                owner_user_id: None,
                role_ids: Vec::new(),
            },
        );
        let recipient_zone = if self.iso == business_isolation::Mode::Off {
            None
        } else {
            self.node_zones.get(&recipient_id).copied().flatten()
        };
        let recipient_rides_lines = self
            .node_rides_lines
            .get(&recipient_id)
            .copied()
            .unwrap_or(false);
        let ctx = ServiceCompileContext {
            recipient,
            recipient_src: &recipient_src,
            recipient_zone,
            recipient_rides_lines,
            services: &self.services,
            active_nodes: &self.active_nodes,
            node_sources: &self.node_sources,
            node_zones: &self.node_zones,
            node_rides_lines: &self.node_rides_lines,
            acl: &self.acl,
            iso: self.iso,
            lines: &self.lines,
            temporary_agent_ids: &self.temporary_agent_ids,
            management_devices: &self.management_devices,
            gateway_capable_agent_ids: &self.gateway_capable_agent_ids,
            public_ingress_edges: &self.public_ingress_edges,
            revision: self.revision,
            now: self.now,
        };
        compile_service_map_for_node(&ctx)
    }

    /// Agent routes must not fall back to an administrator's view when
    /// a managed caller has no live overlay identity. Keep the legacy
    /// no-node listing for organizations without management devices.
    pub(crate) fn agent_endpoints(
        &self,
        svc: &OverlayService,
        viewer: Option<&OverlayNode>,
    ) -> Option<Vec<ResolvedEndpointView>> {
        if viewer.is_none() && !self.management_devices.is_empty() {
            return None;
        }
        let endpoints = self.visible_endpoints_for(svc, viewer);
        (viewer.is_none() || !endpoints.is_empty()).then_some(endpoints)
    }

    /// Resolve visible endpoints for HTTP views. When `viewer` is `Some(node)`
    /// (agent-self route), filters by zone/ACL/temporary isolation; when `None`
    /// (admin route), returns all permanent live endpoints.
    pub fn visible_endpoints_for(
        &self,
        svc: &OverlayService,
        viewer: Option<&OverlayNode>,
    ) -> Vec<ResolvedEndpointView> {
        let mut active_by_id = HashMap::with_capacity(self.active_nodes.len());
        for node in &self.active_nodes {
            if let Some(nid) = node.id
                && !is_node_temporary(node, &self.temporary_agent_ids)
                && node.is_key_authorized_at(self.now)
            {
                active_by_id.insert(nid, node);
            }
        }

        let viewer_info = viewer.and_then(|v| {
            if is_node_temporary(v, &self.temporary_agent_ids) || !v.is_key_authorized_at(self.now)
            {
                return None;
            }
            let vid = v.id?;
            let v_src = self.node_sources.get(&vid);
            let v_zone = if self.iso == business_isolation::Mode::Off {
                None
            } else {
                self.node_zones.get(&vid).copied().flatten()
            };
            let v_rides = self.node_rides_lines.get(&vid).copied().unwrap_or(false);
            Some((v, vid, v_src, v_zone, v_rides))
        });
        if viewer.is_some() && viewer_info.is_none() {
            return Vec::new();
        }

        let mut out = Vec::new();
        for b in &svc.backends {
            let Some(gw) = active_by_id.get(&b.gateway_node_id).copied() else {
                continue;
            };
            if let Some((v_node, vid, v_src, v_zone, v_rides)) = viewer_info
                && b.gateway_node_id != vid
            {
                if !b.enabled {
                    continue;
                }
                let gw_zone = if self.iso == business_isolation::Mode::Off {
                    None
                } else {
                    self.node_zones.get(&b.gateway_node_id).copied().flatten()
                };
                if !consumer_can_reach_service_gateway(
                    v_node,
                    v_src,
                    v_zone,
                    v_rides,
                    gw,
                    gw_zone,
                    svc,
                    &self.acl,
                    self.iso,
                    &self.lines,
                    &self.temporary_agent_ids,
                    &self.management_devices,
                    self.now,
                ) {
                    continue;
                }
            }
            let gateway_capable = matches!(
                gw.node_ref,
                NodeRef::Agent { agent_id }
                    if agent_id == b.gateway_agent_id
                        && self.gateway_capable_agent_ids.contains(&agent_id)
            );
            let online = gateway_capable
                && self
                    .reach
                    .get(&b.gateway_node_id)
                    .copied()
                    .unwrap_or(false);
            out.push(ResolvedEndpointView {
                gateway_node_id: b.gateway_node_id,
                gateway_agent_id: b.gateway_agent_id,
                gateway_name: gw.name.clone(),
                gateway_overlay_ip: gw.overlay_ip.clone(),
                target: b.target.clone(),
                enabled: b.enabled,
                online,
                gateway_capable,
            });
        }
        out
    }

    pub fn is_node_temporary(&self, node: &OverlayNode) -> bool {
        is_node_temporary(node, &self.temporary_agent_ids)
    }

    pub fn find_backend_target_for_node(
        svc: &OverlayService,
        gateway_node_id: ObjectId,
    ) -> Option<&OverlayServiceBackend> {
        svc.backends
            .iter()
            .find(|b| b.enabled && b.gateway_node_id == gateway_node_id)
    }
}

/// Push `ServerMsg::OverlayServiceMap` to a single permanent joining/re-pushing node.
/// Temporary nodes NEVER receive `OverlayServiceMap`.
pub async fn push_service_map_for_node(state: &NetworkState, node: &OverlayNode) {
    if node.temporary.is_some() {
        return;
    }
    let snapshot = match TenantServiceSnapshot::load(state, node.tenant_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => {
            warn!(tenant_id = %node.tenant_id, %e, "overlay service map push skipped (fail-closed)");
            return;
        }
    };
    let msg = match snapshot.compile_for_node(node) {
        Some(msg) => msg,
        None if snapshot.is_node_temporary(node) && node.temporary.is_none() => {
            // Permanent device transitioned into external containment: wipe any
            // pre-containment cached service map on the agent.
            ServerMsg::OverlayServiceMap {
                revision: snapshot.revision,
                services: Vec::new(),
            }
        }
        None => return,
    };
    send_to_node(state, node, msg).await;
    if !snapshot.is_node_temporary(node)
        && let NodeRef::Agent { agent_id } = node.node_ref
    {
        crate::public_ingress::push_public_ingress_map_on_connect(state, agent_id).await;
    }
}

/// Broadcast updated `ServerMsg::OverlayServiceMap` to all permanent active
/// sockets held by THIS pod for `tenant_id`. Temporary nodes never receive it.
pub async fn broadcast_service_map_for_tenant_local(state: &NetworkState, tenant_id: ObjectId) {
    let snapshot = match TenantServiceSnapshot::load(state, tenant_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => {
            warn!(%tenant_id, %e, "overlay service map local broadcast skipped (fail-closed)");
            return;
        }
    };
    for node in &snapshot.active_nodes {
        if node.temporary.is_some() || !node.is_key_authorized_at(snapshot.now) {
            continue;
        }
        let has_local_socket = match &node.node_ref {
            NodeRef::Agent { agent_id } => state.fleet.rc_hub.is_agent_online(*agent_id),
            NodeRef::TunnelClient { tunnel_client_id } => {
                state.overlay_nodes_by_id.contains_key(tunnel_client_id)
            }
        };
        if !has_local_socket {
            continue;
        }
        if let Some(msg) = snapshot.compile_for_node(node) {
            send_to_node(state, node, msg).await;
        } else if snapshot.is_node_temporary(node) {
            // Permanent device is now externally contained: push an empty map
            // to clear any stale cached tenant services on the daemon.
            send_to_node(
                state,
                node,
                ServerMsg::OverlayServiceMap {
                    revision: snapshot.revision,
                    services: Vec::new(),
                },
            )
            .await;
        }
    }
    debug!(
        %tenant_id,
        revision = snapshot.revision,
        services = snapshot.services.len(),
        "overlay service map local broadcast finished"
    );
}

/// Broadcast updated `ServerMsg::OverlayServiceMap` locally AND fan out
/// cross-pod via `overlay_policy_sync` (`reason: "service_map_updated"`).
pub async fn broadcast_service_map_for_tenant(state: &NetworkState, tenant_id: ObjectId) {
    state
        .overlay_caches
        .tenant_services_empty
        .invalidate(&tenant_id);
    broadcast_service_map_for_tenant_local(state, tenant_id).await;
    let auth_revision = state
        .overlay_networks
        .current_auth_revision(tenant_id)
        .await
        .unwrap_or(1);
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
        state,
        "overlay_policy_sync",
        serde_json::json!({
            "db": state.core.db.name(),
            "tenant_id": tenant_id.to_hex(),
            "auth_revision": auth_revision,
            "reason": "service_map_updated",
        }),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use meshharbor_db::models::overlay_service::{
        validate_service_name, validate_service_target, validate_service_target_for_proto,
    };
    use meshharbor_remote_control::models::{
        AgentStatus, OverlayAclMode, OverlayRule, OverlaySelector, OverlayTarget, PortRange,
        TemporaryMark,
    };

    fn mk_node(
        name: &str,
        ip: &str,
        key_byte: u8,
        temp: Option<TemporaryMark>,
    ) -> OverlayNode {
        let now = now_ms_truncated();
        OverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            temporary: temp,
            id: Some(ObjectId::new()),
            tenant_id: ObjectId::new(),
            node_ref: NodeRef::Agent {
                agent_id: ObjectId::new(),
            },
            network_id: ObjectId::new(),
            machine_id: name.to_string(),
            name: name.to_string(),
            overlay_ip: ip.to_string(),
            wg_public_key: BASE64.encode([key_byte; 32]),
            key_epoch: 0,
            retired_wg_keys: Vec::new(),
            key_issued_at: Some(now),
            key_ttl_secs: None,
            key_expires_at: None,
            key_revoked_at: None,
            reauth_required: false,
            endpoints: Vec::new(),
            lan_endpoints: Vec::new(),
            srflx_endpoints: Vec::new(),
            srflx_nat: None,
            caps: None,
            caps_measured_at: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: true,
            supports_relay_single: true,
            supports_derp: true,
            supports_forced_derp: true,
            supports_server_relay_strategy: true,
            supports_derp_floor: true,
            supports_overlay_echo: true,
            supports_p2pctl: true,
            supports_org_relay: true,
            advertised_routes: Vec::new(),
            approved_routes: Vec::new(),
            is_exit_node: false,
            routes_zone: None,
            route_offer_withheld: None,
            status: AgentStatus::Online,
            last_seen_at: now,
            applied_auth_revision: 0,
            applied_netmap_epoch: 0,
            applied_auth_at: None,
            vpn_role: Default::default(),
            vpn_region: None,
            vpn_region_label: None,
            vpn_public_host: None,
            vpn_flow_port: None,
            vpn_endpoints: vec![],
            vpn_node_secret_config: None,
            vpn_traffic_multiplier: 1.0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    fn mk_temp_mark(inviter: ObjectId) -> TemporaryMark {
        TemporaryMark {
            feature_grants: Vec::new(),
            ssh_port: None,
            invite_id: ObjectId::new(),
            inviter_user_id: inviter,
            allow_role_ids: Vec::new(),
            also_user_ids: Vec::new(),
        }
    }

    fn mk_source(node: &OverlayNode, owner_user_id: ObjectId) -> OverlaySource {
        OverlaySource {
            node_id: node.id.unwrap(),
            owner_user_id: Some(owner_user_id),
            role_ids: Vec::new(),
        }
    }

    fn agent_id_of(node: &OverlayNode) -> ObjectId {
        match node.node_ref {
            NodeRef::Agent { agent_id } => agent_id,
            NodeRef::TunnelClient { tunnel_client_id } => tunnel_client_id,
        }
    }

    #[test]
    fn service_name_dns_label_validation() {
        for ok in ["a", "api", "my-db-1", "a0-b1", &"a".repeat(63)] {
            assert_eq!(validate_service_name(ok), Ok(ok.to_string()), "{ok}");
        }
        for bad in [
            "",
            "-api",
            "api-",
            "MyApi",
            "api_v1",
            "api.svc",
            "api/v1",
            "api 1",
            &"a".repeat(64),
        ] {
            assert!(validate_service_name(bad).is_err(), "{bad} must fail");
        }
    }

    #[test]
    fn service_target_validation_loopback_unix_traversal_and_lan() {
        assert_eq!(
            validate_service_target(&ServiceTargetModel::Loopback {
                port: 8080,
                bind_ip: None,
            })
            .unwrap(),
            ServiceTargetModel::Loopback {
                port: 8080,
                bind_ip: None,
            }
        );
        assert_eq!(
            validate_service_target(&ServiceTargetModel::Loopback {
                port: 8080,
                bind_ip: Some("127.0.0.2".into()),
            })
            .unwrap(),
            ServiceTargetModel::Loopback {
                port: 8080,
                bind_ip: Some("127.0.0.2".into()),
            }
        );
        assert_eq!(
            validate_service_target(&ServiceTargetModel::Loopback {
                port: 8080,
                bind_ip: Some("[::1]".into()),
            })
            .unwrap(),
            ServiceTargetModel::Loopback {
                port: 8080,
                bind_ip: Some("::1".into()),
            }
        );
        assert!(
            validate_service_target(&ServiceTargetModel::Loopback {
                port: 0,
                bind_ip: None,
            })
            .is_err()
        );
        for bad_bind in ["", "   ", "192.168.1.10", "0.0.0.0", "::", "::ffff:127.0.0.1", "localhost"] {
            assert!(
                validate_service_target(&ServiceTargetModel::Loopback {
                    port: 8080,
                    bind_ip: Some(bad_bind.into()),
                })
                .is_err(),
                "bind_ip {bad_bind:?} must fail"
            );
        }

        // UDP + UnixSocket must be rejected while TCP + UnixSocket succeeds.
        assert!(
            validate_service_target_for_proto(
                DbServiceProto::Tcp,
                &ServiceTargetModel::UnixSocket {
                    path: "/var/run/app.sock".into(),
                },
            )
            .is_ok()
        );
        assert!(
            validate_service_target_for_proto(
                DbServiceProto::Udp,
                &ServiceTargetModel::UnixSocket {
                    path: "/var/run/app.sock".into(),
                },
            )
            .is_err()
        );
        assert!(
            validate_service_target_for_proto(
                DbServiceProto::Udp,
                &ServiceTargetModel::Loopback {
                    port: 5353,
                    bind_ip: Some("127.0.0.2".into()),
                },
            )
            .is_ok()
        );
        assert_eq!(
            db_target_to_wire(&ServiceTargetModel::Loopback {
                port: 3000,
                bind_ip: Some("::1".into()),
            }),
            ServiceTargetWire::Loopback {
                port: 3000,
                bind_ip: Some("::1".into()),
            }
        );

        assert!(
            validate_service_target(&ServiceTargetModel::UnixSocket {
                path: "/var/run/app.sock".into(),
            })
            .is_ok()
        );
        assert!(
            validate_service_target(&ServiceTargetModel::UnixSocket {
                path: "/tmp/dir/my..sock".into(),
            })
            .is_ok()
        );
        for bad_sock in [
            "",
            "relative.sock",
            "var/run/app.sock",
            "/var/run/../etc/passwd",
            "/../etc/shadow",
            "/var/run/app.sock\0extra",
            "/",
            "/var/run/",
            "C:\\temp\\app.sock",
        ] {
            assert!(
                validate_service_target(&ServiceTargetModel::UnixSocket {
                    path: bad_sock.into(),
                })
                .is_err(),
                "{bad_sock:?} must fail"
            );
        }

        assert_eq!(
            validate_service_target(&ServiceTargetModel::Lan {
                host: "192.168.1.50".into(),
                port: 5432,
            })
            .unwrap(),
            ServiceTargetModel::Lan {
                host: "192.168.1.50".into(),
                port: 5432,
            }
        );
        assert!(
            validate_service_target(&ServiceTargetModel::Lan {
                host: "printer.lan".into(),
                port: 9100,
            })
            .is_ok()
        );
        assert!(
            validate_service_target(&ServiceTargetModel::Lan {
                host: "[fd00::10]".into(),
                port: 80,
            })
            .is_ok()
        );
        for bad_lan in [
            ("", 80),
            ("   ", 80),
            ("0.0.0.0", 80),
            ("::", 80),
            ("[::]", 80),
            ("0:0:0:0:0:0:0:0", 80),
            ("255.255.255.255", 80),
            ("224.0.0.1", 80),
            ("192.168.1.1:80", 80),
            ("999.999.999.999", 80),
            ("-bad.lan", 80),
            ("bad host", 80),
            ("192.168.1.10", 0),
        ] {
            assert!(
                validate_service_target(&ServiceTargetModel::Lan {
                    host: bad_lan.0.into(),
                    port: bad_lan.1,
                })
                .is_err(),
                "{bad_lan:?} must fail"
            );
        }
    }

    #[test]
    fn authorization_matrix_enforces_permanent_case_a_admin_case_b_and_temporary_denial() {
        let alice = ObjectId::new();
        let bob = ObjectId::new();
        let loopback = ServiceTargetModel::Loopback {
            port: 8080,
            bind_ip: None,
        };
        let unix = ServiceTargetModel::UnixSocket {
            path: "/run/app.sock".into(),
        };
        let lan = ServiceTargetModel::Lan {
            host: "192.168.10.20".into(),
            port: 5432,
        };

        let member_agent = ServiceCallerKind::Agent {
            owner_user_id: alice,
            owner_is_admin: false,
            gateway_lan_authorized: false,
            is_temporary: false,
        };
        let admin_agent = ServiceCallerKind::Agent {
            owner_user_id: alice,
            owner_is_admin: true,
            gateway_lan_authorized: false,
            is_temporary: false,
        };
        let lan_gw_agent = ServiceCallerKind::Agent {
            owner_user_id: alice,
            owner_is_admin: false,
            gateway_lan_authorized: true,
            is_temporary: false,
        };
        let temp_agent = ServiceCallerKind::Agent {
            owner_user_id: alice,
            owner_is_admin: true,
            gateway_lan_authorized: true,
            is_temporary: true,
        };

        // Case A: permanent owner allowed; Case B: non-admin rejected unless admin or lan_expose.
        assert!(
            authorize_service_op(
                &member_agent,
                &ServiceOp::Publish {
                    target: loopback.clone(),
                    via_owner_user_id: Some(alice),
                    via_is_temporary: false,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_ok()
        );
        assert!(
            authorize_service_op(
                &member_agent,
                &ServiceOp::Publish {
                    target: unix.clone(),
                    via_owner_user_id: Some(alice),
                    via_is_temporary: false,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_ok()
        );
        assert!(
            authorize_service_op(
                &member_agent,
                &ServiceOp::Publish {
                    target: lan.clone(),
                    via_owner_user_id: Some(alice),
                    via_is_temporary: false,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_err()
        );
        assert!(
            authorize_service_op(
                &admin_agent,
                &ServiceOp::Publish {
                    target: lan.clone(),
                    via_owner_user_id: Some(bob),
                    via_is_temporary: false,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_ok()
        );
        assert!(
            authorize_service_op(
                &lan_gw_agent,
                &ServiceOp::Publish {
                    target: lan.clone(),
                    via_owner_user_id: Some(alice),
                    via_is_temporary: false,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_ok()
        );

        // Non-admin user cannot publish on someone else's device or expose LAN,
        // while Admin user can publish on any permanent node.
        let member_user = ServiceCallerKind::User {
            user_id: alice,
            is_admin: false,
        };
        let admin_user = ServiceCallerKind::User {
            user_id: bob,
            is_admin: true,
        };
        assert!(
            authorize_service_op(
                &member_user,
                &ServiceOp::Publish {
                    target: loopback.clone(),
                    via_owner_user_id: Some(bob),
                    via_is_temporary: false,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_err()
        );
        assert!(
            authorize_service_op(
                &admin_user,
                &ServiceOp::Publish {
                    target: lan.clone(),
                    via_owner_user_id: Some(alice),
                    via_is_temporary: false,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_ok()
        );

        // Temporary caller is UNCONDITIONALLY rejected on all ops.
        for op in [
            ServiceOp::List,
            ServiceOp::Inspect,
            ServiceOp::Publish {
                target: loopback.clone(),
                via_owner_user_id: Some(alice),
                via_is_temporary: false,
                existing_owners: vec![],
                caller_is_existing_gateway: false,
            },
            ServiceOp::Publish {
                target: lan.clone(),
                via_owner_user_id: Some(alice),
                via_is_temporary: false,
                existing_owners: vec![],
                caller_is_existing_gateway: false,
            },
            ServiceOp::Delete {
                existing_owners: vec![alice],
                caller_is_gateway_backend: true,
            },
        ] {
            assert!(
                authorize_service_op(&temp_agent, &op).is_err(),
                "temporary agent must be denied on {op:?}"
            );
        }

        // Permanent user cannot publish --via a temporary node either.
        assert!(
            authorize_service_op(
                &admin_user,
                &ServiceOp::Publish {
                    target: loopback,
                    via_owner_user_id: Some(alice),
                    via_is_temporary: true,
                    existing_owners: vec![],
                    caller_is_existing_gateway: false,
                },
            )
            .is_err()
        );

        // Delete: owning gateway or admin allowed, non-owner member denied.
        assert!(
            authorize_service_op(
                &member_agent,
                &ServiceOp::Delete {
                    existing_owners: vec![bob],
                    caller_is_gateway_backend: false,
                },
            )
            .is_err()
        );
        assert!(
            authorize_service_op(
                &member_agent,
                &ServiceOp::Delete {
                    existing_owners: vec![bob],
                    caller_is_gateway_backend: true,
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn compile_service_map_enforces_target_redaction_and_five_layer_guest_isolation() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let alice = ObjectId::new();
        let bob = ObjectId::new();

        let mut gw = mk_node("gw", "100.64.0.10", 0x11, None);
        gw.tenant_id = tid;
        gw.network_id = nid;

        let mut consumer = mk_node("consumer", "100.64.0.11", 0x22, None);
        consumer.tenant_id = tid;
        consumer.network_id = nid;

        let mut guest = mk_node("guest", "100.64.0.12", 0x33, Some(mk_temp_mark(alice)));
        guest.tenant_id = tid;
        guest.network_id = nid;

        // Defense-in-depth: even if `temporary` on the OverlayNode wasn't synced yet,
        // `temporary_agent_ids` catches it too.
        let mut guest_by_invite_set = mk_node("guest-stale-row", "100.64.0.13", 0x44, None);
        guest_by_invite_set.tenant_id = tid;
        guest_by_invite_set.network_id = nid;

        let svc = OverlayService {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            network_id: nid,
            name: "internal-erp".into(),
            vip_v4: "100.64.0.50".into(),
            listen_port: 8443,
            proto: DbServiceProto::Tcp,
            backends: vec![OverlayServiceBackend {
                gateway_node_id: gw.id.unwrap(),
                gateway_agent_id: agent_id_of(&gw),
                target: ServiceTargetModel::Lan {
                    host: "192.168.50.100".into(),
                    port: 443,
                },
                enabled: true,
                owner_user_id: Some(alice),
            }],
            revision: 3,
            ingress_managed: false,
            created_at: now,
            updated_at: now,
        };

        let active_nodes = vec![
            gw.clone(),
            consumer.clone(),
            guest.clone(),
            guest_by_invite_set.clone(),
        ];
        let node_sources = HashMap::from([
            (gw.id.unwrap(), mk_source(&gw, alice)),
            (consumer.id.unwrap(), mk_source(&consumer, bob)),
            (guest.id.unwrap(), mk_source(&guest, alice)),
            (
                guest_by_invite_set.id.unwrap(),
                mk_source(&guest_by_invite_set, alice),
            ),
        ]);
        let node_zones = HashMap::new();
        let node_rides_lines = HashMap::new();
        let mut temporary_agent_ids = HashSet::new();
        temporary_agent_ids.insert(agent_id_of(&guest_by_invite_set));

        let acl_off = AclCtx::off();
        let lines_off = business_isolation::Lines::default();
        let gateway_capable = HashSet::from([agent_id_of(&gw)]);
        let empty_ingress = HashMap::new();
        let services = vec![svc];

        // 1. Permanent consumer receives VIP/FQDN/endpoints WITHOUT `target` or `allowed_source_ips`.
        let consumer_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &consumer,
            recipient_src: node_sources.get(&consumer.id.unwrap()).unwrap(),
            recipient_zone: None,
            recipient_rides_lines: false,
            services: &services,
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &acl_off,
            iso: business_isolation::Mode::Off,
            lines: &lines_off,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_ingress,
            revision: 7,
            now,
        })
        .expect("permanent consumer must receive OverlayServiceMap");

        match consumer_msg {
            ServerMsg::OverlayServiceMap { revision, services } => {
                assert_eq!(revision, 7);
                assert_eq!(services.len(), 1);
                let s = &services[0];
                assert_eq!(s.name, "internal-erp");
                assert_eq!(s.vip_v4, "100.64.0.50");
                assert!(
                    s.allowed_source_ips.is_empty(),
                    "consumer must NEVER receive allowed_source_ips"
                );
                assert_eq!(s.endpoints.len(), 1);
                assert!(
                    s.endpoints[0].target.is_none(),
                    "consumer must NEVER receive backend LAN target"
                );
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // 2. Gateway receives its `target` AND `allowed_source_ips` excluding ALL
        //    temporary nodes even when OverlayAclMode::Off.
        let gw_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &gw,
            recipient_src: node_sources.get(&gw.id.unwrap()).unwrap(),
            recipient_zone: None,
            recipient_rides_lines: false,
            services: &services,
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &acl_off,
            iso: business_isolation::Mode::Off,
            lines: &lines_off,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_ingress,
            revision: 7,
            now,
        })
        .expect("gateway must receive OverlayServiceMap");

        match gw_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                let s = &services[0];
                assert_eq!(
                    s.endpoints[0].target,
                    Some(ServiceTargetWire::Lan {
                        host: "192.168.50.100".into(),
                        port: 443,
                    })
                );
                assert_eq!(
                    s.allowed_source_ips,
                    vec!["100.64.0.10".to_string(), "100.64.0.11".to_string()],
                    "temporary guest IPs 100.64.0.12 and 100.64.0.13 must NEVER appear even with ACL=off"
                );
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // 3. Temporary recipients NEVER receive OverlayServiceMap (even with ACL=off).
        assert!(
            compile_service_map_for_node(&ServiceCompileContext {
                recipient: &guest,
                recipient_src: node_sources.get(&guest.id.unwrap()).unwrap(),
                recipient_zone: None,
                recipient_rides_lines: false,
                services: &services,
                active_nodes: &active_nodes,
                node_sources: &node_sources,
                node_zones: &node_zones,
                node_rides_lines: &node_rides_lines,
                acl: &acl_off,
                iso: business_isolation::Mode::Off,
                lines: &lines_off,
                temporary_agent_ids: &temporary_agent_ids,
                management_devices: &BTreeSet::new(),
                gateway_capable_agent_ids: &gateway_capable,
                public_ingress_edges: &empty_ingress,
                revision: 7,
                now,
            })
            .is_none(),
            "temporary recipient must receive NOTHING"
        );
        assert!(
            compile_service_map_for_node(&ServiceCompileContext {
                recipient: &guest_by_invite_set,
                recipient_src: node_sources.get(&guest_by_invite_set.id.unwrap()).unwrap(),
                recipient_zone: None,
                recipient_rides_lines: false,
                services: &services,
                active_nodes: &active_nodes,
                node_sources: &node_sources,
                node_zones: &node_zones,
                node_rides_lines: &node_rides_lines,
                acl: &acl_off,
                iso: business_isolation::Mode::Off,
                lines: &lines_off,
                temporary_agent_ids: &temporary_agent_ids,
                management_devices: &BTreeSet::new(),
                gateway_capable_agent_ids: &gateway_capable,
                public_ingress_edges: &empty_ingress,
                revision: 7,
                now,
            })
            .is_none(),
            "invite-backed temporary recipient must receive NOTHING"
        );
    }

    #[test]
    fn compile_service_map_respects_business_isolation_and_overlay_acl() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let alice = ObjectId::new();
        let bob = ObjectId::new();

        let mut gw = mk_node("gw-ml", "100.64.0.10", 0x11, None);
        gw.tenant_id = tid;
        gw.network_id = nid;

        let mut c_same = mk_node("c-ml", "100.64.0.11", 0x22, None);
        c_same.tenant_id = tid;
        c_same.network_id = nid;

        let mut c_other = mk_node("c-nonml", "100.64.0.12", 0x33, None);
        c_other.tenant_id = tid;
        c_other.network_id = nid;

        let svc = OverlayService {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            network_id: nid,
            name: "lan-db".into(),
            vip_v4: "100.64.0.60".into(),
            listen_port: 5432,
            proto: DbServiceProto::Tcp,
            backends: vec![OverlayServiceBackend {
                gateway_node_id: gw.id.unwrap(),
                gateway_agent_id: agent_id_of(&gw),
                target: ServiceTargetModel::Lan {
                    host: "10.1.2.3".into(),
                    port: 5432,
                },
                enabled: true,
                owner_user_id: Some(alice),
            }],
            revision: 1,
            ingress_managed: false,
            created_at: now,
            updated_at: now,
        };

        let active_nodes = vec![gw.clone(), c_same.clone(), c_other.clone()];
        let node_sources = HashMap::from([
            (gw.id.unwrap(), mk_source(&gw, alice)),
            (c_same.id.unwrap(), mk_source(&c_same, alice)),
            (c_other.id.unwrap(), mk_source(&c_other, bob)),
        ]);
        let node_zones = HashMap::from([
            (gw.id.unwrap(), Some(BusinessZone::Mainland)),
            (c_same.id.unwrap(), Some(BusinessZone::Mainland)),
            (c_other.id.unwrap(), Some(BusinessZone::NonMainland)),
        ]);
        let node_rides_lines = HashMap::new();
        let temporary_agent_ids = HashSet::new();
        let gateway_capable = HashSet::from([agent_id_of(&gw)]);
        let lines = business_isolation::Lines::default();
        let empty_ingress = HashMap::new();

        // Enforce ACL: only `alice` may reach `svc.vip_v4/32` port 5432 TCP.
        let acl_enforce = AclCtx {
            mode: OverlayAclMode::Enforce,
            policies: vec![OverlayPolicy {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                name: "allow-alice-db".into(),
                enabled: true,
                sources: vec![OverlaySelector::UserId { user_id: alice }],
                via: vec![OverlayTarget::NodeId {
                    node_id: gw.id.unwrap(),
                }],
                destinations: vec![OverlayRule {
                    expires_at_ms: None,
                    cidr: "100.64.0.60/32".into(),
                    port_range: PortRange {
                        low: 5432,
                        high: 5432,
                    },
                    proto: ProtocolKind::Tcp,
                }],
                created_at: now,
                updated_at: now,
                deleted_at: None,
            }],
        };

        // Cross-zone consumer `c_other` must NOT see `gw` under BusinessIsolation::Enforce.
        let other_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &c_other,
            recipient_src: node_sources.get(&c_other.id.unwrap()).unwrap(),
            recipient_zone: Some(BusinessZone::NonMainland),
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &acl_enforce,
            iso: business_isolation::Mode::Enforce,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_ingress,
            revision: 9,
            now,
        })
        .unwrap();
        match other_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert!(services.is_empty(), "cross-zone endpoint must be withheld");
            }
            _ => unreachable!(),
        }

        // Same-zone consumer `c_same` allowed by ACL sees the service.
        let same_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &c_same,
            recipient_src: node_sources.get(&c_same.id.unwrap()).unwrap(),
            recipient_zone: Some(BusinessZone::Mainland),
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &acl_enforce,
            iso: business_isolation::Mode::Enforce,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_ingress,
            revision: 9,
            now,
        })
        .unwrap();
        match same_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(services.len(), 1);
            }
            _ => unreachable!(),
        }

        // Gateway `allowed_source_ips` excludes `c_other` (zone + ACL).
        let gw_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &gw,
            recipient_src: node_sources.get(&gw.id.unwrap()).unwrap(),
            recipient_zone: Some(BusinessZone::Mainland),
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &acl_enforce,
            iso: business_isolation::Mode::Enforce,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_ingress,
            revision: 9,
            now,
        })
        .unwrap();
        match gw_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(
                    services[0].allowed_source_ips,
                    vec!["100.64.0.10".to_string(), "100.64.0.11".to_string()]
                );
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn gateway_capability_gating_excludes_unsupported_or_downgraded_gateways() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let alice = ObjectId::new();

        let mut gw_ok = mk_node("gw-ok", "100.64.0.10", 0x11, None);
        gw_ok.tenant_id = tid;
        gw_ok.network_id = nid;

        let mut gw_old = mk_node("gw-old", "100.64.0.11", 0x22, None);
        gw_old.tenant_id = tid;
        gw_old.network_id = nid;

        let mut consumer = mk_node("consumer", "100.64.0.12", 0x33, None);
        consumer.tenant_id = tid;
        consumer.network_id = nid;

        assert!(check_gateway_service_support("gw-ok", true).is_ok());
        let err = check_gateway_service_support("gw-old", false).unwrap_err();
        assert!(err.contains("upgrade"), "{err}");

        let svc = OverlayService {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            network_id: nid,
            name: "pg".into(),
            vip_v4: "100.64.0.50".into(),
            listen_port: 5432,
            proto: DbServiceProto::Tcp,
            backends: vec![
                OverlayServiceBackend {
                    gateway_node_id: gw_ok.id.unwrap(),
                    gateway_agent_id: agent_id_of(&gw_ok),
                    target: ServiceTargetModel::Loopback {
                        port: 5432,
                        bind_ip: None,
                    },
                    enabled: true,
                    owner_user_id: Some(alice),
                },
                OverlayServiceBackend {
                    gateway_node_id: gw_old.id.unwrap(),
                    gateway_agent_id: agent_id_of(&gw_old),
                    target: ServiceTargetModel::Loopback {
                        port: 5432,
                        bind_ip: Some("127.0.0.2".into()),
                    },
                    enabled: true,
                    owner_user_id: Some(alice),
                },
            ],
            revision: 1,
            ingress_managed: false,
            created_at: now,
            updated_at: now,
        };

        let active_nodes = vec![gw_ok.clone(), gw_old.clone(), consumer.clone()];
        let node_sources = HashMap::from([
            (gw_ok.id.unwrap(), mk_source(&gw_ok, alice)),
            (gw_old.id.unwrap(), mk_source(&gw_old, alice)),
            (consumer.id.unwrap(), mk_source(&consumer, alice)),
        ]);
        let node_zones = HashMap::new();
        let node_rides_lines = HashMap::new();
        let temporary_agent_ids = HashSet::new();
        let acl_off = AclCtx::off();
        let lines_off = business_isolation::Lines::default();
        let reach = HashMap::from([
            (gw_ok.id.unwrap(), true),
            (gw_old.id.unwrap(), true),
            (consumer.id.unwrap(), true),
        ]);

        // Initial rolling state: only `gw_ok` supports service gateway.
        let mut snap = TenantServiceSnapshot {
            revision: 2,
            services: vec![svc.clone()],
            active_nodes: active_nodes.clone(),
            node_sources: node_sources.clone(),
            node_zones,
            node_rides_lines,
            acl: acl_off,
            iso: business_isolation::Mode::Off,
            lines: lines_off,
            temporary_agent_ids,
            management_devices: BTreeSet::new(),
            gateway_capable_agent_ids: HashSet::from([agent_id_of(&gw_ok)]),
            public_ingress_edges: HashMap::new(),
            reach,
            now,
        };

        // `compile_for_node` advertises ONLY `gw_ok`.
        match snap.compile_for_node(&consumer).unwrap() {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(services.len(), 1);
                assert_eq!(services[0].endpoints.len(), 1);
                assert_eq!(services[0].endpoints[0].gateway_node_id, gw_ok.id.unwrap());
            }
            _ => unreachable!(),
        }
        // `visible_endpoints_for` (get_self / get_admin) marks `gw_ok` online and `gw_old` offline/ineligible.
        let self_views = snap.visible_endpoints_for(&svc, Some(&consumer));
        assert_eq!(self_views.len(), 2);
        assert!(self_views[0].online && self_views[0].gateway_capable);
        assert!(!self_views[1].online && !self_views[1].gateway_capable);

        let admin_views = snap.visible_endpoints_for(&svc, None);
        assert!(admin_views[0].online && admin_views[0].gateway_capable);
        assert!(!admin_views[1].online && !admin_views[1].gateway_capable);

        // Manager protection follows the physical gateway, including for
        // consumers with the same owner and designated public ingress edges.
        assert!(snap.agent_endpoints(&svc, None).is_some());
        snap.management_devices.insert(agent_id_of(&gw_ok));
        assert!(snap.agent_endpoints(&svc, None).is_none());
        assert_eq!(snap.visible_endpoints_for(&svc, None).len(), 2);
        assert!(snap.agent_endpoints(&svc, Some(&gw_ok)).is_some());
        snap.public_ingress_edges.insert(
            svc.id.unwrap(),
            vec![(consumer.id.unwrap(), consumer.overlay_ip.clone())],
        );
        let ServerMsg::OverlayServiceMap { services, .. } =
            snap.compile_for_node(&consumer).unwrap()
        else {
            unreachable!()
        };
        assert!(services.is_empty());
        assert!(
            snap.visible_endpoints_for(&svc, Some(&consumer))
                .iter()
                .all(|b| b.gateway_node_id != gw_ok.id.unwrap())
        );
        let ServerMsg::OverlayServiceMap { services, .. } = snap.compile_for_node(&gw_ok).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(services[0].allowed_source_ips, [gw_ok.overlay_ip.clone()]);
        snap.public_ingress_edges.clear();
        snap.management_devices.insert(agent_id_of(&consumer));
        let ServerMsg::OverlayServiceMap { services, .. } =
            snap.compile_for_node(&consumer).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(services[0].endpoints[0].gateway_node_id, gw_ok.id.unwrap());
        snap.management_devices.clear();

        // Simulate `gw_ok` downgrading (`supports_service_gateway = false`):
        snap.gateway_capable_agent_ids.clear();
        match snap.compile_for_node(&consumer).unwrap() {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert!(
                    services.is_empty(),
                    "downgraded gateway must not be advertised in OverlayServiceMap"
                );
            }
            _ => unreachable!(),
        }
        let after_downgrade_self = snap.visible_endpoints_for(&svc, Some(&consumer));
        assert!(after_downgrade_self.iter().all(|e| !e.online && !e.gateway_capable));
        let after_downgrade_admin = snap.visible_endpoints_for(&svc, None);
        assert!(after_downgrade_admin.iter().all(|e| !e.online && !e.gateway_capable));
    }

    #[test]
    fn public_ingress_allows_only_designated_edge_overlay_ip_on_target_gateway() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let alice = ObjectId::new();
        let bob = ObjectId::new();

        let mut target_gw = mk_node("siat63", "100.65.72.13", 0x11, None);
        target_gw.tenant_id = tid;
        target_gw.network_id = nid;

        let mut edge = mk_node("isvoro-hk", "100.65.72.2", 0x22, None);
        edge.tenant_id = tid;
        edge.network_id = nid;

        let mut other_peer = mk_node("laptop", "100.65.72.19", 0x33, None);
        other_peer.tenant_id = tid;
        other_peer.network_id = nid;

        let mut guest = mk_node("guest", "100.65.72.20", 0x44, Some(mk_temp_mark(alice)));
        guest.tenant_id = tid;
        guest.network_id = nid;

        let svc_id = ObjectId::new();
        let route_id = ObjectId::new();
        let svc = OverlayService {
            id: Some(svc_id),
            tenant_id: tid,
            network_id: nid,
            name: meshharbor_db::models::public_ingress::ingress_backing_service_name(route_id),
            vip_v4: "100.65.72.41".into(),
            listen_port: 8888,
            proto: DbServiceProto::Tcp,
            backends: vec![OverlayServiceBackend {
                gateway_node_id: target_gw.id.unwrap(),
                gateway_agent_id: agent_id_of(&target_gw),
                target: ServiceTargetModel::Loopback {
                    port: 8888,
                    bind_ip: None,
                },
                enabled: true,
                owner_user_id: Some(alice),
            }],
            revision: 1,
            ingress_managed: true,
            created_at: now,
            updated_at: now,
        };

        let active_nodes = vec![
            target_gw.clone(),
            edge.clone(),
            other_peer.clone(),
            guest.clone(),
        ];
        let node_sources = HashMap::from([
            (target_gw.id.unwrap(), mk_source(&target_gw, alice)),
            (edge.id.unwrap(), mk_source(&edge, bob)),
            (other_peer.id.unwrap(), mk_source(&other_peer, bob)),
            (guest.id.unwrap(), mk_source(&guest, alice)),
        ]);
        // Deliberately place target_gw in Mainland and edge in NonMainland with
        // Enforce isolation + Enforce ACL to prove ONLY the explicitly designated
        // edge overlay IP is admitted for the active Public Ingress route.
        let node_zones = HashMap::from([
            (target_gw.id.unwrap(), Some(BusinessZone::Mainland)),
            (edge.id.unwrap(), Some(BusinessZone::NonMainland)),
            (other_peer.id.unwrap(), Some(BusinessZone::Mainland)),
        ]);
        let node_rides_lines = HashMap::new();
        let temporary_agent_ids = HashSet::new();
        let gateway_capable = HashSet::from([agent_id_of(&target_gw)]);
        let acl_enforce = AclCtx {
            mode: OverlayAclMode::Enforce,
            policies: Vec::new(),
        };
        let lines = business_isolation::Lines::default();
        let ingress_edges = HashMap::from([(
            svc_id,
            vec![
                (edge.id.unwrap(), edge.overlay_ip.clone()),
                // Wildcard/CIDR or temporary edge must be rejected fail-closed!
                (ObjectId::new(), "0.0.0.0/0".to_string()),
                (guest.id.unwrap(), guest.overlay_ip.clone()),
            ],
        )]);

        // 1. Target gateway allows ONLY `100.65.72.2` (edge_node), NEVER other_peer, guest, or wildcard.
        let gw_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &target_gw,
            recipient_src: node_sources.get(&target_gw.id.unwrap()).unwrap(),
            recipient_zone: Some(BusinessZone::Mainland),
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &acl_enforce,
            iso: business_isolation::Mode::Enforce,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &ingress_edges,
            revision: 12,
            now,
        })
        .unwrap();
        match gw_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(services.len(), 1);
                assert_eq!(
                    services[0].allowed_source_ips,
                    vec!["100.65.72.2".to_string()],
                    "target gateway must permit ONLY the designated edge overlay IPv4"
                );
                assert!(services[0].endpoints[0].target.is_some());
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // 2. Designated edge node receives VIP -> target_gw mapping (without backend target or allowed_source_ips).
        let edge_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &edge,
            recipient_src: node_sources.get(&edge.id.unwrap()).unwrap(),
            recipient_zone: Some(BusinessZone::NonMainland),
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &acl_enforce,
            iso: business_isolation::Mode::Enforce,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &ingress_edges,
            revision: 12,
            now,
        })
        .unwrap();
        match edge_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(services.len(), 1);
                assert_eq!(services[0].vip_v4, "100.65.72.41");
                assert!(services[0].allowed_source_ips.is_empty());
                assert!(services[0].endpoints[0].target.is_none());
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // 3. Unrelated peer (even in same zone with ACL=off) NEVER receives `ing-*` service.
        let other_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &other_peer,
            recipient_src: node_sources.get(&other_peer.id.unwrap()).unwrap(),
            recipient_zone: Some(BusinessZone::Mainland),
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &AclCtx::off(),
            iso: business_isolation::Mode::Off,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &ingress_edges,
            revision: 12,
            now,
        })
        .unwrap();
        match other_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert!(
                    services.is_empty(),
                    "unrelated peer must never see dedicated ing-* service"
                );
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // 4. When route is disabled/expired (absent from public_ingress_edges), gateway permits ZERO peers.
        let empty_edges = HashMap::new();
        let disabled_gw_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &target_gw,
            recipient_src: node_sources.get(&target_gw.id.unwrap()).unwrap(),
            recipient_zone: Some(BusinessZone::Mainland),
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &AclCtx::off(),
            iso: business_isolation::Mode::Off,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_edges,
            revision: 13,
            now,
        })
        .unwrap();
        match disabled_gw_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(services.len(), 1);
                assert!(
                    services[0].allowed_source_ips.is_empty(),
                    "disabled/expired ingress route must allow ZERO source IPs"
                );
            }
            other => panic!("unexpected msg: {other:?}"),
        }
    }

    #[test]
    fn private_service_named_ing_prefix_is_not_treated_as_ingress_managed() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let alice = ObjectId::new();
        let bob = ObjectId::new();

        let mut gw = mk_node("gw", "100.65.72.10", 0x11, None);
        gw.tenant_id = tid;
        gw.network_id = nid;

        let mut peer = mk_node("peer", "100.65.72.11", 0x22, None);
        peer.tenant_id = tid;
        peer.network_id = nid;

        let private_ing_svc = OverlayService {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            network_id: nid,
            name: "ing-my-private-api".into(),
            vip_v4: "100.65.72.55".into(),
            listen_port: 8080,
            proto: DbServiceProto::Tcp,
            backends: vec![OverlayServiceBackend {
                gateway_node_id: gw.id.unwrap(),
                gateway_agent_id: agent_id_of(&gw),
                target: ServiceTargetModel::Loopback {
                    port: 8080,
                    bind_ip: None,
                },
                enabled: true,
                owner_user_id: Some(alice),
            }],
            revision: 1,
            ingress_managed: false,
            created_at: now,
            updated_at: now,
        };

        let active_nodes = vec![gw.clone(), peer.clone()];
        let node_sources = HashMap::from([
            (gw.id.unwrap(), mk_source(&gw, alice)),
            (peer.id.unwrap(), mk_source(&peer, bob)),
        ]);
        let node_zones = HashMap::new();
        let node_rides_lines = HashMap::new();
        let temporary_agent_ids = HashSet::new();
        let gateway_capable = HashSet::from([agent_id_of(&gw)]);
        let empty_edges = HashMap::new();
        let lines = business_isolation::Lines::default();

        // Ordinary consumer MUST still see private `ing-*` service when `ingress_managed == false`.
        let peer_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &peer,
            recipient_src: node_sources.get(&peer.id.unwrap()).unwrap(),
            recipient_zone: None,
            recipient_rides_lines: false,
            services: std::slice::from_ref(&private_ing_svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &AclCtx::off(),
            iso: business_isolation::Mode::Off,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_edges,
            revision: 14,
            now,
        })
        .unwrap();
        match peer_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(services.len(), 1, "private ing-* service must remain visible to peers");
                assert_eq!(services[0].name, "ing-my-private-api");
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // Gateway MUST still permit ordinary peers on private `ing-*` service.
        let gw_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &gw,
            recipient_src: node_sources.get(&gw.id.unwrap()).unwrap(),
            recipient_zone: None,
            recipient_rides_lines: false,
            services: std::slice::from_ref(&private_ing_svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &AclCtx::off(),
            iso: business_isolation::Mode::Off,
            lines: &lines,
            temporary_agent_ids: &temporary_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_edges,
            revision: 14,
            now,
        })
        .unwrap();
        match gw_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(
                    services[0].allowed_source_ips,
                    vec!["100.65.72.10".to_string(), "100.65.72.11".to_string()],
                    "private ing-* service must retain ordinary overlay peer access"
                );
            }
            other => panic!("unexpected msg: {other:?}"),
        }
    }

    #[test]
    fn external_contained_permanent_agent_is_excluded_from_service_maps_and_allowed_sources() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let alice = ObjectId::new();

        let mut gw = mk_node("gw", "100.65.73.10", 0x31, None);
        gw.tenant_id = tid;
        gw.network_id = nid;

        let mut trusted = mk_node("trusted", "100.65.73.11", 0x32, None);
        trusted.tenant_id = tid;
        trusted.network_id = nid;

        // Permanent node (`temporary: None`) whose agent_id is externally contained.
        let mut contained = mk_node("shared-box", "100.65.73.12", 0x33, None);
        contained.tenant_id = tid;
        contained.network_id = nid;

        let svc = OverlayService {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            network_id: nid,
            name: "internal-db".into(),
            vip_v4: "100.65.73.55".into(),
            listen_port: 5432,
            proto: DbServiceProto::Tcp,
            backends: vec![OverlayServiceBackend {
                gateway_node_id: gw.id.unwrap(),
                gateway_agent_id: agent_id_of(&gw),
                target: ServiceTargetModel::Loopback {
                    port: 5432,
                    bind_ip: None,
                },
                enabled: true,
                owner_user_id: Some(alice),
            }],
            revision: 1,
            ingress_managed: false,
            created_at: now,
            updated_at: now,
        };

        let active_nodes = vec![gw.clone(), trusted.clone(), contained.clone()];
        let node_sources = HashMap::from([
            (gw.id.unwrap(), mk_source(&gw, alice)),
            (trusted.id.unwrap(), mk_source(&trusted, alice)),
            (contained.id.unwrap(), mk_source(&contained, alice)),
        ]);
        let node_zones = HashMap::new();
        let node_rides_lines = HashMap::new();
        // Contained agent IDs are unioned into `temporary_agent_ids` by `TenantServiceSnapshot::load`.
        let restricted_agent_ids = HashSet::from([agent_id_of(&contained)]);
        let gateway_capable = HashSet::from([agent_id_of(&gw)]);
        let empty_edges = HashMap::new();
        let lines = business_isolation::Lines::default();

        // 1. Contained node receives NO compiled service map (discovers ZERO tenant services).
        let contained_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &contained,
            recipient_src: node_sources.get(&contained.id.unwrap()).unwrap(),
            recipient_zone: None,
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &AclCtx::off(),
            iso: business_isolation::Mode::Off,
            lines: &lines,
            temporary_agent_ids: &restricted_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_edges,
            revision: 15,
            now,
        });
        assert!(
            contained_msg.is_none(),
            "externally contained node must receive NO compiled org service map"
        );

        // 2. Gateway's `allowed_source_ips` includes gw + trusted, NEVER contained.
        let gw_msg = compile_service_map_for_node(&ServiceCompileContext {
            recipient: &gw,
            recipient_src: node_sources.get(&gw.id.unwrap()).unwrap(),
            recipient_zone: None,
            recipient_rides_lines: false,
            services: std::slice::from_ref(&svc),
            active_nodes: &active_nodes,
            node_sources: &node_sources,
            node_zones: &node_zones,
            node_rides_lines: &node_rides_lines,
            acl: &AclCtx::off(),
            iso: business_isolation::Mode::Off,
            lines: &lines,
            temporary_agent_ids: &restricted_agent_ids,
            management_devices: &BTreeSet::new(),
            gateway_capable_agent_ids: &gateway_capable,
            public_ingress_edges: &empty_edges,
            revision: 15,
            now,
        })
        .unwrap();
        match gw_msg {
            ServerMsg::OverlayServiceMap { services, .. } => {
                assert_eq!(services.len(), 1);
                assert_eq!(
                    services[0].allowed_source_ips,
                    vec!["100.65.73.10".to_string(), "100.65.73.11".to_string()],
                    "gateway must exclude externally contained node's overlay IP"
                );
            }
            other => panic!("unexpected msg: {other:?}"),
        }
    }
}
