// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Unified device list — agents + tunnel clients as ONE server-paginated,
//! server-searched, server-sorted feed for the devices grid, joined to their
//! overlay nodes (address + MagicDNS label) in memory.
//!
//! In-memory compose, deliberately: fleets are tens of devices (the scale
//! every netmap fan-out already loads), the repo has no aggregation-pipeline
//! precedent, and `q` must match ACROSS the join (overlay ip, MagicDNS fqdn)
//! — which a per-collection Mongo query cannot.
//!
//! ⚠️ The overlay network is resolved with `find_for_tenant`, NEVER
//! `get_or_create`: the create half inserts a network row and (under
//! `MESHHARBOR__OVERLAY__BLOCKS_ENABLED`) carves a global P2b `/22` block that
//! is quarantined forever once freed — a resource allocation no GET may
//! perform. A tenant with no network simply lists devices with no overlay
//! columns.

use std::net::Ipv4Addr;

use axum::{
    Json,
    extract::{Path, Query, State},
};
use bson::oid::ObjectId;
use meshharbor_remote_control::models::{
    Agent, AgentStatus, InviteWindow, NodeRef, OsKind, TunnelClient,
};
use serde::{Deserialize, Serialize};

use meshharbor_core::{ApiError, extractors::auth::AuthUser};

use crate::state::AppState;
use meshharbor_mod_fleet::agent::{AgentPresence, agent_presence_batch, derive_agent_presence};

/// Fields are declared INLINE, deliberately not `#[serde(flatten)]
/// PaginationParams` — axum's `Query` deserializes via serde_urlencoded,
/// which hands every value to serde as a string, and `flatten` forces the
/// fields behind it through `deserialize_any`, where `u64` then rejects
/// `"1"`. The postmortem lives on `agent_exec.rs`'s `AuditQuery`.
#[derive(Debug, Deserialize)]
pub struct DeviceListQuery {
    #[serde(default = "default_page")]
    pub page: u64,
    #[serde(default = "default_per_page")]
    pub per_page: u64,
    /// Case-insensitive substring across name, display_name, tags,
    /// machine_id, os, version, overlay ip and MagicDNS fqdn.
    pub q: Option<String>,
    /// One of: name | kind | os | status | version | overlay_ip | magic_dns
    /// | last_seen_at | created_at. Unknown values 400 rather than silently
    /// sorting by something else. ABSENT = the compound default: online →
    /// stale → offline, then name within each bucket (FR-11).
    pub sort: Option<String>,
    /// `asc` (default) | `desc`.
    pub dir: Option<String>,
    /// Restrict to `agent` | `tunnel_client`.
    pub kind: Option<String>,
}

fn default_page() -> u64 {
    1
}
fn default_per_page() -> u64 {
    25
}
const MAX_PER_PAGE: u64 = 100;

#[derive(Debug, Serialize)]
pub struct DeviceRow {
    /// `agent` | `tunnel_client`.
    pub kind: &'static str,
    pub id: String,
    pub owner_user_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_sync: Option<meshharbor_mod_fleet::name_sync::NameSyncView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub machine_id: String,
    pub os: OsKind,
    /// agent_version / client_version, unified.
    pub version: String,
    pub status: AgentStatus,
    /// Agents: the three-state hub+Redis+heartbeat derivation. Tunnel
    /// clients: raw stored status mapped online/offline — they have no hub
    /// registration or freshness trail (the known tunnel.rs "T2" gap), so a
    /// `stale` state cannot be derived honestly.
    pub presence: AgentPresence,
    pub is_online: bool,
    pub last_seen_at: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_node_id: Option<String>,
    /// The node's MagicDNS label (bare, no domain).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_dns_name: Option<String>,
    /// `<label>.<tenant magic_dns_domain>` — None when the tenant has no
    /// MagicDNS domain configured or the device has no overlay node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_dns_fqdn: Option<String>,
    /// FR-40 — the node's overlay (WireGuard) PUBLIC key and its epoch, from
    /// the node row. Shown so an operator can SEE a rotation land instead of
    /// trusting a chip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_key_epoch: Option<u32>,
    /// FR-51 — enrolled as temporary; the grid badges it so the vanishing is
    /// never a surprise. Serialised only when true (tunnel clients and every
    /// permanent device omit it).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
    /// Present only for a device in this org through a live invitation: when
    /// it joined and when its access ends (the grid's "invited" badge).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite: Option<InviteWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_cert_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_mesh_reachable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_public_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_seen_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accuracy_radius_km: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_level: Option<meshharbor_remote_control::models::GeoLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_zone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_zone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_zone_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_source: Option<meshharbor_remote_control::models::ZoneSource>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub default_route_vpn: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu_server: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_inventory: Option<meshharbor_remote_control::gpu::GpuInventory>,
}

/// GET /api/tenant/{tenant_id}/device — membership-gated like every other
/// fleet list (mutations stay behind MANAGE_AGENTS on their own routes).
///
/// FR-69 — the HOST's composition view, deliberately: it joins the `fleet`
/// module's agents (required — a pod without fleet has no devices to list
/// and says so with 503) with the `network` module's tunnel clients and
/// overlay nodes (optional — a `remote` profile, fleet + remote and no
/// network, lists its agents with no tunnel rows and no overlay columns).
/// P7b put this in the network crate on the strength of the `network →
/// fleet` graph edge, which left every `remote` profile with a devices page
/// whose listing 404'd; a view over two modules, one of them optional, is
/// exactly what the host is for.
pub async fn list_devices(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(params): Query<DeviceListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".to_string()))?;
    if !state.tenants.is_member(tid, auth.user_id).await? {
        return Err(ApiError::NotAMember);
    }
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable(
            "the fleet module is not mounted on this server".to_string(),
        ));
    };

    let query = parse_query(&params)?;
    let kind_filter = query.kind.clone();

    // ── Fetch + join ────────────────────────────────────────────
    // Fleet's agents always; the network module's tunnel clients and overlay
    // nodes only when it is mounted — absent, the listing is exactly what a
    // tenant with no overlay network sees (no client rows, no overlay
    // columns), which every consumer already handles.
    let agents = if kind_filter.as_deref() == Some("tunnel_client") {
        Vec::new()
    } else {
        fleet.agents.list_all_active_for_tenant(tid).await?
    };

    #[cfg(feature = "network")]
    let (clients, nodes, dns_domain, zones) = match state.modules.network.as_ref() {
        Some(network) => {
            let clients = if kind_filter.as_deref() == Some("agent") {
                Vec::new()
            } else {
                network
                    .tunnel_clients
                    .list_all_active_for_tenant(tid)
                    .await?
            };
            let (nodes, dns_domain, zones) =
                match network.overlay_networks.find_for_tenant(tid).await? {
                    Some(net) => {
                        let nodes = match net.id {
                            Some(nid) => {
                                network
                                    .overlay_nodes
                                    .list_active_in_network(tid, nid)
                                    .await?
                            }
                            None => Vec::new(),
                        };
                        let domain = state
                            .tenants
                            .base
                            .find_by_id(tid)
                            .await
                            .ok()
                            .and_then(|t| t.settings.magic_dns_domain);
                        (nodes, domain, net.zones)
                    }
                    None => (Vec::new(), None, Vec::new()),
                };
            (clients, nodes, dns_domain, zones)
        }
        None => {
            let zones =
                meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db)
                    .find_for_tenant(tid)
                    .await?
                    .map(|n| n.zones)
                    .unwrap_or_default();
            (Vec::new(), Vec::new(), None, zones)
        }
    };
    #[cfg(not(feature = "network"))]
    let (clients, nodes, dns_domain, zones): (
        Vec<TunnelClient>,
        Vec<meshharbor_remote_control::models::OverlayNode>,
        Option<String>,
        Vec<meshharbor_remote_control::models::NetworkZone>,
    ) = {
        let zones =
            meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db)
                .find_for_tenant(tid)
                .await?
                .map(|n| n.zones)
                .unwrap_or_default();
        (Vec::new(), Vec::new(), None, zones)
    };
    let mut node_by_agent = std::collections::HashMap::new();
    let mut node_by_client = std::collections::HashMap::new();
    for n in &nodes {
        match &n.node_ref {
            NodeRef::Agent { agent_id } => {
                node_by_agent.insert(*agent_id, n);
            }
            NodeRef::TunnelClient { tunnel_client_id } => {
                node_by_client.insert(*tunnel_client_id, n);
            }
        }
    }

    let fresh = agent_presence_batch(fleet, &agents).await;
    let mut invites = invite_windows(fleet, tid).await;

    let mut rows: Vec<DeviceRow> = Vec::with_capacity(agents.len() + clients.len());
    for a in agents {
        let aid = a.id;
        let redis_fresh = aid.map(|i| fresh.contains(&i)).unwrap_or(false);
        let (presence, is_online) = derive_agent_presence(fleet, &a, redis_fresh);
        let node = aid.and_then(|i| node_by_agent.get(&i).copied());
        let mut row = agent_row(
            fleet,
            &zones,
            a,
            presence,
            is_online,
            node,
            dns_domain.as_deref(),
        );
        row.invite = aid.and_then(|i| invites.remove(&i));
        rows.push(row);
    }
    for c in clients {
        let node = c.id.and_then(|i| node_by_client.get(&i).copied());
        rows.push(client_row(
            &state.core.geoip,
            &zones,
            c,
            node,
            dns_domain.as_deref(),
        ));
    }

    let page = apply_query(rows, &query);

    Ok(Json(serde_json::json!({
        "items": page.items,
        "total": page.total,
        "page": page.page,
        "per_page": page.per_page,
        "total_pages": page.total_pages,
    })))
}

/// The tenant's invited devices → their access windows, for the "invited"
/// badge. A decoration, so a storage failure lists the devices without it
/// rather than failing the whole listing.
pub async fn invite_windows(
    fleet: &meshharbor_mod_fleet::FleetState,
    tenant_id: ObjectId,
) -> std::collections::HashMap<ObjectId, InviteWindow> {
    match meshharbor_mod_fleet::device_invite::invite_windows_in_tenant(fleet, tenant_id).await {
        Ok(windows) => windows,
        Err(e) => {
            tracing::warn!(%tenant_id, error = %e, "device list: invitation windows unavailable");
            std::collections::HashMap::new()
        }
    }
}

/// The sort keys a listing accepts. Anything else is a 400, never a silent
/// fallback to some other order.
pub const SORT_KEYS: &[&str] = &[
    "name",
    "kind",
    "os",
    "status",
    "version",
    "overlay_ip",
    "magic_dns",
    "last_seen_at",
    "created_at",
];

/// A [`DeviceListQuery`] validated and normalised — the grid's contract,
/// shared by the admin listing and the device's own listing
/// (`routes/agent_self.rs`, FR-84 D5a) so the two cannot drift.
#[derive(Debug, Clone)]
pub struct DeviceQuery {
    /// The explicit sort key, one of [`SORT_KEYS`]. `None` = the FR-11
    /// compound default (online → stale → offline, name within each bucket).
    pub sort: Option<String>,
    pub desc: bool,
    /// `agent` | `tunnel_client`.
    pub kind: Option<String>,
    /// The lowercased, trimmed search needle; `None` when absent or blank.
    pub needle: Option<String>,
    pub page: u64,
    pub per_page: u64,
}

/// One page of rows plus the envelope every device listing serialises.
#[derive(Debug)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub page: u64,
    pub per_page: u64,
    pub total_pages: u64,
}

/// Validate the query parameters. Unknown `sort` / `dir` / `kind` values are
/// a 400; `page` and `per_page` are clamped.
pub fn parse_query(params: &DeviceListQuery) -> Result<DeviceQuery, ApiError> {
    // FR-11: NO sort param = the compound default — online first, then
    // name (the sidebar's exact order). An explicit `sort=name` stays a
    // pure name sort; the two are distinguishable only by keeping the
    // Option here instead of the old `unwrap_or("name")`.
    if let Some(k) = params.sort.as_deref()
        && !SORT_KEYS.contains(&k)
    {
        return Err(ApiError::BadRequest(format!("Unknown sort key: {k}")));
    }
    let desc = match params.dir.as_deref() {
        None | Some("asc") => false,
        Some("desc") => true,
        Some(other) => {
            return Err(ApiError::BadRequest(format!("Unknown dir: {other}")));
        }
    };
    let kind = match params.kind.as_deref() {
        None => None,
        Some(k @ ("agent" | "tunnel_client")) => Some(k.to_string()),
        Some(other) => {
            return Err(ApiError::BadRequest(format!("Unknown kind: {other}")));
        }
    };
    Ok(DeviceQuery {
        sort: params.sort.clone(),
        desc,
        kind,
        needle: params
            .q
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase),
        page: params.page.max(1),
        per_page: params.per_page.clamp(1, MAX_PER_PAGE),
    })
}

/// Filter, sort and page the rows — in memory, deliberately (see the module
/// docs). The caller owns what is IN `rows`: a listing that must not expose
/// a field blanks it before calling this, so the needle cannot probe it.
pub fn apply_query(mut rows: Vec<DeviceRow>, query: &DeviceQuery) -> Page<DeviceRow> {
    // ── Filter ──────────────────────────────────────────────────
    if let Some(kind) = &query.kind {
        rows.retain(|r| r.kind == kind);
    }
    if let Some(needle) = &query.needle {
        rows.retain(|r| row_matches(r, needle));
    }

    // ── Sort (stable; id tiebreak keeps pages disjoint) ─────────
    let sort_key = query.sort.as_deref();
    let desc = query.desc;
    rows.sort_by(|a, b| {
        let ord = match sort_key {
            // FR-11 default: online → stale → offline, name within each
            // bucket. `dir` still applies to an explicit-sort request only;
            // the default ignores `desc` (there is no param to flip it).
            None => presence_rank(&a.presence)
                .cmp(&presence_rank(&b.presence))
                .then_with(|| effective_name(a).cmp(&effective_name(b))),
            Some(k) => {
                let ord = cmp_rows(a, b, k);
                if desc { ord.reverse() } else { ord }
            }
        };
        ord.then_with(|| a.id.cmp(&b.id))
    });

    // ── Slice + envelope ────────────────────────────────────────
    let (page, per_page) = (query.page, query.per_page);
    let total = rows.len() as u64;
    let total_pages = total.div_ceil(per_page).max(1);
    let start = ((page - 1) * per_page) as usize;
    let items: Vec<DeviceRow> = if start >= rows.len() {
        Vec::new()
    } else {
        rows.into_iter()
            .skip(start)
            .take(per_page as usize)
            .collect()
    };
    Page {
        items,
        total,
        page,
        per_page,
        total_pages,
    }
}

fn public_ip_from_node(
    node: Option<&meshharbor_remote_control::models::OverlayNode>,
) -> Option<std::net::IpAddr> {
    let n = node?;
    n.srflx_endpoints
        .iter()
        .chain(&n.lan_endpoints)
        .filter_map(|e| e.parse::<std::net::SocketAddr>().ok())
        .find_map(|sa| meshharbor_core::user_analytics::canonical_public_ip(sa.ip()))
}

pub(crate) fn agent_row(
    fleet: &meshharbor_mod_fleet::FleetState,
    zones: &[meshharbor_remote_control::models::NetworkZone],
    a: Agent,
    presence: AgentPresence,
    is_online: bool,
    node: Option<&meshharbor_remote_control::models::OverlayNode>,
    dns_domain: Option<&str>,
) -> DeviceRow {
    let geoip = &fleet.core.geoip;
    let (overlay_ip, overlay_node_id, magic_dns_name, magic_dns_fqdn) = node_bits(node, dns_domain);
    let name_sync = Some(meshharbor_mod_fleet::name_sync::view(&a));
    let (rdp_available, rdp_port, rdp_cert_sha256) = if a.capabilities.rdp_available == Some(true) {
        (
            Some(true),
            a.capabilities.rdp_port,
            a.capabilities.rdp_cert_sha256.clone(),
        )
    } else {
        (None, None, None)
    };
    // Only alongside `rdp_available == Some(true)`, like the three above.
    let rdp_mesh_reachable = rdp_available.and(a.capabilities.rdp_mesh_reachable);
    let resolved_ip =
        a.id.and_then(|aid| fleet.rc_hub.agent_live_public_ip(aid))
            .or_else(|| {
                a.public_ip
                    .as_deref()
                    .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                    .and_then(meshharbor_core::user_analytics::canonical_public_ip)
            })
            .or_else(|| public_ip_from_node(node));
    let loc = meshharbor_mod_fleet::socket::lookup_display_location(
        geoip,
        a.physical_public_ip.as_deref(),
        a.physical_seen_at.map(|dt| dt.timestamp_millis()),
        resolved_ip,
        bson::DateTime::now().timestamp_millis(),
    );
    let pinned_zone_id = a.pinned_zone_id.clone();
    let (zone_res, zone_source) = meshharbor_mod_fleet::socket::resolve_agent_zone_with_source(
        fleet,
        zones,
        &a,
        loc.country_code.as_deref(),
    );
    let (effective_zone_id, effective_zone_name) = match zone_res {
        meshharbor_remote_control::models::DeviceZoneResolution::Resolved(z) => {
            (Some(z.id.clone()), Some(z.name.clone()))
        }
        _ => (None, None),
    };
    let physical_public_ip = a
        .physical_public_ip
        .as_deref()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .and_then(meshharbor_core::user_analytics::canonical_public_ip)
        .map(|ip| ip.to_string());
    let physical_seen_at = a
        .physical_seen_at
        .and_then(|dt| dt.try_to_rfc3339_string().ok());
    let default_route_vpn = a.capabilities.default_route_vpn;
    DeviceRow {
        kind: "agent",
        id: a.id.map(|i| i.to_hex()).unwrap_or_default(),
        owner_user_id: a.owner_user_id.to_hex(),
        name_sync,
        name: a.name,
        display_name: a.display_name,
        tags: a.tags,
        machine_id: a.machine_id,
        os: a.os,
        version: a.agent_version,
        status: a.status,
        presence,
        is_online,
        last_seen_at: a.last_seen_at.try_to_rfc3339_string().unwrap_or_default(),
        created_at: a.created_at.try_to_rfc3339_string().unwrap_or_default(),
        overlay_ip,
        overlay_node_id,
        magic_dns_name,
        magic_dns_fqdn,
        overlay_public_key: node.map(|n| n.wg_public_key.clone()),
        overlay_key_epoch: node.map(|n| n.key_epoch),
        ephemeral: a.ephemeral,
        // Filled in by the listing, which reads the tenant's invitations once.
        invite: None,
        rdp_available,
        rdp_port,
        rdp_cert_sha256,
        rdp_mesh_reachable,
        public_ip: resolved_ip.map(|ip| ip.to_string()),
        physical_public_ip,
        physical_seen_at,
        country_code: loc.country_code,
        country: loc.country,
        region: loc.region,
        city: loc.city,
        lat: loc.lat,
        lon: loc.lon,
        accuracy_radius_km: loc.accuracy_radius_km,
        geo_level: loc.geo_level,
        pinned_zone_id,
        effective_zone_id,
        effective_zone_name,
        zone_source,
        default_route_vpn,
        gpu_server: a.gpu_server,
        gpu_inventory: a.gpu_inventory,
    }
}

pub(crate) fn client_row(
    geoip: &meshharbor_core::user_analytics::GeoIp,
    zones: &[meshharbor_remote_control::models::NetworkZone],
    c: TunnelClient,
    node: Option<&meshharbor_remote_control::models::OverlayNode>,
    dns_domain: Option<&str>,
) -> DeviceRow {
    let (overlay_ip, overlay_node_id, magic_dns_name, magic_dns_fqdn) = node_bits(node, dns_domain);
    let online = matches!(c.status, AgentStatus::Online);
    let resolved_ip = public_ip_from_node(node);
    let loc = resolved_ip
        .map(|ip| geoip.lookup_location(ip))
        .unwrap_or_default();
    let (zone_res, zone_source) =
        meshharbor_remote_control::models::resolve_device_zone_with_source(
            zones,
            &meshharbor_remote_control::models::DeviceZoneInputs {
                egress_country: loc.country_code.as_deref(),
                now_ms: bson::DateTime::now().timestamp_millis(),
                ..Default::default()
            },
        );
    let (effective_zone_id, effective_zone_name) = match zone_res {
        meshharbor_remote_control::models::DeviceZoneResolution::Resolved(z) => {
            (Some(z.id.clone()), Some(z.name.clone()))
        }
        _ => (None, None),
    };
    DeviceRow {
        kind: "tunnel_client",
        id: c.id.map(|i| i.to_hex()).unwrap_or_default(),
        owner_user_id: c.owner_user_id.to_hex(),
        name_sync: None,
        name: c.name,
        display_name: c.display_name,
        tags: c.tags,
        machine_id: c.machine_id,
        os: c.os,
        version: c.client_version,
        status: c.status,
        presence: if online {
            AgentPresence::Online
        } else {
            AgentPresence::Offline
        },
        is_online: online,
        last_seen_at: c.last_seen_at.try_to_rfc3339_string().unwrap_or_default(),
        created_at: c.created_at.try_to_rfc3339_string().unwrap_or_default(),
        overlay_ip,
        overlay_node_id,
        magic_dns_name,
        magic_dns_fqdn,
        overlay_public_key: node.map(|n| n.wg_public_key.clone()),
        overlay_key_epoch: node.map(|n| n.key_epoch),
        // Tunnel clients have no ephemeral kind (FR-51 P5 decides theirs).
        ephemeral: false,
        // Invitations bind agents only.
        invite: None,
        rdp_available: None,
        rdp_port: None,
        rdp_cert_sha256: None,
        rdp_mesh_reachable: None,
        public_ip: resolved_ip.map(|ip| ip.to_string()),
        physical_public_ip: None,
        physical_seen_at: None,
        country_code: loc.country_code,
        country: loc.country,
        region: loc.region,
        city: loc.city,
        lat: loc.lat,
        lon: loc.lon,
        accuracy_radius_km: loc.accuracy_radius_km,
        geo_level: loc.geo_level,
        pinned_zone_id: None,
        effective_zone_id,
        effective_zone_name,
        zone_source,
        default_route_vpn: false,
        gpu_server: false,
        gpu_inventory: None,
    }
}

type NodeBits = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn node_bits(
    node: Option<&meshharbor_remote_control::models::OverlayNode>,
    dns_domain: Option<&str>,
) -> NodeBits {
    let Some(n) = node else {
        return (None, None, None, None);
    };
    let label = (!n.name.is_empty()).then(|| n.name.clone());
    let fqdn = match (&label, dns_domain) {
        (Some(l), Some(d)) => Some(format!("{l}.{d}")),
        _ => None,
    };
    (
        Some(n.overlay_ip.clone()),
        n.id.map(|i| i.to_hex()),
        label,
        fqdn,
    )
}

/// The label the grid actually shows — display_name over name.
fn effective_name(r: &DeviceRow) -> String {
    r.display_name.as_deref().unwrap_or(&r.name).to_lowercase()
}

fn row_matches(r: &DeviceRow, needle: &str) -> bool {
    let os = format!("{:?}", r.os).to_lowercase();
    r.name.to_lowercase().contains(needle)
        || r.display_name
            .as_deref()
            .is_some_and(|d| d.to_lowercase().contains(needle))
        || r.tags.iter().any(|t| t.to_lowercase().contains(needle))
        || r.machine_id.to_lowercase().contains(needle)
        || os.contains(needle)
        || r.version.to_lowercase().contains(needle)
        || r.overlay_ip
            .as_deref()
            .is_some_and(|ip| ip.contains(needle))
        || r.magic_dns_fqdn
            .as_deref()
            .is_some_and(|f| f.to_lowercase().contains(needle))
        || r.magic_dns_name
            .as_deref()
            .is_some_and(|f| f.to_lowercase().contains(needle))
        || r.public_ip.as_deref().is_some_and(|ip| ip.contains(needle))
        || r.country_code
            .as_deref()
            .is_some_and(|c| c.to_lowercase().contains(needle))
        || r.country
            .as_deref()
            .is_some_and(|c| c.to_lowercase().contains(needle))
        || r.region
            .as_deref()
            .is_some_and(|c| c.to_lowercase().contains(needle))
        || r.city
            .as_deref()
            .is_some_and(|c| c.to_lowercase().contains(needle))
        || r.pinned_zone_id
            .as_deref()
            .is_some_and(|z| z.to_lowercase().contains(needle))
        || r.effective_zone_id
            .as_deref()
            .is_some_and(|z| z.to_lowercase().contains(needle))
        || r.effective_zone_name
            .as_deref()
            .is_some_and(|z| z.to_lowercase().contains(needle))
}

/// `None` sorts LAST ascending — a grid sorted by overlay ip should lead
/// with the devices that HAVE one (plain `Option` ordering puts None first).
fn none_last<T: Ord>(v: Option<T>) -> (bool, Option<T>) {
    (v.is_none(), v)
}

fn presence_rank(p: &AgentPresence) -> u8 {
    match p {
        AgentPresence::Online => 0,
        AgentPresence::Stale => 1,
        AgentPresence::Offline => 2,
    }
}

fn cmp_rows(a: &DeviceRow, b: &DeviceRow, key: &str) -> std::cmp::Ordering {
    match key {
        "kind" => a.kind.cmp(b.kind),
        "os" => format!("{:?}", a.os).cmp(&format!("{:?}", b.os)),
        "status" => presence_rank(&a.presence).cmp(&presence_rank(&b.presence)),
        "version" => a.version.cmp(&b.version),
        "overlay_ip" => none_last(
            a.overlay_ip
                .as_deref()
                .and_then(|s| s.parse::<Ipv4Addr>().ok()),
        )
        .cmp(&none_last(
            b.overlay_ip
                .as_deref()
                .and_then(|s| s.parse::<Ipv4Addr>().ok()),
        )),
        "magic_dns" => {
            none_last(a.magic_dns_fqdn.as_deref()).cmp(&none_last(b.magic_dns_fqdn.as_deref()))
        }
        "last_seen_at" => a.last_seen_at.cmp(&b.last_seen_at),
        "created_at" => a.created_at.cmp(&b.created_at),
        // Default + "name".
        _ => effective_name(a).cmp(&effective_name(b)),
    }
}
