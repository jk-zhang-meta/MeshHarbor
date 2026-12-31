// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-84 D5a — a device's own view of its org, for the desktop companion.
//!
//! The companion reaches only its local daemon, and the daemon holds an AGENT
//! token — never a user's — so the admin listing (`/tenant/{tid}/device`) and
//! the org mesh (`/tenant/{tid}/stats/mesh`) are out of its reach. These two
//! routes answer the same questions FOR ONE DEVICE, with the same grid logic
//! (`device::parse_query` / `apply_query`) and the same graph
//! (`stats::build_mesh`), over a set that is never the org's inventory:
//!
//! **visible = self ∪ what this device's overlay netmap already carries.**
//!
//! That is not a policy of this file. The set is computed by the join path's
//! own shaping ([`meshharbor_mod_network::overlay::shape_full_netmap`]), so
//! `off` / `warn` list every live node and `enforce` lists exactly what the
//! netmap would ship — a peer the ACL withholds from the netmap is absent here
//! too, by construction rather than by a second rule that could drift. Only
//! node ids and the `reachable` flag are read off the shaped peers; keys and
//! endpoints never leave the engine.
//!
//! Host-owned, not a module's: the rows need fleet (required) and the overlay
//! needs network (optional — a `remote` profile has no mesh, and its devices
//! see themselves). `docs/modular-monolith.md` §4 is the lesson behind that.
//!
//! ⚠️ The order of reads is load-bearing. The tenant's network is resolved
//! with `find_for_tenant` and the device's LIVE node with `current_node`
//! BEFORE any ACL read, because `load_acl` goes through `get_or_create`, and
//! a GET must never allocate a network row (or, under P2b, carve a block that
//! is quarantined forever once freed). A device without a live node gets
//! `overlay: "no_node"` and sees itself alone; the shaping never runs.
//!
//! Read-only: `debug!` only, no audit rows.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::{
    Json,
    extract::{Query, State},
    http::HeaderMap,
};
use meshharbor_core::ApiError;
use meshharbor_core::client_ip::{ConnectionOrigin, PeerAddr};
use meshharbor_db::models::device_share::valid_share_account;
use meshharbor_id::{DateTimeExt, ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::agent::{AgentPresence, agent_presence_batch, derive_agent_presence};
use meshharbor_services::dao::device_share::DeviceShareDao;
use sqlx::Row;
use meshharbor_remote_control::models::{
    DeviceZoneResolution, NodeRef, OverlayAclMode, OverlayNode, ProbeHysteresisDecision,
    VisibleDeviceRow, VisibleDevicesPage, ZoneSource, auto_zone_for_country,
};
use serde::{Deserialize, Serialize};

use crate::extractors::auth_agent::HostAuthAgent;
#[cfg(feature = "network")]
use crate::routes::device::client_row;
use crate::routes::device::{
    AccessFilter, DeviceListQuery, DeviceRow, agent_row, apply_query, compute_device_facets,
    invite_windows, parse_query,
};
use crate::routes::stats::{BuiltMesh, build_mesh, disabled_payload, to_payload};
use crate::state::AppState;

/// The overlay nodes THIS device may see, and why the set is what it is.
struct Visibility {
    /// `ok` · `no_node` · `no_network` · `unavailable` — see
    /// [`VisibleDevicesPage::overlay`].
    overlay: &'static str,
    /// The ACL posture the shaping ran under (`unknown` without the module).
    acl_mode: &'static str,
    self_node_id: Option<String>,
    self_temporary: bool,
    /// The visible node rows, each with the netmap's `reachable` verdict —
    /// the caller's own node included. `None` = the caller alone.
    nodes: Option<Vec<(OverlayNode, bool)>>,
    /// All active nodes in the tenant's overlay network (read-only), used to
    /// attach overlay metadata for permanent account inventory even when the
    /// caller has no live node yet or ACL/isolation withholds data-plane reachability.
    all_network_nodes: Vec<OverlayNode>,
    zones: Vec<meshharbor_remote_control::models::NetworkZone>,
}

impl Visibility {
    fn self_only(overlay: &'static str, acl_mode: &'static str) -> Self {
        Self {
            overlay,
            acl_mode,
            self_node_id: None,
            self_temporary: false,
            nodes: None,
            all_network_nodes: Vec::new(),
            zones: Vec::new(),
        }
    }

    /// `node id (hex) → reachable` for every visible node.
    fn reachable_by_node(&self) -> HashMap<String, bool> {
        self.nodes
            .iter()
            .flatten()
            .filter_map(|(n, up)| Some((n.id?.to_hex(), *up)))
            .collect()
    }
}

fn acl_mode_str(mode: OverlayAclMode) -> &'static str {
    match mode {
        OverlayAclMode::Off => "off",
        OverlayAclMode::Warn => "warn",
        OverlayAclMode::Enforce => "enforce",
    }
}

fn presence_str(p: AgentPresence) -> &'static str {
    match p {
        AgentPresence::Online => "online",
        AgentPresence::Stale => "stale",
        AgentPresence::Offline => "offline",
    }
}

/// Resolve the caller's visible set — the join-time shaping, over the
/// device's live node, after the two read-only lookups the module docs
/// insist on.
#[cfg(feature = "network")]
async fn visibility(state: &AppState, agent: &HostAuthAgent) -> Result<Visibility, ApiError> {
    use meshharbor_mod_network::overlay::{
        NodeIdentity, current_node, find_overlay_network_cached, list_active_nodes_cached,
        reachability, shape_full_netmap,
    };

    let Some(network) = state.modules.network.as_ref() else {
        return Ok(Visibility::self_only("unavailable", "unknown"));
    };
    // ⚠️ `find_for_tenant`, never `get_or_create` (module docs). Routed
    // through `core.control_cache.overlay_network` (0ms TTL in dev/test).
    let Some(net) = find_overlay_network_cached(network, agent.tenant_id).await? else {
        // A tenant that has never joined the mesh has the posture the row
        // would be created with: the DAO's default, `off`.
        return Ok(Visibility::self_only("no_network", "off"));
    };
    let stored_mode = acl_mode_str(net.acl_mode);
    let zones = net.zones.clone();
    let Some(network_id) = net.id else {
        return Ok(Visibility {
            zones,
            ..Visibility::self_only("no_network", stored_mode)
        });
    };
    let all = list_active_nodes_cached(network, agent.tenant_id, network_id).await?;
    // The device's own LIVE node — a released (tombstoned) node is gone for
    // good; the device comes back with a fresh lease when it rejoins.
    let Some(self_node) = current_node(network, NodeIdentity::Agent(agent.agent_id)).await else {
        return Ok(Visibility {
            overlay: "no_node",
            acl_mode: stored_mode,
            self_node_id: None,
            self_temporary: false,
            nodes: None,
            all_network_nodes: all,
            zones,
        });
    };
    let Some(self_id) = self_node.id else {
        return Ok(Visibility {
            overlay: "no_node",
            acl_mode: stored_mode,
            self_node_id: None,
            self_temporary: self_node.temporary.is_some(),
            nodes: None,
            all_network_nodes: all,
            zones,
        });
    };
    let self_temporary = self_node.temporary.is_some();

    let reach = reachability(network, &all).await;
    let shaped = shape_full_netmap(network, &self_node, &all, &reach).await;
    // Only the id and the presence verdict leave the shaped peers.
    let visible: HashMap<ObjectId, bool> = shaped
        .peers
        .iter()
        .map(|p| (p.node_id, p.reachable))
        .collect();
    let self_reachable = reach.get(&self_id).copied().unwrap_or(true);
    let all_network_nodes = all.clone();
    let mut nodes: Vec<(OverlayNode, bool)> = all
        .into_iter()
        .filter_map(|n| {
            let id = n.id?;
            if id == self_id {
                Some((n, self_reachable))
            } else {
                visible.get(&id).map(|up| (n, *up))
            }
        })
        .collect();
    if !nodes.iter().any(|(n, _)| n.id == Some(self_id)) {
        nodes.push((self_node, self_reachable));
    }
    Ok(Visibility {
        overlay: "ok",
        acl_mode: acl_mode_str(shaped.acl.mode),
        self_node_id: Some(self_id.to_hex()),
        self_temporary,
        nodes: Some(nodes),
        all_network_nodes,
        zones,
    })
}

/// A build without the network module has no mesh: every device sees itself,
/// while still resolving any persisted Logical Network Zones on the tenant.
#[cfg(not(feature = "network"))]
async fn visibility(state: &AppState, agent: &HostAuthAgent) -> Result<Visibility, ApiError> {
    let zones = meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db)
        .find_for_tenant(agent.tenant_id)
        .await?
        .map(|n| n.zones)
        .unwrap_or_default();
    Ok(Visibility {
        zones,
        ..Visibility::self_only("unavailable", "unknown")
    })
}

/// Fail-closed check for whether `agent` is restricted from discovering peers
/// (either a temporary invited guest OR persistently externally contained via
/// `DeviceTrust::ReceiveOnly`), returning `(restricted_caller, temporary_agents)`.
///
/// Always consults existing temporary-invitation and containment records
/// regardless of `native_device_invite_enabled`, and propagates any DB lookup
/// error (`?`) so failures fail closed. Note that `temporary_agents` remains
/// strictly the invite-temporary peer set so trusted Account A devices can
/// still see A's own shared permanent devices in `/api/agent/self/devices` and
/// `/api/agent/self/gpu/fleet` for inbound access.
async fn resolve_temporary_caller(
    fleet: &meshharbor_mod_fleet::FleetState,
    tid: ObjectId,
    agent_id: ObjectId,
    self_temporary: bool,
) -> Result<(bool, HashSet<ObjectId>), ApiError> {
    let temporary_agents =
        meshharbor_mod_fleet::device_invite::temporary_agent_ids_in_tenant(fleet, tid).await?;
    let temporary_caller = self_temporary
        || temporary_agents.contains(&agent_id)
        || meshharbor_mod_fleet::device_invite::grant_for_agent(fleet, agent_id)
            .await?
            .is_some()
        || meshharbor_core::containment::is_agent_contained(
            &fleet.core,
            agent_id,
            now_ms_truncated(),
        )
        .await?;
    Ok((temporary_caller, temporary_agents))
}

/// Load all active (`deleted_at IS NULL`) agents for `tid` through the
/// instance-owned, epoch-fenced `core.control_cache.tenant_active_agents`
/// (30 s in production, 0 ms bypassed in dev/test).
async fn list_active_agents_cached(
    fleet: &meshharbor_mod_fleet::FleetState,
    tid: ObjectId,
) -> Result<Arc<Vec<meshharbor_remote_control::models::Agent>>, ApiError> {
    if fleet.core.control_cache.tenant_active_agents.ttl().is_zero() {
        return Ok(Arc::new(
            fleet.agents.list_all_active_for_tenant(tid).await?,
        ));
    }
    fleet
        .core
        .control_cache
        .tenant_active_agents
        .get_or_load(&tid, || async {
            fleet
                .agents
                .list_all_active_for_tenant(tid)
                .await
                .map(Arc::new)
        })
        .await
        .map_err(Into::into)
}

/// Canonical caller visibility scope shared by `/api/agent/self/devices`,
/// `/api/agent/self/gpu/fleet`, and `/api/agent/self/gpu/users`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelfCallerScope {
    OwnTenant,
    SuperadminGlobal(meshharbor_core::grants::platform::SuperadminDeviceProof),
}

async fn resolve_self_caller_scope(
    state: &AppState,
    agent: &HostAuthAgent,
    temporary_caller: bool,
) -> SelfCallerScope {
    if temporary_caller
        || agent.agent.is_guest
        || agent.agent.ephemeral
        || agent.agent.external_contained
    {
        return SelfCallerScope::OwnTenant;
    }
    match meshharbor_core::grants::platform::superadmin_management_device_checked(
        &state.core,
        agent.agent.owner_user_id,
        agent.tenant_id,
        agent.agent_id,
    )
    .await
    {
        Ok(Some(proof)) => SelfCallerScope::SuperadminGlobal(proof),
        Ok(None) | Err(_) => SelfCallerScope::OwnTenant,
    }
}

/// Normalized visibility scope for `/api/agent/self/devices`, `/gpu/fleet`, and `/gpu/users`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelfDeviceScope {
    Own,
    All,
    Others,
    Guests,
}

/// Resolve the visibility scope for `/api/agent/self/devices`.
///
/// - Default (`None`) is ALWAYS `Own` (returns ONLY caller's own non-guest
///   devices), while `superadmin_device: bool` stays populated on the response
///   envelope so Desktop shows the Superadmin console tab!
/// - Verified `SuperadminGlobal` callers may opt into `all` (own + foreign +
///   all live unlogged-in guests), `others` (foreign non-guest devices only),
///   or `guests` (all live unlogged-in guest devices across active tenants).
/// - Non-superadmin callers are ALWAYS forced to `Own` (zero oracle).
fn resolve_self_device_scope(
    caller_scope: SelfCallerScope,
    requested_scope: Option<&str>,
) -> Result<SelfDeviceScope, ApiError> {
    let is_superadmin = matches!(caller_scope, SelfCallerScope::SuperadminGlobal(_));
    match requested_scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("own" | "tenant") => Ok(SelfDeviceScope::Own),
        Some("all") => Ok(if is_superadmin {
            SelfDeviceScope::All
        } else {
            SelfDeviceScope::Own
        }),
        Some("others") => Ok(if is_superadmin {
            SelfDeviceScope::Others
        } else {
            SelfDeviceScope::Own
        }),
        Some("guests") => Ok(if is_superadmin {
            SelfDeviceScope::Guests
        } else {
            SelfDeviceScope::Own
        }),
        Some(other) => Err(ApiError::BadRequest(format!("Unknown scope: {other}"))),
    }
}

fn should_include_agent_row(
    is_self: bool,
    in_netmap: bool,
    temporary_caller: bool,
    is_temp_peer: bool,
) -> bool {
    is_self || (!temporary_caller && (in_netmap || !is_temp_peer))
}

/// GET /api/agent/self/devices — the devices this device may see (itself
/// included), with the admin's display names; searched, sorted and paged on
/// the server with the admin grid's own query contract (`page`, `per_page`,
/// `q`, `sort`, `dir`, `kind`; an unknown `sort` is a 400).
///
/// Fields the device must not see are BLANKED before the query runs, so `q`
/// cannot be used as an oracle on them (`q=<machine_id>` matches nothing),
/// and the wire type has no slot for them at all.
pub async fn devices(
    State(state): State<AppState>,
    agent: HostAuthAgent,
    Query(params): Query<DeviceListQuery>,
) -> Result<Json<VisibleDevicesPage>, ApiError> {
    let query = parse_query(&params)?;
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable(
            "the fleet module is not mounted on this server".to_string(),
        ));
    };
    let tid = agent.tenant_id;
    let self_hex = agent.agent_id.to_hex();

    let vis = visibility(&state, &agent).await?;
    let reach_by_node = vis.reachable_by_node();

    let (temporary_caller, temporary_agents) =
        resolve_temporary_caller(fleet, tid, agent.agent_id, vis.self_temporary).await?;
    let caller_scope = resolve_self_caller_scope(&state, &agent, temporary_caller).await;
    let is_superadmin_device = matches!(caller_scope, SelfCallerScope::SuperadminGlobal(_));
    let effective_scope = resolve_self_device_scope(caller_scope, params.scope.as_deref())?;
    let include_cross_tenant = !matches!(effective_scope, SelfDeviceScope::Own);
    let owner_filter = if is_superadmin_device {
        params
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    // Permanent account devices see 100% of active non-temporary permanent
    // devices in `/api/agent/self/devices` regardless of `acl_mode` or
    // `business_isolation` (`reachable: bool` continues to reflect actual
    // shaped netmap reachability, and `/api/agent/self/mesh` remains strictly
    // shaped). Temporary invited guests see ONLY themselves.
    let full_account_inventory = !temporary_caller;

    // Nodes are attached from the shaped set; for a permanent account device,
    // also attach non-temporary active nodes so all permanent inventory rows
    // surface accurate overlay IPs / MagicDNS names while `reachable` stays
    // `false` for peers withheld from the shaped netmap.
    let mut node_by_agent = HashMap::new();
    let mut node_by_client = HashMap::new();
    for (n, _) in vis.nodes.iter().flatten() {
        match &n.node_ref {
            NodeRef::Agent { agent_id } => {
                node_by_agent.insert(*agent_id, n);
            }
            NodeRef::TunnelClient { tunnel_client_id } => {
                node_by_client.insert(*tunnel_client_id, n);
            }
        }
    }
    if full_account_inventory {
        for n in &vis.all_network_nodes {
            if n.temporary.is_some() {
                continue;
            }
            match &n.node_ref {
                NodeRef::Agent { agent_id } if !temporary_agents.contains(agent_id) => {
                    node_by_agent.entry(*agent_id).or_insert(n);
                }
                NodeRef::TunnelClient { tunnel_client_id } => {
                    node_by_client.entry(*tunnel_client_id).or_insert(n);
                }
                _ => {}
            }
        }
    }
    // One read of the tenant (routed through `core.control_cache.tenants`):
    // its MagicDNS domain for the rows, and (FR-133) its name for a permanent
    // device, which may say whose device it is when a person from another org
    // signs in on it. Never for a temporary guest.
    let tenant = state
        .core
        .control_cache
        .tenants
        .get_or_load(&tid, || async {
            state.tenants.find_by_id(tid).await.map(std::sync::Arc::new)
        })
        .await
        .ok();
    let org_name = tenant
        .as_ref()
        .filter(|_| !temporary_caller)
        .map(|t| t.name.clone());
    let dns_domain = if temporary_caller || (node_by_agent.is_empty() && node_by_client.is_empty())
    {
        None
    } else {
        tenant.as_ref().and_then(|t| t.settings.magic_dns_domain.clone())
    };
    let management_device_ids = if temporary_caller || agent.agent.is_guest {
        std::collections::BTreeSet::new()
    } else {
        let mut active_map = HashMap::new();
        if let Some(t) = tenant.as_deref()
            && t.deleted_at.is_none()
            && !t.is_archived
        {
            active_map.insert(tid, t.owner_id);
        }
        meshharbor_core::grants::management_devices_for_tenants(&state.core, &active_map)
            .await
            .ok()
            .and_then(|mut m| m.remove(&tid))
            .unwrap_or_default()
    };

    let caller_can_see_guests = is_superadmin_device;
    let tid_hex = tid.to_hex();
    let (
        include_home_own,
        include_home_guests,
        query_foreign_tenants,
        foreign_guests_only,
        foreign_exclude_guests,
    ) = self_scope_visibility_flags(effective_scope, caller_can_see_guests, query.access);
    let agents = list_active_agents_cached(fleet, tid).await?;
    let fresh = agent_presence_batch(fleet, &agents).await;
    let mut invites = invite_windows(fleet, tid).await;
    type OwnerMeta = (Option<String>, Option<String>, Option<String>);
    let mut home_owners: HashMap<ObjectId, OwnerMeta> = HashMap::new();
    if is_superadmin_device && (owner_filter.is_some() || include_cross_tenant) {
        let own_owner_ids: Vec<ObjectId> = agents
            .iter()
            .map(|a| a.owner_user_id)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !own_owner_ids.is_empty()
            && let Ok(user_rows) = sqlx::query(
                "SELECT id, username, display_name, email FROM users WHERE id = ANY($1) AND deleted_at IS NULL",
            )
            .bind(&own_owner_ids)
            .fetch_all(state.core.db.pool())
            .await
        {
            for ur in user_rows {
                if let Ok(uid) = ur.try_get::<ObjectId, _>("id") {
                    let username: String = ur.try_get("username").unwrap_or_default();
                    let display_name: String = ur.try_get("display_name").unwrap_or_default();
                    let email: String = ur.try_get("email").unwrap_or_default();
                    home_owners.insert(
                        uid,
                        (
                            (!username.trim().is_empty()).then_some(username),
                            (!display_name.trim().is_empty()).then_some(display_name),
                            (!email.trim().is_empty()).then_some(email),
                        ),
                    );
                }
            }
        }
    }
    let mut rows: Vec<DeviceRow> = Vec::with_capacity(agents.len());
    for a in agents.iter() {
        let aid = a.id;
        let is_self_row = aid == Some(agent.agent_id);
        if a.is_guest {
            if !is_self_row
                && (!include_home_guests
                    || a.status == meshharbor_remote_control::models::AgentStatus::Quarantined)
            {
                continue;
            }
            if is_self_row && !include_home_own && !include_home_guests {
                continue;
            }
        } else if !include_home_own {
            continue;
        }
        let is_temp_peer = aid.is_some_and(|id| temporary_agents.contains(&id));
        let redis_fresh = aid.map(|i| fresh.contains(&i)).unwrap_or(false);
        let (presence, is_online) = derive_agent_presence(fleet, a, redis_fresh);
        let node = aid.and_then(|i| node_by_agent.get(&i).copied());
        let owner_oid = a.owner_user_id;
        let mut row = agent_row(
            fleet,
            &vis.zones,
            a.clone(),
            presence,
            is_online,
            node,
            dns_domain.as_deref(),
        );
        row.invite = aid.and_then(|i| invites.remove(&i));
        let is_invited_like = row.is_guest || row.ephemeral || row.invite.is_some() || is_temp_peer;
        row.is_management_device =
            !is_invited_like && aid.is_some_and(|i| management_device_ids.contains(&i));
        row.device_tier = crate::routes::device::compute_device_tier(
            row.is_management_device,
            row.is_guest,
            row.invite.is_some() || is_temp_peer,
            row.is_shared,
            row.ephemeral,
        );
        row.tenant_name = org_name.clone();
        if let Some((uname, dname, email)) = home_owners.get(&owner_oid) {
            row.owner_username = uname.clone();
            row.owner_display_name = dname.clone();
            row.owner_email = email.clone();
        }
        let in_netmap = row
            .overlay_node_id
            .as_deref()
            .is_some_and(|id| reach_by_node.contains_key(id));
        if should_include_agent_row(
            row.id == self_hex,
            in_netmap,
            temporary_caller,
            is_temp_peer,
        ) {
            rows.push(row);
        }
    }

    // Verified superadmin management devices with `scope=all|others|guests` (or
    // legacy `access=guest`) also load active agents across all other active,
    // non-archived organizations. Every cross-tenant row explicitly blanks
    // overlay IP/node/MagicDNS and sets `reachable = false`.
    let mut cross_tenant_agent_ids: HashSet<ObjectId> = HashSet::new();
    if query_foreign_tenants {
        let active_foreign_tids: Vec<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM tenants WHERE deleted_at IS NULL AND NOT is_archived AND id <> $1",
        )
        .bind(tid)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(meshharbor_services::dao::base::map_pg_err)?;
        if !active_foreign_tids.is_empty() {
            let live_foreign_invited: HashSet<ObjectId> = sqlx::query_scalar::<_, ObjectId>(
                "SELECT DISTINCT agent_id FROM device_invites \
                 WHERE (state = 'enrolled' OR removal_pending) \
                   AND agent_id IS NOT NULL",
            )
            .fetch_all(state.core.db.pool())
            .await
            .map_err(meshharbor_services::dao::base::map_pg_err)?
            .into_iter()
            .collect();
            let foreign_tenants = state.tenants.find_by_ids(&active_foreign_tids).await?;
            let tenants_by_id: HashMap<ObjectId, String> = foreign_tenants
                .iter()
                .filter_map(|t| Some((t.id?, t.name.clone())))
                .collect();
            let foreign_tenant_owners: HashMap<ObjectId, ObjectId> = foreign_tenants
                .iter()
                .filter(|t| t.deleted_at.is_none() && !t.is_archived)
                .filter_map(|t| Some((t.id?, t.owner_id)))
                .collect();
            let foreign_mgmt_by_tenant = meshharbor_core::grants::management_devices_for_tenants(
                &state.core,
                &foreign_tenant_owners,
            )
            .await
            .unwrap_or_default();
            let mut foreign_agents = Vec::new();
            for other_tid in &active_foreign_tids {
                if !tenants_by_id.contains_key(other_tid) {
                    continue;
                }
                let list = list_active_agents_cached(fleet, *other_tid).await?;
                for a in list.iter() {
                    let Some(aid) = a.id else { continue };
                    if aid == agent.agent_id
                        || a.deleted_at.is_some()
                        || a.status == meshharbor_remote_control::models::AgentStatus::Quarantined
                    {
                        continue;
                    }
                    if a.is_guest {
                        if foreign_exclude_guests {
                            continue;
                        }
                    } else {
                        if foreign_guests_only
                            || a.ephemeral
                            || live_foreign_invited.contains(&aid)
                        {
                            continue;
                        }
                    }
                    foreign_agents.push(a.clone());
                }
            }
            if !foreign_agents.is_empty() {
                let foreign_fresh = agent_presence_batch(fleet, &foreign_agents).await;
                let owner_ids: Vec<ObjectId> = foreign_agents
                    .iter()
                    .map(|a| a.owner_user_id)
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect();
                let mut owners: HashMap<ObjectId, OwnerMeta> = HashMap::new();
                if let Ok(user_rows) = sqlx::query(
                    "SELECT id, username, display_name, email FROM users WHERE id = ANY($1) AND deleted_at IS NULL",
                )
                .bind(&owner_ids)
                .fetch_all(state.core.db.pool())
                .await
                {
                    for ur in user_rows {
                        if let Ok(uid) = ur.try_get::<ObjectId, _>("id") {
                            let username: String = ur.try_get("username").unwrap_or_default();
                            let display_name: String =
                                ur.try_get("display_name").unwrap_or_default();
                            let email: String = ur.try_get("email").unwrap_or_default();
                            owners.insert(
                                uid,
                                (
                                    (!username.trim().is_empty()).then_some(username),
                                    (!display_name.trim().is_empty()).then_some(display_name),
                                    (!email.trim().is_empty()).then_some(email),
                                ),
                            );
                        }
                    }
                }
                for a in foreign_agents {
                    let Some(aid) = a.id else { continue };
                    let redis_fresh = foreign_fresh.contains(&aid);
                    let (presence, is_online) = derive_agent_presence(fleet, &a, redis_fresh);
                    let owner_oid = a.owner_user_id;
                    let target_tid = a.tenant_id;
                    let mut row = agent_row(fleet, &[], a, presence, is_online, None, None);
                    row.overlay_ip = None;
                    row.overlay_node_id = None;
                    row.magic_dns_name = None;
                    row.magic_dns_fqdn = None;
                    row.invite = None;
                    row.is_management_device = !row.is_guest
                        && !row.ephemeral
                        && foreign_mgmt_by_tenant
                            .get(&target_tid)
                            .is_some_and(|set| set.contains(&aid));
                    row.device_tier = crate::routes::device::compute_device_tier(
                        row.is_management_device,
                        row.is_guest,
                        false,
                        false,
                        row.ephemeral,
                    );
                    row.tenant_id = target_tid.to_hex();
                    row.tenant_name = tenants_by_id.get(&target_tid).cloned();
                    if let Some((uname, dname, email)) = owners.get(&owner_oid) {
                        row.owner_username = uname.clone();
                        row.owner_display_name = dname.clone();
                        row.owner_email = email.clone();
                    }
                    cross_tenant_agent_ids.insert(aid);
                    rows.push(row);
                }
            }
        }
    }
    // Tunnel clients exist only as overlay nodes from a device's point of
    // view: listed when the module is here and one of them is visible (or part
    // of permanent account inventory). Temporary guests never see inviter
    // tunnel clients.
    #[cfg(feature = "network")]
    {
        if !temporary_caller
            && include_home_own
            && should_query_tunnel_clients(
                temporary_caller,
                full_account_inventory,
                !node_by_client.is_empty(),
            )
            && let Some(network) = state.modules.network.as_ref()
        {
            let tunnel_clients = if state
                .core
                .control_cache
                .tenant_tunnel_clients
                .ttl()
                .is_zero()
            {
                Arc::new(
                    network
                        .tunnel_clients
                        .list_all_active_for_tenant(tid)
                        .await?,
                )
            } else {
                state
                    .core
                    .control_cache
                    .tenant_tunnel_clients
                    .get_or_load(&tid, || async {
                        network
                            .tunnel_clients
                            .list_all_active_for_tenant(tid)
                            .await
                            .map(Arc::new)
                    })
                    .await?
            };
            for c in tunnel_clients.iter() {
                let node = c.id.and_then(|i| node_by_client.get(&i).copied());
                let row = client_row(
                    &state.core.geoip,
                    &vis.zones,
                    c.clone(),
                    node,
                    dns_domain.as_deref(),
                );
                let in_netmap = row
                    .overlay_node_id
                    .as_deref()
                    .is_some_and(|id| reach_by_node.contains_key(id));
                if should_include_tunnel_client(temporary_caller, in_netmap, full_account_inventory)
                {
                    rows.push(row);
                }
            }
        }
    }

    // Append active received cross-account device shares ONLY when requested by
    // a v7.20+ daemon (`include_shared=1` or `access=shared`) for live,
    // non-contained, non-guest, non-temporary origins permitted by
    // `management_domain`. Strictly isolated: never leaks the sharer's
    // org/tenant, overlay IP/DNS, tags, public IP, geo, or machine ID.
    let include_shared = params
        .include_shared
        .as_deref()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
        || query.access == Some(AccessFilter::Shared);
    if include_shared
        && include_home_own
        && !temporary_caller
        && !agent.agent.is_guest
        && !agent.agent.ephemeral
        && !agent.agent.external_contained
        && matches!(
            meshharbor_core::grants::origin_can_access_received_shares(
                &state.core,
                agent.agent.owner_user_id,
                tid,
                agent.agent_id,
            )
            .await,
            Ok(true)
        )
    {
        let now = now_ms_truncated();
        if let Ok(grants) = DeviceShareDao::new(&state.core.db)
            .list_active_for_recipient(agent.agent.owner_user_id, now)
            .await
        {
            let mut best_by_device: HashMap<
                ObjectId,
                (
                    meshharbor_core::device_share::SharedDeviceAccess,
                    Option<String>,
                ),
            > = HashMap::new();
            for grant in grants {
                if !grant.live_at(now)
                    || grant.tenant_id == tid
                    || grant.owner_user_id == agent.agent.owner_user_id
                {
                    continue;
                }
                let Ok(access) = meshharbor_core::device_share::authorize_metadata_view(
                    &state.core,
                    agent.agent.owner_user_id,
                    grant.device_id,
                    grant.id,
                )
                .await
                else {
                    continue;
                };
                let aid = access.agent.id.unwrap_or(access.grant.device_id);
                let raw_account = access
                    .grant
                    .permissions
                    .ssh
                    .then(|| {
                        access
                            .grant
                            .ssh_account
                            .clone()
                            .filter(|a| valid_share_account(a))
                    })
                    .flatten();
                let ssh_eligible = if raw_account.is_some()
                    && matches!(
                        access.agent.os,
                        meshharbor_remote_control::models::OsKind::Linux
                            | meshharbor_remote_control::models::OsKind::Macos
                    )
                    && access.agent.ssh_policy.clone().split().0.mode
                        == meshharbor_remote_control::models::SshMode::On
                    && !access.agent.ssh_host_pubkey.is_empty()
                {
                    let share_tenant_ssh = state
                        .core
                        .control_cache
                        .tenants
                        .get_or_load(&access.agent.tenant_id, || async {
                            state
                                .tenants
                                .find_by_id(access.agent.tenant_id)
                                .await
                                .map(std::sync::Arc::new)
                        })
                        .await
                        .ok()
                        .is_some_and(|t| t.settings.remote_ssh_enabled);
                    share_tenant_ssh
                        && meshharbor_mod_fleet::device_invite::allows_shared_feature(
                            fleet,
                            aid,
                            access.grant.owner_user_id,
                            meshharbor_remote_control::models::DeviceAccessFeature::Ssh,
                        )
                        .await
                        .unwrap_or(false)
                } else {
                    false
                };
                let ssh_account = if ssh_eligible { raw_account } else { None };
                let replace = match best_by_device.get(&access.grant.device_id) {
                    None => true,
                    Some((existing, existing_acc)) => {
                        (ssh_account.is_some(), access.effective_expires_at)
                            > (existing_acc.is_some(), existing.effective_expires_at)
                    }
                };
                if replace {
                    best_by_device.insert(access.grant.device_id, (access, ssh_account));
                }
            }
            if !best_by_device.is_empty() {
                let shared_agents: Vec<meshharbor_remote_control::models::Agent> = best_by_device
                    .values()
                    .map(|(acc, _)| acc.agent.clone())
                    .collect();
                let shared_fresh = agent_presence_batch(fleet, &shared_agents).await;
                let owner_ids: Vec<ObjectId> = best_by_device
                    .values()
                    .map(|(acc, _)| acc.grant.owner_user_id)
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect();
                let mut owner_labels: HashMap<ObjectId, String> = HashMap::new();
                if let Ok(user_rows) = sqlx::query(
                    "SELECT id, username, email FROM users WHERE id = ANY($1) AND deleted_at IS NULL",
                )
                .bind(&owner_ids)
                .fetch_all(state.core.db.pool())
                .await
                {
                    for ur in user_rows {
                        if let Ok(uid) = ur.try_get::<ObjectId, _>("id") {
                            let username: String = ur.try_get("username").unwrap_or_default();
                            let email: String = ur.try_get("email").unwrap_or_default();
                            let label = if !username.trim().is_empty() {
                                username
                            } else {
                                email
                            };
                            if !label.is_empty() {
                                owner_labels.insert(uid, label);
                            }
                        }
                    }
                }
                for (access, ssh_account) in best_by_device.into_values() {
                    let a = access.agent;
                    let aid = a.id.unwrap_or(access.grant.device_id);
                    if query.access != Some(AccessFilter::Shared)
                        && cross_tenant_agent_ids.contains(&aid)
                    {
                        continue;
                    }
                    let redis_fresh = shared_fresh.contains(&aid);
                    let (presence, is_online) = derive_agent_presence(fleet, &a, redis_fresh);
                    let share_id = access.grant.id.map(|i| i.to_hex());
                    let share_owner = owner_labels
                        .get(&access.grant.owner_user_id)
                        .cloned()
                        .or_else(|| Some(access.grant.owner_user_id.to_hex()));
                    let share_ssh = ssh_account.is_some();
                    rows.push(DeviceRow {
                        kind: "agent",
                        id: aid.to_hex(),
                        tenant_id: String::new(),
                        tenant_name: None,
                        owner_user_id: String::new(),
                        owner_email: None,
                        owner_display_name: None,
                        owner_username: None,
                        shared_with_user_ids: Vec::new(),
                        name: a.name,
                        name_sync: None,
                        display_name: a.display_name,
                        tags: Vec::new(),
                        machine_id: String::new(),
                        os: a.os,
                        version: a.agent_version,
                        status: a.status,
                        presence,
                        is_online,
                        last_seen_at: a.last_seen_at.to_rfc3339_utc(),
                        created_at: a.created_at.to_rfc3339_utc(),
                        overlay_ip: None,
                        overlay_node_id: None,
                        magic_dns_name: None,
                        magic_dns_fqdn: None,
                        overlay_public_key: None,
                        overlay_key_epoch: None,
                        ephemeral: false,
                        invite: None,
                        public_ip: None,
                        physical_public_ip: None,
                        physical_seen_at: None,
                        country_code: None,
                        country: None,
                        region: None,
                        city: None,
                        lat: None,
                        lon: None,
                        accuracy_radius_km: None,
                        geo_level: None,
                        pinned_zone_id: None,
                        effective_zone_id: None,
                        effective_zone_name: None,
                        zone_source: None,
                        default_route_vpn: false,
                        vpn_role: None,
                        is_relay: false,
                        gpu_server: a.gpu_server,
                        is_outdated: false,
                        is_guest: false,
                        is_shared: true,
                        share_id,
                        share_owner,
                        share_ssh,
                        share_account: ssh_account,
                        is_management_device: false,
                        device_tier: "invited",
                        gpu_inventory: None,
                    });
                }
            }
        }
    }

    // Apply optional superadmin `owner` filter BEFORE blanking owner_email /
    // owner_user_id (non-superadmin callers always have `owner_filter == None`).
    let mut rows = crate::routes::device::filter_rows_by_owner_query(rows, owner_filter);

    // Blank what the device must not see BEFORE the search runs.
    // Blank public_ip, geo, and zone fields ONLY when the calling agent is a temporary guest device.
    for r in &mut rows {
        r.machine_id.clear();
        r.owner_user_id.clear();
        r.owner_email = None;
        r.overlay_public_key = None;
        r.overlay_key_epoch = None;
        if temporary_caller || agent.agent.is_guest {
            r.is_management_device = false;
        }
        if temporary_caller {
            r.magic_dns_name = None;
            r.magic_dns_fqdn = None;
            r.public_ip = None;
            r.physical_public_ip = None;
            r.physical_seen_at = None;
            r.country_code = None;
            r.country = None;
            r.region = None;
            r.city = None;
            r.lat = None;
            r.lon = None;
            r.accuracy_radius_km = None;
            r.geo_level = None;
            r.pinned_zone_id = None;
            r.effective_zone_id = None;
            r.effective_zone_name = None;
            r.zone_source = None;
            r.default_route_vpn = false;
            r.vpn_role = None;
            r.is_relay = false;
            r.gpu_server = false;
            r.is_management_device = false;
        }
    }

    let mut facets = compute_device_facets(&rows);
    if include_shared {
        facets.shared = Some(facets.shared.unwrap_or(0));
    }
    // Scope-consistent Guest retention:
    // - `scope=all` / `scope=guests` (verified SuperadminGlobal only): KEEP all live Guests!
    // - `scope=others`: exclude Guests (foreign accounts' non-guest devices only).
    // - `scope=own` (default): exclude non-self Guests UNLESS `?access=guest` on a superadmin device.
    match effective_scope {
        SelfDeviceScope::All | SelfDeviceScope::Guests => {}
        SelfDeviceScope::Others => {
            rows.retain(|r| !r.is_guest);
        }
        SelfDeviceScope::Own => {
            if query.access == Some(AccessFilter::Guest) {
                if !caller_can_see_guests {
                    rows.retain(|r| !r.is_guest);
                }
            } else {
                rows.retain(|r| !r.is_guest || r.id == self_hex);
            }
        }
    }
    let page = apply_query(rows, &query);
    let visible = reach_by_node.len();
    tracing::debug!(
        tenant_id = %tid, agent_id = %self_hex, overlay = vis.overlay, acl_mode = vis.acl_mode,
        visible, total = page.total,
        "agent self: device listing"
    );

    let items = page
        .items
        .into_iter()
        .map(|r| {
            let is_cross_tenant = !r.is_shared && !r.tenant_id.is_empty() && r.tenant_id != tid_hex;
            let (
                overlay_ip,
                overlay_node_id,
                magic_dns_name,
                magic_dns_fqdn,
                reachable,
                tenant_id,
                tenant_name,
                owner_username,
                owner_display_name,
            ) = if is_cross_tenant {
                (
                    None,
                    None,
                    None,
                    None,
                    false,
                    Some(r.tenant_id),
                    r.tenant_name,
                    r.owner_username,
                    r.owner_display_name,
                )
            } else {
                let reachable = r
                    .overlay_node_id
                    .as_deref()
                    .and_then(|id| reach_by_node.get(id).copied())
                    .unwrap_or(false);
                (
                    r.overlay_ip,
                    r.overlay_node_id,
                    r.magic_dns_name,
                    r.magic_dns_fqdn,
                    reachable,
                    None,
                    None,
                    None,
                    None,
                )
            };
            VisibleDeviceRow {
                is_self: r.id == self_hex,
                kind: r.kind.to_string(),
                id: r.id,
                name: r.name,
                display_name: r.display_name,
                os: r.os,
                version: r.version,
                presence: presence_str(r.presence).to_string(),
                is_online: r.is_online,
                last_seen_at: r.last_seen_at,
                overlay_ip,
                overlay_node_id,
                magic_dns_name,
                magic_dns_fqdn,
                tags: r.tags,
                reachable,
                ephemeral: r.ephemeral,
                is_guest: r.is_guest,
                is_shared: r.is_shared,
                share_id: r.share_id,
                share_owner: r.share_owner,
                share_ssh: r.share_ssh,
                share_account: r.share_account,
                invite: r.invite,
                public_ip: r.public_ip,
                physical_public_ip: r.physical_public_ip,
                physical_seen_at: r.physical_seen_at,
                country_code: r.country_code,
                country: r.country,
                region: r.region,
                city: r.city,
                lat: r.lat,
                lon: r.lon,
                accuracy_radius_km: r.accuracy_radius_km,
                geo_level: r.geo_level,
                pinned_zone_id: r.pinned_zone_id,
                effective_zone_id: r.effective_zone_id,
                effective_zone_name: r.effective_zone_name,
                zone_source: r.zone_source,
                default_route_vpn: r.default_route_vpn,
                vpn_role: r.vpn_role,
                is_relay: r.is_relay,
                gpu_server: r.gpu_server,
                is_outdated: r.is_outdated,
                is_management_device: !temporary_caller && !agent.agent.is_guest && r.is_management_device,
                device_tier: (!temporary_caller && !agent.agent.is_guest)
                    .then(|| r.device_tier.to_string()),
                is_cross_tenant,
                tenant_id,
                tenant_name,
                owner_username,
                owner_display_name,
            }
        })
        .collect();
    Ok(Json(VisibleDevicesPage {
        items,
        total: page.total,
        page: page.page,
        per_page: page.per_page,
        total_pages: page.total_pages,
        overlay: vis.overlay.to_string(),
        acl_mode: vis.acl_mode.to_string(),
        self_node_id: vis.self_node_id,
        org_name,
        facets: Some(facets),
        superadmin_device: is_superadmin_device,
    }))
}

/// GET /api/agent/self/mesh — the org mesh graph restricted to the caller's
/// visible set: nodes it may see, the agents backing them, and edges whose
/// BOTH ends it may see (an edge to a withheld node would name it). Each node
/// carries a server-computed `label` (the companion has no agent list to join
/// against) and the payload names the caller's `self_node_id`, plus the same
/// `overlay` / `acl_mode` the listing reports so an empty graph can explain
/// itself. `{"enabled": false}` when stats are off, like every stats route.
pub async fn mesh(
    State(state): State<AppState>,
    agent: HostAuthAgent,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable(
            "the fleet module is not mounted on this server".to_string(),
        ));
    };
    let vis = visibility(&state, &agent).await?;
    let (temporary_caller, _) =
        resolve_temporary_caller(fleet, agent.tenant_id, agent.agent_id, vis.self_temporary)
            .await?;
    let (visible, built) = if temporary_caller {
        (HashSet::new(), BuiltMesh::default())
    } else {
        let visible: HashSet<String> = vis.reachable_by_node().into_keys().collect();
        // No node ⇒ nothing to draw; the org's graph is not read at all.
        let built = if visible.is_empty() {
            BuiltMesh::default()
        } else {
            build_mesh(&state.core, agent.tenant_id).await?
        };
        (visible, built)
    };
    tracing::debug!(
        tenant_id = %agent.tenant_id, agent_id = %agent.agent_id,
        overlay = vis.overlay, acl_mode = vis.acl_mode, visible = visible.len(),
        total = built.nodes.len(),
        "agent self: mesh"
    );
    let mut payload = to_payload(built, Some(&visible), vis.self_node_id.as_deref());
    payload["overlay"] = serde_json::Value::String(vis.overlay.to_string());
    payload["acl_mode"] = serde_json::Value::String(vis.acl_mode.to_string());
    Ok(Json(payload))
}

#[derive(Debug, Default, Deserialize)]
pub struct EgressProbeQuery {
    /// FR-134 — management-entry attestation token when the probe traverses a gateway entry.
    #[serde(default)]
    pub entry: Option<String>,
}

/// Compact response from `POST /api/agent/self/egress-probe` (FR-138).
#[derive(Debug, Serialize)]
pub struct EgressProbeResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_public_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_public_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_source: Option<ZoneSource>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hysteresis_held: bool,
}

/// POST /api/agent/self/egress-probe (FR-138) — physical-path egress observation.
///
/// The daemon binds a short-lived HTTPS socket to a physical non-VPN uplink and posts here with
/// its agent bearer token. The server observes the connection's `canonical_public_ip` (honouring
/// FR-134 attested management-entry origins); the device never states an IP in the request body.
pub async fn egress_probe(
    State(state): State<AppState>,
    agent: HostAuthAgent,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<EgressProbeQuery>,
) -> Result<Json<EgressProbeResponse>, ApiError> {
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable(
            "the fleet module is not mounted on this server".to_string(),
        ));
    };
    let tid = agent.tenant_id;
    let aid = agent.agent_id;

    let raw_origin = ConnectionOrigin::capture(
        &headers,
        peer,
        &state.settings.app.business_trusted_proxy_cidrs,
        state.settings.app.rate_limit_trusted_hops,
    );
    let (origin, _entry_id) = meshharbor_mod_fleet::management_path::resolve_origin(
        fleet,
        tid,
        aid,
        query.entry.as_deref(),
        raw_origin,
    )
    .await;
    let observed_ip = origin.observed_public_ip();

    // Reuse the verified live `Agent` row already resolved by `HostAuthAgent`
    // (0 redundant `agents` SELECTs; updated rows invalidate `agent_by_id` /
    // `tenant_active_agents` below).
    let mut row = agent.agent.clone();
    let net_dao = meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db);
    let zones = if let Some(cached) = state.core.control_cache.overlay_network.get_cached(&tid) {
        cached.zones.clone()
    } else {
        net_dao
            .find_for_tenant(tid)
            .await?
            .map(|n| n.zones)
            .unwrap_or_default()
    };

    let now = now_ms_truncated();
    let now_ms = now.timestamp_millis();

    let (before_res, before_source) =
        meshharbor_mod_fleet::socket::resolve_agent_zone_with_source(fleet, &zones, &row, None);
    let before_zone_id = match before_res {
        DeviceZoneResolution::Resolved(z) => Some(z.id.clone()),
        _ => None,
    };

    let probe_country = observed_ip
        .and_then(|ip| state.core.geoip.security_lookup(ip).country_code)
        .map(|c| c.to_ascii_uppercase());
    let probe_zone_id = probe_country
        .as_deref()
        .and_then(|cc| auto_zone_for_country(&zones, Some(cc)))
        .map(|z| z.id.clone());
    let ws_country = meshharbor_mod_fleet::socket::agent_effective_country(fleet, &row);
    let conn_id = fleet
        .rc_hub
        .agent_live_conn_id(aid)
        .unwrap_or_else(|| "__disconnected__".to_string());

    let mut hysteresis_held = false;
    if let Some(ip) = observed_ip {
        // A device currently sitting on an unverified VPN fallback (no clean
        // history yet) has no trusted zone to protect with hysteresis: its
        // first verified physical-path probe commits immediately.
        let decision = if row.pinned_zone_id.is_some()
            || zones.is_empty()
            || matches!(
                before_source,
                Some(meshharbor_remote_control::models::ZoneSource::AutoEgressFallback)
            ) {
            ProbeHysteresisDecision::Commit
        } else {
            fleet.rc_hub.evaluate_probe_hysteresis(
                aid,
                &conn_id,
                before_zone_id.as_deref(),
                probe_country.as_deref(),
                probe_zone_id.as_deref(),
                ws_country.as_deref(),
                row.capabilities.default_route_vpn,
                now_ms,
            )
        };
        match decision {
            ProbeHysteresisDecision::Commit => {
                let ip_str = ip.to_string();
                fleet
                    .agents
                    .update_physical_egress(aid, &ip_str, now, probe_zone_id.as_deref())
                    .await?;
                state.core.control_cache.invalidate_agent_row(tid, aid);
                row.physical_public_ip = Some(ip_str);
                row.physical_seen_at = Some(now);
                if let Some(ref pz) = probe_zone_id {
                    row.last_clean_zone_id = Some(pz.clone());
                }
            }
            ProbeHysteresisDecision::Hold => {
                hysteresis_held = true;
            }
        }
    }

    let (after_res, zone_source) =
        meshharbor_mod_fleet::socket::resolve_agent_zone_with_source(fleet, &zones, &row, None);
    let (zone_id, zone_name) = match after_res {
        DeviceZoneResolution::Resolved(z) => (Some(z.id.clone()), Some(z.name.clone())),
        _ => (None, None),
    };

    if before_zone_id != zone_id && !zones.is_empty() {
        let _ = net_dao.bump_zone_revision(tid).await;
        state.core.control_cache.invalidate_tenant_overlay(tid, None);
        #[cfg(feature = "network")]
        if let Some(network) = state.modules.network.as_ref() {
            network.org_relay.bump_eligibility_generation();
            let snapshot =
                meshharbor_mod_network::network_zones::TenantZoneSnapshot::load_consistent(
                    network, tid,
                )
                .await;
            snapshot.sync_hub_policy_for_agent(network, tid, aid).await;
            if row.peer_relay_policy.serve {
                snapshot
                    .sync_relay_backbone_endpoints_at_current_revision(network, tid, None)
                    .await;
            }
            meshharbor_mod_network::org_relay::recheck_zones(network, aid, "egress_probe").await;
            meshharbor_mod_network::overlay::on_agent_policy_changed(
                network,
                tid,
                aid,
                "zone_policy",
            )
            .await;
        }
        meshharbor_mod_fleet::management_path::sync_tenant_management_paths(fleet, tid).await;
    }

    let physical_public_ip = row
        .physical_public_ip
        .as_deref()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .and_then(meshharbor_core::user_analytics::canonical_public_ip)
        .map(|ip| ip.to_string());
    let current_public_ip = fleet
        .rc_hub
        .agent_live_public_ip(aid)
        .or_else(|| {
            row.public_ip
                .as_deref()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .and_then(meshharbor_core::user_analytics::canonical_public_ip)
        })
        .map(|ip| ip.to_string());

    tracing::debug!(
        tenant_id = %tid,
        agent_id = %aid,
        observed = observed_ip.is_some(),
        hysteresis_held,
        zone_id = ?zone_id,
        zone_source = ?zone_source,
        "agent self: egress probe"
    );

    Ok(Json(EgressProbeResponse {
        ok: true,
        physical_public_ip,
        current_public_ip,
        zone_id,
        zone_name,
        zone_source,
        hysteresis_held,
    }))
}

#[derive(Debug, Deserialize, Default)]
pub struct SelfGpuFleetQuery {
    #[serde(default)]
    pub live: Option<String>,
    #[serde(default)]
    pub wait_ms: Option<u32>,
    #[serde(default)]
    pub hosts: Option<String>,
    #[serde(default)]
    pub interval_ms: Option<u32>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct SelfGpuUsersQuery {
    #[serde(default)]
    pub range: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

/// Resolve the GPU servers visible to `agent`:
/// - Permanent account devices see all active non-temporary marked GPU servers
///   in their org, plus any temporary invited GPU servers present in their
///   shaped overlay netmap.
/// - Defaults to `own` tenant even on superadmin management devices; passing
///   `scope=all` on a verified `SuperadminGlobal` device expands across all
///   active organizations.
/// - Temporary invited guests see NO GPU servers at all (neither inviter GPU
///   servers nor GPU user rollups).
async fn self_visible_gpu_agents(
    state: &AppState,
    fleet: &meshharbor_mod_fleet::FleetState,
    agent: &HostAuthAgent,
    requested_scope: Option<&str>,
) -> Result<Vec<(meshharbor_remote_control::models::Agent, &'static str, bool)>, ApiError> {
    let tid = agent.tenant_id;
    let vis = visibility(state, agent).await?;
    let (temporary_caller, temporary_agents) =
        resolve_temporary_caller(fleet, tid, agent.agent_id, vis.self_temporary).await?;
    if temporary_caller {
        return Ok(Vec::new());
    }
    let caller_scope = resolve_self_caller_scope(state, agent, temporary_caller).await;
    let effective_scope = resolve_self_device_scope(caller_scope, requested_scope)?;
    if matches!(effective_scope, SelfDeviceScope::Guests) {
        return Err(ApiError::BadRequest(
            "GPU fleet scope must be one of: own, all, others".into(),
        ));
    }
    let include_cross_tenant = matches!(
        effective_scope,
        SelfDeviceScope::All | SelfDeviceScope::Others
    );

    let mut shaped_agent_ids: HashSet<ObjectId> = HashSet::new();
    shaped_agent_ids.insert(agent.agent_id);
    for (n, _) in vis.nodes.iter().flatten() {
        if let NodeRef::Agent { agent_id } = n.node_ref {
            shaped_agent_ids.insert(agent_id);
        }
    }

    let active_agents = list_active_agents_cached(fleet, tid).await?;
    let mut out = Vec::new();
    if !matches!(effective_scope, SelfDeviceScope::Others | SelfDeviceScope::Guests) {
        for a in active_agents.iter().filter(|a| a.gpu_server) {
            let Some(aid) = a.id else { continue };
            // Match default `/api/agent/self/devices`: hide non-self Guest devices
            // and quarantined/deleted rows consistently across discovery & GPU views.
            if (a.is_guest && aid != agent.agent_id)
                || a.deleted_at.is_some()
                || a.status == meshharbor_remote_control::models::AgentStatus::Quarantined
            {
                continue;
            }
            let is_temp = temporary_agents.contains(&aid);
            let in_netmap = shaped_agent_ids.contains(&aid);
            if is_temp {
                if in_netmap {
                    out.push((a.clone(), "invited", false));
                }
            } else {
                out.push((a.clone(), "org", false));
            }
        }
    }
    if include_cross_tenant {
        let active_foreign_tids: Vec<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM tenants WHERE deleted_at IS NULL AND NOT is_archived AND id <> $1",
        )
        .bind(tid)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(meshharbor_services::dao::base::map_pg_err)?;
        if !active_foreign_tids.is_empty() {
            let live_invited: HashSet<ObjectId> = sqlx::query_scalar::<_, ObjectId>(
                "SELECT DISTINCT agent_id FROM device_invites \
                 WHERE (state = 'enrolled' OR removal_pending) \
                   AND agent_id IS NOT NULL",
            )
            .fetch_all(state.core.db.pool())
            .await
            .map_err(meshharbor_services::dao::base::map_pg_err)?
            .into_iter()
            .collect();
            for other_tid in active_foreign_tids {
                let foreign = list_active_agents_cached(fleet, other_tid).await?;
                for a in foreign.iter().filter(|a| {
                    a.gpu_server
                        && !a.is_guest
                        && !a.ephemeral
                        && a.deleted_at.is_none()
                        && a.status != meshharbor_remote_control::models::AgentStatus::Quarantined
                }) {
                    let Some(aid) = a.id else { continue };
                    if live_invited.contains(&aid) {
                        continue;
                    }
                    out.push((a.clone(), "org", false));
                }
            }
        }
    }
    out.sort_by(|(a, _, _), (b, _, _)| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    Ok(out)
}

/// `GET /api/agent/self/gpu/fleet?live=0|1&wait_ms=0..3000&hosts=` — device's own
/// view of visible GPU servers for `mh nvitop` and the desktop companion tray.
pub async fn gpu_fleet(
    State(state): State<AppState>,
    agent: HostAuthAgent,
    Query(query): Query<SelfGpuFleetQuery>,
) -> Result<Json<meshharbor_mod_fleet::gpu::routes::GpuFleetResponse>, ApiError> {
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable(
            "the fleet module is not mounted on this server".to_string(),
        ));
    };
    if !fleet.gpu.settings.enabled {
        return Err(ApiError::NotFound("GPU monitoring is disabled".to_string()));
    }
    let live = matches!(
        query
            .live
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes")
    );
    let wait_ms = query.wait_ms.unwrap_or(0).min(3_000);
    let host_filter: HashSet<String> = query
        .hosts
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let entries: Vec<_> = self_visible_gpu_agents(&state, fleet, &agent, query.scope.as_deref())
        .await?
        .into_iter()
        .filter(|(a, _, _)| {
            if host_filter.is_empty() {
                return true;
            }
            a.id.is_some_and(|id| host_filter.contains(&id.to_hex().to_ascii_lowercase()))
                || host_filter.contains(&a.name.to_ascii_lowercase())
                || a.display_name
                    .as_deref()
                    .is_some_and(|dn| host_filter.contains(&dn.to_ascii_lowercase()))
        })
        .collect();

    Ok(Json(
        meshharbor_mod_fleet::gpu::routes::build_fleet_response(
            fleet,
            entries,
            live,
            wait_ms,
            false,
            query.interval_ms,
        )
        .await,
    ))
}

/// `GET /api/agent/self/gpu/users?range=24h|7d|30d` — per-Linux-user GPU·h
/// rollup over the GPU servers visible to this device (for `mh nvitop users`).
pub async fn gpu_users(
    State(state): State<AppState>,
    agent: HostAuthAgent,
    Query(query): Query<SelfGpuUsersQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable(
            "the fleet module is not mounted on this server".to_string(),
        ));
    };
    if !fleet.gpu.settings.enabled {
        return Err(ApiError::NotFound("GPU monitoring is disabled".to_string()));
    }
    let range = query.range.as_deref().unwrap_or("24h");
    let entries = self_visible_gpu_agents(&state, fleet, &agent, query.scope.as_deref()).await?;
    let agents_only: Vec<meshharbor_remote_control::models::Agent> =
        entries.iter().map(|(a, _, _)| a.clone()).collect();
    let mut visible_map: HashMap<ObjectId, (ObjectId, String)> = HashMap::new();
    for (a, _, _) in &entries {
        if let Some(id) = a.id {
            visible_map.insert(
                id,
                (
                    a.tenant_id,
                    a.display_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| a.name.clone()),
                ),
            );
        }
    }
    let ids: Vec<ObjectId> = visible_map.keys().copied().collect();
    let snaps = fleet
        .gpu
        .load_snapshots_for_fleet(&fleet.core.db, &ids)
        .await;
    let live_reports =
        meshharbor_mod_fleet::gpu::routes::filter_live_gpu_reports(fleet, &agents_only, snaps)
            .await;
    let users = meshharbor_mod_fleet::gpu::history::query_users(
        &fleet.core.db,
        &visible_map,
        range,
        &live_reports,
    )
    .await
    .map_err(|e| ApiError::Internal(format!("GPU users query failed: {e}")))?;

    Ok(Json(serde_json::json!({
        "range": range,
        "users": users,
    })))
}

/// Pure visibility predicate for home-tenant and foreign-tenant rows in
/// `GET /api/agent/self/devices`, ensuring:
/// - `Own` (default): own non-guest devices only (plus self if self is a guest), 0 foreign, 0 other guests.
/// - `All` (superadmin only): own + foreign + ALL live unlogged-in `is_guest` devices!
/// - `Others` (superadmin only): foreign non-guest devices only (0 own, 0 guests).
/// - `Guests` (superadmin only): ALL live `is_guest` devices across home & foreign tenants.
fn self_scope_visibility_flags(
    effective_scope: SelfDeviceScope,
    caller_can_see_guests: bool,
    access: Option<AccessFilter>,
) -> (bool, bool, bool, bool, bool) {
    let include_home_own = matches!(effective_scope, SelfDeviceScope::Own | SelfDeviceScope::All);
    let include_home_guests = matches!(
        effective_scope,
        SelfDeviceScope::All | SelfDeviceScope::Guests
    ) || (caller_can_see_guests && access == Some(AccessFilter::Guest));
    let query_foreign = !matches!(effective_scope, SelfDeviceScope::Own)
        || (caller_can_see_guests && access == Some(AccessFilter::Guest));
    let foreign_guests_only = matches!(effective_scope, SelfDeviceScope::Guests)
        || (matches!(effective_scope, SelfDeviceScope::Own)
            && access == Some(AccessFilter::Guest));
    let foreign_exclude_guests = matches!(effective_scope, SelfDeviceScope::Others);
    (
        include_home_own,
        include_home_guests,
        query_foreign,
        foreign_guests_only,
        foreign_exclude_guests,
    )
}

#[cfg(any(feature = "network", test))]
fn should_query_tunnel_clients(
    temporary_caller: bool,
    full_account_inventory: bool,
    has_client_nodes: bool,
) -> bool {
    !temporary_caller && (full_account_inventory || has_client_nodes)
}

#[cfg(any(feature = "network", test))]
fn should_include_tunnel_client(
    temporary_caller: bool,
    in_netmap: bool,
    full_account_inventory: bool,
) -> bool {
    !temporary_caller && (in_netmap || full_account_inventory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_inventory_includes_nodeless_tunnel_clients_while_guest_excludes_all_peers() {
        // Permanent caller (`temporary_caller == false, full_account_inventory == true`)
        // queries and includes active tunnel clients even without overlay nodes.
        assert!(should_query_tunnel_clients(false, true, false));
        assert!(should_include_tunnel_client(false, false, true));
        assert!(should_include_tunnel_client(false, true, true));

        // Temporary guest (`temporary_caller == true`) never queries or includes
        // tunnel clients, even if a client node appears in its shaped netmap.
        assert!(!should_query_tunnel_clients(true, false, false));
        assert!(!should_query_tunnel_clients(true, false, true));
        assert!(!should_include_tunnel_client(true, false, false));
        assert!(!should_include_tunnel_client(true, true, false));

        // Temporary guest emits ONLY itself in `/api/agent/self/devices`, never
        // inviter peers even when `in_netmap == true`.
        assert!(should_include_agent_row(true, true, true, true));
        assert!(should_include_agent_row(true, false, true, true));
        assert!(!should_include_agent_row(false, true, true, false));
        assert!(!should_include_agent_row(false, true, true, true));

        // Permanent caller sees permanent devices plus netmap-visible invited devices.
        assert!(should_include_agent_row(false, false, false, false));
        assert!(should_include_agent_row(false, true, false, true));
        assert!(!should_include_agent_row(false, false, false, true));
    }

    #[test]
    fn self_device_scope_enforces_own_default_superadmin_modes_and_ordinary_isolation() {
        let superadmin = SelfCallerScope::SuperadminGlobal(
            meshharbor_core::grants::platform::SuperadminDeviceProof {
                home_tenant_id: ObjectId::new(),
                policy_revision: 4,
            },
        );
        // Superadmin management device defaults to Own, supports All / Others / Guests / Own / Tenant, rejects unknown.
        assert_eq!(
            resolve_self_device_scope(superadmin, None).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(superadmin, Some("own")).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(superadmin, Some("tenant")).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(superadmin, Some("all")).unwrap(),
            SelfDeviceScope::All
        );
        assert_eq!(
            resolve_self_device_scope(superadmin, Some(" ALL ")).unwrap(),
            SelfDeviceScope::All
        );
        assert_eq!(
            resolve_self_device_scope(superadmin, Some("others")).unwrap(),
            SelfDeviceScope::Others
        );
        assert_eq!(
            resolve_self_device_scope(superadmin, Some("guests")).unwrap(),
            SelfDeviceScope::Guests
        );
        assert!(resolve_self_device_scope(superadmin, Some("bogus")).is_err());

        // Ordinary callers ALWAYS stay own-tenant even if `?scope=all|others|guests` is passed.
        assert_eq!(
            resolve_self_device_scope(SelfCallerScope::OwnTenant, None).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(SelfCallerScope::OwnTenant, Some("all")).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(SelfCallerScope::OwnTenant, Some("others")).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(SelfCallerScope::OwnTenant, Some("guests")).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(SelfCallerScope::OwnTenant, Some("own")).unwrap(),
            SelfDeviceScope::Own
        );
        assert_eq!(
            resolve_self_device_scope(SelfCallerScope::OwnTenant, Some("tenant")).unwrap(),
            SelfDeviceScope::Own
        );
        assert!(resolve_self_device_scope(SelfCallerScope::OwnTenant, Some("bogus")).is_err());
    }

    #[test]
    fn self_scope_visibility_includes_guests_under_all_and_guests_only() {
        // Default `Own`: home own devices ONLY — 0 guests, 0 foreign tenants.
        assert_eq!(
            self_scope_visibility_flags(SelfDeviceScope::Own, true, None),
            (true, false, false, false, false)
        );
        // `All` (superadmin): home own + home guests + foreign non-guests + foreign guests!
        assert_eq!(
            self_scope_visibility_flags(SelfDeviceScope::All, true, None),
            (true, true, true, false, false)
        );
        // `Others` (superadmin): foreign non-guests ONLY (0 home, 0 guests).
        assert_eq!(
            self_scope_visibility_flags(SelfDeviceScope::Others, true, None),
            (false, false, true, false, true)
        );
        // `Guests` (superadmin): home guests + foreign guests ONLY (0 non-guests).
        assert_eq!(
            self_scope_visibility_flags(SelfDeviceScope::Guests, true, None),
            (false, true, true, true, false)
        );
        // Non-superadmin caller (`caller_can_see_guests == false`) even with `access=guest`:
        // strictly 0 foreign, 0 guests!
        assert_eq!(
            self_scope_visibility_flags(SelfDeviceScope::Own, false, Some(AccessFilter::Guest)),
            (true, false, false, true, false)
        );
    }
}
