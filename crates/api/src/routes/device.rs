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

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use meshharbor_db::models::{DeviceShareGrant, Tenant, User};
use meshharbor_id::{DateTimeExt, ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    Agent, AgentStatus, DeviceListFacets, FacetBucket, InviteWindow, NetworkZone, NodeRef, OsKind,
    OverlayNode, TunnelClient, VpnNodeRole,
};
use meshharbor_services::dao::base::{DaoError, map_pg_err};
use meshharbor_services::dao::device_share::DeviceShareDao;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use meshharbor_core::{ApiError, extractors::auth::AuthUser};

use crate::state::AppState;
use meshharbor_mod_fleet::agent::{AgentPresence, agent_presence_batch, derive_agent_presence};

/// Fields are declared INLINE, deliberately not `#[serde(flatten)]
/// PaginationParams` — axum's `Query` deserializes via serde_urlencoded,
/// which hands every value to serde as a string, and `flatten` forces the
/// fields behind it through `deserialize_any`, where `u64` then rejects
/// `"1"`. The postmortem lives on `agent_exec.rs`'s `AuditQuery`.
#[derive(Debug, Default, Deserialize)]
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
    /// Optional owner account filter (ObjectId hex).
    #[serde(default)]
    pub owner_user_id: Option<String>,
    /// Optional owner substring/exact filter matching `owner_username`,
    /// `owner_email`, `owner_display_name`, `owner_user_id`, `tenant_id`, or `tenant_name`.
    #[serde(default)]
    pub owner: Option<String>,
    /// `"own"` (default, alias `"tenant"`) | `"all"` | `"others"` | `"guests"`.
    /// Defaults to `"own"` (caller's own tenant non-guest devices only).
    /// Authenticated platform superadmins may query `"all"`, `"others"`, or `"guests"`.
    /// Non-admins are ALWAYS strictly scoped to `"own"`.
    #[serde(default)]
    pub scope: Option<String>,
    /// `online` | `stale` | `offline` | `unhealthy` (`stale` or `offline`).
    #[serde(default)]
    pub presence: Option<String>,
    /// `owned` | `guest` | `invited` | `ephemeral` | `shared`.
    #[serde(default)]
    pub access: Option<String>,
    /// `linux` | `windows` | `macos` | `android` | `ios` (case-insensitive).
    #[serde(default)]
    pub os: Option<String>,
    /// `vpn_exit` | `vpn_entry` | `vpn` | `relay` | `gpu` | `management` | `overlay` | `no_overlay`.
    #[serde(default)]
    pub role: Option<String>,
    /// `outdated` | `current` (semver comparison against server `CARGO_PKG_VERSION`).
    #[serde(default)]
    pub version_state: Option<String>,
    /// Exact or prefix match on device version (optional leading `v` ignored).
    #[serde(default)]
    pub version: Option<String>,
    /// Case-insensitive ISO-2 country code (e.g. `CN`, `HK`, `JP`, `US`).
    #[serde(default)]
    pub country: Option<String>,
    /// `effective_zone_id` match (case-insensitive).
    #[serde(default)]
    pub zone: Option<String>,
    /// Case-insensitive tag match (comma-separated multi-tag AND match).
    #[serde(default)]
    pub tag: Option<String>,
    /// MeshHarbor v7.20 — opt-in flag (`1` / `true`) sent by v7.20+ daemons on
    /// `/api/agent/self/devices` to include received cross-account shares and
    /// populate `facets.shared`. Omitted by v7.19 daemons for safe rolling upgrades.
    #[serde(default)]
    pub include_shared: Option<String>,
}

/// Distinct owner account entry for the Web UI Account Filter dropdown,
/// computed pre-pagination so the filter retains all visible accounts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DeviceOwnerFacet {
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub count: u64,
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
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_name: Option<String>,
    pub owner_user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_username: Option<String>,
    /// Platform-admin cross-tenant view only: user IDs with an active (unrevoked,
    /// unexpired) device share grant for this device. Omitted when empty or for
    /// non-admin callers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_with_user_ids: Vec<String>,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_route_vpn: bool,
    /// Smart Mesh VPN role (`"entry"` | `"exit"` | `"both"`), omitted when none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_role: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_relay: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu_server: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_outdated: bool,
    /// Super-admin only: true for auto-enrolled fresh Guest devices; omitted otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_guest: bool,
    /// Cross-account device shared with the calling device's owner (agent-self view only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_shared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_owner: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub share_ssh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_account: Option<String>,
    /// True for devices configured as management devices (DB `management_grants`
    /// or static `management_domain` pin); omitted otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_management_device: bool,
    /// 3-tier permission level: `"management"` | `"standard"` | `"invited"`.
    pub device_tier: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_inventory: Option<meshharbor_remote_control::gpu::GpuInventory>,
}

/// Classify a device row's 3-tier permission level (`management` > `standard` > `invited`).
pub(crate) fn compute_device_tier(
    is_management_device: bool,
    is_guest: bool,
    is_invited: bool,
    is_shared: bool,
    ephemeral: bool,
) -> &'static str {
    if is_guest || is_invited || is_shared || ephemeral {
        "invited"
    } else if is_management_device {
        "management"
    } else {
        "standard"
    }
}

/// Normalized visibility scope for `GET /api/tenant/{tid}/device`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceListScope {
    Own,
    All,
    Others,
    Guests,
}

/// Resolve the effective visibility scope for `GET /api/tenant/{tid}/device`.
///
/// - Default (`None`) is ALWAYS `Own` (caller's own tenant non-guest devices only).
/// - Authenticated platform superadmins (`is_platform_admin == true`) may query
///   `all` (all accounts + live guests), `others` (foreign non-guest devices),
///   or `guests` (all live unlogged-in guest devices).
/// - Non-platform-admins are ALWAYS forced to `Own` (zero cross-tenant or guest oracle).
pub(crate) fn resolve_device_list_scope_mode(
    is_platform_admin: bool,
    scope: Option<&str>,
) -> Result<DeviceListScope, ApiError> {
    match scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("own" | "tenant") => Ok(DeviceListScope::Own),
        Some("all") => Ok(if is_platform_admin {
            DeviceListScope::All
        } else {
            DeviceListScope::Own
        }),
        Some("others") => Ok(if is_platform_admin {
            DeviceListScope::Others
        } else {
            DeviceListScope::Own
        }),
        Some("guests") => Ok(if is_platform_admin {
            DeviceListScope::Guests
        } else {
            DeviceListScope::Own
        }),
        Some(other) => Err(ApiError::BadRequest(format!("Unknown scope: {other}"))),
    }
}

/// Legacy boolean view of [`resolve_device_list_scope_mode`]: `true` when the
/// query aggregates across multiple active tenants.
#[cfg(test)]
pub(crate) fn resolve_device_list_scope(
    is_platform_admin: bool,
    scope: Option<&str>,
) -> Result<bool, ApiError> {
    Ok(!matches!(
        resolve_device_list_scope_mode(is_platform_admin, scope)?,
        DeviceListScope::Own
    ))
}

/// Group active (unrevoked, unexpired, tenant-and-owner-matched) device share
/// recipients by `device_id`. Excludes self-shares and deduplicates deterministically.
pub(crate) fn collect_active_share_recipients_by_device(
    grants: &[DeviceShareGrant],
    agent_owner_tenant: &HashMap<ObjectId, (ObjectId, ObjectId)>,
    now: DateTime<Utc>,
) -> HashMap<ObjectId, Vec<ObjectId>> {
    let mut by_device: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for g in grants {
        if !g.live_at(now) {
            continue;
        }
        if g.recipient_user_id == g.owner_user_id {
            continue;
        }
        if agent_owner_tenant.get(&g.device_id) != Some(&(g.tenant_id, g.owner_user_id)) {
            continue;
        }
        by_device
            .entry(g.device_id)
            .or_default()
            .push(g.recipient_user_id);
    }
    for recipients in by_device.values_mut() {
        recipients.sort();
        recipients.dedup();
    }
    by_device
}

/// Compute distinct pre-pagination owner facets for the Account Filter,
/// counting both owned devices and (in platform-admin cross-tenant view)
/// devices actively shared to each user (deduplicated per device).
/// Sorted with `current_user_id` first, then by device count descending, then
/// display label / user_id ascending for deterministic tiebreaking.
pub(crate) fn compute_owner_facets(
    rows: &[DeviceRow],
    users_by_id: &HashMap<ObjectId, User>,
    current_user_id: &str,
) -> Vec<DeviceOwnerFacet> {
    let users_by_hex: HashMap<String, &User> = users_by_id
        .iter()
        .map(|(id, u)| (id.to_hex(), u))
        .collect();
    let mut by_owner: HashMap<&str, DeviceOwnerFacet> = HashMap::new();
    let mut seen_devices: HashMap<&str, HashSet<(&'static str, &str)>> = HashMap::new();

    let fill_user_meta = |entry: &mut DeviceOwnerFacet, uid: &str| {
        if let Some(user) = users_by_hex.get(uid) {
            if entry.email.is_none() && !user.email.trim().is_empty() {
                entry.email = Some(user.email.clone());
            }
            if entry.display_name.is_none() && !user.display_name.trim().is_empty() {
                entry.display_name = Some(user.display_name.clone());
            }
            if entry.username.is_none() && !user.username.trim().is_empty() {
                entry.username = Some(user.username.clone());
            }
        }
    };

    for row in rows {
        if row.is_guest {
            continue;
        }
        let device_key = (row.kind, row.id.as_str());
        if !row.owner_user_id.is_empty()
            && seen_devices
                .entry(row.owner_user_id.as_str())
                .or_default()
                .insert(device_key)
        {
            let entry = by_owner
                .entry(row.owner_user_id.as_str())
                .or_insert_with(|| DeviceOwnerFacet {
                    user_id: row.owner_user_id.clone(),
                    email: row.owner_email.clone(),
                    display_name: row.owner_display_name.clone(),
                    username: row.owner_username.clone(),
                    count: 0,
                });
            entry.count += 1;
            if entry.email.is_none() {
                entry.email = row.owner_email.clone();
            }
            if entry.display_name.is_none() {
                entry.display_name = row.owner_display_name.clone();
            }
            if entry.username.is_none() {
                entry.username = row.owner_username.clone();
            }
            fill_user_meta(entry, row.owner_user_id.as_str());
        }

        for recipient_uid in &row.shared_with_user_ids {
            if recipient_uid.is_empty() {
                continue;
            }
            if !seen_devices
                .entry(recipient_uid.as_str())
                .or_default()
                .insert(device_key)
            {
                continue;
            }
            let entry = by_owner
                .entry(recipient_uid.as_str())
                .or_insert_with(|| DeviceOwnerFacet {
                    user_id: recipient_uid.clone(),
                    email: None,
                    display_name: None,
                    username: None,
                    count: 0,
                });
            entry.count += 1;
            fill_user_meta(entry, recipient_uid.as_str());
        }
    }
    let mut facets: Vec<DeviceOwnerFacet> = by_owner.into_values().collect();
    facets.sort_by(|a, b| {
        let a_self = a.user_id == current_user_id;
        let b_self = b.user_id == current_user_id;
        b_self
            .cmp(&a_self)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| {
                let a_label = a
                    .display_name
                    .as_deref()
                    .or(a.email.as_deref())
                    .or(a.username.as_deref())
                    .unwrap_or(a.user_id.as_str())
                    .to_lowercase();
                let b_label = b
                    .display_name
                    .as_deref()
                    .or(b.email.as_deref())
                    .or(b.username.as_deref())
                    .unwrap_or(b.user_id.as_str())
                    .to_lowercase();
                a_label.cmp(&b_label)
            })
            .then_with(|| a.user_id.cmp(&b.user_id))
    });
    facets
}

/// Filter assembled device rows by `owner_user_id` before pagination, matching
/// non-guest devices owned by `owner_user_id` as well as devices actively
/// shared to them (populated only in the platform-admin cross-tenant view).
/// Guest rows are ALWAYS excluded when an explicit owner filter is active so
/// selecting the super-admin's personal account never mixes Guests in.
pub(crate) fn filter_rows_by_owner(
    mut rows: Vec<DeviceRow>,
    owner_user_id: Option<&str>,
) -> Vec<DeviceRow> {
    if let Some(owner) = owner_user_id {
        rows.retain(|r| {
            !r.is_guest
                && (r.owner_user_id == owner
                    || r.shared_with_user_ids.iter().any(|uid| uid == owner))
        });
    }
    rows
}

/// Filter assembled device rows by `owner` query string (case-insensitive
/// substring or exact match against `owner_username`, `owner_email`,
/// `owner_display_name`, `owner_user_id`, `tenant_id`, or `tenant_name`,
/// ignoring an optional leading `@`). Excludes Guest rows when active.
pub(crate) fn filter_rows_by_owner_query(
    mut rows: Vec<DeviceRow>,
    owner_query: Option<&str>,
) -> Vec<DeviceRow> {
    let Some(raw) = owner_query.map(str::trim).filter(|s| !s.is_empty()) else {
        return rows;
    };
    let needle = raw.strip_prefix('@').unwrap_or(raw).trim().to_lowercase();
    if needle.is_empty() {
        return rows;
    }
    rows.retain(|r| {
        if r.is_guest {
            return false;
        }
        r.owner_username
            .as_deref()
            .is_some_and(|u| u.to_lowercase().contains(&needle))
            || r.owner_email
                .as_deref()
                .is_some_and(|e| e.to_lowercase().contains(&needle))
            || r.owner_display_name
                .as_deref()
                .is_some_and(|d| d.to_lowercase().contains(&needle))
            || r.tenant_name
                .as_deref()
                .is_some_and(|t| t.to_lowercase().contains(&needle))
            || r.owner_user_id.eq_ignore_ascii_case(&needle)
            || r.tenant_id.eq_ignore_ascii_case(&needle)
    });
    rows
}

fn enrich_row_metadata(
    row: &mut DeviceRow,
    tenants_by_id: &HashMap<ObjectId, Tenant>,
    users_by_id: &HashMap<ObjectId, User>,
    tenant_oid: ObjectId,
    owner_oid: ObjectId,
) {
    if let Some(tenant) = tenants_by_id.get(&tenant_oid) {
        row.tenant_name = Some(tenant.name.clone());
    }
    if let Some(user) = users_by_id.get(&owner_oid) {
        if !user.email.trim().is_empty() {
            row.owner_email = Some(user.email.clone());
        }
        if !user.display_name.trim().is_empty() {
            row.owner_display_name = Some(user.display_name.clone());
        }
        if !user.username.trim().is_empty() {
            row.owner_username = Some(user.username.clone());
        }
    }
}

pub async fn list_devices(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(params): Query<DeviceListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".to_string()))?;
    let is_padmin = meshharbor_core::grants::platform::web_superadmin_home(
        &state.core,
        auth.user_id,
    )
    .await
    .is_some()
        || meshharbor_core::grants::platform::operator(&state.core, auth.user_id, None).await;
    meshharbor_core::guards::require_member_or_active_admin(
        &state.core,
        tid,
        auth.user_id,
        is_padmin,
    )
    .await?;
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable(
            "the fleet module is not mounted on this server".to_string(),
        ));
    };

    let query = parse_query(&params)?;
    let kind_filter = query.kind.clone();
    let scope_mode = match resolve_device_list_scope_mode(is_padmin, params.scope.as_deref())? {
        DeviceListScope::Own
            if is_padmin
                && params.scope.as_deref().is_none_or(|s| s.trim().is_empty())
                && query.access == Some(AccessFilter::Guest) =>
        {
            DeviceListScope::Guests
        }
        other => other,
    };
    let cross_tenant = !matches!(scope_mode, DeviceListScope::Own);
    let owner_filter: Option<String> = params
        .owner_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            ObjectId::parse_str(raw)
                .map(|oid| oid.to_hex())
                .map_err(|_| ApiError::BadRequest("Invalid owner_user_id".to_string()))
        })
        .transpose()?;
    let owner_text_filter = params
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // ── Fetch + join ────────────────────────────────────────────
    let mut tenants_by_id: HashMap<ObjectId, Tenant> = HashMap::new();
    let mut zones_by_tenant: HashMap<ObjectId, Vec<NetworkZone>> = HashMap::new();
    let mut dns_domain_by_tenant: HashMap<ObjectId, String> = HashMap::new();

    let (mut agents, mut clients, nodes, mut invites): (
        Vec<Agent>,
        Vec<TunnelClient>,
        Vec<OverlayNode>,
        HashMap<ObjectId, InviteWindow>,
    ) = if cross_tenant {
        let active_tenant_ids: Vec<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM tenants WHERE deleted_at IS NULL AND NOT is_archived",
        )
        .fetch_all(state.core.db.pool())
        .await
        .map_err(map_pg_err)?;
        let active_tenants = state.tenants.find_by_ids(&active_tenant_ids).await?;
        for t in active_tenants {
            if let Some(id) = t.id {
                if let Some(domain) = t.settings.magic_dns_domain.clone() {
                    dns_domain_by_tenant.insert(id, domain);
                }
                tenants_by_id.insert(id, t);
            }
        }
        let active_tids: Vec<ObjectId> = tenants_by_id.keys().copied().collect();

        let agents: Vec<Agent> = if kind_filter.as_deref() == Some("tunnel_client") {
            Vec::new()
        } else {
            fleet
                .agents
                .list_all_active()
                .await?
                .into_iter()
                .filter(|a| tenants_by_id.contains_key(&a.tenant_id))
                .collect()
        };

        let overlay_nets = if active_tids.is_empty() {
            Vec::new()
        } else {
            meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db)
                .list_all()
                .await?
                .into_iter()
                .filter(|n| tenants_by_id.contains_key(&n.tenant_id))
                .collect()
        };
        let mut net_id_by_tenant: HashMap<ObjectId, ObjectId> = HashMap::new();
        for net in overlay_nets {
            if let Some(nid) = net.id {
                net_id_by_tenant.insert(net.tenant_id, nid);
            }
            zones_by_tenant.insert(net.tenant_id, net.zones);
        }

        #[cfg(feature = "network")]
        let (clients, nodes) = match state.modules.network.as_ref() {
            Some(network) if !active_tids.is_empty() => {
                let clients = if kind_filter.as_deref() == Some("agent") {
                    Vec::new()
                } else {
                    list_active_tunnel_clients_for_tenants(&state.core.db, &active_tids).await?
                };
                let node_ids: Vec<ObjectId> = sqlx::query_scalar(
                    "SELECT id FROM overlay_nodes \
                     WHERE tenant_id = ANY($1) AND deleted_at IS NULL \
                     ORDER BY created_at ASC",
                )
                .bind(&active_tids)
                .fetch_all(state.core.db.pool())
                .await
                .map_err(map_pg_err)?;
                let mut nodes: Vec<OverlayNode> = network
                    .overlay_nodes
                    .find_by_ids(&node_ids)
                    .await?
                    .into_iter()
                    .filter(|n| net_id_by_tenant.get(&n.tenant_id) == Some(&n.network_id))
                    .collect();
                nodes.sort_by_key(|n| n.created_at);
                (clients, nodes)
            }
            _ => (Vec::new(), Vec::new()),
        };
        #[cfg(not(feature = "network"))]
        let (clients, nodes): (Vec<TunnelClient>, Vec<OverlayNode>) = (Vec::new(), Vec::new());

        let invites = invite_windows_batch(fleet, &active_tids).await;
        (agents, clients, nodes, invites)
    } else {
        if let Ok(tenant) = state.tenants.find_by_id(tid).await {
            if let Some(domain) = tenant.settings.magic_dns_domain.clone() {
                dns_domain_by_tenant.insert(tid, domain);
            }
            tenants_by_id.insert(tid, tenant);
        }

        let agents = if kind_filter.as_deref() == Some("tunnel_client") {
            Vec::new()
        } else {
            fleet.agents.list_all_active_for_tenant(tid).await?
        };

        #[cfg(feature = "network")]
        let (clients, nodes, zones) = match state.modules.network.as_ref() {
            Some(network) => {
                let clients = if kind_filter.as_deref() == Some("agent") {
                    Vec::new()
                } else {
                    network
                        .tunnel_clients
                        .list_all_active_for_tenant(tid)
                        .await?
                };
                let (nodes, zones) = match network.overlay_networks.find_for_tenant(tid).await? {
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
                        (nodes, net.zones)
                    }
                    None => (Vec::new(), Vec::new()),
                };
                (clients, nodes, zones)
            }
            None => {
                let zones =
                    meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db)
                        .find_for_tenant(tid)
                        .await?
                        .map(|n| n.zones)
                        .unwrap_or_default();
                (Vec::new(), Vec::new(), zones)
            }
        };
        #[cfg(not(feature = "network"))]
        let (clients, nodes, zones): (Vec<TunnelClient>, Vec<OverlayNode>, Vec<NetworkZone>) = {
            let zones =
                meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db)
                    .find_for_tenant(tid)
                    .await?
                    .map(|n| n.zones)
                    .unwrap_or_default();
            (Vec::new(), Vec::new(), zones)
        };
        zones_by_tenant.insert(tid, zones);
        let invites = invite_windows(fleet, tid).await;
        (agents, clients, nodes, invites)
    };

    // Enforce exact scope partition:
    // - Own (default): ONLY caller's own tenant non-guest devices (hides foreign accounts & guests)
    // - All (superadmin): ALL accounts' devices + ALL live unlogged-in guest devices
    // - Others (superadmin): foreign accounts' non-guest devices only
    // - Guests (superadmin): ALL live unlogged-in guest devices across all active tenants
    match scope_mode {
        DeviceListScope::Own => {
            agents.retain(|a| !a.is_guest);
        }
        DeviceListScope::All => {
            agents.retain(|a| {
                !a.is_guest
                    || a.status != meshharbor_remote_control::models::AgentStatus::Quarantined
            });
        }
        DeviceListScope::Others => {
            agents.retain(|a| !a.is_guest && a.tenant_id != tid);
            clients.retain(|c| c.tenant_id != tid);
        }
        DeviceListScope::Guests => {
            agents.retain(|a| {
                a.is_guest
                    && a.status != meshharbor_remote_control::models::AgentStatus::Quarantined
            });
            clients.clear();
        }
    }

    // Resolve unified management devices (DB `management_grants` + static
    // `management_domain` pins) in ONE batched query across all active tenants.
    let active_tenant_owners: HashMap<ObjectId, ObjectId> = tenants_by_id
        .iter()
        .filter(|(_, t)| t.deleted_at.is_none() && !t.is_archived)
        .map(|(&id, t)| (id, t.owner_id))
        .collect();
    let management_devices_by_tenant =
        meshharbor_core::grants::management_devices_for_tenants(&state.core, &active_tenant_owners)
            .await?;

    // Platform-admin cross-tenant view only: load active (unrevoked, unexpired)
    // device share grants in ONE batched query so Account Filter includes devices
    // actively shared to a user. Non-admins never receive share annotations.
    let share_recipients_by_device: HashMap<ObjectId, Vec<ObjectId>> =
        if cross_tenant && !agents.is_empty() {
            let now = now_ms_truncated();
            let agent_ids: Vec<ObjectId> = agents.iter().filter_map(|a| a.id).collect();
            let agent_owner_tenant: HashMap<ObjectId, (ObjectId, ObjectId)> = agents
                .iter()
                .filter_map(|a| a.id.map(|id| (id, (a.tenant_id, a.owner_user_id))))
                .collect();
            let active_grants = DeviceShareDao::new(&state.core.db)
                .list_active_for_devices(&agent_ids, now)
                .await?;
            collect_active_share_recipients_by_device(&active_grants, &agent_owner_tenant, now)
        } else {
            HashMap::new()
        };

    // Batch-load owner + active share recipient user records once across all rows (zero N+1 queries).
    let owner_ids: Vec<ObjectId> = agents
        .iter()
        .map(|a| a.owner_user_id)
        .chain(clients.iter().map(|c| c.owner_user_id))
        .chain(
            share_recipients_by_device
                .values()
                .flat_map(|v| v.iter().copied()),
        )
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let users_by_id: HashMap<ObjectId, User> = if owner_ids.is_empty() {
        HashMap::new()
    } else {
        state
            .users
            .find_by_ids(&owner_ids)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|u| u.id.map(|id| (id, u)))
            .collect()
    };

    let mut node_by_agent = HashMap::new();
    let mut node_by_client = HashMap::new();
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

    let mut rows: Vec<DeviceRow> = Vec::with_capacity(agents.len() + clients.len());
    for a in agents {
        let aid = a.id;
        let row_tid = a.tenant_id;
        let owner_oid = a.owner_user_id;
        let redis_fresh = aid.map(|i| fresh.contains(&i)).unwrap_or(false);
        let (presence, is_online) = derive_agent_presence(fleet, &a, redis_fresh);
        let node = aid.and_then(|i| node_by_agent.get(&i).copied());
        let zones = zones_by_tenant
            .get(&row_tid)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let dns_domain = dns_domain_by_tenant.get(&row_tid).map(String::as_str);
        let mut row = agent_row(fleet, zones, a, presence, is_online, node, dns_domain);
        row.invite = aid.and_then(|i| invites.remove(&i));
        let is_invited_like = row.is_guest || row.ephemeral || row.invite.is_some();
        row.is_management_device = !is_invited_like
            && aid.is_some_and(|i| {
                management_devices_by_tenant
                    .get(&row_tid)
                    .is_some_and(|set| set.contains(&i))
            });
        row.device_tier = compute_device_tier(
            row.is_management_device,
            row.is_guest,
            row.invite.is_some(),
            row.is_shared,
            row.ephemeral,
        );
        if let Some(recipients) = aid.and_then(|i| share_recipients_by_device.get(&i)) {
            row.shared_with_user_ids = recipients.iter().map(ObjectId::to_hex).collect();
        }
        enrich_row_metadata(&mut row, &tenants_by_id, &users_by_id, row_tid, owner_oid);
        rows.push(row);
    }
    for c in clients {
        let row_tid = c.tenant_id;
        let owner_oid = c.owner_user_id;
        let node = c.id.and_then(|i| node_by_client.get(&i).copied());
        let zones = zones_by_tenant
            .get(&row_tid)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let dns_domain = dns_domain_by_tenant.get(&row_tid).map(String::as_str);
        let mut row = client_row(&state.core.geoip, zones, c, node, dns_domain);
        enrich_row_metadata(&mut row, &tenants_by_id, &users_by_id, row_tid, owner_oid);
        rows.push(row);
    }

    let owners = compute_owner_facets(&rows, &users_by_id, &auth.user_id.to_hex());
    let rows = filter_rows_by_owner(rows, owner_filter.as_deref());
    let rows = filter_rows_by_owner_query(rows, owner_text_filter);
    let facets = compute_device_facets(&rows);
    let page = apply_query(rows, &query);

    Ok(Json(serde_json::json!({
        "items": page.items,
        "total": page.total,
        "page": page.page,
        "per_page": page.per_page,
        "total_pages": page.total_pages,
        "owners": owners,
        "facets": facets,
        "platform_admin_active": is_padmin,
    })))
}

#[cfg(feature = "network")]
async fn list_active_tunnel_clients_for_tenants(
    db: &meshharbor_db::Database,
    tenant_ids: &[ObjectId],
) -> Result<Vec<TunnelClient>, ApiError> {
    if tenant_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT id, tenant_id, owner_user_id, name, display_name, tags, \
                name_admin_set, machine_id, os, client_version, status, \
                last_seen_at, created_at, updated_at, deleted_at, token_gen \
         FROM tunnel_clients \
         WHERE tenant_id = ANY($1) AND deleted_at IS NULL",
    )
    .bind(tenant_ids)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let os_raw: String = row.try_get("os").map_err(map_pg_err)?;
        let os: OsKind =
            serde_json::from_value(serde_json::Value::String(os_raw)).map_err(DaoError::Json)?;
        let status_raw: String = row.try_get("status").map_err(map_pg_err)?;
        let status: AgentStatus = serde_json::from_value(serde_json::Value::String(status_raw))
            .map_err(DaoError::Json)?;
        let token_gen_i64: i64 = row.try_get("token_gen").map_err(map_pg_err)?;
        out.push(TunnelClient {
            id: Some(row.try_get("id").map_err(map_pg_err)?),
            tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
            owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
            name: row.try_get("name").map_err(map_pg_err)?,
            display_name: row.try_get("display_name").map_err(map_pg_err)?,
            tags: row.try_get("tags").map_err(map_pg_err)?,
            name_admin_set: row.try_get("name_admin_set").map_err(map_pg_err)?,
            machine_id: row.try_get("machine_id").map_err(map_pg_err)?,
            os,
            client_version: row.try_get("client_version").map_err(map_pg_err)?,
            status,
            last_seen_at: row.try_get::<DateTime<Utc>, _>("last_seen_at").map_err(map_pg_err)?,
            created_at: row.try_get::<DateTime<Utc>, _>("created_at").map_err(map_pg_err)?,
            updated_at: row.try_get::<DateTime<Utc>, _>("updated_at").map_err(map_pg_err)?,
            deleted_at: row
                .try_get::<Option<DateTime<Utc>>, _>("deleted_at")
                .map_err(map_pg_err)?,
            token_gen: u32::try_from(token_gen_i64).unwrap_or(u32::MAX),
        });
    }
    Ok(out)
}

async fn invite_windows_batch(
    fleet: &meshharbor_mod_fleet::FleetState,
    tenant_ids: &[ObjectId],
) -> HashMap<ObjectId, InviteWindow> {
    match meshharbor_mod_fleet::device_invite::invite_windows_in_tenants(fleet, tenant_ids).await {
        Ok(windows) => windows,
        Err(e) => {
            tracing::warn!(error = %e, "device list: cross-tenant invitation windows unavailable");
            HashMap::new()
        }
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceFilter {
    Online,
    Stale,
    Offline,
    Unhealthy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessFilter {
    Owned,
    Guest,
    Invited,
    Ephemeral,
    Shared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleFilter {
    VpnExit,
    VpnEntry,
    Vpn,
    Relay,
    Gpu,
    Management,
    Overlay,
    NoOverlay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionStateFilter {
    Outdated,
    Current,
}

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
    pub presence: Option<PresenceFilter>,
    pub access: Option<AccessFilter>,
    pub os: Option<OsKind>,
    pub role: Option<RoleFilter>,
    pub version_state: Option<VersionStateFilter>,
    pub version: Option<String>,
    pub country: Option<String>,
    pub zone: Option<String>,
    pub tags: Vec<String>,
    pub page: u64,
    pub per_page: u64,
}

/// Parse a semver core `(major, minor, patch, is_prerelease)` safely without
/// panicking on arbitrary strings (`"dev"`, `""`, etc.).
fn parse_semver_core(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let no_build = trimmed.split('+').next()?.trim();
    if no_build.is_empty() {
        return None;
    }
    let (core, has_pre) = match no_build.split_once('-') {
        Some((c, pre)) => (c, !pre.trim().is_empty()),
        None => (no_build, false),
    };
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = match parts.next() {
        Some(s) => s.parse().ok()?,
        None => 0,
    };
    let patch: u64 = match parts.next() {
        Some(s) => s.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, has_pre))
}

/// Returns `true` when `device_version` is strictly older than `server_version`
/// according to numeric semver ordering (e.g. `0.7.2` < `7.0.0`,
/// `7.0.0-rc.1` < `7.0.0`). Unparseable version strings safely return `false`.
pub fn is_version_outdated(device_version: &str, server_version: &str) -> bool {
    let (Some(dev), Some(cur)) = (
        parse_semver_core(device_version),
        parse_semver_core(server_version),
    ) else {
        return false;
    };
    let core_ord = (dev.0, dev.1, dev.2).cmp(&(cur.0, cur.1, cur.2));
    match core_ord {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => dev.3 && !cur.3,
    }
}

fn vpn_role_str(role: Option<VpnNodeRole>) -> Option<String> {
    match role {
        Some(VpnNodeRole::Entry) => Some("entry".to_string()),
        Some(VpnNodeRole::Exit) => Some("exit".to_string()),
        Some(VpnNodeRole::Both) => Some("both".to_string()),
        Some(VpnNodeRole::None) | None => None,
    }
}

fn os_wire(os: OsKind) -> &'static str {
    match os {
        OsKind::Linux => "linux",
        OsKind::Macos => "macos",
        OsKind::Windows => "windows",
        OsKind::Android => "android",
        OsKind::Ios => "ios",
    }
}

fn sort_buckets(mut buckets: Vec<FacetBucket>) -> Vec<FacetBucket> {
    buckets.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
    buckets
}

/// Compute pre-pagination facet counts across all visible rows in scope.
pub fn compute_device_facets(rows: &[DeviceRow]) -> DeviceListFacets {
    let mut facets = DeviceListFacets {
        total: rows.len() as u64,
        ..Default::default()
    };
    let mut os_map: HashMap<&'static str, u64> = HashMap::new();
    let mut country_map: HashMap<String, (Option<String>, u64)> = HashMap::new();
    let mut zone_map: HashMap<String, (Option<String>, u64)> = HashMap::new();
    let mut tag_map: HashMap<String, (String, u64)> = HashMap::new();

    for r in rows {
        match r.presence {
            AgentPresence::Online => facets.online += 1,
            AgentPresence::Stale => facets.stale += 1,
            AgentPresence::Offline => facets.offline += 1,
        }
        if r.is_guest {
            facets.guest += 1;
        }
        if r.invite.is_some() {
            facets.invited += 1;
        }
        if r.ephemeral {
            facets.ephemeral += 1;
        }
        if r.is_shared {
            *facets.shared.get_or_insert(0) += 1;
        }
        if r.invite.is_none() && !r.ephemeral && !r.is_guest && !r.is_shared {
            facets.owned += 1;
        }
        if let Some(role) = r.vpn_role.as_deref() {
            facets.vpn_nodes += 1;
            if matches!(role, "exit" | "both") {
                facets.vpn_exits += 1;
            }
            if matches!(role, "entry" | "both") {
                facets.vpn_entries += 1;
            }
        }
        if r.is_relay {
            facets.relay_nodes += 1;
        }
        if r.gpu_server {
            facets.gpu_servers += 1;
        }
        if r.is_management_device {
            facets.management_devices += 1;
        }
        if r.is_outdated {
            facets.outdated += 1;
        }
        if r.overlay_ip.is_some() {
            facets.with_overlay += 1;
        } else {
            facets.without_overlay += 1;
        }

        *os_map.entry(os_wire(r.os)).or_insert(0) += 1;

        if let Some(cc) = r
            .country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let key = cc.to_ascii_uppercase();
            let entry = country_map
                .entry(key)
                .or_insert_with(|| (r.country.clone(), 0));
            entry.1 += 1;
            if entry.0.is_none() {
                entry.0 = r.country.clone();
            }
        }

        if let Some(zid) = r
            .effective_zone_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let entry = zone_map
                .entry(zid.to_string())
                .or_insert_with(|| (r.effective_zone_name.clone(), 0));
            entry.1 += 1;
            if entry.0.is_none() {
                entry.0 = r.effective_zone_name.clone();
            }
        }

        let mut seen_tags: HashSet<String> = HashSet::new();
        for raw_tag in &r.tags {
            let trimmed = raw_tag.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_lowercase();
            if seen_tags.insert(lower.clone()) {
                let entry = tag_map
                    .entry(lower)
                    .or_insert_with(|| (trimmed.to_string(), 0));
                entry.1 += 1;
            }
        }
    }

    facets.os_counts = sort_buckets(
        os_map
            .into_iter()
            .map(|(value, count)| FacetBucket {
                value: value.to_string(),
                label: None,
                count,
            })
            .collect(),
    );
    facets.country_counts = sort_buckets(
        country_map
            .into_iter()
            .map(|(value, (label, count))| FacetBucket {
                value,
                label,
                count,
            })
            .collect(),
    );
    facets.zone_counts = sort_buckets(
        zone_map
            .into_iter()
            .map(|(value, (label, count))| FacetBucket {
                value,
                label,
                count,
            })
            .collect(),
    );
    facets.tag_counts = sort_buckets(
        tag_map
            .into_iter()
            .map(|(_, (display, count))| FacetBucket {
                value: display,
                label: None,
                count,
            })
            .collect(),
    );
    facets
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

/// Validate the query parameters. Unknown `sort` / `dir` / `kind` / filter
/// values are a 400; `page` and `per_page` are clamped.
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
    let kind = match params.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(k @ ("agent" | "tunnel_client")) => Some(k.to_string()),
        Some(other) => {
            return Err(ApiError::BadRequest(format!("Unknown kind: {other}")));
        }
    };
    let presence = match params
        .presence
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "online" => Some(PresenceFilter::Online),
            "stale" => Some(PresenceFilter::Stale),
            "offline" => Some(PresenceFilter::Offline),
            "unhealthy" => Some(PresenceFilter::Unhealthy),
            _ => return Err(ApiError::BadRequest(format!("Unknown presence: {raw}"))),
        },
    };
    let access = match params
        .access
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "owned" => Some(AccessFilter::Owned),
            "guest" => Some(AccessFilter::Guest),
            "invited" => Some(AccessFilter::Invited),
            "ephemeral" => Some(AccessFilter::Ephemeral),
            "shared" => Some(AccessFilter::Shared),
            _ => return Err(ApiError::BadRequest(format!("Unknown access: {raw}"))),
        },
    };
    let os = match params
        .os
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "linux" => Some(OsKind::Linux),
            "windows" => Some(OsKind::Windows),
            "macos" => Some(OsKind::Macos),
            "android" => Some(OsKind::Android),
            "ios" => Some(OsKind::Ios),
            _ => return Err(ApiError::BadRequest(format!("Unknown os: {raw}"))),
        },
    };
    let role = match params
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "vpn_exit" => Some(RoleFilter::VpnExit),
            "vpn_entry" => Some(RoleFilter::VpnEntry),
            "vpn" => Some(RoleFilter::Vpn),
            "relay" => Some(RoleFilter::Relay),
            "gpu" => Some(RoleFilter::Gpu),
            "management" => Some(RoleFilter::Management),
            "overlay" => Some(RoleFilter::Overlay),
            "no_overlay" => Some(RoleFilter::NoOverlay),
            _ => return Err(ApiError::BadRequest(format!("Unknown role: {raw}"))),
        },
    };
    let version_state = match params
        .version_state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "outdated" => Some(VersionStateFilter::Outdated),
            "current" => Some(VersionStateFilter::Current),
            _ => {
                return Err(ApiError::BadRequest(format!(
                    "Unknown version_state: {raw}"
                )));
            }
        },
    };
    let version = params
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.strip_prefix('v').unwrap_or(&lower).to_string()
        })
        .filter(|s| !s.is_empty());
    let country = params
        .country
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase());
    let zone = params
        .zone
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());
    let tags: Vec<String> = params
        .tag
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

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
        presence,
        access,
        os,
        role,
        version_state,
        version,
        country,
        zone,
        tags,
        page: params.page.max(1),
        per_page: if params.per_page == 0 {
            default_per_page()
        } else {
            params.per_page.clamp(1, MAX_PER_PAGE)
        },
    })
}

fn row_matches_filters(r: &DeviceRow, query: &DeviceQuery) -> bool {
    if let Some(kind) = &query.kind
        && r.kind != kind
    {
        return false;
    }
    if let Some(presence) = query.presence {
        let ok = match presence {
            PresenceFilter::Online => matches!(r.presence, AgentPresence::Online),
            PresenceFilter::Stale => matches!(r.presence, AgentPresence::Stale),
            PresenceFilter::Offline => matches!(r.presence, AgentPresence::Offline),
            PresenceFilter::Unhealthy => {
                matches!(r.presence, AgentPresence::Stale | AgentPresence::Offline)
            }
        };
        if !ok {
            return false;
        }
    }
    if let Some(access) = query.access {
        let ok = match access {
            AccessFilter::Owned => {
                r.invite.is_none() && !r.ephemeral && !r.is_guest && !r.is_shared
            }
            AccessFilter::Guest => r.is_guest,
            AccessFilter::Invited => r.invite.is_some(),
            AccessFilter::Ephemeral => r.ephemeral,
            AccessFilter::Shared => r.is_shared,
        };
        if !ok {
            return false;
        }
    }
    if let Some(os) = query.os
        && r.os != os
    {
        return false;
    }
    if let Some(role) = query.role {
        let ok = match role {
            RoleFilter::VpnExit => matches!(r.vpn_role.as_deref(), Some("exit" | "both")),
            RoleFilter::VpnEntry => matches!(r.vpn_role.as_deref(), Some("entry" | "both")),
            RoleFilter::Vpn => r.vpn_role.is_some(),
            RoleFilter::Relay => r.is_relay,
            RoleFilter::Gpu => r.gpu_server,
            RoleFilter::Management => r.is_management_device,
            RoleFilter::Overlay => r.overlay_ip.is_some(),
            RoleFilter::NoOverlay => r.overlay_ip.is_none(),
        };
        if !ok {
            return false;
        }
    }
    if let Some(vs) = query.version_state {
        let ok = match vs {
            VersionStateFilter::Outdated => r.is_outdated,
            VersionStateFilter::Current => !r.is_outdated,
        };
        if !ok {
            return false;
        }
    }
    if let Some(ver) = &query.version {
        let row_ver = r.version.trim().to_ascii_lowercase();
        let row_ver = row_ver.strip_prefix('v').unwrap_or(&row_ver);
        if !row_ver.starts_with(ver.as_str()) {
            return false;
        }
    }
    if let Some(country) = &query.country
        && !r
            .country_code
            .as_deref()
            .is_some_and(|cc| cc.trim().eq_ignore_ascii_case(country))
    {
        return false;
    }
    if let Some(zone) = &query.zone
        && !r
            .effective_zone_id
            .as_deref()
            .is_some_and(|zid| zid.trim().to_lowercase() == *zone)
    {
        return false;
    }
    if !query.tags.is_empty() {
        for wanted in &query.tags {
            if !r
                .tags
                .iter()
                .any(|t| t.trim().to_lowercase() == *wanted)
            {
                return false;
            }
        }
    }
    if let Some(needle) = &query.needle
        && !row_matches(r, needle)
    {
        return false;
    }
    true
}

/// Filter, sort and page the rows — in memory, deliberately (see the module
/// docs). The caller owns what is IN `rows`: a listing that must not expose
/// a field blanks it before calling this, so the needle cannot probe it.
pub fn apply_query(mut rows: Vec<DeviceRow>, query: &DeviceQuery) -> Page<DeviceRow> {
    // ── Filter ──────────────────────────────────────────────────
    rows.retain(|r| row_matches_filters(r, query));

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
    let offset = page.saturating_sub(1).saturating_mul(per_page);
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let items: Vec<DeviceRow> = if start >= rows.len() {
        Vec::new()
    } else {
        rows.into_iter()
            .skip(start)
            .take(usize::try_from(per_page).unwrap_or(MAX_PER_PAGE as usize))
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
        now_ms_truncated().timestamp_millis(),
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
    let physical_seen_at = a.physical_seen_at.map(|dt| dt.to_rfc3339_utc());
    let default_route_vpn = a.capabilities.default_route_vpn;
    let vpn_role = vpn_role_str(node.map(|n| n.vpn_role));
    let is_relay = a.peer_relay_policy.serve;
    let is_outdated = is_version_outdated(&a.agent_version, env!("CARGO_PKG_VERSION"));
    DeviceRow {
        kind: "agent",
        id: a.id.map(|i| i.to_hex()).unwrap_or_default(),
        tenant_id: a.tenant_id.to_hex(),
        tenant_name: None,
        owner_user_id: a.owner_user_id.to_hex(),
        owner_email: None,
        owner_display_name: None,
        owner_username: None,
        shared_with_user_ids: Vec::new(),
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
        last_seen_at: a.last_seen_at.to_rfc3339_utc(),
        created_at: a.created_at.to_rfc3339_utc(),
        overlay_ip,
        overlay_node_id,
        magic_dns_name,
        magic_dns_fqdn,
        overlay_public_key: node.map(|n| n.wg_public_key.clone()),
        overlay_key_epoch: node.map(|n| n.key_epoch),
        ephemeral: a.ephemeral,
        // Filled in by the listing, which reads the tenant's invitations once.
        invite: None,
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
        vpn_role,
        is_relay,
        gpu_server: a.gpu_server,
        is_outdated,
        is_guest: a.is_guest,
        is_shared: false,
        share_id: None,
        share_owner: None,
        share_ssh: false,
        share_account: None,
        is_management_device: false,
        device_tier: compute_device_tier(false, a.is_guest, false, false, a.ephemeral),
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
                now_ms: now_ms_truncated().timestamp_millis(),
                ..Default::default()
            },
        );
    let (effective_zone_id, effective_zone_name) = match zone_res {
        meshharbor_remote_control::models::DeviceZoneResolution::Resolved(z) => {
            (Some(z.id.clone()), Some(z.name.clone()))
        }
        _ => (None, None),
    };
    let vpn_role = vpn_role_str(node.map(|n| n.vpn_role));
    let is_outdated = is_version_outdated(&c.client_version, env!("CARGO_PKG_VERSION"));
    DeviceRow {
        kind: "tunnel_client",
        id: c.id.map(|i| i.to_hex()).unwrap_or_default(),
        tenant_id: c.tenant_id.to_hex(),
        tenant_name: None,
        owner_user_id: c.owner_user_id.to_hex(),
        owner_email: None,
        owner_display_name: None,
        owner_username: None,
        shared_with_user_ids: Vec::new(),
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
        last_seen_at: c.last_seen_at.to_rfc3339_utc(),
        created_at: c.created_at.to_rfc3339_utc(),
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
        vpn_role,
        is_relay: false,
        gpu_server: false,
        is_outdated,
        is_guest: false,
        is_shared: false,
        share_id: None,
        share_owner: None,
        share_ssh: false,
        share_account: None,
        is_management_device: false,
        device_tier: "standard",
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
        || r.owner_email
            .as_deref()
            .is_some_and(|e| e.to_lowercase().contains(needle))
        || r.owner_display_name
            .as_deref()
            .is_some_and(|d| d.to_lowercase().contains(needle))
        || r.owner_username
            .as_deref()
            .is_some_and(|u| u.to_lowercase().contains(needle))
        || r.tenant_name
            .as_deref()
            .is_some_and(|t| t.to_lowercase().contains(needle))
        || r.share_owner
            .as_deref()
            .is_some_and(|o| o.to_lowercase().contains(needle))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(
        id: &str,
        tenant_id: &str,
        tenant_name: Option<&str>,
        owner_user_id: &str,
        owner_email: Option<&str>,
        owner_display_name: Option<&str>,
    ) -> DeviceRow {
        DeviceRow {
            kind: "agent",
            id: id.into(),
            tenant_id: tenant_id.into(),
            tenant_name: tenant_name.map(str::to_string),
            owner_user_id: owner_user_id.into(),
            owner_email: owner_email.map(str::to_string),
            owner_display_name: owner_display_name.map(str::to_string),
            owner_username: Some(format!("user_{owner_user_id}")),
            shared_with_user_ids: Vec::new(),
            name: format!("dev-{id}"),
            name_sync: None,
            display_name: None,
            tags: Vec::new(),
            machine_id: format!("m-{id}"),
            os: OsKind::Linux,
            version: "0.5.0".into(),
            status: AgentStatus::Online,
            presence: AgentPresence::Online,
            is_online: true,
            last_seen_at: "2026-12-14T00:00:00Z".into(),
            created_at: "2026-12-14T00:00:00Z".into(),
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
            gpu_server: false,
            is_outdated: false,
            is_guest: false,
            is_shared: false,
            share_id: None,
            share_owner: None,
            share_ssh: false,
            share_account: None,
            is_management_device: false,
            device_tier: "standard",
            gpu_inventory: None,
        }
    }

    #[test]
    fn non_platform_admin_never_gets_cross_tenant_scope_even_with_scope_all() {
        assert_eq!(
            resolve_device_list_scope_mode(false, None).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(false, Some("all")).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(false, Some("others")).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(false, Some("guests")).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(false, Some("own")).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(false, Some("tenant")).unwrap(),
            DeviceListScope::Own
        );
        assert!(!resolve_device_list_scope(false, None).unwrap());
        assert!(!resolve_device_list_scope(false, Some("all")).unwrap());
        assert!(!resolve_device_list_scope(false, Some("tenant")).unwrap());

        // Superadmin ALSO defaults to Own (`None`), and may opt into All / Others / Guests.
        assert_eq!(
            resolve_device_list_scope_mode(true, None).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(true, Some("own")).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(true, Some("tenant")).unwrap(),
            DeviceListScope::Own
        );
        assert_eq!(
            resolve_device_list_scope_mode(true, Some("all")).unwrap(),
            DeviceListScope::All
        );
        assert_eq!(
            resolve_device_list_scope_mode(true, Some("others")).unwrap(),
            DeviceListScope::Others
        );
        assert_eq!(
            resolve_device_list_scope_mode(true, Some("guests")).unwrap(),
            DeviceListScope::Guests
        );
        assert!(!resolve_device_list_scope(true, None).unwrap());
        assert!(resolve_device_list_scope(true, Some("all")).unwrap());
        assert!(resolve_device_list_scope(true, Some("others")).unwrap());
        assert!(resolve_device_list_scope(true, Some("guests")).unwrap());
        assert!(!resolve_device_list_scope(true, Some("tenant")).unwrap());
        assert!(resolve_device_list_scope_mode(true, Some("invalid")).is_err());
    }

    #[test]
    fn owner_query_filter_matches_username_email_tenant_and_excludes_guests() {
        let mut guest = sample_row("g1", "t1", Some("Admin Org"), "u1", Some("admin@example.com"), Some("Admin"));
        guest.is_guest = true;
        guest.device_tier = "invited";
        let rows = vec![
            sample_row("a1", "t1", Some("Admin Org"), "u1", Some("admin@example.com"), Some("Admin")),
            sample_row("b1", "t2", Some("Alice Org"), "u2", Some("alice@example.com"), Some("Alice")),
            guest,
        ];
        // Match by @username, email substring, and exact tenant_id; guests always excluded.
        let by_user = filter_rows_by_owner_query(rows.iter().map(clone_row).collect(), Some("@user_u2"));
        assert_eq!(by_user.len(), 1);
        assert_eq!(by_user[0].id, "b1");

        let by_email = filter_rows_by_owner_query(rows.iter().map(clone_row).collect(), Some("admin@example"));
        assert_eq!(by_email.len(), 1);
        assert_eq!(by_email[0].id, "a1");

        let by_tid = filter_rows_by_owner_query(rows, Some("t2"));
        assert_eq!(by_tid.len(), 1);
        assert_eq!(by_tid[0].id, "b1");

        assert_eq!(compute_device_tier(true, false, false, false, false), "management");
        assert_eq!(compute_device_tier(false, false, false, false, false), "standard");
        assert_eq!(compute_device_tier(false, true, false, false, false), "invited");
        assert_eq!(compute_device_tier(true, false, true, false, false), "invited");
    }

    #[test]
    fn owner_facets_count_accurately_put_admin_first_and_owner_filter_isolates_rows() {
        let admin_id = "66f000000000000000000001";
        let alice_id = "66f000000000000000000002";
        let bob_id = "66f000000000000000000003";

        let rows = vec![
            sample_row("a1", "t1", Some("Admin Org"), admin_id, Some("admin@example.com"), Some("Admin")),
            sample_row("b1", "t2", Some("Alice Org"), alice_id, Some("alice@example.com"), Some("Alice")),
            sample_row("b2", "t2", Some("Alice Org"), alice_id, Some("alice@example.com"), Some("Alice")),
            sample_row("b3", "t2", Some("Alice Org"), alice_id, Some("alice@example.com"), Some("Alice")),
            sample_row("c1", "t3", Some("Bob Org"), bob_id, Some("bob@example.com"), Some("Bob")),
            sample_row("c2", "t3", Some("Bob Org"), bob_id, Some("bob@example.com"), Some("Bob")),
        ];

        // Pre-pagination facets: admin first (count 1), then Alice (count 3), then Bob (count 2).
        let facets = compute_owner_facets(&rows, &HashMap::new(), admin_id);
        assert_eq!(facets.len(), 3);
        assert_eq!(facets[0].user_id, admin_id);
        assert_eq!(facets[0].count, 1);
        assert_eq!(facets[0].email.as_deref(), Some("admin@example.com"));
        assert_eq!(facets[1].user_id, alice_id);
        assert_eq!(facets[1].count, 3);
        assert_eq!(facets[1].display_name.as_deref(), Some("Alice"));
        assert_eq!(facets[2].user_id, bob_id);
        assert_eq!(facets[2].count, 2);

        // Filtering by owner_user_id returns only that owner's rows while facets stay intact.
        let filtered = filter_rows_by_owner(rows, Some(alice_id));
        assert_eq!(filtered.len(), 3);
        assert!(filtered.iter().all(|r| r.owner_user_id == alice_id));

        // Search matches owner_email, owner_display_name, and tenant_name.
        let bob_row = sample_row("c1", "t3", Some("Bob Org"), bob_id, Some("bob@example.com"), Some("Bob"));
        assert!(row_matches(&bob_row, "bob@example.com"));
        assert!(row_matches(&bob_row, "bob org"));
        assert!(!row_matches(&bob_row, "alice@example.com"));
    }

    #[test]
    fn is_version_outdated_compares_semver_safely_including_generation_7() {
        assert!(is_version_outdated("0.7.2", "7.0.0"));
        assert!(is_version_outdated("v0.7.2", "7.0.0"));
        assert!(is_version_outdated("6.9.9", "7.0.0"));
        assert!(is_version_outdated("7.0.0-rc.1", "7.0.0"));
        assert!(!is_version_outdated("7.0.0", "7.0.0"));
        assert!(!is_version_outdated("v7.0.0", "7.0.0"));
        assert!(!is_version_outdated("7.0.1", "7.0.0"));
        assert!(!is_version_outdated("8.0.0", "7.0.0"));
        assert!(!is_version_outdated("7.0.0", "7.0.0-rc.1"));
        assert!(is_version_outdated("0.7.1", "0.7.2"));
        assert!(!is_version_outdated("0.7.2", "0.7.2"));
        // Malformed / non-semver strings never panic and safely return false.
        assert!(!is_version_outdated("", "7.0.0"));
        assert!(!is_version_outdated("dev", "7.0.0"));
        assert!(!is_version_outdated("unknown-build", "7.0.0"));
        assert!(!is_version_outdated("1.2.3.4", "7.0.0"));
    }

    #[test]
    fn parse_query_rejects_unknown_filter_values_with_bad_request() {
        let bad_cases = [
            DeviceListQuery { presence: Some("awake".into()), ..Default::default() },
            DeviceListQuery { access: Some("bogus".into()), ..Default::default() },
            DeviceListQuery { os: Some("freebsd".into()), ..Default::default() },
            DeviceListQuery { role: Some("master".into()), ..Default::default() },
            DeviceListQuery { version_state: Some("beta".into()), ..Default::default() },
            DeviceListQuery { kind: Some("router".into()), ..Default::default() },
            DeviceListQuery { sort: Some("bogus".into()), ..Default::default() },
            DeviceListQuery { dir: Some("sideways".into()), ..Default::default() },
        ];
        for q in bad_cases {
            let err = parse_query(&q).unwrap_err();
            assert!(
                matches!(err, ApiError::BadRequest(_)),
                "expected 400 BadRequest, got {err:?}"
            );
        }

        // Case-insensitive valid values and blank strings are accepted cleanly.
        let valid = DeviceListQuery {
            presence: Some(" UNHEALTHY ".into()),
            access: Some("Invited".into()),
            os: Some("MacOS".into()),
            role: Some("VPN_EXIT".into()),
            version_state: Some("OUTDATED".into()),
            version: Some("v0.7".into()),
            country: Some("jp".into()),
            zone: Some("ap-east".into()),
            tag: Some("Prod, GPU , ".into()),
            ..Default::default()
        };
        let parsed = parse_query(&valid).unwrap();
        assert_eq!(parsed.presence, Some(PresenceFilter::Unhealthy));
        assert_eq!(parsed.access, Some(AccessFilter::Invited));
        let shared_q = parse_query(&DeviceListQuery {
            access: Some("shared".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(shared_q.access, Some(AccessFilter::Shared));
        assert_eq!(parsed.os, Some(OsKind::Macos));
        assert_eq!(parsed.role, Some(RoleFilter::VpnExit));
        assert_eq!(parsed.version_state, Some(VersionStateFilter::Outdated));
        assert_eq!(parsed.version.as_deref(), Some("0.7"));
        assert_eq!(parsed.country.as_deref(), Some("JP"));
        assert_eq!(parsed.zone.as_deref(), Some("ap-east"));
        assert_eq!(parsed.tags, vec!["prod", "gpu"]);
    }

    #[test]
    fn multi_dimensional_filters_and_pre_pagination_facets_work_accurately() {
        let mut r1 = sample_row("1", "t1", Some("Org"), "u1", None, None);
        r1.os = OsKind::Linux;
        r1.presence = AgentPresence::Online;
        r1.is_online = true;
        r1.vpn_role = Some("exit".into());
        r1.is_relay = true;
        r1.gpu_server = true;
        r1.overlay_ip = Some("100.64.0.1".into());
        r1.version = "0.7.2".into();
        r1.is_outdated = true;
        r1.country_code = Some("JP".into());
        r1.country = Some("Japan".into());
        r1.effective_zone_id = Some("ap-jp".into());
        r1.effective_zone_name = Some("Tokyo".into());
        r1.tags = vec!["Prod".into(), "GPU".into()];

        let mut r2 = sample_row("2", "t1", Some("Org"), "u1", None, None);
        r2.os = OsKind::Windows;
        r2.presence = AgentPresence::Stale;
        r2.is_online = false;
        r2.vpn_role = Some("entry".into());
        r2.overlay_ip = Some("100.64.0.2".into());
        r2.version = "7.0.0".into();
        r2.is_outdated = false;
        r2.country_code = Some("CN".into());
        r2.country = Some("China".into());
        r2.effective_zone_id = Some("cn-gz".into());
        r2.effective_zone_name = Some("Guangzhou".into());
        r2.invite = Some(InviteWindow {
            joined_at: "2026-12-01T00:00:00Z".into(),
            access_until: "2026-12-31T00:00:00Z".into(),
        });
        r2.tags = vec!["prod".into(), "office".into()];

        let mut r3 = sample_row("3", "t1", Some("Org"), "u1", None, None);
        r3.os = OsKind::Macos;
        r3.presence = AgentPresence::Offline;
        r3.is_online = false;
        r3.vpn_role = Some("both".into());
        r3.ephemeral = true;
        r3.overlay_ip = None;
        r3.version = "7.0.0".into();
        r3.is_outdated = false;
        r3.country_code = Some("JP".into());
        r3.country = Some("Japan".into());
        r3.tags = vec!["lab".into()];

        let mut r4 = sample_row("4", "t1", Some("Org"), "u1", None, None);
        r4.os = OsKind::Android;
        r4.presence = AgentPresence::Online;
        r4.is_online = true;
        r4.overlay_ip = Some("100.64.0.4".into());
        r4.version = "7.0.0".into();
        r4.is_outdated = false;

        let fleet = vec![r1, r2, r3, r4];

        // Pre-pagination facets across the full fleet.
        let facets = compute_device_facets(&fleet);
        assert_eq!(facets.total, 4);
        assert_eq!(facets.online, 2);
        assert_eq!(facets.stale, 1);
        assert_eq!(facets.offline, 1);
        assert_eq!(facets.owned, 2); // r1, r4
        assert_eq!(facets.invited, 1); // r2
        assert_eq!(facets.ephemeral, 1); // r3
        assert_eq!(facets.vpn_nodes, 3); // r1, r2, r3
        assert_eq!(facets.vpn_exits, 2); // r1, r3
        assert_eq!(facets.vpn_entries, 2); // r2, r3
        assert_eq!(facets.relay_nodes, 1); // r1
        assert_eq!(facets.gpu_servers, 1); // r1
        assert_eq!(facets.outdated, 1); // r1
        assert_eq!(facets.with_overlay, 3);
        assert_eq!(facets.without_overlay, 1);
        assert_eq!(facets.country_counts[0].value, "JP");
        assert_eq!(facets.country_counts[0].count, 2);
        assert_eq!(facets.country_counts[0].label.as_deref(), Some("Japan"));
        assert_eq!(facets.tag_counts[0].count, 2); // prod/Prod merged case-insensitively

        let run = |q: DeviceListQuery| -> Vec<String> {
            let parsed = parse_query(&q).unwrap();
            let cloned: Vec<DeviceRow> = fleet.iter().map(clone_row).collect();
            apply_query(cloned, &parsed)
                .items
                .into_iter()
                .map(|r| r.id)
                .collect()
        };

        // Presence filters
        assert_eq!(run(DeviceListQuery { presence: Some("online".into()), ..Default::default() }), vec!["1", "4"]);
        assert_eq!(run(DeviceListQuery { presence: Some("stale".into()), ..Default::default() }), vec!["2"]);
        assert_eq!(run(DeviceListQuery { presence: Some("offline".into()), ..Default::default() }), vec!["3"]);
        assert_eq!(run(DeviceListQuery { presence: Some("unhealthy".into()), ..Default::default() }), vec!["2", "3"]);

        // Access filters
        assert_eq!(run(DeviceListQuery { access: Some("owned".into()), ..Default::default() }), vec!["1", "4"]);
        assert_eq!(run(DeviceListQuery { access: Some("invited".into()), ..Default::default() }), vec!["2"]);
        assert_eq!(run(DeviceListQuery { access: Some("ephemeral".into()), ..Default::default() }), vec!["3"]);

        // OS filter (case-insensitive)
        assert_eq!(run(DeviceListQuery { os: Some("WINDOWS".into()), ..Default::default() }), vec!["2"]);
        assert_eq!(run(DeviceListQuery { os: Some("android".into()), ..Default::default() }), vec!["4"]);

        // Role filters
        assert_eq!(run(DeviceListQuery { role: Some("vpn_exit".into()), ..Default::default() }), vec!["1", "3"]);
        assert_eq!(run(DeviceListQuery { role: Some("vpn_entry".into()), ..Default::default() }), vec!["2", "3"]);
        assert_eq!(run(DeviceListQuery { role: Some("vpn".into()), ..Default::default() }), vec!["1", "2", "3"]);
        assert_eq!(run(DeviceListQuery { role: Some("relay".into()), ..Default::default() }), vec!["1"]);
        assert_eq!(run(DeviceListQuery { role: Some("gpu".into()), ..Default::default() }), vec!["1"]);
        assert_eq!(run(DeviceListQuery { role: Some("overlay".into()), ..Default::default() }), vec!["1", "4", "2"]);
        assert_eq!(run(DeviceListQuery { role: Some("no_overlay".into()), ..Default::default() }), vec!["3"]);

        // Version state & version prefix
        assert_eq!(run(DeviceListQuery { version_state: Some("outdated".into()), ..Default::default() }), vec!["1"]);
        assert_eq!(run(DeviceListQuery { version_state: Some("current".into()), ..Default::default() }), vec!["4", "2", "3"]);
        assert_eq!(run(DeviceListQuery { version: Some("0.7".into()), ..Default::default() }), vec!["1"]);
        assert_eq!(run(DeviceListQuery { version: Some("v7.0.0".into()), ..Default::default() }), vec!["4", "2", "3"]);

        // Country, Zone, and multi-tag AND
        assert_eq!(run(DeviceListQuery { country: Some("jp".into()), ..Default::default() }), vec!["1", "3"]);
        assert_eq!(run(DeviceListQuery { zone: Some("CN-GZ".into()), ..Default::default() }), vec!["2"]);
        assert_eq!(run(DeviceListQuery { tag: Some("prod".into()), ..Default::default() }), vec!["1", "2"]);
        assert_eq!(run(DeviceListQuery { tag: Some("prod,gpu".into()), ..Default::default() }), vec!["1"]);
        assert!(run(DeviceListQuery { tag: Some("prod,lab".into()), ..Default::default() }).is_empty());
    }

    fn sample_user(id: ObjectId, email: &str, display_name: &str, username: &str) -> User {
        let now = now_ms_truncated();
        User {
            id: Some(id),
            security_rev: Some(1),
            email: email.to_string(),
            unverified_email: None,
            username: username.to_string(),
            display_name: display_name.to_string(),
            avatar: None,
            bio: None,
            password_hash: None,
            status: Default::default(),
            presence: Default::default(),
            locale: "en-US".to_string(),
            timezone: "UTC".to_string(),
            is_verified: true,
            account_approval: Default::default(),
            is_mfa_enabled: false,
            last_active_at: None,
            oauth_providers: Vec::new(),
            notification_preferences: Default::default(),
            tutorial: Default::default(),
            signup_attribution: None,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    fn sample_share_grant(
        device_id: ObjectId,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        recipient_user_id: ObjectId,
        created_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        revoked_at: Option<DateTime<Utc>>,
    ) -> DeviceShareGrant {
        DeviceShareGrant {
            id: Some(ObjectId::new()),
            device_id,
            tenant_id,
            owner_user_id,
            recipient_user_id,
            permissions: meshharbor_db::models::DeviceSharePermissions {
                ssh: true,
                ..Default::default()
            },
            tcp_ports: Vec::new(),
            created_at,
            expires_at,
            revoked_at,
            revision: 0,
            ssh_account: Some("dev".to_string()),
            ssh_recipient_authorized: false,
            trusted_share: false,
        }
    }

    #[test]
    fn share_aware_admin_owner_filter_returns_owned_and_shared_devices_and_deduplicates_facets() {
        let now = now_ms_truncated();
        let future = now + chrono::Duration::days(365);
        let past = now - chrono::Duration::hours(1);

        let admin_tid = ObjectId::new();
        let chentao_tid = ObjectId::new();
        let admin_uid = ObjectId::new();
        let chentao_uid = ObjectId::new();
        let zhida_uid = ObjectId::new();
        let share_only_uid = ObjectId::new();

        let mac_mini_id = ObjectId::new();
        let houston_chentao_id = ObjectId::new();
        let houston_host_id = ObjectId::new();
        let houston_zhida_id = ObjectId::new();

        let agent_owner_tenant: HashMap<ObjectId, (ObjectId, ObjectId)> = HashMap::from([
            (mac_mini_id, (chentao_tid, chentao_uid)),
            (houston_chentao_id, (admin_tid, admin_uid)),
            (houston_host_id, (admin_tid, admin_uid)),
            (houston_zhida_id, (admin_tid, admin_uid)),
        ]);

        let grants = vec![
            // Active shares for chentaocao (including a duplicate grant on houston-chentao to test dedup)
            sample_share_grant(houston_chentao_id, admin_tid, admin_uid, chentao_uid, past, future, None),
            sample_share_grant(houston_chentao_id, admin_tid, admin_uid, chentao_uid, past, future, None),
            sample_share_grant(houston_host_id, admin_tid, admin_uid, chentao_uid, past, future, None),
            // Active share for zhida
            sample_share_grant(houston_zhida_id, admin_tid, admin_uid, zhida_uid, past, future, None),
            // Active share for a user who owns ZERO devices
            sample_share_grant(houston_host_id, admin_tid, admin_uid, share_only_uid, past, future, None),
            // Self-share must be ignored so owner is never double-counted
            sample_share_grant(mac_mini_id, chentao_tid, chentao_uid, chentao_uid, past, future, None),
        ];

        let recipients = collect_active_share_recipients_by_device(&grants, &agent_owner_tenant, now);
        assert_eq!(recipients.get(&houston_chentao_id), Some(&vec![chentao_uid]));
        assert_eq!(recipients.get(&mac_mini_id), None);

        let users_by_id: HashMap<ObjectId, User> = HashMap::from([
            (admin_uid, sample_user(admin_uid, "admin@itachi.fans", "Admin", "admin")),
            (chentao_uid, sample_user(chentao_uid, "chentaocao@itachi.fans", "Chentao", "chentaocao")),
            (zhida_uid, sample_user(zhida_uid, "zhidazhou@itachi.fans", "Zhida", "zhidazhou")),
            (share_only_uid, sample_user(share_only_uid, "guest@itachi.fans", "ShareOnly", "shareonly")),
        ]);

        let make_row = |did: ObjectId, tid: ObjectId, owner: ObjectId, name: &str| {
            let u = &users_by_id[&owner];
            let mut r = sample_row(
                &did.to_hex(),
                &tid.to_hex(),
                Some("Org"),
                &owner.to_hex(),
                Some(&u.email),
                Some(&u.display_name),
            );
            r.name = name.to_string();
            if let Some(rec) = recipients.get(&did) {
                r.shared_with_user_ids = rec.iter().map(ObjectId::to_hex).collect();
            }
            r
        };

        let rows = vec![
            make_row(mac_mini_id, chentao_tid, chentao_uid, "Chentaos-Mac-mini"),
            make_row(houston_chentao_id, admin_tid, admin_uid, "houston-chentao"),
            make_row(houston_host_id, admin_tid, admin_uid, "houston-host"),
            make_row(houston_zhida_id, admin_tid, admin_uid, "houston-zhida"),
        ];

        // Pre-pagination facets:
        // - admin: 3 owned (first because current_user_id == admin)
        // - chentaocao: 3 (1 owned Chentaos-Mac-mini + 2 shared houston-chentao & houston-host)
        // - share_only_uid: 1 (0 owned + 1 shared houston-host, still appears with metadata!)
        // - zhida_uid: 1 (0 owned + 1 shared houston-zhida)
        let facets = compute_owner_facets(&rows, &users_by_id, &admin_uid.to_hex());
        assert_eq!(facets.len(), 4);
        assert_eq!(facets[0].user_id, admin_uid.to_hex());
        assert_eq!(facets[0].count, 3);
        let chentao_facet = facets.iter().find(|f| f.user_id == chentao_uid.to_hex()).unwrap();
        assert_eq!(chentao_facet.count, 3);
        assert_eq!(chentao_facet.email.as_deref(), Some("chentaocao@itachi.fans"));
        let share_only_facet = facets
            .iter()
            .find(|f| f.user_id == share_only_uid.to_hex())
            .expect("share-only recipient must appear in owner facets");
        assert_eq!(share_only_facet.count, 1);
        assert_eq!(share_only_facet.email.as_deref(), Some("guest@itachi.fans"));
        assert_eq!(share_only_facet.display_name.as_deref(), Some("ShareOnly"));

        // Filtering by chentaocao returns owned Mac mini + shared houston-chentao + houston-host,
        // and does NOT include houston-zhida.
        let chentao_rows = filter_rows_by_owner(
            rows.iter().map(clone_row).collect(),
            Some(&chentao_uid.to_hex()),
        );
        let chentao_names: HashSet<&str> = chentao_rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            chentao_names,
            HashSet::from(["Chentaos-Mac-mini", "houston-chentao", "houston-host"])
        );

        // Filtering by share-only user returns ONLY houston-host.
        let share_only_rows = filter_rows_by_owner(rows, Some(&share_only_uid.to_hex()));
        assert_eq!(share_only_rows.len(), 1);
        assert_eq!(share_only_rows[0].name, "houston-host");
    }

    #[test]
    fn revoked_expired_future_and_mismatched_shares_are_excluded_from_admin_filter() {
        let now = now_ms_truncated();
        let past = now - chrono::Duration::hours(2);
        let expired = now - chrono::Duration::seconds(1);
        let future = now + chrono::Duration::hours(24);
        let later_future = now + chrono::Duration::hours(48);

        let admin_tid = ObjectId::new();
        let other_tid = ObjectId::new();
        let admin_uid = ObjectId::new();
        let other_owner = ObjectId::new();
        let active_recipient = ObjectId::new();
        let revoked_recipient = ObjectId::new();
        let expired_recipient = ObjectId::new();
        let future_recipient = ObjectId::new();
        let moved_tenant_recipient = ObjectId::new();
        let changed_owner_recipient = ObjectId::new();
        let device_id = ObjectId::new();

        let agent_owner_tenant = HashMap::from([(device_id, (admin_tid, admin_uid))]);

        let grants = vec![
            // Active
            sample_share_grant(device_id, admin_tid, admin_uid, active_recipient, past, future, None),
            // Revoked
            sample_share_grant(device_id, admin_tid, admin_uid, revoked_recipient, past, future, Some(now)),
            // Expired (expires_at <= now)
            sample_share_grant(device_id, admin_tid, admin_uid, expired_recipient, past, expired, None),
            // Boundary expired (expires_at == now)
            sample_share_grant(device_id, admin_tid, admin_uid, expired_recipient, past, now, None),
            // Not yet active (created_at > now)
            sample_share_grant(device_id, admin_tid, admin_uid, future_recipient, future, later_future, None),
            // Device moved to different tenant
            sample_share_grant(device_id, other_tid, admin_uid, moved_tenant_recipient, past, future, None),
            // Device reassigned to different owner
            sample_share_grant(device_id, admin_tid, other_owner, changed_owner_recipient, past, future, None),
        ];

        let recipients = collect_active_share_recipients_by_device(&grants, &agent_owner_tenant, now);
        assert_eq!(recipients.get(&device_id), Some(&vec![active_recipient]));
    }

    #[test]
    fn non_admin_scope_fails_closed_and_omits_shared_with_user_ids_when_empty() {
        // Non-platform-admin NEVER gets cross-tenant scope (and therefore never loads share grants).
        assert!(!resolve_device_list_scope(false, None).unwrap());
        assert!(!resolve_device_list_scope(false, Some("all")).unwrap());

        // Backwards-compatible serialization: empty `shared_with_user_ids` is omitted from JSON.
        let row = sample_row("d1", "t1", Some("Personal"), "u1", Some("u1@example.com"), Some("U1"));
        let json = serde_json::to_value(&row).unwrap();
        assert!(
            json.get("shared_with_user_ids").is_none(),
            "empty shared_with_user_ids must be omitted for backwards compatibility"
        );
        assert!(json.get("is_guest").is_none());
        assert!(json.get("is_management_device").is_none());
    }

    #[test]
    fn guest_access_and_management_role_filters_and_facets_work_accurately() {
        let mut owned_row = sample_row("d1", "t1", Some("Home"), "u1", None, None);
        owned_row.is_management_device = true;

        let mut guest_row = sample_row("d2", "t1", Some("Home"), "u1", None, None);
        guest_row.is_guest = true;

        let mut invited_row = sample_row("d3", "t1", Some("Home"), "u1", None, None);
        invited_row.invite = Some(InviteWindow {
            joined_at: "2026-12-20T00:00:00Z".into(),
            access_until: "2027-01-20T00:00:00Z".into(),
        });

        let mut ephemeral_row = sample_row("d4", "t1", Some("Home"), "u1", None, None);
        ephemeral_row.ephemeral = true;

        let guest_json = serde_json::to_value(&guest_row).unwrap();
        assert_eq!(guest_json["is_guest"], true);
        let mgmt_json = serde_json::to_value(&owned_row).unwrap();
        assert_eq!(mgmt_json["is_management_device"], true);

        let all = vec![owned_row, guest_row, invited_row, ephemeral_row];
        let facets = compute_device_facets(&all);
        assert_eq!(facets.total, 4);
        assert_eq!(facets.owned, 1, "guest/invited/ephemeral must not count as owned");
        assert_eq!(facets.guest, 1);
        assert_eq!(facets.invited, 1);
        assert_eq!(facets.ephemeral, 1);
        assert_eq!(facets.management_devices, 1);

        let q_guest = parse_query(&DeviceListQuery {
            access: Some("guest".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(q_guest.access, Some(AccessFilter::Guest));
        let guest_page = apply_query(all.iter().map(clone_row).collect(), &q_guest);
        assert_eq!(guest_page.total, 1);
        assert_eq!(guest_page.items[0].id, "d2");

        let q_owned = parse_query(&DeviceListQuery {
            access: Some("owned".into()),
            ..Default::default()
        })
        .unwrap();
        let owned_page = apply_query(all.iter().map(clone_row).collect(), &q_owned);
        assert_eq!(owned_page.total, 1);
        assert_eq!(owned_page.items[0].id, "d1");

        let q_mgmt = parse_query(&DeviceListQuery {
            role: Some("management".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(q_mgmt.role, Some(RoleFilter::Management));
        let mgmt_page = apply_query(all.iter().map(clone_row).collect(), &q_mgmt);
        assert_eq!(mgmt_page.total, 1);
        assert_eq!(mgmt_page.items[0].id, "d1");

        // Owner facets and explicit owner filtering MUST exclude Guest rows,
        // while unfiltered default (`None`) keeps Guest rows visible.
        let owner_facets = compute_owner_facets(&all, &HashMap::new(), "u1");
        assert_eq!(owner_facets.len(), 1);
        assert_eq!(owner_facets[0].user_id, "u1");
        assert_eq!(
            owner_facets[0].count, 3,
            "Guest row d2 must not inflate u1 owner facet count"
        );
        let u1_filtered = filter_rows_by_owner(all.iter().map(clone_row).collect(), Some("u1"));
        assert_eq!(u1_filtered.len(), 3);
        assert!(
            u1_filtered.iter().all(|r| !r.is_guest),
            "selecting owner u1 must exclude Guest devices"
        );
        let unfiltered = filter_rows_by_owner(all, None);
        assert_eq!(unfiltered.len(), 4);
        assert!(unfiltered.iter().any(|r| r.is_guest));
    }

    fn clone_row(r: &DeviceRow) -> DeviceRow {
        DeviceRow {
            kind: r.kind,
            id: r.id.clone(),
            tenant_id: r.tenant_id.clone(),
            tenant_name: r.tenant_name.clone(),
            owner_user_id: r.owner_user_id.clone(),
            owner_email: r.owner_email.clone(),
            owner_display_name: r.owner_display_name.clone(),
            owner_username: r.owner_username.clone(),
            shared_with_user_ids: r.shared_with_user_ids.clone(),
            name: r.name.clone(),
            name_sync: None,
            display_name: r.display_name.clone(),
            tags: r.tags.clone(),
            machine_id: r.machine_id.clone(),
            os: r.os,
            version: r.version.clone(),
            status: r.status.clone(),
            presence: r.presence,
            is_online: r.is_online,
            last_seen_at: r.last_seen_at.clone(),
            created_at: r.created_at.clone(),
            overlay_ip: r.overlay_ip.clone(),
            overlay_node_id: r.overlay_node_id.clone(),
            magic_dns_name: r.magic_dns_name.clone(),
            magic_dns_fqdn: r.magic_dns_fqdn.clone(),
            overlay_public_key: r.overlay_public_key.clone(),
            overlay_key_epoch: r.overlay_key_epoch,
            ephemeral: r.ephemeral,
            invite: r.invite.clone(),
            public_ip: r.public_ip.clone(),
            physical_public_ip: r.physical_public_ip.clone(),
            physical_seen_at: r.physical_seen_at.clone(),
            country_code: r.country_code.clone(),
            country: r.country.clone(),
            region: r.region.clone(),
            city: r.city.clone(),
            lat: r.lat,
            lon: r.lon,
            accuracy_radius_km: r.accuracy_radius_km,
            geo_level: r.geo_level.clone(),
            pinned_zone_id: r.pinned_zone_id.clone(),
            effective_zone_id: r.effective_zone_id.clone(),
            effective_zone_name: r.effective_zone_name.clone(),
            zone_source: r.zone_source.clone(),
            default_route_vpn: r.default_route_vpn,
            vpn_role: r.vpn_role.clone(),
            is_relay: r.is_relay,
            gpu_server: r.gpu_server,
            is_outdated: r.is_outdated,
            is_guest: r.is_guest,
            is_shared: r.is_shared,
            share_id: r.share_id.clone(),
            share_owner: r.share_owner.clone(),
            share_ssh: r.share_ssh,
            share_account: r.share_account.clone(),
            is_management_device: r.is_management_device,
            device_tier: r.device_tier,
            gpu_inventory: r.gpu_inventory.clone(),
        }
    }
}
