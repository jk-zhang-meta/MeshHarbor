// SPDX-License-Identifier: AGPL-3.0-only
//! Account-owned directory and actor-related grant history, never an org-wide inventory.
use axum::{
    Json,
    extract::{Query, State},
};
use chrono::{DateTime, Utc};
use meshharbor_core::{
    ApiError, Core, extractors::auth::AuthUser, user_analytics::canonical_public_ip,
};
use meshharbor_id::{DateTimeExt, ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    AgentCaps, AgentStatus, DeviceZoneResolution, NetworkZone, OsKind, PeerRelayPolicy, ZoneSource,
    resolve_device_zone_with_source,
};
use meshharbor_services::dao::base::{DaoError, map_pg_err};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::{collections::HashMap, net::IpAddr};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    pub page: Option<u64>,
    pub per_page: Option<u64>,
}
#[derive(Serialize)]
pub struct DeviceRow {
    pub id: String,
    pub name: String,
    /// Existing stored Agent.name (registered name), NOT an OS hostname.
    pub machine_name: String,
    pub os: OsKind,
    /// Stored device status, not a promise that a service/PDP is available.
    pub status: AgentStatus,
    pub tenant_id: String,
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
    pub zone_source: Option<ZoneSource>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub default_route_vpn: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu_server: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_inventory: Option<meshharbor_remote_control::gpu::GpuInventory>,
}
#[derive(Serialize)]
pub struct DevicePage {
    pub items: Vec<DeviceRow>,
    pub page: u64,
    pub total: u64,
}
struct StoredDevice {
    id: ObjectId,
    name: String,
    display_name: Option<String>,
    os: OsKind,
    status: AgentStatus,
    tenant_id: ObjectId,
    machine_id: Option<String>,
    public_ip: Option<String>,
    physical_public_ip: Option<String>,
    physical_seen_at: Option<DateTime<Utc>>,
    last_clean_zone_id: Option<String>,
    pinned_zone_id: Option<String>,
    capabilities: AgentCaps,
    peer_relay_policy: PeerRelayPolicy,
    gpu_server: bool,
    gpu_inventory: Option<meshharbor_remote_control::gpu::GpuInventory>,
}

pub async fn list(
    State(state): State<crate::state::AppState>,
    auth: AuthUser,
    Query(q): Query<PageQuery>,
) -> Result<Json<DevicePage>, ApiError> {
    let core = &state.core;
    let fleet = state.modules.fleet.as_ref();
    let page = q.page.unwrap_or(1).max(1);
    let size = q.per_page.unwrap_or(25).clamp(1, 100);
    let skip = (page - 1)
        .checked_mul(size)
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or_else(|| ApiError::BadRequest("Page out of range".into()))?;

    // Single SQL INNER JOIN: neither an org role nor platform admin can broaden
    // ownership. `COUNT(*) OVER()` keeps items and total on the exact same
    // authorization predicate.
    let rows = sqlx::query(
        "SELECT \
             a.id, a.name, a.display_name, a.os, a.status, a.tenant_id, a.machine_id, \
             a.public_ip, a.physical_public_ip, a.physical_seen_at, a.last_clean_zone_id, \
             a.pinned_zone_id, a.capabilities, a.peer_relay_policy, a.gpu_server, \
             a.gpu_inventory, COUNT(*) OVER()::BIGINT AS total \
         FROM agents a \
         INNER JOIN tenant_members tm \
             ON tm.tenant_id = a.tenant_id AND tm.user_id = $1 AND NOT tm.is_pending \
         INNER JOIN tenants t \
             ON t.id = a.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived \
         WHERE a.owner_user_id = $1 AND a.deleted_at IS NULL AND NOT a.is_guest \
         ORDER BY a.id ASC \
         LIMIT $2 OFFSET $3",
    )
    .bind(auth.user_id)
    .bind(size as i64)
    .bind(skip as i64)
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let total: u64 = if let Some(first) = rows.first() {
        u64::try_from(first.try_get::<i64, _>("total").map_err(map_pg_err)?).unwrap_or(0)
    } else if page > 1 {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT \
             FROM agents a \
             INNER JOIN tenant_members tm \
                 ON tm.tenant_id = a.tenant_id AND tm.user_id = $1 AND NOT tm.is_pending \
             INNER JOIN tenants t \
                 ON t.id = a.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived \
             WHERE a.owner_user_id = $1 AND a.deleted_at IS NULL AND NOT a.is_guest",
        )
        .bind(auth.user_id)
        .fetch_one(core.db.pool())
        .await
        .map_err(map_pg_err)?;
        u64::try_from(count).unwrap_or(0)
    } else {
        0
    };

    let mut stored_items = Vec::with_capacity(rows.len());
    for r in rows {
        let os_str: String = r.try_get("os").map_err(map_pg_err)?;
        let os: OsKind =
            serde_json::from_value(serde_json::Value::String(os_str)).map_err(DaoError::Json)?;
        let status_str: String = r.try_get("status").map_err(map_pg_err)?;
        let status: AgentStatus = serde_json::from_value(serde_json::Value::String(status_str))
            .map_err(DaoError::Json)?;
        let caps_json: serde_json::Value = r.try_get("capabilities").map_err(map_pg_err)?;
        let capabilities: AgentCaps = serde_json::from_value(caps_json).unwrap_or_default();
        let policy_json: serde_json::Value = r.try_get("peer_relay_policy").map_err(map_pg_err)?;
        let peer_relay_policy: PeerRelayPolicy =
            serde_json::from_value(policy_json).unwrap_or_default();
        let gpu_inv_json: Option<serde_json::Value> =
            r.try_get("gpu_inventory").map_err(map_pg_err)?;
        let gpu_inventory = gpu_inv_json.and_then(|v| serde_json::from_value(v).ok());

        stored_items.push(StoredDevice {
            id: r.try_get("id").map_err(map_pg_err)?,
            name: r.try_get("name").map_err(map_pg_err)?,
            display_name: r.try_get("display_name").map_err(map_pg_err)?,
            os,
            status,
            tenant_id: r.try_get("tenant_id").map_err(map_pg_err)?,
            machine_id: r.try_get("machine_id").map_err(map_pg_err)?,
            public_ip: r.try_get("public_ip").map_err(map_pg_err)?,
            physical_public_ip: r.try_get("physical_public_ip").map_err(map_pg_err)?,
            physical_seen_at: r.try_get("physical_seen_at").map_err(map_pg_err)?,
            last_clean_zone_id: r.try_get("last_clean_zone_id").map_err(map_pg_err)?,
            pinned_zone_id: r.try_get("pinned_zone_id").map_err(map_pg_err)?,
            capabilities,
            peer_relay_policy,
            gpu_server: r.try_get("gpu_server").map_err(map_pg_err)?,
            gpu_inventory,
        });
    }

    // Best-effort enrichment for logical zones and fallback public IP from live overlay_nodes.
    let mut tenant_zones: HashMap<ObjectId, Vec<NetworkZone>> = HashMap::new();
    let mut node_public_ips: HashMap<(ObjectId, String), IpAddr> = HashMap::new();
    if !stored_items.is_empty() {
        let mut tenant_ids: Vec<ObjectId> = stored_items.iter().map(|a| a.tenant_id).collect();
        tenant_ids.sort_unstable();
        tenant_ids.dedup();
        if let Ok(net_rows) = sqlx::query(
            "SELECT tenant_id, zones FROM overlay_networks WHERE tenant_id = ANY($1)",
        )
        .bind(&tenant_ids)
        .fetch_all(core.db.pool())
        .await
        {
            for nr in net_rows {
                if let (Ok(tid), Ok(zones_json)) = (
                    nr.try_get::<ObjectId, _>("tenant_id"),
                    nr.try_get::<serde_json::Value, _>("zones"),
                ) && let Ok(zones) = serde_json::from_value::<Vec<NetworkZone>>(zones_json)
                {
                    tenant_zones.insert(tid, zones);
                }
            }
        }
        let missing_ip_machines: Vec<String> = stored_items
            .iter()
            .filter(|a| {
                fleet
                    .and_then(|f| f.rc_hub.agent_live_public_ip(a.id))
                    .is_none()
                    && a.public_ip
                        .as_deref()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                        .and_then(canonical_public_ip)
                        .is_none()
            })
            .filter_map(|a| a.machine_id.clone().filter(|m| !m.is_empty()))
            .collect();
        if !missing_ip_machines.is_empty()
            && let Ok(node_rows) = sqlx::query(
                "SELECT tenant_id, machine_id, srflx_endpoints, lan_endpoints \
                 FROM overlay_nodes \
                 WHERE tenant_id = ANY($1) AND machine_id = ANY($2) AND deleted_at IS NULL",
            )
            .bind(&tenant_ids)
            .bind(&missing_ip_machines)
            .fetch_all(core.db.pool())
            .await
        {
            for nr in node_rows {
                if let (Ok(tid), Ok(machine_id), Ok(srflx), Ok(lan)) = (
                    nr.try_get::<ObjectId, _>("tenant_id"),
                    nr.try_get::<String, _>("machine_id"),
                    nr.try_get::<Vec<String>, _>("srflx_endpoints"),
                    nr.try_get::<Vec<String>, _>("lan_endpoints"),
                ) && let Some(ip) = srflx
                    .iter()
                    .chain(&lan)
                    .filter_map(|e| e.parse::<std::net::SocketAddr>().ok())
                    .find_map(|sa| canonical_public_ip(sa.ip()))
                {
                    node_public_ips.insert((tid, machine_id), ip);
                }
            }
        }
    }

    let now_ms = now_ms_truncated().timestamp_millis();
    let items = stored_items
        .into_iter()
        .map(|a| {
            let live_ip = fleet.and_then(|f| f.rc_hub.agent_live_public_ip(a.id));
            let resolved_ip = live_ip
                .or_else(|| {
                    a.public_ip
                        .as_deref()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                        .and_then(canonical_public_ip)
                })
                .or_else(|| {
                    a.machine_id
                        .as_ref()
                        .and_then(|m| node_public_ips.get(&(a.tenant_id, m.clone())).copied())
                });
            let physical_seen_at_ms = a.physical_seen_at.map(|dt| dt.timestamp_millis());
            let loc = meshharbor_mod_fleet::socket::lookup_display_location(
                &core.geoip,
                a.physical_public_ip.as_deref(),
                physical_seen_at_ms,
                resolved_ip,
                now_ms,
            );
            // Authoritative zone country uses the exact policy resolver
            // (`live_ip` -> `persisted_public_ip` -> `static_endpoints`),
            // independent of fallback display GeoIP.
            let zone_cc = fleet.and_then(|f| {
                meshharbor_mod_fleet::socket::effective_country_from_sources(
                    f,
                    Some(a.id),
                    a.public_ip.as_deref(),
                    &a.peer_relay_policy.static_endpoints,
                )
            });
            let display_cc = loc.country_code.clone().or_else(|| zone_cc.clone());
            let geo_level = loc.effective_geo_level(display_cc.as_deref());
            let zones = tenant_zones
                .get(&a.tenant_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let physical_public_ip = a
                .physical_public_ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .and_then(canonical_public_ip)
                .map(|ip| ip.to_string());
            let physical_seen_at = a.physical_seen_at.map(|dt| dt.to_rfc3339_utc());
            let default_route_vpn = a.capabilities.default_route_vpn;
            let (zone_res, zone_source) = match fleet {
                Some(f) => meshharbor_mod_fleet::socket::resolve_zone_from_fields_with_source(
                    f,
                    zones,
                    Some(a.id),
                    a.pinned_zone_id.as_deref(),
                    physical_public_ip.as_deref(),
                    physical_seen_at_ms,
                    a.public_ip.as_deref(),
                    &a.peer_relay_policy.static_endpoints,
                    None,
                    default_route_vpn,
                    a.last_clean_zone_id.as_deref(),
                    now_ms,
                ),
                None => {
                    let phys_cc = physical_public_ip
                        .as_deref()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                        .and_then(|ip| core.geoip.security_lookup(ip).country_code)
                        .map(|c| c.to_ascii_uppercase());
                    resolve_device_zone_with_source(
                        zones,
                        &meshharbor_remote_control::models::DeviceZoneInputs {
                            pinned_zone_id: a.pinned_zone_id.as_deref(),
                            physical_country: phys_cc.as_deref(),
                            physical_seen_at_ms,
                            egress_country: zone_cc.as_deref(),
                            default_route_vpn,
                            last_clean_zone_id: a.last_clean_zone_id.as_deref(),
                            now_ms,
                        },
                    )
                }
            };
            let (effective_zone_id, effective_zone_name) = match zone_res {
                DeviceZoneResolution::Resolved(z) => (Some(z.id.clone()), Some(z.name.clone())),
                _ => (None, None),
            };
            DeviceRow {
                id: a.id.to_hex(),
                name: a
                    .display_name
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| a.name.clone()),
                machine_name: a.name,
                os: a.os,
                status: a.status,
                tenant_id: a.tenant_id.to_hex(),
                public_ip: resolved_ip.map(|ip| ip.to_string()),
                physical_public_ip,
                physical_seen_at,
                country_code: display_cc,
                country: loc.country,
                region: loc.region,
                city: loc.city,
                lat: loc.lat,
                lon: loc.lon,
                accuracy_radius_km: loc.accuracy_radius_km,
                geo_level,
                pinned_zone_id: a.pinned_zone_id.filter(|s| !s.trim().is_empty()),
                effective_zone_id,
                effective_zone_name,
                zone_source,
                default_route_vpn,
                gpu_server: a.gpu_server,
                gpu_inventory: a.gpu_inventory,
            }
        })
        .collect();
    Ok(Json(DevicePage { items, page, total }))
}

#[derive(Default, Deserialize, Serialize)]
pub struct ShareCounts {
    pub active_devices: u64,
    pub active_grants: u64,
    pub total_records: u64,
    pub expired_records: u64,
    pub revoked_records: u64,
}
#[derive(Serialize)]
pub struct Summary {
    pub own_devices: u64,
    pub received: ShareCounts,
    pub sent: ShareCounts,
}

pub async fn summary(State(core): State<Core>, auth: AuthUser) -> Result<Json<Summary>, ApiError> {
    // Capture once for both directions. This is not a cross-collection DB snapshot.
    let now = now_ms_truncated();
    let own_devices: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT \
         FROM agents a \
         INNER JOIN tenant_members tm \
             ON tm.tenant_id = a.tenant_id AND tm.user_id = $1 AND NOT tm.is_pending \
         INNER JOIN tenants t \
             ON t.id = a.tenant_id AND t.deleted_at IS NULL AND NOT t.is_archived \
         WHERE a.owner_user_id = $1 AND a.deleted_at IS NULL AND NOT a.is_guest",
    )
    .bind(auth.user_id)
    .fetch_one(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    // These are time/ledger labels only, deliberately not DeviceShareGrant::live_at
    // or a PDP: they do not certify membership, consent, MFA, agent existence or connectivity.
    // `COUNT(DISTINCT device_id)` ensures two active grants to one device count once.
    let row = sqlx::query(
        "SELECT \
             COUNT(DISTINCT device_id) FILTER ( \
                 WHERE recipient_user_id = $1 AND revoked_at IS NULL AND expires_at > $2 \
             )::BIGINT AS rx_active_devices, \
             COUNT(*) FILTER ( \
                 WHERE recipient_user_id = $1 AND revoked_at IS NULL AND expires_at > $2 \
             )::BIGINT AS rx_active_grants, \
             COUNT(*) FILTER (WHERE recipient_user_id = $1)::BIGINT AS rx_total_records, \
             COUNT(*) FILTER ( \
                 WHERE recipient_user_id = $1 AND revoked_at IS NULL AND expires_at <= $2 \
             )::BIGINT AS rx_expired_records, \
             COUNT(*) FILTER ( \
                 WHERE recipient_user_id = $1 AND revoked_at IS NOT NULL \
             )::BIGINT AS rx_revoked_records, \
             COUNT(DISTINCT device_id) FILTER ( \
                 WHERE owner_user_id = $1 AND revoked_at IS NULL AND expires_at > $2 \
             )::BIGINT AS tx_active_devices, \
             COUNT(*) FILTER ( \
                 WHERE owner_user_id = $1 AND revoked_at IS NULL AND expires_at > $2 \
             )::BIGINT AS tx_active_grants, \
             COUNT(*) FILTER (WHERE owner_user_id = $1)::BIGINT AS tx_total_records, \
             COUNT(*) FILTER ( \
                 WHERE owner_user_id = $1 AND revoked_at IS NULL AND expires_at <= $2 \
             )::BIGINT AS tx_expired_records, \
             COUNT(*) FILTER ( \
                 WHERE owner_user_id = $1 AND revoked_at IS NOT NULL \
             )::BIGINT AS tx_revoked_records \
         FROM device_share_grants \
         WHERE owner_user_id = $1 OR recipient_user_id = $1",
    )
    .bind(auth.user_id)
    .bind(now)
    .fetch_one(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let col = |name: &str| -> Result<u64, ApiError> {
        let v: i64 = row.try_get(name).map_err(map_pg_err)?;
        Ok(u64::try_from(v).unwrap_or(0))
    };

    Ok(Json(Summary {
        own_devices: u64::try_from(own_devices).unwrap_or(0),
        received: ShareCounts {
            active_devices: col("rx_active_devices")?,
            active_grants: col("rx_active_grants")?,
            total_records: col("rx_total_records")?,
            expired_records: col("rx_expired_records")?,
            revoked_records: col("rx_revoked_records")?,
        },
        sent: ShareCounts {
            active_devices: col("tx_active_devices")?,
            active_grants: col("tx_active_grants")?,
            total_records: col("tx_total_records")?,
            expired_records: col("tx_expired_records")?,
            revoked_records: col("tx_revoked_records")?,
        },
    }))
}
