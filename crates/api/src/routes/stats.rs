// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Stats PR-3 — observability query APIs.
//!
//! Two families:
//!
//! - `/api/admin/stats/*` — platform-operator dashboards (relay fleet,
//!   cross-org). Gated by the `platform_admins` ObjectId allowlist and
//!   answering **404** (never 403) on missing authority: the allowlist is
//!   itself the thing being hidden, and a hidden surface beats an
//!   acknowledged one.
//! - `/api/tenant/{tid}/stats/*` — org dashboards. `overview` is
//!   member-visible (powers the dashboard Insights panel); the queryable
//!   series (`machines`/`calls`/`tunnels`) require `MANAGE_AGENTS` (the
//!   fleet bit seeded Admin roles hold) — permission failures are also
//!   404, so a polled panel degrades to empty instead of erroring on
//!   every tick.
//!
//! ⚠️ Both 404s were once justified as "the web client force-logs-out on any
//! 403". It does not any more (FR-82) — a 403 is an answer, not an expired
//! credential. The 404s stay; their real reasons are the ones above.
//!
//! Series contract: every query projects `t` (unix SECONDS) plus plain
//! numbers/strings only (with `meshharbor_id::serde_ext_date` preserved ONLY on
//! `build_mesh` `nodes[].last_seen_at` for `localapi/src/devices.rs` wire parity).
//! Range → source tier: `24h` = raw grouped to 5 min, `7d`/`30d` = `_1h`,
//! `1y` = `_1d`.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use meshharbor_id::{DateTimeExt, ObjectId, from_millis, now_ms_truncated};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::HashMap;

use crate::{core_state::Core, error::ApiError, extractors::auth::AuthUser};

// ── Guards ──────────────────────────────────────────────────────────────
//
// FR-69 P2 — the platform-admin and tenant-stats gates moved into
// `meshharbor_core::guards` (the `saas` module gates its admin surface on the
// first one, and a module cannot reach into this crate). Re-exported so the
// `super::stats::require_platform_admin` paths in this crate read as before.
pub(crate) use meshharbor_core::guards::{parse_tid, require_platform_admin, require_tenant_stats};

// ── Range plumbing ──────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct RangeQuery {
    #[serde(default)]
    pub range: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

/// (window secs, tier). Tier picks the source table suffix.
pub(crate) fn range_spec(range: Option<&str>) -> Result<(i64, Tier), ApiError> {
    match range.unwrap_or("24h") {
        "24h" => Ok((86_400, Tier::Raw)),
        "7d" => Ok((7 * 86_400, Tier::Hour)),
        "30d" => Ok((30 * 86_400, Tier::Hour)),
        "1y" => Ok((365 * 86_400, Tier::Day)),
        other => Err(ApiError::BadRequest(format!(
            "invalid range '{other}' (24h|7d|30d|1y)"
        ))),
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Tier {
    Raw,
    Hour,
    Day,
}

pub(crate) fn floor_dt(window_secs: i64) -> DateTime<Utc> {
    from_millis(now_ms_truncated().timestamp_millis() - window_secs * 1000)
}

/// Suffix for the tier's source table.
pub(crate) fn tier_coll(base: &str, tier: Tier) -> String {
    match tier {
        Tier::Raw => base.to_string(),
        Tier::Hour => format!("{base}_1h"),
        Tier::Day => format!("{base}_1d"),
    }
}

fn stats_err(e: sqlx::Error) -> ApiError {
    ApiError::Internal(format!("stats query failed: {e}"))
}

pub(crate) fn disabled_payload() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "enabled": false }))
}

// ── Series queries ──────────────────────────────────────────────────────

async fn machine_series(
    state: &Core,
    tenant: ObjectId,
    floor: DateTime<Utc>,
    tier: Tier,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let table = tier_coll("stats_machine", tier);
    let rows = match tier {
        Tier::Raw => {
            sqlx::query(
                "SELECT \
                     (FLOOR(EXTRACT(EPOCH FROM ts) / 300.0)::BIGINT * 300) AS t, \
                     COUNT(DISTINCT agent_id)::BIGINT AS online, \
                     AVG(active_sessions::DOUBLE PRECISION) AS active_sessions, \
                     AVG((sys->>'cpu_pct')::DOUBLE PRECISION) AS cpu_pct, \
                     AVG((sys->>'rss_mb')::DOUBLE PRECISION) AS rss_mb, \
                     AVG((sys->>'peer_rtt_ms')::DOUBLE PRECISION) AS peer_rtt_ms, \
                     AVG((sys->'transports'->>'direct')::DOUBLE PRECISION) AS direct, \
                     AVG((sys->'transports'->>'relay')::DOUBLE PRECISION) AS relay, \
                     AVG((sys->'transports'->>'derp')::DOUBLE PRECISION) AS derp, \
                     AVG((sys->>'tunnel_flows')::DOUBLE PRECISION) AS tunnel_flows, \
                     AVG((sys->>'rc_sessions')::DOUBLE PRECISION) AS rc_sessions \
                 FROM stats_machine \
                 WHERE tenant_id = $1 AND ts >= $2 \
                 GROUP BY 1 \
                 ORDER BY 1 ASC",
            )
            .bind(tenant)
            .bind(floor)
            .fetch_all(state.db.pool())
            .await
            .map_err(stats_err)?
        }
        Tier::Hour | Tier::Day => {
            let sql = format!(
                "SELECT \
                     EXTRACT(EPOCH FROM ts)::BIGINT AS t, \
                     SUM(CASE WHEN online_minutes > 0 THEN 1 ELSE 0 END)::BIGINT AS online, \
                     SUM(online_minutes)::BIGINT AS online_minutes, \
                     AVG(active_sessions_max::DOUBLE PRECISION) AS active_sessions, \
                     AVG((metrics->>'cpu_pct')::DOUBLE PRECISION) AS cpu_pct, \
                     AVG((metrics->>'rss_mb')::DOUBLE PRECISION) AS rss_mb, \
                     AVG((metrics->>'peer_rtt_ms')::DOUBLE PRECISION) AS peer_rtt_ms, \
                     AVG((metrics->>'direct')::DOUBLE PRECISION) AS direct, \
                     AVG((metrics->>'relay')::DOUBLE PRECISION) AS relay, \
                     AVG((metrics->>'derp')::DOUBLE PRECISION) AS derp, \
                     AVG((metrics->>'tunnel_flows')::DOUBLE PRECISION) AS tunnel_flows, \
                     AVG((metrics->>'rc_sessions')::DOUBLE PRECISION) AS rc_sessions \
                 FROM {table} \
                 WHERE tenant_id = $1 AND ts >= $2 \
                 GROUP BY ts \
                 ORDER BY t ASC"
            );
            sqlx::query(&sql)
                .bind(tenant)
                .bind(floor)
                .fetch_all(state.db.pool())
                .await
                .map_err(stats_err)?
        }
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut obj = serde_json::json!({
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "online": row.try_get::<i64, _>("online").map_err(stats_err)?,
            "active_sessions": row.try_get::<Option<f64>, _>("active_sessions").map_err(stats_err)?,
            "cpu_pct": row.try_get::<Option<f64>, _>("cpu_pct").map_err(stats_err)?,
            "rss_mb": row.try_get::<Option<f64>, _>("rss_mb").map_err(stats_err)?,
            "peer_rtt_ms": row.try_get::<Option<f64>, _>("peer_rtt_ms").map_err(stats_err)?,
            "direct": row.try_get::<Option<f64>, _>("direct").map_err(stats_err)?,
            "relay": row.try_get::<Option<f64>, _>("relay").map_err(stats_err)?,
            "derp": row.try_get::<Option<f64>, _>("derp").map_err(stats_err)?,
            "tunnel_flows": row.try_get::<Option<f64>, _>("tunnel_flows").map_err(stats_err)?,
            "rc_sessions": row.try_get::<Option<f64>, _>("rc_sessions").map_err(stats_err)?,
        });
        if tier != Tier::Raw {
            obj["online_minutes"] =
                serde_json::json!(row.try_get::<i64, _>("online_minutes").map_err(stats_err)?);
        }
        out.push(obj);
    }
    Ok(out)
}

/// Wave 3 — overlay + tunnel BYTES moved per bucket.
///
/// Separate query rather than more columns on `machine_series`, because volume
/// needs a different shape: the agent reports cumulative counters, so the
/// per-bucket delta is `max - min` **per agent** before anything is summed
/// across the fleet.
///
/// Only rows that actually CARRY the counter are matched (`sys ? 'overlay_rx_bytes'`
/// or `metrics ? 'overlay_rx_bytes_max'`), so a fleet with no reporting agent
/// returns an empty series rather than a flat zero line.
async fn machine_volume(
    state: &Core,
    tenant: Option<ObjectId>,
    floor: DateTime<Utc>,
    tier: Tier,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let table = tier_coll("stats_machine", tier);
    let sql = match tier {
        Tier::Raw => {
            "WITH per_agent AS ( \
                 SELECT \
                     agent_id, \
                     (FLOOR(EXTRACT(EPOCH FROM ts) / 300.0)::BIGINT * 300) AS t, \
                     MAX((sys->>'overlay_rx_bytes')::DOUBLE PRECISION) AS orx_max, \
                     MIN((sys->>'overlay_rx_bytes')::DOUBLE PRECISION) AS orx_min, \
                     MAX((sys->>'overlay_tx_bytes')::DOUBLE PRECISION) AS otx_max, \
                     MIN((sys->>'overlay_tx_bytes')::DOUBLE PRECISION) AS otx_min, \
                     MAX((sys->>'tunnel_rx_bytes')::DOUBLE PRECISION) AS trx_max, \
                     MIN((sys->>'tunnel_rx_bytes')::DOUBLE PRECISION) AS trx_min, \
                     MAX((sys->>'tunnel_tx_bytes')::DOUBLE PRECISION) AS ttx_max, \
                     MIN((sys->>'tunnel_tx_bytes')::DOUBLE PRECISION) AS ttx_min \
                 FROM stats_machine \
                 WHERE ts >= $1 \
                   AND ($2::TEXT IS NULL OR tenant_id = $2) \
                   AND sys ? 'overlay_rx_bytes' \
                 GROUP BY agent_id, 2 \
             ) \
             SELECT \
                 t, \
                 SUM(GREATEST(0.0, COALESCE(orx_max, 0.0) - COALESCE(orx_min, 0.0))) AS overlay_rx, \
                 SUM(GREATEST(0.0, COALESCE(otx_max, 0.0) - COALESCE(otx_min, 0.0))) AS overlay_tx, \
                 SUM(GREATEST(0.0, COALESCE(trx_max, 0.0) - COALESCE(trx_min, 0.0))) AS tunnel_rx, \
                 SUM(GREATEST(0.0, COALESCE(ttx_max, 0.0) - COALESCE(ttx_min, 0.0))) AS tunnel_tx \
             FROM per_agent \
             GROUP BY t \
             ORDER BY t ASC"
                .to_string()
        }
        Tier::Hour | Tier::Day => format!(
            "WITH per_agent AS ( \
                 SELECT \
                     agent_id, \
                     EXTRACT(EPOCH FROM ts)::BIGINT AS t, \
                     MAX((metrics->>'overlay_rx_bytes_max')::DOUBLE PRECISION) AS orx_max, \
                     MIN((metrics->>'overlay_rx_bytes_min')::DOUBLE PRECISION) AS orx_min, \
                     MAX((metrics->>'overlay_tx_bytes_max')::DOUBLE PRECISION) AS otx_max, \
                     MIN((metrics->>'overlay_tx_bytes_min')::DOUBLE PRECISION) AS otx_min, \
                     MAX((metrics->>'tunnel_rx_bytes_max')::DOUBLE PRECISION) AS trx_max, \
                     MIN((metrics->>'tunnel_rx_bytes_min')::DOUBLE PRECISION) AS trx_min, \
                     MAX((metrics->>'tunnel_tx_bytes_max')::DOUBLE PRECISION) AS ttx_max, \
                     MIN((metrics->>'tunnel_tx_bytes_min')::DOUBLE PRECISION) AS ttx_min \
                 FROM {table} \
                 WHERE ts >= $1 \
                   AND ($2::TEXT IS NULL OR tenant_id = $2) \
                   AND metrics ? 'overlay_rx_bytes_max' \
                 GROUP BY agent_id, ts \
             ) \
             SELECT \
                 t, \
                 SUM(GREATEST(0.0, COALESCE(orx_max, 0.0) - COALESCE(orx_min, 0.0))) AS overlay_rx, \
                 SUM(GREATEST(0.0, COALESCE(otx_max, 0.0) - COALESCE(otx_min, 0.0))) AS overlay_tx, \
                 SUM(GREATEST(0.0, COALESCE(trx_max, 0.0) - COALESCE(trx_min, 0.0))) AS tunnel_rx, \
                 SUM(GREATEST(0.0, COALESCE(ttx_max, 0.0) - COALESCE(ttx_min, 0.0))) AS tunnel_tx \
             FROM per_agent \
             GROUP BY t \
             ORDER BY t ASC"
        ),
    };

    let rows = sqlx::query(&sql)
        .bind(floor)
        .bind(tenant)
        .fetch_all(state.db.pool())
        .await
        .map_err(stats_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(serde_json::json!({
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "overlay_rx": row.try_get::<f64, _>("overlay_rx").map_err(stats_err)?,
            "overlay_tx": row.try_get::<f64, _>("overlay_tx").map_err(stats_err)?,
            "tunnel_rx": row.try_get::<f64, _>("tunnel_rx").map_err(stats_err)?,
            "tunnel_tx": row.try_get::<f64, _>("tunnel_tx").map_err(stats_err)?,
        }));
    }
    Ok(out)
}

async fn call_series(
    state: &Core,
    tenant: Option<ObjectId>,
    floor: DateTime<Utc>,
    tier: Tier,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let table = tier_coll("stats_call", tier);
    let rows = match tier {
        Tier::Raw => {
            sqlx::query(
                "SELECT \
                     (FLOOR(EXTRACT(EPOCH FROM ts) / 300.0)::BIGINT * 300) AS t, \
                     COALESCE(SUM(COALESCE((payload->>'participants')::BIGINT, 0) * 30), 0)::BIGINT AS participant_seconds, \
                     COALESCE(SUM(COALESCE((payload->>'relayed')::BIGINT, 0) * 30), 0)::BIGINT AS relayed_seconds, \
                     COALESCE(SUM(COALESCE((payload->>'direct')::BIGINT, 0) * 30), 0)::BIGINT AS direct_seconds, \
                     (COUNT(*) * 30)::BIGINT AS call_seconds, \
                     MAX((payload->>'participants')::BIGINT) AS peak_participants, \
                     AVG((payload->>'send_bps')::DOUBLE PRECISION) AS send_bps, \
                     AVG((payload->>'recv_bps')::DOUBLE PRECISION) AS recv_bps, \
                     AVG((payload->>'loss_pct')::DOUBLE PRECISION) AS loss_pct, \
                     COUNT(DISTINCT room_id)::BIGINT AS distinct_rooms \
                 FROM stats_call \
                 WHERE ts >= $1 AND ($2::TEXT IS NULL OR tenant_id = $2) \
                 GROUP BY 1 \
                 ORDER BY 1 ASC",
            )
            .bind(floor)
            .bind(tenant)
            .fetch_all(state.db.pool())
            .await
            .map_err(stats_err)?
        }
        Tier::Hour | Tier::Day => {
            let sql = format!(
                "SELECT \
                     EXTRACT(EPOCH FROM ts)::BIGINT AS t, \
                     COALESCE(SUM(COALESCE((payload->>'participant_seconds')::BIGINT, 0)), 0)::BIGINT AS participant_seconds, \
                     COALESCE(SUM(COALESCE((payload->>'relayed_seconds')::BIGINT, 0)), 0)::BIGINT AS relayed_seconds, \
                     COALESCE(SUM(COALESCE((payload->>'direct_seconds')::BIGINT, 0)), 0)::BIGINT AS direct_seconds, \
                     COALESCE(SUM(COALESCE((payload->>'call_seconds')::BIGINT, 0)), 0)::BIGINT AS call_seconds, \
                     MAX((payload->>'peak_participants')::BIGINT) AS peak_participants, \
                     AVG((payload->>'send_bps')::DOUBLE PRECISION) AS send_bps, \
                     AVG((payload->>'recv_bps')::DOUBLE PRECISION) AS recv_bps, \
                     AVG((payload->>'loss_pct')::DOUBLE PRECISION) AS loss_pct \
                 FROM {table} \
                 WHERE ts >= $1 AND ($2::TEXT IS NULL OR tenant_id = $2) \
                 GROUP BY ts \
                 ORDER BY t ASC"
            );
            sqlx::query(&sql)
                .bind(floor)
                .bind(tenant)
                .fetch_all(state.db.pool())
                .await
                .map_err(stats_err)?
        }
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut obj = serde_json::json!({
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "participant_seconds": row.try_get::<i64, _>("participant_seconds").map_err(stats_err)?,
            "relayed_seconds": row.try_get::<i64, _>("relayed_seconds").map_err(stats_err)?,
            "direct_seconds": row.try_get::<i64, _>("direct_seconds").map_err(stats_err)?,
            "call_seconds": row.try_get::<i64, _>("call_seconds").map_err(stats_err)?,
            "peak_participants": row.try_get::<Option<i64>, _>("peak_participants").map_err(stats_err)?,
            "send_bps": row.try_get::<Option<f64>, _>("send_bps").map_err(stats_err)?,
            "recv_bps": row.try_get::<Option<f64>, _>("recv_bps").map_err(stats_err)?,
            "loss_pct": row.try_get::<Option<f64>, _>("loss_pct").map_err(stats_err)?,
        });
        if tier == Tier::Raw {
            obj["distinct_rooms"] =
                serde_json::json!(row.try_get::<i64, _>("distinct_rooms").map_err(stats_err)?);
        }
        out.push(obj);
    }
    Ok(out)
}

async fn relay_series(
    state: &Core,
    region: &str,
    floor: DateTime<Utc>,
    tier: Tier,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let table = tier_coll("stats_relay", tier);
    let rows = match tier {
        Tier::Raw => {
            sqlx::query(
                "SELECT \
                     (FLOOR(EXTRACT(EPOCH FROM ts) / 300.0)::BIGINT * 300) AS t, \
                     COUNT(*)::BIGINT AS sample_count, \
                     COUNT(*) FILTER (WHERE healthy)::BIGINT AS healthy_count, \
                     AVG(poll_rtt_ms::DOUBLE PRECISION) AS poll_rtt_ms, \
                     AVG(load1) AS load1, \
                     MAX(cpus) AS cpus, \
                     AVG(CASE WHEN mem_total_kb > 0 THEN mem_available_kb / mem_total_kb ELSE NULL END) AS mem_available_pct, \
                     AVG(rx_mbps) AS rx_mbps, \
                     AVG(tx_mbps) AS tx_mbps, \
                     MAX(tx_mbps) AS tx_mbps_max, \
                     AVG(allocations) AS allocations, \
                     AVG(coturn_sessions) AS coturn_sessions, \
                     AVG(derp_registrations) AS derp_registrations \
                 FROM stats_relay \
                 WHERE region = $1 AND ts >= $2 \
                 GROUP BY 1 \
                 ORDER BY 1 ASC",
            )
            .bind(region)
            .bind(floor)
            .fetch_all(state.db.pool())
            .await
            .map_err(stats_err)?
        }
        Tier::Hour | Tier::Day => {
            let sql = format!(
                "SELECT \
                     EXTRACT(EPOCH FROM ts)::BIGINT AS t, \
                     SUM(sample_count)::BIGINT AS sample_count, \
                     SUM(healthy_count)::BIGINT AS healthy_count, \
                     AVG(poll_rtt_ms) AS poll_rtt_ms, \
                     AVG(load1) AS load1, \
                     MAX(cpus) AS cpus, \
                     AVG(mem_available_pct) AS mem_available_pct, \
                     AVG(rx_mbps) AS rx_mbps, \
                     AVG(tx_mbps) AS tx_mbps, \
                     MAX(tx_mbps_max) AS tx_mbps_max, \
                     AVG(allocations) AS allocations, \
                     AVG(coturn_sessions) AS coturn_sessions, \
                     AVG(derp_registrations) AS derp_registrations \
                 FROM {table} \
                 WHERE region = $1 AND ts >= $2 \
                 GROUP BY ts \
                 ORDER BY t ASC"
            );
            sqlx::query(&sql)
                .bind(region)
                .bind(floor)
                .fetch_all(state.db.pool())
                .await
                .map_err(stats_err)?
        }
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let sample_count: i64 = row.try_get("sample_count").map_err(stats_err)?;
        let healthy_count: i64 = row.try_get("healthy_count").map_err(stats_err)?;
        let healthy_pct = if sample_count > 0 {
            Some((healthy_count as f64 / sample_count as f64) * 100.0)
        } else {
            None
        };
        out.push(serde_json::json!({
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "sample_count": sample_count,
            "healthy_count": healthy_count,
            "healthy_pct": healthy_pct,
            "poll_rtt_ms": row.try_get::<Option<f64>, _>("poll_rtt_ms").map_err(stats_err)?,
            "load1": row.try_get::<Option<f64>, _>("load1").map_err(stats_err)?,
            "cpus": row.try_get::<Option<f64>, _>("cpus").map_err(stats_err)?,
            "mem_available_pct": row.try_get::<Option<f64>, _>("mem_available_pct").map_err(stats_err)?,
            "rx_mbps": row.try_get::<Option<f64>, _>("rx_mbps").map_err(stats_err)?,
            "tx_mbps": row.try_get::<Option<f64>, _>("tx_mbps").map_err(stats_err)?,
            "tx_mbps_max": row.try_get::<Option<f64>, _>("tx_mbps_max").map_err(stats_err)?,
            "allocations": row.try_get::<Option<f64>, _>("allocations").map_err(stats_err)?,
            "coturn_sessions": row.try_get::<Option<f64>, _>("coturn_sessions").map_err(stats_err)?,
            "derp_registrations": row.try_get::<Option<f64>, _>("derp_registrations").map_err(stats_err)?,
        }));
    }
    Ok(out)
}

/// FR-93 P2b (AC13) — devices by desktop type and the capture arm that would
/// serve them, from each device's own `capabilities.desktop` (its hello and
/// heartbeat).
async fn desktop_breakdown(
    state: &Core,
    tenant_id: Option<ObjectId>,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let rows = sqlx::query(
        "SELECT \
             capabilities->'desktop'->>'type' AS dtype, \
             capabilities->'desktop'->>'capture_arm' AS capture_arm, \
             COUNT(*)::BIGINT AS total, \
             COUNT(*) FILTER (WHERE last_presence = 'online')::BIGINT AS online \
         FROM agents \
         WHERE deleted_at IS NULL \
           AND jsonb_typeof(capabilities->'desktop') = 'object' \
           AND ($1::TEXT IS NULL OR tenant_id = $1) \
         GROUP BY 1, 2 \
         ORDER BY 1 ASC NULLS FIRST, 2 ASC NULLS FIRST",
    )
    .bind(tenant_id)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(serde_json::json!({
            "type": row.try_get::<Option<String>, _>("dtype").map_err(stats_err)?,
            "capture_arm": row.try_get::<Option<String>, _>("capture_arm").map_err(stats_err)?,
            "total": row.try_get::<i64, _>("total").map_err(stats_err)?,
            "online": row.try_get::<i64, _>("online").map_err(stats_err)?,
        }));
    }
    Ok(out)
}

// ── Tenant endpoints ────────────────────────────────────────────────────

/// GET /api/tenant/{tid}/stats/overview — ANY member. Powers the org
/// dashboard Insights panel: current counts + two small sparklines.
pub async fn tenant_overview(
    State(state): State<Core>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    require_tenant_stats(&state, tid, auth.user_id, false).await?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }

    let (machines_total, machines_online): (u64, u64) = match sqlx::query(
        "SELECT \
             COUNT(*)::BIGINT AS total, \
             COUNT(*) FILTER (WHERE last_presence = 'online')::BIGINT AS online \
         FROM agents \
         WHERE tenant_id = $1 AND deleted_at IS NULL",
    )
    .bind(tid)
    .fetch_one(state.db.pool())
    .await
    {
        Ok(row) => (
            u64::try_from(row.try_get::<i64, _>("total").unwrap_or(0)).unwrap_or(0),
            u64::try_from(row.try_get::<i64, _>("online").unwrap_or(0)).unwrap_or(0),
        ),
        Err(_) => (0, 0),
    };
    // Chat/conference rooms were retired in 0.5.0.
    let calls_active = 0u64;

    // Minutes today + 7d daily sparkline from call_sessions (live calls
    // count up to now).
    let day_floor = floor_dt(7 * 86_400);
    let today_floor = {
        let now = now_ms_truncated().timestamp_millis() / 1000;
        from_millis((now - now.rem_euclid(86_400)) * 1000)
    };
    let spark_rows = sqlx::query(
        "SELECT \
             EXTRACT(EPOCH FROM (date_trunc('day', started_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'))::BIGINT AS t, \
             COALESCE(SUM(EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at)) / 60.0), 0.0)::DOUBLE PRECISION AS minutes, \
             COUNT(*)::BIGINT AS calls \
         FROM call_sessions \
         WHERE tenant_id = $1 AND started_at >= $2 \
         GROUP BY 1 \
         ORDER BY 1 ASC",
    )
    .bind(tid)
    .bind(day_floor)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut minutes_rows = Vec::with_capacity(spark_rows.len());
    for row in spark_rows {
        minutes_rows.push(serde_json::json!({
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "minutes": row.try_get::<f64, _>("minutes").map_err(stats_err)?,
            "calls": row.try_get::<i64, _>("calls").map_err(stats_err)?,
        }));
    }

    let minutes_today: f64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at)) / 60.0), 0.0)::DOUBLE PRECISION \
         FROM call_sessions \
         WHERE tenant_id = $1 AND started_at >= $2",
    )
    .bind(tid)
    .bind(today_floor)
    .fetch_one(state.db.pool())
    .await
    .map_err(stats_err)?;

    // 24 h machines-online sparkline from the hourly rollup.
    let spark_machines = machine_series(&state, tid, floor_dt(86_400), Tier::Hour).await?;
    // FR-93 P2b — the org's Linux desktops and the arm serving each.
    let desktops = desktop_breakdown(&state, Some(tid)).await?;

    Ok(Json(serde_json::json!({
        "enabled": true,
        "machines": { "online": machines_online, "total": machines_total },
        "calls": { "active": calls_active, "minutes_today": minutes_today },
        "spark_machines": spark_machines,
        "spark_minutes": minutes_rows,
        "desktops": desktops,
    })))
}

/// GET /api/tenant/{tid}/stats/machines?range= — MANAGE_AGENTS.
pub async fn tenant_machines(
    State(state): State<Core>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<RangeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    require_tenant_stats(&state, tid, auth.user_id, true).await?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    machines_payload(&state, tid, q.range.as_deref()).await
}

async fn machines_payload(
    state: &Core,
    tid: ObjectId,
    range: Option<&str>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (window, tier) = range_spec(range)?;
    let floor = floor_dt(window);
    let series = machine_series(state, tid, floor, tier).await?;
    // Per-agent totals over the window (names resolve client-side from
    // the agents store the UI already holds).
    let table = tier_coll("stats_machine", tier);
    let per_agent_sql = match tier {
        Tier::Raw => {
            "SELECT \
                 agent_id, \
                 SUM(CASE WHEN online THEN 1 ELSE 0 END)::BIGINT AS online_minutes, \
                 AVG((sys->>'cpu_pct')::DOUBLE PRECISION) AS cpu_pct, \
                 AVG((sys->>'peer_rtt_ms')::DOUBLE PRECISION) AS peer_rtt_ms \
             FROM stats_machine \
             WHERE tenant_id = $1 AND ts >= $2 \
             GROUP BY agent_id \
             ORDER BY online_minutes DESC \
             LIMIT 100"
                .to_string()
        }
        Tier::Hour | Tier::Day => format!(
            "SELECT \
                 agent_id, \
                 SUM(online_minutes)::BIGINT AS online_minutes, \
                 AVG((metrics->>'cpu_pct')::DOUBLE PRECISION) AS cpu_pct, \
                 AVG((metrics->>'peer_rtt_ms')::DOUBLE PRECISION) AS peer_rtt_ms \
             FROM {table} \
             WHERE tenant_id = $1 AND ts >= $2 \
             GROUP BY agent_id \
             ORDER BY online_minutes DESC \
             LIMIT 100"
        ),
    };
    let agent_rows = sqlx::query(&per_agent_sql)
        .bind(tid)
        .bind(floor)
        .fetch_all(state.db.pool())
        .await
        .map_err(stats_err)?;
    let mut per_agent = Vec::with_capacity(agent_rows.len());
    for row in agent_rows {
        per_agent.push(serde_json::json!({
            "agent_id": row.try_get::<String, _>("agent_id").map_err(stats_err)?,
            "online_minutes": row.try_get::<i64, _>("online_minutes").map_err(stats_err)?,
            "cpu_pct": row.try_get::<Option<f64>, _>("cpu_pct").map_err(stats_err)?,
            "peer_rtt_ms": row.try_get::<Option<f64>, _>("peer_rtt_ms").map_err(stats_err)?,
        }));
    }

    let uptime = uptime_intervals(state, tid, floor).await?;
    let volume = machine_volume(state, Some(tid), floor, tier).await?;
    Ok(Json(serde_json::json!({
        "enabled": true,
        "range": range.unwrap_or("24h"),
        "series": series,
        "agents": per_agent,
        "uptime": uptime,
        // Wave 3 — mesh + tunnel bytes moved. Empty until the fleet ships
        // the reporting agent; an empty series reads as "no data", which is
        // the truth, where a zero line would read as "no traffic".
        "volume": volume,
    })))
}

/// Cap on agents/intervals returned by the uptime view — a fleet-wide
/// year query must not turn into an unbounded payload.
const UPTIME_MAX_AGENTS: usize = 100;
const UPTIME_MAX_INTERVALS: usize = 500;

/// Per-agent presence intervals over the window, reconstructed from the
/// `stats_events` transition ledger.
///
/// The ledger records CHANGES, so three pieces are needed to render a
/// continuous strip: the state the agent was already in when the window
/// opened (its last transition BEFORE the floor), the transitions inside
/// the window, and the live tail (`agents.last_presence`) closing the
/// final interval at "now". An agent with no prior transition starts as
/// `unknown` — honest about "we weren't recording yet" rather than
/// back-filling a state we never observed.
async fn uptime_intervals(
    state: &Core,
    tid: ObjectId,
    floor: DateTime<Utc>,
) -> Result<Vec<serde_json::Value>, ApiError> {
    // Live tail + display names, and the agent set we report on.
    let agents = sqlx::query(
        "SELECT id, name, display_name, last_presence \
         FROM agents \
         WHERE tenant_id = $1 AND deleted_at IS NULL \
         LIMIT $2",
    )
    .bind(tid)
    .bind(UPTIME_MAX_AGENTS as i64)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    if agents.is_empty() {
        return Ok(Vec::new());
    }

    // State at window open: the newest transition strictly before floor.
    let mut prior: HashMap<String, String> = HashMap::new();
    let prior_rows = sqlx::query(
        "SELECT DISTINCT ON (agent_id) agent_id, presence \
         FROM stats_events \
         WHERE tenant_id = $1 AND ts < $2 \
         ORDER BY agent_id, ts DESC",
    )
    .bind(tid)
    .bind(floor)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    for row in prior_rows {
        let a: String = row.try_get("agent_id").map_err(stats_err)?;
        let p: String = row.try_get("presence").map_err(stats_err)?;
        prior.insert(a, p);
    }

    // Transitions inside the window, oldest first per agent.
    let mut events: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    let event_rows = sqlx::query(
        "SELECT agent_id, EXTRACT(EPOCH FROM ts)::BIGINT AS t, presence \
         FROM stats_events \
         WHERE tenant_id = $1 AND ts >= $2 \
         ORDER BY ts ASC",
    )
    .bind(tid)
    .bind(floor)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    for row in event_rows {
        let a: String = row.try_get("agent_id").map_err(stats_err)?;
        let t: i64 = row.try_get("t").map_err(stats_err)?;
        let p: String = row.try_get("presence").map_err(stats_err)?;
        events.entry(a).or_default().push((t, p));
    }

    // When the ledger itself starts. Before this instant we recorded
    // nothing, so no agent's state can be claimed for that stretch — it
    // renders `unknown` rather than back-filling today's state across
    // history that predates the feature. AFTER it, silence is real
    // information: `note_transition` records every change, so an agent
    // with no events simply never changed state.
    let ledger_start: Option<i64> = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM MIN(ts))::BIGINT \
         FROM stats_events \
         WHERE tenant_id = $1",
    )
    .bind(tid)
    .fetch_one(state.db.pool())
    .await
    .map_err(stats_err)?;

    let from = floor.timestamp_millis() / 1000;
    let now = now_ms_truncated().timestamp_millis() / 1000;
    let mut out = Vec::with_capacity(agents.len());
    for a in agents {
        let id: String = a.try_get("id").map_err(stats_err)?;
        let name: String = a.try_get("name").map_err(stats_err)?;
        let display_name: Option<String> = a.try_get("display_name").map_err(stats_err)?;
        let last_presence: Option<String> = a.try_get("last_presence").map_err(stats_err)?;

        let has_prior = prior.contains_key(&id);
        let mut cursor = from;
        let mut state_now = prior
            .get(&id)
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());
        let mut intervals: Vec<serde_json::Value> = Vec::new();
        // No transition before the window ⇒ the state at window-open is
        // only knowable from when the ledger began recording.
        if !has_prior
            && let Some(start) = ledger_start
            && start > from
        {
            let start = start.min(now);
            intervals.push(serde_json::json!({
                "from": from, "to": start, "presence": "unknown",
            }));
            cursor = start;
        }
        for (t, presence) in events.get(&id).map(Vec::as_slice).unwrap_or(&[]) {
            let t = (*t).clamp(from, now);
            if t > cursor {
                intervals.push(serde_json::json!({
                    "from": cursor, "to": t, "presence": state_now,
                }));
                cursor = t;
            }
            state_now = presence.clone();
            if intervals.len() >= UPTIME_MAX_INTERVALS {
                break;
            }
        }
        // Live tail: the ledger's last word is authoritative for history,
        // but the CURRENT state comes from the agents row (the sweeper
        // heals stale/offline there even when no event was queued).
        let tail = last_presence.unwrap_or_else(|| state_now.clone());
        if now > cursor {
            intervals.push(serde_json::json!({
                "from": cursor, "to": now, "presence": tail,
            }));
        }
        out.push(serde_json::json!({
            "agent_id": id,
            "name": name,
            // FR-116 D4 — additive: the admin's friendly name, null when the
            // device has none. `name` stays the machine's name for every
            // reader that already parses it; the web shows this first (the
            // `HeartbeatBefore::label` rule), as the device list does.
            "display_name": display_name.filter(|s| !s.is_empty()),
            "intervals": intervals,
        }));
    }
    Ok(out)
}

/// Carrier ranking for the pessimistic edge merge: when the two ends
/// disagree about how they reach each other, the WORSE opinion wins.
/// One end believing it has a direct carrier while the other is still
/// relaying means the pair is, in practice, relaying.
fn carrier_rank(c: &str) -> u8 {
    match c {
        "direct" => 0,
        "relay" => 1,
        "derp" => 2,
        "tunnel" => 3,
        "blocked" => 4,
        _ => 5, // offline / unknown
    }
}

/// GET /api/tenant/{tid}/stats/mesh — the org's overlay topology as a
/// graph: the control plane at the centre, one node per device, and
/// edges for both the control-plane WS and the peer-to-peer carriers.
///
/// Member-visible (read-only, no addresses or secrets — carrier kind and
/// latency only), because the dashboard panel it feeds is.
pub async fn tenant_mesh(
    State(state): State<Core>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    require_tenant_stats(&state, tid, auth.user_id, false).await?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    // FR-84 D5a — the same graph a device gets of ITS visible set through
    // `/api/agent/self/mesh`; unfiltered here, and byte-identical to what
    // this route answered before the split (`web_mesh_payload_is_unchanged`).
    Ok(Json(to_payload(build_mesh(&state, tid).await?, None, None)))
}

/// The org's mesh, built and merged but not yet shaped for a consumer: the
/// three lists [`tenant_mesh`] has always answered with.
#[derive(Debug, Default)]
pub(crate) struct BuiltMesh {
    /// One per live overlay node: `id`, `agent_id_hex`, `name`, `overlay_ip`,
    /// `relay_home`, `status`, `last_seen_at`.
    pub nodes: Vec<serde_json::Value>,
    /// One per live agent: `id`, `name`, `display_name`, `last_presence`,
    /// `agent_version`, `relay_home`, `os`.
    pub agents: Vec<serde_json::Value>,
    /// Undirected peer edges, `from`/`to` in NODE id space, the two ends'
    /// snapshots merged pessimistically.
    pub edges: Vec<serde_json::Value>,
}

/// The mesh payload for a consumer.
///
/// `filter = None` is the web dashboard's unshaped org view — exactly the
/// pre-FR-84 payload. `filter = Some(visible)` (the device's own view, keyed
/// by overlay node id) keeps only the visible nodes, the agents that back
/// them and the edges whose BOTH ends are visible — an edge to a withheld
/// node would name it — and adds a server-computed `label` per node
/// (display_name > agent name > node name > overlay ip > id tail, the web
/// dashboard's rule) because the companion has no agent list to join
/// against. `self_node_id` is added when given.
pub(crate) fn to_payload(
    built: BuiltMesh,
    filter: Option<&std::collections::HashSet<String>>,
    self_node_id: Option<&str>,
) -> serde_json::Value {
    let BuiltMesh {
        mut nodes,
        mut agents,
        mut edges,
    } = built;
    if let Some(visible) = filter {
        let id_of = |v: &serde_json::Value, key: &str| -> Option<String> {
            v.get(key).and_then(|s| s.as_str()).map(str::to_string)
        };
        nodes.retain(|n| id_of(n, "id").is_some_and(|id| visible.contains(&id)));
        let backing: std::collections::HashSet<String> = nodes
            .iter()
            .filter_map(|n| id_of(n, "agent_id_hex"))
            .collect();
        agents.retain(|a| id_of(a, "id").is_some_and(|id| backing.contains(&id)));
        edges.retain(|e| {
            id_of(e, "from").is_some_and(|f| visible.contains(&f))
                && id_of(e, "to").is_some_and(|t| visible.contains(&t))
        });
        let agent_by_id: HashMap<String, &serde_json::Value> = agents
            .iter()
            .filter_map(|a| Some((id_of(a, "id")?, a)))
            .collect();
        let non_empty = |v: Option<&serde_json::Value>| -> Option<String> {
            v.and_then(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let labels: Vec<String> = nodes
            .iter()
            .map(|n| {
                let agent = id_of(n, "agent_id_hex").and_then(|a| agent_by_id.get(&a).copied());
                non_empty(agent.and_then(|a| a.get("display_name")))
                    .or_else(|| non_empty(agent.and_then(|a| a.get("name"))))
                    .or_else(|| non_empty(n.get("name")))
                    .or_else(|| non_empty(n.get("overlay_ip")))
                    .or_else(|| {
                        id_of(n, "id").map(|id| id[id.len().saturating_sub(6)..].to_string())
                    })
                    .unwrap_or_default()
            })
            .collect();
        for (n, label) in nodes.iter_mut().zip(labels) {
            n["label"] = serde_json::Value::String(label);
        }
    }
    let mut out = serde_json::json!({
        "enabled": true,
        "center": { "id": "control-plane", "name": "meshharbor.itachi.fans" },
        "nodes": nodes,
        "agents": agents,
        "edges": edges,
    });
    if let Some(id) = self_node_id {
        out["self_node_id"] = serde_json::Value::String(id.to_string());
    }
    out
}

/// Wire shape for mesh node entries — preserves `{"$date": {"$numberLong": "<ms>"}}`
/// on `last_seen_at` ONLY for strict `crates/localapi/src/devices.rs` wire parity.
#[derive(Serialize)]
struct MeshNodeWire {
    id: String,
    agent_id_hex: Option<String>,
    name: String,
    overlay_ip: String,
    relay_home: Option<String>,
    status: String,
    #[serde(with = "meshharbor_id::serde_ext_date")]
    last_seen_at: DateTime<Utc>,
}

/// The org's overlay topology, merged: every live node, every live agent,
/// and one undirected edge per reported pair (the worse carrier, the lower
/// RTT, both ends' own views).
pub(crate) async fn build_mesh(state: &Core, tid: ObjectId) -> Result<BuiltMesh, ApiError> {
    // Nodes: every live device, with the overlay identity the mesh
    // edges are keyed by. Tunnel-client nodes have no agent (`agent_id_hex = null`).
    let node_rows = sqlx::query(
        "SELECT \
             id, \
             CASE WHEN node_ref_kind = 'agent' THEN node_ref_id ELSE NULL END AS agent_id_hex, \
             name, overlay_ip, relay_home, status, last_seen_at \
         FROM overlay_nodes \
         WHERE tenant_id = $1 AND deleted_at IS NULL \
         LIMIT 500",
    )
    .bind(tid)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut nodes = Vec::with_capacity(node_rows.len());
    for row in node_rows {
        let wire = MeshNodeWire {
            id: row.try_get("id").map_err(stats_err)?,
            agent_id_hex: row.try_get("agent_id_hex").map_err(stats_err)?,
            name: row.try_get("name").map_err(stats_err)?,
            overlay_ip: row.try_get("overlay_ip").map_err(stats_err)?,
            relay_home: row.try_get("relay_home").map_err(stats_err)?,
            status: row.try_get("status").map_err(stats_err)?,
            last_seen_at: row.try_get("last_seen_at").map_err(stats_err)?,
        };
        nodes.push(serde_json::to_value(wire).unwrap_or(serde_json::Value::Null));
    }

    // Agents carry presence + version; joined client-side by hex id so
    // the graph can grey out a device that is enrolled but offline.
    let agent_rows = sqlx::query(
        "SELECT id, name, display_name, last_presence, agent_version, relay_home, os \
         FROM agents \
         WHERE tenant_id = $1 AND deleted_at IS NULL \
         LIMIT 500",
    )
    .bind(tid)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut agents = Vec::with_capacity(agent_rows.len());
    for row in agent_rows {
        agents.push(serde_json::json!({
            "id": row.try_get::<String, _>("id").map_err(stats_err)?,
            "name": row.try_get::<String, _>("name").map_err(stats_err)?,
            "display_name": row.try_get::<Option<String>, _>("display_name").map_err(stats_err)?,
            "last_presence": row.try_get::<Option<String>, _>("last_presence").map_err(stats_err)?,
            "agent_version": row.try_get::<String, _>("agent_version").map_err(stats_err)?,
            "relay_home": row.try_get::<Option<String>, _>("relay_home").map_err(stats_err)?,
            "os": row.try_get::<String, _>("os").map_err(stats_err)?,
        }));
    }

    // Edges: merge the two ends' snapshots. Freshness gate (wave 4): six
    // missed heartbeats (180 s) = no vote.
    let fresh_floor = from_millis(now_ms_truncated().timestamp_millis() - 180 * 1000);
    let snap_rows = sqlx::query(
        "SELECT agent_id, links \
         FROM stats_mesh \
         WHERE tenant_id = $1 AND ts >= $2",
    )
    .bind(tid)
    .bind(fresh_floor)
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;

    #[derive(Default)]
    struct Edge {
        carrier: String,
        rtt_ms: Option<i64>,
        stalled: bool,
        reports: u8,
        ends: Vec<serde_json::Value>,
    }
    // Translate the reporting agent_id into overlay node-id space.
    let node_of_agent: HashMap<String, String> = nodes
        .iter()
        .filter_map(|n| {
            Some((
                n.get("agent_id_hex")?.as_str()?.to_string(),
                n.get("id")?.as_str()?.to_string(),
            ))
        })
        .collect();

    let mut edges: HashMap<(String, String), Edge> = HashMap::new();
    for snap in snap_rows {
        let from_agent: String = snap.try_get("agent_id").map_err(stats_err)?;
        let Some(from) = node_of_agent.get(&from_agent).map(String::as_str) else {
            continue;
        };
        let links_val: serde_json::Value = snap.try_get("links").map_err(stats_err)?;
        let Some(links) = links_val.as_array() else {
            continue;
        };
        for l in links {
            let (Some(node), Some(carrier)) = (
                l.get("node").and_then(|v| v.as_str()),
                l.get("carrier").and_then(|v| v.as_str()),
            ) else {
                continue;
            };
            // Undirected: key on the sorted pair so both ends land on
            // the same entry.
            let key = if from <= node {
                (from.to_string(), node.to_string())
            } else {
                (node.to_string(), from.to_string())
            };
            let rtt = l.get("rtt_ms").and_then(|v| v.as_i64());
            let stalled = l.get("stalled").and_then(|v| v.as_bool()).unwrap_or(false);
            let e = edges.entry(key).or_default();
            e.reports += 1;
            e.stalled |= stalled;
            e.ends.push(serde_json::json!({
                "node": from,
                "carrier": carrier,
                "relay": l.get("relay").and_then(|v| v.as_str()),
                "rtt_ms": rtt,
                "stalled": stalled,
            }));
            if e.carrier.is_empty() || carrier_rank(carrier) > carrier_rank(&e.carrier) {
                e.carrier = carrier.to_string();
            }
            e.rtt_ms = match (e.rtt_ms, rtt) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    let peer_edges: Vec<serde_json::Value> = edges
        .into_iter()
        .map(|((a, b), e)| {
            serde_json::json!({
                "kind": "peer",
                "from": a,
                "to": b,
                "carrier": e.carrier,
                "rtt_ms": e.rtt_ms,
                "stalled": e.stalled,
                // 1 = only one end reported this pair (the other is
                // offline, or pre-mesh). Worth surfacing: a one-sided
                // edge is a weaker claim than a corroborated one.
                "reports": e.reports,
                "ends": e.ends,
            })
        })
        .collect();

    Ok(BuiltMesh {
        nodes,
        agents,
        edges: peer_edges,
    })
}

/// GET /api/tenant/{tid}/stats/calls?range= — MANAGE_AGENTS.
pub async fn tenant_calls(
    State(state): State<Core>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<RangeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    require_tenant_stats(&state, tid, auth.user_id, true).await?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    calls_payload(&state, Some(tid), q.range.as_deref()).await
}

async fn calls_payload(
    state: &Core,
    tid: Option<ObjectId>,
    range: Option<&str>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (window, tier) = range_spec(range)?;
    let floor = floor_dt(window);
    let series = call_series(state, tid, floor, tier).await?;
    // Totals from the call ledger (exact regardless of tier).
    let totals_row = sqlx::query(
        "SELECT \
             COUNT(*)::BIGINT AS calls, \
             COALESCE(SUM(EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at)) / 60.0), 0.0)::DOUBLE PRECISION AS minutes, \
             COALESCE(SUM(participant_seconds::DOUBLE PRECISION / 60.0), 0.0)::DOUBLE PRECISION AS participant_minutes, \
             MAX(peak_participants)::BIGINT AS peak_participants \
         FROM call_sessions \
         WHERE started_at >= $1 AND ($2::TEXT IS NULL OR tenant_id = $2)",
    )
    .bind(floor)
    .bind(tid)
    .fetch_one(state.db.pool())
    .await
    .map_err(stats_err)?;
    let calls_count: i64 = totals_row.try_get("calls").map_err(stats_err)?;
    let totals = if calls_count > 0 {
        serde_json::json!({
            "calls": calls_count,
            "minutes": totals_row.try_get::<f64, _>("minutes").map_err(stats_err)?,
            "participant_minutes": totals_row.try_get::<f64, _>("participant_minutes").map_err(stats_err)?,
            "peak_participants": totals_row.try_get::<Option<i64>, _>("peak_participants").map_err(stats_err)?,
        })
    } else {
        serde_json::json!({
            "calls": 0, "minutes": 0.0, "participant_minutes": 0.0,
        })
    };
    Ok(Json(serde_json::json!({
        "enabled": true,
        "range": range.unwrap_or("24h"),
        "series": series,
        "totals": totals,
    })))
}

/// GET /api/tenant/{tid}/stats/tunnels?range= — MANAGE_AGENTS. Aggregates
/// the existing tunnel_audit ledger (bytes + RelayMode per closed flow;
/// 90 d retention bounds `1y` to what exists).
pub async fn tenant_tunnels(
    State(state): State<Core>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<RangeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_tid(&tenant_id)?;
    require_tenant_stats(&state, tid, auth.user_id, true).await?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let (window, tier) = range_spec(q.range.as_deref())?;
    let floor = floor_dt(window);
    let bucket_expr = match tier {
        Tier::Raw => "(FLOOR(EXTRACT(EPOCH FROM at) / 300.0)::BIGINT * 300)",
        Tier::Hour => {
            "EXTRACT(EPOCH FROM (date_trunc('hour', at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'))::BIGINT"
        }
        Tier::Day => {
            "EXTRACT(EPOCH FROM (date_trunc('day', at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'))::BIGINT"
        }
    };
    let sql = format!(
        "SELECT \
             {bucket_expr} AS t, \
             COALESCE(SUM(COALESCE((payload->>'bytes_in')::BIGINT, 0)), 0)::BIGINT AS bytes_in, \
             COALESCE(SUM(COALESCE((payload->>'bytes_out')::BIGINT, 0)), 0)::BIGINT AS bytes_out, \
             COUNT(*)::BIGINT AS events, \
             COUNT(*) FILTER (WHERE payload->>'relay' = 'direct')::BIGINT AS direct, \
             COUNT(*) FILTER (WHERE payload->>'relay' IN ('turn_udp', 'turn_tcp'))::BIGINT AS relayed \
         FROM tunnel_audit \
         WHERE tenant_id = $1 AND at >= $2 \
         GROUP BY 1 \
         ORDER BY 1 ASC"
    );
    let rows = sqlx::query(&sql)
        .bind(tid)
        .bind(floor)
        .fetch_all(state.db.pool())
        .await
        .map_err(stats_err)?;
    let mut series = Vec::with_capacity(rows.len());
    for row in rows {
        series.push(serde_json::json!({
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "bytes_in": row.try_get::<i64, _>("bytes_in").map_err(stats_err)?,
            "bytes_out": row.try_get::<i64, _>("bytes_out").map_err(stats_err)?,
            "events": row.try_get::<i64, _>("events").map_err(stats_err)?,
            "direct": row.try_get::<i64, _>("direct").map_err(stats_err)?,
            "relayed": row.try_get::<i64, _>("relayed").map_err(stats_err)?,
        }));
    }
    Ok(Json(serde_json::json!({
        "enabled": true,
        "range": q.range.as_deref().unwrap_or("24h"),
        "series": series,
    })))
}

// ── Page-view beacon ────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct PageViewBody {
    /// Client route paths, batched. NORMALISED server-side — ids never
    /// reach an analytics row (see `user_analytics::normalize_path`).
    pub paths: Vec<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

/// POST /api/stats/pageview — the SPA's route-change beacon.
///
/// Authenticated (so a view is attributable to a user without any
/// cookie of our own) and deliberately dumb: it records the normalised
/// route and the timestamp, nothing else. Batches are capped so a
/// misbehaving client can't turn this into a write amplifier.
pub async fn page_view(
    State(state): State<Core>,
    auth: AuthUser,
    Json(body): Json<PageViewBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !state.settings.stats.enabled {
        return Ok(Json(serde_json::json!({ "enabled": false })));
    }
    const MAX_BATCH: usize = 50;
    let tenant = body.tenant_id.as_deref().and_then(|t| parse_tid(t).ok());
    let now = now_ms_truncated();
    let paths: Vec<String> = body
        .paths
        .iter()
        .take(MAX_BATCH)
        .map(|p| crate::user_analytics::normalize_path(p))
        .collect();
    if paths.is_empty() {
        return Ok(Json(serde_json::json!({ "recorded": 0 })));
    }
    let n = paths.len();
    let ids: Vec<ObjectId> = (0..n).map(|_| ObjectId::new()).collect();
    let tenant_ids: Vec<Option<ObjectId>> = vec![tenant; n];
    let user_ids: Vec<ObjectId> = vec![auth.user_id; n];
    let timestamps: Vec<DateTime<Utc>> = vec![now; n];

    let sql = format!(
        "INSERT INTO {} (id, tenant_id, user_id, path, ts) \
         SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::timestamptz[])",
        crate::user_analytics::PAGE_VIEWS
    );
    if let Err(e) = sqlx::query(&sql)
        .bind(&ids)
        .bind(&tenant_ids)
        .bind(&user_ids)
        .bind(&paths)
        .bind(&timestamps)
        .execute(state.db.pool())
        .await
    {
        // Analytics must never fail a user's navigation.
        tracing::debug!(%e, "page view persist failed");
        return Ok(Json(serde_json::json!({ "recorded": 0 })));
    }
    Ok(Json(serde_json::json!({ "recorded": n })))
}

/// GET /api/admin/stats/users?range= — platform user analytics: WS
/// sessions over time, durations, browsers, platforms, countries, pages,
/// and the per-org split.
pub async fn admin_users(
    State(state): State<Core>,
    auth: AuthUser,
    Query(q): Query<RangeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let (window, tier) = range_spec(q.range.as_deref())?;
    let floor = floor_dt(window);
    let trunc_unit = match tier {
        Tier::Raw | Tier::Hour => "hour",
        Tier::Day => "day",
    };
    let ws = crate::user_analytics::WS_SESSIONS;

    // Sessions + distinct users per bucket. A still-open session counts
    // toward "now" via NOW() so a live connection isn't invisible.
    let series_sql = format!(
        "SELECT \
             EXTRACT(EPOCH FROM (date_trunc('{trunc_unit}', started_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'))::BIGINT AS t, \
             COUNT(*)::BIGINT AS sessions, \
             COUNT(DISTINCT user_id)::BIGINT AS users, \
             AVG(EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at)))::DOUBLE PRECISION AS avg_duration_s \
         FROM {ws} \
         WHERE started_at >= $1 \
         GROUP BY 1 \
         ORDER BY 1 ASC"
    );
    let series_rows = sqlx::query(&series_sql)
        .bind(floor)
        .fetch_all(state.db.pool())
        .await
        .map_err(stats_err)?;
    let mut series = Vec::with_capacity(series_rows.len());
    for row in series_rows {
        series.push(serde_json::json!({
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "sessions": row.try_get::<i64, _>("sessions").map_err(stats_err)?,
            "users": row.try_get::<i64, _>("users").map_err(stats_err)?,
            "avg_duration_s": row.try_get::<Option<f64>, _>("avg_duration_s").map_err(stats_err)?,
        }));
    }

    // One breakdown shape, three fields.
    async fn query_breakdown(
        state: &Core,
        ws: &str,
        field: &str,
        floor: DateTime<Utc>,
    ) -> Result<Vec<serde_json::Value>, ApiError> {
        let sql = format!(
            "SELECT COALESCE({field}, 'unknown') AS key, COUNT(*)::BIGINT AS sessions \
             FROM {ws} \
             WHERE started_at >= $1 \
             GROUP BY 1 \
             ORDER BY sessions DESC \
             LIMIT 25"
        );
        let rows = sqlx::query(&sql)
            .bind(floor)
            .fetch_all(state.db.pool())
            .await
            .map_err(stats_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(serde_json::json!({
                "key": row.try_get::<String, _>("key").map_err(stats_err)?,
                "sessions": row.try_get::<i64, _>("sessions").map_err(stats_err)?,
            }));
        }
        Ok(out)
    }
    let browsers = query_breakdown(&state, ws, "browser", floor).await?;
    let platforms = query_breakdown(&state, ws, "platform", floor).await?;
    let countries = query_breakdown(&state, ws, "country", floor).await?;

    // Per-org: sessions, distinct users, total connected time.
    let orgs_sql = format!(
        "SELECT \
             tenant_id, \
             COUNT(*)::BIGINT AS sessions, \
             COUNT(DISTINCT user_id)::BIGINT AS users, \
             COALESCE(SUM(EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at)) / 60.0), 0.0)::DOUBLE PRECISION AS connected_minutes \
         FROM {ws} \
         WHERE started_at >= $1 AND tenant_id IS NOT NULL \
         GROUP BY tenant_id \
         ORDER BY connected_minutes DESC \
         LIMIT 100"
    );
    let org_rows = sqlx::query(&orgs_sql)
        .bind(floor)
        .fetch_all(state.db.pool())
        .await
        .map_err(stats_err)?;
    let mut orgs = Vec::with_capacity(org_rows.len());
    for row in org_rows {
        orgs.push(serde_json::json!({
            "tenant_id": row.try_get::<String, _>("tenant_id").map_err(stats_err)?,
            "sessions": row.try_get::<i64, _>("sessions").map_err(stats_err)?,
            "users": row.try_get::<i64, _>("users").map_err(stats_err)?,
            "connected_minutes": row.try_get::<f64, _>("connected_minutes").map_err(stats_err)?,
        }));
    }

    let pages_sql = format!(
        "SELECT path, COUNT(*)::BIGINT AS views, COUNT(DISTINCT user_id)::BIGINT AS users \
         FROM {} \
         WHERE ts >= $1 \
         GROUP BY path \
         ORDER BY views DESC \
         LIMIT 25",
        crate::user_analytics::PAGE_VIEWS
    );
    let page_rows = sqlx::query(&pages_sql)
        .bind(floor)
        .fetch_all(state.db.pool())
        .await
        .map_err(stats_err)?;
    let mut pages = Vec::with_capacity(page_rows.len());
    for row in page_rows {
        pages.push(serde_json::json!({
            "path": row.try_get::<String, _>("path").map_err(stats_err)?,
            "views": row.try_get::<i64, _>("views").map_err(stats_err)?,
            "users": row.try_get::<i64, _>("users").map_err(stats_err)?,
        }));
    }

    // Duration histogram — boundaries [0, 60, 300, 900, 3600, 14400, 86400], default "86400+".
    let dur_sql = format!(
        "WITH d AS ( \
             SELECT EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at))::DOUBLE PRECISION AS secs \
             FROM {ws} \
             WHERE started_at >= $1 \
         ), b AS ( \
             SELECT \
                 CASE \
                     WHEN secs >= 0 AND secs < 60 THEN '0' \
                     WHEN secs >= 60 AND secs < 300 THEN '60' \
                     WHEN secs >= 300 AND secs < 900 THEN '300' \
                     WHEN secs >= 900 AND secs < 3600 THEN '900' \
                     WHEN secs >= 3600 AND secs < 14400 THEN '3600' \
                     WHEN secs >= 14400 AND secs < 86400 THEN '14400' \
                     ELSE '86400+' \
                 END AS bucket, \
                 CASE \
                     WHEN secs >= 0 AND secs < 60 THEN 1 \
                     WHEN secs >= 60 AND secs < 300 THEN 2 \
                     WHEN secs >= 300 AND secs < 900 THEN 3 \
                     WHEN secs >= 900 AND secs < 3600 THEN 4 \
                     WHEN secs >= 3600 AND secs < 14400 THEN 5 \
                     WHEN secs >= 14400 AND secs < 86400 THEN 6 \
                     ELSE 7 \
                 END AS ord \
             FROM d \
         ) \
         SELECT bucket, COUNT(*)::BIGINT AS sessions \
         FROM b \
         GROUP BY bucket, ord \
         ORDER BY ord ASC"
    );
    let dur_rows = sqlx::query(&dur_sql)
        .bind(floor)
        .fetch_all(state.db.pool())
        .await
        .map_err(stats_err)?;
    let mut durations = Vec::with_capacity(dur_rows.len());
    for row in dur_rows {
        durations.push(serde_json::json!({
            "bucket": row.try_get::<String, _>("bucket").map_err(stats_err)?,
            "sessions": row.try_get::<i64, _>("sessions").map_err(stats_err)?,
        }));
    }

    Ok(Json(serde_json::json!({
        "enabled": true,
        "range": q.range.as_deref().unwrap_or("24h"),
        "geoip": state.geoip.enabled(),
        // #1896 — WHOSE country data this is (the database's own type), so
        // the dashboard shows the credit its licence asks for, and no other.
        "geoip_database": state.geoip.database(),
        "series": series,
        "browsers": browsers,
        "platforms": platforms,
        "countries": countries,
        "orgs": orgs,
        "pages": pages,
        "durations": durations,
    })))
}

// ── Admin endpoints ─────────────────────────────────────────────────────

/// GET /api/admin/stats/relay/current — realtime cluster view: newest
/// persisted bucket per region (cluster-wide truth — the in-memory map is
/// per-pod), busy from this pod's load map, and the fleet-eye latency
/// (avg of agents' probe RTTs per region).
pub async fn admin_relay_current(
    State(state): State<Core>,
    auth: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }

    // Newest sample per region (any region seen in the last 10 min).
    let latest_rows = sqlx::query(
        "SELECT DISTINCT ON (region) \
             region, \
             EXTRACT(EPOCH FROM ts)::BIGINT AS t, \
             healthy, poll_rtt_ms, cpus, load1, load5, mem_total_kb, mem_available_kb, \
             rx_mbps, tx_mbps, allocations, coturn_sessions, derp_registrations, uptime_s \
         FROM stats_relay \
         WHERE ts >= $1 \
         ORDER BY region, ts DESC",
    )
    .bind(floor_dt(600))
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut latest = Vec::with_capacity(latest_rows.len());
    for row in latest_rows {
        latest.push(serde_json::json!({
            "region": row.try_get::<String, _>("region").map_err(stats_err)?,
            "t": row.try_get::<i64, _>("t").map_err(stats_err)?,
            "healthy": row.try_get::<bool, _>("healthy").map_err(stats_err)?,
            "poll_rtt_ms": row.try_get::<Option<i64>, _>("poll_rtt_ms").map_err(stats_err)?,
            "cpus": row.try_get::<Option<f64>, _>("cpus").map_err(stats_err)?,
            "load1": row.try_get::<Option<f64>, _>("load1").map_err(stats_err)?,
            "load5": row.try_get::<Option<f64>, _>("load5").map_err(stats_err)?,
            "mem_total_kb": row.try_get::<Option<f64>, _>("mem_total_kb").map_err(stats_err)?,
            "mem_available_kb": row.try_get::<Option<f64>, _>("mem_available_kb").map_err(stats_err)?,
            "rx_mbps": row.try_get::<Option<f64>, _>("rx_mbps").map_err(stats_err)?,
            "tx_mbps": row.try_get::<Option<f64>, _>("tx_mbps").map_err(stats_err)?,
            "allocations": row.try_get::<Option<f64>, _>("allocations").map_err(stats_err)?,
            "coturn_sessions": row.try_get::<Option<f64>, _>("coturn_sessions").map_err(stats_err)?,
            "derp_registrations": row.try_get::<Option<f64>, _>("derp_registrations").map_err(stats_err)?,
            "uptime_s": row.try_get::<Option<f64>, _>("uptime_s").map_err(stats_err)?,
        }));
    }

    // Fleet-eye RTT per region from persisted agent probe tables.
    let rtt_rows = sqlx::query(
        "SELECT \
             elem->>'region' AS region, \
             AVG((elem->>'rtt_ms')::DOUBLE PRECISION) AS rtt_avg_ms, \
             COUNT(*)::BIGINT AS agents \
         FROM agents, \
              LATERAL jsonb_array_elements(relay_rtt) AS elem \
         WHERE deleted_at IS NULL \
           AND jsonb_typeof(relay_rtt) = 'array' \
           AND elem->>'rtt_ms' IS NOT NULL \
         GROUP BY elem->>'region'",
    )
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut agent_rtt = Vec::with_capacity(rtt_rows.len());
    for row in rtt_rows {
        agent_rtt.push(serde_json::json!({
            "region": row.try_get::<Option<String>, _>("region").map_err(stats_err)?,
            "rtt_avg_ms": row.try_get::<Option<f64>, _>("rtt_avg_ms").map_err(stats_err)?,
            "agents": row.try_get::<i64, _>("agents").map_err(stats_err)?,
        }));
    }

    // Region roster from config, with busy from the live map.
    let regions: Vec<serde_json::Value> = state
        .turn_map
        .specs
        .iter()
        .map(|s| {
            let busy = meshharbor_remote_control::turn_creds::region_busy(&state.relay_load, &s.id);
            serde_json::json!({
                "id": s.id,
                "enabled": s.enabled,
                // Monitored = the poller has somewhere to fetch: a
                // regional DERP host, or the explicit `stats_urls`
                // override (multi-worker regions like the central fleet).
                "monitored": s.derp_url.is_some() || !s.stats_urls.is_empty(),
                "workers": (s.stats_urls.len().max(1)) as i64,
                "busy": busy,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "enabled": true,
        "regions_enabled": state.turn_map.enabled,
        "regions": regions,
        "latest": latest,
        "agent_rtt": agent_rtt,
    })))
}

/// GET /api/admin/stats/relay/history?region&range
pub async fn admin_relay_history(
    State(state): State<Core>,
    auth: AuthUser,
    Query(q): Query<RangeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let region = q
        .region
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("region is required".into()))?;
    let (window, tier) = range_spec(q.range.as_deref())?;
    let series = relay_series(&state, region, floor_dt(window), tier).await?;
    Ok(Json(serde_json::json!({
        "enabled": true,
        "region": region,
        "range": q.range.as_deref().unwrap_or("24h"),
        "series": series,
    })))
}

/// GET /api/admin/stats/orgs — per-tenant machine + call rollup.
pub async fn admin_orgs(
    State(state): State<Core>,
    auth: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }

    let tenant_rows = sqlx::query(
        "SELECT id, name, slug, created_at \
         FROM tenants \
         WHERE deleted_at IS NULL \
         LIMIT 500",
    )
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut tenants = Vec::with_capacity(tenant_rows.len());
    for row in tenant_rows {
        let created_at: DateTime<Utc> = row.try_get("created_at").map_err(stats_err)?;
        tenants.push(serde_json::json!({
            "id": row.try_get::<String, _>("id").map_err(stats_err)?,
            "name": row.try_get::<String, _>("name").map_err(stats_err)?,
            "slug": row.try_get::<String, _>("slug").map_err(stats_err)?,
            "created": created_at.to_rfc3339_utc(),
        }));
    }

    // Members per org — the third activity signal.
    let member_rows = sqlx::query(
        "SELECT tenant_id, COUNT(*)::BIGINT AS members \
         FROM tenant_members \
         GROUP BY tenant_id",
    )
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut members = Vec::with_capacity(member_rows.len());
    for row in member_rows {
        members.push(serde_json::json!({
            "tenant_id": row.try_get::<String, _>("tenant_id").map_err(stats_err)?,
            "members": row.try_get::<i64, _>("members").map_err(stats_err)?,
        }));
    }

    let machine_rows = sqlx::query(
        "SELECT \
             tenant_id, \
             COUNT(*)::BIGINT AS total, \
             COUNT(*) FILTER (WHERE last_presence = 'online')::BIGINT AS online \
         FROM agents \
         WHERE deleted_at IS NULL \
         GROUP BY tenant_id",
    )
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut machines = Vec::with_capacity(machine_rows.len());
    for row in machine_rows {
        machines.push(serde_json::json!({
            "tenant_id": row.try_get::<String, _>("tenant_id").map_err(stats_err)?,
            "total": row.try_get::<i64, _>("total").map_err(stats_err)?,
            "online": row.try_get::<i64, _>("online").map_err(stats_err)?,
        }));
    }

    let call_rows = sqlx::query(
        "SELECT \
             tenant_id, \
             COUNT(*)::BIGINT AS calls_30d, \
             COALESCE(SUM(EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at)) / 60.0), 0.0)::DOUBLE PRECISION AS minutes_30d \
         FROM call_sessions \
         WHERE started_at >= $1 \
         GROUP BY tenant_id",
    )
    .bind(floor_dt(30 * 86_400))
    .fetch_all(state.db.pool())
    .await
    .map_err(stats_err)?;
    let mut calls = Vec::with_capacity(call_rows.len());
    for row in call_rows {
        calls.push(serde_json::json!({
            "tenant_id": row.try_get::<String, _>("tenant_id").map_err(stats_err)?,
            "calls_30d": row.try_get::<i64, _>("calls_30d").map_err(stats_err)?,
            "minutes_30d": row.try_get::<f64, _>("minutes_30d").map_err(stats_err)?,
        }));
    }

    // FR-93 P2b — the whole fleet's Linux desktops.
    let desktops = desktop_breakdown(&state, None).await?;
    Ok(Json(serde_json::json!({
        "enabled": true,
        "tenants": tenants,
        "machines": machines,
        "members": members,
        "calls": calls,
        "desktops": desktops,
    })))
}

/// GET /api/admin/stats/machines?tenant_id&range — cross-org machine
/// series for a chosen tenant.
pub async fn admin_machines(
    State(state): State<Core>,
    auth: AuthUser,
    Query(q): Query<RangeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let tid = q
        .tenant_id
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("tenant_id is required".into()))
        .and_then(parse_tid)?;
    machines_payload(&state, tid, q.range.as_deref()).await
}

/// GET /api/admin/stats/calls?tenant_id&range — tenant_id optional
/// (omitted ⇒ platform-wide).
pub async fn admin_calls(
    State(state): State<Core>,
    auth: AuthUser,
    Query(q): Query<RangeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_platform_admin(&state, &auth)?;
    if !state.settings.stats.enabled {
        return Ok(disabled_payload());
    }
    let tid = match q.tenant_id.as_deref() {
        Some(t) => Some(parse_tid(t)?),
        None => None,
    };
    calls_payload(&state, tid, q.range.as_deref()).await
}

#[cfg(test)]
mod mesh_payload_tests {
    use super::*;
    use serde_json::json;

    /// Three nodes (A, B, C backed by agents a, b, c) and the three edges
    /// between them, in the shape `build_mesh` produces.
    fn built() -> BuiltMesh {
        let node = |id: &str, agent: &str, name: &str, ip: &str| {
            json!({
                "id": id, "agent_id_hex": agent, "name": name, "overlay_ip": ip,
                "relay_home": null, "status": "online", "last_seen_at": null,
            })
        };
        let agent = |id: &str, name: &str, display: Option<&str>| {
            json!({
                "id": id, "name": name, "display_name": display, "last_presence": "online",
                "agent_version": "0.4.103", "relay_home": null, "os": "linux",
            })
        };
        let edge = |from: &str, to: &str| {
            json!({
                "kind": "peer", "from": from, "to": to, "carrier": "direct",
                "rtt_ms": 5, "stalled": false, "reports": 2, "ends": [],
            })
        };
        BuiltMesh {
            nodes: vec![
                node("nodeA", "agentA", "alpha", "100.64.0.1"),
                node("nodeB", "agentB", "bravo", "100.64.0.2"),
                node("nodeC", "agentC", "charlie", "100.64.0.3"),
            ],
            agents: vec![
                agent("agentA", "alpha-box", None),
                agent("agentB", "bravo-box", Some("Kilo")),
                agent("agentC", "charlie-box", Some("")),
            ],
            edges: vec![
                edge("nodeA", "nodeB"),
                edge("nodeA", "nodeC"),
                edge("nodeB", "nodeC"),
            ],
        }
    }

    /// The web route's payload is exactly what `tenant_mesh` built inline
    /// before FR-84 split it: the same five keys, the lists untouched, no
    /// `label`, no `self_node_id`.
    #[test]
    fn web_mesh_payload_is_unchanged() {
        let b = built();
        let expected = json!({
            "enabled": true,
            "center": { "id": "control-plane", "name": "meshharbor.itachi.fans" },
            "nodes": b.nodes.clone(),
            "agents": b.agents.clone(),
            "edges": b.edges.clone(),
        });
        let actual = to_payload(b, None, None);
        assert_eq!(actual, expected);
        assert_eq!(
            serde_json::to_string(&actual).unwrap(),
            serde_json::to_string(&expected).unwrap(),
            "byte-identical, not merely equal"
        );
        assert!(actual.get("self_node_id").is_none());
        assert!(
            actual["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|n| n.get("label").is_none())
        );
    }

    /// The device view: nodes ∈ visible, agents whose node is visible, edges
    /// only when BOTH ends are visible, labels by the dashboard's rule, and
    /// the caller named.
    #[test]
    fn device_mesh_payload_is_restricted_to_the_visible_set() {
        let visible: std::collections::HashSet<String> =
            ["nodeA", "nodeB"].iter().map(|s| s.to_string()).collect();
        let out = to_payload(built(), Some(&visible), Some("nodeA"));
        assert_eq!(out["enabled"], json!(true));
        assert_eq!(out["self_node_id"], json!("nodeA"));

        let node_ids: Vec<&str> = out["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap())
            .collect();
        assert_eq!(node_ids, vec!["nodeA", "nodeB"]);
        let agent_ids: Vec<&str> = out["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap())
            .collect();
        assert_eq!(agent_ids, vec!["agentA", "agentB"]);
        let edges = out["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1, "only the A–B edge survives: {edges:?}");
        assert_eq!(edges[0]["from"], json!("nodeA"));
        assert_eq!(edges[0]["to"], json!("nodeB"));

        // display_name > agent name > node name > overlay ip > id tail.
        let labels: Vec<&str> = out["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["label"].as_str().unwrap())
            .collect();
        assert_eq!(labels, vec!["alpha-box", "Kilo"]);
    }

    /// Every rung of the label ladder, including the empty-string skips.
    #[test]
    fn label_falls_through_empty_values() {
        let visible: std::collections::HashSet<String> =
            ["n1", "n2", "n3"].iter().map(|s| s.to_string()).collect();
        let b = BuiltMesh {
            nodes: vec![
                json!({ "id": "n1", "agent_id_hex": "a1", "name": "", "overlay_ip": "100.64.0.9" }),
                json!({ "id": "n2", "agent_id_hex": null, "name": "tunnel-laptop", "overlay_ip": "100.64.0.10" }),
                json!({ "id": "n3", "agent_id_hex": null, "name": "", "overlay_ip": "" }),
            ],
            agents: vec![json!({ "id": "a1", "name": "", "display_name": null })],
            edges: vec![],
        };
        let out = to_payload(b, Some(&visible), None);
        let labels: Vec<&str> = out["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["label"].as_str().unwrap())
            .collect();
        assert_eq!(labels, vec!["100.64.0.9", "tunnel-laptop", "n3"]);
        assert!(out.get("self_node_id").is_none());
    }
}
