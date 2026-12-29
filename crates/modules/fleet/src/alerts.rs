// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Unified Alerting Rules & Events (`M14`).
//!
//! Endpoints (tenant-scoped):
//! - `GET /api/tenant/{tid}/alerts/rules`
//! - `POST /api/tenant/{tid}/alerts/rules`
//! - `PATCH /api/tenant/{tid}/alerts/rules/{id}`
//! - `DELETE /api/tenant/{tid}/alerts/rules/{id}`
//! - `GET /api/tenant/{tid}/alerts/events`
//!
//! Super-Admin 3-Axis helpers (called by `/api/platform/alerts/{rules,events}`):
//! - `list_platform_rules(&Core, user_id_filter, agent_id_filter)`
//! - `list_platform_events(&Core, user_id_filter, agent_id_filter, limit)`
//!
//! Reuses existing `gpu_alert_channels` and `crate::gpu::bots::{BotAlertItem, send_once}`
//! so firing alerts dispatch seamlessly over Feishu / DingTalk / WeCom / Webhook channels!

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use dashmap::{DashMap, DashSet};
use meshharbor_core::{ApiError, Core, extractors::auth::AuthUser, grants};
use meshharbor_db::models::permissions;
use meshharbor_id::{DateTimeExt, DbDateTime, ObjectId, now_ms_truncated};
use meshharbor_remote_control::gpu::{GpuHostStatus, GpuReport};
use meshharbor_remote_control::models::Agent;
use meshharbor_services::dao::base::{PaginationParams, map_pg_err};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

use crate::FleetState;
use crate::gpu::bots::{
    BotAlertItem, CHANNEL_SELECT_COLS, GpuAlertChannel, channel_from_pg, send_once,
};

pub const MAX_RULES_PER_TENANT: i64 = 128;
/// Per-channel bounded timeout when dispatching unified alert bot notifications.
pub const UNIFIED_ALERT_CHANNEL_TIMEOUT: Duration = Duration::from_secs(5);
/// Background evaluation cadence for unified alert rules (seconds).
pub const UNIFIED_ALERT_EVAL_INTERVAL_SECS: u64 = 30;
const UNIFIED_ALERT_MAX_EVAL_RULES: i64 = 2_000;
const UNIFIED_ALERT_MAX_TENANT_PAGES: u64 = 20;
const UNIFIED_ALERT_GPU_FRESH_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertRuleKind {
    DeviceOffline,
    DiskUsageHigh,
    VpnAllTimeout,
    GpuIdle,
    GpuTempHigh,
    GpuVramHigh,
    SshLongTaskCompleted,
    SshTaskNonzeroExit,
}

impl AlertRuleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceOffline => "device_offline",
            Self::DiskUsageHigh => "disk_usage_high",
            Self::VpnAllTimeout => "vpn_all_timeout",
            Self::GpuIdle => "gpu_idle",
            Self::GpuTempHigh => "gpu_temp_high",
            Self::GpuVramHigh => "gpu_vram_high",
            Self::SshLongTaskCompleted => "ssh_long_task_completed",
            Self::SshTaskNonzeroExit => "ssh_task_nonzero_exit",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "device_offline" => Some(Self::DeviceOffline),
            "disk_usage_high" => Some(Self::DiskUsageHigh),
            "vpn_all_timeout" => Some(Self::VpnAllTimeout),
            "gpu_idle" => Some(Self::GpuIdle),
            "gpu_temp_high" => Some(Self::GpuTempHigh),
            "gpu_vram_high" => Some(Self::GpuVramHigh),
            "ssh_long_task_completed" => Some(Self::SshLongTaskCompleted),
            "ssh_task_nonzero_exit" => Some(Self::SshTaskNonzeroExit),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRuleView {
    pub id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    pub name: String,
    pub kind: AlertRuleKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub threshold: f64,
    pub duration_secs: u32,
    pub cooldown_secs: u32,
    pub enabled: bool,
    pub notify_bot: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEventView {
    pub id: String,
    pub rule_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub kind: AlertRuleKind,
    pub severity: String,
    pub summary: String,
    pub value: f64,
    pub threshold: f64,
    pub resolved: bool,
    pub delivery_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_error: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateAlertRuleRequest {
    pub name: String,
    pub kind: AlertRuleKind,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default = "default_duration_secs")]
    pub duration_secs: u32,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub notify_bot: bool,
}

/// Tri-state JSON PATCH field distinguishing omitted (`Missing`), explicit JSON
/// `null` (`Null`), and a concrete value (`Value(T)`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PatchField<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for PatchField<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Option::<T>::deserialize(deserializer)? {
            Some(v) => Ok(Self::Value(v)),
            None => Ok(Self::Null),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct PatchAlertRuleRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub agent_id: PatchField<String>,
    #[serde(default)]
    pub threshold: Option<f64>,
    #[serde(default)]
    pub duration_secs: Option<u32>,
    #[serde(default)]
    pub cooldown_secs: Option<u32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub notify_bot: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListAlertEventsQuery {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

const fn default_threshold() -> f64 {
    85.0
}
const fn default_duration_secs() -> u32 {
    300
}
const fn default_cooldown_secs() -> u32 {
    900
}
const fn default_true() -> bool {
    true
}

/// Ensure PostgreSQL tables for unified alerting exist idempotently (no external migration needed).
pub async fn ensure_tables(pool: &PgPool) -> Result<(), ApiError> {
    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    // Serialize concurrent cold-start DDL across pods/tests so PostgreSQL's
    // `CREATE TABLE IF NOT EXISTS` never races on `pg_type_typname_nsp_index`.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ddl:unified_alert_tables'))")
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS unified_alert_rules (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            owner_user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            agent_id TEXT NULL,
            threshold DOUBLE PRECISION NOT NULL DEFAULT 85.0,
            duration_secs INTEGER NOT NULL DEFAULT 300,
            cooldown_secs INTEGER NOT NULL DEFAULT 900,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            notify_bot BOOLEAN NOT NULL DEFAULT TRUE,
            last_fired_at TIMESTAMPTZ NULL,
            created_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_unified_alert_rules_tenant
         ON unified_alert_rules (tenant_id, enabled)",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_unified_alert_rules_eval_order
         ON unified_alert_rules (created_at ASC, id ASC)
         WHERE enabled = TRUE",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS unified_alert_events (
            id TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            owner_user_id TEXT NOT NULL,
            agent_id TEXT NULL,
            device_name TEXT NULL,
            kind TEXT NOT NULL,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            value DOUBLE PRECISION NOT NULL DEFAULT 0.0,
            threshold DOUBLE PRECISION NOT NULL DEFAULT 0.0,
            resolved BOOLEAN NOT NULL DEFAULT FALSE,
            delivery_status TEXT NOT NULL DEFAULT 'not_requested',
            delivery_error TEXT NULL,
            created_at TIMESTAMPTZ NOT NULL
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE unified_alert_events
         ADD COLUMN IF NOT EXISTS delivery_status TEXT NOT NULL DEFAULT 'not_requested'",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE unified_alert_events
         ADD COLUMN IF NOT EXISTS delivery_error TEXT NULL",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_unified_alert_events_tenant_created
         ON unified_alert_events (tenant_id, created_at DESC)",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    tx.commit().await.map_err(map_pg_err)?;
    Ok(())
}

async fn require_tenant_member(
    core: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<(), ApiError> {
    if grants::platform::trusted_superadmin_home(core, user_id)
        .await
        .is_some()
    {
        return Ok(());
    }
    let _ = core
        .tenants
        .get_member_permissions(tenant_id, user_id)
        .await
        .map_err(|_| ApiError::Forbidden("Not a member of this workspace".into()))?;
    Ok(())
}

async fn require_alert_manage(
    core: &Core,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<(), ApiError> {
    if grants::platform::trusted_superadmin_home(core, user_id)
        .await
        .is_some()
    {
        return Ok(());
    }
    let is_owner = core
        .tenants
        .find_by_id(tenant_id)
        .await
        .map(|t| t.owner_id == user_id)
        .unwrap_or(false);
    if is_owner {
        return Ok(());
    }
    let perms = core
        .tenants
        .get_member_permissions(tenant_id, user_id)
        .await
        .map_err(|_| ApiError::Forbidden("Not a member of this workspace".into()))?;
    if !permissions::has(perms, permissions::MANAGE_AGENTS)
        && !permissions::has(perms, permissions::ADMINISTRATOR)
    {
        return Err(ApiError::Forbidden(
            "MANAGE_AGENTS or workspace owner permission required".into(),
        ));
    }
    Ok(())
}

/// `GET /api/tenant/{tid}/alerts/rules`
pub async fn list_rules(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    require_tenant_member(&state.core, tid, auth.user_id).await?;
    ensure_tables(state.core.db.pool()).await?;

    let rows = sqlx::query(
        "SELECT r.id, r.tenant_id, r.owner_user_id, u.email AS owner_email,
                r.name, r.kind, r.agent_id, a.name AS device_name,
                r.threshold, r.duration_secs, r.cooldown_secs, r.enabled, r.notify_bot,
                r.created_at, r.updated_at
         FROM unified_alert_rules r
         LEFT JOIN users u ON u.id = r.owner_user_id
         LEFT JOIN agents a ON a.id = r.agent_id
         WHERE r.tenant_id = $1
         ORDER BY r.created_at DESC",
    )
    .bind(tid.to_hex())
    .fetch_all(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut rules = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(v) = decode_rule_row(&row)? {
            rules.push(v);
        }
    }
    Ok(Json(serde_json::json!({ "rules": rules })))
}

/// `POST /api/tenant/{tid}/alerts/rules`
pub async fn create_rule(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<CreateAlertRuleRequest>,
) -> Result<(StatusCode, Json<AlertRuleView>), ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    require_alert_manage(&state.core, tid, auth.user_id).await?;
    ensure_tables(state.core.db.pool()).await?;

    let name = body.name.trim();
    if name.is_empty() || name.len() > 96 {
        return Err(ApiError::BadRequest(
            "Rule name must be 1..=96 characters".into(),
        ));
    }
    if !body.threshold.is_finite() || body.threshold < 0.0 || body.threshold > 100_000.0 {
        return Err(ApiError::BadRequest("Invalid threshold value".into()));
    }

    let mut target_tid = tid;
    let mut target_owner = auth.user_id;
    let agent_id = match body.agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let aid = ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
            let (agent, is_superadmin) =
                meshharbor_core::guards::load_live_agent_for_caller(
                    &state.core,
                    &state.agents,
                    tid,
                    aid,
                    auth.user_id,
                )
                .await?;
            if is_superadmin {
                target_tid = agent.tenant_id;
                target_owner = agent.owner_user_id;
            }
            Some(aid.to_hex())
        }
        None => None,
    };

    let id = ObjectId::new().to_hex();
    let now = now_ms_truncated();
    let duration = body.duration_secs.clamp(10, 86_400) as i32;
    let cooldown = body.cooldown_secs.clamp(30, 86_400) as i32;
    let tid_hex = target_tid.to_hex();

    let mut tx = state.core.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("unified_alert_rules:{tid_hex}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    let existing_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_alert_rules WHERE tenant_id = $1")
            .bind(&tid_hex)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
    if existing_count >= MAX_RULES_PER_TENANT {
        return Err(ApiError::BadRequest(format!(
            "Maximum of {MAX_RULES_PER_TENANT} alert rules per workspace reached"
        )));
    }

    sqlx::query(
        "INSERT INTO unified_alert_rules
         (id, tenant_id, owner_user_id, name, kind, agent_id, threshold, duration_secs,
          cooldown_secs, enabled, notify_bot, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)",
    )
    .bind(&id)
    .bind(&tid_hex)
    .bind(target_owner.to_hex())
    .bind(name)
    .bind(body.kind.as_str())
    .bind(&agent_id)
    .bind(body.threshold)
    .bind(duration)
    .bind(cooldown)
    .bind(body.enabled)
    .bind(body.notify_bot)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;

    let view = AlertRuleView {
        id,
        tenant_id: tid_hex,
        owner_user_id: target_owner.to_hex(),
        owner_email: None,
        name: name.to_string(),
        kind: body.kind,
        agent_id,
        device_name: None,
        threshold: body.threshold,
        duration_secs: duration as u32,
        cooldown_secs: cooldown as u32,
        enabled: body.enabled,
        notify_bot: body.notify_bot,
        created_at: now.to_rfc3339_utc(),
        updated_at: now.to_rfc3339_utc(),
    };
    Ok((StatusCode::CREATED, Json(view)))
}

/// `PATCH /api/tenant/{tid}/alerts/rules/{id}`
pub async fn patch_rule(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, rule_id)): Path<(String, String)>,
    Json(body): Json<PatchAlertRuleRequest>,
) -> Result<Json<AlertRuleView>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    require_alert_manage(&state.core, tid, auth.user_id).await?;
    ensure_tables(state.core.db.pool()).await?;

    let (set_name, next_name) = match body.name {
        Some(n) => {
            let trimmed = n.trim();
            if trimmed.is_empty() || trimmed.len() > 96 {
                return Err(ApiError::BadRequest(
                    "Rule name must be 1..=96 characters".into(),
                ));
            }
            (true, Some(trimmed.to_string()))
        }
        None => (false, None),
    };
    let (set_agent, next_agent) = match body.agent_id {
        PatchField::Missing => (false, None),
        PatchField::Null => (true, None),
        PatchField::Value(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                (true, None)
            } else {
                let aid = ObjectId::parse_str(trimmed)
                    .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
                let _ = meshharbor_core::guards::load_live_agent_for_caller(
                    &state.core,
                    &state.agents,
                    tid,
                    aid,
                    auth.user_id,
                )
                .await?;
                (true, Some(aid.to_hex()))
            }
        }
    };
    let (set_threshold, next_threshold) = match body.threshold {
        Some(t) => {
            if !t.is_finite() || !(0.0..=100_000.0).contains(&t) {
                return Err(ApiError::BadRequest("Invalid threshold value".into()));
            }
            (true, Some(t))
        }
        None => (false, None),
    };
    let (set_duration, next_duration) = match body.duration_secs {
        Some(d) => (true, Some(d.clamp(10, 86_400) as i32)),
        None => (false, None),
    };
    let (set_cooldown, next_cooldown) = match body.cooldown_secs {
        Some(c) => (true, Some(c.clamp(30, 86_400) as i32)),
        None => (false, None),
    };
    let (set_enabled, next_enabled) = match body.enabled {
        Some(e) => (true, Some(e)),
        None => (false, None),
    };
    let (set_notify_bot, next_notify_bot) = match body.notify_bot {
        Some(nb) => (true, Some(nb)),
        None => (false, None),
    };

    let now = now_ms_truncated();
    let row = sqlx::query(
        "UPDATE unified_alert_rules
         SET name = CASE WHEN $3 THEN $4 ELSE name END,
             agent_id = CASE WHEN $5 THEN $6 ELSE agent_id END,
             threshold = CASE WHEN $7 THEN $8 ELSE threshold END,
             duration_secs = CASE WHEN $9 THEN $10 ELSE duration_secs END,
             cooldown_secs = CASE WHEN $11 THEN $12 ELSE cooldown_secs END,
             enabled = CASE WHEN $13 THEN $14 ELSE enabled END,
             notify_bot = CASE WHEN $15 THEN $16 ELSE notify_bot END,
             updated_at = $17
         WHERE id = $1 AND tenant_id = $2
         RETURNING id, tenant_id, owner_user_id, name, kind, agent_id, threshold,
                   duration_secs, cooldown_secs, enabled, notify_bot, created_at, updated_at",
    )
    .bind(rule_id.trim())
    .bind(tid.to_hex())
    .bind(set_name)
    .bind(next_name)
    .bind(set_agent)
    .bind(next_agent)
    .bind(set_threshold)
    .bind(next_threshold)
    .bind(set_duration)
    .bind(next_duration)
    .bind(set_cooldown)
    .bind(next_cooldown)
    .bind(set_enabled)
    .bind(next_enabled)
    .bind(set_notify_bot)
    .bind(next_notify_bot)
    .bind(now)
    .fetch_optional(state.core.db.pool())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| ApiError::NotFound("Alert rule not found".into()))?;

    let view = decode_rule_row(&row)?
        .ok_or_else(|| ApiError::Internal("corrupt alert rule kind".into()))?;
    Ok(Json(view))
}

/// `DELETE /api/tenant/{tid}/alerts/rules/{id}`
pub async fn delete_rule(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, rule_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    require_alert_manage(&state.core, tid, auth.user_id).await?;
    ensure_tables(state.core.db.pool()).await?;

    let res = sqlx::query(
        "DELETE FROM unified_alert_rules WHERE id = $1 AND tenant_id = $2",
    )
    .bind(rule_id.trim())
    .bind(tid.to_hex())
    .execute(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("Alert rule not found".into()));
    }
    Ok(Json(serde_json::json!({ "ok": true, "id": rule_id.trim() })))
}

/// `GET /api/tenant/{tid}/alerts/events`
pub async fn list_events(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<ListAlertEventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    require_tenant_member(&state.core, tid, auth.user_id).await?;
    ensure_tables(state.core.db.pool()).await?;

    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let agent_filter = q
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kind_filter = q.kind.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let rows = sqlx::query(
        "SELECT e.id, e.rule_id, e.tenant_id, e.owner_user_id, u.email AS owner_email,
                e.agent_id, COALESCE(e.device_name, a.name) AS device_name,
                e.kind, e.severity, e.summary, e.value, e.threshold, e.resolved,
                e.delivery_status, e.delivery_error, e.created_at
         FROM unified_alert_events e
         LEFT JOIN users u ON u.id = e.owner_user_id
         LEFT JOIN agents a ON a.id = e.agent_id
         WHERE e.tenant_id = $1
           AND ($2::TEXT IS NULL OR e.agent_id = $2)
           AND ($3::TEXT IS NULL OR e.kind = $3)
         ORDER BY e.created_at DESC
         LIMIT $4",
    )
    .bind(tid.to_hex())
    .bind(agent_filter)
    .bind(kind_filter)
    .bind(limit)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(ev) = decode_event_row(&row)? {
            events.push(ev);
        }
    }
    Ok(Json(serde_json::json!({ "events": events })))
}

/// Compute `(delivery_status, delivery_error, all_failed)` from per-channel outcomes.
pub(crate) fn summarize_notification_outcomes(
    total_channels: usize,
    succeeded: usize,
    errors: &[String],
) -> (&'static str, Option<String>, bool) {
    if total_channels == 0 {
        return ("no_channels", None, false);
    }
    let err_summary = if errors.is_empty() {
        None
    } else {
        let joined = errors.join("; ");
        let truncated: String = joined.chars().take(512).collect();
        Some(truncated)
    };
    if succeeded == total_channels && errors.is_empty() {
        ("delivered", None, false)
    } else if succeeded > 0 {
        ("partial", err_summary, false)
    } else {
        ("failed", err_summary.or_else(|| Some("all notification channels failed".into())), true)
    }
}

/// Atomically claim cooldown and record a unified alert event inside ONE
/// PostgreSQL transaction, then await bounded dispatch (`5 s` timeout/channel)
/// through enabled `gpu_alert_channels` (Feishu / DingTalk / WeCom / Webhook)
/// and persist the real `delivery_status` (`delivered` / `partial` / `failed` /
/// `no_channels` / `not_requested`) + `delivery_error` on the event row.
///
/// If ALL configured channels fail to decode or deliver, rolls back the rule's
/// `last_fired_at` cooldown claim (CAS-guarded) and returns an explicit `Err`
/// so notification failures are NEVER silently swallowed.
#[allow(clippy::too_many_arguments)]
pub async fn fire_unified_alert(
    core: &Core,
    rule_id: &str,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
    agent_id: Option<ObjectId>,
    device_name: Option<&str>,
    kind: AlertRuleKind,
    severity: &str,
    summary_en: &str,
    summary_zh: &str,
    value: f64,
    threshold: f64,
    notify_bot: bool,
) -> Result<bool, ApiError> {
    fire_unified_alert_with_sender(
        core.db.pool(),
        &core.settings.app.frontend_url,
        rule_id,
        tenant_id,
        owner_user_id,
        agent_id,
        device_name,
        kind,
        severity,
        summary_en,
        summary_zh,
        value,
        threshold,
        notify_bot,
        UNIFIED_ALERT_CHANNEL_TIMEOUT,
        |ch, item| async move { send_once(&ch, &[item]).await },
    )
    .await
}

/// Atomically persist the notification delivery outcome on `unified_alert_events`
/// and — when `restore_cooldown` is true (all configured channels failed) — perform
/// the CAS-guarded cooldown restoration on `unified_alert_rules` in ONE SQL transaction.
///
/// Propagates any database failure so neither delivery persistence nor cooldown rollback
/// is ever silently discarded or committed half-way. Returns the number of rule rows
/// whose cooldown was restored (`1` on clean CAS rollback, `0` when skipped or superseded).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_unified_alert_delivery_tx(
    pool: &PgPool,
    event_id: &str,
    rule_id: &str,
    claimed_at: DbDateTime,
    prev_last_fired_at: Option<DbDateTime>,
    delivery_status: &str,
    delivery_error: Option<&str>,
    restore_cooldown: bool,
) -> Result<u64, ApiError> {
    let mut tx = pool.begin().await.map_err(map_pg_err)?;

    let event_res = sqlx::query(
        "UPDATE unified_alert_events
         SET delivery_status = $2, delivery_error = $3
         WHERE id = $1",
    )
    .bind(event_id)
    .bind(delivery_status)
    .bind(delivery_error)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    if event_res.rows_affected() == 0 {
        return Err(ApiError::Internal(format!(
            "unified alert event `{event_id}` not found while persisting delivery outcome"
        )));
    }

    let mut restored_rows = 0u64;
    if restore_cooldown {
        let rollback_res = sqlx::query(
            "UPDATE unified_alert_rules
             SET last_fired_at = $2
             WHERE id = $1 AND last_fired_at = $3",
        )
        .bind(rule_id)
        .bind(prev_last_fired_at)
        .bind(claimed_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        restored_rows = rollback_res.rows_affected();
        if restored_rows == 0 {
            tracing::warn!(
                rule_id,
                event_id,
                "unified alert: CAS cooldown rollback matched 0 rows (rule concurrently modified or deleted)"
            );
        }
    }

    tx.commit().await.map_err(map_pg_err)?;
    Ok(restored_rows)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn fire_unified_alert_with_sender<F, Fut>(
    pool: &PgPool,
    frontend_url: &str,
    rule_id: &str,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
    agent_id: Option<ObjectId>,
    device_name: Option<&str>,
    kind: AlertRuleKind,
    severity: &str,
    summary_en: &str,
    summary_zh: &str,
    value: f64,
    threshold: f64,
    notify_bot: bool,
    channel_timeout: Duration,
    mut sender: F,
) -> Result<bool, ApiError>
where
    F: FnMut(GpuAlertChannel, BotAlertItem) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
{
    ensure_tables(pool).await?;
    let event_id = ObjectId::new().to_hex();
    let now = now_ms_truncated();

    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    let claimed_row = sqlx::query(
        "WITH prev AS (
             SELECT id, last_fired_at
             FROM unified_alert_rules
             WHERE id = $1
               AND enabled = TRUE
               AND (
                   last_fired_at IS NULL
                   OR last_fired_at <= $2 - make_interval(secs => GREATEST(cooldown_secs, 1))
               )
             FOR UPDATE
         )
         UPDATE unified_alert_rules r
         SET last_fired_at = $2
         FROM prev
         WHERE r.id = prev.id
         RETURNING prev.last_fired_at AS prev_last_fired_at",
    )
    .bind(rule_id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    let Some(claimed_row) = claimed_row else {
        let _ = tx.rollback().await;
        return Ok(false);
    };
    let prev_last_fired_at: Option<DbDateTime> = claimed_row
        .try_get("prev_last_fired_at")
        .map_err(map_pg_err)?;

    let initial_delivery_status = if notify_bot { "pending" } else { "not_requested" };
    sqlx::query(
        "INSERT INTO unified_alert_events
         (id, rule_id, tenant_id, owner_user_id, agent_id, device_name, kind, severity,
          summary, value, threshold, resolved, delivery_status, delivery_error, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,FALSE,$12,NULL,$13)",
    )
    .bind(&event_id)
    .bind(rule_id)
    .bind(tenant_id.to_hex())
    .bind(owner_user_id.to_hex())
    .bind(agent_id.map(|a| a.to_hex()))
    .bind(device_name)
    .bind(kind.as_str())
    .bind(severity)
    .bind(summary_en)
    .bind(value)
    .bind(threshold)
    .bind(initial_delivery_status)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    tx.commit().await.map_err(map_pg_err)?;

    if !notify_bot {
        return Ok(true);
    }

    let sql = format!(
        "SELECT {CHANNEL_SELECT_COLS} FROM gpu_alert_channels
         WHERE tenant_id = $1 AND enabled = TRUE"
    );
    let rows = match sqlx::query(&sql).bind(tenant_id).fetch_all(pool).await {
        Ok(r) => r,
        Err(e) => {
            let err_msg = format!("failed loading enabled bot channels: {e}");
            tracing::error!(
                rule_id,
                tenant = %tenant_id,
                event_id = %event_id,
                error = %e,
                "unified alert: failed to load enabled bot channels"
            );
            if let Err(finalize_err) = finalize_unified_alert_delivery_tx(
                pool,
                &event_id,
                rule_id,
                now,
                prev_last_fired_at,
                "failed",
                Some(&err_msg),
                true,
            )
            .await
            {
                tracing::error!(
                    rule_id,
                    event_id = %event_id,
                    error = ?finalize_err,
                    "unified alert: atomic failure persistence & cooldown rollback failed"
                );
                return Err(ApiError::Internal(format!(
                    "{err_msg}; atomic rollback failed: {finalize_err:?}"
                )));
            }
            return Err(map_pg_err(e).into());
        }
    };

    if rows.is_empty() {
        finalize_unified_alert_delivery_tx(
            pool,
            &event_id,
            rule_id,
            now,
            prev_last_fired_at,
            "no_channels",
            None,
            false,
        )
        .await?;
        return Ok(true);
    }

    let link = format!("{}/alerts", frontend_url.trim_end_matches('/'));
    let item = BotAlertItem {
        severity: severity.to_string(),
        title_en: format!(
            "MeshHarbor Alert ({}) — {}",
            kind.as_str(),
            device_name.unwrap_or("fleet")
        ),
        title_zh: format!(
            "MeshHarbor 告警 ({}) — {}",
            kind.as_str(),
            device_name.unwrap_or("设备")
        ),
        body_en: summary_en.to_string(),
        body_zh: summary_zh.to_string(),
        users_summary: None,
        link,
    };

    let total_channels = rows.len();
    let mut errors: Vec<String> = Vec::new();
    let mut join_set: tokio::task::JoinSet<Result<(), String>> = tokio::task::JoinSet::new();

    for r in rows {
        match channel_from_pg(&r) {
            Ok(ch) => {
                let ch_label = ch
                    .id
                    .map(|i| i.to_hex())
                    .unwrap_or_else(|| ch.label.clone());
                let ch_kind = ch.kind;
                let fut = sender(ch, item.clone());
                join_set.spawn(async move {
                    match tokio::time::timeout(channel_timeout, fut).await {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(e)) => Err(format!("{ch_kind:?}({ch_label}): {e}")),
                        Err(_) => Err(format!(
                            "{ch_kind:?}({ch_label}): delivery timed out after {}ms",
                            channel_timeout.as_millis()
                        )),
                    }
                });
            }
            Err(e) => {
                tracing::error!(
                    rule_id,
                    event_id = %event_id,
                    tenant = %tenant_id,
                    error = %e,
                    "unified alert: failed to decode bot channel row"
                );
                errors.push(format!("channel decode error: {e}"));
            }
        }
    }

    let mut succeeded = 0usize;
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(())) => succeeded += 1,
            Ok(Err(err)) => {
                tracing::error!(
                    rule_id,
                    event_id = %event_id,
                    error = %err,
                    "unified alert: bot notification dispatch failed"
                );
                errors.push(err);
            }
            Err(join_err) => {
                let msg = format!("notification worker panicked: {join_err}");
                tracing::error!(rule_id, event_id = %event_id, error = %msg);
                errors.push(msg);
            }
        }
    }

    let (delivery_status, delivery_error, all_failed) =
        summarize_notification_outcomes(total_channels, succeeded, &errors);

    // Atomically persist delivery outcome + conditional CAS cooldown rollback in ONE tx.
    let _restored_rows = finalize_unified_alert_delivery_tx(
        pool,
        &event_id,
        rule_id,
        now,
        prev_last_fired_at,
        delivery_status,
        delivery_error.as_deref(),
        all_failed,
    )
    .await?;

    if all_failed {
        return Err(ApiError::ServiceUnavailable(format!(
            "Unified alert notification failed on all {total_channels} configured channel(s): {}",
            delivery_error.as_deref().unwrap_or("delivery error")
        )));
    }

    Ok(true)
}

/// Summary metrics for one [`evaluate_unified_alerts`] sweep cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnifiedAlertEvalSummary {
    pub rules_evaluated: usize,
    pub alerts_fired: usize,
    pub delivery_failures: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct EnabledRuleRecord {
    id: String,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
    name: String,
    kind: AlertRuleKind,
    agent_id: Option<ObjectId>,
    threshold: f64,
    duration_secs: u32,
    notify_bot: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct UnifiedAlertCandidate {
    pub agent_id: ObjectId,
    pub device_name: String,
    pub is_online: bool,
    pub last_seen_secs: i64,
    pub disk_usage_pct: Option<f64>,
    pub vpn_gateway_enabled: bool,
    pub vpn_apply_failed: bool,
    pub vpn_total_paths: usize,
    pub vpn_unhealthy_paths: usize,
    pub gpu_report_fresh: bool,
    pub gpu_report: Option<GpuReport>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UnifiedAlertTrigger {
    pub severity: &'static str,
    pub summary_en: String,
    pub summary_zh: String,
    pub value: f64,
    pub threshold: f64,
}

/// Pure rule-vs-candidate evaluator covering all six [`AlertRuleKind`] variants.
pub(crate) fn evaluate_rule_for_candidate(
    kind: AlertRuleKind,
    threshold: f64,
    duration_secs: u32,
    default_idle_util_pct: u8,
    now_secs: i64,
    cand: &UnifiedAlertCandidate,
) -> Option<UnifiedAlertTrigger> {
    let dev = &cand.device_name;
    match kind {
        AlertRuleKind::DeviceOffline => {
            if cand.is_online {
                return None;
            }
            let offline_secs = now_secs.saturating_sub(cand.last_seen_secs);
            let min_secs = i64::from(duration_secs.max(1));
            if offline_secs >= min_secs {
                Some(UnifiedAlertTrigger {
                    severity: "critical",
                    summary_en: format!(
                        "Device {dev} has been offline for {offline_secs}s (threshold: {min_secs}s)."
                    ),
                    summary_zh: format!(
                        "设备 {dev} 已离线 {offline_secs} 秒（阈值：{min_secs} 秒）。"
                    ),
                    value: offline_secs as f64,
                    threshold: min_secs as f64,
                })
            } else {
                None
            }
        }
        AlertRuleKind::DiskUsageHigh => {
            let pct = cand.disk_usage_pct?;
            if pct.is_finite() && pct >= threshold {
                let severity = if pct >= 95.0 { "critical" } else { "warning" };
                Some(UnifiedAlertTrigger {
                    severity,
                    summary_en: format!(
                        "Device {dev} root disk usage reached {pct:.1}% (threshold: {threshold:.1}%)."
                    ),
                    summary_zh: format!(
                        "设备 {dev} 磁盘使用率达到 {pct:.1}%（阈值：{threshold:.1}%）。"
                    ),
                    value: pct,
                    threshold,
                })
            } else {
                None
            }
        }
        AlertRuleKind::VpnAllTimeout => {
            if !cand.vpn_gateway_enabled {
                return None;
            }
            let all_paths_down =
                cand.vpn_total_paths > 0 && cand.vpn_unhealthy_paths >= cand.vpn_total_paths;
            if cand.vpn_apply_failed || all_paths_down {
                let value = if cand.vpn_total_paths > 0 {
                    100.0
                } else {
                    1.0
                };
                Some(UnifiedAlertTrigger {
                    severity: "critical",
                    summary_en: format!(
                        "VPN gateway on {dev} has all nodes timed out / unhealthy ({}/{} paths failed, apply_failed={}).",
                        cand.vpn_unhealthy_paths, cand.vpn_total_paths, cand.vpn_apply_failed
                    ),
                    summary_zh: format!(
                        "设备 {dev} 上的 VPN 网关全部节点超时或异常（{}/{} 路径失败，apply_failed={}）。",
                        cand.vpn_unhealthy_paths, cand.vpn_total_paths, cand.vpn_apply_failed
                    ),
                    value,
                    threshold,
                })
            } else {
                None
            }
        }
        AlertRuleKind::GpuIdle => {
            if !cand.gpu_report_fresh {
                return None;
            }
            let rep = cand.gpu_report.as_ref()?;
            if !matches!(rep.status, GpuHostStatus::Ok | GpuHostStatus::Limited) {
                return None;
            }
            let util_cap = if threshold > 0.0 && threshold <= 100.0 {
                threshold
            } else {
                f64::from(default_idle_util_pct)
            };
            let min_idle_secs = i64::from(duration_secs.max(1));
            for g in &rep.gpus {
                let Some(util) = g.util_pct else { continue };
                let Some(idle_since) = g.idle_since else {
                    continue;
                };
                let idle_secs = now_secs.saturating_sub(idle_since);
                if f64::from(util) <= util_cap && idle_secs >= min_idle_secs {
                    let card = g.name.as_deref().unwrap_or(&g.uuid);
                    return Some(UnifiedAlertTrigger {
                        severity: "warning",
                        summary_en: format!(
                            "GPU #{} ({card}) on {dev} has been idle at {util}% util for {idle_secs}s (threshold: <={util_cap:.0}% for {min_idle_secs}s).",
                            g.idx
                        ),
                        summary_zh: format!(
                            "设备 {dev} 的 GPU #{}（{card}）利用率维持在 {util}% 已空闲 {idle_secs} 秒（阈值：<={util_cap:.0}% 持续 {min_idle_secs} 秒）。",
                            g.idx
                        ),
                        value: f64::from(util),
                        threshold: util_cap,
                    });
                }
            }
            None
        }
        AlertRuleKind::GpuTempHigh => {
            if !cand.gpu_report_fresh {
                return None;
            }
            let rep = cand.gpu_report.as_ref()?;
            let mut hottest: Option<(u16, String, f64)> = None;
            for g in &rep.gpus {
                let Some(temp) = g.temp_c else { continue };
                let temp_f = f64::from(temp);
                if temp_f >= threshold
                    && hottest.as_ref().is_none_or(|(_, _, cur)| temp_f > *cur)
                {
                    hottest = Some((
                        g.idx,
                        g.name.clone().unwrap_or_else(|| g.uuid.clone()),
                        temp_f,
                    ));
                }
            }
            hottest.map(|(idx, card, temp_f)| UnifiedAlertTrigger {
                severity: if temp_f >= threshold + 10.0 {
                    "critical"
                } else {
                    "warning"
                },
                summary_en: format!(
                    "GPU #{idx} ({card}) on {dev} reached {temp_f:.0}°C (threshold: {threshold:.0}°C)."
                ),
                summary_zh: format!(
                    "设备 {dev} 的 GPU #{idx}（{card}）温度达到 {temp_f:.0}°C（阈值：{threshold:.0}°C）。"
                ),
                value: temp_f,
                threshold,
            })
        }
        AlertRuleKind::GpuVramHigh => {
            if !cand.gpu_report_fresh {
                return None;
            }
            let rep = cand.gpu_report.as_ref()?;
            let mut highest: Option<(u16, String, f64)> = None;
            for g in &rep.gpus {
                let (Some(used), Some(total)) = (g.mem_used_mb, g.mem_total_mb) else {
                    continue;
                };
                if total == 0 {
                    continue;
                }
                let pct = (f64::from(used) / f64::from(total)) * 100.0;
                if pct >= threshold && highest.as_ref().is_none_or(|(_, _, cur)| pct > *cur) {
                    highest = Some((
                        g.idx,
                        g.name.clone().unwrap_or_else(|| g.uuid.clone()),
                        pct,
                    ));
                }
            }
            highest.map(|(idx, card, pct)| UnifiedAlertTrigger {
                severity: if pct >= 95.0 { "critical" } else { "warning" },
                summary_en: format!(
                    "GPU #{idx} ({card}) on {dev} VRAM usage reached {pct:.1}% (threshold: {threshold:.1}%)."
                ),
                summary_zh: format!(
                    "设备 {dev} 的 GPU #{idx}（{card}）显存占用达到 {pct:.1}%（阈值：{threshold:.1}%）。"
                ),
                value: pct,
                threshold,
            })
        }
        AlertRuleKind::SshLongTaskCompleted | AlertRuleKind::SshTaskNonzeroExit => None,
    }
}

fn extract_disk_usage_pct(
    gpu_report: Option<&GpuReport>,
    stats_sys: Option<&serde_json::Value>,
) -> Option<f64> {
    if let Some(rep) = gpu_report
        && let (Some(used), Some(total)) =
            (rep.host.disk_root_used_gb, rep.host.disk_root_total_gb)
        && total > 0.0
    {
        return Some(((f64::from(used) / f64::from(total)) * 100.0).clamp(0.0, 100.0));
    }
    if let Some(sys) = stats_sys {
        if let Some(pct) = sys
            .get("disk_pct")
            .or_else(|| sys.get("disk_used_pct"))
            .and_then(|v| v.as_f64())
        {
            return Some(pct.clamp(0.0, 100.0));
        }
        if let (Some(used), Some(total)) = (
            sys.get("disk_root_used_gb").and_then(|v| v.as_f64()),
            sys.get("disk_root_total_gb").and_then(|v| v.as_f64()),
        ) && total > 0.0
        {
            return Some(((used / total) * 100.0).clamp(0.0, 100.0));
        }
    }
    None
}

/// Rotating keyset continuation cursor `(created_at, id)` maintained across
/// periodic unified alert evaluator sweeps so workloads with > 2,000 eligible
/// rules receive fair round-robin evaluation without starving later rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnifiedAlertEvaluatorCursor {
    pub last_created_at: Option<DbDateTime>,
    pub last_id: Option<String>,
}

/// Fetch one bounded page of cooldown-eligible enabled rules using keyset
/// continuation `(created_at, id)`. Advances `cursor` when more eligible rules
/// remain and wraps back to the beginning once the tail is reached (or immediately
/// within the same sweep if rules after the cursor disappeared).
pub(crate) async fn fetch_eligible_rules_page(
    pool: &PgPool,
    now: DbDateTime,
    cursor: &mut UnifiedAlertEvaluatorCursor,
    page_limit: i64,
) -> Result<Vec<EnabledRuleRecord>, ApiError> {
    let limit = page_limit.max(1);
    let fetch_limit = limit.saturating_add(1);

    let query_page = |cur_ts: Option<DbDateTime>, cur_id: Option<String>| {
        sqlx::query(
            "SELECT id, tenant_id, owner_user_id, name, kind, agent_id, threshold,
                    duration_secs, notify_bot, created_at
             FROM unified_alert_rules
             WHERE enabled = TRUE
               AND (
                   last_fired_at IS NULL
                   OR last_fired_at <= $1 - make_interval(secs => GREATEST(cooldown_secs, 1))
               )
               AND ($2::TIMESTAMPTZ IS NULL OR (created_at, id) > ($2::TIMESTAMPTZ, $3::TEXT))
             ORDER BY created_at ASC, id ASC
             LIMIT $4",
        )
        .bind(now)
        .bind(cur_ts)
        .bind(cur_id)
        .bind(fetch_limit)
        .fetch_all(pool)
    };

    let mut rows = query_page(cursor.last_created_at, cursor.last_id.clone())
        .await
        .map_err(map_pg_err)?;

    if rows.is_empty() && cursor.last_created_at.is_some() {
        // Tail rules after previous cursor were disabled/deleted/in-cooldown:
        // wrap back to the start immediately within this sweep.
        *cursor = UnifiedAlertEvaluatorCursor::default();
        rows = query_page(None, None).await.map_err(map_pg_err)?;
    }

    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }

    if has_more {
        if let Some(last) = rows.last() {
            let last_ts: DbDateTime = last.try_get("created_at").map_err(map_pg_err)?;
            let last_id: String = last.try_get("id").map_err(map_pg_err)?;
            cursor.last_created_at = Some(last_ts);
            cursor.last_id = Some(last_id);
        }
    } else {
        *cursor = UnifiedAlertEvaluatorCursor::default();
    }

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let kind_str: String = row.try_get("kind").map_err(map_pg_err)?;
        let Some(kind) = AlertRuleKind::parse(&kind_str) else {
            continue;
        };
        let tid_str: String = row.try_get("tenant_id").map_err(map_pg_err)?;
        let owner_str: String = row.try_get("owner_user_id").map_err(map_pg_err)?;
        let (Ok(tenant_id), Ok(owner_user_id)) =
            (ObjectId::parse_str(&tid_str), ObjectId::parse_str(&owner_str))
        else {
            continue;
        };
        let agent_id_raw: Option<String> = row.try_get("agent_id").map_err(map_pg_err)?;
        let agent_id = match agent_id_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match ObjectId::parse_str(raw) {
                Ok(id) => Some(id),
                Err(_) => continue,
            },
            None => None,
        };
        let duration_secs: i32 = row.try_get("duration_secs").map_err(map_pg_err)?;
        out.push(EnabledRuleRecord {
            id: row.try_get("id").map_err(map_pg_err)?,
            tenant_id,
            owner_user_id,
            name: row.try_get("name").map_err(map_pg_err)?,
            kind,
            agent_id,
            threshold: row.try_get("threshold").map_err(map_pg_err)?,
            duration_secs: duration_secs.max(1) as u32,
            notify_bot: row.try_get("notify_bot").map_err(map_pg_err)?,
        });
    }
    Ok(out)
}

/// Resolve tenant-wide agents (bounded by `max_pages`) AND unconditionally resolve
/// any explicitly targeted `agent_id` missing from that bounded set via direct lookup,
/// so targeted devices beyond the 20-page (2,000-agent) scan boundary are NEVER skipped
/// when tenant-wide and targeted rules coexist.
pub(crate) async fn resolve_tenant_live_agents_with<ListPage, ListFut, FindById, FindFut>(
    tenant_id: ObjectId,
    has_tenant_wide: bool,
    explicit_targeted_ids: &HashSet<ObjectId>,
    max_pages: u64,
    per_page: u64,
    mut list_page: ListPage,
    mut find_by_id: FindById,
) -> Result<Vec<Agent>, ApiError>
where
    ListPage: FnMut(u64) -> ListFut,
    ListFut: std::future::Future<Output = Result<(Vec<Agent>, u64), ApiError>>,
    FindById: FnMut(ObjectId) -> FindFut,
    FindFut: std::future::Future<Output = Option<Agent>>,
{
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if has_tenant_wide {
        for page in 1..=max_pages {
            let (items, total_pages) = list_page(page).await?;
            let count = items.len() as u64;
            for agent in items {
                if let Some(aid) = agent.id
                    && agent.tenant_id == tenant_id
                    && agent.deleted_at.is_none()
                    && seen.insert(aid)
                {
                    out.push(agent);
                }
            }
            if count == 0 || (total_pages > 0 && page >= total_pages) || count < per_page {
                break;
            }
        }
    }

    let mut missing_targets: Vec<ObjectId> = explicit_targeted_ids
        .iter()
        .copied()
        .filter(|aid| !seen.contains(aid))
        .collect();
    missing_targets.sort();

    for aid in missing_targets {
        if let Some(agent) = find_by_id(aid).await
            && agent.tenant_id == tenant_id
            && agent.deleted_at.is_none()
            && seen.insert(aid)
        {
            out.push(agent);
        }
    }

    Ok(out)
}

async fn load_tenant_live_agents(
    state: &FleetState,
    tenant_id: ObjectId,
    has_tenant_wide: bool,
    explicit_targeted_ids: &HashSet<ObjectId>,
) -> Result<Vec<Agent>, ApiError> {
    resolve_tenant_live_agents_with(
        tenant_id,
        has_tenant_wide,
        explicit_targeted_ids,
        UNIFIED_ALERT_MAX_TENANT_PAGES,
        100,
        |page| async move {
            let res = state
                .agents
                .list_for_tenant_filtered_guests(
                    tenant_id,
                    None,
                    true,
                    &PaginationParams {
                        page,
                        per_page: 100,
                        before: None,
                    },
                )
                .await?;
            Ok((res.items, res.total_pages))
        },
        |aid| async move { state.agents.find_by_id(aid).await.ok() },
    )
    .await
}

static UNIFIED_ALERT_CURSORS: std::sync::LazyLock<DashMap<String, UnifiedAlertEvaluatorCursor>> =
    std::sync::LazyLock::new(DashMap::new);

/// Evaluate one fair round-robin page of enabled unified alert rules whose cooldown
/// has elapsed against live agent presence, disk telemetry, VPN gateway path health,
/// and GPU reports, firing real alerts through [`fire_unified_alert`].
pub async fn evaluate_unified_alerts(
    state: &FleetState,
) -> Result<UnifiedAlertEvalSummary, ApiError> {
    let db_key = state.core.db.name().to_string();
    let mut cursor = UNIFIED_ALERT_CURSORS
        .get(&db_key)
        .map(|entry| entry.value().clone())
        .unwrap_or_default();
    let summary =
        evaluate_unified_alerts_with_cursor(state, &mut cursor, UNIFIED_ALERT_MAX_EVAL_RULES)
            .await?;
    UNIFIED_ALERT_CURSORS.insert(db_key, cursor);
    Ok(summary)
}

pub(crate) async fn evaluate_unified_alerts_with_cursor(
    state: &FleetState,
    cursor: &mut UnifiedAlertEvaluatorCursor,
    page_limit: i64,
) -> Result<UnifiedAlertEvalSummary, ApiError> {
    let pool = state.core.db.pool();
    ensure_tables(pool).await?;
    let now = now_ms_truncated();
    let now_secs = now.timestamp();

    let fetched = fetch_eligible_rules_page(pool, now, cursor, page_limit).await?;
    if fetched.is_empty() {
        return Ok(UnifiedAlertEvalSummary::default());
    }

    let mut rules_by_tenant: HashMap<ObjectId, Vec<EnabledRuleRecord>> = HashMap::new();
    for rule in fetched {
        rules_by_tenant
            .entry(rule.tenant_id)
            .or_default()
            .push(rule);
    }

    let mut summary = UnifiedAlertEvalSummary::default();
    let idle_util_pct = state.gpu.settings.idle_util_pct;

    for (tenant_id, rules) in rules_by_tenant {
        let has_tenant_wide = rules.iter().any(|r| r.agent_id.is_none());
        let explicit_targeted_ids: HashSet<ObjectId> =
            rules.iter().filter_map(|r| r.agent_id).collect();
        let agents = load_tenant_live_agents(
            state,
            tenant_id,
            has_tenant_wide,
            &explicit_targeted_ids,
        )
        .await?;
        if agents.is_empty() {
            summary.rules_evaluated += rules.len();
            continue;
        }
        let agent_ids: Vec<ObjectId> = agents.iter().filter_map(|a| a.id).collect();
        let fresh_presence = crate::agent::agent_presence_batch(state, &agents).await;

        let needs_gpu_or_disk = rules.iter().any(|r| {
            matches!(
                r.kind,
                AlertRuleKind::DiskUsageHigh
                    | AlertRuleKind::GpuIdle
                    | AlertRuleKind::GpuTempHigh
                    | AlertRuleKind::GpuVramHigh
            )
        });
        let gpu_snapshots = if needs_gpu_or_disk {
            state
                .gpu
                .load_snapshots_for_fleet(&state.core.db, &agent_ids)
                .await
        } else {
            HashMap::new()
        };

        let needs_disk_stats = rules
            .iter()
            .any(|r| matches!(r.kind, AlertRuleKind::DiskUsageHigh));
        let mut machine_sys_by_agent: HashMap<ObjectId, serde_json::Value> = HashMap::new();
        if needs_disk_stats {
            let cutoff = meshharbor_id::from_millis(now.timestamp_millis() - 10 * 60 * 1000);
            if let Ok(sys_rows) = sqlx::query(
                "SELECT DISTINCT ON (agent_id) agent_id, sys
                 FROM stats_machine
                 WHERE agent_id = ANY($1::text[])
                   AND ts >= $2
                   AND sys IS NOT NULL
                 ORDER BY agent_id, ts DESC",
            )
            .bind(&agent_ids)
            .bind(cutoff)
            .fetch_all(pool)
            .await
            {
                for r in sys_rows {
                    if let (Ok(aid), Ok(Some(sys))) = (
                        r.try_get::<ObjectId, _>("agent_id"),
                        r.try_get::<Option<serde_json::Value>, _>("sys"),
                    ) {
                        machine_sys_by_agent.insert(aid, sys);
                    }
                }
            }
        }

        let needs_vpn = rules
            .iter()
            .any(|r| matches!(r.kind, AlertRuleKind::VpnAllTimeout));
        let mut vpn_by_agent: HashMap<ObjectId, (bool, bool, usize, usize)> = HashMap::new();
        if needs_vpn
            && let Ok(vpn_rows) = sqlx::query(
                "SELECT agent_id, enabled, apply_state, active_paths
                 FROM vpn_gateway_configs
                 WHERE tenant_id = $1
                   AND agent_id = ANY($2::text[])",
            )
            .bind(tenant_id)
            .bind(&agent_ids)
            .fetch_all(pool)
            .await
        {
            for r in vpn_rows {
                let Ok(aid) = r.try_get::<ObjectId, _>("agent_id") else {
                    continue;
                };
                let enabled: bool = r.try_get("enabled").unwrap_or(false);
                let apply_state: String = r.try_get("apply_state").unwrap_or_default();
                let active_paths: serde_json::Value =
                    r.try_get("active_paths").unwrap_or_default();
                let (total_paths, unhealthy_paths) = active_paths
                    .as_array()
                    .map(|arr| {
                        let total = arr.len();
                        let unhealthy = arr
                            .iter()
                            .filter(|p| !p.get("healthy").and_then(|h| h.as_bool()).unwrap_or(false))
                            .count();
                        (total, unhealthy)
                    })
                    .unwrap_or((0, 0));
                vpn_by_agent.insert(
                    aid,
                    (
                        enabled,
                        apply_state.eq_ignore_ascii_case("failed"),
                        total_paths,
                        unhealthy_paths,
                    ),
                );
            }
        }

        let mut candidates_by_id: HashMap<ObjectId, UnifiedAlertCandidate> =
            HashMap::with_capacity(agents.len());
        let mut ordered_candidates: Vec<ObjectId> = Vec::with_capacity(agents.len());
        for agent in &agents {
            let Some(aid) = agent.id else { continue };
            let (_, is_online) =
                crate::agent::derive_agent_presence(state, agent, fresh_presence.contains(&aid));
            let snap = gpu_snapshots.get(&aid);
            let gpu_report_fresh = snap.is_some_and(|s| {
                now_secs.saturating_sub(s.received_at.timestamp()) <= UNIFIED_ALERT_GPU_FRESH_SECS
            });
            let disk_usage_pct = extract_disk_usage_pct(
                snap.filter(|_| gpu_report_fresh).map(|s| &s.report),
                machine_sys_by_agent.get(&aid),
            );
            let (vpn_gateway_enabled, vpn_apply_failed, vpn_total_paths, vpn_unhealthy_paths) =
                vpn_by_agent.get(&aid).copied().unwrap_or((false, false, 0, 0));
            let device_name = agent
                .display_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| agent.name.clone());
            candidates_by_id.insert(
                aid,
                UnifiedAlertCandidate {
                    agent_id: aid,
                    device_name,
                    is_online,
                    last_seen_secs: agent.last_seen_at.timestamp(),
                    disk_usage_pct,
                    vpn_gateway_enabled,
                    vpn_apply_failed,
                    vpn_total_paths,
                    vpn_unhealthy_paths,
                    gpu_report_fresh,
                    gpu_report: snap.map(|s| s.report.clone()),
                },
            );
            ordered_candidates.push(aid);
        }

        for rule in rules {
            summary.rules_evaluated += 1;
            let iter_ids: Vec<ObjectId> = match rule.agent_id {
                Some(aid) => vec![aid],
                None => ordered_candidates.clone(),
            };
            for aid in iter_ids {
                let Some(cand) = candidates_by_id.get(&aid) else {
                    continue;
                };
                let Some(trigger) = evaluate_rule_for_candidate(
                    rule.kind,
                    rule.threshold,
                    rule.duration_secs,
                    idle_util_pct,
                    now_secs,
                    cand,
                ) else {
                    continue;
                };
                match fire_unified_alert(
                    &state.core,
                    &rule.id,
                    rule.tenant_id,
                    rule.owner_user_id,
                    Some(cand.agent_id),
                    Some(&cand.device_name),
                    rule.kind,
                    trigger.severity,
                    &trigger.summary_en,
                    &trigger.summary_zh,
                    trigger.value,
                    trigger.threshold,
                    rule.notify_bot,
                )
                .await
                {
                    Ok(true) => {
                        summary.alerts_fired += 1;
                        break; // Rule cooldown is now claimed; move to next rule.
                    }
                    Ok(false) => break, // Suppressed by cooldown on another pod.
                    Err(e) => {
                        summary.delivery_failures += 1;
                        tracing::warn!(
                            rule_id = %rule.id,
                            rule_name = %rule.name,
                            agent_id = %cand.agent_id,
                            error = ?e,
                            "unified alert evaluator: alert fire / notification delivery failed"
                        );
                        break;
                    }
                }
            }
        }
    }

    Ok(summary)
}

static UNIFIED_ALERT_EVALUATORS: std::sync::LazyLock<DashSet<String>> =
    std::sync::LazyLock::new(DashSet::new);

/// Spawn the per-database periodic unified alert evaluator task (every 30 s)
/// alongside existing fleet/GPU background monitors.
pub fn spawn_unified_alert_evaluator(state: FleetState) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let db_key = state.core.db.name().to_string();
    if !UNIFIED_ALERT_EVALUATORS.insert(db_key.clone()) {
        return;
    }
    handle.spawn(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(UNIFIED_ALERT_EVAL_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await; // skip immediate startup tick
        loop {
            interval.tick().await;
            match evaluate_unified_alerts(&state).await {
                Ok(summary) if summary.alerts_fired > 0 || summary.delivery_failures > 0 => {
                    tracing::info!(
                        db = %db_key,
                        rules_evaluated = summary.rules_evaluated,
                        alerts_fired = summary.alerts_fired,
                        delivery_failures = summary.delivery_failures,
                        "unified alert evaluator sweep completed"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        db = %db_key,
                        error = ?e,
                        "unified alert evaluator sweep failed"
                    );
                }
            }
        }
    });
}

/// Super-Admin 3-Axis global list of unified alert rules (`?user_id=...&agent_id=...`).
/// Supports `user_id = "__guest__"` to filter rules attached to Guest devices (`a.is_guest = TRUE`).
pub async fn list_platform_rules(
    core: &Core,
    user_id_filter: Option<&str>,
    agent_id_filter: Option<&str>,
) -> Result<Vec<AlertRuleView>, ApiError> {
    ensure_tables(core.db.pool()).await?;
    let guest_only = user_id_filter == Some("__guest__");
    let effective_user = if guest_only { None } else { user_id_filter };
    let rows = sqlx::query(
        "SELECT r.id, r.tenant_id, r.owner_user_id, u.email AS owner_email,
                r.name, r.kind, r.agent_id, a.name AS device_name,
                r.threshold, r.duration_secs, r.cooldown_secs, r.enabled, r.notify_bot,
                r.created_at, r.updated_at
         FROM unified_alert_rules r
         LEFT JOIN users u ON u.id = r.owner_user_id
         LEFT JOIN agents a ON a.id = r.agent_id
         WHERE ($1::BOOL = FALSE OR a.is_guest = TRUE)
           AND ($2::TEXT IS NULL OR r.owner_user_id = $2)
           AND ($3::TEXT IS NULL OR r.agent_id = $3)
         ORDER BY r.created_at DESC
         LIMIT 500",
    )
    .bind(guest_only)
    .bind(effective_user)
    .bind(agent_id_filter)
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(v) = decode_rule_row(&row)? {
            out.push(v);
        }
    }
    Ok(out)
}

/// Super-Admin 3-Axis global list of unified alert events (`?user_id=...&agent_id=...`).
/// Supports `user_id = "__guest__"` to filter events attached to Guest devices (`a.is_guest = TRUE`).
pub async fn list_platform_events(
    core: &Core,
    user_id_filter: Option<&str>,
    agent_id_filter: Option<&str>,
    limit: i64,
) -> Result<Vec<AlertEventView>, ApiError> {
    ensure_tables(core.db.pool()).await?;
    let guest_only = user_id_filter == Some("__guest__");
    let effective_user = if guest_only { None } else { user_id_filter };
    let rows = sqlx::query(
        "SELECT e.id, e.rule_id, e.tenant_id, e.owner_user_id, u.email AS owner_email,
                e.agent_id, COALESCE(e.device_name, a.name) AS device_name,
                e.kind, e.severity, e.summary, e.value, e.threshold, e.resolved,
                e.delivery_status, e.delivery_error, e.created_at
         FROM unified_alert_events e
         LEFT JOIN users u ON u.id = e.owner_user_id
         LEFT JOIN agents a ON a.id = e.agent_id
         WHERE ($1::BOOL = FALSE OR a.is_guest = TRUE)
           AND ($2::TEXT IS NULL OR e.owner_user_id = $2)
           AND ($3::TEXT IS NULL OR e.agent_id = $3)
         ORDER BY e.created_at DESC
         LIMIT $4",
    )
    .bind(guest_only)
    .bind(effective_user)
    .bind(agent_id_filter)
    .bind(limit.clamp(1, 500))
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(v) = decode_event_row(&row)? {
            out.push(v);
        }
    }
    Ok(out)
}

/// Super-Admin global alert rule creation (`POST /api/platform/alerts/rules`),
/// strictly callable after `trusted_superadmin_home` verification.
pub async fn create_platform_rule(
    state: &FleetState,
    operator: ObjectId,
    home_tid: ObjectId,
    body: CreateAlertRuleRequest,
) -> Result<AlertRuleView, ApiError> {
    ensure_tables(state.core.db.pool()).await?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 96 {
        return Err(ApiError::BadRequest(
            "Rule name must be 1..=96 characters".into(),
        ));
    }
    if !body.threshold.is_finite() || body.threshold < 0.0 || body.threshold > 100_000.0 {
        return Err(ApiError::BadRequest("Invalid threshold value".into()));
    }

    let mut target_tid = match body.tenant_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => ObjectId::parse_str(raw)
            .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?,
        None => home_tid,
    };
    let mut target_owner = match body
        .owner_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "__guest__")
    {
        Some(raw) => ObjectId::parse_str(raw)
            .map_err(|_| ApiError::BadRequest("Invalid owner_user_id".into()))?,
        None => operator,
    };

    let agent_id = match body.agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let aid = ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
            let agent = state.agents.find_by_id(aid).await?;
            if agent.deleted_at.is_some() {
                return Err(ApiError::NotFound("Agent not found".into()));
            }
            target_tid = agent.tenant_id;
            target_owner = agent.owner_user_id;
            Some(aid.to_hex())
        }
        None => None,
    };

    let id = ObjectId::new().to_hex();
    let now = now_ms_truncated();
    let duration = body.duration_secs.clamp(10, 86_400) as i32;
    let cooldown = body.cooldown_secs.clamp(30, 86_400) as i32;
    let tid_hex = target_tid.to_hex();

    let mut tx = state.core.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("unified_alert_rules:{tid_hex}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    let existing_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_alert_rules WHERE tenant_id = $1")
            .bind(&tid_hex)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
    if existing_count >= MAX_RULES_PER_TENANT {
        return Err(ApiError::BadRequest(format!(
            "Maximum of {MAX_RULES_PER_TENANT} alert rules per workspace reached"
        )));
    }
    sqlx::query(
        "INSERT INTO unified_alert_rules
         (id, tenant_id, owner_user_id, name, kind, agent_id, threshold, duration_secs,
          cooldown_secs, enabled, notify_bot, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)",
    )
    .bind(&id)
    .bind(&tid_hex)
    .bind(target_owner.to_hex())
    .bind(name)
    .bind(body.kind.as_str())
    .bind(&agent_id)
    .bind(body.threshold)
    .bind(duration)
    .bind(cooldown)
    .bind(body.enabled)
    .bind(body.notify_bot)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;

    tracing::info!(
        operator = %operator,
        rule_id = %id,
        tenant_id = %target_tid,
        agent_id = ?agent_id,
        "platform superadmin: created alert rule"
    );

    Ok(AlertRuleView {
        id,
        tenant_id: tid_hex,
        owner_user_id: target_owner.to_hex(),
        owner_email: None,
        name: name.to_string(),
        kind: body.kind,
        agent_id,
        device_name: None,
        threshold: body.threshold,
        duration_secs: duration as u32,
        cooldown_secs: cooldown as u32,
        enabled: body.enabled,
        notify_bot: body.notify_bot,
        created_at: now.to_rfc3339_utc(),
        updated_at: now.to_rfc3339_utc(),
    })
}

/// Super-Admin global selective atomic alert rule PATCH (`PATCH /api/platform/alerts/rules/{id}`).
pub async fn patch_platform_rule(
    state: &FleetState,
    operator: ObjectId,
    rule_id: &str,
    body: PatchAlertRuleRequest,
) -> Result<AlertRuleView, ApiError> {
    ensure_tables(state.core.db.pool()).await?;
    let (set_name, next_name) = match body.name {
        Some(n) => {
            let trimmed = n.trim();
            if trimmed.is_empty() || trimmed.len() > 96 {
                return Err(ApiError::BadRequest(
                    "Rule name must be 1..=96 characters".into(),
                ));
            }
            (true, Some(trimmed.to_string()))
        }
        None => (false, None),
    };
    let (set_agent, next_agent) = match body.agent_id {
        PatchField::Missing => (false, None),
        PatchField::Null => (true, None),
        PatchField::Value(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                (true, None)
            } else {
                let aid = ObjectId::parse_str(trimmed)
                    .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
                let agent = state.agents.find_by_id(aid).await?;
                if agent.deleted_at.is_some() {
                    return Err(ApiError::NotFound("Agent not found".into()));
                }
                (true, Some(aid.to_hex()))
            }
        }
    };
    let (set_threshold, next_threshold) = match body.threshold {
        Some(t) => {
            if !t.is_finite() || !(0.0..=100_000.0).contains(&t) {
                return Err(ApiError::BadRequest("Invalid threshold value".into()));
            }
            (true, Some(t))
        }
        None => (false, None),
    };
    let (set_duration, next_duration) = match body.duration_secs {
        Some(d) => (true, Some(d.clamp(10, 86_400) as i32)),
        None => (false, None),
    };
    let (set_cooldown, next_cooldown) = match body.cooldown_secs {
        Some(c) => (true, Some(c.clamp(30, 86_400) as i32)),
        None => (false, None),
    };
    let (set_enabled, next_enabled) = match body.enabled {
        Some(e) => (true, Some(e)),
        None => (false, None),
    };
    let (set_notify_bot, next_notify_bot) = match body.notify_bot {
        Some(nb) => (true, Some(nb)),
        None => (false, None),
    };

    let now = now_ms_truncated();
    let row = sqlx::query(
        "UPDATE unified_alert_rules
         SET name = CASE WHEN $2 THEN $3 ELSE name END,
             agent_id = CASE WHEN $4 THEN $5 ELSE agent_id END,
             threshold = CASE WHEN $6 THEN $7 ELSE threshold END,
             duration_secs = CASE WHEN $8 THEN $9 ELSE duration_secs END,
             cooldown_secs = CASE WHEN $10 THEN $11 ELSE cooldown_secs END,
             enabled = CASE WHEN $12 THEN $13 ELSE enabled END,
             notify_bot = CASE WHEN $14 THEN $15 ELSE notify_bot END,
             updated_at = $16
         WHERE id = $1
         RETURNING id, tenant_id, owner_user_id, name, kind, agent_id, threshold,
                   duration_secs, cooldown_secs, enabled, notify_bot, created_at, updated_at",
    )
    .bind(rule_id.trim())
    .bind(set_name)
    .bind(next_name)
    .bind(set_agent)
    .bind(next_agent)
    .bind(set_threshold)
    .bind(next_threshold)
    .bind(set_duration)
    .bind(next_duration)
    .bind(set_cooldown)
    .bind(next_cooldown)
    .bind(set_enabled)
    .bind(next_enabled)
    .bind(set_notify_bot)
    .bind(next_notify_bot)
    .bind(now)
    .fetch_optional(state.core.db.pool())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| ApiError::NotFound("Alert rule not found".into()))?;

    tracing::info!(
        operator = %operator,
        rule_id = %rule_id.trim(),
        "platform superadmin: patched alert rule"
    );

    decode_rule_row(&row)?
        .ok_or_else(|| ApiError::Internal("corrupt alert rule kind".into()))
}

/// Super-Admin global alert rule delete (`DELETE /api/platform/alerts/rules/{id}`).
pub async fn delete_platform_rule(
    core: &Core,
    operator: ObjectId,
    rule_id: &str,
) -> Result<(), ApiError> {
    ensure_tables(core.db.pool()).await?;
    let res = sqlx::query("DELETE FROM unified_alert_rules WHERE id = $1")
        .bind(rule_id.trim())
        .execute(core.db.pool())
        .await
        .map_err(map_pg_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("Alert rule not found".into()));
    }
    tracing::info!(
        operator = %operator,
        rule_id = %rule_id.trim(),
        "platform superadmin: deleted alert rule"
    );
    Ok(())
}

fn decode_rule_row(row: &sqlx::postgres::PgRow) -> Result<Option<AlertRuleView>, ApiError> {
    let kind_str: String = row.try_get("kind").map_err(map_pg_err)?;
    let Some(kind) = AlertRuleKind::parse(&kind_str) else {
        return Ok(None);
    };
    let created_at: DbDateTime = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DbDateTime = row.try_get("updated_at").map_err(map_pg_err)?;
    let duration_secs: i32 = row.try_get("duration_secs").map_err(map_pg_err)?;
    let cooldown_secs: i32 = row.try_get("cooldown_secs").map_err(map_pg_err)?;
    Ok(Some(AlertRuleView {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
        owner_email: row.try_get("owner_email").ok(),
        name: row.try_get("name").map_err(map_pg_err)?,
        kind,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        device_name: row.try_get("device_name").ok(),
        threshold: row.try_get("threshold").map_err(map_pg_err)?,
        duration_secs: duration_secs.max(0) as u32,
        cooldown_secs: cooldown_secs.max(0) as u32,
        enabled: row.try_get("enabled").map_err(map_pg_err)?,
        notify_bot: row.try_get("notify_bot").map_err(map_pg_err)?,
        created_at: created_at.to_rfc3339_utc(),
        updated_at: updated_at.to_rfc3339_utc(),
    }))
}

fn decode_event_row(row: &sqlx::postgres::PgRow) -> Result<Option<AlertEventView>, ApiError> {
    let kind_str: String = row.try_get("kind").map_err(map_pg_err)?;
    let Some(kind) = AlertRuleKind::parse(&kind_str) else {
        return Ok(None);
    };
    let created_at: DbDateTime = row.try_get("created_at").map_err(map_pg_err)?;
    Ok(Some(AlertEventView {
        id: row.try_get("id").map_err(map_pg_err)?,
        rule_id: row.try_get("rule_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
        owner_email: row.try_get("owner_email").ok(),
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        device_name: row.try_get("device_name").ok(),
        kind,
        severity: row.try_get("severity").map_err(map_pg_err)?,
        summary: row.try_get("summary").map_err(map_pg_err)?,
        value: row.try_get("value").map_err(map_pg_err)?,
        threshold: row.try_get("threshold").map_err(map_pg_err)?,
        resolved: row.try_get("resolved").map_err(map_pg_err)?,
        delivery_status: row
            .try_get::<String, _>("delivery_status")
            .unwrap_or_else(|_| "not_requested".to_string()),
        delivery_error: row.try_get::<Option<String>, _>("delivery_error").ok().flatten(),
        created_at: created_at.to_rfc3339_utc(),
    }))
}

/// Default long-running SSH command completion threshold (60 seconds).
pub const DEFAULT_SSH_LONG_TASK_THRESHOLD_MS: u64 = 60_000;

/// Event-driven SSH command completion / non-zero exit alert payload.
#[derive(Debug, Clone)]
pub struct SshCompletionAlertInput {
    pub tenant_id: ObjectId,
    pub agent_id: ObjectId,
    pub device_name: Option<String>,
    pub owner_user_id: ObjectId,
    pub session_id: uuid::Uuid,
    pub host_incarnation: uuid::Uuid,
    /// Stable dedup key (`command_block_id` or `exit_event_id`).
    pub source_event_id: uuid::Uuid,
    pub command_text: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub notify_policy: meshharbor_node_core::session::NotifyPolicy,
    /// True during inventory/reconciliation replay: strictly suppresses alert emission.
    pub is_reconciliation_replay: bool,
}

/// Result of evaluating and deduplicating an SSH completion alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SshAlertDispatchOutcome {
    Emitted {
        event_id: String,
        kind: AlertRuleKind,
    },
    SuppressedReplay,
    BelowThreshold,
    Deduplicated,
}

/// Pure policy evaluator deciding whether a completed SSH command or session exit fires an alert.
pub fn evaluate_ssh_completion_trigger(
    policy: &meshharbor_node_core::session::NotifyPolicy,
    duration_ms: u64,
    exit_code: Option<i32>,
) -> Option<AlertRuleKind> {
    use meshharbor_node_core::session::NotifyPolicy;
    let is_nonzero = exit_code.is_some_and(|c| c != 0);
    match policy {
        NotifyPolicy::Never => None,
        NotifyPolicy::Always => Some(if is_nonzero {
            AlertRuleKind::SshTaskNonzeroExit
        } else {
            AlertRuleKind::SshLongTaskCompleted
        }),
        NotifyPolicy::Default => {
            if is_nonzero {
                Some(AlertRuleKind::SshTaskNonzeroExit)
            } else if duration_ms >= DEFAULT_SSH_LONG_TASK_THRESHOLD_MS {
                Some(AlertRuleKind::SshLongTaskCompleted)
            } else {
                None
            }
        }
        NotifyPolicy::Custom {
            min_duration_secs,
            on_nonzero_exit,
        } => {
            if *on_nonzero_exit && is_nonzero {
                Some(AlertRuleKind::SshTaskNonzeroExit)
            } else if *min_duration_secs > 0
                && duration_ms >= min_duration_secs.saturating_mul(1_000)
            {
                Some(AlertRuleKind::SshLongTaskCompleted)
            } else {
                None
            }
        }
    }
}

/// Format a truthful alert summary for a completed SSH task (NEVER fabricating `exit 0` or `OOM`).
pub fn format_ssh_completion_summary(
    device_name: Option<&str>,
    command_text: Option<&str>,
    duration_ms: u64,
    exit_code: Option<i32>,
) -> String {
    let dev = device_name.unwrap_or("device");
    let secs = duration_ms / 1_000;
    let cmd_label = command_text
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("session task");
    match exit_code {
        Some(code) => format!("SSH task on {dev} finished ({cmd_label}, {secs}s, exit {code})."),
        None => format!("SSH task on {dev} finished ({cmd_label}, {secs}s, exit unknown)."),
    }
}

/// Deduplicated long-task (`>= 60s`) & non-zero exit alert emitter keyed strictly on
/// `(agent_id, host_incarnation, source_event_id)` and suppressing reconciliation replays.
///
/// Atomically persists the `ssh_alert_dedup` claim, `unified_alert_events` row, and
/// `ssh_alert_outbox` clearance inside ONE PostgreSQL transaction so a failed event
/// insertion can NEVER commit a dedup claim that permanently suppresses the alert.
pub async fn record_ssh_completion_alert(
    db: &meshharbor_db::Database,
    notifications: Option<&meshharbor_services::dao::notification::NotificationDao>,
    input: &SshCompletionAlertInput,
) -> Result<SshAlertDispatchOutcome, ApiError> {
    if input.is_reconciliation_replay {
        return Ok(SshAlertDispatchOutcome::SuppressedReplay);
    }

    let Some(kind) =
        evaluate_ssh_completion_trigger(&input.notify_policy, input.duration_ms, input.exit_code)
    else {
        let dir_dao = meshharbor_services::dao::ssh_directory::SshDirectoryDao::new(db);
        let _ = dir_dao
            .delete_alert_outbox_entry(
                input.agent_id,
                input.host_incarnation,
                input.source_event_id,
            )
            .await;
        return Ok(SshAlertDispatchOutcome::BelowThreshold);
    };

    ensure_tables(db.pool()).await?;

    let event_id = ObjectId::new().to_hex();
    let rule_id = format!("ssh_session:{}", input.session_id);
    let severity = match kind {
        AlertRuleKind::SshTaskNonzeroExit => "warning",
        _ => "info",
    };
    let summary = format_ssh_completion_summary(
        input.device_name.as_deref(),
        input.command_text.as_deref(),
        input.duration_ms,
        input.exit_code,
    );
    let threshold_secs = match input.notify_policy {
        meshharbor_node_core::session::NotifyPolicy::Custom {
            min_duration_secs, ..
        } => min_duration_secs as f64,
        _ => (DEFAULT_SSH_LONG_TASK_THRESHOLD_MS / 1_000) as f64,
    };
    let now = now_ms_truncated();

    let mut tx = db.pool().begin().await.map_err(map_pg_err)?;

    let claimed: Option<uuid::Uuid> = sqlx::query_scalar(
        "INSERT INTO ssh_alert_dedup \
         (agent_id, host_incarnation, source_event_id, tenant_id, session_id) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (agent_id, host_incarnation, source_event_id) DO NOTHING \
         RETURNING source_event_id",
    )
    .bind(input.agent_id)
    .bind(input.host_incarnation)
    .bind(input.source_event_id)
    .bind(input.tenant_id)
    .bind(input.session_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    if claimed.is_none() {
        let _ = sqlx::query(
            "DELETE FROM ssh_alert_outbox \
             WHERE agent_id = $1 AND host_incarnation = $2 AND source_event_id = $3",
        )
        .bind(input.agent_id)
        .bind(input.host_incarnation)
        .bind(input.source_event_id)
        .execute(&mut *tx)
        .await;
        tx.commit().await.map_err(map_pg_err)?;
        return Ok(SshAlertDispatchOutcome::Deduplicated);
    }

    sqlx::query(
        "INSERT INTO unified_alert_events
         (id, rule_id, tenant_id, owner_user_id, agent_id, device_name, kind, severity,
          summary, value, threshold, resolved, delivery_status, delivery_error, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, FALSE, 'recorded', NULL, $12)",
    )
    .bind(&event_id)
    .bind(&rule_id)
    .bind(input.tenant_id.to_hex())
    .bind(input.owner_user_id.to_hex())
    .bind(input.agent_id.to_hex())
    .bind(input.device_name.as_deref())
    .bind(kind.as_str())
    .bind(severity)
    .bind(&summary)
    .bind((input.duration_ms as f64) / 1_000.0)
    .bind(threshold_secs)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    let _ = sqlx::query(
        "DELETE FROM ssh_alert_outbox \
         WHERE agent_id = $1 AND host_incarnation = $2 AND source_event_id = $3",
    )
    .bind(input.agent_id)
    .bind(input.host_incarnation)
    .bind(input.source_event_id)
    .execute(&mut *tx)
    .await;

    tx.commit().await.map_err(map_pg_err)?;

    if let Some(notif_dao) = notifications {
        let title = match kind {
            AlertRuleKind::SshTaskNonzeroExit => "SSH command exited with error".to_string(),
            _ => "Long SSH task completed".to_string(),
        };
        let source = meshharbor_db::models::NotificationSource {
            entity_type: "ssh_session".to_string(),
            entity_id: input.agent_id,
            actor_id: None,
        };
        let _ = notif_dao
            .create(
                input.tenant_id,
                input.owner_user_id,
                meshharbor_db::models::NotificationType::TaskComplete,
                title,
                summary,
                Some(format!("/terminal/sessions/{}", input.session_id)),
                source,
            )
            .await;
    }

    Ok(SshAlertDispatchOutcome::Emitted { event_id, kind })
}

/// List SSH long-task & non-zero exit alerts scoped to `tenant_id` and authorized `agent_ids`.
pub async fn list_ssh_completion_alerts(
    db: &meshharbor_db::Database,
    tenant_id: ObjectId,
    allowed_agent_ids: Option<&[ObjectId]>,
    limit: i64,
) -> Result<Vec<AlertEventView>, ApiError> {
    ensure_tables(db.pool()).await?;
    let limit = limit.clamp(1, 200);
    let allowed_strs: Option<Vec<String>> =
        allowed_agent_ids.map(|ids| ids.iter().map(ObjectId::to_hex).collect());

    let rows = sqlx::query(
        "SELECT e.id, e.rule_id, e.tenant_id, e.owner_user_id, u.email AS owner_email,
                e.agent_id, COALESCE(e.device_name, a.name) AS device_name,
                e.kind, e.severity, e.summary, e.value, e.threshold, e.resolved,
                e.delivery_status, e.delivery_error, e.created_at
         FROM unified_alert_events e
         LEFT JOIN users u ON u.id = e.owner_user_id
         LEFT JOIN agents a ON a.id = e.agent_id
         WHERE e.tenant_id = $1
           AND e.kind IN ('ssh_long_task_completed', 'ssh_task_nonzero_exit')
           AND ($2::TEXT[] IS NULL OR e.agent_id = ANY($2))
         ORDER BY e.created_at DESC
         LIMIT $3",
    )
    .bind(tenant_id.to_hex())
    .bind(allowed_strs)
    .bind(limit)
    .fetch_all(db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(ev) = decode_event_row(&row)? {
            out.push(ev);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_remote_control::gpu::{GpuSample, HostLoad};

    #[test]
    fn parses_all_six_unified_alert_rule_kinds() {
        for (raw, expected) in [
            ("device_offline", AlertRuleKind::DeviceOffline),
            ("disk_usage_high", AlertRuleKind::DiskUsageHigh),
            ("vpn_all_timeout", AlertRuleKind::VpnAllTimeout),
            ("gpu_idle", AlertRuleKind::GpuIdle),
            ("gpu_temp_high", AlertRuleKind::GpuTempHigh),
            ("gpu_vram_high", AlertRuleKind::GpuVramHigh),
        ] {
            assert_eq!(AlertRuleKind::parse(raw), Some(expected));
            assert_eq!(expected.as_str(), raw);
        }
        assert_eq!(AlertRuleKind::parse("unknown"), None);
    }

    #[test]
    fn patch_field_distinguishes_missing_explicit_null_and_value() {
        let missing: PatchAlertRuleRequest = serde_json::from_str(r#"{"enabled":false}"#).unwrap();
        assert_eq!(missing.agent_id, PatchField::Missing);
        assert_eq!(missing.enabled, Some(false));

        let cleared: PatchAlertRuleRequest = serde_json::from_str(r#"{"agent_id":null}"#).unwrap();
        assert_eq!(cleared.agent_id, PatchField::Null);

        let set: PatchAlertRuleRequest =
            serde_json::from_str(r#"{"agent_id":"660000000000000000000001"}"#).unwrap();
        assert_eq!(
            set.agent_id,
            PatchField::Value("660000000000000000000001".to_string())
        );
    }

    #[test]
    fn unified_alert_evaluator_triggers_all_six_rule_kinds_accurately() {
        let now_secs = 1_760_000_000_i64;
        let gpu_report = GpuReport {
            seq: 1,
            interval_ms: 30_000,
            status: GpuHostStatus::Ok,
            host: HostLoad {
                disk_root_used_gb: Some(92.0),
                disk_root_total_gb: Some(100.0),
                ..Default::default()
            },
            gpus: vec![GpuSample {
                uuid: "GPU-1".into(),
                idx: 0,
                name: Some("RTX 4090".into()),
                util_pct: Some(2),
                idle_since: Some(now_secs - 600),
                temp_c: Some(89),
                mem_used_mb: Some(22_000),
                mem_total_mb: Some(24_000),
                ..Default::default()
            }],
            ..Default::default()
        };
        let cand = UnifiedAlertCandidate {
            agent_id: ObjectId::new(),
            device_name: "gpu-node-01".into(),
            is_online: false,
            last_seen_secs: now_secs - 420,
            disk_usage_pct: extract_disk_usage_pct(Some(&gpu_report), None),
            vpn_gateway_enabled: true,
            vpn_apply_failed: false,
            vpn_total_paths: 3,
            vpn_unhealthy_paths: 3,
            gpu_report_fresh: true,
            gpu_report: Some(gpu_report),
        };

        // 1. DeviceOffline
        let t_off = evaluate_rule_for_candidate(
            AlertRuleKind::DeviceOffline,
            0.0,
            300,
            5,
            now_secs,
            &cand,
        )
        .expect("offline >= 300s must fire");
        assert_eq!(t_off.severity, "critical");
        assert_eq!(t_off.value, 420.0);
        // Does NOT fire when online
        let mut online_cand = cand.clone();
        online_cand.is_online = true;
        assert!(
            evaluate_rule_for_candidate(
                AlertRuleKind::DeviceOffline,
                0.0,
                300,
                5,
                now_secs,
                &online_cand
            )
            .is_none()
        );

        // 2. DiskUsageHigh
        let t_disk = evaluate_rule_for_candidate(
            AlertRuleKind::DiskUsageHigh,
            90.0,
            60,
            5,
            now_secs,
            &cand,
        )
        .expect("92% disk >= 90% must fire");
        assert!((t_disk.value - 92.0).abs() < 0.01);

        // 3. VpnAllTimeout
        let t_vpn = evaluate_rule_for_candidate(
            AlertRuleKind::VpnAllTimeout,
            1.0,
            60,
            5,
            now_secs,
            &cand,
        )
        .expect("all 3 VPN paths unhealthy must fire");
        assert_eq!(t_vpn.severity, "critical");
        let mut healthy_vpn = cand.clone();
        healthy_vpn.vpn_unhealthy_paths = 2;
        assert!(
            evaluate_rule_for_candidate(
                AlertRuleKind::VpnAllTimeout,
                1.0,
                60,
                5,
                now_secs,
                &healthy_vpn
            )
            .is_none()
        );

        // 4. GpuIdle
        let t_idle = evaluate_rule_for_candidate(
            AlertRuleKind::GpuIdle,
            5.0,
            300,
            5,
            now_secs,
            &cand,
        )
        .expect("2% util idle for 600s >= 300s must fire");
        assert_eq!(t_idle.value, 2.0);

        // 5. GpuTempHigh
        let t_temp = evaluate_rule_for_candidate(
            AlertRuleKind::GpuTempHigh,
            85.0,
            60,
            5,
            now_secs,
            &cand,
        )
        .expect("89C >= 85C must fire");
        assert_eq!(t_temp.value, 89.0);

        // 6. GpuVramHigh
        let t_vram = evaluate_rule_for_candidate(
            AlertRuleKind::GpuVramHigh,
            90.0,
            60,
            5,
            now_secs,
            &cand,
        )
        .expect("22000/24000 (~91.7%) >= 90% must fire");
        assert!(t_vram.value > 91.0 && t_vram.value < 92.0);
    }

    #[test]
    fn summarize_notification_outcomes_classifies_delivered_partial_and_failed_truthfully() {
        assert_eq!(
            summarize_notification_outcomes(0, 0, &[]),
            ("no_channels", None, false)
        );
        assert_eq!(
            summarize_notification_outcomes(2, 2, &[]),
            ("delivered", None, false)
        );
        let (st, err, all_failed) =
            summarize_notification_outcomes(2, 1, &["webhook timeout".into()]);
        assert_eq!(st, "partial");
        assert!(err.unwrap().contains("webhook timeout"));
        assert!(!all_failed);

        let (st_fail, err_fail, all_failed_true) = summarize_notification_outcomes(
            2,
            0,
            &["decode error".into(), "HTTP 500".into()],
        );
        assert_eq!(st_fail, "failed");
        assert!(err_fail.as_deref().unwrap().contains("decode error"));
        assert!(err_fail.as_deref().unwrap().contains("HTTP 500"));
        assert!(all_failed_true);
    }

    /// Ephemeral PostgreSQL integration test covering:
    /// - All channels fail -> returns Err, records `delivery_status='failed'` + error, rolls back cooldown!
    /// - Partial failure -> returns Ok(true), records `delivery_status='partial'` + error, keeps cooldown!
    /// - Cooldown contention -> second call inside cooldown returns Ok(false)!
    #[tokio::test]
    async fn pg_fire_unified_alert_propagates_total_failure_and_records_partial_delivery() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_tables(&pool).await.expect("ensure tables");
        // Ensure gpu_alert_channels table exists for this standalone test DB.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS gpu_alert_channels (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                label TEXT NOT NULL,
                webhook_url TEXT NOT NULL,
                secret TEXT NULL,
                include_users BOOLEAN NOT NULL DEFAULT TRUE,
                lang TEXT NOT NULL DEFAULT 'en',
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                last_error TEXT NULL,
                last_sent_at TIMESTAMPTZ NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .expect("ensure gpu_alert_channels");

        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let aid = ObjectId::new();
        let rule_id = ObjectId::new().to_hex();
        let now = now_ms_truncated();
        sqlx::query(
            "INSERT INTO unified_alert_rules
             (id, tenant_id, owner_user_id, name, kind, agent_id, threshold, duration_secs,
              cooldown_secs, enabled, notify_bot, created_at, updated_at)
             VALUES ($1,$2,$3,'Test Temp','gpu_temp_high',$4,80.0,60,900,TRUE,TRUE,$5,$5)",
        )
        .bind(&rule_id)
        .bind(tid.to_hex())
        .bind(owner.to_hex())
        .bind(aid.to_hex())
        .bind(now)
        .execute(&pool)
        .await
        .expect("insert rule");

        // Insert 2 channels: 1 corrupt kind (decode error) + 1 valid webhook channel.
        let ch1 = ObjectId::new();
        let ch2 = ObjectId::new();
        sqlx::query(
            "INSERT INTO gpu_alert_channels
             (id, tenant_id, user_id, kind, label, webhook_url, enabled, created_at, updated_at)
             VALUES
               ($1,$3,$4,'corrupt_kind','bad','https://hooks.example.com/1',TRUE,$5,$5),
               ($2,$3,$4,'webhook','good','https://hooks.example.com/2',TRUE,$5,$5)",
        )
        .bind(ch1)
        .bind(ch2)
        .bind(tid)
        .bind(owner)
        .bind(now)
        .execute(&pool)
        .await
        .expect("insert channels");

        // Case 1: valid channel fails too -> ALL channels failed -> MUST return Err and roll back cooldown!
        let fail_res = fire_unified_alert_with_sender(
            &pool,
            "https://example.test",
            &rule_id,
            tid,
            owner,
            Some(aid),
            Some("gpu-1"),
            AlertRuleKind::GpuTempHigh,
            "critical",
            "Temp 90C",
            "温度 90C",
            90.0,
            80.0,
            true,
            Duration::from_secs(2),
            |_ch, _item| async move { Err("remote 502 bad gateway".to_string()) },
        )
        .await;
        assert!(fail_res.is_err(), "total channel failure must return Err");

        let (st1, err1): (String, Option<String>) = sqlx::query_as(
            "SELECT delivery_status, delivery_error FROM unified_alert_events
             WHERE rule_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&rule_id)
        .fetch_one(&pool)
        .await
        .expect("fetch failed event");
        assert_eq!(st1, "failed");
        assert!(err1.as_deref().unwrap_or("").contains("502 bad gateway"));

        // Case 1b: bounded channel timeout also counts as delivery failure, records `failed`, and rolls back cooldown!
        let timeout_res = fire_unified_alert_with_sender(
            &pool,
            "https://example.test",
            &rule_id,
            tid,
            owner,
            Some(aid),
            Some("gpu-1"),
            AlertRuleKind::GpuTempHigh,
            "critical",
            "Temp 90.5C",
            "温度 90.5C",
            90.5,
            80.0,
            true,
            Duration::from_millis(50),
            |_ch, _item| async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(())
            },
        )
        .await;
        assert!(timeout_res.is_err(), "channel timeout on all channels must return Err");
        let (st_to, err_to): (String, Option<String>) = sqlx::query_as(
            "SELECT delivery_status, delivery_error FROM unified_alert_events
             WHERE rule_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&rule_id)
        .fetch_one(&pool)
        .await
        .expect("fetch timed-out event");
        assert_eq!(st_to, "failed");
        assert!(err_to.as_deref().unwrap_or("").contains("timed out"));

        // Cooldown was rolled back -> immediate retry succeeds with partial delivery (ch1 decode err, ch2 ok)!
        let partial_res = fire_unified_alert_with_sender(
            &pool,
            "https://example.test",
            &rule_id,
            tid,
            owner,
            Some(aid),
            Some("gpu-1"),
            AlertRuleKind::GpuTempHigh,
            "critical",
            "Temp 91C",
            "温度 91C",
            91.0,
            80.0,
            true,
            Duration::from_secs(2),
            |_ch, _item| async move { Ok(()) },
        )
        .await
        .expect("partial delivery succeeds with partial status recorded");
        assert!(partial_res, "rolled-back cooldown must allow retry");

        let (st2, err2): (String, Option<String>) = sqlx::query_as(
            "SELECT delivery_status, delivery_error FROM unified_alert_events
             WHERE rule_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&rule_id)
        .fetch_one(&pool)
        .await
        .expect("fetch partial event");
        assert_eq!(st2, "partial");
        assert!(err2.as_deref().unwrap_or("").contains("decode error"));

        // Immediate third call inside cooldown MUST be suppressed (`Ok(false)`).
        let suppressed = fire_unified_alert_with_sender(
            &pool,
            "https://example.test",
            &rule_id,
            tid,
            owner,
            Some(aid),
            Some("gpu-1"),
            AlertRuleKind::GpuTempHigh,
            "critical",
            "Temp 92C",
            "温度 92C",
            92.0,
            80.0,
            true,
            Duration::from_secs(2),
            |_ch, _item| async move { Ok(()) },
        )
        .await
        .expect("cooldown suppression returns Ok(false)");
        assert!(!suppressed);
    }

    #[tokio::test]
    async fn resolve_tenant_live_agents_independently_fetches_targeted_devices_beyond_bounded_scan()
    {
        use meshharbor_remote_control::models::OsKind;
        use meshharbor_services::dao::agent::AgentDao;

        let tid = ObjectId::new();
        let other_tid = ObjectId::new();
        let make_agent = |tenant: ObjectId, name: &str, deleted: bool| {
            let mut a = AgentDao::new_row(
                tenant,
                ObjectId::new(),
                name.into(),
                format!("m-{name}"),
                OsKind::Linux,
                "8.0.0".into(),
                String::new(),
                None,
            );
            a.id = Some(ObjectId::new());
            if deleted {
                a.deleted_at = Some(now_ms_truncated());
            }
            a
        };

        // Bounded tenant-wide scan returns only 2 pages x 2 agents = 4 agents (A1..A4).
        let a1 = make_agent(tid, "a1", false);
        let a2 = make_agent(tid, "a2", false);
        let a3 = make_agent(tid, "a3", false);
        let a4 = make_agent(tid, "a4", false);
        // A5 is a live same-tenant device beyond the bounded scan boundary!
        let a5_beyond = make_agent(tid, "a5-beyond", false);
        // A6 is deleted; A7 belongs to another tenant — both must be excluded.
        let a6_deleted = make_agent(tid, "a6-deleted", true);
        let a7_other_tenant = make_agent(other_tid, "a7-other", false);

        let a1_id = a1.id.unwrap();
        let a2_id = a2.id.unwrap();
        let a3_id = a3.id.unwrap();
        let a4_id = a4.id.unwrap();
        let a5_id = a5_beyond.id.unwrap();
        let a6_id = a6_deleted.id.unwrap();
        let a7_id = a7_other_tenant.id.unwrap();

        let pages = [vec![a1, a2], vec![a3, a4]];
        let mut by_id: HashMap<ObjectId, Agent> = HashMap::new();
        by_id.insert(a5_id, a5_beyond);
        by_id.insert(a6_id, a6_deleted);
        by_id.insert(a7_id, a7_other_tenant);

        let mut targeted = HashSet::new();
        targeted.insert(a2_id); // already in bounded scan -> must NOT trigger find_by_id
        targeted.insert(a5_id); // beyond bounded scan -> MUST be resolved directly
        targeted.insert(a6_id); // deleted -> excluded
        targeted.insert(a7_id); // cross-tenant -> excluded

        let mut looked_up_ids = Vec::new();
        let resolved = resolve_tenant_live_agents_with(
            tid,
            true, // tenant-wide AND targeted rules coexist!
            &targeted,
            2,
            2,
            |page| {
                let items = pages.get((page - 1) as usize).cloned().unwrap_or_default();
                async move { Ok((items, 5)) } // total_pages=5 simulates truncation at max_pages=2
            },
            |aid| {
                looked_up_ids.push(aid);
                let found = by_id.get(&aid).cloned();
                async move { found }
            },
        )
        .await
        .expect("resolve agents ok");

        let resolved_ids: HashSet<ObjectId> = resolved.iter().filter_map(|a| a.id).collect();
        assert_eq!(resolved_ids.len(), 5);
        for expected in [a1_id, a2_id, a3_id, a4_id, a5_id] {
            assert!(
                resolved_ids.contains(&expected),
                "expected live agent {expected} to be present"
            );
        }
        assert!(!resolved_ids.contains(&a6_id), "deleted agent must be excluded");
        assert!(!resolved_ids.contains(&a7_id), "cross-tenant agent must be excluded");
        assert!(
            !looked_up_ids.contains(&a2_id),
            "already-scanned targeted agent must not trigger redundant find_by_id"
        );
        assert!(
            looked_up_ids.contains(&a5_id),
            "targeted agent beyond scan boundary must be resolved via find_by_id"
        );
    }

    /// Ephemeral PostgreSQL regression test for P1-06:
    /// verifies rotating `(created_at, id)` continuation cursor evaluates ALL eligible
    /// rules across multiple sweeps without starving rules beyond `page_limit`, handles
    /// equal-timestamp tie-breaking, and wraps back cleanly when tail rules disappear.
    #[tokio::test]
    async fn pg_unified_alert_cursor_rotates_fairly_without_starving_rules_past_page_limit() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");

        let iso_db = format!("mh_cursor_{}", ObjectId::new().to_hex());
        sqlx::query(&format!("CREATE DATABASE \"{iso_db}\""))
            .execute(&pool)
            .await
            .expect("create isolated test db");
        let base_url = url.rsplit_once('/').map(|(prefix, _)| prefix).unwrap_or(&url);
        let iso_url = format!("{base_url}/{iso_db}");
        let iso_pool = sqlx::PgPool::connect(&iso_url).await.expect("connect iso db");
        ensure_tables(&iso_pool).await.expect("ensure tables");

        let tid = ObjectId::new().to_hex();
        let owner = ObjectId::new().to_hex();
        let base_ms = now_ms_truncated().timestamp_millis() - 10_000;
        let t0 = meshharbor_id::from_millis(base_ms);
        let t1 = meshharbor_id::from_millis(base_ms + 1_000);
        let t2 = meshharbor_id::from_millis(base_ms + 2_000);

        // 5 eligible rules including an equal-timestamp pair (r-2a, r-2b) to test `(created_at, id)` tie-break.
        let seeded = [
            ("r-1", t0),
            ("r-2a", t1),
            ("r-2b", t1),
            ("r-3", t2),
            ("r-4", meshharbor_id::from_millis(base_ms + 3_000)),
        ];
        for (rid, ts) in seeded {
            sqlx::query(
                "INSERT INTO unified_alert_rules
                 (id, tenant_id, owner_user_id, name, kind, agent_id, threshold, duration_secs,
                  cooldown_secs, enabled, notify_bot, created_at, updated_at)
                 VALUES ($1,$2,$3,$1,'device_offline',NULL,0.0,60,900,TRUE,FALSE,$4,$4)",
            )
            .bind(rid)
            .bind(&tid)
            .bind(&owner)
            .bind(ts)
            .execute(&iso_pool)
            .await
            .expect("insert rule");
        }

        let now = now_ms_truncated();
        let mut cursor = UnifiedAlertEvaluatorCursor::default();

        // Sweep 1 (page_limit = 2) -> [r-1, r-2a], cursor advances to r-2a
        let p1: Vec<String> = fetch_eligible_rules_page(&iso_pool, now, &mut cursor, 2)
            .await
            .expect("page 1")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(p1, vec!["r-1", "r-2a"]);
        assert_eq!(cursor.last_id.as_deref(), Some("r-2a"));

        // Sweep 2 -> [r-2b, r-3], cursor advances to r-3
        let p2: Vec<String> = fetch_eligible_rules_page(&iso_pool, now, &mut cursor, 2)
            .await
            .expect("page 2")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(p2, vec!["r-2b", "r-3"]);
        assert_eq!(cursor.last_id.as_deref(), Some("r-3"));

        // Sweep 3 -> [r-4] (< page_limit), cursor wraps back to None!
        let p3: Vec<String> = fetch_eligible_rules_page(&iso_pool, now, &mut cursor, 2)
            .await
            .expect("page 3")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(p3, vec!["r-4"]);
        assert_eq!(cursor, UnifiedAlertEvaluatorCursor::default());

        // Sweep 4 -> wraps back to [r-1, r-2a]!
        let p4: Vec<String> = fetch_eligible_rules_page(&iso_pool, now, &mut cursor, 2)
            .await
            .expect("page 4")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(p4, vec!["r-1", "r-2a"]);

        // Disable tail rules after cursor (`r-2b`, `r-3`, `r-4`): next sweep MUST wrap immediately
        // within the same sweep instead of returning an empty wasted page!
        sqlx::query("UPDATE unified_alert_rules SET enabled = FALSE WHERE id IN ('r-2b','r-3','r-4')")
            .execute(&iso_pool)
            .await
            .expect("disable tail");
        let wrapped: Vec<String> = fetch_eligible_rules_page(&iso_pool, now, &mut cursor, 2)
            .await
            .expect("immediate wrap")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(wrapped, vec!["r-1", "r-2a"]);
        assert_eq!(cursor, UnifiedAlertEvaluatorCursor::default());

        iso_pool.close().await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS \"{iso_db}\""))
            .execute(&pool)
            .await;
    }

    /// Ephemeral PostgreSQL regression test for P1-07:
    /// proves event failure persistence and conditional CAS cooldown rollback happen in
    /// ONE atomic SQL transaction, propagating DB errors and verifying rows-affected cleanly.
    #[tokio::test]
    async fn pg_finalize_unified_alert_delivery_tx_is_atomic_and_propagates_errors() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let admin_pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        let iso_db = format!("mh_fin_{}", ObjectId::new().to_hex());
        sqlx::query(&format!("CREATE DATABASE \"{iso_db}\""))
            .execute(&admin_pool)
            .await
            .expect("create isolated test db");
        let base_url = url.rsplit_once('/').map(|(prefix, _)| prefix).unwrap_or(&url);
        let iso_url = format!("{base_url}/{iso_db}");
        let pool = sqlx::PgPool::connect(&iso_url).await.expect("connect iso db");
        ensure_tables(&pool).await.expect("ensure tables");

        let tid = ObjectId::new().to_hex();
        let owner = ObjectId::new().to_hex();
        let rule_id = ObjectId::new().to_hex();
        let event_id = ObjectId::new().to_hex();
        let prev_fired = meshharbor_id::from_millis(now_ms_truncated().timestamp_millis() - 3_600_000);
        let claimed_at = now_ms_truncated();

        sqlx::query(
            "INSERT INTO unified_alert_rules
             (id, tenant_id, owner_user_id, name, kind, agent_id, threshold, duration_secs,
              cooldown_secs, enabled, notify_bot, last_fired_at, created_at, updated_at)
             VALUES ($1,$2,$3,'Atomic Rollback Rule','disk_usage_high',NULL,90.0,60,900,TRUE,TRUE,$4,$4,$4)",
        )
        .bind(&rule_id)
        .bind(&tid)
        .bind(&owner)
        .bind(claimed_at)
        .execute(&pool)
        .await
        .expect("insert rule");

        sqlx::query(
            "INSERT INTO unified_alert_events
             (id, rule_id, tenant_id, owner_user_id, agent_id, device_name, kind, severity,
              summary, value, threshold, resolved, delivery_status, delivery_error, created_at)
             VALUES ($1,$2,$3,$4,NULL,'node-1','disk_usage_high','critical','disk 95%',95.0,90.0,FALSE,'pending',NULL,$5)",
        )
        .bind(&event_id)
        .bind(&rule_id)
        .bind(&tid)
        .bind(&owner)
        .bind(claimed_at)
        .execute(&pool)
        .await
        .expect("insert event");

        // 1. Missing event row -> returns Err AND does NOT touch rule cooldown!
        let missing_err = finalize_unified_alert_delivery_tx(
            &pool,
            "nonexistent-event-id",
            &rule_id,
            claimed_at,
            Some(prev_fired),
            "failed",
            Some("all channels down"),
            true,
        )
        .await;
        assert!(missing_err.is_err(), "missing event must propagate error");
        let after_missing: Option<DbDateTime> =
            sqlx::query_scalar("SELECT last_fired_at FROM unified_alert_rules WHERE id = $1")
                .bind(&rule_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(after_missing, Some(claimed_at));

        // 2. Inject a DB error during the cooldown rollback UPDATE via a rule-scoped PG trigger:
        //    proves BOTH statements share ONE SQL transaction — the event row MUST roll back
        //    to `pending` when cooldown restoration fails, and the DB error MUST propagate!
        let trig_fn = format!("fail_rule_rb_{}", &rule_id[..8]);
        let trig_name = format!("trg_fail_rb_{}", &rule_id[..8]);
        sqlx::query(&format!(
            "CREATE OR REPLACE FUNCTION {trig_fn}() RETURNS trigger AS $$
             BEGIN
                 IF NEW.id = '{rule_id}' THEN
                     RAISE EXCEPTION 'simulated rollback write failure';
                 END IF;
                 RETURN NEW;
             END;
             $$ LANGUAGE plpgsql"
        ))
        .execute(&pool)
        .await
        .expect("create trigger fn");
        sqlx::query(&format!(
            "CREATE TRIGGER {trig_name}
             BEFORE UPDATE ON unified_alert_rules
             FOR EACH ROW EXECUTE FUNCTION {trig_fn}()"
        ))
        .execute(&pool)
        .await
        .expect("create trigger");

        let db_err = finalize_unified_alert_delivery_tx(
            &pool,
            &event_id,
            &rule_id,
            claimed_at,
            Some(prev_fired),
            "failed",
            Some("all channels down"),
            true,
        )
        .await;
        // Clean up trigger immediately regardless of assertions.
        let _ = sqlx::query(&format!(
            "DROP TRIGGER IF EXISTS {trig_name} ON unified_alert_rules"
        ))
        .execute(&pool)
        .await;
        let _ = sqlx::query(&format!("DROP FUNCTION IF EXISTS {trig_fn}()"))
            .execute(&pool)
            .await;

        assert!(
            db_err.is_err(),
            "DB failure during cooldown restoration MUST propagate (never let _ = ...)"
        );
        let ev_status_after_abort: String =
            sqlx::query_scalar("SELECT delivery_status FROM unified_alert_events WHERE id = $1")
                .bind(&event_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            ev_status_after_abort, "pending",
            "event update MUST roll back atomically when cooldown rollback fails in the same tx"
        );

        // 3. Clean atomic commit: persists delivery_status='failed' AND restores last_fired_at=prev_fired (1 row)!
        let restored = finalize_unified_alert_delivery_tx(
            &pool,
            &event_id,
            &rule_id,
            claimed_at,
            Some(prev_fired),
            "failed",
            Some("all channels down"),
            true,
        )
        .await
        .expect("atomic finalize succeeds");
        assert_eq!(restored, 1, "CAS cooldown rollback must affect exactly 1 row");

        let (ev_st, ev_err): (String, Option<String>) = sqlx::query_as(
            "SELECT delivery_status, delivery_error FROM unified_alert_events WHERE id = $1",
        )
        .bind(&event_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(ev_st, "failed");
        assert_eq!(ev_err.as_deref(), Some("all channels down"));

        let restored_fired: Option<DbDateTime> =
            sqlx::query_scalar("SELECT last_fired_at FROM unified_alert_rules WHERE id = $1")
                .bind(&rule_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(restored_fired, Some(prev_fired));

        // 4. CAS mismatch (rule's last_fired_at already changed) returns Ok(0) without clobbering!
        let restored_cas_miss = finalize_unified_alert_delivery_tx(
            &pool,
            &event_id,
            &rule_id,
            claimed_at, // stale claimed_at != prev_fired
            None,
            "failed",
            Some("stale retry"),
            true,
        )
        .await
        .expect("CAS miss still commits event cleanly");
        assert_eq!(restored_cas_miss, 0, "stale CAS must not clobber newer last_fired_at");
        let preserved_fired: Option<DbDateTime> =
            sqlx::query_scalar("SELECT last_fired_at FROM unified_alert_rules WHERE id = $1")
                .bind(&rule_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(preserved_fired, Some(prev_fired));

        pool.close().await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS \"{iso_db}\""))
            .execute(&admin_pool)
            .await;
    }

    #[test]
    fn ssh_completion_trigger_suppresses_never_and_zero_duration_disabled_custom_policy() {
        use meshharbor_node_core::session::NotifyPolicy;

        // NotifyPolicy::Never MUST suppress both long tasks and non-zero exits.
        assert_eq!(
            evaluate_ssh_completion_trigger(&NotifyPolicy::Never, 300_000, Some(1)),
            None
        );
        assert_eq!(
            evaluate_ssh_completion_trigger(&NotifyPolicy::Never, 300_000, Some(0)),
            None
        );

        // Board C P2 #1: Custom { min_duration_secs: 0, on_nonzero_exit: false } MUST NEVER
        // match every command!
        let disabled_custom = NotifyPolicy::Custom {
            min_duration_secs: 0,
            on_nonzero_exit: false,
        };
        assert_eq!(
            evaluate_ssh_completion_trigger(&disabled_custom, 0, Some(0)),
            None
        );
        assert_eq!(
            evaluate_ssh_completion_trigger(&disabled_custom, 600_000, Some(1)),
            None
        );

        // Custom with min_duration_secs = 0 and on_nonzero_exit = true alerts ONLY on nonzero exit.
        let nonzero_only = NotifyPolicy::Custom {
            min_duration_secs: 0,
            on_nonzero_exit: true,
        };
        assert_eq!(
            evaluate_ssh_completion_trigger(&nonzero_only, 120_000, Some(0)),
            None
        );
        assert_eq!(
            evaluate_ssh_completion_trigger(&nonzero_only, 50, Some(2)),
            Some(AlertRuleKind::SshTaskNonzeroExit)
        );
    }
}
