// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Remote-config audit log (`config_audit`).
//!
//! Every desired-config write lands here — granted or refused. The refused
//! rows are the point: an admin probing which devices they can open exec on
//! should not be able to do so without leaving a trace.
//!
//! ⚠️ A row records what was **asked for**, never what the device did. The
//! device may be offline, may not have opted in via `remote_config_enabled`,
//! and is free to refuse — so these rows cannot answer "does this device have
//! exec on?". Only the device's own heartbeat can. Same discipline as
//! `ssh_audit`, which records the decision and not the session.
//!
//! Writes are best-effort and must never gate the request; the caller logs a
//! failed insert and proceeds. Retention (90 days) is enforced by
//! `crates/db/src/retention.rs`.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{ConfigAuditEvent, DesiredConfig};
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

pub struct ConfigAuditDao {
    db: Database,
}

impl ConfigAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Record one decision. `denied` carries the refusal's wire string, or
    /// `None` when the write was allowed — both arms come through here so a
    /// new refusal cannot forget to audit itself.
    pub async fn record(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        user_id: ObjectId,
        requested: &DesiredConfig,
        denied: Option<&str>,
    ) -> DaoResult<ObjectId> {
        let id = ObjectId::new();
        let at = meshharbor_id::now_ms_truncated();
        let requested_json = PgDaoHelpers::to_jsonb(requested)?;

        sqlx::query(
            "INSERT INTO config_audit \
             (id, tenant_id, agent_id, user_id, at, requested, denied) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(user_id)
        .bind(at)
        .bind(requested_json)
        .bind(denied)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Org-wide, newest first.
    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        pagination: &PaginationParams,
    ) -> DaoResult<PaginatedResult<ConfigAuditEvent>> {
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM config_audit WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, requested, denied \
             FROM config_audit \
             WHERE tenant_id = $1 \
             ORDER BY at DESC, id DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(pagination.limit())
        .bind(pagination.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = rows
            .iter()
            .map(row_to_event)
            .collect::<DaoResult<Vec<_>>>()?;
        let total_u64 = u64::try_from(total).unwrap_or(0);
        let per_page = pagination.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total: total_u64,
            page: pagination.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total_u64, per_page),
        })
    }

    /// "Who has been changing this device's config?", newest first.
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        pagination: &PaginationParams,
    ) -> DaoResult<PaginatedResult<ConfigAuditEvent>> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM config_audit WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, requested, denied \
             FROM config_audit \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY at DESC, id DESC \
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(pagination.limit())
        .bind(pagination.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = rows
            .iter()
            .map(row_to_event)
            .collect::<DaoResult<Vec<_>>>()?;
        let total_u64 = u64::try_from(total).unwrap_or(0);
        let per_page = pagination.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total: total_u64,
            page: pagination.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total_u64, per_page),
        })
    }
}

fn row_to_event(row: &PgRow) -> DaoResult<ConfigAuditEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
    let user_id: ObjectId = row.try_get("user_id").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let requested_val: serde_json::Value = row.try_get("requested").map_err(map_pg_err)?;
    let requested: DesiredConfig = PgDaoHelpers::from_jsonb(requested_val)?;
    let denied: Option<String> = row.try_get("denied").map_err(map_pg_err)?;

    Ok(ConfigAuditEvent {
        id: Some(id),
        tenant_id,
        agent_id,
        user_id,
        at,
        requested,
        denied,
    })
}
