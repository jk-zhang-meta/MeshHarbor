// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Fleet-RPC audit log (`exec_audit`).
//!
//! Every exec ATTEMPT lands here — allowed or denied. A refused command is the
//! interesting one: without a row, someone probing which devices will run
//! things for them leaves no trace at all.
//!
//! Writes are best-effort and must never gate the command itself; the caller
//! logs a failed insert and proceeds. Retention is enforced by
//! `crates/db/src/retention.rs`.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::ExecAuditEvent;
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

#[derive(Clone)]
pub struct ExecAuditDao {
    db: Database,
}

impl ExecAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, mut event: ExecAuditEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        event.id = Some(id);
        let attempt_uuid = event
            .attempt_id
            .as_deref()
            .and_then(|raw| uuid::Uuid::parse_str(raw).ok());
        let payload = PgDaoHelpers::to_jsonb_sanitized(&event)?;

        sqlx::query(
            "INSERT INTO exec_audit (id, tenant_id, agent_id, user_id, at, payload, attempt_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(event.tenant_id)
        .bind(event.agent_id)
        .bind(event.user_id)
        .bind(event.at)
        .bind(payload)
        .bind(attempt_uuid)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Look up the audit record linked to a durable fleet exec `attempt_id`.
    pub async fn find_by_attempt_id(
        &self,
        tenant_id: ObjectId,
        attempt_id: uuid::Uuid,
    ) -> DaoResult<Option<ExecAuditEvent>> {
        let row = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload, attempt_id \
             FROM exec_audit \
             WHERE tenant_id = $1 AND attempt_id = $2 \
             ORDER BY at DESC, id DESC \
             LIMIT 1",
        )
        .bind(tenant_id)
        .bind(attempt_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        row.as_ref().map(row_to_event).transpose()
    }

    /// Org-wide "what ran on my fleet?", newest first.
    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<ExecAuditEvent>> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM exec_audit WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM exec_audit \
             WHERE tenant_id = $1 \
             ORDER BY at DESC, id DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        build_page(rows, total, params)
    }

    /// Per-device console history, newest first.
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<ExecAuditEvent>> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM exec_audit WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM exec_audit \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY at DESC, id DESC \
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        build_page(rows, total, params)
    }

    /// "What did this person run?" — where an incident review actually starts.
    pub async fn list_for_user(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<ExecAuditEvent>> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM exec_audit WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM exec_audit \
             WHERE tenant_id = $1 AND user_id = $2 \
             ORDER BY at DESC, id DESC \
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        build_page(rows, total, params)
    }
}

fn build_page(
    rows: Vec<PgRow>,
    total: i64,
    params: &PaginationParams,
) -> DaoResult<PaginatedResult<ExecAuditEvent>> {
    let items = rows
        .iter()
        .map(row_to_event)
        .collect::<DaoResult<Vec<_>>>()?;
    let total_u64 = u64::try_from(total).unwrap_or(0);
    let per_page = params.clamped_per_page();
    Ok(PaginatedResult {
        items,
        total: total_u64,
        page: params.page.max(1),
        per_page,
        total_pages: PgDaoHelpers::total_pages(total_u64, per_page),
    })
}

fn row_to_event(row: &PgRow) -> DaoResult<ExecAuditEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
    let user_id: ObjectId = row.try_get("user_id").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;

    let mut ev: ExecAuditEvent = PgDaoHelpers::from_jsonb(payload)?;
    ev.id = Some(id);
    ev.tenant_id = tenant_id;
    ev.agent_id = agent_id;
    ev.user_id = user_id;
    ev.at = at;
    Ok(ev)
}
