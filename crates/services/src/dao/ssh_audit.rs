// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor-SSH audit log (`ssh_audit`).
//!
//! Every session REQUEST lands here — granted or refused. The refused rows are
//! the point: without them, someone probing which devices will let them in
//! leaves no trace at all.
//!
//! What this log can and cannot answer is set by the architecture, not by
//! effort. The server hands back an address and a grant and then steps out of
//! the way — the session rides the overlay directly and the server never sees
//! it. So these rows record the DECISION (who asked, for which device, as
//! which account, allowed or refused) and never the session's content,
//! duration or outcome. See [`SshAuditEvent`].
//!
//! Writes are best-effort and must never gate the request; the caller logs a
//! failed insert and proceeds. Rows expire after 90 days via the retention
//! sweeper (`crates/db/src/retention.rs`), matching `exec_audit` / `remote_audit`.

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{SshAuditEvent, SshDenyReason};

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

// Keep the stored enum readable by 7.15 during a rolling upgrade or rollback.
// Older readers ignore the optional detail. Only these exact refinements can
// replace a persisted refusal, never a grant or a different denial.
fn refusal_detail(reason: SshDenyReason) -> bool {
    matches!(
        reason,
        SshDenyReason::InviteCleanupPending
            | SshDenyReason::ManagementSourceDenied
            | SshDenyReason::SshPolicyRecheck
    )
}

fn row_to_event(row: PgRow) -> DaoResult<SshAuditEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
    let user_id: ObjectId = row.try_get("user_id").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let mut payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("_id".to_string(), serde_json::to_value(id)?);
        obj.insert("tenant_id".to_string(), serde_json::to_value(tenant_id)?);
        obj.insert("agent_id".to_string(), serde_json::to_value(agent_id)?);
        obj.insert("user_id".to_string(), serde_json::to_value(user_id)?);
        obj.insert("at".to_string(), serde_json::to_value(at)?);
    }
    let detail = payload
        .get("denial_detail")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .filter(|r| refusal_detail(*r));
    let mut event: SshAuditEvent = PgDaoHelpers::from_jsonb(payload)?;
    if event.denied == Some(SshDenyReason::CallerNotAllowed) && detail.is_some() {
        event.denied = detail;
    }
    event.id = Some(id);
    event.tenant_id = tenant_id;
    event.agent_id = agent_id;
    event.user_id = user_id;
    event.at = at;
    Ok(event)
}

pub struct SshAuditDao {
    db: Database,
}

impl SshAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, event: SshAuditEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        let mut stored = event;
        stored.id = Some(id);
        let mut payload = PgDaoHelpers::to_jsonb(&stored)?;
        if let Some(reason) = stored.denied.filter(|r| refusal_detail(*r)) {
            payload["denied"] = serde_json::to_value(SshDenyReason::CallerNotAllowed)?;
            payload["denial_detail"] = serde_json::to_value(reason)?;
        }

        sqlx::query(
            "INSERT INTO ssh_audit (id, tenant_id, agent_id, user_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(stored.tenant_id)
        .bind(stored.agent_id)
        .bind(stored.user_id)
        .bind(stored.at)
        .bind(&payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Org-wide "who has been opening sessions on my fleet?", newest first.
    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<SshAuditEvent>> {
        let total_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM ssh_audit WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM ssh_audit \
             WHERE tenant_id = $1 \
             ORDER BY at DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = rows
            .into_iter()
            .map(row_to_event)
            .collect::<DaoResult<Vec<_>>>()?;
        let total = u64::try_from(total_i64).unwrap_or(0);
        let per_page = params.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// Per-device history, newest first — "who has been on this machine?"
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<SshAuditEvent>> {
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ssh_audit WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM ssh_audit \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY at DESC \
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = rows
            .into_iter()
            .map(row_to_event)
            .collect::<DaoResult<Vec<_>>>()?;
        let total = u64::try_from(total_i64).unwrap_or(0);
        let per_page = params.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// "Where did this person get a shell?" — where an incident review starts.
    pub async fn list_for_user(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<SshAuditEvent>> {
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ssh_audit WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM ssh_audit \
             WHERE tenant_id = $1 AND user_id = $2 \
             ORDER BY at DESC \
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = rows
            .into_iter()
            .map(row_to_event)
            .collect::<DaoResult<Vec<_>>>()?;
        let total = u64::try_from(total_i64).unwrap_or(0);
        let per_page = params.clamped_per_page();
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }
}
