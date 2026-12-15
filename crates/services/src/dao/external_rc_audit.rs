// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-52 cross-org remote access — the decision log (`external_rc_audit`).
//!
//! Every decision the server takes about letting someone OUTSIDE the org onto
//! a device lands here, granted or refused. The refused rows are the point, as
//! in `ssh_audit`: an admin probing which devices they can open to outsiders
//! should not be able to do it silently, and an operator asking "why can my
//! contractor not connect?" has exactly one place to look.
//!
//! ⚠️ A row is the SERVER's own decision, and it is authoritative. It is not a
//! record of the session: the server's involvement ends when it says yes, and
//! the session then rides a path the server never observes. Same discipline as
//! `ssh_audit` — and the same reason there is no duration, no outcome and no
//! content here, and never will be.
//!
//! Writes are best-effort and must never gate a request; the caller logs a
//! failed insert loudly and proceeds. Retention (90 days) is enforced by
//! `crates/db/src/retention.rs`.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::ExternalRcAuditEvent;
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

pub struct ExternalRcAuditDao {
    db: Database,
}

impl ExternalRcAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, mut event: ExternalRcAuditEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        event.id = Some(id);
        let payload = PgDaoHelpers::to_jsonb(&event)?;

        sqlx::query(
            "INSERT INTO external_rc_audit (id, tenant_id, agent_id, user_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(event.tenant_id)
        .bind(event.agent_id)
        .bind(event.user_id)
        .bind(event.at)
        .bind(payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Org-wide "who has been opening my fleet to outsiders?", newest first.
    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<ExternalRcAuditEvent>> {
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM external_rc_audit WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM external_rc_audit \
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

    /// Per-device history, newest first — "when was this machine opened up,
    /// and by whom?"
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<ExternalRcAuditEvent>> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM external_rc_audit WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, user_id, at, payload \
             FROM external_rc_audit \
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
}

fn build_page(
    rows: Vec<PgRow>,
    total: i64,
    params: &PaginationParams,
) -> DaoResult<PaginatedResult<ExternalRcAuditEvent>> {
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

fn row_to_event(row: &PgRow) -> DaoResult<ExternalRcAuditEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
    let user_id: Option<ObjectId> = row.try_get("user_id").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;

    let mut ev: ExternalRcAuditEvent = PgDaoHelpers::from_jsonb(payload)?;
    ev.id = Some(id);
    ev.tenant_id = tenant_id;
    ev.agent_id = agent_id;
    if let Some(uid) = user_id {
        ev.user_id = uid;
    }
    ev.at = at;
    Ok(ev)
}
