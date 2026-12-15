// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{AuditKind, RemoteAuditEvent};

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

fn row_to_event(row: PgRow) -> DaoResult<RemoteAuditEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let event_val: serde_json::Value = row.try_get("event").map_err(map_pg_err)?;
    let event: AuditKind = PgDaoHelpers::from_jsonb(event_val)?;
    Ok(RemoteAuditEvent {
        id: Some(id),
        session_id: row.try_get("session_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        at: row.try_get("at").map_err(map_pg_err)?,
        event,
    })
}

pub struct RemoteAuditDao {
    db: Database,
}

impl RemoteAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, event: &RemoteAuditEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        let event_json = PgDaoHelpers::to_jsonb(&event.event)?;
        sqlx::query(
            "INSERT INTO remote_audit (id, session_id, agent_id, tenant_id, at, event) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(event.session_id)
        .bind(event.agent_id)
        .bind(event.tenant_id)
        .bind(event.at)
        .bind(&event_json)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(id)
    }

    /// Bulk-insert audit events in a single PostgreSQL `UNNEST` statement.
    pub async fn record_many(&self, events: &[RemoteAuditEvent]) -> DaoResult<()> {
        if events.is_empty() {
            return Ok(());
        }

        let mut ids = Vec::with_capacity(events.len());
        let mut session_ids = Vec::with_capacity(events.len());
        let mut agent_ids = Vec::with_capacity(events.len());
        let mut tenant_ids = Vec::with_capacity(events.len());
        let mut ats: Vec<DateTime<Utc>> = Vec::with_capacity(events.len());
        let mut event_jsons = Vec::with_capacity(events.len());

        for event in events {
            ids.push(event.id.unwrap_or_else(ObjectId::new));
            session_ids.push(event.session_id);
            agent_ids.push(event.agent_id);
            tenant_ids.push(event.tenant_id);
            ats.push(event.at);
            event_jsons.push(PgDaoHelpers::to_jsonb(&event.event)?);
        }

        sqlx::query(
            "INSERT INTO remote_audit (id, session_id, agent_id, tenant_id, at, event) \
             SELECT * FROM UNNEST( \
                 $1::text[], \
                 $2::text[], \
                 $3::text[], \
                 $4::text[], \
                 $5::timestamptz[], \
                 $6::jsonb[] \
             )",
        )
        .bind(&ids)
        .bind(&session_ids)
        .bind(&agent_ids)
        .bind(&tenant_ids)
        .bind(&ats)
        .bind(&event_jsons)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(())
    }

    pub async fn list_for_session(
        &self,
        session_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<RemoteAuditEvent>> {
        let total_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM remote_audit WHERE session_id = $1")
                .bind(session_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, session_id, agent_id, tenant_id, at, event \
             FROM remote_audit \
             WHERE session_id = $1 \
             ORDER BY at ASC \
             LIMIT $2 OFFSET $3",
        )
        .bind(session_id)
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

    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<RemoteAuditEvent>> {
        let total_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM remote_audit WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, session_id, agent_id, tenant_id, at, event \
             FROM remote_audit \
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
}
