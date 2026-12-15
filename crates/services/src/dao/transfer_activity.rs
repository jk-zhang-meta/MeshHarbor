// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-101 P3 — clipboard and file traffic the devices report for remote
//! sessions (`transfer_activity`). A claim, kept beside `remote_audit`'s
//! decision; see [`TransferActivityEvent`].

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::TransferActivityEvent;

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

fn row_to_event(row: PgRow) -> DaoResult<TransferActivityEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
    let session_id: ObjectId = row.try_get("session_id").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let mut payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("_id".to_string(), serde_json::to_value(id)?);
        obj.insert("tenant_id".to_string(), serde_json::to_value(tenant_id)?);
        obj.insert("agent_id".to_string(), serde_json::to_value(agent_id)?);
        obj.insert("session_id".to_string(), serde_json::to_value(session_id)?);
        obj.insert("at".to_string(), serde_json::to_value(at)?);
    }
    let mut event: TransferActivityEvent = PgDaoHelpers::from_jsonb(payload)?;
    event.id = Some(id);
    event.tenant_id = tenant_id;
    event.agent_id = agent_id;
    event.session_id = session_id;
    event.at = at;
    Ok(event)
}

pub struct TransferActivityDao {
    db: Database,
}

impl TransferActivityDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Keep one sample's rows via a single PostgreSQL `UNNEST` bulk `INSERT`.
    pub async fn record_many(&self, events: &[TransferActivityEvent]) -> DaoResult<()> {
        if events.is_empty() {
            return Ok(());
        }

        let mut ids = Vec::with_capacity(events.len());
        let mut tenant_ids = Vec::with_capacity(events.len());
        let mut agent_ids = Vec::with_capacity(events.len());
        let mut session_ids = Vec::with_capacity(events.len());
        let mut ats = Vec::with_capacity(events.len());
        let mut payloads = Vec::with_capacity(events.len());

        for event in events {
            let id = event.id.unwrap_or_else(ObjectId::new);
            let mut stored = event.clone();
            stored.id = Some(id);
            let payload = PgDaoHelpers::to_jsonb(&stored)?;

            ids.push(id);
            tenant_ids.push(stored.tenant_id);
            agent_ids.push(stored.agent_id);
            session_ids.push(stored.session_id);
            ats.push(stored.at);
            payloads.push(payload);
        }

        sqlx::query(
            "INSERT INTO transfer_activity (id, tenant_id, agent_id, session_id, at, payload) \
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
        .bind(&tenant_ids)
        .bind(&agent_ids)
        .bind(&session_ids)
        .bind(&ats)
        .bind(&payloads)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(())
    }

    /// "What crossed the clipboard and file channels of this machine?"
    /// Newest first, `id` breaking a tie in one millisecond: a report's rows
    /// go in as one ordered insert, so `id` order is arrival order.
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<TransferActivityEvent>> {
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM transfer_activity WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, session_id, at, payload \
             FROM transfer_activity \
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
