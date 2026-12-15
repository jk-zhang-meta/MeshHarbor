// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-85 P3 — remote screen-recording activity (`recording_activity`).
//!
//! What a device REPORTS about a recording made from a remote-control
//! session: the host's answer to the just-in-time prompt, the start, the stop
//! (size, length, why), a download. The same split `ssh_activity` makes
//! against `ssh_audit`:
//!
//! | | `remote_audit` (`SessionRequested`) | `recording_activity` |
//! |---|---|---|
//! | written by | the SERVER, from its own decision | the DEVICE, reporting |
//! | authority | authoritative | a claim by a host that may be compromised |
//! | answers | was `RECORD` granted, and if not why | what the host then did with it |
//!
//! Correlate on `session_id`. ⚠️ No rows is not proof that nothing was
//! recorded — a compromised host can stay silent; the grant in `remote_audit`
//! is what survives it. Never content: the recording itself stays on the
//! device. Rows expire after 90 days via the retention sweeper
//! (`crates/db/src/retention.rs`).

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::RecordingActivityEvent;

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

fn row_to_event(row: PgRow) -> DaoResult<RecordingActivityEvent> {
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
    let mut event: RecordingActivityEvent = PgDaoHelpers::from_jsonb(payload)?;
    event.id = Some(id);
    event.tenant_id = tenant_id;
    event.agent_id = agent_id;
    event.session_id = session_id;
    event.at = at;
    Ok(event)
}

pub struct RecordingActivityDao {
    db: Database,
}

impl RecordingActivityDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, event: RecordingActivityEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        let mut stored = event;
        stored.id = Some(id);
        let payload = PgDaoHelpers::to_jsonb(&stored)?;

        sqlx::query(
            "INSERT INTO recording_activity (id, tenant_id, agent_id, session_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(stored.tenant_id)
        .bind(stored.agent_id)
        .bind(stored.session_id)
        .bind(stored.at)
        .bind(&payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// "What was recorded on this machine?" Newest first, `id` breaking a
    /// tie in one millisecond (the hub records each claim as it arrives, so
    /// `id` order is arrival order).
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<RecordingActivityEvent>> {
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM recording_activity WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, session_id, at, payload \
             FROM recording_activity \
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
