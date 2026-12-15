// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-92 P7 — the permanent keep-busy history (`keep_busy_events`).
//!
//! One table, two sources, told apart by `source` and never merged in
//! the reader's mind: `server` rows are the server's own decisions (an
//! admin's change to the org's policy, written from the settings route);
//! `device` rows are CLAIMS a device made on its heartbeat, derived from two
//! consecutive briefs. The split is the one `ssh_audit` / `ssh_activity`
//! make with two tables.
//!
//! **No TTL, by decision** (operator, 2026-10-11: "permanent history").
//!
//! Writes are best-effort for the heartbeat path: a failed insert is logged
//! by the caller and the heartbeat goes on. Every read is tenant-scoped —
//! an `agent_id` alone is never a key (CLAUDE.md, Security Baseline).

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::KeepBusyEvent;
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoResult, PgDaoHelpers, map_pg_err};

pub struct KeepBusyEventDao {
    db: Database,
}

/// The most rows one listing hands back; the route clamps to it.
pub const MAX_LIMIT: i64 = 200;

impl KeepBusyEventDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, mut event: KeepBusyEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        event.id = Some(id);
        let payload = PgDaoHelpers::to_jsonb(&event)?;

        sqlx::query(
            "INSERT INTO keep_busy_events (id, tenant_id, agent_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(event.tenant_id)
        .bind(event.agent_id)
        .bind(event.at)
        .bind(payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Newest first, within ONE tenant: optionally one device's, optionally
    /// only rows strictly older than `before` (the cursor for "load more"),
    /// at most `limit` (clamped to `1..=MAX_LIMIT`).
    pub async fn list(
        &self,
        tenant_id: ObjectId,
        agent_id: Option<ObjectId>,
        before: Option<DateTime<Utc>>,
        limit: i64,
    ) -> DaoResult<Vec<KeepBusyEvent>> {
        let clamped = limit.clamp(1, MAX_LIMIT);
        let rows = match (agent_id, before) {
            (Some(aid), Some(before_ts)) => sqlx::query(
                "SELECT id, tenant_id, agent_id, at, payload \
                 FROM keep_busy_events \
                 WHERE tenant_id = $1 AND agent_id = $2 AND at < $3 \
                 ORDER BY at DESC, id DESC \
                 LIMIT $4",
            )
            .bind(tenant_id)
            .bind(aid)
            .bind(before_ts)
            .bind(clamped)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?,
            (Some(aid), None) => sqlx::query(
                "SELECT id, tenant_id, agent_id, at, payload \
                 FROM keep_busy_events \
                 WHERE tenant_id = $1 AND agent_id = $2 \
                 ORDER BY at DESC, id DESC \
                 LIMIT $3",
            )
            .bind(tenant_id)
            .bind(aid)
            .bind(clamped)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?,
            (None, Some(before_ts)) => sqlx::query(
                "SELECT id, tenant_id, agent_id, at, payload \
                 FROM keep_busy_events \
                 WHERE tenant_id = $1 AND at < $2 \
                 ORDER BY at DESC, id DESC \
                 LIMIT $3",
            )
            .bind(tenant_id)
            .bind(before_ts)
            .bind(clamped)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?,
            (None, None) => sqlx::query(
                "SELECT id, tenant_id, agent_id, at, payload \
                 FROM keep_busy_events \
                 WHERE tenant_id = $1 \
                 ORDER BY at DESC, id DESC \
                 LIMIT $2",
            )
            .bind(tenant_id)
            .bind(clamped)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?,
        };

        rows.iter().map(row_to_event).collect()
    }

    /// The newest row about ONE device (device rows are the only ones that
    /// carry an `agent_id`), for the heartbeat path's restart dedupe.
    pub async fn latest_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) -> DaoResult<Option<KeepBusyEvent>> {
        let row = sqlx::query(
            "SELECT id, tenant_id, agent_id, at, payload \
             FROM keep_busy_events \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY at DESC, id DESC \
             LIMIT 1",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        row.as_ref().map(row_to_event).transpose()
    }
}

fn row_to_event(row: &PgRow) -> DaoResult<KeepBusyEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent_id: Option<ObjectId> = row.try_get("agent_id").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;

    let mut ev: KeepBusyEvent = PgDaoHelpers::from_jsonb(payload)?;
    ev.id = Some(id);
    ev.tenant_id = tenant_id;
    ev.agent_id = agent_id;
    ev.at = at;
    Ok(ev)
}
