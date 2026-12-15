// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! DAO for the `agent_crashes` PostgreSQL table.
//!
//! Backs the Task 9 crash-log feature. The agent's `crash_uploader`
//! POSTs an [`AgentCrashPayload`] to `/api/agent/crash`; the route
//! handler resolves `tenant_id` + `agent_id` from the agent JWT,
//! stamps `reported_at` from the server clock, and calls
//! [`AgentCrashDao::record`].
//!
//! Admin UI reads via [`AgentCrashDao::list_for_agent_in_tenant`]
//! which respects the tenant boundary so a cross-tenant query
//! returns an empty list rather than another tenant's data.
//!
//! Retention is managed by the centralized PostgreSQL retention sweeper
//! in `crates/db/src/retention.rs`.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{AgentCrashPayload, AgentCrashRecord, CrashReason};
use sqlx::Row;

use super::base::{DaoResult, PgDaoHelpers, map_pg_err};

pub struct AgentCrashDao {
    db: Database,
}

impl AgentCrashDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Persist a crash record. `tenant_id` + `agent_id` are resolved
    /// from the agent JWT by the route handler; `reported_at` is the
    /// server clock at ingest time. Returns the inserted record's
    /// ObjectId.
    pub async fn record(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        payload: AgentCrashPayload,
    ) -> DaoResult<ObjectId> {
        let id = ObjectId::new();
        let reported_at = meshharbor_id::now_ms_truncated();
        let crashed_at_unix = payload.crashed_at_unix;
        let reason = crash_reason_str(payload.reason);
        let payload_json = PgDaoHelpers::to_jsonb(&payload)?;

        sqlx::query(
            "INSERT INTO agent_crashes \
             (id, tenant_id, agent_id, reported_at, crashed_at_unix, reason, payload) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(reported_at)
        .bind(crashed_at_unix)
        .bind(reason)
        .bind(payload_json)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// List the most-recent N crash records for `agent_id` scoped to
    /// `tenant_id`. Sorted by `crashed_at_unix` desc so the latest
    /// crash is row 0 in the admin UI. Tenant-scoping is mandatory:
    /// the query filters on BOTH `tenant_id` AND `agent_id` so a
    /// cross-tenant call returns an empty Vec rather than another
    /// tenant's data (defence-in-depth against route-level mistakes).
    pub async fn list_for_agent_in_tenant(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        limit: i64,
    ) -> DaoResult<Vec<AgentCrashRecord>> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, reported_at, payload \
             FROM agent_crashes \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY crashed_at_unix DESC, id DESC \
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(limit.max(0))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
            let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
            let reported_at: DateTime<Utc> = row.try_get("reported_at").map_err(map_pg_err)?;
            let payload_val: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
            let payload: AgentCrashPayload = PgDaoHelpers::from_jsonb(payload_val)?;
            out.push(AgentCrashRecord {
                id: Some(id),
                tenant_id,
                agent_id,
                reported_at,
                payload,
            });
        }
        Ok(out)
    }
}

fn crash_reason_str(reason: CrashReason) -> &'static str {
    match reason {
        CrashReason::Panic => "panic",
        CrashReason::WatchdogStall => "watchdog_stall",
        CrashReason::SupervisorDetected => "supervisor_detected",
    }
}
