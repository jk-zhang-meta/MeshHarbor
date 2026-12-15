// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! DAO for the `agent_logs` PostgreSQL table — rc.58.
//!
//! Backs the centralized log-collection feature. Uploaders (agent
//! worker, browser, install wizard) POST a batch to the API; the
//! route handler authenticates, validates, then calls
//! [`AgentLogDao::record_batch`] (or [`AgentLogDao::record_batches`]
//! for bulk inserts). Admin UI reads via tenant-scoped listing methods.
//!
//! Retention is managed by the centralized PostgreSQL retention sweeper
//! in `crates/db/src/retention.rs`.

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    models::{AgentLogBatch, LogLine, LogSource},
    sqlx,
};
use meshharbor_id::ObjectId;
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

pub struct AgentLogDao {
    db: Database,
}

impl AgentLogDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Persist one batch. `created_at` is server-stamped by the
    /// caller. Returns the inserted record's ObjectId.
    pub async fn record_batch(&self, batch: AgentLogBatch) -> DaoResult<ObjectId> {
        let id = batch.id.unwrap_or_else(ObjectId::new);
        let line_count = i32::try_from(batch.line_count).unwrap_or(i32::MAX);
        let lines_json = PgDaoHelpers::to_jsonb(&batch.lines)?;

        sqlx::query(
            "INSERT INTO agent_logs \
             (id, tenant_id, source, agent_id, user_id, session_id, \
              host_id_hash, agent_version, line_count, created_at, lines) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(id)
        .bind(batch.tenant_id)
        .bind(batch.source.as_str())
        .bind(batch.agent_id)
        .bind(batch.user_id)
        .bind(batch.session_id.as_deref())
        .bind(batch.host_id_hash.as_deref())
        .bind(batch.agent_version.as_deref())
        .bind(line_count)
        .bind(batch.created_at)
        .bind(lines_json)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Bulk-insert multiple log batches in a single PostgreSQL `UNNEST` round trip.
    pub async fn record_batches(&self, batches: &[AgentLogBatch]) -> DaoResult<Vec<ObjectId>> {
        if batches.is_empty() {
            return Ok(Vec::new());
        }

        let mut ids = Vec::with_capacity(batches.len());
        let mut tenant_ids = Vec::with_capacity(batches.len());
        let mut sources = Vec::with_capacity(batches.len());
        let mut agent_ids = Vec::with_capacity(batches.len());
        let mut user_ids = Vec::with_capacity(batches.len());
        let mut session_ids = Vec::with_capacity(batches.len());
        let mut host_id_hashes = Vec::with_capacity(batches.len());
        let mut agent_versions = Vec::with_capacity(batches.len());
        let mut line_counts = Vec::with_capacity(batches.len());
        let mut created_ats = Vec::with_capacity(batches.len());
        let mut lines_jsons = Vec::with_capacity(batches.len());

        for batch in batches {
            ids.push(batch.id.unwrap_or_else(ObjectId::new));
            tenant_ids.push(batch.tenant_id);
            sources.push(batch.source.as_str());
            agent_ids.push(batch.agent_id);
            user_ids.push(batch.user_id);
            session_ids.push(batch.session_id.as_deref());
            host_id_hashes.push(batch.host_id_hash.as_deref());
            agent_versions.push(batch.agent_version.as_deref());
            line_counts.push(i32::try_from(batch.line_count).unwrap_or(i32::MAX));
            created_ats.push(batch.created_at);
            lines_jsons.push(PgDaoHelpers::to_jsonb(&batch.lines)?);
        }

        sqlx::query(
            "INSERT INTO agent_logs \
             (id, tenant_id, source, agent_id, user_id, session_id, \
              host_id_hash, agent_version, line_count, created_at, lines) \
             SELECT * FROM UNNEST(\
                 $1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], \
                 $7::text[], $8::text[], $9::int4[], $10::timestamptz[], $11::jsonb[]\
             )",
        )
        .bind(&ids)
        .bind(&tenant_ids)
        .bind(&sources)
        .bind(&agent_ids)
        .bind(&user_ids)
        .bind(&session_ids)
        .bind(&host_id_hashes)
        .bind(&agent_versions)
        .bind(&line_counts)
        .bind(&created_ats)
        .bind(&lines_jsons)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(ids)
    }

    /// List the most-recent batches for an agent in a tenant. Sorted by
    /// `created_at` desc. Tenant-scoping is mandatory — the query
    /// filters BOTH `tenant_id` AND `agent_id` so a cross-tenant call
    /// returns an empty Vec rather than another tenant's data.
    pub async fn list_recent_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        limit: i64,
    ) -> DaoResult<Vec<AgentLogBatch>> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, source, agent_id, user_id, session_id, \
                    host_id_hash, agent_version, line_count, created_at, lines \
             FROM agent_logs \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY created_at DESC, id DESC \
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(limit.max(0))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        decode_rows(rows)
    }

    /// Variant for `source = "browser"` batches (no agent_id; scoped
    /// by user_id within the tenant). Used by the future admin UI's
    /// "user's recent viewer activity" panel.
    pub async fn list_recent_for_user(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        limit: i64,
    ) -> DaoResult<Vec<AgentLogBatch>> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, source, agent_id, user_id, session_id, \
                    host_id_hash, agent_version, line_count, created_at, lines \
             FROM agent_logs \
             WHERE tenant_id = $1 AND user_id = $2 \
             ORDER BY created_at DESC, id DESC \
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(limit.max(0))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        decode_rows(rows)
    }

    /// Drill-down: batches matching a specific `session_id` across
    /// sources. Useful when investigating a single remote-control
    /// session — pulls both agent and browser batches that carried
    /// the same session hex.
    pub async fn list_for_session(
        &self,
        tenant_id: ObjectId,
        session_id: &str,
        limit: i64,
    ) -> DaoResult<Vec<AgentLogBatch>> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, source, agent_id, user_id, session_id, \
                    host_id_hash, agent_version, line_count, created_at, lines \
             FROM agent_logs \
             WHERE tenant_id = $1 AND session_id = $2 \
             ORDER BY created_at DESC, id DESC \
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(session_id)
        .bind(limit.max(0))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        decode_rows(rows)
    }

    /// Source-filtered listing — admin UI uses this when the operator
    /// picks "show only `installer` logs". Tenant-scoped.
    pub async fn list_by_source(
        &self,
        tenant_id: ObjectId,
        source: LogSource,
        limit: i64,
    ) -> DaoResult<Vec<AgentLogBatch>> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, source, agent_id, user_id, session_id, \
                    host_id_hash, agent_version, line_count, created_at, lines \
             FROM agent_logs \
             WHERE tenant_id = $1 AND source = $2 \
             ORDER BY created_at DESC, id DESC \
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(source.as_str())
        .bind(limit.max(0))
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        decode_rows(rows)
    }
}

fn decode_rows(rows: Vec<PgRow>) -> DaoResult<Vec<AgentLogBatch>> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_batch(&row)?);
    }
    Ok(out)
}

fn row_to_batch(row: &PgRow) -> DaoResult<AgentLogBatch> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let source_str: String = row.try_get("source").map_err(map_pg_err)?;
    let source = parse_log_source(&source_str)?;
    let agent_id: Option<ObjectId> = row.try_get("agent_id").map_err(map_pg_err)?;
    let user_id: Option<ObjectId> = row.try_get("user_id").map_err(map_pg_err)?;
    let session_id: Option<String> = row.try_get("session_id").map_err(map_pg_err)?;
    let host_id_hash: Option<String> = row.try_get("host_id_hash").map_err(map_pg_err)?;
    let agent_version: Option<String> = row.try_get("agent_version").map_err(map_pg_err)?;
    let line_count_i32: i32 = row.try_get("line_count").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let lines_val: serde_json::Value = row.try_get("lines").map_err(map_pg_err)?;
    let lines: Vec<LogLine> = PgDaoHelpers::from_jsonb(lines_val)?;

    Ok(AgentLogBatch {
        id: Some(id),
        tenant_id,
        source,
        agent_id,
        user_id,
        session_id,
        host_id_hash,
        agent_version,
        line_count: u32::try_from(line_count_i32).unwrap_or(0),
        created_at,
        lines,
    })
}

fn parse_log_source(s: &str) -> DaoResult<LogSource> {
    match s {
        "agent" => Ok(LogSource::Agent),
        "service" => Ok(LogSource::Service),
        "installer" => Ok(LogSource::Installer),
        "crash" => Ok(LogSource::Crash),
        "updater" => Ok(LogSource::Updater),
        "browser" => Ok(LogSource::Browser),
        other => Err(DaoError::Other(format!(
            "unknown agent_logs.source: {other:?}"
        ))),
    }
}
