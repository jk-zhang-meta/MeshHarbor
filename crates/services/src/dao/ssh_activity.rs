// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor-SSH session activity (`ssh_activity`, P8).
//!
//! What a device REPORTS doing inside a session: the commands it ran, the
//! shells and SFTP subsystems it opened, the forwards it allowed or refused.
//!
//! Deliberately a different table from `ssh_audit`, and the distinction
//! is the whole point of the design:
//!
//! | | `ssh_audit` | `ssh_activity` |
//! |---|---|---|
//! | written by | the SERVER, from its own decision | the DEVICE, reporting |
//! | authority | authoritative | a claim by a host that may be compromised |
//! | answers | who was ALLOWED in | what they did once inside |
//!
//! Folding them together would leave a reader unable to tell which rows the
//! server stands behind. Correlate across the two on `grant_id`.
//!
//! ⚠️ **No rows is not proof of no activity.** Reporting is off by default
//! (`ssh_activity_log`), and a compromised host can simply stop talking. The
//! grant record in `ssh_audit` is what survives a lying device.
//!
//! Content is deliberately absent — no pty byte stream, no command output.
//! Recording those would ship whatever the operator typed, passwords included,
//! off the host; see `SshActivityEvent`. Writes are best-effort and must never
//! gate a session. Rows expire after 90 days via the retention sweeper
//! (`crates/db/src/retention.rs`).

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::SshActivityEvent;

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

fn row_to_event(row: PgRow) -> DaoResult<SshActivityEvent> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
    let grant_id: Option<String> = row.try_get("grant_id").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let mut payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("_id".to_string(), serde_json::to_value(id)?);
        obj.insert("tenant_id".to_string(), serde_json::to_value(tenant_id)?);
        obj.insert("agent_id".to_string(), serde_json::to_value(agent_id)?);
        match &grant_id {
            Some(g) => {
                obj.insert("grant_id".to_string(), serde_json::Value::String(g.clone()));
            }
            None => {
                obj.remove("grant_id");
            }
        }
        obj.insert("at".to_string(), serde_json::to_value(at)?);
    }
    let mut event: SshActivityEvent = PgDaoHelpers::from_jsonb(payload)?;
    event.id = Some(id);
    event.tenant_id = tenant_id;
    event.agent_id = agent_id;
    event.grant_id = grant_id;
    event.at = at;
    Ok(event)
}

pub struct SshActivityDao {
    db: Database,
}

impl SshActivityDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, event: SshActivityEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        let mut stored = event;
        stored.id = Some(id);
        let payload = PgDaoHelpers::to_jsonb(&stored)?;

        sqlx::query(
            "INSERT INTO ssh_activity (id, tenant_id, agent_id, grant_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(stored.tenant_id)
        .bind(stored.agent_id)
        .bind(&stored.grant_id)
        .bind(stored.at)
        .bind(&payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Org-wide feed, newest first.
    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<SshActivityEvent>> {
        let total_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM ssh_activity WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, grant_id, at, payload \
             FROM ssh_activity \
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

    /// "What has been run on this machine?"
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<SshActivityEvent>> {
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ssh_activity WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, grant_id, at, payload \
             FROM ssh_activity \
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

    /// Everything one session did — the join back from an `ssh_audit`
    /// decision row to what followed it.
    pub async fn list_for_grant(
        &self,
        tenant_id: ObjectId,
        grant_id: &str,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<SshActivityEvent>> {
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ssh_activity WHERE tenant_id = $1 AND grant_id = $2",
        )
        .bind(tenant_id)
        .bind(grant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, grant_id, at, payload \
             FROM ssh_activity \
             WHERE tenant_id = $1 AND grant_id = $2 \
             ORDER BY at ASC \
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant_id)
        .bind(grant_id)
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
