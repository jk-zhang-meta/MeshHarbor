// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-94 — `exec_pending`: a Fleet RPC routed to a Windows device's SYSTEM
//! service, between the dispatch that writes it and the result the service
//! posts.
//!
//! Every transition is ONE conditional PostgreSQL write, keyed by `request_id`
//! AND the device AND the tenant, and enforcing `expires_at > NOW()` (plus
//! `claim_by > NOW()` on claims) directly in SQL:
//! - **claim** `pending → claimed`, only before `claim_by` and `expires_at`.
//!   Single use: a second claim, a stale one, or another device's fails
//!   without running anything.
//! - **complete** `claimed → done`, only by the device that claimed it.
//! - **cancel** `pending → cancelled`. A command withdrawn before its claim
//!   can never be claimed afterwards.
//!
//! Retention is enforced by `crates/db/src/retention.rs` on `expires_at`.

use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{ExecOutcome, ExecPending};
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoResult, PgDaoHelpers, map_pg_err};

const SELECT_COLS: &str = "\
    id, request_id, attempt_id, tenant_id, agent_id, shell, command, \
    timeout_ms, max_output_bytes, cwd, caller, run_as, state, \
    created_at, claim_by, expires_at, claimed_at, outcome";

pub struct ExecPendingDao {
    db: Database,
}

impl ExecPendingDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn insert(&self, row: &ExecPending) -> DaoResult<ObjectId> {
        let id = row.id.unwrap_or_else(ObjectId::new);
        let timeout_ms = i64::try_from(row.timeout_ms).unwrap_or(i64::MAX);
        let max_output_bytes = i64::try_from(row.max_output_bytes).unwrap_or(i64::MAX);
        let outcome_json = row
            .outcome
            .as_ref()
            .map(PgDaoHelpers::to_jsonb_sanitized)
            .transpose()?;
        let shell = PgDaoHelpers::strip_nul_str(&row.shell);
        let command = PgDaoHelpers::strip_nul_str(&row.command);
        let cwd = row.cwd.as_deref().map(PgDaoHelpers::strip_nul_str);
        let attempt_uuid = row
            .attempt_id
            .as_deref()
            .and_then(|raw| uuid::Uuid::parse_str(raw).ok());

        sqlx::query(
            "INSERT INTO exec_pending \
             (id, request_id, attempt_id, tenant_id, agent_id, shell, command, \
              timeout_ms, max_output_bytes, cwd, caller, run_as, state, \
              created_at, claim_by, expires_at, claimed_at, outcome) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
        )
        .bind(id)
        .bind(&row.request_id)
        .bind(attempt_uuid)
        .bind(row.tenant_id)
        .bind(row.agent_id)
        .bind(shell.as_ref())
        .bind(command.as_ref())
        .bind(timeout_ms)
        .bind(max_output_bytes)
        .bind(cwd.as_deref())
        .bind(&row.caller)
        .bind(&row.run_as)
        .bind(&row.state)
        .bind(row.created_at)
        .bind(row.claim_by)
        .bind(row.expires_at)
        .bind(row.claimed_at)
        .bind(outcome_json)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// The single-use claim. `Some` = this device may run it now. `None` =
    /// nothing runs: unknown, claimed already, withdrawn, past `claim_by` or
    /// `expires_at`, or pending for a DIFFERENT device. The caller cannot tell
    /// those apart, and should not: a forged id learns nothing.
    pub async fn claim(
        &self,
        request_id: &str,
        agent_id: ObjectId,
        tenant_id: ObjectId,
    ) -> DaoResult<Option<ExecPending>> {
        let now = meshharbor_id::now_ms_truncated();
        let sql = format!(
            "UPDATE exec_pending \
             SET state = $4, claimed_at = $5 \
             WHERE request_id = $1 \
               AND agent_id = $2 \
               AND tenant_id = $3 \
               AND state = $6 \
               AND claim_by > NOW() \
               AND expires_at > NOW() \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(request_id)
            .bind(agent_id)
            .bind(tenant_id)
            .bind(ExecPending::CLAIMED)
            .bind(now)
            .bind(ExecPending::PENDING)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row.as_ref().map(row_to_pending).transpose()
    }

    /// `claimed → done`, by the device that claimed it. `false` = no such
    /// live claimed row for this device: a result for something it never
    /// claimed (or that expired) is dropped, never delivered.
    pub async fn complete(
        &self,
        request_id: &str,
        agent_id: ObjectId,
        tenant_id: ObjectId,
        outcome: &ExecOutcome,
    ) -> DaoResult<bool> {
        let outcome_json = PgDaoHelpers::to_jsonb_sanitized(outcome)?;
        let res = sqlx::query(
            "UPDATE exec_pending \
             SET state = $4, outcome = $5 \
             WHERE request_id = $1 \
               AND agent_id = $2 \
               AND tenant_id = $3 \
               AND state = $6 \
               AND expires_at > NOW()",
        )
        .bind(request_id)
        .bind(agent_id)
        .bind(tenant_id)
        .bind(ExecPending::DONE)
        .bind(outcome_json)
        .bind(ExecPending::CLAIMED)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// The caller withdrew the command. Only a live row nobody claimed yet: a
    /// claimed command is the device's to stop (`rc:rpc.cancel`).
    pub async fn cancel(&self, request_id: &str, tenant_id: ObjectId) -> DaoResult<bool> {
        let res = sqlx::query(
            "UPDATE exec_pending \
             SET state = $3 \
             WHERE request_id = $1 \
               AND tenant_id = $2 \
               AND state = $4 \
               AND expires_at > NOW()",
        )
        .bind(request_id)
        .bind(tenant_id)
        .bind(ExecPending::CANCELLED)
        .bind(ExecPending::PENDING)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// The live row as it stands, whatever its state (`expires_at > NOW()`).
    /// The caller reads it when the worker answers first, to tell "withdrawn
    /// in time" from "the service is already running it".
    pub async fn find(&self, request_id: &str) -> DaoResult<Option<ExecPending>> {
        let sql = format!(
            "SELECT {SELECT_COLS} \
             FROM exec_pending \
             WHERE request_id = $1 AND expires_at > NOW()"
        );
        let row = sqlx::query(&sql)
            .bind(request_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row.as_ref().map(row_to_pending).transpose()
    }

    /// The posted outcome, once the live row is `done`. Polled by the caller,
    /// which waits on the pod holding the device's socket while the
    /// service's result can land on any pod.
    pub async fn outcome(&self, request_id: &str) -> DaoResult<Option<ExecOutcome>> {
        let val: Option<Option<serde_json::Value>> = sqlx::query_scalar(
            "SELECT outcome \
             FROM exec_pending \
             WHERE request_id = $1 \
               AND state = $2 \
               AND expires_at > NOW()",
        )
        .bind(request_id)
        .bind(ExecPending::DONE)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        match val.flatten() {
            Some(v) => PgDaoHelpers::from_opt_jsonb(Some(v)),
            None => Ok(None),
        }
    }
}

fn row_to_pending(row: &PgRow) -> DaoResult<ExecPending> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let timeout_ms_i64: i64 = row.try_get("timeout_ms").map_err(map_pg_err)?;
    let max_output_i64: i64 = row.try_get("max_output_bytes").map_err(map_pg_err)?;
    let outcome_val: Option<serde_json::Value> = row.try_get("outcome").map_err(map_pg_err)?;
    let outcome: Option<ExecOutcome> = PgDaoHelpers::from_opt_jsonb(outcome_val)?;

    let attempt_id: Option<uuid::Uuid> = row.try_get("attempt_id").map_err(map_pg_err)?;

    Ok(ExecPending {
        id: Some(id),
        request_id: row.try_get("request_id").map_err(map_pg_err)?,
        attempt_id: attempt_id.map(|u| u.to_string()),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        shell: row.try_get("shell").map_err(map_pg_err)?,
        command: row.try_get("command").map_err(map_pg_err)?,
        timeout_ms: u64::try_from(timeout_ms_i64).unwrap_or(0),
        max_output_bytes: u64::try_from(max_output_i64).unwrap_or(0),
        cwd: row.try_get("cwd").map_err(map_pg_err)?,
        caller: row.try_get("caller").map_err(map_pg_err)?,
        run_as: row.try_get("run_as").map_err(map_pg_err)?,
        state: row.try_get("state").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        claim_by: row.try_get("claim_by").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        claimed_at: row.try_get("claimed_at").map_err(map_pg_err)?,
        outcome,
    })
}
