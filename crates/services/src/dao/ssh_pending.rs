// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-105 — `ssh_pending`: an SSH grant routed to a Windows device's SYSTEM
//! service, between the decision that writes it and the service's claim.
//!
//! Every transition is ONE conditional write, keyed by `grant_id` AND the
//! device AND the tenant, so the database arbitrates:
//! - **claim** `pending → claimed`, only before `claim_by` and `expires_at`.
//!   Single use: a second claim, a stale one, or another device's fails, and
//!   no grant material leaves the server.
//! - **cancel** `pending → cancelled`. A grant the caller stopped waiting for
//!   can never be claimed afterwards.
//!
//! Expiry is ALWAYS enforced in SQL (`expires_at > NOW()`) in addition to the
//! background retention sweeper.

use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{ConsentMode, SshPending};

use super::base::{DaoError, DaoResult, map_pg_err};

const SSH_PENDING_COLS: &str = "id, grant_id, tenant_id, agent_id, public_key, caller, \
    account_mode, expires_at_ms, session_secs, consent_mode, one_command, state, \
    created_at, claim_by, expires_at, claimed_at";

fn encode_consent_mode(mode: ConsentMode) -> DaoResult<String> {
    match serde_json::to_value(mode)? {
        serde_json::Value::String(s) => Ok(s),
        other => Err(DaoError::InvalidInput(format!(
            "unexpected consent_mode JSON: {other}"
        ))),
    }
}

fn decode_consent_mode(raw: String) -> DaoResult<ConsentMode> {
    Ok(serde_json::from_value(serde_json::Value::String(raw))?)
}

fn row_to_ssh_pending(row: PgRow) -> DaoResult<SshPending> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let expires_at_ms: i64 = row.try_get("expires_at_ms").map_err(map_pg_err)?;
    let session_secs: i64 = row.try_get("session_secs").map_err(map_pg_err)?;
    let consent_mode_raw: Option<String> = row.try_get("consent_mode").map_err(map_pg_err)?;

    Ok(SshPending {
        id: Some(id),
        grant_id: row.try_get("grant_id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        public_key: row.try_get("public_key").map_err(map_pg_err)?,
        caller: row.try_get("caller").map_err(map_pg_err)?,
        account_mode: row.try_get("account_mode").map_err(map_pg_err)?,
        expires_at_ms: u64::try_from(expires_at_ms).unwrap_or(0),
        session_secs: u64::try_from(session_secs).unwrap_or(0),
        consent_mode: consent_mode_raw.map(decode_consent_mode).transpose()?,
        one_command: row.try_get("one_command").map_err(map_pg_err)?,
        state: row.try_get("state").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        claim_by: row.try_get("claim_by").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        claimed_at: row.try_get("claimed_at").map_err(map_pg_err)?,
    })
}

pub struct SshPendingDao {
    db: Database,
}

impl SshPendingDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn insert(&self, row: &SshPending) -> DaoResult<ObjectId> {
        let id = row.id.unwrap_or_else(ObjectId::new);
        let consent_mode = row.consent_mode.map(encode_consent_mode).transpose()?;
        let expires_at_ms = i64::try_from(row.expires_at_ms).unwrap_or(i64::MAX);
        let session_secs = i64::try_from(row.session_secs).unwrap_or(i64::MAX);

        sqlx::query(
            "INSERT INTO ssh_pending ( \
                id, grant_id, tenant_id, agent_id, public_key, caller, \
                account_mode, expires_at_ms, session_secs, consent_mode, one_command, state, \
                created_at, claim_by, expires_at, claimed_at \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, \
                $7, $8, $9, $10, $11, $12, \
                $13, $14, $15, $16 \
             )",
        )
        .bind(id)
        .bind(&row.grant_id)
        .bind(row.tenant_id)
        .bind(row.agent_id)
        .bind(&row.public_key)
        .bind(&row.caller)
        .bind(&row.account_mode)
        .bind(expires_at_ms)
        .bind(session_secs)
        .bind(&consent_mode)
        .bind(row.one_command)
        .bind(&row.state)
        .bind(row.created_at)
        .bind(row.claim_by)
        .bind(row.expires_at)
        .bind(row.claimed_at)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// The single-use claim. `Some` = this device's service may record the
    /// grant now. `None` = nothing is handed out: unknown, claimed already,
    /// withdrawn, past `claim_by` or `expires_at`, or pending for a DIFFERENT
    /// device. The caller cannot tell those apart, and should not: a forged id
    /// learns nothing.
    ///
    /// FR-90 P3-8-2a — nor an agent session's grant (`one_command`) to a
    /// claimer that does not hold one command (`holds_one_command`).
    pub async fn claim(
        &self,
        grant_id: &str,
        agent_id: ObjectId,
        tenant_id: ObjectId,
        holds_one_command: bool,
    ) -> DaoResult<Option<SshPending>> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE ssh_pending \
             SET state = $1, \
                 claimed_at = $2 \
             WHERE grant_id = $3 \
               AND agent_id = $4 \
               AND tenant_id = $5 \
               AND state = $6 \
               AND claim_by > NOW() \
               AND expires_at > NOW() \
               AND ($7 OR one_command = FALSE) \
             RETURNING {SSH_PENDING_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(SshPending::CLAIMED)
            .bind(now)
            .bind(grant_id)
            .bind(agent_id)
            .bind(tenant_id)
            .bind(SshPending::PENDING)
            .bind(holds_one_command)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row.map(row_to_ssh_pending).transpose()
    }

    /// The caller stopped waiting (a refusal, the bound). Only a row nobody
    /// claimed yet: `false` = it was claimed first, expired, or is gone.
    pub async fn cancel(&self, grant_id: &str, tenant_id: ObjectId) -> DaoResult<bool> {
        let res = sqlx::query(
            "UPDATE ssh_pending \
             SET state = $1 \
             WHERE grant_id = $2 \
               AND tenant_id = $3 \
               AND state = $4 \
               AND expires_at > NOW()",
        )
        .bind(SshPending::CANCELLED)
        .bind(grant_id)
        .bind(tenant_id)
        .bind(SshPending::PENDING)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// Withdraw a grant that was just claimed when the device's capability epoch
    /// changed after authorization.
    pub async fn cancel_claimed(&self, grant_id: &str, agent_id: ObjectId) -> DaoResult<bool> {
        let res = sqlx::query(
            "UPDATE ssh_pending \
             SET state = $1 \
             WHERE grant_id = $2 \
               AND agent_id = $3 \
               AND state = $4 \
               AND expires_at > NOW()",
        )
        .bind(SshPending::CANCELLED)
        .bind(grant_id)
        .bind(agent_id)
        .bind(SshPending::CLAIMED)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// Has the device's service claimed it? Polled by the waiting caller,
    /// which sits on the pod holding the device's socket while the claim can
    /// land on any pod.
    pub async fn is_claimed(&self, grant_id: &str) -> DaoResult<bool> {
        let claimed: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                SELECT 1 FROM ssh_pending \
                WHERE grant_id = $1 \
                  AND state = $2 \
                  AND expires_at > NOW() \
             )",
        )
        .bind(grant_id)
        .bind(SshPending::CLAIMED)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(claimed)
    }
}
