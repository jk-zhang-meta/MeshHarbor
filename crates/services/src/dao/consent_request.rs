// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! PostgreSQL DAO for `consent_requests`.
//!
//! Every read and claim enforces `expires_at > NOW()` directly in SQL so
//! expired capability links are refused immediately without waiting for the
//! background retention sweeper.

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    models::{ConsentRequest, consent_request::ConsentRequestStatus},
    sqlx,
};
use meshharbor_id::ObjectId;
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoError, DaoResult, map_pg_err};

pub struct ConsentRequestDao {
    db: Database,
}

impl ConsentRequestDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Create a pending owner-consent request with a fresh capability token.
    /// `ttl_secs` bounds the link's validity (should match the session's async
    /// consent timeout). Returns the row so the caller can read the `token`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        tenant_id: ObjectId,
        session_id: ObjectId,
        agent_id: ObjectId,
        controller_user_id: ObjectId,
        controller_name: String,
        owner_user_id: ObjectId,
        ttl_secs: i64,
    ) -> DaoResult<ConsentRequest> {
        let id = ObjectId::new();
        let now = meshharbor_id::now_ms_truncated();
        let token = nanoid::nanoid!(21);
        let expires_at = meshharbor_id::from_millis(
            now.timestamp_millis()
                .saturating_add(ttl_secs.saturating_mul(1000)),
        );
        let status = ConsentRequestStatus::Pending;

        sqlx::query(
            "INSERT INTO consent_requests \
             (id, tenant_id, session_id, agent_id, controller_user_id, \
              controller_name, owner_user_id, token, status, \
              expires_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(session_id)
        .bind(agent_id)
        .bind(controller_user_id)
        .bind(&controller_name)
        .bind(owner_user_id)
        .bind(&token)
        .bind(status_as_str(status))
        .bind(expires_at)
        .bind(now)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(ConsentRequest {
            id: Some(id),
            tenant_id,
            session_id,
            agent_id,
            controller_user_id,
            controller_name,
            owner_user_id,
            token,
            status,
            expires_at,
            created_at: now,
            updated_at: now,
        })
    }

    /// Look up a live (unexpired) consent request by its capability token.
    pub async fn find_by_token(&self, token: &str) -> DaoResult<Option<ConsentRequest>> {
        let row = sqlx::query(
            "SELECT id, tenant_id, session_id, agent_id, controller_user_id, \
                    controller_name, owner_user_id, token, status, \
                    expires_at, created_at, updated_at \
             FROM consent_requests \
             WHERE token = $1 AND expires_at > NOW()",
        )
        .bind(token)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        row.as_ref().map(row_to_consent).transpose()
    }

    /// Atomically flip `Pending` → `status` while the request is still live
    /// (`expires_at > NOW()`). Returns `true` only if THIS call performed the
    /// transition — the `status = 'pending' AND expires_at > NOW()` guard makes
    /// it a single-use, non-expired resolve (defeats token replay and double
    /// approve/deny races).
    pub async fn resolve(&self, id: ObjectId, status: ConsentRequestStatus) -> DaoResult<bool> {
        let now = meshharbor_id::now_ms_truncated();
        let res = sqlx::query(
            "UPDATE consent_requests \
             SET status = $2, updated_at = $3 \
             WHERE id = $1 AND status = 'pending' AND expires_at > NOW()",
        )
        .bind(id)
        .bind(status_as_str(status))
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }
}

fn row_to_consent(row: &PgRow) -> DaoResult<ConsentRequest> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let session_id: ObjectId = row.try_get("session_id").map_err(map_pg_err)?;
    let agent_id: ObjectId = row.try_get("agent_id").map_err(map_pg_err)?;
    let controller_user_id: ObjectId = row.try_get("controller_user_id").map_err(map_pg_err)?;
    let controller_name: String = row.try_get("controller_name").map_err(map_pg_err)?;
    let owner_user_id: ObjectId = row.try_get("owner_user_id").map_err(map_pg_err)?;
    let token: String = row.try_get("token").map_err(map_pg_err)?;
    let status_str: String = row.try_get("status").map_err(map_pg_err)?;
    let status = parse_status(&status_str)?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;

    Ok(ConsentRequest {
        id: Some(id),
        tenant_id,
        session_id,
        agent_id,
        controller_user_id,
        controller_name,
        owner_user_id,
        token,
        status,
        expires_at,
        created_at,
        updated_at,
    })
}

fn status_as_str(status: ConsentRequestStatus) -> &'static str {
    match status {
        ConsentRequestStatus::Pending => "pending",
        ConsentRequestStatus::Approved => "approved",
        ConsentRequestStatus::Denied => "denied",
        ConsentRequestStatus::Expired => "expired",
    }
}

fn parse_status(s: &str) -> DaoResult<ConsentRequestStatus> {
    match s {
        "pending" => Ok(ConsentRequestStatus::Pending),
        "approved" => Ok(ConsentRequestStatus::Approved),
        "denied" => Ok(ConsentRequestStatus::Denied),
        "expired" => Ok(ConsentRequestStatus::Expired),
        other => Err(DaoError::Other(format!(
            "unknown consent_requests.status: {other:?}"
        ))),
    }
}
