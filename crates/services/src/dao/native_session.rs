// SPDX-License-Identifier: AGPL-3.0-only
//! Revocable native GUI user sessions and single-use loopback browser handoffs.
//! Stores only metadata and secret digests — never bearer JWTs or raw tickets.
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use serde::{Deserialize, Serialize};

use super::base::{DaoResult, map_pg_err};
use super::native_ssh_authorization::hash_secret;

pub const SESSIONS_COLLECTION: &str = "native_user_sessions";
pub const HANDOFF_COLLECTION: &str = "native_handoff_tickets";

const SESSION_COLUMNS: &str = "id, user_id, security_revision, approval_revision, \
    trusted_frontend_origin_prefix, created_at, expires_at, revoked_at";

const HANDOFF_COLUMNS: &str = "id, ticket_hash, native_sid, user_id, form_origin, purpose, \
    tenant_id, agent_id, share_id, created_at, expires_at, consumed_at";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeUserSession {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    pub user_id: ObjectId,
    pub security_revision: i64,
    pub approval_revision: u32,
    pub trusted_frontend_origin_prefix: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeHandoffTicket {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    pub ticket_hash: String,
    pub native_sid: ObjectId,
    pub user_id: ObjectId,
    pub form_origin: String,
    pub purpose: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<ObjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<ObjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_id: Option<ObjectId>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<DateTime<Utc>>,
}

fn row_to_session(row: &PgRow) -> DaoResult<NativeUserSession> {
    let approval_revision: i32 = row.try_get("approval_revision").map_err(map_pg_err)?;
    Ok(NativeUserSession {
        id: row.try_get("id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        security_revision: row.try_get("security_revision").map_err(map_pg_err)?,
        approval_revision: approval_revision as u32,
        trusted_frontend_origin_prefix: row
            .try_get("trusted_frontend_origin_prefix")
            .map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
    })
}

fn row_to_handoff(row: &PgRow) -> DaoResult<NativeHandoffTicket> {
    Ok(NativeHandoffTicket {
        id: row.try_get("id").map_err(map_pg_err)?,
        ticket_hash: row.try_get("ticket_hash").map_err(map_pg_err)?,
        native_sid: row.try_get("native_sid").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        form_origin: row.try_get("form_origin").map_err(map_pg_err)?,
        purpose: row.try_get("purpose").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
        share_id: row.try_get("share_id").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        consumed_at: row.try_get("consumed_at").map_err(map_pg_err)?,
    })
}

pub fn hash_ticket(raw: &str) -> String {
    hash_secret("native-handoff-ticket", raw)
}

pub async fn create_session(db: &Database, row: &NativeUserSession) -> DaoResult<()> {
    let sql = format!(
        "INSERT INTO native_user_sessions ({SESSION_COLUMNS}) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
    );
    sqlx::query(&sql)
        .bind(row.id)
        .bind(row.user_id)
        .bind(row.security_revision)
        .bind(row.approval_revision as i32)
        .bind(&row.trusted_frontend_origin_prefix)
        .bind(row.created_at)
        .bind(row.expires_at)
        .bind(row.revoked_at)
        .execute(db.pool())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

pub async fn find_session(db: &Database, id: ObjectId) -> DaoResult<Option<NativeUserSession>> {
    let sql = format!(
        "SELECT {SESSION_COLUMNS} \
         FROM native_user_sessions \
         WHERE id = $1 AND expires_at > NOW()"
    );
    let row = sqlx::query(&sql)
        .bind(id)
        .fetch_optional(db.pool())
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_session).transpose()
}

pub async fn revoke_session(db: &Database, id: ObjectId, user_id: ObjectId) -> DaoResult<bool> {
    let now = now_ms_truncated();
    let res = sqlx::query(
        "UPDATE native_user_sessions \
         SET revoked_at = $1 \
         WHERE id = $2 AND user_id = $3",
    )
    .bind(now)
    .bind(id)
    .bind(user_id)
    .execute(db.pool())
    .await
    .map_err(map_pg_err)?;
    Ok(res.rows_affected() == 1)
}

pub async fn issue_handoff(db: &Database, row: &NativeHandoffTicket) -> DaoResult<()> {
    let sql = format!(
        "INSERT INTO native_handoff_tickets ({HANDOFF_COLUMNS}) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
    );
    sqlx::query(&sql)
        .bind(row.id)
        .bind(&row.ticket_hash)
        .bind(row.native_sid)
        .bind(row.user_id)
        .bind(&row.form_origin)
        .bind(&row.purpose)
        .bind(row.tenant_id)
        .bind(row.agent_id)
        .bind(row.share_id)
        .bind(row.created_at)
        .bind(row.expires_at)
        .bind(row.consumed_at)
        .execute(db.pool())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

pub async fn consume_handoff(
    db: &Database,
    raw_ticket: &str,
    form_origin: &str,
    now: DateTime<Utc>,
) -> DaoResult<Option<NativeHandoffTicket>> {
    let sql = format!(
        "UPDATE native_handoff_tickets \
         SET consumed_at = $3 \
         WHERE ticket_hash = $1 \
           AND form_origin = $2 \
           AND consumed_at IS NULL \
           AND expires_at > $3 \
           AND expires_at > NOW() \
         RETURNING {HANDOFF_COLUMNS}"
    );
    let row = sqlx::query(&sql)
        .bind(hash_ticket(raw_ticket))
        .bind(form_origin)
        .bind(now)
        .fetch_optional(db.pool())
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_handoff).transpose()
}

pub async fn find_consumed_handoff(
    db: &Database,
    id: ObjectId,
    now: DateTime<Utc>,
) -> DaoResult<Option<NativeHandoffTicket>> {
    let sql = format!(
        "SELECT {HANDOFF_COLUMNS} \
         FROM native_handoff_tickets \
         WHERE id = $1 \
           AND consumed_at IS NOT NULL \
           AND expires_at > $2 \
           AND expires_at > NOW()"
    );
    let row = sqlx::query(&sql)
        .bind(id)
        .bind(now)
        .fetch_optional(db.pool())
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(row_to_handoff).transpose()
}
