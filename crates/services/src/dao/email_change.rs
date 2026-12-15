// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! One authoritative user row: replacement, credentials and consumption share a CAS.
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    indexes::email_identity_canonical,
    models::User,
    sqlx,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use serde::{Deserialize, Serialize};

use super::base::{DaoResult, map_pg_err};
use super::user::{USER_COLUMNS, row_to_user};

#[derive(Clone, Serialize, Deserialize)]
pub struct PendingEmailChange {
    pub request_id: ObjectId,
    pub email: String,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub security_revision: i64,
    pub approval_revision: u32,
    pub new_password_hash: Option<String>,
}

pub async fn begin(db: &Database, user: &User, pending: PendingEmailChange) -> DaoResult<bool> {
    let Some(user_id) = user.id else {
        return Ok(false);
    };
    let now = now_ms_truncated();
    let email_identity = email_identity_canonical(&pending.email);
    let mut pending_json = serde_json::to_value(&pending)?;
    if let Some(obj) = pending_json.as_object_mut() {
        obj.insert(
            "email_identity".to_string(),
            serde_json::Value::String(email_identity),
        );
    }

    let res = sqlx::query(
        "UPDATE users \
         SET pending_email_change_request_id = $1, \
             pending_email_change = $2, \
             updated_at = $3 \
         WHERE id = $4 \
           AND deleted_at IS NULL \
           AND password_hash IS NOT DISTINCT FROM $5 \
           AND security_rev = $6 \
           AND COALESCE((account_approval->>'revision')::bigint, 0) = $7",
    )
    .bind(pending.request_id)
    .bind(pending_json)
    .bind(now)
    .bind(user_id)
    .bind(user.password_hash.as_deref())
    .bind(pending.security_revision)
    .bind(i64::from(pending.approval_revision))
    .execute(db.pool())
    .await
    .map_err(map_pg_err)?;

    Ok(res.rows_affected() == 1)
}

pub async fn confirm(
    db: &Database,
    request: ObjectId,
    token_hash: &str,
) -> DaoResult<Option<User>> {
    // No preliminary "consume" write: duplicate-email or storage failure rolls
    // back the entire single-statement UPDATE atomically so a valid request is
    // never consumed and no half-credential change is ever committed.
    let now = now_ms_truncated();
    let sql = format!(
        "UPDATE users \
         SET email = pending_email_change->>'email', \
             email_identity = COALESCE(\
                 pending_email_change->>'email_identity', \
                 lower(btrim(pending_email_change->>'email'))\
             ), \
             is_verified = TRUE, \
             unverified_email = NULL, \
             password_hash = COALESCE(pending_email_change->>'new_password_hash', password_hash), \
             security_rev = CASE \
                 WHEN security_rev IS NULL THEN 1 \
                 WHEN security_rev <= 0 OR security_rev >= 9223372036854775807 THEN security_rev \
                 ELSE security_rev + 1 \
             END, \
             account_approval = jsonb_set(\
                 COALESCE(account_approval, '{{}}'::jsonb), \
                 '{{revision}}', \
                 to_jsonb(COALESCE((account_approval->>'revision')::bigint, 0) + 1), \
                 true\
             ), \
             pending_email_change_request_id = NULL, \
             pending_email_change = NULL, \
             updated_at = $3 \
         WHERE deleted_at IS NULL \
           AND pending_email_change_request_id = $1 \
           AND pending_email_change IS NOT NULL \
           AND pending_email_change->>'request_id' = $1 \
           AND pending_email_change->>'token_hash' = $2 \
           AND (pending_email_change->>'expires_at')::timestamptz > NOW() \
           AND security_rev IS NOT NULL \
           AND security_rev > 0 \
           AND security_rev < 9223372036854775807 \
           AND security_rev = (pending_email_change->>'security_revision')::bigint \
           AND COALESCE((account_approval->>'revision')::bigint, 0) = (pending_email_change->>'approval_revision')::bigint \
           AND COALESCE((account_approval->>'revision')::bigint, 0) < 4294967295 \
         RETURNING {USER_COLUMNS}"
    );
    let row = sqlx::query(&sql)
        .bind(request)
        .bind(token_hash)
        .bind(now)
        .fetch_optional(db.pool())
        .await
        .map_err(map_pg_err)?;

    row.as_ref().map(row_to_user).transpose()
}
