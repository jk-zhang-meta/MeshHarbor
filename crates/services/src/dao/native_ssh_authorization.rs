// SPDX-License-Identifier: AGPL-3.0-only
//! Shared bounded slots and atomic transitions; expiry never relies on retention cleanup.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    models::{NativeSshAuditEvent, NativeSshAuthorization, NativeSshScope},
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use sha2::{Digest, Sha256};

use super::base::{DaoResult, PgDaoHelpers, map_pg_err};

pub fn hash_secret(purpose: &str, value: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(purpose.as_bytes());
    hash.update([0]);
    hash.update(value.as_bytes());
    hex::encode(hash.finalize())
}

pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn random_code() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub enum Poll {
    Found(Box<NativeSshAuthorization>),
    Limited,
    Invalid,
}

const AUTH_COLS: &str = "id, authorization_id, client_hash, client_slot, share_hash, share_slot, \
    share_grant_id, public_key, code_challenge, user_code_hash, device_code_hash, \
    session_secs, state, polls, scope, preview_scope, preview_revision_hash, \
    grant_hash, grant_expires_at, used_at, updated_at, created_at, expires_at";

fn u32_to_i32(v: u32) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

fn i32_to_u32(v: i32) -> u32 {
    u32::try_from(v).unwrap_or(0)
}

fn u64_to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn i64_to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn row_to_auth(row: PgRow) -> DaoResult<NativeSshAuthorization> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let client_slot: i32 = row.try_get("client_slot").map_err(map_pg_err)?;
    let share_slot: Option<i32> = row.try_get("share_slot").map_err(map_pg_err)?;
    let session_secs: i64 = row.try_get("session_secs").map_err(map_pg_err)?;
    let polls: i32 = row.try_get("polls").map_err(map_pg_err)?;
    let scope_val: Option<serde_json::Value> = row.try_get("scope").map_err(map_pg_err)?;
    let preview_scope_val: Option<serde_json::Value> =
        row.try_get("preview_scope").map_err(map_pg_err)?;

    Ok(NativeSshAuthorization {
        id: Some(id),
        authorization_id: row.try_get("authorization_id").map_err(map_pg_err)?,
        client_hash: row.try_get("client_hash").map_err(map_pg_err)?,
        client_slot: i32_to_u32(client_slot),
        share_hash: row.try_get("share_hash").map_err(map_pg_err)?,
        share_slot: share_slot.map(i32_to_u32),
        share_grant_id: row.try_get("share_grant_id").map_err(map_pg_err)?,
        public_key: row.try_get("public_key").map_err(map_pg_err)?,
        code_challenge: row.try_get("code_challenge").map_err(map_pg_err)?,
        user_code_hash: row.try_get("user_code_hash").map_err(map_pg_err)?,
        device_code_hash: row.try_get("device_code_hash").map_err(map_pg_err)?,
        session_secs: i64_to_u64(session_secs),
        state: row.try_get("state").map_err(map_pg_err)?,
        polls: i32_to_u32(polls),
        scope: PgDaoHelpers::from_opt_jsonb(scope_val)?,
        preview_scope: PgDaoHelpers::from_opt_jsonb(preview_scope_val)?,
        preview_revision_hash: row.try_get("preview_revision_hash").map_err(map_pg_err)?,
        grant_hash: row.try_get("grant_hash").map_err(map_pg_err)?,
        grant_expires_at: row.try_get("grant_expires_at").map_err(map_pg_err)?,
        used_at: row.try_get("used_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
    })
}

struct SlotSnapshot {
    id: ObjectId,
    client_hash: String,
    client_slot: u32,
    share_hash: Option<String>,
    share_slot: Option<u32>,
}

pub struct NativeSshAuthorizationDao {
    db: Database,
}

impl NativeSshAuthorizationDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Fixed global IDs cap storage even under concurrent anonymous starts.
    /// Unique client/share slot indexes enforce both quotas in the same write.
    /// Finished requests retain their slot until expiry, also bounding start rate.
    pub async fn reserve(&self, row: &NativeSshAuthorization) -> DaoResult<bool> {
        // ObjectId parsing has already canonicalized aliases such as hex case.
        let share_hash = hash_secret("share", &row.share_grant_id.to_hex());
        let scope_json = row.scope.as_ref().map(PgDaoHelpers::to_jsonb).transpose()?;
        let preview_scope_json = row
            .preview_scope
            .as_ref()
            .map(PgDaoHelpers::to_jsonb)
            .transpose()?;

        // Snapshots only choose candidates. Unique indexes and the expiry CAS,
        // not these reads, arbitrate concurrent claims across all server processes.
        for _ in 0..NativeSshAuthorization::GLOBAL_SLOTS {
            // Reclaim explicit expiry even if the background retention sweeper has not run.
            sqlx::query("DELETE FROM native_ssh_authorizations WHERE expires_at <= NOW()")
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)?;

            let pg_rows = sqlx::query(
                "SELECT id, client_hash, client_slot, share_hash, share_slot \
                 FROM native_ssh_authorizations \
                 WHERE expires_at > NOW() \
                 LIMIT $1",
            )
            .bind(i64::from(NativeSshAuthorization::GLOBAL_SLOTS) + 1)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

            let mut rows = Vec::with_capacity(pg_rows.len());
            for r in pg_rows {
                let id: ObjectId = r.try_get("id").map_err(map_pg_err)?;
                let client_hash: String = r.try_get("client_hash").map_err(map_pg_err)?;
                let client_slot: i32 = r.try_get("client_slot").map_err(map_pg_err)?;
                let share_hash_col: Option<String> = r.try_get("share_hash").map_err(map_pg_err)?;
                let share_slot_col: Option<i32> = r.try_get("share_slot").map_err(map_pg_err)?;
                rows.push(SlotSnapshot {
                    id,
                    client_hash,
                    client_slot: i32_to_u32(client_slot),
                    share_hash: share_hash_col,
                    share_slot: share_slot_col.map(i32_to_u32),
                });
            }

            // The partial share index deliberately tolerates legacy rows. It
            // does NOT meter them: until every live legacy row expires, deny
            // all new starts identically, without rewriting old authorizations.
            // Old-version writers must be stopped before enabling this code.
            if rows.len() >= NativeSshAuthorization::GLOBAL_SLOTS as usize
                || rows
                    .iter()
                    .any(|old| old.share_hash.is_none() || old.share_slot.is_none())
            {
                return Ok(false);
            }

            let Some(client_slot) = (0..NativeSshAuthorization::CLIENT_SLOTS).find(|slot| {
                !rows
                    .iter()
                    .any(|old| old.client_hash == row.client_hash && old.client_slot == *slot)
            }) else {
                return Ok(false);
            };

            let Some(share_slot) = (0..NativeSshAuthorization::SHARE_SLOTS).find(|slot| {
                !rows.iter().any(|old| {
                    old.share_hash.as_deref() == Some(share_hash.as_str())
                        && old.share_slot == Some(*slot)
                })
            }) else {
                return Ok(false);
            };

            let Some(id) = (0..NativeSshAuthorization::GLOBAL_SLOTS)
                .map(|slot| {
                    ObjectId::from_bytes([
                        109, 104, 115, 115, 104, 97, 117, 116, 104, 0, 0, slot as u8,
                    ])
                })
                .find(|id| !rows.iter().any(|old| old.id == *id))
            else {
                return Ok(false);
            };

            let claimed = sqlx::query(
                "INSERT INTO native_ssh_authorizations ( \
                    id, authorization_id, client_hash, client_slot, share_hash, share_slot, \
                    share_grant_id, public_key, code_challenge, user_code_hash, device_code_hash, \
                    session_secs, state, polls, scope, preview_scope, preview_revision_hash, \
                    grant_hash, grant_expires_at, used_at, updated_at, created_at, expires_at, payload \
                 ) VALUES ( \
                    $1, $2, $3, $4, $5, $6, \
                    $7, $8, $9, $10, $11, \
                    $12, $13, $14, $15, $16, $17, \
                    $18, $19, $20, $21, $22, $23, '{}'::jsonb \
                 ) \
                 ON CONFLICT (id) DO UPDATE SET \
                    authorization_id = EXCLUDED.authorization_id, \
                    client_hash = EXCLUDED.client_hash, \
                    client_slot = EXCLUDED.client_slot, \
                    share_hash = EXCLUDED.share_hash, \
                    share_slot = EXCLUDED.share_slot, \
                    share_grant_id = EXCLUDED.share_grant_id, \
                    public_key = EXCLUDED.public_key, \
                    code_challenge = EXCLUDED.code_challenge, \
                    user_code_hash = EXCLUDED.user_code_hash, \
                    device_code_hash = EXCLUDED.device_code_hash, \
                    session_secs = EXCLUDED.session_secs, \
                    state = EXCLUDED.state, \
                    polls = EXCLUDED.polls, \
                    scope = EXCLUDED.scope, \
                    preview_scope = EXCLUDED.preview_scope, \
                    preview_revision_hash = EXCLUDED.preview_revision_hash, \
                    grant_hash = EXCLUDED.grant_hash, \
                    grant_expires_at = EXCLUDED.grant_expires_at, \
                    used_at = EXCLUDED.used_at, \
                    updated_at = EXCLUDED.updated_at, \
                    created_at = EXCLUDED.created_at, \
                    expires_at = EXCLUDED.expires_at, \
                    payload = '{}'::jsonb \
                 WHERE native_ssh_authorizations.expires_at <= NOW() \
                 RETURNING id",
            )
            .bind(id)
            .bind(row.authorization_id)
            .bind(&row.client_hash)
            .bind(u32_to_i32(client_slot))
            .bind(&share_hash)
            .bind(u32_to_i32(share_slot))
            .bind(row.share_grant_id)
            .bind(&row.public_key)
            .bind(&row.code_challenge)
            .bind(&row.user_code_hash)
            .bind(&row.device_code_hash)
            .bind(u64_to_i64(row.session_secs))
            .bind(&row.state)
            .bind(u32_to_i32(row.polls))
            .bind(&scope_json)
            .bind(&preview_scope_json)
            .bind(&row.preview_revision_hash)
            .bind(&row.grant_hash)
            .bind(row.grant_expires_at)
            .bind(row.used_at)
            .bind(row.updated_at)
            .bind(row.created_at)
            .bind(row.expires_at)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err);

            match claimed {
                Ok(Some(_)) => return Ok(true),
                Ok(None) => {
                    // Slot `id` was concurrently claimed with a live row; retry.
                }
                Err(e) if e.is_duplicate_key() => {
                    // Client/share slot or unique key raced with a concurrent writer; retry.
                }
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    pub async fn pending(
        &self,
        id: ObjectId,
        user_code: &str,
    ) -> DaoResult<Option<NativeSshAuthorization>> {
        let sql = format!(
            "SELECT {AUTH_COLS} FROM native_ssh_authorizations \
             WHERE authorization_id = $1 \
               AND user_code_hash = $2 \
               AND state = 'pending' \
               AND expires_at > NOW()"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(hash_secret("user", user_code))
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.map(row_to_auth).transpose()
    }

    pub async fn preview(
        &self,
        row: &NativeSshAuthorization,
        user_code: &str,
        scope: &NativeSshScope,
        revision: &str,
    ) -> DaoResult<bool> {
        let Some(binding) = scope.binding.as_ref() else {
            return Ok(false);
        };
        if binding.request_expires_at <= Utc::now() {
            return Ok(false);
        }
        let scope_json = PgDaoHelpers::to_jsonb(scope)?;
        let res = sqlx::query(
            "UPDATE native_ssh_authorizations \
             SET preview_scope = $10, \
                 preview_revision_hash = $11 \
             WHERE authorization_id = $1 \
               AND state = 'pending' \
               AND expires_at = $2 \
               AND expires_at > NOW() \
               AND share_grant_id = $3 \
               AND public_key = $4 \
               AND code_challenge = $5 \
               AND session_secs = $6 \
               AND user_code_hash = $7 \
               AND device_code_hash = $8 \
               AND preview_revision_hash IS NOT DISTINCT FROM $9",
        )
        .bind(row.authorization_id)
        .bind(row.expires_at)
        .bind(row.share_grant_id)
        .bind(&row.public_key)
        .bind(&row.code_challenge)
        .bind(u64_to_i64(row.session_secs))
        .bind(hash_secret("user", user_code))
        .bind(&row.device_code_hash)
        .bind(&row.preview_revision_hash)
        .bind(&scope_json)
        .bind(hash_secret("preview", revision))
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn decide(
        &self,
        row: &NativeSshAuthorization,
        user_code: &str,
        revision: &str,
        approve: bool,
    ) -> DaoResult<bool> {
        let Some(scope) = row.preview_scope.as_ref() else {
            return Ok(false);
        };
        let Some(binding) = scope.binding.as_ref() else {
            return Ok(false);
        };
        if binding.request_expires_at <= Utc::now() {
            return Ok(false);
        }
        let scope_json = PgDaoHelpers::to_jsonb(scope)?;
        let next_state = if approve { "approved" } else { "denied" };
        let next_scope: Option<serde_json::Value> = approve.then(|| scope_json.clone());

        let res = sqlx::query(
            "UPDATE native_ssh_authorizations \
             SET state = $11, \
                 scope = $12, \
                 preview_scope = NULL, \
                 preview_revision_hash = NULL \
             WHERE authorization_id = $1 \
               AND state = 'pending' \
               AND expires_at = $2 \
               AND expires_at > NOW() \
               AND share_grant_id = $3 \
               AND public_key = $4 \
               AND code_challenge = $5 \
               AND session_secs = $6 \
               AND user_code_hash = $7 \
               AND device_code_hash = $8 \
               AND preview_revision_hash = $9 \
               AND CASE \
                   WHEN preview_scope = $10 \
                    AND jsonb_typeof(preview_scope->'binding'->'request_expires_at') = 'string' \
                   THEN (preview_scope->'binding'->>'request_expires_at')::timestamptz > NOW() \
                   ELSE FALSE \
               END",
        )
        .bind(row.authorization_id)
        .bind(row.expires_at)
        .bind(row.share_grant_id)
        .bind(&row.public_key)
        .bind(&row.code_challenge)
        .bind(u64_to_i64(row.session_secs))
        .bind(hash_secret("user", user_code))
        .bind(&row.device_code_hash)
        .bind(hash_secret("preview", revision))
        .bind(&scope_json)
        .bind(next_state)
        .bind(&next_scope)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn poll(&self, device_code: &str, verifier: &str) -> DaoResult<Poll> {
        let device_hash = hash_secret("device", device_code);
        let challenge = code_challenge(verifier);

        let existing = sqlx::query(
            "SELECT authorization_id, polls \
             FROM native_ssh_authorizations \
             WHERE device_code_hash = $1 \
               AND code_challenge = $2 \
               AND expires_at > NOW()",
        )
        .bind(&device_hash)
        .bind(&challenge)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let Some(existing) = existing else {
            return Ok(Poll::Invalid);
        };
        let authorization_id: ObjectId =
            existing.try_get("authorization_id").map_err(map_pg_err)?;
        let polls: i32 = existing.try_get("polls").map_err(map_pg_err)?;
        if i32_to_u32(polls) >= NativeSshAuthorization::MAX_POLLS {
            return Ok(Poll::Limited);
        }

        let sql = format!(
            "UPDATE native_ssh_authorizations \
             SET polls = polls + 1 \
             WHERE authorization_id = $1 \
               AND device_code_hash = $2 \
               AND code_challenge = $3 \
               AND expires_at > NOW() \
               AND polls < $4 \
             RETURNING {AUTH_COLS}"
        );
        let updated = sqlx::query(&sql)
            .bind(authorization_id)
            .bind(&device_hash)
            .bind(&challenge)
            .bind(u32_to_i32(NativeSshAuthorization::MAX_POLLS))
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        match updated {
            Some(pg_row) => Ok(Poll::Found(Box::new(row_to_auth(pg_row)?))),
            None => Ok(Poll::Limited),
        }
    }

    pub async fn exchange(
        &self,
        row: &NativeSshAuthorization,
        grant: &str,
        grant_expires_at: DateTime<Utc>,
    ) -> DaoResult<bool> {
        let Some(scope) = row.scope.as_ref() else {
            return Ok(false);
        };
        let Some(binding) = scope.binding.as_ref() else {
            return Ok(false);
        };
        if binding.request_expires_at <= Utc::now() {
            return Ok(false);
        }
        let scope_json = PgDaoHelpers::to_jsonb(scope)?;
        let res = sqlx::query(
            "UPDATE native_ssh_authorizations \
             SET state = 'exchanged', \
                 grant_hash = $10, \
                 grant_expires_at = $11 \
             WHERE authorization_id = $1 \
               AND state = 'approved' \
               AND expires_at = $2 \
               AND expires_at > NOW() \
               AND share_grant_id = $3 \
               AND public_key = $4 \
               AND code_challenge = $5 \
               AND session_secs = $6 \
               AND user_code_hash = $7 \
               AND device_code_hash = $8 \
               AND grant_hash IS NULL \
               AND CASE \
                   WHEN scope = $9 \
                    AND jsonb_typeof(scope->'binding'->'request_expires_at') = 'string' \
                   THEN (scope->'binding'->>'request_expires_at')::timestamptz > NOW() \
                   ELSE FALSE \
               END",
        )
        .bind(row.authorization_id)
        .bind(row.expires_at)
        .bind(row.share_grant_id)
        .bind(&row.public_key)
        .bind(&row.code_challenge)
        .bind(u64_to_i64(row.session_secs))
        .bind(&row.user_code_hash)
        .bind(&row.device_code_hash)
        .bind(&scope_json)
        .bind(hash_secret("grant", grant))
        .bind(grant_expires_at)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn exchanged(&self, grant: &str) -> DaoResult<Option<NativeSshAuthorization>> {
        let sql = format!(
            "SELECT {AUTH_COLS} FROM native_ssh_authorizations \
             WHERE grant_hash = $1 \
               AND state = 'exchanged' \
               AND expires_at > NOW() \
               AND grant_expires_at > NOW()"
        );
        let row = sqlx::query(&sql)
            .bind(hash_secret("grant", grant))
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.map(row_to_auth).transpose()
    }

    pub async fn by_grant_hash(&self, grant: &str) -> DaoResult<Option<NativeSshAuthorization>> {
        let sql = format!(
            "SELECT {AUTH_COLS} FROM native_ssh_authorizations \
             WHERE grant_hash = $1 \
               AND expires_at > NOW()"
        );
        let row = sqlx::query(&sql)
            .bind(hash_secret("grant", grant))
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.map(row_to_auth).transpose()
    }

    pub async fn consume(&self, row: &NativeSshAuthorization, grant: &str) -> DaoResult<bool> {
        let Some(scope) = row.scope.as_ref() else {
            return Ok(false);
        };
        let Some(binding) = scope.binding.as_ref() else {
            return Ok(false);
        };
        let Some(grant_expires_at) = row.grant_expires_at else {
            return Ok(false);
        };
        let now = now_ms_truncated();
        if binding.request_expires_at <= now
            || binding.share_expires_at <= now
            || grant_expires_at <= now
        {
            return Ok(false);
        }
        let grant_hash = hash_secret("grant", grant);
        if row.grant_hash.as_deref() != Some(grant_hash.as_str()) {
            return Ok(false);
        }
        let scope_json = PgDaoHelpers::to_jsonb(scope)?;
        let res = sqlx::query(
            "UPDATE native_ssh_authorizations \
             SET state = 'used', \
                 used_at = $12, \
                 updated_at = $12 \
             WHERE authorization_id = $1 \
               AND state = 'exchanged' \
               AND expires_at = $2 \
               AND expires_at > NOW() \
               AND share_grant_id = $3 \
               AND public_key = $4 \
               AND code_challenge = $5 \
               AND session_secs = $6 \
               AND user_code_hash = $7 \
               AND device_code_hash = $8 \
               AND grant_hash = $9 \
               AND grant_expires_at = $10 \
               AND grant_expires_at > NOW() \
               AND CASE \
                   WHEN scope = $11 \
                    AND jsonb_typeof(scope->'binding'->'request_expires_at') = 'string' \
                    AND jsonb_typeof(scope->'binding'->'share_expires_at') = 'string' \
                   THEN (scope->'binding'->>'request_expires_at')::timestamptz > NOW() \
                    AND (scope->'binding'->>'share_expires_at')::timestamptz > NOW() \
                   ELSE FALSE \
               END",
        )
        .bind(row.authorization_id)
        .bind(row.expires_at)
        .bind(row.share_grant_id)
        .bind(&row.public_key)
        .bind(&row.code_challenge)
        .bind(u64_to_i64(row.session_secs))
        .bind(&row.user_code_hash)
        .bind(&row.device_code_hash)
        .bind(&grant_hash)
        .bind(grant_expires_at)
        .bind(&scope_json)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }
}

pub struct NativeSshAuditDao {
    db: Database,
}

impl NativeSshAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn record(&self, event: NativeSshAuditEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        let session_secs = event.session_secs.map(u64_to_i64);
        sqlx::query(
            "INSERT INTO native_ssh_audit ( \
                id, authorization_id, share_grant_id, tenant_id, device_id, \
                owner_user_id, recipient_user_id, grant_id, public_key_fingerprint, \
                session_id, ssh_account, session_secs, stage, outcome, reason, at \
             ) VALUES ( \
                $1, $2, $3, $4, $5, \
                $6, $7, $8, $9, \
                $10, $11, $12, $13, $14, $15, $16 \
             )",
        )
        .bind(id)
        .bind(event.authorization_id)
        .bind(event.share_grant_id)
        .bind(event.tenant_id)
        .bind(event.device_id)
        .bind(event.owner_user_id)
        .bind(event.recipient_user_id)
        .bind(&event.grant_id)
        .bind(&event.public_key_fingerprint)
        .bind(event.session_id)
        .bind(&event.ssh_account)
        .bind(session_secs)
        .bind(&event.stage)
        .bind(&event.outcome)
        .bind(&event.reason)
        .bind(event.at)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(id)
    }
}
