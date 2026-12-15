// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-102 P3 — `enroll_token_issued`: one row per standard enrollment token
//! MINTED, keyed by its `jti`, updated when that jti is redeemed (spec §3e
//! item 1). Owned by the `fleet` module (§3o), which carries its index set.
//!
//! The row holds the token's **id**, never the token: `{id: jti, tenant_id,
//! issued_by, issued_at, kind, redeemed_at, agent_id}`. The digest reads it
//! for "tokens issued → redeemed"; nothing else does. FR-51's ephemeral keys
//! already have `enrollment_keys` + `enrollment_key_uses` and are not
//! duplicated here.
//!
//! Both writes are best-effort at their call sites: a mint that could not
//! record itself still hands the admin a token, and an enroll that could not
//! mark the redemption still enrolls — this is observability, and a DB
//! blip must not turn into a refused enrollment (`UsedTokenDao` is the
//! control; this is the count). Kept 90 days by `crates/db/src/retention.rs`.

use chrono::{DateTime, Utc};
use meshharbor_db::{Database, sqlx};
use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};
use sqlx::{Row, postgres::PgRow};

use super::base::{DaoResult, map_pg_err};

pub const ENROLL_TOKEN_ISSUED: &str = "enroll_token_issued";

/// How long a row is kept, from `issued_at` (spec §3p: 90 days).
pub const ENROLL_TOKEN_ISSUED_TTL_SECS: u64 = 90 * 24 * 60 * 60;

/// `kind` of a standard single-use token (the only kind recorded here).
pub const KIND_STANDARD: &str = "standard";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrollTokenIssued {
    /// The token's `jti` — an id, never the token.
    #[serde(rename = "_id", alias = "id")]
    pub jti: String,
    pub tenant_id: ObjectId,
    /// The admin who minted it (an id, never an address).
    pub issued_by: ObjectId,
    pub issued_at: DateTime<Utc>,
    pub kind: String,
    /// Set by the enroll that redeemed it; `None` until then.
    pub redeemed_at: Option<DateTime<Utc>>,
    /// The device row the redemption created or revived; `None` until then.
    pub agent_id: Option<ObjectId>,
}

pub struct EnrollTokenIssuedDao {
    db: Database,
}

impl EnrollTokenIssuedDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Record a mint. A duplicate `jti` cannot happen (they are UUIDs); if
    /// one did, the first record wins and this is a no-op.
    pub async fn record_issued(
        &self,
        jti: &str,
        tenant_id: ObjectId,
        issued_by: ObjectId,
        issued_at: DateTime<Utc>,
    ) -> DaoResult<()> {
        sqlx::query(
            "INSERT INTO enroll_token_issued \
             (id, tenant_id, issued_by, issued_at, kind, redeemed_at, agent_id) \
             VALUES ($1, $2, $3, $4, $5, NULL, NULL) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(jti)
        .bind(tenant_id)
        .bind(issued_by)
        .bind(issued_at)
        .bind(KIND_STANDARD)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Mark `jti` redeemed by `agent_id`. An UPSERT: a token minted before
    /// this table existed has no row, and the claims it carries
    /// (`tenant_id`, `sub`, `iat`) are enough to write one at redemption, so
    /// "issued → redeemed" is complete across the deploy that introduced it.
    /// The first redemption wins; a replay never reaches here (the single-use
    /// ledger refuses it first).
    pub async fn mark_redeemed(
        &self,
        jti: &str,
        tenant_id: ObjectId,
        issued_by: ObjectId,
        issued_at: DateTime<Utc>,
        agent_id: ObjectId,
        redeemed_at: DateTime<Utc>,
    ) -> DaoResult<()> {
        sqlx::query(
            "INSERT INTO enroll_token_issued \
             (id, tenant_id, issued_by, issued_at, kind, redeemed_at, agent_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (id) DO UPDATE \
             SET redeemed_at = EXCLUDED.redeemed_at, \
                 agent_id = EXCLUDED.agent_id",
        )
        .bind(jti)
        .bind(tenant_id)
        .bind(issued_by)
        .bind(issued_at)
        .bind(KIND_STANDARD)
        .bind(redeemed_at)
        .bind(agent_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// One row by its jti — for tests and the odd support question.
    pub async fn get(&self, jti: &str) -> DaoResult<Option<EnrollTokenIssued>> {
        let row = sqlx::query(
            "SELECT id, tenant_id, issued_by, issued_at, kind, redeemed_at, agent_id \
             FROM enroll_token_issued \
             WHERE id = $1",
        )
        .bind(jti)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        row.as_ref().map(row_to_issued).transpose()
    }
}

fn row_to_issued(row: &PgRow) -> DaoResult<EnrollTokenIssued> {
    Ok(EnrollTokenIssued {
        jti: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        issued_by: row.try_get("issued_by").map_err(map_pg_err)?,
        issued_at: row.try_get("issued_at").map_err(map_pg_err)?,
        kind: row.try_get("kind").map_err(map_pg_err)?,
        redeemed_at: row.try_get("redeemed_at").map_err(map_pg_err)?,
        agent_id: row.try_get("agent_id").map_err(map_pg_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The row is a struct on the insert path, so a field added later
    /// travels; and `redeemed_at` / `agent_id` are present as `null` until a
    /// redemption.
    #[test]
    fn a_fresh_row_carries_explicit_nulls_and_round_trips() {
        let row = EnrollTokenIssued {
            jti: "a".repeat(32),
            tenant_id: ObjectId::new(),
            issued_by: ObjectId::new(),
            issued_at: meshharbor_id::now_ms_truncated(),
            kind: KIND_STANDARD.into(),
            redeemed_at: None,
            agent_id: None,
        };
        let val = serde_json::to_value(&row).unwrap();
        assert_eq!(
            val.get("_id").and_then(|v| v.as_str()),
            Some(row.jti.as_str())
        );
        assert_eq!(val.get("redeemed_at"), Some(&serde_json::Value::Null));
        assert_eq!(val.get("agent_id"), Some(&serde_json::Value::Null));
        assert!(val.get("token").is_none() && val.get("enrollment_token").is_none());
        let back: EnrollTokenIssued = serde_json::from_value(val).unwrap();
        assert_eq!(back, row);
    }
}
