// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_db::{Database, sqlx};

use super::base::{DaoError, DaoResult, map_pg_err};

/// Single-use ledger for enrollment tokens (`used_tokens`).
///
/// Enrollment tokens are strictly single-use: `id` IS the token's `jti`, so
/// claiming is ONE atomic `INSERT ... ON CONFLICT (id) DO NOTHING RETURNING id`
/// with no read-then-write race and no duplicate-key error noise. Rows age out
/// via `crates/db/src/retention.rs` one hour after `used_at` — comfortably past
/// the 10-minute token lifetime, so a replay always sees the conflict while
/// the ledger stays small.
pub struct UsedTokenDao {
    db: Database,
}

impl UsedTokenDao {
    pub const COLLECTION: &'static str = "used_tokens";

    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Atomically claim `jti` for `purpose`:
    /// - `Ok(true)`  = freshly claimed (first use; caller won it)
    /// - `Ok(false)` = already spent (conflict on primary key `id`)
    /// - `Err(_)`    = database unavailable (callers MUST fail closed)
    pub async fn try_claim(&self, jti: &str, purpose: &str) -> DaoResult<bool> {
        let claimed: Option<String> = sqlx::query_scalar(
            "INSERT INTO used_tokens (id, purpose, used_at) \
             VALUES ($1, $2, NOW()) \
             ON CONFLICT (id) DO NOTHING \
             RETURNING id",
        )
        .bind(jti)
        .bind(purpose)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(claimed.is_some())
    }

    /// Claim `jti` for `purpose`. `Ok(())` = this caller won it (first use);
    /// `Err(DaoError::Validation)` = it was already spent; `Err(DaoError::Sqlx)`
    /// = the ledger could not answer, which is ALSO a refusal (fail CLOSED).
    ///
    /// ## Why this fails CLOSED
    ///
    /// An enrollment writes the agent row immediately after this claim, so it
    /// cannot succeed without PostgreSQL anyway. Failing closed ensures a
    /// transient database blip never opens a replay window while allowing the
    /// caller to distinguish "already used" (401) from "ledger unavailable"
    /// (503, retryable while the token is still within its 10-minute lifetime).
    pub async fn claim(&self, jti: &str, purpose: &str) -> DaoResult<()> {
        match self.try_claim(jti, purpose).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(DaoError::Validation(
                "this enrollment token has already been used".to_string(),
            )),
            Err(e) => {
                tracing::error!(
                    %purpose, %e,
                    "single-use token ledger unavailable; REFUSING the enrollment \
                     (cannot prove this token is unspent)"
                );
                Err(e)
            }
        }
    }
}
