// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_db::{
    Database,
    models::ActivationCode,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};

use super::base::{DaoError, DaoResult, map_pg_err};

const ACTIVATION_CODE_COLUMNS: &str = "id, user_id, token, valid_to, created_at";

fn row_to_activation_code(row: &PgRow) -> DaoResult<ActivationCode> {
    Ok(ActivationCode {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        token: row.try_get("token").map_err(map_pg_err)?,
        valid_to: row.try_get("valid_to").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

#[derive(Clone)]
pub struct ActivationCodeDao {
    db: Database,
}

impl ActivationCodeDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<ActivationCode> {
        let sql = format!("SELECT {ACTIVATION_CODE_COLUMNS} FROM activation_codes WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_activation_code(&row)
    }

    pub async fn create(
        &self,
        user_id: ObjectId,
        token: String,
        ttl_minutes: u64,
    ) -> DaoResult<ActivationCode> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;

        // Delete any existing codes for this user
        sqlx::query("DELETE FROM activation_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        let id = ObjectId::new();
        let now = now_ms_truncated();
        let ttl_ms = (ttl_minutes as i64).saturating_mul(60 * 1000);
        let valid_to = from_millis(now.timestamp_millis().saturating_add(ttl_ms));

        let sql = format!(
            "INSERT INTO activation_codes ({ACTIVATION_CODE_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5) \
             RETURNING {ACTIVATION_CODE_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(user_id)
            .bind(&token)
            .bind(valid_to)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        tx.commit().await.map_err(map_pg_err)?;
        row_to_activation_code(&row)
    }

    pub async fn find_valid(
        &self,
        user_id: ObjectId,
        token: &str,
    ) -> DaoResult<Option<ActivationCode>> {
        let sql = format!(
            "SELECT {ACTIVATION_CODE_COLUMNS} \
             FROM activation_codes \
             WHERE user_id = $1 AND token = $2 AND valid_to > NOW() \
             LIMIT 1"
        );
        let row = sqlx::query(&sql)
            .bind(user_id)
            .bind(token)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_activation_code).transpose()
    }

    pub async fn delete_for_user(&self, user_id: ObjectId) -> DaoResult<u64> {
        let res = sqlx::query("DELETE FROM activation_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }
}
