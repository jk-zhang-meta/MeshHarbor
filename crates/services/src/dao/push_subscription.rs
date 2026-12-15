// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_db::{
    Database,
    models::{PushKeys, PushSubscription},
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};

const PUSH_SUB_COLUMNS: &str = "id, user_id, endpoint, keys, created_at";

fn row_to_push_subscription(row: &PgRow) -> DaoResult<PushSubscription> {
    let keys_val: serde_json::Value = row.try_get("keys").map_err(map_pg_err)?;
    Ok(PushSubscription {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        endpoint: row.try_get("endpoint").map_err(map_pg_err)?,
        keys: PgDaoHelpers::from_jsonb(keys_val)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

#[derive(Clone)]
pub struct PushSubscriptionDao {
    db: Database,
}

impl PushSubscriptionDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<PushSubscription> {
        let sql = format!("SELECT {PUSH_SUB_COLUMNS} FROM push_subscriptions WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_push_subscription(&row)
    }

    pub async fn subscribe(
        &self,
        user_id: ObjectId,
        endpoint: String,
        auth: String,
        p256dh: String,
    ) -> DaoResult<PushSubscription> {
        // Reuse existing subscription for (user_id, endpoint) to avoid duplicates.
        let find_sql = format!(
            "SELECT {PUSH_SUB_COLUMNS} FROM push_subscriptions \
             WHERE user_id = $1 AND endpoint = $2 LIMIT 1"
        );
        if let Some(row) = sqlx::query(&find_sql)
            .bind(user_id)
            .bind(&endpoint)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
        {
            return row_to_push_subscription(&row);
        }

        let id = ObjectId::new();
        let now = now_ms_truncated();
        let keys = PgDaoHelpers::to_jsonb(&PushKeys { auth, p256dh })?;

        let insert_sql = format!(
            "INSERT INTO push_subscriptions ({PUSH_SUB_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5) \
             RETURNING {PUSH_SUB_COLUMNS}"
        );
        let row = sqlx::query(&insert_sql)
            .bind(id)
            .bind(user_id)
            .bind(&endpoint)
            .bind(keys)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row_to_push_subscription(&row)
    }

    pub async fn unsubscribe(&self, user_id: ObjectId, endpoint: &str) -> DaoResult<bool> {
        let res =
            sqlx::query("DELETE FROM push_subscriptions WHERE user_id = $1 AND endpoint = $2")
                .bind(user_id)
                .bind(endpoint)
                .execute(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn find_by_user(&self, user_id: ObjectId) -> DaoResult<Vec<PushSubscription>> {
        let sql = format!("SELECT {PUSH_SUB_COLUMNS} FROM push_subscriptions WHERE user_id = $1");
        let rows = sqlx::query(&sql)
            .bind(user_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_push_subscription).collect()
    }

    pub async fn find_by_users(&self, user_ids: &[ObjectId]) -> DaoResult<Vec<PushSubscription>> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql =
            format!("SELECT {PUSH_SUB_COLUMNS} FROM push_subscriptions WHERE user_id = ANY($1)");
        let rows = sqlx::query(&sql)
            .bind(user_ids)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_push_subscription).collect()
    }
}
