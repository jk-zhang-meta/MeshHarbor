// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_db::{
    Database,
    models::{Notification, NotificationSource, NotificationType},
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

const NOTIFICATION_COLUMNS: &str =
    "id, tenant_id, user_id, notification_type, title, body, link, source, is_read, read_at, created_at";

fn notification_type_to_str(kind: &NotificationType) -> DaoResult<String> {
    let val = serde_json::to_value(kind)?;
    Ok(val.as_str().unwrap_or("other").to_string())
}

fn row_to_notification(row: &PgRow) -> DaoResult<Notification> {
    let raw_type: String = row.try_get("notification_type").map_err(map_pg_err)?;
    let notification_type: NotificationType =
        serde_json::from_value(serde_json::Value::String(raw_type))?;
    let source_val: serde_json::Value = row.try_get("source").map_err(map_pg_err)?;

    Ok(Notification {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        notification_type,
        title: row.try_get("title").map_err(map_pg_err)?,
        body: row.try_get("body").map_err(map_pg_err)?,
        link: row.try_get("link").map_err(map_pg_err)?,
        source: PgDaoHelpers::from_jsonb(source_val)?,
        is_read: row.try_get("is_read").map_err(map_pg_err)?,
        read_at: row.try_get("read_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

#[derive(Clone)]
pub struct NotificationDao {
    db: Database,
}

impl NotificationDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<Notification> {
        let sql = format!("SELECT {NOTIFICATION_COLUMNS} FROM notifications WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_notification(&row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        notification_type: NotificationType,
        title: String,
        body: String,
        link: Option<String>,
        source: NotificationSource,
    ) -> DaoResult<Notification> {
        let id = ObjectId::new();
        let now = now_ms_truncated();
        let type_str = notification_type_to_str(&notification_type)?;
        let source_json = PgDaoHelpers::to_jsonb(&source)?;

        let sql = format!(
            "INSERT INTO notifications ({NOTIFICATION_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, FALSE, NULL, $9) \
             RETURNING {NOTIFICATION_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(user_id)
            .bind(type_str)
            .bind(&title)
            .bind(&body)
            .bind(link.as_deref())
            .bind(source_json)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row_to_notification(&row)
    }

    pub async fn find_for_user(
        &self,
        user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<Notification>> {
        let per_page = params.clamped_per_page();

        let total_row = sqlx::query("SELECT COUNT(*)::BIGINT AS total FROM notifications WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let total = total_row
            .try_get::<i64, _>("total")
            .map_err(map_pg_err)?
            .max(0) as u64;

        let list_sql = format!(
            "SELECT {NOTIFICATION_COLUMNS} \
             FROM notifications \
             WHERE user_id = $1 \
             ORDER BY created_at DESC, id DESC \
             LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(&list_sql)
            .bind(user_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .iter()
            .map(row_to_notification)
            .collect::<DaoResult<Vec<_>>>()?;

        Ok(PaginatedResult {
            items,
            total,
            page: params.clamped_page(),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    pub async fn find_unread_for_user(
        &self,
        user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<Notification>> {
        let per_page = params.clamped_per_page();

        let total_row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS total FROM notifications WHERE user_id = $1 AND NOT is_read",
        )
        .bind(user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = total_row
            .try_get::<i64, _>("total")
            .map_err(map_pg_err)?
            .max(0) as u64;

        let list_sql = format!(
            "SELECT {NOTIFICATION_COLUMNS} \
             FROM notifications \
             WHERE user_id = $1 AND NOT is_read \
             ORDER BY created_at DESC, id DESC \
             LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(&list_sql)
            .bind(user_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .iter()
            .map(row_to_notification)
            .collect::<DaoResult<Vec<_>>>()?;

        Ok(PaginatedResult {
            items,
            total,
            page: params.clamped_page(),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    pub async fn unread_count(&self, user_id: ObjectId) -> DaoResult<u64> {
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS total FROM notifications WHERE user_id = $1 AND NOT is_read",
        )
        .bind(user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(row
            .try_get::<i64, _>("total")
            .map_err(map_pg_err)?
            .max(0) as u64)
    }

    pub async fn mark_read(&self, notification_id: ObjectId, user_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE notifications SET is_read = TRUE, read_at = $1 \
             WHERE id = $2 AND user_id = $3",
        )
        .bind(now)
        .bind(notification_id)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn mark_all_read(&self, user_id: ObjectId) -> DaoResult<u64> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE notifications SET is_read = TRUE, read_at = $1 \
             WHERE user_id = $2 AND NOT is_read",
        )
        .bind(now)
        .bind(user_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    /// P4 — one aggregation feeding `/api/user/unread-summary`: the user's
    /// unread notifications grouped per tenant, with mention + consent
    /// sub-counts split out (the discriminants are the snake_case serde
    /// names of [`NotificationType`]).
    pub async fn unread_by_tenant(&self, user_id: ObjectId) -> DaoResult<Vec<TenantUnread>> {
        let rows = sqlx::query(
            "SELECT tenant_id, \
                    COUNT(*)::BIGINT AS total, \
                    COUNT(*) FILTER (WHERE notification_type = 'mention')::BIGINT AS mentions, \
                    COUNT(*) FILTER (WHERE notification_type = 'consent_request')::BIGINT AS consents \
             FROM notifications \
             WHERE user_id = $1 AND NOT is_read \
             GROUP BY tenant_id",
        )
        .bind(user_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(TenantUnread {
                tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
                total: row
                    .try_get::<i64, _>("total")
                    .map_err(map_pg_err)?
                    .max(0) as u64,
                mentions: row
                    .try_get::<i64, _>("mentions")
                    .map_err(map_pg_err)?
                    .max(0) as u64,
                consents: row
                    .try_get::<i64, _>("consents")
                    .map_err(map_pg_err)?
                    .max(0) as u64,
            });
        }
        Ok(results)
    }
}

/// One tenant's unread-notification slice (see [`NotificationDao::unread_by_tenant`]).
#[derive(Debug, Clone)]
pub struct TenantUnread {
    pub tenant_id: ObjectId,
    pub total: u64,
    pub mentions: u64,
    pub consents: u64,
}
