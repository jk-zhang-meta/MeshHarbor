// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::Utc;
use dashmap::DashMap;
use meshharbor_db::{
    Database,
    models::{BackgroundTask, TaskCategory, TaskStatus},
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};

use crate::dao::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

const TASK_COLUMNS: &str = "id, tenant_id, user_id, task_type, category, status, params, logs, \
    progress, file_path, file_name, error, started_at, completed_at, expires_at, \
    created_at, updated_at";

fn task_category_to_str(cat: &TaskCategory) -> &'static str {
    match cat {
        TaskCategory::Recording => "recording",
        TaskCategory::Export => "export",
        TaskCategory::Import => "import",
    }
}

fn task_status_to_str(status: &TaskStatus) -> &'static str {
    match status {
        TaskStatus::Pending => "pending",
        TaskStatus::Processing => "processing",
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
        TaskStatus::Expired => "expired",
    }
}

fn row_to_task(row: &PgRow) -> DaoResult<BackgroundTask> {
    let raw_category: String = row.try_get("category").map_err(map_pg_err)?;
    let category: TaskCategory =
        serde_json::from_value(serde_json::Value::String(raw_category))?;
    let raw_status: String = row.try_get("status").map_err(map_pg_err)?;
    let status: TaskStatus = serde_json::from_value(serde_json::Value::String(raw_status))?;
    let raw_progress: i16 = row.try_get("progress").map_err(map_pg_err)?;

    Ok(BackgroundTask {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        user_id: row.try_get("user_id").map_err(map_pg_err)?,
        task_type: row.try_get("task_type").map_err(map_pg_err)?,
        category,
        status,
        params: row.try_get("params").map_err(map_pg_err)?,
        logs: row.try_get("logs").map_err(map_pg_err)?,
        progress: raw_progress.clamp(0, i16::from(u8::MAX)) as u8,
        file_path: row.try_get("file_path").map_err(map_pg_err)?,
        file_name: row.try_get("file_name").map_err(map_pg_err)?,
        error: row.try_get("error").map_err(map_pg_err)?,
        started_at: row.try_get("started_at").map_err(map_pg_err)?,
        completed_at: row.try_get("completed_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

/// Hybrid in-memory + PostgreSQL task store (pattern from lgr/pcon_plus)
pub struct TaskStore {
    db: Database,
    pub cache: DashMap<ObjectId, BackgroundTask>,
}

impl TaskStore {
    pub fn new(db: &Database) -> Self {
        Self {
            db: db.clone(),
            cache: DashMap::new(),
        }
    }

    pub async fn insert(&self, task: &BackgroundTask) -> DaoResult<ObjectId> {
        let id = task.id.unwrap_or_else(ObjectId::new);
        let sql = format!(
            "INSERT INTO background_tasks ({TASK_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)"
        );
        sqlx::query(&sql)
            .bind(id)
            .bind(task.tenant_id)
            .bind(task.user_id)
            .bind(&task.task_type)
            .bind(task_category_to_str(&task.category))
            .bind(task_status_to_str(&task.status))
            .bind(&task.params)
            .bind(&task.logs)
            .bind(i16::from(task.progress))
            .bind(task.file_path.as_deref())
            .bind(task.file_name.as_deref())
            .bind(task.error.as_deref())
            .bind(task.started_at)
            .bind(task.completed_at)
            .bind(task.expires_at)
            .bind(task.created_at)
            .bind(task.updated_at)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let mut cached = task.clone();
        cached.id = Some(id);
        self.cache.insert(id, cached);
        Ok(id)
    }

    pub async fn get(&self, id: ObjectId) -> DaoResult<BackgroundTask> {
        // Check cache first (enforcing TTL expiry)
        if let Some(entry) = self.cache.get(&id) {
            if entry.expires_at > Utc::now() {
                return Ok(entry.clone());
            }
            drop(entry);
            self.cache.remove(&id);
            return Err(DaoError::NotFound);
        }

        // Fall back to DB (always enforcing expires_at > NOW())
        let sql = format!(
            "SELECT {TASK_COLUMNS} FROM background_tasks WHERE id = $1 AND expires_at > NOW()"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        let task = row_to_task(&row)?;
        self.cache.insert(id, task.clone());
        Ok(task)
    }

    pub async fn list_for_user(
        &self,
        tenant_id: ObjectId,
        user_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<BackgroundTask>> {
        let per_page = params.clamped_per_page();

        let total_row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS total \
             FROM background_tasks \
             WHERE tenant_id = $1 AND user_id = $2 AND expires_at > NOW()",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = total_row
            .try_get::<i64, _>("total")
            .map_err(map_pg_err)?
            .max(0) as u64;

        let list_sql = format!(
            "SELECT {TASK_COLUMNS} \
             FROM background_tasks \
             WHERE tenant_id = $1 AND user_id = $2 AND expires_at > NOW() \
             ORDER BY created_at DESC, id DESC \
             LIMIT $3 OFFSET $4"
        );
        let rows = sqlx::query(&list_sql)
            .bind(tenant_id)
            .bind(user_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows.iter().map(row_to_task).collect::<DaoResult<Vec<_>>>()?;

        Ok(PaginatedResult {
            items,
            total,
            page: params.page,
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    pub async fn update_progress(
        &self,
        id: ObjectId,
        progress: u8,
        log_entry: Option<String>,
    ) -> DaoResult<()> {
        let now = now_ms_truncated();
        if let Some(ref log) = log_entry {
            sqlx::query(
                "UPDATE background_tasks \
                 SET progress = $1, logs = array_append(logs, $2), updated_at = $3 \
                 WHERE id = $4 AND expires_at > NOW()",
            )
            .bind(i16::from(progress))
            .bind(log)
            .bind(now)
            .bind(id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        } else {
            sqlx::query(
                "UPDATE background_tasks \
                 SET progress = $1, updated_at = $2 \
                 WHERE id = $3 AND expires_at > NOW()",
            )
            .bind(i16::from(progress))
            .bind(now)
            .bind(id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        }

        // Update cache
        if let Some(mut task) = self.cache.get_mut(&id) {
            task.progress = progress;
            if let Some(log) = log_entry {
                task.logs.push(log);
            }
            task.updated_at = now;
        }

        Ok(())
    }

    pub async fn complete(
        &self,
        id: ObjectId,
        file_path: Option<String>,
        file_name: Option<String>,
    ) -> DaoResult<()> {
        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE background_tasks \
             SET status = 'completed', \
                 progress = 100, \
                 file_path = $1, \
                 file_name = $2, \
                 completed_at = $3, \
                 updated_at = $3 \
             WHERE id = $4 AND expires_at > NOW()",
        )
        .bind(file_path.as_deref())
        .bind(file_name.as_deref())
        .bind(now)
        .bind(id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        if let Some(mut task) = self.cache.get_mut(&id) {
            task.status = TaskStatus::Completed;
            task.progress = 100;
            task.file_path = file_path;
            task.file_name = file_name;
            task.completed_at = Some(now);
            task.updated_at = now;
        }

        Ok(())
    }

    pub async fn fail(&self, id: ObjectId, error: String) -> DaoResult<()> {
        let now = now_ms_truncated();
        sqlx::query(
            "UPDATE background_tasks \
             SET status = 'failed', \
                 error = $1, \
                 completed_at = $2, \
                 updated_at = $2 \
             WHERE id = $3 AND expires_at > NOW()",
        )
        .bind(&error)
        .bind(now)
        .bind(id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        if let Some(mut task) = self.cache.get_mut(&id) {
            task.status = TaskStatus::Failed;
            task.error = Some(error);
            task.completed_at = Some(now);
            task.updated_at = now;
        }

        Ok(())
    }

    pub fn cleanup_cache(&self) {
        let now = Utc::now();
        self.cache.retain(|_, task| {
            task.expires_at > now
                && matches!(task.status, TaskStatus::Pending | TaskStatus::Processing)
        });
    }
}
