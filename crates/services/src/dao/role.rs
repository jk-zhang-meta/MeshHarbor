// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_db::{
    Database,
    models::Role,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};

use super::base::{DaoError, DaoResult, map_pg_err};

pub(crate) const ROLE_COLUMNS: &str = "id, tenant_id, name, description, color, position, permissions, \
    is_default, is_managed, is_mentionable, is_hoisted, created_at, updated_at";

pub(crate) fn row_to_role(row: &PgRow) -> DaoResult<Role> {
    let color: Option<i32> = row.try_get("color").map_err(map_pg_err)?;
    let position: i32 = row.try_get("position").map_err(map_pg_err)?;
    let permissions: i64 = row.try_get("permissions").map_err(map_pg_err)?;

    Ok(Role {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        color: color.map(|c| c as u32),
        position: position.max(0) as u32,
        permissions: permissions as u64,
        is_default: row.try_get("is_default").map_err(map_pg_err)?,
        is_managed: row.try_get("is_managed").map_err(map_pg_err)?,
        is_mentionable: row.try_get("is_mentionable").map_err(map_pg_err)?,
        is_hoisted: row.try_get("is_hoisted").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

#[derive(Clone)]
pub struct RoleDao {
    db: Database,
}

impl RoleDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<Role> {
        let sql = format!("SELECT {ROLE_COLUMNS} FROM roles WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_role(&row)
    }

    pub async fn find_by_id_in_tenant(
        &self,
        tenant_id: ObjectId,
        id: ObjectId,
    ) -> DaoResult<Role> {
        let sql = format!("SELECT {ROLE_COLUMNS} FROM roles WHERE id = $1 AND tenant_id = $2");
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_role(&row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        tenant_id: ObjectId,
        name: String,
        description: Option<String>,
        color: Option<u32>,
        perms: u64,
        is_default: bool,
        is_managed: bool,
        position: u32,
    ) -> DaoResult<Role> {
        let id = ObjectId::new();
        let now = now_ms_truncated();
        let color_i32 = color.map(|c| c as i32);
        let position_i32 = i32::try_from(position)
            .map_err(|_| DaoError::InvalidInput("role position exceeds i32::MAX".into()))?;

        let sql = format!(
            "INSERT INTO roles ({ROLE_COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, FALSE, $10, $10) \
             RETURNING {ROLE_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(&name)
            .bind(description.as_deref())
            .bind(color_i32)
            .bind(position_i32)
            .bind(perms as i64)
            .bind(is_default)
            .bind(is_managed)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row_to_role(&row)
    }

    pub async fn find_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<Role>> {
        let sql = format!(
            "SELECT {ROLE_COLUMNS} FROM roles WHERE tenant_id = $1 ORDER BY position ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_role).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update(
        &self,
        role_id: ObjectId,
        tenant_id: ObjectId,
        name: Option<String>,
        description: Option<String>,
        color: Option<u32>,
        perms: Option<u64>,
        position: Option<u32>,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let color_i32 = color.map(|c| c as i32);
        let perms_i64 = perms.map(|p| p as i64);
        let position_i32 = position
            .map(|p| {
                i32::try_from(p)
                    .map_err(|_| DaoError::InvalidInput("role position exceeds i32::MAX".into()))
            })
            .transpose()?;

        let res = sqlx::query(
            "UPDATE roles \
             SET name = COALESCE($1, name), \
                 description = COALESCE($2, description), \
                 color = COALESCE($3, color), \
                 permissions = COALESCE($4, permissions), \
                 position = COALESCE($5, position), \
                 updated_at = $6 \
             WHERE id = $7 AND tenant_id = $8",
        )
        .bind(name.as_deref())
        .bind(description.as_deref())
        .bind(color_i32)
        .bind(perms_i64)
        .bind(position_i32)
        .bind(now)
        .bind(role_id)
        .bind(tenant_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    pub async fn delete(&self, role_id: ObjectId, tenant_id: ObjectId) -> DaoResult<bool> {
        // Prevent deleting default/managed roles
        let role = self.find_by_id(role_id).await?;
        if role.is_default || role.is_managed {
            return Err(DaoError::Forbidden(
                "Cannot delete default or managed roles".into(),
            ));
        }

        let res = sqlx::query("DELETE FROM roles WHERE id = $1 AND tenant_id = $2")
            .bind(role_id)
            .bind(tenant_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    // FR-82 — `seed_defaults` lived here: a SECOND set of managed-role
    // definitions, Titlecased, with no `guest`, and with a `Moderator` that
    // carried `MANAGE_MEETINGS` and not `REMOTE_CONTROL` — the reverse of the
    // copy that actually ran (`TenantDao::create_default_roles`). It had no
    // callers, so the divergence was invisible and would have shipped a
    // different org the day someone wired it up. The definitions now live
    // once, in `meshharbor_db::models::role::MANAGED_ROLES`.
}
