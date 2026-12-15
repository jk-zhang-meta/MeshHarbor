// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-111 P4a — `touch_presets`: an org's on-screen control presets, the
//! `remote` module's table (spec `docs/fr/FR-111-touch-controls.md` §3d).
//!
//! Every lookup and write is scoped to the tenant, so a foreign id gets the
//! same `NotFound` / `false` a bogus one does. The name is unique per tenant
//! (`uq_touch_presets_tenant_name`), and a clash on it is
//! [`DaoError::DuplicateKey`], on a create and on a rename alike. Rows are
//! deleted, not tombstoned: nothing holds a preset's id but a browser's
//! remembered choice, which falls back to off when the id is gone.

use meshharbor_db::{
    Database,
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{TouchControl, TouchPreset};

use super::base::{DaoResult, PgDaoHelpers, map_pg_err};

const TOUCH_PRESET_COLS: &str =
    "id, tenant_id, name, controls, created_by, updated_by, created_at, updated_at";

fn row_to_preset(row: PgRow) -> DaoResult<TouchPreset> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let controls_val: serde_json::Value = row.try_get("controls").map_err(map_pg_err)?;
    let controls: Vec<TouchControl> = PgDaoHelpers::from_jsonb(controls_val)?;

    Ok(TouchPreset {
        id: Some(id),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        controls,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        updated_by: row.try_get("updated_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

pub struct TouchPresetDao {
    db: Database,
}

impl TouchPresetDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// The org's presets, by name.
    pub async fn list(&self, tenant_id: ObjectId) -> DaoResult<Vec<TouchPreset>> {
        let sql = format!(
            "SELECT {TOUCH_PRESET_COLS} \
             FROM touch_presets \
             WHERE tenant_id = $1 \
             ORDER BY name ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        rows.into_iter().map(row_to_preset).collect()
    }

    pub async fn count(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM touch_presets WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;

        Ok(u64::try_from(total).unwrap_or(0))
    }

    /// Insert one. A name the org already has is `DuplicateKey`.
    pub async fn create(&self, preset: &TouchPreset) -> DaoResult<ObjectId> {
        let id = preset.id.unwrap_or_else(ObjectId::new);
        let controls = PgDaoHelpers::to_jsonb(&preset.controls)?;

        sqlx::query(
            "INSERT INTO touch_presets ( \
                id, tenant_id, name, controls, created_by, updated_by, created_at, updated_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(id)
        .bind(preset.tenant_id)
        .bind(&preset.name)
        .bind(&controls)
        .bind(preset.created_by)
        .bind(preset.updated_by)
        .bind(preset.created_at)
        .bind(preset.updated_at)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(id)
    }

    /// Replace a preset's name and controls, within the tenant, answering the
    /// stored row. `None` when this tenant has no such preset. Matched, not
    /// "modified": saving an unchanged preset is still a success. A rename onto
    /// a name the org already has returns `DaoError::DuplicateKey`.
    pub async fn replace(
        &self,
        tenant_id: ObjectId,
        id: ObjectId,
        name: &str,
        controls: &[TouchControl],
        by: ObjectId,
    ) -> DaoResult<Option<TouchPreset>> {
        let controls_json = PgDaoHelpers::to_jsonb(controls)?;
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE touch_presets \
             SET name = $3, \
                 controls = $4, \
                 updated_by = $5, \
                 updated_at = $6 \
             WHERE id = $1 \
               AND tenant_id = $2 \
             RETURNING {TOUCH_PRESET_COLS}"
        );

        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(name)
            .bind(&controls_json)
            .bind(by)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row.map(row_to_preset).transpose()
    }

    /// Delete one, within the tenant; `false` when there was none.
    pub async fn delete(&self, tenant_id: ObjectId, id: ObjectId) -> DaoResult<bool> {
        let res = sqlx::query("DELETE FROM touch_presets WHERE id = $1 AND tenant_id = $2")
            .bind(id)
            .bind(tenant_id)
            .execute(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }
}
