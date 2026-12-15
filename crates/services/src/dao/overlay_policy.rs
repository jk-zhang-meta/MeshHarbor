// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    OverlayPolicy, OverlayRule, OverlaySelector, OverlayTarget,
};
use serde::{Deserialize, Serialize};

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize)]
struct OverlayPolicyPayload {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    sources: Vec<OverlaySelector>,
    #[serde(default)]
    via: Vec<OverlayTarget>,
    #[serde(default)]
    destinations: Vec<OverlayRule>,
}

const SELECT_COLS: &str = "id, tenant_id, name, payload, created_at, updated_at, deleted_at";

fn row_to_policy(row: &sqlx::postgres::PgRow) -> DaoResult<OverlayPolicy> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let name: String = row.try_get("name").map_err(map_pg_err)?;
    let payload_val: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;
    let deleted_at: Option<DateTime<Utc>> = row.try_get("deleted_at").map_err(map_pg_err)?;

    let payload: OverlayPolicyPayload = PgDaoHelpers::from_jsonb(payload_val)?;
    Ok(OverlayPolicy {
        id: Some(id),
        tenant_id,
        name,
        enabled: payload.enabled,
        sources: payload.sources,
        via: payload.via,
        destinations: payload.destinations,
        created_at,
        updated_at,
        deleted_at,
    })
}

/// CRUD for the overlay L3 ACL. Mirrors [`super::tunnel_policy::TunnelPolicyDao`]
/// deliberately — same soft-delete + tenant-scoping conventions — but the rows
/// drive netmap shaping rather than per-flow forward decisions.
#[derive(Clone)]
pub struct OverlayPolicyDao {
    db: Database,
}

impl OverlayPolicyDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn create(
        &self,
        tenant_id: ObjectId,
        name: String,
        enabled: bool,
        sources: Vec<OverlaySelector>,
        via: Vec<OverlayTarget>,
        destinations: Vec<OverlayRule>,
    ) -> DaoResult<OverlayPolicy> {
        let id = ObjectId::new();
        let now = now_ms_truncated();
        let payload = PgDaoHelpers::to_jsonb(&OverlayPolicyPayload {
            enabled,
            sources,
            via,
            destinations,
        })?;

        let sql = format!(
            "INSERT INTO overlay_policies \
                 (id, tenant_id, name, payload, created_at, updated_at, deleted_at) \
             VALUES ($1, $2, $3, $4, $5, $5, NULL) \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(&name)
            .bind(payload)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_policy(&row)
    }

    /// All live policies for a tenant, newest first.
    ///
    /// Read on every overlay join and on every re-fan. Unlike the tunnel gate
    /// (which reads per FLOW), the overlay reads per NETMAP EVENT — joins,
    /// leaves and admin edits — so the query rate is orders of magnitude lower
    /// and a cache would be premature.
    pub async fn list_active_for_tenant(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<OverlayPolicy>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_policies \
             WHERE tenant_id = $1 AND deleted_at IS NULL \
             ORDER BY created_at DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_policy).collect()
    }

    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<OverlayPolicy>> {
        let per_page = params.clamped_per_page();
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM overlay_policies \
             WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_policies \
             WHERE tenant_id = $1 AND deleted_at IS NULL \
             ORDER BY created_at DESC \
             LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        let items = rows
            .iter()
            .map(row_to_policy)
            .collect::<DaoResult<Vec<_>>>()?;

        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// The per-policy lookup the admin routes want: this id, this tenant, and
    /// LIVE. A deleted policy is `NotFound` here exactly as it is absent from
    /// [`Self::list_for_tenant`] and from the netmap compiler's
    /// [`Self::list_active_for_tenant`] (#1829).
    pub async fn find_live_in_tenant(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
    ) -> DaoResult<OverlayPolicy> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_policies \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(policy_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_policy(&row)
    }

    /// The per-policy lookup that also returns a TOMBSTONE (for audit/decision
    /// logs that reference a removed policy by id). Never for a GET of the
    /// policy itself, never for a write, never to compile.
    pub async fn find_any_in_tenant(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
    ) -> DaoResult<OverlayPolicy> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_policies \
             WHERE id = $1 AND tenant_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(policy_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_policy(&row)
    }

    // Same shape (and same allow) as `TunnelPolicyDao::update`: every field is
    // an independent `Option` so a PATCH can leave the rest untouched.
    #[allow(clippy::too_many_arguments)]
    pub async fn update(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
        name: Option<String>,
        enabled: Option<bool>,
        sources: Option<Vec<OverlaySelector>>,
        via: Option<Vec<OverlayTarget>>,
        destinations: Option<Vec<OverlayRule>>,
    ) -> DaoResult<bool> {
        let mut patch = serde_json::Map::new();
        if let Some(e) = enabled {
            patch.insert("enabled".into(), serde_json::Value::Bool(e));
        }
        if let Some(s) = sources {
            patch.insert("sources".into(), PgDaoHelpers::to_jsonb(&s)?);
        }
        if let Some(v) = via {
            patch.insert("via".into(), PgDaoHelpers::to_jsonb(&v)?);
        }
        if let Some(d) = destinations {
            patch.insert("destinations".into(), PgDaoHelpers::to_jsonb(&d)?);
        }
        let patch_val = serde_json::Value::Object(patch);
        let now = now_ms_truncated();

        let res = sqlx::query(
            "UPDATE overlay_policies \
             SET name = COALESCE($3, name), \
                 payload = payload || $4::jsonb, \
                 updated_at = $5 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(policy_id)
        .bind(tenant_id)
        .bind(name.as_deref())
        .bind(patch_val)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }

    /// Tombstone a LIVE row. `deleted_at` is the removal time and is written
    /// once: a repeat on a tombstone matches nothing and reports `false`, which
    /// the route answers with 404 (#1829).
    pub async fn soft_delete(&self, tenant_id: ObjectId, policy_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_policies \
             SET deleted_at = $3, updated_at = $3 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(policy_id)
        .bind(tenant_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected() > 0)
    }
}
