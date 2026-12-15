// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    DestinationRule, PolicySubject, PolicyTarget, TunnelPolicy,
};
use serde::{Deserialize, Serialize};

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

#[derive(Serialize, Deserialize)]
struct TunnelPolicyPayload {
    #[serde(default)]
    subjects: Vec<PolicySubject>,
    #[serde(default)]
    targets: Vec<PolicyTarget>,
    #[serde(default)]
    allowlist: Vec<DestinationRule>,
    #[serde(default)]
    max_concurrent_flows: Option<u32>,
    #[serde(default)]
    max_bytes_per_session: Option<u64>,
}

const SELECT_COLS: &str = "id, tenant_id, name, payload, created_at, updated_at, deleted_at";

fn row_to_policy(row: &sqlx::postgres::PgRow) -> DaoResult<TunnelPolicy> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let name: String = row.try_get("name").map_err(map_pg_err)?;
    let payload_val: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;
    let deleted_at: Option<DateTime<Utc>> = row.try_get("deleted_at").map_err(map_pg_err)?;

    let payload: TunnelPolicyPayload = PgDaoHelpers::from_jsonb(payload_val)?;
    Ok(TunnelPolicy {
        id: Some(id),
        tenant_id,
        name,
        subjects: payload.subjects,
        targets: payload.targets,
        allowlist: payload.allowlist,
        max_concurrent_flows: payload.max_concurrent_flows,
        max_bytes_per_session: payload.max_bytes_per_session,
        created_at,
        updated_at,
        deleted_at,
    })
}

#[derive(Clone)]
pub struct TunnelPolicyDao {
    db: Database,
}

impl TunnelPolicyDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        tenant_id: ObjectId,
        name: String,
        subjects: Vec<PolicySubject>,
        targets: Vec<PolicyTarget>,
        allowlist: Vec<DestinationRule>,
        max_concurrent_flows: Option<u32>,
        max_bytes_per_session: Option<u64>,
    ) -> DaoResult<TunnelPolicy> {
        let id = ObjectId::new();
        let now = now_ms_truncated();
        let payload = PgDaoHelpers::to_jsonb(&TunnelPolicyPayload {
            subjects,
            targets,
            allowlist,
            max_concurrent_flows,
            max_bytes_per_session,
        })?;

        let sql = format!(
            "INSERT INTO tunnel_policies \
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

    /// All live (non-soft-deleted) policies for a tenant. The
    /// server-side ACL gate fetches this set on every
    /// `TcpForwardRequest` and runs the in-memory evaluator.
    pub async fn list_active_for_tenant(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<TunnelPolicy>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_policies \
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
    ) -> DaoResult<PaginatedResult<TunnelPolicy>> {
        let per_page = params.clamped_per_page();
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tunnel_policies \
             WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_policies \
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
    /// [`Self::list_for_tenant`] and from [`Self::list_active_for_tenant`] (#1829).
    pub async fn find_live_in_tenant(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
    ) -> DaoResult<TunnelPolicy> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_policies \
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
    /// logs that reference a removed policy by id).
    pub async fn find_any_in_tenant(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
    ) -> DaoResult<TunnelPolicy> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_policies \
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

    #[allow(clippy::too_many_arguments)]
    pub async fn update(
        &self,
        tenant_id: ObjectId,
        policy_id: ObjectId,
        name: Option<String>,
        subjects: Option<Vec<PolicySubject>>,
        targets: Option<Vec<PolicyTarget>>,
        allowlist: Option<Vec<DestinationRule>>,
        max_concurrent_flows: Option<Option<u32>>,
        max_bytes_per_session: Option<Option<u64>>,
    ) -> DaoResult<bool> {
        let mut patch = serde_json::Map::new();
        if let Some(s) = subjects {
            patch.insert("subjects".into(), PgDaoHelpers::to_jsonb(&s)?);
        }
        if let Some(t) = targets {
            patch.insert("targets".into(), PgDaoHelpers::to_jsonb(&t)?);
        }
        if let Some(a) = allowlist {
            patch.insert("allowlist".into(), PgDaoHelpers::to_jsonb(&a)?);
        }
        if let Some(c) = max_concurrent_flows {
            patch.insert(
                "max_concurrent_flows".into(),
                match c {
                    Some(v) => serde_json::Value::from(v),
                    None => serde_json::Value::Null,
                },
            );
        }
        if let Some(b) = max_bytes_per_session {
            patch.insert(
                "max_bytes_per_session".into(),
                match b {
                    Some(v) => serde_json::Value::from(v),
                    None => serde_json::Value::Null,
                },
            );
        }
        let patch_val = serde_json::Value::Object(patch);
        let now = now_ms_truncated();

        let res = sqlx::query(
            "UPDATE tunnel_policies \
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
            "UPDATE tunnel_policies \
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
