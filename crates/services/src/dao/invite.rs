// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::Utc;
use meshharbor_db::{
    Database,
    models::{Invite, InviteStatus},
    sqlx::{self, Row, postgres::PgRow},
};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

const INVITE_COLUMNS: &str = "id, tenant_id, room_id, code, inviter_id, target_email, \
    target_user_id, max_uses, use_count, expires_at, assign_role_ids, status, \
    created_at, updated_at";

fn row_to_invite(row: &PgRow) -> DaoResult<Invite> {
    let max_uses: Option<i32> = row.try_get("max_uses").map_err(map_pg_err)?;
    let use_count: i32 = row.try_get("use_count").map_err(map_pg_err)?;
    let raw_status: String = row.try_get("status").map_err(map_pg_err)?;
    let status: InviteStatus = serde_json::from_value(serde_json::Value::String(raw_status))?;

    Ok(Invite {
        id: Some(row.try_get("id").map_err(map_pg_err)?),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        room_id: row.try_get("room_id").map_err(map_pg_err)?,
        code: row.try_get("code").map_err(map_pg_err)?,
        inviter_id: row.try_get("inviter_id").map_err(map_pg_err)?,
        target_email: row.try_get("target_email").map_err(map_pg_err)?,
        target_user_id: row.try_get("target_user_id").map_err(map_pg_err)?,
        max_uses: max_uses.map(|v| v.max(0) as u32),
        use_count: use_count.max(0) as u32,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        assign_role_ids: row.try_get("assign_role_ids").map_err(map_pg_err)?,
        status,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

#[derive(Clone)]
pub struct InviteDao {
    db: Database,
}

pub struct CreateInviteParams {
    pub target_email: Option<String>,
    pub max_uses: Option<u32>,
    pub expires_in_hours: Option<u64>,
    pub assign_role_ids: Vec<ObjectId>,
}

impl InviteDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<Invite> {
        let sql = format!("SELECT {INVITE_COLUMNS} FROM invites WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_invite(&row)
    }

    pub async fn create(
        &self,
        tenant_id: ObjectId,
        inviter_id: ObjectId,
        params: CreateInviteParams,
    ) -> DaoResult<Invite> {
        let id = ObjectId::new();
        let code = nanoid::nanoid!(21);
        let now = now_ms_truncated();

        let max_uses = if params.target_email.is_some() {
            Some(1_u32)
        } else {
            params.max_uses
        };
        let max_uses_i32 = max_uses
            .map(|v| {
                i32::try_from(v)
                    .map_err(|_| DaoError::InvalidInput("max_uses exceeds i32::MAX".into()))
            })
            .transpose()?;

        let expires_at = params.expires_in_hours.map(|hours| {
            let millis = now
                .timestamp_millis()
                .saturating_add((hours as i64).saturating_mul(3600 * 1000));
            from_millis(millis)
        });

        let sql = format!(
            "INSERT INTO invites ({INVITE_COLUMNS}) \
             VALUES ($1, $2, NULL, $3, $4, $5, NULL, $6, 0, $7, $8, 'active', $9, $9) \
             RETURNING {INVITE_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(&code)
            .bind(inviter_id)
            .bind(params.target_email.as_deref())
            .bind(max_uses_i32)
            .bind(expires_at)
            .bind(&params.assign_role_ids)
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        row_to_invite(&row)
    }

    pub async fn find_by_code(&self, code: &str) -> DaoResult<Invite> {
        let sql = format!("SELECT {INVITE_COLUMNS} FROM invites WHERE code = $1");
        let row = sqlx::query(&sql)
            .bind(code)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_invite(&row)
    }

    /// FR-11: `q` = escaped `ILIKE` over `code`/`target_email`; `status` = exact
    /// match on the snake_case enum string; `sort` maps a route-whitelisted
    /// key (default: `created_at` desc, today's order). `id` tiebreak keeps
    /// pages disjoint.
    pub async fn list_by_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
        q: Option<&str>,
        status: Option<&str>,
        sort: Option<&str>,
        desc: bool,
    ) -> DaoResult<PaginatedResult<Invite>> {
        let q_pattern = q
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", PgDaoHelpers::escape_ilike(s)));
        let status_filter = status.map(str::trim).filter(|s| !s.is_empty());

        let order_by = match (sort, desc) {
            (Some("target_email"), true) => "target_email DESC NULLS LAST, id DESC",
            (Some("target_email"), false) => "target_email ASC NULLS FIRST, id ASC",
            (Some("status"), true) => "status DESC, id DESC",
            (Some("status"), false) => "status ASC, id ASC",
            (Some("created_at"), true) => "created_at DESC, id DESC",
            (Some("created_at"), false) => "created_at ASC, id ASC",
            _ => "created_at DESC, id DESC",
        };

        let per_page = params.clamped_per_page();

        let total_row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS total \
             FROM invites \
             WHERE tenant_id = $1 \
               AND ($2::text IS NULL OR code ILIKE $2 ESCAPE '\\' OR target_email ILIKE $2 ESCAPE '\\') \
               AND ($3::text IS NULL OR status = $3)",
        )
        .bind(tenant_id)
        .bind(q_pattern.as_deref())
        .bind(status_filter)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = total_row
            .try_get::<i64, _>("total")
            .map_err(map_pg_err)?
            .max(0) as u64;

        let list_sql = format!(
            "SELECT {INVITE_COLUMNS} \
             FROM invites \
             WHERE tenant_id = $1 \
               AND ($2::text IS NULL OR code ILIKE $2 ESCAPE '\\' OR target_email ILIKE $2 ESCAPE '\\') \
               AND ($3::text IS NULL OR status = $3) \
             ORDER BY {order_by} \
             LIMIT $4 OFFSET $5"
        );
        let rows = sqlx::query(&list_sql)
            .bind(tenant_id)
            .bind(q_pattern.as_deref())
            .bind(status_filter)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let items = rows
            .iter()
            .map(row_to_invite)
            .collect::<DaoResult<Vec<_>>>()?;

        Ok(PaginatedResult {
            items,
            total,
            page: params.clamped_page(),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// Atomically increment `use_count` and transition to `exhausted` if
    /// `use_count + 1 >= max_uses`. Fails if exhausted, expired, or revoked.
    pub async fn increment_use_count(&self, invite_id: ObjectId) -> DaoResult<Invite> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE invites \
             SET use_count = use_count + 1, \
                 status = CASE \
                     WHEN max_uses IS NOT NULL AND use_count + 1 >= max_uses THEN 'exhausted' \
                     ELSE status \
                 END, \
                 updated_at = $1 \
             WHERE id = $2 \
               AND status = 'active' \
               AND (max_uses IS NULL OR use_count < max_uses) \
               AND (expires_at IS NULL OR expires_at > NOW()) \
             RETURNING {INVITE_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(now)
            .bind(invite_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or_else(|| {
                DaoError::Validation(
                    "Invite cannot be used (exhausted, expired, or revoked)".to_string(),
                )
            })?;

        row_to_invite(&row)
    }

    pub async fn revoke(&self, invite_id: ObjectId, tenant_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE invites SET status = 'revoked', updated_at = $1 \
             WHERE id = $2 AND tenant_id = $3",
        )
        .bind(now)
        .bind(invite_id)
        .bind(tenant_id)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Validate that an invite is still usable.
    pub fn validate(&self, invite: &Invite) -> DaoResult<()> {
        match invite.status {
            InviteStatus::Active => {}
            InviteStatus::Revoked => {
                return Err(DaoError::Validation("Invite has been revoked".to_string()));
            }
            InviteStatus::Exhausted => {
                return Err(DaoError::Validation(
                    "Invite has been fully used".to_string(),
                ));
            }
            InviteStatus::Expired => {
                return Err(DaoError::Validation("Invite has expired".to_string()));
            }
        }

        // Check expiry
        if let Some(expires_at) = invite.expires_at
            && Utc::now().timestamp_millis() > expires_at.timestamp_millis()
        {
            return Err(DaoError::Validation("Invite has expired".to_string()));
        }

        // Check use count
        if let Some(max) = invite.max_uses
            && invite.use_count >= max
        {
            return Err(DaoError::Validation(
                "Invite has been fully used".to_string(),
            ));
        }

        Ok(())
    }
}
