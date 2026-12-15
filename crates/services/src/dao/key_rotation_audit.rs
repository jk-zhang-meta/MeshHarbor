// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-40 overlay-key rotation audit log (`key_rotation_audit`).
//!
//! Every rotation ORDER lands here — dispatched to a live socket, queued for
//! the device's next connect, or refused. Both arms come through one call
//! site (`routes::overlay_key`), so a new refusal cannot forget to audit
//! itself; the same shape as `config_audit`.
//!
//! ⚠️ A row records what the SERVER decided, never what the device did. The
//! device's own account is `agents.key_rotation_report` (a claim), and the
//! key it actually joined with afterwards is `agents.overlay_identity` (what
//! the server verified). Three records, three trust levels — never fold them.
//!
//! Writes are best-effort and must never gate the request. Rows expire after
//! 90 days via `crates/db/src/retention.rs`, matching the other audit logs.

use meshharbor_db::{
    Database,
    sqlx::{self, Row},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::KeyRotationAuditEvent;

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

#[derive(Clone)]
pub struct KeyRotationAuditDao {
    db: Database,
}

impl KeyRotationAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Record one decision. Exactly one of `dispatch` (`pushed` / `queued`)
    /// and `denied` (the refusal's wire string) is `Some`.
    pub async fn record(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        user_id: ObjectId,
        request_id: &str,
        dispatch: Option<&str>,
        denied: Option<&str>,
    ) -> DaoResult<ObjectId> {
        self.record_with_reason(
            tenant_id,
            agent_id,
            user_id,
            request_id,
            dispatch,
            denied,
            Some("manual"),
        )
        .await
    }

    /// Record one decision with an explicit trigger reason (`"manual"`,
    /// `"auto_ttl"`, `"admin_revoke"`).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_with_reason(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        user_id: ObjectId,
        request_id: &str,
        dispatch: Option<&str>,
        denied: Option<&str>,
        reason: Option<&str>,
    ) -> DaoResult<ObjectId> {
        let id = ObjectId::new();
        let at = now_ms_truncated();
        let event = KeyRotationAuditEvent {
            id: Some(id),
            tenant_id,
            agent_id,
            user_id,
            at,
            request_id: request_id.to_string(),
            dispatch: dispatch.map(|s| s.to_string()),
            denied: denied.map(|s| s.to_string()),
            reason: reason.map(|s| s.to_string()),
        };
        let payload = PgDaoHelpers::to_jsonb(&event)?;
        sqlx::query(
            "INSERT INTO key_rotation_audit (id, tenant_id, agent_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(at)
        .bind(payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(id)
    }

    /// "Who has been rotating this device's key?", newest first.
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        pagination: &PaginationParams,
    ) -> DaoResult<PaginatedResult<KeyRotationAuditEvent>> {
        let per_page = pagination.clamped_per_page();
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM key_rotation_audit WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let rows = sqlx::query(
            "SELECT id, payload FROM key_rotation_audit \
             WHERE tenant_id = $1 AND agent_id = $2 \
             ORDER BY at DESC \
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(pagination.limit())
        .bind(pagination.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
            let mut event: KeyRotationAuditEvent = PgDaoHelpers::from_jsonb(payload)?;
            event.id = Some(id);
            items.push(event);
        }

        Ok(PaginatedResult {
            items,
            total,
            page: pagination.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }
}
