// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_db::{
    Database,
    sqlx::{self, Row},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::TunnelAuditEvent;

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

#[derive(Clone)]
pub struct TunnelAuditDao {
    db: Database,
}

impl TunnelAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Append a single event. Append-only — never edit a row after
    /// insert (90 d retention handles cleanup). Used by every interesting
    /// happening in `ws/tunnel.rs` and the agent's `tunnel::dialer`.
    pub async fn append(&self, event: &TunnelAuditEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        let mut stored = event.clone();
        stored.id = Some(id);
        let payload = PgDaoHelpers::to_jsonb(&stored)?;

        sqlx::query(
            "INSERT INTO tunnel_audit \
                 (id, tenant_id, tunnel_session_id, user_id, dst_host, at, payload) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(stored.tenant_id)
        .bind(stored.tunnel_session_id)
        .bind(stored.user_id)
        .bind(stored.dst_host.as_deref())
        .bind(stored.at)
        .bind(payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(id)
    }

    /// All events for one `tunnel forward` invocation, oldest-first.
    /// Backs the admin "session reconstruct" view.
    pub async fn list_for_session(
        &self,
        tunnel_session_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<TunnelAuditEvent>> {
        let per_page = params.clamped_per_page();
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tunnel_audit WHERE tunnel_session_id = $1",
        )
        .bind(tunnel_session_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let rows = sqlx::query(
            "SELECT id, payload FROM tunnel_audit \
             WHERE tunnel_session_id = $1 \
             ORDER BY at ASC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tunnel_session_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = decode_events(rows)?;
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// All events for a tenant, newest-first. Compound index
    /// `(tenant_id, at DESC)` makes this efficient. Backs the admin search
    /// view's default "last 24h" tab.
    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<TunnelAuditEvent>> {
        let per_page = params.clamped_per_page();
        let total_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM tunnel_audit WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let rows = sqlx::query(
            "SELECT id, payload FROM tunnel_audit \
             WHERE tenant_id = $1 \
             ORDER BY at DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(params.limit())
        .bind(params.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = decode_events(rows)?;
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// "Who connected to db.intranet:5432 in the last 7 days?" —
    /// backed by the compound `(tenant_id, dst_host, at DESC)` index.
    /// T4 admin UI search uses this. `dst_port` is optional so callers
    /// can answer "any port on this host" too.
    pub async fn search_by_destination(
        &self,
        tenant_id: ObjectId,
        dst_host: &str,
        dst_port: Option<u16>,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<TunnelAuditEvent>> {
        let per_page = params.clamped_per_page();
        let (total_i64, rows) = if let Some(p) = dst_port {
            let port_i32 = i32::from(p);
            let total_i64: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM tunnel_audit \
                 WHERE tenant_id = $1 AND dst_host = $2 \
                   AND (payload->>'dst_port')::integer = $3",
            )
            .bind(tenant_id)
            .bind(dst_host)
            .bind(port_i32)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;

            let rows = sqlx::query(
                "SELECT id, payload FROM tunnel_audit \
                 WHERE tenant_id = $1 AND dst_host = $2 \
                   AND (payload->>'dst_port')::integer = $3 \
                 ORDER BY at DESC \
                 LIMIT $4 OFFSET $5",
            )
            .bind(tenant_id)
            .bind(dst_host)
            .bind(port_i32)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

            (total_i64, rows)
        } else {
            let total_i64: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM tunnel_audit \
                 WHERE tenant_id = $1 AND dst_host = $2",
            )
            .bind(tenant_id)
            .bind(dst_host)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;

            let rows = sqlx::query(
                "SELECT id, payload FROM tunnel_audit \
                 WHERE tenant_id = $1 AND dst_host = $2 \
                 ORDER BY at DESC \
                 LIMIT $3 OFFSET $4",
            )
            .bind(tenant_id)
            .bind(dst_host)
            .bind(params.limit())
            .bind(params.offset())
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;

            (total_i64, rows)
        };

        let total = u64::try_from(total_i64).unwrap_or(0);
        let items = decode_events(rows)?;
        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }
}

fn decode_events(rows: Vec<sqlx::postgres::PgRow>) -> DaoResult<Vec<TunnelAuditEvent>> {
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
        let payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
        let mut event: TunnelAuditEvent = PgDaoHelpers::from_jsonb(payload)?;
        event.id = Some(id);
        items.push(event);
    }
    Ok(items)
}
