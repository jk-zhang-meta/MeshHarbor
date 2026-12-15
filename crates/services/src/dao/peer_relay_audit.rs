// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-19 peer-relay decision log (`peer_relay_audit`).
//!
//! Two decisions land here, both arms of each: an admin's APPROVAL of a device
//! as an org relay (`routes::peer_relay::set_policy`) and the server's MINT of
//! a relay session between two nodes (`ws::overlay`, P3c). The refused rows
//! are the point — an admin probing which devices they can turn into a
//! chokepoint, or a node probing which peers it can reach through one, must
//! leave a trace.
//!
//! ⚠️ A mint row records the DECISION, never the session: the server pushes a
//! session to three devices and its involvement ends there. Bytes relayed are
//! the relay device's own account of itself (`NodeStatus`) — a claim — and are
//! deliberately not folded in here, the same split as `ssh_audit` /
//! `ssh_activity`.
//!
//! ⚠️ With `peer_relay_mode = off` NOTHING is written: the acceptance
//! criterion is zero rows, so the mint checks the mode before it audits.
//!
//! Writes are best-effort and must never gate the request; the caller logs a
//! failed insert and proceeds. Rows expire after 90 days via
//! `crates/db/src/retention.rs`, matching the other decision logs.

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row},
};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::PeerRelayAuditEvent;

use super::base::{DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err};

#[derive(Clone)]
pub struct PeerRelayAuditDao {
    db: Database,
}

impl PeerRelayAuditDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// Record one decision, granted or refused. The event carries its own
    /// `denied`, so both arms come through here and a new refusal cannot
    /// forget to audit itself.
    pub async fn record(&self, event: PeerRelayAuditEvent) -> DaoResult<ObjectId> {
        let id = event.id.unwrap_or_else(ObjectId::new);
        let mut stored = event;
        stored.id = Some(id);
        let payload = PgDaoHelpers::to_jsonb(&stored)?;

        sqlx::query(
            "INSERT INTO peer_relay_audit \
                 (id, tenant_id, agent_id, requester_node_id, at, payload) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(stored.tenant_id)
        .bind(stored.agent_id)
        .bind(stored.requester_node_id)
        .bind(stored.at)
        .bind(payload)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(id)
    }

    /// Bulk-insert buffered peer-relay audit events in a single PostgreSQL
    /// `UNNEST` round-trip. Returns the number of inserted rows.
    pub async fn insert_batch(&self, rows: &[PeerRelayAuditEvent]) -> DaoResult<u64> {
        if rows.is_empty() {
            return Ok(0);
        }

        let len = rows.len();
        let mut ids: Vec<ObjectId> = Vec::with_capacity(len);
        let mut tenant_ids: Vec<ObjectId> = Vec::with_capacity(len);
        let mut agent_ids: Vec<Option<ObjectId>> = Vec::with_capacity(len);
        let mut requester_node_ids: Vec<Option<ObjectId>> = Vec::with_capacity(len);
        let mut ats: Vec<DateTime<Utc>> = Vec::with_capacity(len);
        let mut payloads: Vec<serde_json::Value> = Vec::with_capacity(len);

        for event in rows {
            let id = event.id.unwrap_or_else(ObjectId::new);
            let mut stored = event.clone();
            stored.id = Some(id);
            let payload = PgDaoHelpers::to_jsonb(&stored)?;

            ids.push(id);
            tenant_ids.push(stored.tenant_id);
            agent_ids.push(stored.agent_id);
            requester_node_ids.push(stored.requester_node_id);
            ats.push(stored.at);
            payloads.push(payload);
        }

        let res = sqlx::query(
            "INSERT INTO peer_relay_audit \
                 (id, tenant_id, agent_id, requester_node_id, at, payload) \
             SELECT * FROM UNNEST( \
                 $1::text[], \
                 $2::text[], \
                 $3::text[], \
                 $4::text[], \
                 $5::timestamptz[], \
                 $6::jsonb[] \
             )",
        )
        .bind(&ids)
        .bind(&tenant_ids)
        .bind(&agent_ids)
        .bind(&requester_node_ids)
        .bind(&ats)
        .bind(&payloads)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        Ok(res.rows_affected())
    }

    /// Org-wide, newest first.
    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        pagination: &PaginationParams,
    ) -> DaoResult<PaginatedResult<PeerRelayAuditEvent>> {
        let per_page = pagination.clamped_per_page();
        let total_i64: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM peer_relay_audit WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let rows = sqlx::query(
            "SELECT id, payload FROM peer_relay_audit \
             WHERE tenant_id = $1 \
             ORDER BY at DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(pagination.limit())
        .bind(pagination.offset())
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let items = decode_events(rows)?;
        Ok(PaginatedResult {
            items,
            total,
            page: pagination.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// "Who made this device a relay, and what has been routed through it?"
    /// — newest first. One query because `agent_id` names the device on both
    /// action kinds.
    pub async fn list_for_agent(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        pagination: &PaginationParams,
    ) -> DaoResult<PaginatedResult<PeerRelayAuditEvent>> {
        let per_page = pagination.clamped_per_page();
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM peer_relay_audit WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let rows = sqlx::query(
            "SELECT id, payload FROM peer_relay_audit \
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

        let items = decode_events(rows)?;
        Ok(PaginatedResult {
            items,
            total,
            page: pagination.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }
}

fn decode_events(rows: Vec<sqlx::postgres::PgRow>) -> DaoResult<Vec<PeerRelayAuditEvent>> {
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
        let payload: serde_json::Value = row.try_get("payload").map_err(map_pg_err)?;
        let mut event: PeerRelayAuditEvent = PgDaoHelpers::from_jsonb(payload)?;
        event.id = Some(id);
        items.push(event);
    }
    Ok(items)
}
