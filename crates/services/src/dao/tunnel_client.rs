// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use std::collections::HashMap;

use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{AgentStatus, OsKind, TunnelClient};

use super::base::{
    DaoError, DaoResult, PaginatedResult, PaginationParams, PgDaoHelpers, map_pg_err,
};

const SELECT_COLS: &str = "id, tenant_id, owner_user_id, name, display_name, tags, \
                           name_admin_set, machine_id, os, client_version, status, \
                           last_seen_at, created_at, updated_at, deleted_at, token_gen";

fn os_to_str(os: OsKind) -> &'static str {
    match os {
        OsKind::Linux => "linux",
        OsKind::Macos => "macos",
        OsKind::Windows => "windows",
        OsKind::Android => "android",
        OsKind::Ios => "ios",
    }
}

fn str_to_os(raw: &str) -> DaoResult<OsKind> {
    match raw {
        "linux" => Ok(OsKind::Linux),
        "macos" => Ok(OsKind::Macos),
        "windows" => Ok(OsKind::Windows),
        "android" => Ok(OsKind::Android),
        "ios" => Ok(OsKind::Ios),
        other => Err(DaoError::Other(format!(
            "unknown tunnel_clients.os value: {other:?}"
        ))),
    }
}

fn status_to_str(status: AgentStatus) -> &'static str {
    match status {
        AgentStatus::Online => "online",
        AgentStatus::Offline => "offline",
        AgentStatus::Unenrolled => "unenrolled",
        AgentStatus::Quarantined => "quarantined",
    }
}

fn str_to_status(raw: &str) -> DaoResult<AgentStatus> {
    match raw {
        "online" => Ok(AgentStatus::Online),
        "offline" => Ok(AgentStatus::Offline),
        "unenrolled" => Ok(AgentStatus::Unenrolled),
        "quarantined" => Ok(AgentStatus::Quarantined),
        other => Err(DaoError::Other(format!(
            "unknown tunnel_clients.status value: {other:?}"
        ))),
    }
}

fn row_to_client(row: &sqlx::postgres::PgRow) -> DaoResult<TunnelClient> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let owner_user_id: ObjectId = row.try_get("owner_user_id").map_err(map_pg_err)?;
    let name: String = row.try_get("name").map_err(map_pg_err)?;
    let display_name: Option<String> = row.try_get("display_name").map_err(map_pg_err)?;
    let tags: Vec<String> = row.try_get("tags").map_err(map_pg_err)?;
    let name_admin_set: bool = row.try_get("name_admin_set").map_err(map_pg_err)?;
    let machine_id: String = row.try_get("machine_id").map_err(map_pg_err)?;
    let os_raw: String = row.try_get("os").map_err(map_pg_err)?;
    let os = str_to_os(&os_raw)?;
    let client_version: String = row.try_get("client_version").map_err(map_pg_err)?;
    let status_raw: String = row.try_get("status").map_err(map_pg_err)?;
    let status = str_to_status(&status_raw)?;
    let last_seen_at: DateTime<Utc> = row.try_get("last_seen_at").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;
    let deleted_at: Option<DateTime<Utc>> = row.try_get("deleted_at").map_err(map_pg_err)?;
    let token_gen_i64: i64 = row.try_get("token_gen").map_err(map_pg_err)?;
    let token_gen = u32::try_from(token_gen_i64).unwrap_or(u32::MAX);

    Ok(TunnelClient {
        id: Some(id),
        tenant_id,
        owner_user_id,
        name,
        display_name,
        tags,
        name_admin_set,
        machine_id,
        os,
        client_version,
        status,
        last_seen_at,
        created_at,
        updated_at,
        deleted_at,
        token_gen,
    })
}

/// Lightweight projected slice of a live tunnel client row for batched
/// business-zone resolution during netmap fan-out.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TunnelClientZoneFacts {
    #[serde(rename = "_id", alias = "id")]
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub machine_id: String,
    #[serde(default)]
    pub token_gen: u32,
}

#[derive(Clone)]
pub struct TunnelClientDao {
    db: Database,
}

impl TunnelClientDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    pub async fn find_by_id(&self, id: ObjectId) -> DaoResult<TunnelClient> {
        let sql = format!("SELECT {SELECT_COLS} FROM tunnel_clients WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_client(&row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        tenant_id: ObjectId,
        owner_user_id: ObjectId,
        name: String,
        machine_id: String,
        os: OsKind,
        client_version: String,
    ) -> DaoResult<TunnelClient> {
        let id = ObjectId::new();
        let now = now_ms_truncated();
        let empty_tags: Vec<String> = Vec::new();

        let sql = format!(
            "INSERT INTO tunnel_clients \
                 (id, tenant_id, owner_user_id, name, display_name, tags, \
                  name_admin_set, machine_id, os, client_version, status, \
                  last_seen_at, created_at, updated_at, deleted_at, token_gen) \
             VALUES ($1, $2, $3, $4, NULL, $5, FALSE, $6, $7, $8, $9, $10, $10, $10, NULL, 0) \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(owner_user_id)
            .bind(&name)
            .bind(&empty_tags)
            .bind(&machine_id)
            .bind(os_to_str(os))
            .bind(&client_version)
            .bind(status_to_str(AgentStatus::Offline))
            .bind(now)
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row_to_client(&row)
    }

    /// Locate a tunnel client by `(tenant_id, machine_id)` regardless
    /// of soft-delete state. Mirrors `AgentDao::find_by_tenant_and_machine`
    /// — the unique index covers soft-deleted rows, so the enroll path
    /// calls this first and rehydrates instead of failing with `23505`.
    pub async fn find_by_tenant_and_machine(
        &self,
        tenant_id: ObjectId,
        machine_id: &str,
    ) -> DaoResult<Option<TunnelClient>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_clients \
             WHERE tenant_id = $1 AND machine_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(machine_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_client).transpose()
    }

    /// Refresh at re-enrollment: clear `deleted_at`, refresh
    /// os / client_version, bump `updated_at`. Returns the
    /// updated row so the caller can mint a fresh tunnel-client token.
    ///
    /// `name` refreshes ONLY while `name_admin_set` is unset — same
    /// rehydrate-clobber protection as `AgentDao::rehydrate`.
    pub async fn rehydrate(
        &self,
        client_id: ObjectId,
        name: &str,
        os: OsKind,
        client_version: &str,
    ) -> DaoResult<TunnelClient> {
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE tunnel_clients \
             SET os = $2, \
                 client_version = $3, \
                 updated_at = $4, \
                 deleted_at = NULL, \
                 name = CASE WHEN name_admin_set THEN name ELSE $5 END \
             WHERE id = $1 \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(client_id)
            .bind(os_to_str(os))
            .bind(client_version)
            .bind(now)
            .bind(name)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_client(&row)
    }

    pub async fn list_for_tenant(
        &self,
        tenant_id: ObjectId,
        params: &PaginationParams,
    ) -> DaoResult<PaginatedResult<TunnelClient>> {
        let per_page = params.clamped_per_page();
        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tunnel_clients \
             WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_clients \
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
            .map(row_to_client)
            .collect::<DaoResult<Vec<_>>>()?;

        Ok(PaginatedResult {
            items,
            total,
            page: params.page.max(1),
            per_page,
            total_pages: PgDaoHelpers::total_pages(total, per_page),
        })
    }

    /// Every non-tombstoned tunnel client in the tenant, unpaginated —
    /// mirrors `AgentDao::list_all_active_for_tenant` for the unified device
    /// list's in-memory compose.
    pub async fn list_all_active_for_tenant(
        &self,
        tenant_id: ObjectId,
    ) -> DaoResult<Vec<TunnelClient>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_clients \
             WHERE tenant_id = $1 AND deleted_at IS NULL"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_client).collect()
    }

    /// S5 — active (non-tombstoned) tunnel clients in the tenant, for
    /// the plan cap check at enrollment.
    pub async fn count_active_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tunnel_clients \
             WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// The per-client lookup every admin route wants: this id, this tenant,
    /// and LIVE (#1829).
    pub async fn find_live_in_tenant(
        &self,
        tenant_id: ObjectId,
        client_id: ObjectId,
    ) -> DaoResult<TunnelClient> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_clients \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL"
        );
        let row = sqlx::query(&sql)
            .bind(client_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_client(&row)
    }

    /// The per-client lookup that also returns a TOMBSTONE — for the tunnel WS
    /// connect-time check and 60 s revocation poll (`ws::tunnel`).
    pub async fn find_any_in_tenant(
        &self,
        tenant_id: ObjectId,
        client_id: ObjectId,
    ) -> DaoResult<TunnelClient> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM tunnel_clients \
             WHERE id = $1 AND tenant_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(client_id)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_client(&row)
    }

    /// Lightweight projected lookup for `owner_user_id` used by hot overlay
    /// ACL/source resolution.
    pub async fn find_owner_user_id(&self, id: ObjectId) -> DaoResult<ObjectId> {
        sqlx::query_scalar("SELECT owner_user_id FROM tunnel_clients WHERE id = $1")
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)
    }

    /// Batched projected lookup for `owner_user_id` across a set of tunnel clients.
    pub async fn find_owner_user_ids(
        &self,
        ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, ObjectId>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query(
            "SELECT id, owner_user_id FROM tunnel_clients WHERE id = ANY($1::text[])",
        )
        .bind(ids)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let owner_user_id: ObjectId = row.try_get("owner_user_id").map_err(map_pg_err)?;
            out.insert(id, owner_user_id);
        }
        Ok(out)
    }

    /// Batched projected lookup of live (`deleted_at IS NULL`) tunnel-client
    /// identity facts for business-zone resolution during a single netmap fan-out.
    pub async fn find_live_zone_facts_in_tenant(
        &self,
        tenant_id: ObjectId,
        ids: &[ObjectId],
    ) -> DaoResult<HashMap<ObjectId, TunnelClientZoneFacts>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query(
            "SELECT id, tenant_id, machine_id, token_gen \
             FROM tunnel_clients \
             WHERE id = ANY($1::text[]) \
               AND tenant_id = $2 \
               AND deleted_at IS NULL",
        )
        .bind(ids)
        .bind(tenant_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            let row_tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
            let machine_id: String = row.try_get("machine_id").map_err(map_pg_err)?;
            let token_gen_i64: i64 = row.try_get("token_gen").map_err(map_pg_err)?;
            let token_gen = u32::try_from(token_gen_i64).unwrap_or(u32::MAX);
            out.insert(
                id,
                TunnelClientZoneFacts {
                    id,
                    tenant_id: row_tenant_id,
                    machine_id,
                    token_gen,
                },
            );
        }
        Ok(out)
    }

    pub async fn mark_status(&self, client_id: ObjectId, status: AgentStatus) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE tunnel_clients \
             SET status = $2, last_seen_at = $3, updated_at = $3 \
             WHERE id = $1",
        )
        .bind(client_id)
        .bind(status_to_str(status))
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Per plan §"What changed from v1" #4 — the WS handler polls
    /// this row every 60 s and closes the connection if `status`
    /// leaves `{Online, Offline}` (e.g. an admin sets `Quarantined`).
    pub async fn touch_heartbeat(&self, client_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE tunnel_clients \
             SET last_seen_at = $2, updated_at = $2 \
             WHERE id = $1",
        )
        .bind(client_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn rename(
        &self,
        tenant_id: ObjectId,
        client_id: ObjectId,
        name: &str,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE tunnel_clients \
             SET name = $3, name_admin_set = TRUE, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(client_id)
        .bind(tenant_id)
        .bind(name)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Set/clear the friendly display label (display-only, like the agent's).
    pub async fn set_display_name(
        &self,
        tenant_id: ObjectId,
        client_id: ObjectId,
        display_name: Option<&str>,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE tunnel_clients \
             SET display_name = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(client_id)
        .bind(tenant_id)
        .bind(display_name)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Replace the client's whole tag list.
    pub async fn set_tags(
        &self,
        tenant_id: ObjectId,
        client_id: ObjectId,
        tags: &[String],
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE tunnel_clients \
             SET tags = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(client_id)
        .bind(tenant_id)
        .bind(tags)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn quarantine(&self, tenant_id: ObjectId, client_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE tunnel_clients \
             SET status = $3, updated_at = $4 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(client_id)
        .bind(tenant_id)
        .bind(status_to_str(AgentStatus::Quarantined))
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Tombstone a LIVE row. `deleted_at` is the removal time and is written
    /// once: a repeat on a tombstone matches nothing and reports `false`
    /// rather than re-stamping it (#1829).
    /// FR-103: the same update atomically advances `token_gen`, so every
    /// tunnel-client token minted before the removal is refused, including
    /// after the same laptop re-enrolls and revives the row.
    pub async fn soft_delete(&self, tenant_id: ObjectId, client_id: ObjectId) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE tunnel_clients \
             SET deleted_at = $3, \
                 updated_at = $3, \
                 token_gen = token_gen + 1 \
             WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
        )
        .bind(client_id)
        .bind(tenant_id)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }
}
