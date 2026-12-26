// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Account-Scoped Workspace Resources:
//! - Saved SSH Ops Snippets (`GET/POST /api/account/snippets`, `DELETE /api/account/snippets/{id}`)
//! - Private Port-Forward Bookmarks (`GET/POST /api/account/port-forwards`, `DELETE /api/account/port-forwards/{id}`)
//! - Super-Admin 3-Axis Port-Forward Management (`GET /api/platform/port-forwards?user_id=...&agent_id=...`,
//!   `DELETE /api/platform/port-forwards/{id}` gated strictly on `trusted_superadmin_home`).

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use meshharbor_core::{ApiError, Core, extractors::auth::AuthUser, grants};
use meshharbor_id::{DateTimeExt, DbDateTime, ObjectId, now_ms_truncated};
use meshharbor_services::dao::base::map_pg_err;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

const MAX_SNIPPETS_PER_ACCOUNT: i64 = 128;
const MAX_PORT_FORWARDS_PER_ACCOUNT: i64 = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshSnippetView {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    pub name: String,
    pub command: String,
    pub read_only: bool,
    pub tags: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateSshSnippetRequest {
    #[serde(default)]
    pub owner_user_id: Option<String>,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortForwardBookmarkView {
    pub id: String,
    pub owner_user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    pub name: String,
    pub agent_id: String,
    pub target_device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub remote_host: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreatePortForwardBookmarkRequest {
    #[serde(default)]
    pub owner_user_id: Option<String>,
    pub name: String,
    #[serde(alias = "agent_id")]
    pub target_device_id: String,
    #[serde(default = "default_loopback")]
    pub remote_host: String,
    pub remote_port: u16,
    #[serde(default)]
    pub local_port: u16,
}

#[derive(Debug, Default, Deserialize)]
pub struct PlatformAxisQuery {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
}

fn default_loopback() -> String {
    "127.0.0.1".to_string()
}

pub async fn ensure_tables(pool: &PgPool) -> Result<(), ApiError> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS account_ssh_snippets (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            command TEXT NOT NULL,
            read_only BOOLEAN NOT NULL DEFAULT FALSE,
            tags TEXT[] NOT NULL DEFAULT '{}',
            created_at TIMESTAMPTZ NOT NULL
        )",
    )
    .execute(pool)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_account_ssh_snippets_owner
         ON account_ssh_snippets (owner_user_id, created_at DESC)",
    )
    .execute(pool)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS account_port_forwards (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            target_device_id TEXT NOT NULL,
            remote_host TEXT NOT NULL DEFAULT '127.0.0.1',
            remote_port INTEGER NOT NULL,
            local_port INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL
        )",
    )
    .execute(pool)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_account_port_forwards_owner
         ON account_port_forwards (owner_user_id, created_at DESC)",
    )
    .execute(pool)
    .await
    .map_err(map_pg_err)?;

    Ok(())
}

// ─── Saved SSH Ops Snippets ───────────────────────────────────────────────────

/// `GET /api/account/snippets`
pub async fn list_snippets(
    State(core): State<Core>,
    auth: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_tables(core.db.pool()).await?;
    let rows = sqlx::query(
        "SELECT id, name, command, read_only, tags, created_at
         FROM account_ssh_snippets
         WHERE owner_user_id = $1
         ORDER BY created_at DESC",
    )
    .bind(auth.user_id.to_hex())
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut snippets = Vec::with_capacity(rows.len());
    for row in rows {
        let created_at: DbDateTime = row.try_get("created_at").map_err(map_pg_err)?;
        snippets.push(SshSnippetView {
            id: row.try_get("id").map_err(map_pg_err)?,
            owner_user_id: Some(auth.user_id.to_hex()),
            owner_email: None,
            name: row.try_get("name").map_err(map_pg_err)?,
            command: row.try_get("command").map_err(map_pg_err)?,
            read_only: row.try_get("read_only").map_err(map_pg_err)?,
            tags: row.try_get("tags").map_err(map_pg_err)?,
            created_at: created_at.to_rfc3339_utc(),
        });
    }
    Ok(Json(serde_json::json!({ "snippets": snippets })))
}

/// `POST /api/account/snippets`
pub async fn create_snippet(
    State(core): State<Core>,
    auth: AuthUser,
    Json(body): Json<CreateSshSnippetRequest>,
) -> Result<(StatusCode, Json<SshSnippetView>), ApiError> {
    ensure_tables(core.db.pool()).await?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 96 {
        return Err(ApiError::BadRequest(
            "Snippet name must be 1..=96 characters".into(),
        ));
    }
    let command = body.command.trim();
    if command.is_empty() || command.len() > 4096 {
        return Err(ApiError::BadRequest(
            "Snippet command must be 1..=4096 characters".into(),
        ));
    }
    if body.tags.len() > 16 {
        return Err(ApiError::BadRequest(
            "Maximum of 16 tags per snippet".into(),
        ));
    }
    let mut tags = Vec::with_capacity(body.tags.len());
    for raw in &body.tags {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty() || t.len() > 24 || !t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            return Err(ApiError::BadRequest(format!(
                "Invalid snippet tag `{raw}`"
            )));
        }
        if !tags.contains(&t) {
            tags.push(t);
        }
    }

    let id = ObjectId::new().to_hex();
    let now = now_ms_truncated();
    let owner_hex = auth.user_id.to_hex();

    let mut tx = core.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("account_ssh_snippets:{owner_hex}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_ssh_snippets WHERE owner_user_id = $1",
    )
    .bind(&owner_hex)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    if count >= MAX_SNIPPETS_PER_ACCOUNT {
        return Err(ApiError::BadRequest(format!(
            "Maximum of {MAX_SNIPPETS_PER_ACCOUNT} saved snippets reached"
        )));
    }

    sqlx::query(
        "INSERT INTO account_ssh_snippets (id, owner_user_id, name, command, read_only, tags, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&id)
    .bind(&owner_hex)
    .bind(name)
    .bind(command)
    .bind(body.read_only)
    .bind(&tags)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;

    Ok((
        StatusCode::CREATED,
        Json(SshSnippetView {
            id,
            owner_user_id: Some(owner_hex),
            owner_email: None,
            name: name.to_string(),
            command: command.to_string(),
            read_only: body.read_only,
            tags,
            created_at: now.to_rfc3339_utc(),
        }),
    ))
}

/// `DELETE /api/account/snippets/{id}`
pub async fn delete_snippet(
    State(core): State<Core>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_tables(core.db.pool()).await?;
    let res = sqlx::query(
        "DELETE FROM account_ssh_snippets WHERE id = $1 AND owner_user_id = $2",
    )
    .bind(id.trim())
    .bind(auth.user_id.to_hex())
    .execute(core.db.pool())
    .await
    .map_err(map_pg_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("Snippet not found".into()));
    }
    Ok(Json(serde_json::json!({ "ok": true, "id": id.trim() })))
}

// ─── Private Port-Forward Bookmarks ───────────────────────────────────────────

/// `GET /api/account/port-forwards`
pub async fn list_port_forwards(
    State(core): State<Core>,
    auth: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_tables(core.db.pool()).await?;
    let rows = sqlx::query(
        "SELECT f.id, f.owner_user_id, u.email AS owner_email, f.name,
                f.target_device_id, a.name AS device_name,
                f.remote_host, f.remote_port, f.local_port, f.created_at
         FROM account_port_forwards f
         LEFT JOIN users u ON u.id = f.owner_user_id
         LEFT JOIN agents a ON a.id = f.target_device_id
         WHERE f.owner_user_id = $1
         ORDER BY f.created_at DESC",
    )
    .bind(auth.user_id.to_hex())
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut forwards = Vec::with_capacity(rows.len());
    for row in rows {
        forwards.push(decode_forward_row(&row)?);
    }
    Ok(Json(serde_json::json!({ "port_forwards": forwards })))
}

/// `POST /api/account/port-forwards`
pub async fn create_port_forward(
    State(core): State<Core>,
    auth: AuthUser,
    Json(body): Json<CreatePortForwardBookmarkRequest>,
) -> Result<(StatusCode, Json<PortForwardBookmarkView>), ApiError> {
    ensure_tables(core.db.pool()).await?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 96 {
        return Err(ApiError::BadRequest(
            "Bookmark name must be 1..=96 characters".into(),
        ));
    }
    let tid = ObjectId::parse_str(body.target_device_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid target_device_id".into()))?;
    let remote_host = body.remote_host.trim();
    if remote_host.is_empty()
        || remote_host.len() > 253
        || remote_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ApiError::BadRequest("Invalid remote_host".into()));
    }
    if body.remote_port == 0 {
        return Err(ApiError::BadRequest("remote_port must be 1..=65535".into()));
    }
    if body.local_port != 0 && body.local_port < 1024 {
        return Err(ApiError::BadRequest(
            "local_port must be 0 (ephemeral) or >= 1024".into(),
        ));
    }

    let id = ObjectId::new().to_hex();
    let now = now_ms_truncated();
    let owner_hex = auth.user_id.to_hex();

    let mut tx = core.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("account_port_forwards:{owner_hex}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_port_forwards WHERE owner_user_id = $1",
    )
    .bind(&owner_hex)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    if count >= MAX_PORT_FORWARDS_PER_ACCOUNT {
        return Err(ApiError::BadRequest(format!(
            "Maximum of {MAX_PORT_FORWARDS_PER_ACCOUNT} port-forward bookmarks reached"
        )));
    }

    sqlx::query(
        "INSERT INTO account_port_forwards
         (id, owner_user_id, name, target_device_id, remote_host, remote_port, local_port, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&id)
    .bind(&owner_hex)
    .bind(name)
    .bind(tid.to_hex())
    .bind(remote_host)
    .bind(i32::from(body.remote_port))
    .bind(i32::from(body.local_port))
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;

    Ok((
        StatusCode::CREATED,
        Json(PortForwardBookmarkView {
            id,
            owner_user_id: owner_hex,
            owner_email: None,
            name: name.to_string(),
            agent_id: tid.to_hex(),
            target_device_id: tid.to_hex(),
            device_name: None,
            remote_host: remote_host.to_string(),
            remote_port: body.remote_port,
            local_port: body.local_port,
            created_at: now.to_rfc3339_utc(),
        }),
    ))
}

/// `DELETE /api/account/port-forwards/{id}`
pub async fn delete_port_forward(
    State(core): State<Core>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_tables(core.db.pool()).await?;
    let res = sqlx::query(
        "DELETE FROM account_port_forwards WHERE id = $1 AND owner_user_id = $2",
    )
    .bind(id.trim())
    .bind(auth.user_id.to_hex())
    .execute(core.db.pool())
    .await
    .map_err(map_pg_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("Port-forward bookmark not found".into()));
    }
    Ok(Json(serde_json::json!({ "ok": true, "id": id.trim() })))
}

// ─── Super-Admin 3-Axis Port-Forward & Snippet Endpoints (`trusted_superadmin_home`) ───

/// `GET /api/platform/port-forwards?user_id=...&agent_id=...`
/// Supports `?user_id=__guest__` cleanly (`a.is_guest = TRUE`).
pub async fn platform_list_port_forwards(
    State(core): State<Core>,
    auth: AuthUser,
    Query(q): Query<PlatformAxisQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(_) = grants::platform::trusted_superadmin_home(&core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".into()));
    };
    ensure_tables(core.db.pool()).await?;

    let raw_user = q
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let guest_only = raw_user == Some("__guest__");
    let user_filter = if guest_only { None } else { raw_user };
    let agent_filter = q
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let rows = sqlx::query(
        "SELECT f.id, f.owner_user_id, u.email AS owner_email, f.name,
                f.target_device_id, a.name AS device_name,
                f.remote_host, f.remote_port, f.local_port, f.created_at
         FROM account_port_forwards f
         LEFT JOIN users u ON u.id = f.owner_user_id
         LEFT JOIN agents a ON a.id = f.target_device_id
         WHERE ($1::BOOL = FALSE OR a.is_guest = TRUE)
           AND ($2::TEXT IS NULL OR f.owner_user_id = $2)
           AND ($3::TEXT IS NULL OR f.target_device_id = $3)
         ORDER BY f.created_at DESC
         LIMIT 500",
    )
    .bind(guest_only)
    .bind(user_filter)
    .bind(agent_filter)
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut forwards = Vec::with_capacity(rows.len());
    for row in rows {
        forwards.push(decode_forward_row(&row)?);
    }
    Ok(Json(serde_json::json!({ "port_forwards": forwards })))
}

/// `POST /api/platform/port-forwards` — Super-Admin cross-account / Guest port-forward bookmark creation.
pub async fn platform_create_port_forward(
    State(core): State<Core>,
    auth: AuthUser,
    Json(body): Json<CreatePortForwardBookmarkRequest>,
) -> Result<(StatusCode, Json<PortForwardBookmarkView>), ApiError> {
    let Some(_) = grants::platform::trusted_superadmin_home(&core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".into()));
    };
    ensure_tables(core.db.pool()).await?;

    let name = body.name.trim();
    if name.is_empty() || name.len() > 96 {
        return Err(ApiError::BadRequest(
            "Bookmark name must be 1..=96 characters".into(),
        ));
    }
    let target_aid = ObjectId::parse_str(body.target_device_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid target_device_id".into()))?;
    let remote_host = body.remote_host.trim();
    if remote_host.is_empty()
        || remote_host.len() > 253
        || remote_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ApiError::BadRequest("Invalid remote_host".into()));
    }
    if body.remote_port == 0 {
        return Err(ApiError::BadRequest("remote_port must be 1..=65535".into()));
    }
    if body.local_port != 0 && body.local_port < 1024 {
        return Err(ApiError::BadRequest(
            "local_port must be 0 (ephemeral) or >= 1024".into(),
        ));
    }

    let agent_row = sqlx::query(
        "SELECT owner_user_id, name, deleted_at FROM agents WHERE id = $1",
    )
    .bind(target_aid)
    .fetch_optional(core.db.pool())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| ApiError::NotFound("Target device not found".into()))?;
    let deleted_at: Option<DbDateTime> = agent_row.try_get("deleted_at").map_err(map_pg_err)?;
    if deleted_at.is_some() {
        return Err(ApiError::NotFound("Target device not found".into()));
    }
    let agent_owner: ObjectId = agent_row.try_get("owner_user_id").map_err(map_pg_err)?;
    let device_name: Option<String> = agent_row.try_get("name").ok();

    let owner_uid = match body
        .owner_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "__guest__")
    {
        Some(raw) => ObjectId::parse_str(raw)
            .map_err(|_| ApiError::BadRequest("Invalid owner_user_id".into()))?,
        None => agent_owner,
    };
    let owner_hex = owner_uid.to_hex();
    let id = ObjectId::new().to_hex();
    let now = now_ms_truncated();

    let mut tx = core.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("account_port_forwards:{owner_hex}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_port_forwards WHERE owner_user_id = $1",
    )
    .bind(&owner_hex)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    if count >= MAX_PORT_FORWARDS_PER_ACCOUNT {
        return Err(ApiError::BadRequest(format!(
            "Maximum of {MAX_PORT_FORWARDS_PER_ACCOUNT} port-forward bookmarks reached"
        )));
    }
    sqlx::query(
        "INSERT INTO account_port_forwards
         (id, owner_user_id, name, target_device_id, remote_host, remote_port, local_port, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&id)
    .bind(&owner_hex)
    .bind(name)
    .bind(target_aid.to_hex())
    .bind(remote_host)
    .bind(i32::from(body.remote_port))
    .bind(i32::from(body.local_port))
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;

    tracing::info!(
        operator = %auth.user_id,
        bookmark_id = %id,
        owner_user_id = %owner_uid,
        target_device_id = %target_aid,
        "platform superadmin: created account port-forward bookmark"
    );

    Ok((
        StatusCode::CREATED,
        Json(PortForwardBookmarkView {
            id,
            owner_user_id: owner_hex,
            owner_email: None,
            name: name.to_string(),
            agent_id: target_aid.to_hex(),
            target_device_id: target_aid.to_hex(),
            device_name,
            remote_host: remote_host.to_string(),
            remote_port: body.remote_port,
            local_port: body.local_port,
            created_at: now.to_rfc3339_utc(),
        }),
    ))
}

/// `DELETE /api/platform/port-forwards/{id}`
pub async fn platform_delete_port_forward(
    State(core): State<Core>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(_) = grants::platform::trusted_superadmin_home(&core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".into()));
    };
    ensure_tables(core.db.pool()).await?;

    let res = sqlx::query("DELETE FROM account_port_forwards WHERE id = $1")
        .bind(id.trim())
        .execute(core.db.pool())
        .await
        .map_err(map_pg_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("Port-forward bookmark not found".into()));
    }
    tracing::info!(
        operator = %auth.user_id,
        bookmark_id = %id.trim(),
        "platform superadmin: deleted account port-forward bookmark"
    );
    Ok(Json(serde_json::json!({ "ok": true, "id": id.trim() })))
}

/// `GET /api/platform/snippets?user_id=...`
pub async fn platform_list_snippets(
    State(core): State<Core>,
    auth: AuthUser,
    Query(q): Query<PlatformAxisQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(_) = grants::platform::trusted_superadmin_home(&core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".into()));
    };
    ensure_tables(core.db.pool()).await?;

    let user_filter = q
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "__guest__");

    let rows = sqlx::query(
        "SELECT s.id, s.owner_user_id, u.email AS owner_email, s.name, s.command,
                s.read_only, s.tags, s.created_at
         FROM account_ssh_snippets s
         LEFT JOIN users u ON u.id = s.owner_user_id
         WHERE ($1::TEXT IS NULL OR s.owner_user_id = $1)
         ORDER BY s.created_at DESC
         LIMIT 500",
    )
    .bind(user_filter)
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut snippets = Vec::with_capacity(rows.len());
    for row in rows {
        let created_at: DbDateTime = row.try_get("created_at").map_err(map_pg_err)?;
        snippets.push(SshSnippetView {
            id: row.try_get("id").map_err(map_pg_err)?,
            owner_user_id: row.try_get("owner_user_id").ok(),
            owner_email: row.try_get("owner_email").ok(),
            name: row.try_get("name").map_err(map_pg_err)?,
            command: row.try_get("command").map_err(map_pg_err)?,
            read_only: row.try_get("read_only").map_err(map_pg_err)?,
            tags: row.try_get("tags").map_err(map_pg_err)?,
            created_at: created_at.to_rfc3339_utc(),
        });
    }
    Ok(Json(serde_json::json!({ "snippets": snippets })))
}

/// `POST /api/platform/snippets`
pub async fn platform_create_snippet(
    State(core): State<Core>,
    auth: AuthUser,
    Json(body): Json<CreateSshSnippetRequest>,
) -> Result<(StatusCode, Json<SshSnippetView>), ApiError> {
    let Some(_) = grants::platform::trusted_superadmin_home(&core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".into()));
    };
    ensure_tables(core.db.pool()).await?;

    let name = body.name.trim();
    if name.is_empty() || name.len() > 96 {
        return Err(ApiError::BadRequest(
            "Snippet name must be 1..=96 characters".into(),
        ));
    }
    let command = body.command.trim();
    if command.is_empty() || command.len() > 4096 {
        return Err(ApiError::BadRequest(
            "Snippet command must be 1..=4096 characters".into(),
        ));
    }
    if body.tags.len() > 16 {
        return Err(ApiError::BadRequest(
            "Maximum of 16 tags per snippet".into(),
        ));
    }
    let mut tags = Vec::with_capacity(body.tags.len());
    for raw in &body.tags {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty()
            || t.len() > 24
            || !t
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(ApiError::BadRequest(format!("Invalid snippet tag `{raw}`")));
        }
        if !tags.contains(&t) {
            tags.push(t);
        }
    }

    let owner_uid = match body
        .owner_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "__guest__")
    {
        Some(raw) => ObjectId::parse_str(raw)
            .map_err(|_| ApiError::BadRequest("Invalid owner_user_id".into()))?,
        None => auth.user_id,
    };
    let owner_hex = owner_uid.to_hex();
    let id = ObjectId::new().to_hex();
    let now = now_ms_truncated();

    let mut tx = core.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("account_ssh_snippets:{owner_hex}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_ssh_snippets WHERE owner_user_id = $1",
    )
    .bind(&owner_hex)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    if count >= MAX_SNIPPETS_PER_ACCOUNT {
        return Err(ApiError::BadRequest(format!(
            "Maximum of {MAX_SNIPPETS_PER_ACCOUNT} saved snippets reached"
        )));
    }
    sqlx::query(
        "INSERT INTO account_ssh_snippets (id, owner_user_id, name, command, read_only, tags, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&id)
    .bind(&owner_hex)
    .bind(name)
    .bind(command)
    .bind(body.read_only)
    .bind(&tags)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    tx.commit().await.map_err(map_pg_err)?;

    tracing::info!(
        operator = %auth.user_id,
        snippet_id = %id,
        owner_user_id = %owner_uid,
        "platform superadmin: created SSH snippet"
    );

    Ok((
        StatusCode::CREATED,
        Json(SshSnippetView {
            id,
            owner_user_id: Some(owner_hex),
            owner_email: None,
            name: name.to_string(),
            command: command.to_string(),
            read_only: body.read_only,
            tags,
            created_at: now.to_rfc3339_utc(),
        }),
    ))
}

/// `DELETE /api/platform/snippets/{id}`
pub async fn platform_delete_snippet(
    State(core): State<Core>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(_) = grants::platform::trusted_superadmin_home(&core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".into()));
    };
    ensure_tables(core.db.pool()).await?;

    let res = sqlx::query("DELETE FROM account_ssh_snippets WHERE id = $1")
        .bind(id.trim())
        .execute(core.db.pool())
        .await
        .map_err(map_pg_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("Snippet not found".into()));
    }
    tracing::info!(
        operator = %auth.user_id,
        snippet_id = %id.trim(),
        "platform superadmin: deleted SSH snippet"
    );
    Ok(Json(serde_json::json!({ "ok": true, "id": id.trim() })))
}

fn decode_forward_row(
    row: &sqlx::postgres::PgRow,
) -> Result<PortForwardBookmarkView, ApiError> {
    let created_at: DbDateTime = row.try_get("created_at").map_err(map_pg_err)?;
    let target_device_id: String = row.try_get("target_device_id").map_err(map_pg_err)?;
    let remote_port: i32 = row.try_get("remote_port").map_err(map_pg_err)?;
    let local_port: i32 = row.try_get("local_port").map_err(map_pg_err)?;
    Ok(PortForwardBookmarkView {
        id: row.try_get("id").map_err(map_pg_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
        owner_email: row.try_get("owner_email").ok(),
        name: row.try_get("name").map_err(map_pg_err)?,
        agent_id: target_device_id.clone(),
        target_device_id,
        device_name: row.try_get("device_name").ok(),
        remote_host: row.try_get("remote_host").map_err(map_pg_err)?,
        remote_port: remote_port.clamp(0, u16::MAX as i32) as u16,
        local_port: local_port.clamp(0, u16::MAX as i32) as u16,
        created_at: created_at.to_rfc3339_utc(),
    })
}
