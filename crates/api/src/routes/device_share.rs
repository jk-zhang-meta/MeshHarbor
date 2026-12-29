// SPDX-License-Identifier: AGPL-3.0-only
//! Single-device share management, not a tenant invitation or service session.
use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use meshharbor_core::grants::{self, Capability};
use meshharbor_core::{ApiError, Core, extractors::auth::AuthUser};
use meshharbor_db::models::{
    DeviceShareGrant, DeviceShareOperation, DeviceSharePermissions, User,
    device_share::valid_share_account,
};
use meshharbor_id::{DateTimeExt, ObjectId, from_millis, now_ms_truncated};
use meshharbor_remote_control::models::{AgentStatus, OsKind};
use meshharbor_services::dao::{
    agent::AgentDao,
    base::{DaoError, PaginationParams, map_pg_err},
    device_share::DeviceShareDao,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::{HashMap, HashSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateShare {
    pub device_id: String,
    /// The recipient's account id. Leave it empty and name them by [`Self::recipient`] instead;
    /// exactly one of the two must be given.
    #[serde(default)]
    pub recipient_user_id: String,
    /// The recipient's exact username, or their email address, resolved here so a person
    /// never has to know an account id to share a device.
    #[serde(default)]
    pub recipient: Option<String>,
    pub permissions: DeviceSharePermissions,
    #[serde(default)]
    pub tcp_ports: Vec<u16>,
    /// How long the share lasts, in seconds. Exactly one of this and [`Self::permanent`]: a
    /// request with neither is refused, so a client that forgets the lifetime never gets a
    /// share that lasts forever.
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
    /// A share with no end; the owner ends it by revoking.
    #[serde(default)]
    pub permanent: bool,
    /// The device account an SSH share runs as. Required with `permissions.ssh`, refused without.
    #[serde(default)]
    pub ssh_account: Option<String>,
    /// Separately authorize this recipient for this finite SSH-only share.
    #[serde(default)]
    pub authorize_ssh_recipient: bool,
    /// Explicitly trust this recipient: preserves active infrastructure roles
    /// (relay/VPN/router) and does not engage ReceiveOnly containment.
    #[serde(default)]
    pub trusted_share: bool,
}
/// FR-139 — live GPU summary carried by default on shared GPU server rows.
#[derive(Serialize, Clone)]
pub struct ShareGpuSummary {
    pub gpu_total: usize,
    pub gpu_free: usize,
    pub status: meshharbor_remote_control::gpu::GpuHostStatus,
}

#[derive(Serialize)]
pub struct ShareView {
    pub id: String,
    pub device_id: String,
    pub owner_user_id: String,
    pub recipient_user_id: String,
    pub permissions: DeviceSharePermissions,
    pub tcp_ports: Vec<u16>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
    pub revision: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ssh_recipient_authorized: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trusted_share: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_account: Option<String>,
    /// Display names, resolved when the record is read; absent once the row is gone. The ids
    /// above stay the identity — a name is only what a person reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_presence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_last_seen_at: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub device_deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_username: Option<String>,
    /// FR-139 — carried by default whenever the shared device is marked as a GPU server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gpu_server: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_inventory: Option<meshharbor_remote_control::gpu::GpuInventory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_summary: Option<ShareGpuSummary>,
}
impl From<DeviceShareGrant> for ShareView {
    fn from(g: DeviceShareGrant) -> Self {
        Self {
            id: g.id.map(|i| i.to_hex()).unwrap_or_default(),
            device_id: g.device_id.to_hex(),
            owner_user_id: g.owner_user_id.to_hex(),
            recipient_user_id: g.recipient_user_id.to_hex(),
            permissions: g.permissions,
            tcp_ports: g.tcp_ports,
            created_at_ms: g.created_at.timestamp_millis(),
            expires_at_ms: g.expires_at.timestamp_millis(),
            revoked_at_ms: g.revoked_at.map(|d| d.timestamp_millis()),
            revision: g.revision,
            ssh_recipient_authorized: g.ssh_recipient_authorized,
            trusted_share: g.trusted_share,
            ssh_account: g.ssh_account,
            device_name: None,
            device_display_name: None,
            device_os: None,
            device_version: None,
            device_presence: None,
            device_last_seen_at: None,
            device_deleted: false,
            owner_username: None,
            recipient_username: None,
            gpu_server: false,
            gpu_inventory: None,
            gpu_summary: None,
        }
    }
}
struct SharedAgentBrief {
    name: String,
    display_name: Option<String>,
    os: String,
    agent_version: String,
    status: String,
    last_seen_at: DateTime<Utc>,
    deleted_at: Option<DateTime<Utc>>,
    gpu_server: bool,
    gpu_inventory: Option<meshharbor_remote_control::gpu::GpuInventory>,
}

/// Three-state presence (`"online"` | `"stale"` | `"offline"`) aligned with
/// `crates/modules/fleet/src/agent.rs::derive_agent_presence`.
fn derive_shared_presence(
    hub_online: bool,
    redis_fresh: bool,
    status: &str,
    last_seen_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> &'static str {
    if status.eq_ignore_ascii_case("quarantined") {
        return "offline";
    }
    let recently_seen = status.eq_ignore_ascii_case("online") && {
        let age_ms = now.timestamp_millis() - last_seen_at.timestamp_millis();
        age_ms < 90_000
    };
    if hub_online || redis_fresh {
        "online"
    } else if recently_seen {
        "stale"
    } else {
        "offline"
    }
}

#[allow(clippy::too_many_arguments)]
fn build_share_view_at(
    g: DeviceShareGrant,
    agent_map: &HashMap<ObjectId, SharedAgentBrief>,
    authorized_live_grants: &HashMap<ObjectId, DateTime<Utc>>,
    hub_online: bool,
    redis_fresh: &HashSet<ObjectId>,
    gpu_summaries: &HashMap<ObjectId, ShareGpuSummary>,
    usernames: &HashMap<ObjectId, String>,
    emit_now: DateTime<Utc>,
) -> ShareView {
    let gid = g.id;
    let (device, owner, recipient) = (g.device_id, g.owner_user_id, g.recipient_user_id);
    let mut view = ShareView::from(g);
    if let Some(a) = agent_map.get(&device) {
        view.device_name = Some(a.name.clone());
        view.device_deleted = a.deleted_at.is_some();
        // Only attach live device metadata, presence, and GPU inventory/summary
        // while the grant is still strictly before its effective expiry at emit time.
        if gid.is_some_and(|id| {
            authorized_live_grants
                .get(&id)
                .is_some_and(|exp| *exp > emit_now)
        }) {
            view.device_display_name = a
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if !a.os.trim().is_empty() {
                view.device_os = Some(a.os.clone());
            }
            if !a.agent_version.trim().is_empty() {
                view.device_version = Some(a.agent_version.clone());
            }
            let presence = derive_shared_presence(
                hub_online,
                redis_fresh.contains(&device),
                &a.status,
                a.last_seen_at,
                emit_now,
            );
            view.device_presence = Some(presence.to_string());
            view.device_last_seen_at = Some(a.last_seen_at.to_rfc3339_utc());
            if a.gpu_server {
                view.gpu_server = true;
                view.gpu_inventory = a.gpu_inventory.clone();
                view.gpu_summary = gpu_summaries.get(&device).cloned().or_else(|| {
                    a.gpu_inventory.as_ref().map(|inv| ShareGpuSummary {
                        gpu_total: inv.gpus.len(),
                        gpu_free: 0,
                        status: inv.status,
                    })
                });
            }
        }
    }
    view.owner_username = usernames.get(&owner).cloned();
    view.recipient_username = usernames.get(&recipient).cloned();
    view
}

/// Attach device, presence, GPU metadata, and account names to share records in batched reads.
async fn named(
    state: &AppState,
    grants: Vec<DeviceShareGrant>,
) -> Result<Vec<ShareView>, ApiError> {
    let core = &state.core;
    let fleet = state.modules.fleet.as_ref();
    let devices: Vec<ObjectId> = grants
        .iter()
        .map(|g| g.device_id)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let people: Vec<ObjectId> = grants
        .iter()
        .flat_map(|g| [g.owner_user_id, g.recipient_user_id])
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let mut agent_map: HashMap<ObjectId, SharedAgentBrief> = HashMap::new();
    if !devices.is_empty() {
        let rows = sqlx::query(
            "SELECT id, name, display_name, os, agent_version, status, last_seen_at, deleted_at, \
                    gpu_server, gpu_inventory \
             FROM agents WHERE id = ANY($1)",
        )
        .bind(&devices)
        .fetch_all(core.db.pool())
        .await
        .map_err(map_pg_err)?;
        for r in rows {
            let id: ObjectId = r.try_get("id").map_err(map_pg_err)?;
            let inv_json: Option<serde_json::Value> =
                r.try_get("gpu_inventory").map_err(map_pg_err)?;
            agent_map.insert(
                id,
                SharedAgentBrief {
                    name: r.try_get("name").map_err(map_pg_err)?,
                    display_name: r.try_get("display_name").map_err(map_pg_err)?,
                    os: r.try_get("os").map_err(map_pg_err)?,
                    agent_version: r.try_get("agent_version").map_err(map_pg_err)?,
                    status: r.try_get("status").map_err(map_pg_err)?,
                    last_seen_at: r.try_get("last_seen_at").map_err(map_pg_err)?,
                    deleted_at: r.try_get("deleted_at").map_err(map_pg_err)?,
                    gpu_server: r.try_get("gpu_server").map_err(map_pg_err)?,
                    gpu_inventory: inv_json.and_then(|v| serde_json::from_value(v).ok()),
                },
            );
        }
    }
    let now = now_ms_truncated();
    // Enforce the full device-share policy for every live non-deleted grant so
    // revoked, expired, quarantined, archived-org, removed-owner, or unapproved
    // recipient grants never expose live device metadata, presence, or GPU state.
    let mut authorized_live_grants: HashMap<ObjectId, DateTime<Utc>> = HashMap::new();
    for g in &grants {
        if g.live_at(now)
            && let Some(gid) = g.id
            && agent_map
                .get(&g.device_id)
                .is_some_and(|a| a.deleted_at.is_none())
            && let Ok(access) = meshharbor_core::device_share::authorize_metadata_view(
                core,
                g.recipient_user_id,
                g.device_id,
                Some(gid),
            )
            .await
        {
            authorized_live_grants.insert(gid, access.effective_expires_at);
        }
    }
    let live_device_ids: Vec<ObjectId> = grants
        .iter()
        .filter(|g| {
            g.id.is_some_and(|id| authorized_live_grants.contains_key(&id))
        })
        .map(|g| g.device_id)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let redis_fresh: HashSet<ObjectId> = if !live_device_ids.is_empty()
        && let Some(redis) = &core.redis_pubsub
    {
        let hexes: Vec<String> = live_device_ids.iter().map(|i| i.to_hex()).collect();
        match tokio::time::timeout(
            std::time::Duration::from_millis(200),
            redis.agent_presence_get_many(&hexes),
        )
        .await
        {
            Ok(Ok(vals)) => live_device_ids
                .iter()
                .copied()
                .zip(vals)
                .filter_map(|(id, v)| v.map(|_| id))
                .collect(),
            _ => HashSet::new(),
        }
    } else {
        HashSet::new()
    };
    let gpu_device_ids: Vec<ObjectId> = live_device_ids
        .iter()
        .copied()
        .filter(|id| agent_map.get(id).is_some_and(|a| a.gpu_server))
        .collect();
    let mut gpu_summaries: HashMap<ObjectId, ShareGpuSummary> = HashMap::new();
    if !gpu_device_ids.is_empty()
        && let Ok(snap_rows) = sqlx::query("SELECT id, report FROM gpu_snapshot WHERE id = ANY($1)")
            .bind(&gpu_device_ids)
            .fetch_all(core.db.pool())
            .await
    {
        let now_s = Utc::now().timestamp();
        let thresholds = meshharbor_remote_control::gpu::GpuStateThresholds::default();
        for sr in snap_rows {
            if let (Ok(aid), Ok(rep_json)) = (
                sr.try_get::<ObjectId, _>("id"),
                sr.try_get::<serde_json::Value, _>("report"),
            ) && let Ok(rep) =
                serde_json::from_value::<meshharbor_remote_control::gpu::GpuReport>(rep_json)
            {
                let gpu_total = rep.gpus.len();
                let gpu_free = rep
                    .gpus
                    .iter()
                    .filter(|g| {
                        meshharbor_remote_control::gpu::classify_gpu_state(
                            rep.status, g, now_s, thresholds,
                        ) == meshharbor_remote_control::gpu::GpuState::Free
                    })
                    .count();
                gpu_summaries.insert(
                    aid,
                    ShareGpuSummary {
                        gpu_total,
                        gpu_free,
                        status: rep.status,
                    },
                );
            }
        }
    }
    let usernames: HashMap<ObjectId, String> = if people.is_empty() {
        HashMap::new()
    } else {
        core.users
            .find_by_ids(&people)
            .await?
            .into_iter()
            .filter_map(|u| u.id.map(|id| (id, u.username)))
            .collect()
    };
    Ok(grants
        .into_iter()
        .map(|g| {
            let hub_online = fleet.is_some_and(|f| f.rc_hub.is_agent_online(g.device_id));
            let emit_now = now_ms_truncated();
            build_share_view_at(
                g,
                &agent_map,
                &authorized_live_grants,
                hub_online,
                &redis_fresh,
                &gpu_summaries,
                &usernames,
                emit_now,
            )
        })
        .collect())
}
/// One refusal for every reason a NAMED recipient cannot be used — no account, not approved,
/// not verified, deleted — so the share form cannot be used to learn which usernames or
/// addresses hold an account, or what state it is in. A storage failure is still a 500.
const NO_SUCH_RECIPIENT: &str = "No approved, verified account matches that username or email";
async fn named_recipient(core: &Core, login: &str) -> Result<User, ApiError> {
    let login = login.trim();
    let refuse = || ApiError::BadRequest(NO_SUCH_RECIPIENT.into());
    if login.is_empty() || login.len() > 320 {
        return Err(refuse());
    }
    let lookup = |candidate: String| async move {
        if candidate.contains('@') {
            core.users.find_by_email(&candidate).await
        } else {
            core.users.find_by_username(&candidate).await
        }
    };
    let found = match lookup(login.to_string()).await {
        // Addresses are stored as typed at registration; a differently-cased entry falls back
        // to the lowercase form most accounts were created with.
        Err(DaoError::NotFound) if login.contains('@') && login != login.to_lowercase() => {
            lookup(login.to_lowercase()).await
        }
        other => other,
    };
    let user = match found {
        Ok(user) => user,
        Err(DaoError::NotFound) => return Err(refuse()),
        Err(e) => return Err(e.into()),
    };
    meshharbor_core::device_share::require_recipient(&user).map_err(|_| refuse())?;
    Ok(user)
}
fn oid(id: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid object ID".into()))
}
/// When a validated request's share ends. A lifetime may be as long as the owner likes, but
/// it must end by [`DeviceShareGrant::PERMANENT_EXPIRES_AT_MS`]; a longer one is the
/// permanent share, asked for as such.
fn expires_at_ms(body: &CreateShare, now_ms: i64) -> Result<i64, ApiError> {
    let Some(secs) = body.expires_in_secs else {
        return Ok(DeviceShareGrant::PERMANENT_EXPIRES_AT_MS);
    };
    i64::try_from(secs)
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .and_then(|ms| now_ms.checked_add(ms))
        .filter(|&at| at <= DeviceShareGrant::PERMANENT_EXPIRES_AT_MS)
        .ok_or_else(|| {
            ApiError::BadRequest(
                "A share lifetime that ends after 9999 is a permanent share; ask for one".into(),
            )
        })
}
fn validate(body: &mut CreateShare) -> Result<(), ApiError> {
    if body.authorize_ssh_recipient
        && (body.permanent || !body.permissions.ssh_only() || !body.tcp_ports.is_empty())
    {
        return Err(ApiError::BadRequest(
            "Recipient approval requires an expiring SSH-only share without TCP ports".into(),
        ));
    }
    match (body.permanent, body.expires_in_secs) {
        (true, None) | (false, Some(1..)) => {}
        _ => {
            return Err(ApiError::BadRequest(
                "Give a share lifetime of at least 1 second, or make it permanent".into(),
            ));
        }
    }
    if !body.permissions.valid() {
        return Err(ApiError::BadRequest(
            "Desktop control requires view; file write requires read".into(),
        ));
    }
    if body.tcp_ports.len() > DeviceShareGrant::MAX_TCP_PORTS || body.tcp_ports.contains(&0) {
        return Err(ApiError::BadRequest(
            "At most 32 nonzero TCP ports are allowed".into(),
        ));
    }
    body.tcp_ports.sort_unstable();
    body.tcp_ports.dedup();
    if !body.permissions.any() && body.tcp_ports.is_empty() {
        return Err(ApiError::BadRequest(
            "At least one explicit service or TCP port is required".into(),
        ));
    }
    body.ssh_account = body
        .ssh_account
        .take()
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty());
    let files = body.permissions.files_read || body.permissions.files_write;
    match (&body.ssh_account, body.permissions.ssh, files) {
        (None, true, _) => {
            return Err(ApiError::BadRequest(
                "Choose the device account this SSH share runs as".into(),
            ));
        }
        (Some(_), false, false) => {
            return Err(ApiError::BadRequest(
                "A device account is chosen only for an SSH or file share".into(),
            ));
        }
        (Some(a), _, _) if !valid_share_account(a) => {
            return Err(ApiError::BadRequest(
                "The device account must be a Linux/macOS user name (lowercase letters, digits, _ and -)"
                    .into(),
            ));
        }
        _ => {}
    }
    Ok(())
}

/// MeshHarbor — the device-dependent half of the account rule. A recipient's
/// file operations never run as root/SYSTEM: on Linux/macOS they run as a
/// chosen account, so a file share needs one, just as an SSH share does. A
/// Windows device has no Unix account to become; its file shares run as the
/// device's own user (a per-user install) or not at all (the device refuses
/// on a system-service install).
fn account_rule_for_os(
    os: OsKind,
    permissions: &DeviceSharePermissions,
    account: Option<&str>,
) -> Result<(), &'static str> {
    let files = permissions.files_read || permissions.files_write;
    match os {
        OsKind::Windows if account.is_some() => Err(
            "A device account applies to Linux and macOS devices; a Windows file share runs as the device's own user",
        ),
        OsKind::Android | OsKind::Ios if account.is_some() => {
            Err("A device account applies to Linux and macOS devices")
        }
        OsKind::Linux | OsKind::Macos if files && account.is_none() => {
            Err("Choose the device account file transfers in this share run as")
        }
        _ => Ok(()),
    }
}
fn ensure_share_still_live(expires_at: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), ApiError> {
    if expires_at <= now {
        return Err(ApiError::Forbidden(
            "Device invitation expired before the share could be created".into(),
        ));
    }
    Ok(())
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(mut body): Json<CreateShare>,
) -> Result<Json<ShareView>, ApiError> {
    let core = &state.core;
    meshharbor_core::device_share::require_enabled(core)?;
    validate(&mut body)?;
    let device = oid(&body.device_id)?;
    let named_login = match (body.recipient_user_id.is_empty(), body.recipient.as_deref()) {
        (false, None) => None,
        (true, Some(login)) => Some(login.to_string()),
        _ => {
            return Err(ApiError::BadRequest(
                "Name the recipient by exactly one of recipient_user_id or recipient".into(),
            ));
        }
    };
    let is_superadmin = grants::platform::trusted_superadmin_home(core, auth.user_id)
        .await
        .is_some();
    let by_id = if named_login.is_none() {
        let recipient = oid(&body.recipient_user_id)?;
        if !is_superadmin && recipient == auth.user_id {
            return Err(ApiError::BadRequest(
                "A share must name another account".into(),
            ));
        }
        Some(recipient)
    } else {
        None
    };
    let agent = AgentDao::new(&core.db).find_by_id(device).await?;
    // Only actual ownership (or strictly PersonalWeb :57006 trusted Super-Admin,
    // audited on behalf of `agent.owner_user_id`), never MANAGE_AGENTS or org admin.
    if agent.deleted_at.is_some()
        || (!is_superadmin
            && (agent.owner_user_id != auth.user_id || agent.status == AgentStatus::Quarantined))
    {
        return Err(ApiError::Forbidden(
            "Only the active device owner may share it".into(),
        ));
    }
    let effective_owner_id = if is_superadmin {
        agent.owner_user_id
    } else {
        auth.user_id
    };
    // A chosen account is a Unix account: Windows and mobile OSes cannot become one.
    if body.permissions.ssh && !matches!(agent.os, OsKind::Linux | OsKind::Macos) {
        return Err(ApiError::BadRequest(
            "SSH sharing is available for Linux and macOS devices".into(),
        ));
    }
    account_rule_for_os(agent.os, &body.permissions, body.ssh_account.as_deref())
        .map_err(|m| ApiError::BadRequest(m.into()))?;
    let owner = core.users.find_by_id(effective_owner_id).await?;
    if !is_superadmin {
        meshharbor_core::admission::require_user(core, &owner, None)?;
        if !owner.is_verified {
            return Err(ApiError::Forbidden("Device owner must verify email".into()));
        }
    }
    let recipient_user = match (by_id, named_login) {
        (Some(id), _) => {
            let user = core.users.find_by_id(id).await?;
            meshharbor_core::device_share::require_recipient(&user)?;
            user
        }
        (None, Some(login)) => named_recipient(core, &login).await?,
        (None, None) => unreachable!("one recipient form was required above"),
    };
    let recipient = recipient_user
        .id
        .ok_or_else(|| ApiError::Internal("recipient row without an id".into()))?;
    if recipient == effective_owner_id {
        return Err(ApiError::BadRequest(
            "A share must name another account".into(),
        ));
    }
    let tenant = core.tenants.find_by_id(agent.tenant_id).await?;
    if tenant.deleted_at.is_some() || tenant.is_archived {
        return Err(ApiError::Forbidden(
            "Device organization unavailable".into(),
        ));
    }
    if !is_superadmin
        && !core
            .tenants
            .is_member(agent.tenant_id, effective_owner_id)
            .await?
    {
        return Err(ApiError::Forbidden(
            "Device owner no longer belongs to its organization".into(),
        ));
    }
    let authority =
        grants::authorize_exposure(core, agent.tenant_id, auth.user_id, Some(device)).await?;
    if body.trusted_share
        && (!authority.can_authorize_trusted_share()
            || (!is_superadmin && tenant.owner_id != auth.user_id))
    {
        return Err(grants::denied());
    }
    let now = now_ms_truncated();
    let mut expires_at = from_millis(expires_at_ms(&body, now.timestamp_millis())?);
    if body.authorize_ssh_recipient {
        if !authority.can_authorize_ssh_recipient()
            || (!is_superadmin && tenant.owner_id != auth.user_id)
        {
            return Err(grants::denied());
        }
        if expires_at.timestamp_millis() >= DeviceShareGrant::PERMANENT_EXPIRES_AT_MS {
            return Err(ApiError::BadRequest(
                "Choose a finite SSH share lifetime".into(),
            ));
        }
        if !is_superadmin
            && (!tenant.settings.remote_ssh_enabled
                || tenant.settings.mfa_required
                || recipient_user.is_mfa_enabled
                || !meshharbor_core::device_share::permits_ssh_recipient(&agent, recipient))
        {
            return Err(ApiError::Forbidden(
                "The device or organization does not permit shared SSH for this recipient".into(),
            ));
        }
    } else if body.permissions.ssh && !is_superadmin {
        let (gates, _) = agent.ssh_policy.clone().split();
        if !gates.allowed_role_ids.is_empty() {
            return Err(ApiError::Forbidden(
                "External SSH shares cannot use organization roles".into(),
            ));
        }
        if !gates.allows_caller(&recipient, &[]) {
            return Err(ApiError::Conflict(
                "The SSH caller list excludes this recipient. Choose SSH only and approve this recipient for this share".into(),
            ));
        }
    }
    if !is_superadmin {
        if let Some(ceiling) = meshharbor_core::device_share::invite_ceiling_for_owner(
            core,
            device,
            agent.tenant_id,
            effective_owner_id,
            now,
        )
        .await?
        {
            if body.trusted_share {
                return Err(ApiError::Forbidden(
                    "An invited device cannot create a trusted share".into(),
                ));
            }
            if body.authorize_ssh_recipient {
                return Err(ApiError::Forbidden(
                    "An invitation cannot grant additional SSH callers".into(),
                ));
            }
            expires_at =
                ceiling.verify_and_clamp_share(&body.permissions, &body.tcp_ports, expires_at)?;
        }
    }
    let post_now = now_ms_truncated();
    ensure_share_still_live(expires_at, post_now)?;
    let grant = DeviceShareGrant {
        id: None,
        device_id: device,
        tenant_id: agent.tenant_id,
        owner_user_id: effective_owner_id,
        recipient_user_id: recipient,
        permissions: body.permissions,
        tcp_ports: body.tcp_ports,
        created_at: post_now,
        expires_at,
        revoked_at: None,
        revision: 0,
        ssh_account: body.ssh_account,
        ssh_recipient_authorized: body.authorize_ssh_recipient,
        trusted_share: body.trusted_share,
    };
    let id = if body.trusted_share {
        meshharbor_core::containment::insert_trusted_share_grant(core, &grant, &authority).await?
    } else {
        // External-Access Zero-Trust Containment: refuse sharing active
        // infrastructure nodes (org/backbone relays, subnet routers, exit nodes,
        // VPN nodes/gateways, managed-forward ingress, public-ingress edges), and
        // persistently place the entire host family into ReceiveOnly containment
        // BEFORE inserting or returning the grant.
        let family_ids =
            meshharbor_core::containment::collect_host_family_agent_ids(core, device).await?;
        if !is_superadmin {
            meshharbor_core::containment::check_infrastructure_role_conflict(core, &family_ids)
                .await?;
        }
        let engaged = meshharbor_core::containment::engage_host_family_containment_for_share(
            core,
            device,
            agent.tenant_id,
            effective_owner_id,
            if is_superadmin {
                "superadmin_device_share"
            } else {
                "device_share"
            },
            post_now,
            &authority,
        )
        .await?;
        if let Some(fleet) = state.modules.fleet.as_ref() {
            for &(aid, tid) in &engaged.pairs {
                meshharbor_mod_fleet::invalidate_agent_row_cluster(fleet, tid, aid).await;
            }
        }
        for &(aid, tid) in &engaged.pairs {
            core.hooks
                .agent_access_changed(tid, aid)
                .await
                .map_err(|e| {
                    tracing::error!(
                        agent = %aid,
                        tenant = %tid,
                        error = %e,
                        "device_share: containment network refresh failed; refusing share"
                    );
                    ApiError::ServiceUnavailable(
                        "Could not enforce external containment across the network; please retry"
                            .into(),
                    )
                })?;
        }
        // R3-#5: Reacquire the ordered host-family FOR UPDATE lock, verify that
        // containment and `seed_epoch` were NOT concurrently cleared by
        // `restore-trust` during the network ack barrier above, and insert the
        // grant inside that same transaction.
        meshharbor_core::containment::insert_share_grant_if_still_contained(
            core, &grant, &engaged, &authority,
        )
        .await?
    };
    if is_superadmin {
        tracing::info!(
            operator = %auth.user_id,
            owner = %effective_owner_id,
            device = %device,
            recipient = %recipient,
            share_id = %id,
            "platform superadmin: created device share on behalf of device owner"
        );
    }
    let dao = DeviceShareDao::new(&core.db);
    let stored = dao.find_by_id(id).await?;
    Ok(Json(named(&state, vec![stored]).await?.remove(0)))
}
#[derive(Deserialize, Default)]
pub struct ShareListQuery {
    pub direction: Option<String>,
    pub page: Option<u64>,
    pub per_page: Option<u64>,
}
#[derive(Serialize)]
pub struct SharePage {
    pub items: Vec<ShareView>,
    pub page: u64,
    pub total: u64,
}
pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<ShareListQuery>,
) -> Result<Json<SharePage>, ApiError> {
    let core = &state.core;
    meshharbor_core::device_share::require_enabled(core)?;
    let is_sent = match query.direction.as_deref().unwrap_or("received") {
        "received" => false,
        "sent" => true,
        _ => {
            return Err(ApiError::BadRequest(
                "direction must be received or sent".into(),
            ));
        }
    };
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(25).clamp(1, 100);
    if (page - 1)
        .checked_mul(per_page)
        .is_none_or(|n| n > i64::MAX as u64)
    {
        return Err(ApiError::BadRequest("Page out of range".into()));
    }
    let params = PaginationParams {
        page,
        per_page,
        before: None,
    };
    let dao = DeviceShareDao::new(&core.db);
    let result = if is_sent {
        dao.list_for_owner(auth.user_id, &params).await?
    } else {
        dao.list_for_recipient(auth.user_id, &params).await?
    };
    Ok(Json(SharePage {
        items: named(&state, result.items).await?,
        page,
        total: result.total,
    }))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeShare {
    pub expected_revision: u32,
}
pub async fn revoke(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(body): Json<RevokeShare>,
) -> Result<Json<ShareView>, ApiError> {
    let core = &state.core;
    // Revocation remains available to the original grantor even after ownership moves.
    if body.expected_revision == u32::MAX {
        return Err(ApiError::BadRequest("Share revision out of range".into()));
    }
    let dao = DeviceShareDao::new(&core.db);
    let id = oid(&id)?;
    let grant = dao.find_by_id(id).await?;
    let is_superadmin = grants::platform::trusted_superadmin_home(core, auth.user_id)
        .await
        .is_some();
    if grant.owner_user_id != auth.user_id && !is_superadmin {
        return Err(ApiError::NotFound("Share not found".into()));
    }
    let revised = dao
        .revoke(
            id,
            grant.owner_user_id,
            body.expected_revision,
            now_ms_truncated(),
        )
        .await?
        .ok_or_else(|| ApiError::Conflict("Share changed; reload before reviewing".into()))?;
    if is_superadmin && grant.owner_user_id != auth.user_id {
        tracing::info!(
            operator = %auth.user_id,
            owner = %grant.owner_user_id,
            share_id = %id,
            device = %grant.device_id,
            "platform superadmin: revoked device share on behalf of owner"
        );
    }

    // MeshHarbor 8.0.0 — immediate revocation (`<= 5s` SLA): terminate active shared RC
    // sessions and push `ServerMsg::SshRevoke` to the device locally + across all pods.
    if let Some(fleet) = state.modules.fleet.as_ref() {
        let _ = fleet.rc_hub.terminate_sessions_for_share_grant(
            id,
            meshharbor_remote_control::models::EndReason::AdminTerminated,
        );
        let _ = fleet.rc_hub.send_to_agent(
            grant.device_id,
            meshharbor_remote_control::signaling::ServerMsg::SshRevoke {
                scope: "principal".to_string(),
                principal: Some(grant.recipient_user_id.to_hex()),
                sid: None,
                reason: Some("share_revoked".to_string()),
            },
        );
    }
    if let Some(network) = state.modules.network.as_ref() {
        network.ssh_stream_bridge.notify_share_revoked(
            grant.tenant_id,
            grant.recipient_user_id,
            grant.device_id,
        );
    }
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
        core,
        "share_revoked",
        serde_json::json!({
            "grant_id": id.to_hex(),
            "device_id": grant.device_id.to_hex(),
            "recipient_user_id": grant.recipient_user_id.to_hex(),
        }),
    )
    .await;

    Ok(Json(revised.into()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckShare {
    pub operation: String,
    pub port: Option<u16>,
}
impl CheckShare {
    fn operation(&self) -> Result<DeviceShareOperation, ApiError> {
        match (self.operation.as_str(), self.port) {
            ("ssh", None) => Ok(DeviceShareOperation::Ssh),
            ("desktop_view", None) => Ok(DeviceShareOperation::DesktopView),
            ("desktop_control", None) => Ok(DeviceShareOperation::DesktopControl),
            ("files_read", None) => Ok(DeviceShareOperation::FilesRead),
            ("files_write", None) => Ok(DeviceShareOperation::FilesWrite),
            ("tcp_connect", Some(port)) if port != 0 => Ok(DeviceShareOperation::TcpConnect(port)),
            _ => Err(ApiError::BadRequest(
                "Unknown operation or invalid port".into(),
            )),
        }
    }
}
#[derive(Serialize)]
pub struct ShareCheck {
    pub authorized: bool,
    pub device_id: String,
    pub grant_revision: u32,
}
/// Tests/clients can inspect the CURRENT decision. No bearer capability is minted.
/// Real service entry points must still call the PDP themselves, not trust this response.
pub async fn check(
    State(core): State<Core>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(body): Json<CheckShare>,
) -> Result<Json<ShareCheck>, ApiError> {
    let grant_id = oid(&id)?;
    let operation = body.operation()?;
    let access =
        meshharbor_core::device_share::authorize_grant(&core, auth.user_id, grant_id, operation)
            .await?;
    // Match the live service gates using the recipient's authenticated
    // identity. A share does not delegate the owner's trusted source.
    if !matches!(operation, DeviceShareOperation::TcpConnect(_)) {
        let ceiling = grants::share_ceiling(&core, auth.user_id, &access).await;
        if !permits_shared_operation(ceiling, operation) {
            return Err(grants::denied());
        }
    }
    Ok(Json(ShareCheck {
        authorized: true,
        device_id: access.grant.device_id.to_hex(),
        grant_revision: access.grant.revision,
    }))
}

fn permits_shared_operation(ceiling: grants::Access, operation: DeviceShareOperation) -> bool {
    use DeviceShareOperation::*;
    match operation {
        Ssh => ceiling.allows(Capability::Ssh),
        DesktopView => ceiling.allows(Capability::DesktopView),
        DesktopControl => {
            ceiling.allows(Capability::DesktopView) && ceiling.allows(Capability::DesktopControl)
        }
        FilesRead | FilesWrite => ceiling.allows(Capability::Files),
        TcpConnect(_) => true,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn body() -> CreateShare {
        CreateShare {
            device_id: ObjectId::new().to_hex(),
            recipient_user_id: ObjectId::new().to_hex(),
            recipient: None,
            permissions: DeviceSharePermissions {
                ssh: true,
                ..Default::default()
            },
            tcp_ports: vec![22, 22],
            expires_in_secs: Some(60),
            permanent: false,
            authorize_ssh_recipient: false,
            trusted_share: false,
            ssh_account: Some("alice".into()),
        }
    }
    #[test]
    fn device_share_request_bounds_are_explicit() {
        let mut b = body();
        validate(&mut b).unwrap();
        assert_eq!(b.tcp_ports, vec![22]);
        b.tcp_ports = vec![0];
        assert!(validate(&mut b).is_err());
        // A lifetime, or permanent: exactly one.
        for (permanent, secs) in [(false, None), (false, Some(0)), (true, Some(60))] {
            b = body();
            (b.permanent, b.expires_in_secs) = (permanent, secs);
            assert!(validate(&mut b).is_err(), "{permanent} {secs:?}");
        }
        b = body();
        (b.permanent, b.expires_in_secs) = (true, None);
        validate(&mut b).unwrap();
        assert_eq!(
            expires_at_ms(&b, 1_000).unwrap(),
            DeviceShareGrant::PERMANENT_EXPIRES_AT_MS
        );
        // No maximum below the permanent expiry: ten years is a lifetime like any other.
        let now = 1_795_000_000_000;
        b = body();
        b.expires_in_secs = Some(10 * 366 * 24 * 3600);
        validate(&mut b).unwrap();
        assert_eq!(
            expires_at_ms(&b, now).unwrap(),
            now + 10 * 366 * 24 * 3600 * 1000
        );
        // Past 9999, or past what an i64 holds: refused, never wrapped into the past.
        for secs in [
            ((DeviceShareGrant::PERMANENT_EXPIRES_AT_MS - now) / 1000 + 1) as u64,
            u64::MAX,
        ] {
            b.expires_in_secs = Some(secs);
            assert!(expires_at_ms(&b, now).is_err(), "{secs}");
        }
        assert!(serde_json::from_value::<CreateShare>(serde_json::json!({"device_id":"x","recipient_user_id":"y","permissions":{"ssh":true},"expires_in_secs":60,"tenant_id":"injected"})).is_err());
    }

    fn files_body(account: Option<&str>) -> CreateShare {
        CreateShare {
            permissions: DeviceSharePermissions {
                files_read: true,
                files_write: true,
                ..Default::default()
            },
            tcp_ports: vec![],
            ssh_account: account.map(str::to_string),
            ..body()
        }
    }

    #[test]
    fn a_file_share_may_carry_a_valid_account_including_root_and_junk_is_refused() {
        for ok in ["alice", "root"] {
            let mut b = files_body(Some(ok));
            validate(&mut b).unwrap();
        }
        let mut b = files_body(None);
        validate(&mut b).unwrap(); // the OS half decides whether one is required
        for bad in ["Root", "a b", "../x"] {
            let mut b = files_body(Some(bad));
            assert!(validate(&mut b).is_err(), "{bad:?}");
        }
        // Still: an account with neither SSH nor files is refused.
        let mut b = files_body(Some("alice"));
        b.permissions = DeviceSharePermissions {
            desktop_view: true,
            ..Default::default()
        };
        assert!(validate(&mut b).is_err());
    }

    #[test]
    fn a_linux_or_macos_file_share_requires_an_account_and_windows_takes_none() {
        let files = DeviceSharePermissions {
            files_read: true,
            files_write: true,
            ..Default::default()
        };
        let view = DeviceSharePermissions {
            desktop_view: true,
            ..Default::default()
        };
        for os in [OsKind::Linux, OsKind::Macos] {
            assert!(account_rule_for_os(os, &files, None).is_err());
            assert!(account_rule_for_os(os, &files, Some("alice")).is_ok());
            assert!(account_rule_for_os(os, &view, None).is_ok());
        }
        assert!(account_rule_for_os(OsKind::Windows, &files, None).is_ok());
        assert!(account_rule_for_os(OsKind::Windows, &files, Some("alice")).is_err());
        assert!(account_rule_for_os(OsKind::Windows, &view, None).is_ok());
        for mobile in [OsKind::Android, OsKind::Ios] {
            assert!(account_rule_for_os(mobile, &files, None).is_ok());
            assert!(account_rule_for_os(mobile, &files, Some("alice")).is_err());
            assert!(account_rule_for_os(mobile, &view, None).is_ok());
        }
    }

    #[test]
    fn post_resolution_expiry_guard_rejects_expired_grants() {
        let t = from_millis(10_000);
        assert!(ensure_share_still_live(from_millis(9_999), t).is_err());
        assert!(ensure_share_still_live(from_millis(10_000), t).is_err());
        assert!(ensure_share_still_live(from_millis(10_001), t).is_ok());
    }

    #[test]
    fn share_view_defaults_omit_optional_device_metadata() {
        let grant = DeviceShareGrant {
            id: Some(ObjectId::new()),
            device_id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            owner_user_id: ObjectId::new(),
            recipient_user_id: ObjectId::new(),
            permissions: DeviceSharePermissions {
                desktop_view: true,
                desktop_control: true,
                ..Default::default()
            },
            tcp_ports: vec![],
            created_at: from_millis(1_000),
            expires_at: from_millis(10_000),
            revoked_at: None,
            revision: 0,
            ssh_account: None,
            ssh_recipient_authorized: false,
            trusted_share: false,
        };
        let view = ShareView::from(grant);
        assert!(view.device_display_name.is_none());
        assert!(view.device_os.is_none());
        assert!(view.device_version.is_none());
        assert!(view.device_presence.is_none());
        assert!(view.device_last_seen_at.is_none());
        assert!(!view.device_deleted);
        let serialized = serde_json::to_value(&view).unwrap();
        for omitted in [
            "device_display_name",
            "device_os",
            "device_version",
            "device_presence",
            "device_last_seen_at",
            "device_deleted",
            "trusted_share",
        ] {
            assert!(
                serialized.get(omitted).is_none(),
                "{omitted} must be omitted when absent/false"
            );
        }
    }

    #[test]
    fn derive_shared_presence_matches_fleet_semantics() {
        let now = from_millis(1_000_000);
        let recent = from_millis(1_000_000 - 30_000);
        let stale_boundary = from_millis(1_000_000 - 90_000);
        let old = from_millis(1_000_000 - 300_000);

        assert_eq!(
            derive_shared_presence(true, false, "offline", old, now),
            "online"
        );
        assert_eq!(
            derive_shared_presence(false, true, "offline", old, now),
            "online"
        );
        assert_eq!(
            derive_shared_presence(false, false, "online", recent, now),
            "stale"
        );
        assert_eq!(
            derive_shared_presence(false, false, "online", stale_boundary, now),
            "offline"
        );
        assert_eq!(
            derive_shared_presence(false, false, "offline", recent, now),
            "offline"
        );
        assert_eq!(
            derive_shared_presence(true, true, "quarantined", recent, now),
            "offline"
        );
    }

    #[test]
    fn freshly_expired_authorized_grant_omits_live_device_metadata() {
        let gid = ObjectId::new();
        let device_id = ObjectId::new();
        let owner_id = ObjectId::new();
        let recipient_id = ObjectId::new();
        let effective_exp = from_millis(1_000_500);

        let mk_grant = || DeviceShareGrant {
            id: Some(gid),
            device_id,
            tenant_id: ObjectId::new(),
            owner_user_id: owner_id,
            recipient_user_id: recipient_id,
            permissions: DeviceSharePermissions {
                desktop_view: true,
                ..Default::default()
            },
            tcp_ports: vec![],
            created_at: from_millis(1_000_000),
            expires_at: from_millis(2_000_000),
            revoked_at: None,
            revision: 0,
            ssh_account: None,
            ssh_recipient_authorized: false,
            trusted_share: false,
        };

        let mut agent_map = HashMap::new();
        agent_map.insert(
            device_id,
            SharedAgentBrief {
                name: "gpu-node-01".into(),
                display_name: Some("Lab GPU Box".into()),
                os: "linux".into(),
                agent_version: "7.5.0".into(),
                status: "online".into(),
                last_seen_at: from_millis(1_000_400),
                deleted_at: None,
                gpu_server: true,
                gpu_inventory: None,
            },
        );
        let mut authorized_live_grants = HashMap::new();
        authorized_live_grants.insert(gid, effective_exp);

        let mut redis_fresh = HashSet::new();
        redis_fresh.insert(device_id);

        let mut gpu_summaries = HashMap::new();
        gpu_summaries.insert(
            device_id,
            ShareGpuSummary {
                gpu_total: 4,
                gpu_free: 2,
                status: meshharbor_remote_control::gpu::GpuHostStatus::Ok,
            },
        );

        let mut usernames = HashMap::new();
        usernames.insert(owner_id, "alice".into());
        usernames.insert(recipient_id, "bob".into());

        // 1. Before effective expiry (`emit_now < effective_exp`): live metadata is included.
        let live_view = build_share_view_at(
            mk_grant(),
            &agent_map,
            &authorized_live_grants,
            true,
            &redis_fresh,
            &gpu_summaries,
            &usernames,
            from_millis(1_000_499),
        );
        assert_eq!(live_view.device_name.as_deref(), Some("gpu-node-01"));
        assert_eq!(
            live_view.device_display_name.as_deref(),
            Some("Lab GPU Box")
        );
        assert_eq!(live_view.device_os.as_deref(), Some("linux"));
        assert_eq!(live_view.device_version.as_deref(), Some("7.5.0"));
        assert_eq!(live_view.device_presence.as_deref(), Some("online"));
        assert!(live_view.device_last_seen_at.is_some());
        assert!(live_view.gpu_server);
        assert!(live_view.gpu_summary.is_some());

        // 2. At exact boundary (`emit_now == effective_exp`) AND after (`emit_now > effective_exp`):
        //    all live device metadata, presence, and GPU state MUST be omitted.
        for expired_now in [from_millis(1_000_500), from_millis(1_000_501)] {
            let expired_view = build_share_view_at(
                mk_grant(),
                &agent_map,
                &authorized_live_grants,
                true,
                &redis_fresh,
                &gpu_summaries,
                &usernames,
                expired_now,
            );
            assert_eq!(expired_view.device_name.as_deref(), Some("gpu-node-01"));
            assert_eq!(expired_view.owner_username.as_deref(), Some("alice"));
            assert_eq!(expired_view.recipient_username.as_deref(), Some("bob"));
            assert!(expired_view.device_display_name.is_none());
            assert!(expired_view.device_os.is_none());
            assert!(expired_view.device_version.is_none());
            assert!(expired_view.device_presence.is_none());
            assert!(expired_view.device_last_seen_at.is_none());
            assert!(!expired_view.gpu_server);
            assert!(expired_view.gpu_inventory.is_none());
            assert!(expired_view.gpu_summary.is_none());
        }
    }
}
