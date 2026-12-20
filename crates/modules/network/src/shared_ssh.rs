// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit recipient-only embedded SSH bridge. Not a tenant/overlay principal:
//! original tunnel tenant guards remain untouched and this route never calls
//! overlay join, enrolls a tunnel-client, registers DNS, or forwards a host/port.
use crate::NetworkState;
use axum::{
    Json,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, header::AUTHORIZATION},
    response::Response,
};
use meshharbor_core::{
    AgentCtx, ApiError,
    control_cache::RevocationEvent,
    device_share::{SharedDeviceAccess, authorize_grant},
    grants::{self, BrowserProof},
};
use meshharbor_db::models::{DeviceShareOperation, NativeSshAuthorization, NativeSshPairing};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::{
    models::{ConsentMode, OsKind, RpcCap, SshAccountMode, SshMode, SshPolicy, ssh_limits},
    signaling::{ClientMsg, CloseReason, ServerMsg, SharedSessionLease, SharedSshSetup},
};
use meshharbor_services::auth::SharedLogin;
use serde::{Deserialize, Serialize};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, mpsc};

#[derive(Clone)]
pub(crate) enum SessionAuthority {
    Return(Arc<crate::return_access::Permit>),
    Account(SharedLogin),
    NativeGrant {
        row: Box<meshharbor_db::models::NativeSshAuthorization>,
        expires_at_ms: i64,
    },
}

enum SessionAuth {
    Account(ObjectId, SharedLogin),
    NativeGrant {
        user_id: ObjectId,
        row: Box<meshharbor_db::models::NativeSshAuthorization>,
    },
}

#[derive(Clone)]
pub(crate) struct SharedSshSession {
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub ssh_grant_id: String,
    pub device: ObjectId,
    pub recipient: ObjectId,
    pub grant: ObjectId,
    pub revision: u32,
    pub session_end_ms: i64,
    pub authority: SessionAuthority,
    pub(crate) connection: Option<meshharbor_mod_fleet::hub::ControlConnection>,
    // A lease challenge arrives over the target's socket, outside the upgrade.
    browser: Option<BrowserProof>,
    pub lease: SharedSessionLease,
    pub policy: SshPolicy,
    pub outbound: mpsc::Sender<ServerMsg>,
    pub last_challenge: Arc<AtomicU64>,
    pub prepared: Arc<Mutex<Option<tokio::sync::oneshot::Sender<bool>>>>,
    pub revocation_audited: Arc<AtomicBool>,
}

/// Anchor a live shared-SSH session's end timestamp directly to
/// `effective_expires_at_ms` (bounded by `max_session_secs`), so setup latency
/// can never push the live deadline past the share/invitation expiry.
fn compute_anchored_session_end(
    start_now_ms: i64,
    effective_expires_at_ms: i64,
    max_session_secs: u64,
) -> Option<(i64, u64)> {
    if effective_expires_at_ms <= start_now_ms || max_session_secs == 0 {
        return None;
    }
    let secs_left = ((effective_expires_at_ms - start_now_ms) / 1000).max(0) as u64;
    let session_secs = max_session_secs.min(secs_left);
    if session_secs == 0 {
        return None;
    }
    let duration_ms = i64::try_from(session_secs)
        .ok()
        .and_then(|s| s.checked_mul(1_000))
        .unwrap_or(i64::MAX);
    let session_end_ms = start_now_ms
        .saturating_add(duration_ms)
        .min(effective_expires_at_ms);
    if session_end_ms <= start_now_ms {
        return None;
    }
    Some((session_end_ms, session_secs))
}

fn remaining_secs_until(session_end_ms: i64, now_ms: i64) -> Option<u64> {
    let rem_ms = session_end_ms.checked_sub(now_ms)?;
    if rem_ms <= 0 {
        return None;
    }
    Some(((rem_ms + 999) / 1_000).max(1) as u64)
}
#[derive(Serialize)]
pub struct SharedSshDevice {
    pub id: String,
    pub name: String,
    pub host_pubkey: String,
}
#[derive(Deserialize)]
pub struct ConnectQuery {
    pub public_key: String,
    #[serde(default)]
    pub session_secs: u64,
}
fn deny(message: &str) -> ApiError {
    ApiError::Forbidden(message.into())
}
/// The account a shared session becomes: the share's own, re-validated on every read.
fn shared_account(grant: &meshharbor_db::models::DeviceShareGrant) -> Option<String> {
    grant
        .ssh_account
        .clone()
        .filter(|a| meshharbor_db::models::device_share::valid_share_account(a))
}
/// Explicit sharing, the recipient's verified source, and all SSH policies
/// must agree. Native consent also binds the current management revision.
#[derive(Clone, Copy)]
pub(crate) enum SshSource<'a> {
    Login(&'a SharedLogin),
    Approved(&'a NativeSshAuthorization),
}

pub(crate) async fn authorization_policy(
    state: &NetworkState,
    user: ObjectId,
    grant: ObjectId,
    source: SshSource<'_>,
) -> Result<(SharedDeviceAccess, Option<NativeSshPairing>), ApiError> {
    tokio::time::timeout(Duration::from_secs(3),async {
        let access=authorize_grant(&state.core,user,grant,DeviceShareOperation::Ssh).await?;
        let a=&access.agent;
        let pairing = match source {
            SshSource::Approved(row) => grants::approved_share::ssh(&state.core, user, &access, row).await?,
            SshSource::Login(SharedLogin{ssh_pairing:Some(pair),..}) => {
                grants::shared_login::authorize(&state.core,user,&access,pair).await?;
                None
            }
            SshSource::Login(_) => {
                grants::shared_login::ssh_revision(&state.core, user, &access).await?;
                None
            }
        };
        if !meshharbor_mod_fleet::device_invite::allows_shared_feature(
            &state.fleet,
            a.id.unwrap_or_default(),
            access.grant.owner_user_id,
            meshharbor_remote_control::models::DeviceAccessFeature::Ssh,
        )
        .await
        .unwrap_or(false)
        {
            return Err(deny("Device holder did not allow SSH for this recipient"));
        }

        let tenant=state.tenants.find_by_id(a.tenant_id).await?;
        if !tenant.settings.remote_ssh_enabled {return Err(deny("The organization has disabled embedded SSH"));}
        // The share's own account, never the device policy's (often the daemon's root). A row
        // without one predates the choice and is refused rather than silently inheriting root.
        if shared_account(&access.grant).is_none() {return Err(deny("This SSH share names no device account; ask the owner to share it again"));}
        if !matches!(a.os, OsKind::Linux | OsKind::Macos) {return Err(deny("SSH sharing is available for Linux and macOS devices"));}
        let (gates,_)=a.ssh_policy.clone().split();
        if crate::routes::agent_ssh::routes_ssh_via_service(state,a,SshAccountMode::Named,false) {return Err(deny("This device policy requires its SYSTEM-service SSH bridge, which sharing does not yet support"));}
        // authorize_grant checked the user and role lists against this exact share.
        if gates.mode!=SshMode::On {return Err(deny("The device's SSH policy does not permit this recipient"));}
        // A role-only allowlist does not turn an external recipient into a member.
        let p=&a.access_policy;
        if (!p.allowed_user_ids.is_empty()||!p.allowed_role_ids.is_empty())&&!p.allowed_user_ids.contains(&user) {return Err(deny("The device access allowlist does not permit this recipient"));}
        Ok((access, pairing))
    }).await.map_err(|_|deny("Shared SSH policy lookup timed out"))?
}

/// Opening the bridge retains every live transport/agent enforcement gate.
async fn pdp(
    state: &NetworkState,
    user: ObjectId,
    grant: ObjectId,
    source: SshSource<'_>,
) -> Result<SharedDeviceAccess, ApiError> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (access, _) = authorization_policy(state, user, grant, source).await?;
        let a = &access.agent;
        if !state.fleet.rc_hub.is_agent_online(access.grant.device_id)
            || state.fleet.rc_hub.agent_org(access.grant.device_id) != Some(a.tenant_id)
        {
            return Err(deny(
                "Shared SSH requires this device on this server; no cross-pod fallback",
            ));
        }
        for cap in [
            RpcCap::Ssh,
            RpcCap::SshConsent,
            RpcCap::SharedSessionLease,
            RpcCap::SharedSshStream,
        ] {
            if !a.capabilities.has_rpc(cap) {
                return Err(deny("This agent cannot enforce scoped shared embedded SSH"));
            }
        }
        if a.ssh_host_pubkey.is_empty() {
            return Err(deny("Device has not published an SSH host key"));
        }
        Ok(access)
    })
    .await
    .map_err(|_| deny("Shared SSH policy lookup timed out"))?
}

async fn verify_login(
    state: &NetworkState,
    token: &str,
    explicit_bearer: bool,
) -> Result<(ObjectId, SharedLogin), ApiError> {
    let login = state
        .core
        .auth
        .verify_shared_login(token, explicit_bearer)?;
    meshharbor_core::admission::authorize_claims(&state.core, &login.claims).await?;
    let user = ObjectId::parse_str(&login.claims.sub)
        .map_err(|_| ApiError::Unauthorized("Invalid user ID in token".into()))?;
    Ok((user, login))
}

async fn verify_account_headers(
    state: &NetworkState,
    headers: &HeaderMap,
) -> Result<(ObjectId, SharedLogin), ApiError> {
    if let Some(token) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return verify_login(state, token, true).await;
    }
    let cookie = meshharbor_core::cookies::get(headers, "access_token")
        .ok_or_else(|| ApiError::Unauthorized("No token provided".into()))?;
    verify_login(state, &cookie, false).await
}

pub async fn metadata(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<SharedSshDevice>, ApiError> {
    if let Some(bearer) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        && crate::native_ssh_authorization::is_native_grant_bearer(bearer)
    {
        if !state.settings.auth.native_share_ssh_authorization_enabled {
            return Err(ApiError::ServiceUnavailable(
                "Native SSH authorization is disabled".into(),
            ));
        }
        let id =
            ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid share ID".into()))?;
        let (row, scope) =
            crate::native_ssh_authorization::verify_exchanged_grant(&state, id, bearer).await?;
        let a = pdp(
            &state,
            scope.recipient_user_id,
            id,
            SshSource::Approved(&row),
        )
        .await?;
        return Ok(Json(SharedSshDevice {
            id: a.grant.device_id.to_hex(),
            name: a.agent.name,
            host_pubkey: a.agent.ssh_host_pubkey,
        }));
    }
    let (user, login) = verify_account_headers(&state, &headers).await?;
    let id =
        ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid share ID".into()))?;
    let a = pdp(&state, user, id, SshSource::Login(&login)).await?;
    Ok(Json(SharedSshDevice {
        id: a.grant.device_id.to_hex(),
        name: a.agent.name,
        host_pubkey: a.agent.ssh_host_pubkey,
    }))
}
pub async fn connect(
    State(state): State<NetworkState>,
    Path(id): Path<String>,
    Query(q): Query<ConnectQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // Axum runs the upgraded socket in a new task. Carry only the browser
    // proof so every policy lookup can resolve the pairing afresh.
    let browser = grants::current_browser();
    // Native CLI endpoint: require an explicit Authorization header. A browser
    // cannot silently spend an ambient session cookie through a foreign origin.
    let Some(bearer) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return Err(ApiError::Unauthorized(
            "Shared SSH WebSocket requires an explicit access bearer".into(),
        ));
    };
    if crate::native_ssh_authorization::is_native_grant_bearer(bearer) {
        if !state.settings.auth.native_share_ssh_authorization_enabled {
            return Err(ApiError::ServiceUnavailable(
                "Native SSH authorization is disabled".into(),
            ));
        }
        let Ok(id) = ObjectId::parse_str(id) else {
            crate::native_ssh_authorization::record_audit(
                &state,
                meshharbor_db::models::NativeSshAuditEvent {
                    id: None,
                    authorization_id: None,
                    share_grant_id: None,
                    tenant_id: None,
                    device_id: None,
                    owner_user_id: None,
                    recipient_user_id: None,
                    grant_id: None,
                    public_key_fingerprint: None,
                    session_id: None,
                    ssh_account: None,
                    session_secs: Some(q.session_secs),
                    stage: "dispatch".into(),
                    outcome: "refused".into(),
                    reason: Some("invalid_share_grant_id".into()),
                    at: now_ms_truncated(),
                },
            )
            .await;
            return Err(ApiError::BadRequest("Invalid share ID".into()));
        };
        if q.public_key.len() > 1024
            || !crate::routes::agent_ssh::is_supported_public_key(&q.public_key)
        {
            let existing =
                meshharbor_services::dao::native_ssh_authorization::NativeSshAuthorizationDao::new(
                    &state.core.db,
                )
                .by_grant_hash(bearer)
                .await
                .ok()
                .flatten();
            let event = if let Some(existing) = existing.as_ref() {
                crate::native_ssh_authorization::audit_from_row(
                    existing,
                    existing.scope.as_ref(),
                    "dispatch",
                    "refused",
                    Some("invalid_public_key"),
                )
            } else {
                meshharbor_db::models::NativeSshAuditEvent {
                    id: None,
                    authorization_id: None,
                    share_grant_id: Some(id),
                    tenant_id: None,
                    device_id: None,
                    owner_user_id: None,
                    recipient_user_id: None,
                    grant_id: None,
                    public_key_fingerprint: None,
                    session_id: None,
                    ssh_account: None,
                    session_secs: Some(q.session_secs),
                    stage: "dispatch".into(),
                    outcome: "refused".into(),
                    reason: Some("invalid_public_key".into()),
                    at: now_ms_truncated(),
                }
            };
            crate::native_ssh_authorization::record_audit(&state, event).await;
            return Err(ApiError::BadRequest(
                "A valid Ed25519 ephemeral public key is required".into(),
            ));
        }
        let (row, scope) = crate::native_ssh_authorization::verify_exchanged_grant_for_dispatch(
            &state, id, bearer,
        )
        .await?;
        if row.public_key != q.public_key {
            crate::native_ssh_authorization::record_audit(
                &state,
                crate::native_ssh_authorization::audit_from_row(
                    &row,
                    Some(&scope),
                    "dispatch",
                    "refused",
                    Some("public_key_mismatch"),
                ),
            )
            .await;
            return Err(deny("Native SSH authorization refused"));
        }
        if q.session_secs > row.session_secs {
            crate::native_ssh_authorization::record_audit(
                &state,
                crate::native_ssh_authorization::audit_from_row(
                    &row,
                    Some(&scope),
                    "dispatch",
                    "refused",
                    Some("session_secs_exceeds_grant"),
                ),
            )
            .await;
            return Err(deny("Native SSH authorization refused"));
        }
        let access = match pdp(
            &state,
            scope.recipient_user_id,
            id,
            SshSource::Approved(&row),
        )
        .await
        {
            Ok(access) => access,
            Err(e) => {
                crate::native_ssh_authorization::record_audit(
                    &state,
                    crate::native_ssh_authorization::audit_from_row(
                        &row,
                        Some(&scope),
                        "dispatch",
                        "refused",
                        Some("pdp_or_agent_unavailable"),
                    ),
                )
                .await;
                return Err(e);
            }
        };
        let Ok(slot) = state.shared_ssh_slots.clone().try_acquire_owned() else {
            crate::native_ssh_authorization::record_audit(
                &state,
                crate::native_ssh_authorization::audit_from_row(
                    &row,
                    Some(&scope),
                    "dispatch",
                    "refused",
                    Some("session_slot_limit_reached"),
                ),
            )
            .await;
            return Err(deny("Shared SSH session capacity reached"));
        };
        if !state.ssh_rate_limiter.check_bounded(
            scope.recipient_user_id,
            access.grant.device_id,
            ssh_limits::RATE_LIMIT_PER_MINUTE,
        ) {
            crate::native_ssh_authorization::record_audit(
                &state,
                crate::native_ssh_authorization::audit_from_row(
                    &row,
                    Some(&scope),
                    "dispatch",
                    "refused",
                    Some("rate_limited"),
                ),
            )
            .await;
            return Err(deny("Shared SSH request rate exceeded"));
        }
        crate::native_ssh_authorization::consume_exchanged_grant(&state, &row, bearer).await?;
        let sid = ObjectId::new();
        let mut consumed_audit = crate::native_ssh_authorization::audit_from_row(
            &row,
            Some(&scope),
            "dispatch",
            "consumed",
            None,
        );
        consumed_audit.session_id = Some(sid);
        crate::native_ssh_authorization::record_audit(&state, consumed_audit).await;
        let auth = SessionAuth::NativeGrant {
            user_id: scope.recipient_user_id,
            row: Box::new(row),
        };
        return Ok(ws.max_message_size(64 * 1024).on_upgrade(move |socket| {
            grants::with_browser(None, run(state, socket, auth, id, q, slot, sid))
        }));
    }
    let (user, login) = verify_login(&state, bearer, true).await?;
    let browser = if login.ssh_pairing.is_some() {
        None
    } else {
        browser
    };
    let id =
        ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid share ID".into()))?;
    let access = pdp(&state, user, id, SshSource::Login(&login)).await?;
    if q.public_key.len() > 1024
        || !crate::routes::agent_ssh::is_supported_public_key(&q.public_key)
    {
        return Err(ApiError::BadRequest(
            "A valid Ed25519 ephemeral public key is required".into(),
        ));
    }
    let slot = state
        .shared_ssh_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| deny("Shared SSH session capacity reached"))?;
    if !state.ssh_rate_limiter.check_bounded(
        user,
        access.grant.device_id,
        ssh_limits::RATE_LIMIT_PER_MINUTE,
    ) {
        return Err(deny("Shared SSH request rate exceeded"));
    }
    let auth = SessionAuth::Account(user, login);
    let sid = ObjectId::new();
    Ok(ws.max_message_size(64 * 1024).on_upgrade(move |socket| {
        grants::with_browser(browser, run(state, socket, auth, id, q, slot, sid))
    }))
}
async fn audit_live_revocation_once(
    state: &NetworkState,
    s: &SharedSshSession,
    row: &meshharbor_db::models::NativeSshAuthorization,
    expires_at_ms: i64,
) {
    if !s.revocation_audited.swap(true, Ordering::SeqCst) {
        let reason = crate::native_ssh_authorization::classify_live_revocation_reason(
            state,
            row,
            expires_at_ms,
        )
        .await;
        let mut event = crate::native_ssh_authorization::audit_from_row(
            row,
            row.scope.as_ref(),
            "revocation_terminate",
            "terminated",
            Some(reason),
        );
        event.session_id = Some(s.id);
        crate::native_ssh_authorization::record_audit(state, event).await;
    }
}
impl SharedSshSession {
    fn connected(&self, state: &NetworkState) -> bool {
        match &self.authority {
            SessionAuthority::Return(p) => self.connection.is_some() && p.connected(state),
            _ => self
                .connection
                .as_ref()
                .is_none_or(|c| c.current(&state.fleet.rc_hub)),
        }
    }

    fn accepts(&self, state: &NetworkState, ctx: &AgentCtx) -> bool {
        self.device == ctx.agent_id
            && self.tenant_id == ctx.tenant_id
            && self.connection.as_ref().is_none_or(|c| c.matches(ctx))
            && self.connected(state)
    }

    fn enqueue(
        &self,
        state: &NetworkState,
        msg: ServerMsg,
    ) -> meshharbor_remote_control::error::Result<()> {
        let hub = &state.fleet.rc_hub;
        if let Some(connection) = &self.connection {
            return connection.send(hub, msg);
        }
        if matches!(self.authority, SessionAuthority::Return(_)) {
            return Err(meshharbor_remote_control::error::Error::AgentOffline(
                self.device.to_hex(),
            ));
        }
        hub.send_to_agent(self.device, msg)
    }

    fn send(&self, state: &NetworkState, msg: ServerMsg) -> bool {
        self.connected(state) && self.enqueue(state, msg).is_ok()
    }
}

async fn valid(state: &NetworkState, s: &SharedSshSession) -> bool {
    if let SessionAuthority::Return(p) = &s.authority {
        return s.session_end_ms > now_ms_truncated().timestamp_millis()
            && p.device == s.device
            && p.actor() == s.recipient
            && p.id == s.grant
            && p.tenant == s.tenant_id
            && p.policy == s.policy
            && p.valid(state).await;
    }
    parent_valid(state, s).await
}

pub(crate) async fn parent_valid(state: &NetworkState, s: &SharedSshSession) -> bool {
    grants::with_browser(s.browser.clone(), original_valid(state, s)).await && s.connected(state)
}

async fn original_valid(state: &NetworkState, s: &SharedSshSession) -> bool {
    let now_ms = now_ms_truncated().timestamp_millis();
    if now_ms >= s.session_end_ms {
        if let SessionAuthority::NativeGrant { row, expires_at_ms } = &s.authority {
            audit_live_revocation_once(state, s, row, *expires_at_ms).await;
        }
        return false;
    }
    let source = match &s.authority {
        SessionAuthority::Return(_) => return false,
        SessionAuthority::Account(login) => {
            let claims = &login.claims;
            if (now_ms / 1000) >= claims.exp
                || meshharbor_core::admission::authorize_claims(&state.core, claims)
                    .await
                    .is_err()
            {
                return false;
            }
            SshSource::Login(login)
        }
        SessionAuthority::NativeGrant { row, expires_at_ms } => {
            if now_ms >= *expires_at_ms
                || !crate::native_ssh_authorization::live_session_scope_valid(state, row).await
            {
                audit_live_revocation_once(state, s, row, *expires_at_ms).await;
                return false;
            }
            SshSource::Approved(row)
        }
    };
    let pdp_ok = pdp(state, s.recipient, s.grant, source)
        .await
        .is_ok_and(|a| {
            a.grant.revision == s.revision
                && a.grant.device_id == s.device
                && a.agent.ssh_policy == s.policy
        });
    if !pdp_ok && let SessionAuthority::NativeGrant { row, expires_at_ms } = &s.authority {
        audit_live_revocation_once(state, s, row, *expires_at_ms).await;
    }
    pdp_ok
}
fn terminate(state: &NetworkState, sid: ObjectId, s: &SharedSshSession) {
    state.shared_ssh_sessions.remove(&sid);
    state.tunnel_clients_by_session.remove(&sid);
    if let Some(mut set) = state.tunnel_sessions_by_target_agent.get_mut(&s.device) {
        set.remove(&sid);
    }
    state
        .fleet
        .rc_hub
        .remove_live_ssh_scoped(s.tenant_id, Some(s.device), &s.ssh_grant_id);
    let msg = ServerMsg::TunnelTerminate {
        session_id: sid,
        reason: CloseReason::IoError,
    };
    let _ = s.outbound.try_send(msg.clone());
    // The parent may already have gone away. Notify only the original target.
    let _ = s.enqueue(state, msg);
}

/// 0.5.0 — Force-disconnect a live shared SSH bridge on this pod, fenced to
/// `tenant_id` so one tenant's admin can never disconnect another tenant's share.
pub fn admin_terminate(state: &NetworkState, tenant_id: ObjectId, sid: ObjectId) -> bool {
    let Some(s) = state.shared_ssh_sessions.get(&sid).map(|e| e.clone()) else {
        return false;
    };
    if s.tenant_id != tenant_id {
        return false;
    }
    terminate(state, sid, &s);
    true
}
/// The authenticated agent must confirm this exact prepared stream; no user ACK.
pub(crate) async fn prepared(state: &NetworkState, ctx: &AgentCtx, sid: ObjectId, accepted: bool) {
    let Some(s) = state.shared_ssh_sessions.get(&sid).map(|e| e.clone()) else {
        return;
    };
    let mut prepared = s.prepared.lock().await;
    if !s.accepts(state, ctx) {
        return;
    }
    if let Some(tx) = prepared.take() {
        let _ = tx.send(accepted);
    }
}
/// Every echo requires a new full PDP read and the original policy revision.
pub(crate) async fn renew(
    state: &NetworkState,
    ctx: &AgentCtx,
    sid: ObjectId,
    grant: ObjectId,
    epoch: String,
    challenge: u64,
) {
    let Some(s) = state.shared_ssh_sessions.get(&sid).map(|e| e.clone()) else {
        return;
    };
    if !s.accepts(state, ctx)
        || s.grant != grant
        || s.lease.lease_epoch != epoch
        || challenge == 0
        || !state
            .ssh_shared_lease_limiter
            .check_bounded(ctx.agent_id, sid, 40)
    {
        return;
    }
    if s.last_challenge.fetch_max(challenge, Ordering::SeqCst) >= challenge {
        return;
    }
    if !grants::with_browser(s.browser.clone(), valid(state, &s)).await {
        terminate(state, sid, &s);
        return;
    }
    if !state.shared_ssh_sessions.contains_key(&sid) || !s.accepts(state, ctx) {
        return;
    }
    let ack = ServerMsg::SharedSshLeaseRenewal {
        session_id: sid,
        grant_id: grant,
        lease_epoch: epoch,
        challenge_id: challenge,
    };
    if s.connection.is_some() {
        let _ = s.send(state, ack);
    } else {
        let _ = ctx.tx.try_send(ack);
    }
}
async fn run(
    state: NetworkState,
    socket: WebSocket,
    auth: SessionAuth,
    grant: ObjectId,
    q: ConnectQuery,
    _slot: tokio::sync::OwnedSemaphorePermit,
    sid: ObjectId,
) {
    let (user, source) = match &auth {
        SessionAuth::Account(user, login) => (*user, SshSource::Login(login)),
        SessionAuth::NativeGrant { user_id, row } => (*user_id, SshSource::Approved(row)),
    };
    let Ok(access) = pdp(&state, user, grant, source).await else {
        return;
    };
    let mut effective_expires_at_ms = access.effective_expires_at.timestamp_millis();
    let max_session_secs = match &auth {
        SessionAuth::Account(_, login) => {
            if login.ssh_pairing.is_some() {
                effective_expires_at_ms =
                    effective_expires_at_ms.min(login.claims.exp.saturating_mul(1000));
            }
            ssh_limits::clamp_session_secs(q.session_secs)
        }
        SessionAuth::NativeGrant { row, .. } => {
            if !crate::native_ssh_authorization::live_session_scope_valid(&state, row).await {
                return;
            }
            let requested = if q.session_secs == 0 {
                row.session_secs
            } else {
                q.session_secs.min(row.session_secs)
            };
            ssh_limits::clamp_session_secs(requested).min(row.session_secs)
        }
    };
    let start_now_ms = now_ms_truncated().timestamp_millis();
    let Some((session_end_ms, session_secs)) =
        compute_anchored_session_end(start_now_ms, effective_expires_at_ms, max_session_secs)
    else {
        return;
    };
    let authority = match auth {
        SessionAuth::Account(_, login) => SessionAuthority::Account(login),
        SessionAuth::NativeGrant { row, .. } => SessionAuthority::NativeGrant {
            row,
            expires_at_ms: session_end_ms,
        },
    };
    let Some(account) = shared_account(&access.grant) else {
        return;
    };
    deliver(
        state,
        socket,
        _slot,
        Dispatch {
            sid,
            authority,
            user,
            grant,
            session_end_ms,
            session_secs,
            account,
            public_key: q.public_key,
            tenant_id: access.agent.tenant_id,
            device: access.grant.device_id,
            owner: access.grant.owner_user_id,
            revision: access.grant.revision,
            policy: access.agent.ssh_policy,
        },
    )
    .await;
}

pub(crate) async fn run_return(
    state: NetworkState,
    socket: WebSocket,
    permit: Arc<crate::return_access::Permit>,
    public_key: String,
    requested: u64,
    slot: tokio::sync::OwnedSemaphorePermit,
) {
    if !permit.valid(&state).await {
        return;
    }
    let Some((session_end_ms, session_secs)) = compute_anchored_session_end(
        now_ms_truncated().timestamp_millis(),
        permit.until,
        requested,
    ) else {
        return;
    };
    let user = permit.actor();
    deliver(
        state,
        socket,
        slot,
        Dispatch {
            sid: ObjectId::new(),
            user,
            grant: permit.id,
            session_end_ms,
            session_secs,
            account: permit.account.clone(),
            public_key,
            tenant_id: permit.tenant,
            device: permit.device,
            owner: user,
            revision: 0,
            policy: permit.policy.clone(),
            authority: SessionAuthority::Return(permit),
        },
    )
    .await;
}

struct Dispatch {
    sid: ObjectId,
    authority: SessionAuthority,
    user: ObjectId,
    grant: ObjectId,
    session_end_ms: i64,
    session_secs: u64,
    account: String,
    public_key: String,
    tenant_id: ObjectId,
    device: ObjectId,
    owner: ObjectId,
    revision: u32,
    policy: SshPolicy,
}

async fn deliver(
    state: NetworkState,
    mut socket: WebSocket,
    _slot: tokio::sync::OwnedSemaphorePermit,
    d: Dispatch,
) {
    let Dispatch {
        sid,
        authority,
        user,
        grant,
        session_end_ms,
        session_secs,
        account,
        public_key,
        tenant_id,
        device,
        owner,
        revision,
        policy,
    } = d;
    let start_now_ms = now_ms_truncated().timestamp_millis();
    let is_return = matches!(authority, SessionAuthority::Return(_));
    let source = if is_return {
        "return_ssh"
    } else {
        "device_share"
    };
    let (out, mut rx) = mpsc::channel(64);
    let (prepared_tx, prepared_rx) = tokio::sync::oneshot::channel();
    let lease = SharedSessionLease {
        grant_id: grant,
        lease_epoch: uuid::Uuid::new_v4().to_string(),
        // An SSH stream carries its account in `SharedSshSetup`, not here.
        account: None,
    };
    let ssh_grant_id = ObjectId::new().to_hex();
    let connection = match &authority {
        SessionAuthority::Return(p) => Some(p.connection.clone()),
        _ => state.fleet.rc_hub.control_connection(device, tenant_id),
    };
    let s = SharedSshSession {
        connection,
        id: sid,
        tenant_id,
        ssh_grant_id: ssh_grant_id.clone(),
        authority,
        browser: grants::current_browser(),
        device,
        recipient: user,
        grant,
        revision,
        session_end_ms,
        lease: lease.clone(),
        policy,
        outbound: out.clone(),
        last_challenge: Arc::new(AtomicU64::new(0)),
        prepared: Arc::new(Mutex::new(Some(prepared_tx))),
        revocation_audited: Arc::new(AtomicBool::new(false)),
    };
    state.shared_ssh_sessions.insert(sid, s.clone());
    struct Cleanup {
        state: NetworkState,
        sid: ObjectId,
        scope: SharedSshSession,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            terminate(&self.state, self.sid, &self.scope);
        }
    }
    let _cleanup = Cleanup {
        state: state.clone(),
        sid,
        scope: s.clone(),
    };
    state.tunnel_clients_by_session.insert(sid, out.clone());
    state
        .tunnel_sessions_by_target_agent
        .entry(s.device)
        .or_default()
        .insert(sid);
    let (_, spec) = s.policy.clone().split();
    let (return_context, _work) =
        crate::return_access::shared_context(&state, &s, &account).unzip();
    let caller = match &s.authority {
        SessionAuthority::Return(_) => {
            format!("recipient {user} / return SSH {grant} / user {account}")
        }
        SessionAuthority::Account(_) => format!("approved recipient {user} / share {grant}"),
        SessionAuthority::NativeGrant { row, .. } => {
            format!(
                "approved recipient {user} / share {grant} / auth {}",
                row.authorization_id
            )
        }
    };
    let setup = SharedSshSetup {
        device_id: s.device,
        owner_user_id: owner,
        return_context,
        recipient_user_id: user,
        shared_lease: lease.clone(),
        ssh_grant_id: ssh_grant_id.clone(),
        public_key,
        caller,
        account_mode: SshAccountMode::Named,
        account: Some(account),
        consent_mode: Some(if spec.consent_mode == Some(ConsentMode::Auto) {
            ConsentMode::Auto
        } else {
            ConsentMode::Prompt
        }),
        expires_at_ms: (start_now_ms.max(0) as u64)
            .saturating_add(ssh_limits::GRANT_TTL_SECS * 1000)
            .min(session_end_ms.max(0) as u64),
        session_secs,
    };
    let audit = meshharbor_remote_control::models::SshAuditEvent {
        id: None,
        tenant_id,
        agent_id: s.device,
        user_id: user,
        origin_agent_id: None,
        grant_id: Some(setup.ssh_grant_id.clone()),
        source: source.into(),
        session_id: Some(sid),
        caller: setup.caller.clone(),
        account_mode: Some(setup.account_mode.wire().into()),
        session_secs: Some(session_secs),
        at: now_ms_truncated(),
        denied: None,
        ran_as: Some("embedded_shared_stream".into()),
    };
    if !s.send(
        &state,
        ServerMsg::SharedSshSetup {
            session_id: sid,
            setup,
        },
    ) {
        if let SessionAuthority::NativeGrant { row, .. } = &s.authority {
            let mut event = crate::native_ssh_authorization::audit_from_row(
                row,
                row.scope.as_ref(),
                "dispatch",
                "refused",
                Some("agent_offline_after_consume"),
            );
            event.session_id = Some(sid);
            crate::native_ssh_authorization::record_audit(&state, event).await;
        }
        return;
    }
    if !matches!(
        tokio::time::timeout(Duration::from_secs(5), prepared_rx).await,
        Ok(Ok(true))
    ) {
        if let SessionAuthority::NativeGrant { row, .. } = &s.authority {
            let mut event = crate::native_ssh_authorization::audit_from_row(
                row,
                row.scope.as_ref(),
                "dispatch",
                "refused",
                Some("agent_rejected_setup_after_consume"),
            );
            event.session_id = Some(sid);
            crate::native_ssh_authorization::record_audit(&state, event).await;
        }
        return;
    }
    let recorded = state.ssh_audit.record(audit.clone()).await;
    if is_return && (recorded.is_err() || !valid(&state, &s).await) {
        return;
    }
    let now = now_ms_truncated();
    let Some(remaining_secs) = remaining_secs_until(session_end_ms, now.timestamp_millis()) else {
        return;
    };
    state
        .fleet
        .rc_hub
        .note_ssh_grant_issued(meshharbor_mod_fleet::hub::LiveSshSessionInfo {
            key: ssh_grant_id.clone(),
            tenant_id,
            agent_id: s.device,
            user_id: Some(user),
            origin_agent_id: None,
            grant_id: Some(ssh_grant_id.clone()),
            shared_session_id: Some(sid),
            share_grant_id: (!is_return).then_some(grant),
            source: source.into(),
            caller: audit.caller,
            account_mode: audit.account_mode,
            ran_as: audit.ran_as,
            resume_allowed: false,
            phase: "active",
            started_at: now,
            last_activity_at: now,
            expires_at_ms: Some(session_end_ms.max(0) as u64),
            session_secs: Some(remaining_secs),
            activity_count: 0,
        });
    let mut opened = false;
    let mut flow = None;
    let mut offered = false;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut revocations = state.core.control_cache.revocation_tx.subscribe();
    loop {
        tokio::select! {
            _ = async {
                if let SessionAuthority::Return(p) = &s.authority {p.closed().await}
                else {std::future::pending::<()>().await}
            } => break,
            rev = revocations.recv() => {
                let relevant = match rev {
                    Ok(RevocationEvent::UserRevoked { user_id }) => user_id == s.recipient,
                    Ok(RevocationEvent::NativeSessionRevoked { user_id, .. }) => user_id == s.recipient,
                    Ok(RevocationEvent::AgentRevoked { agent_id, .. }) => agent_id == s.device,
                    Ok(RevocationEvent::TenantSecurityBumped { tenant_id }) => tenant_id == s.tenant_id,
                    Ok(RevocationEvent::OverlayKeyRevoked { .. }) => false,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => true,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => false,
                };
                if relevant && !valid(&state, &s).await {
                    break;
                }
            }
            _=tick.tick()=> {if !valid(&state,&s).await {break;}}
            msg=rx.recv()=> {let Some(msg)=msg else {break;};let ended=matches!(msg,ServerMsg::TunnelTerminate {..}|ServerMsg::TcpClosed {..});if !matches!(tokio::time::timeout(Duration::from_secs(3),socket.send(Message::Text(serde_json::to_string(&msg).unwrap_or_default().into()))).await,Ok(Ok(())))||ended{break;}}
            incoming=socket.recv()=> {
                let Some(Ok(msg))=incoming else {break;};
                let Message::Text(text)=msg else {if matches!(msg,Message::Close(_)){break;}else{continue;}};
                let Ok(msg)=serde_json::from_str::<ClientMsg>(&text) else {break;};
                // Fresh authority before every data-plane mutation, not after it.
                if !valid(&state,&s).await {break;}
                match msg {
                    ClientMsg::TunnelHello {..}=>{},
                    ClientMsg::TunnelOpen {agent_id,transport,derp_pubkey,open_nonce} if !opened && agent_id==s.device && transport=="webrtc-dc-v1" && derp_pubkey.is_none()=> {
                        opened=true;
                        let ice=meshharbor_remote_control::turn_creds::ice_servers_for(&meshharbor_remote_control::turn_creds::charged(&sid.to_hex(),&tenant_id.to_hex()),state.turn_map.cfg_for(None));
                        let m=ServerMsg::TunnelOpened {session_id:sid,transport:"webrtc-dc-v1".into(),dc_pool_size:8,sctp_rwnd_bytes:8*1024*1024,ice_servers:ice,quic_auth_token:None,open_nonce};
                        if out.try_send(m).is_err(){break;}
                    }
                    ClientMsg::TunnelSdpOffer {session_id,sdp} if opened && !offered && session_id==sid=> {
                        offered=true;
                        if !s.send(&state,ServerMsg::TunnelSdpOffer {session_id:sid,sdp,shared_lease:Some(lease.clone())}){break;}
                    }
                    ClientMsg::TunnelIce {session_id,candidate} if offered && session_id==sid=> {if !s.send(&state,ServerMsg::TunnelIce {session_id:sid,candidate}){break;}}
                    ClientMsg::SharedSshConnect {session_id,flow_id} if offered && flow.is_none() && session_id==sid=> {flow=Some(flow_id);if !s.send(&state,ServerMsg::SharedSshForward {session_id:sid,flow_id}){break;}}
                    ClientMsg::TcpHalfClose {session_id,flow_id,direction} if flow==Some(flow_id) && session_id==sid=> {if !s.send(&state,ServerMsg::TcpHalfClose {session_id:sid,flow_id,direction}){break;}}
                    ClientMsg::TcpClosed {session_id,..}|ClientMsg::TunnelTerminate {session_id,..} if session_id==sid=>break,
                    // No overlay join, device/netmap registration, UDP, arbitrary TCP,
                    // second flow, cross-account onward share, or SSH lease from user.
                    _=>break,
                }
            }
        }
    }
}

/// Existing ordinary tunnel relays stay unchanged; every shared reply first
/// proves it came from this session's authenticated target, never merely a SID.
pub(crate) fn agent_frame_allowed(state: &NetworkState, ctx: &AgentCtx, msg: &ClientMsg) -> bool {
    let sid = match msg {
        ClientMsg::TcpForwardAccept { session_id, .. }
        | ClientMsg::TcpForwardReject { session_id, .. }
        | ClientMsg::TcpHalfClose { session_id, .. }
        | ClientMsg::TcpClosed { session_id, .. }
        | ClientMsg::TunnelSdpAnswer { session_id, .. }
        | ClientMsg::TunnelIce { session_id, .. }
        | ClientMsg::TunnelTerminate { session_id, .. } => Some(*session_id),
        _ => None,
    };
    sid.and_then(|sid| {
        state
            .shared_ssh_sessions
            .get(&sid)
            .map(|s| s.value().clone())
            .map(|s| s.accepts(state, ctx))
    })
    .unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchored_session_end_never_exceeds_effective_expires_at_after_setup_latency() {
        let start_now_ms = 1_000_000;
        let effective_expires_at_ms = 1_010_000; // 10 seconds left on share/invite

        let (session_end_ms, session_secs) =
            compute_anchored_session_end(start_now_ms, effective_expires_at_ms, 3600)
                .expect("10s remaining should start");
        assert_eq!(session_secs, 10);
        assert_eq!(session_end_ms, effective_expires_at_ms);

        // Simulate 4s of setup / `prepared_rx` latency: live end MUST stay anchored
        // at `effective_expires_at_ms` (not `now + 10s`), leaving only 6s.
        let post_setup_now_ms = start_now_ms + 4_000;
        let rem = remaining_secs_until(session_end_ms, post_setup_now_ms).unwrap();
        assert_eq!(rem, 6);
        assert!(session_end_ms <= effective_expires_at_ms);

        // If setup latency crosses `effective_expires_at_ms`, session must abort.
        assert_eq!(
            remaining_secs_until(session_end_ms, effective_expires_at_ms),
            None
        );
        assert_eq!(
            remaining_secs_until(session_end_ms, effective_expires_at_ms + 500),
            None
        );

        // If max_session_secs is shorter than remaining time, end honors max_session_secs.
        let (shorter_end, shorter_secs) =
            compute_anchored_session_end(start_now_ms, start_now_ms + 600_000, 30).unwrap();
        assert_eq!(shorter_secs, 30);
        assert_eq!(shorter_end, start_now_ms + 30_000);

        // Less than 1 second left refuses to start.
        assert_eq!(
            compute_anchored_session_end(start_now_ms, start_now_ms + 500, 60),
            None
        );
    }
}
