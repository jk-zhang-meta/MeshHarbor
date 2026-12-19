// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit share-bound remote sessions; existing org paths remain independent.
use crate::{RemoteState, controller::SessionAuthz};
use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{DateTime, Utc};
use meshharbor_core::{
    ApiError,
    device_share::{
        InviteShareCeiling, SharedDeviceAccess, authorize_grant, authorize_metadata_view,
    },
    extractors::auth::AuthUser,
    grants,
};
use meshharbor_db::models::{DeviceShareGrant, DeviceShareOperation, DeviceSharePermissions};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::{
    models::{ConsentMode, DeviceAccessFeature, DeviceAccessFeatures, EndReason},
    permissions::Permissions,
    signaling::ClientMsg,
};
use meshharbor_services::dao::device_share::DeviceShareDao;
use serde::Serialize;

async fn consent_mode(
    state: &RemoteState,
    agent: &meshharbor_remote_control::models::Agent,
    user: ObjectId,
    grant_owner_user_id: ObjectId,
) -> Result<ConsentMode, ApiError> {
    let policy = &agent.access_policy;
    let configured = if agent.owner_user_id == user && policy.prompt_owner.unwrap_or(false) {
        Some(policy.owner_consent_mode())
    } else {
        policy.consent_mode
    };
    meshharbor_mod_fleet::device_invite::invite_consent_mode_for_share(
        &state.fleet,
        agent
            .id
            .ok_or_else(|| ApiError::Forbidden("Missing device identity".into()))?,
        grant_owner_user_id,
        configured,
    )
    .await
}

#[derive(Clone)]
pub(crate) struct ShareScope {
    pub grant_id: ObjectId,
    pub revision: u32,
    pub recipient: ObjectId,
    pub device: ObjectId,
    pub asked: Permissions,
    pub consent_mode: ConsentMode,
    browser: Option<grants::BrowserProof>,
}
pub(crate) fn requested_operation(asked: Permissions) -> Result<DeviceShareOperation, String> {
    let supported = Permissions::VIEW | Permissions::INPUT | Permissions::FILES;
    if asked.is_empty()
        || !(asked - supported).is_empty()
        || (asked.contains(Permissions::INPUT) && !asked.contains(Permissions::VIEW))
    {
        return Err(
            "Shared sessions support only explicit desktop view/control and bidirectional files"
                .into(),
        );
    }
    if asked.contains(Permissions::INPUT) {
        Ok(DeviceShareOperation::DesktopControl)
    } else if asked.contains(Permissions::VIEW) {
        Ok(DeviceShareOperation::DesktopView)
    } else {
        Ok(DeviceShareOperation::FilesWrite)
    }
}
fn requested_operations(asked: Permissions) -> Vec<DeviceShareOperation> {
    let mut ops = Vec::with_capacity(3);
    if asked.contains(Permissions::VIEW) {
        ops.push(DeviceShareOperation::DesktopView);
    }
    if asked.contains(Permissions::INPUT) {
        ops.push(DeviceShareOperation::DesktopControl);
    }
    if asked.contains(Permissions::FILES) {
        ops.push(DeviceShareOperation::FilesWrite);
    }
    ops
}
fn within_grant(g: &DeviceShareGrant, asked: Permissions) -> bool {
    (!asked.contains(Permissions::VIEW) || g.permissions.desktop_view)
        && (!asked.contains(Permissions::INPUT) || g.permissions.desktop_control)
        && (!asked.contains(Permissions::FILES)
            || (g.permissions.files_read && g.permissions.files_write))
}
/// What a shared session's FILES becomes on one agent, decided by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilesGate {
    /// The permissions the session is created with.
    pub permissions: Permissions,
    /// The share account the device runs file operations as (the lease's
    /// `account`); `None` when FILES is absent or the owner chose none.
    pub account: Option<String>,
}

/// MeshHarbor — a share recipient's file operations never run as root or
/// SYSTEM. An agent advertising `shared-files-as-account` runs them as the
/// share's account, carried on the lease, and refuses them on a privileged
/// install that has none. An older agent would run them as whatever its daemon
/// is, so FILES is stripped for it (fail closed): view/control are untouched,
/// and a request for files alone is refused.
pub(crate) fn files_gate(
    access: &SharedDeviceAccess,
    asked: Permissions,
) -> Result<FilesGate, String> {
    files_gate_for(
        &access.agent.capabilities,
        access.grant.ssh_account.as_deref(),
        asked,
    )
}

fn files_gate_for(
    caps: &meshharbor_remote_control::models::AgentCaps,
    grant_account: Option<&str>,
    asked: Permissions,
) -> Result<FilesGate, String> {
    if !asked.contains(Permissions::FILES) {
        return Ok(FilesGate {
            permissions: asked,
            account: None,
        });
    }
    if !caps.has_rpc(meshharbor_remote_control::models::RpcCap::SharedFilesAsAccount) {
        let rest = asked - Permissions::FILES;
        if rest.is_empty() {
            return Err(
                "This device's agent is too old to share files safely; update it to use \
                 shared file transfer"
                    .into(),
            );
        }
        return Ok(FilesGate {
            permissions: rest,
            account: None,
        });
    }
    Ok(FilesGate {
        permissions: asked,
        account: grant_account
            .filter(|a| meshharbor_db::models::device_share::valid_share_account(a))
            .map(str::to_owned),
    })
}

pub(crate) async fn scope_for_request(
    state: &RemoteState,
    user: ObjectId,
    msg: &ClientMsg,
) -> Result<Option<(ShareScope, SharedDeviceAccess)>, String> {
    let ClientMsg::SessionRequest {
        agent_id,
        permissions,
        share_grant_id: Some(grant_id),
        override_reason,
        local_relay,
        audio_enabled,
        ..
    } = msg
    else {
        return Ok(None);
    };
    if local_relay.is_some()
        || override_reason
            .as_ref()
            .is_some_and(|v| !v.trim().is_empty())
        || *audio_enabled
    {
        return Err(
            "A device share cannot request break-glass, audio, overlay relay, or transit".into(),
        );
    }
    let op = requested_operation(*permissions)?;
    let access = authorize_grant(&state.core, user, *grant_id, op)
        .await
        .map_err(|e| e.to_string())?;
    if access.grant.device_id != *agent_id || !within_grant(&access.grant, *permissions) {
        return Err("Share does not permit this device and requested services".into());
    }
    if !grants::access(&state.core, access.agent.tenant_id, user, None, *agent_id)
        .await
        .permits_session(*permissions)
    {
        return Err(crate::grant_sessions::DENIED.into());
    }
    let now = now_ms_truncated();
    if access
        .effective_expires_at_for_operations(requested_operations(*permissions))
        .is_none_or(|until| until <= now)
    {
        return Err("Device holder did not allow these shared capabilities".into());
    }
    if meshharbor_mod_fleet::device_invite::features_for_shared_grant(
        &state.fleet,
        *agent_id,
        access.grant.owner_user_id,
    )
    .await
    .map_err(|_| "Could not verify host capability selection")?
    .is_some_and(|f| !f.permits_session(*permissions))
    {
        return Err("Device holder did not allow these shared capabilities".into());
    }
    // Do not send an unscoped share through the legacy cross-pod relay.
    if !state.fleet.rc_hub.is_agent_online(*agent_id)
        || state.fleet.rc_hub.agent_org(*agent_id) != Some(access.agent.tenant_id)
    {
        return Err(
            "Shared sessions require the device on this server; cross-pod sharing is not supported"
                .into(),
        );
    }
    if !access
        .agent
        .capabilities
        .has_rpc(meshharbor_remote_control::models::RpcCap::SharedSessionLease)
    {
        return Err(
            "Shared sessions require an agent enforcing the short shared-session lease".into(),
        );
    }
    let policy = &access.agent.access_policy;
    if (!policy.allowed_user_ids.is_empty() || !policy.allowed_role_ids.is_empty())
        && !policy.allowed_user_ids.contains(&user)
    {
        return Err("The device's own access allowlist does not permit this recipient".into());
    }
    Ok(Some((
        ShareScope {
            grant_id: *grant_id,
            revision: access.grant.revision,
            recipient: user,
            device: *agent_id,
            asked: *permissions,
            browser: grants::current_browser(),
            consent_mode: consent_mode(state, &access.agent, user, access.grant.owner_user_id)
                .await
                .map_err(|e| e.to_string())?,
        },
        access,
    )))
}
pub(crate) async fn session_authz(
    state: &RemoteState,
    user: ObjectId,
    msg: &ClientMsg,
) -> Result<SessionAuthz, String> {
    let Some((scope, access)) = scope_for_request(state, user, msg).await? else {
        return Err("Missing explicit device share".into());
    };
    let tenant = state
        .tenants
        .find_by_id(access.agent.tenant_id)
        .await
        .map_err(|e| e.to_string())?;
    let effective_expires_at = access
        .effective_expires_at_for_operations(requested_operations(scope.asked))
        .ok_or_else(|| "Device holder did not allow these shared capabilities".to_string())?;
    let secs = (effective_expires_at.timestamp_millis() - now_ms_truncated().timestamp_millis())
        .max(0) as u64
        / 1000;
    if secs == 0 {
        return Err("Share expires too soon to start a session".into());
    }
    let max_secs = tenant
        .settings
        .rc_limits
        .max_secs
        .map(u64::from)
        .unwrap_or(secs)
        .min(secs);
    let cap = if state.settings.rc.org_session_cap && state.plans_sold {
        crate::controller::org_session_cap_of(&tenant)
    } else {
        None
    };
    Ok(SessionAuthz {
        mode: scope.consent_mode,
        override_reason: None,
        input_mode: access.agent.access_policy.input_mode,
        tenant_name: Some(tenant.name.clone()),
        may_record: false,
        rc_overlay: false,
        session_policy: meshharbor_mod_fleet::hub::OrgPolicy::Read(crate::session_policy::wire(
            &tenant.settings.rc_session,
        )),
        max_duration: Some(std::time::Duration::from_secs(max_secs)),
        idle_secs: meshharbor_remote_control::models::stricter_idle_limit(
            tenant.settings.rc_limits.idle_secs,
            access.agent.access_policy.idle_limit_secs(),
        ),
        lock_on_end: access.agent.access_policy.lock_on_end_ask(),
        org_session_cap: cap,
        silent_monitor: false,
    })
}
/// Re-read all mutable sharing gates, not only the ledger row. Whole check is bounded.
pub(crate) async fn live_scope_valid(
    state: &RemoteState,
    scope: &ShareScope,
    effective: Permissions,
) -> bool {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let op = requested_operation(scope.asked).map_err(ApiError::Forbidden)?;
        let a = authorize_grant(&state.core, scope.recipient, scope.grant_id, op).await?;
        // The shared lease also renews on the agent socket. Its authority is
        // still the original recipient's pairing, never the agent's own.
        if a.grant.device_id != scope.device
            || !grants::with_browser(
                scope.browser.clone(),
                grants::access(
                    &state.core,
                    a.agent.tenant_id,
                    scope.recipient,
                    None,
                    scope.device,
                ),
            )
            .await
            .permits_session(scope.asked)
        {
            return Err(ApiError::Forbidden(crate::grant_sessions::DENIED.into()));
        }
        let now = now_ms_truncated();
        if a.effective_expires_at_for_operations(requested_operations(scope.asked))
            .is_none_or(|until| until <= now)
        {
            return Err(ApiError::Forbidden(
                "Device invitation no longer permits these shared capabilities".into(),
            ));
        }
        if meshharbor_mod_fleet::device_invite::features_for_shared_grant(
            &state.fleet,
            scope.device,
            a.grant.owner_user_id,
        )
        .await?
        .is_some_and(|f| !f.permits_session(scope.asked))
        {
            return Err(ApiError::Forbidden(
                "Device holder no longer allows these shared capabilities".into(),
            ));
        }
        let policy = &a.agent.access_policy;
        if !a
            .agent
            .capabilities
            .has_rpc(meshharbor_remote_control::models::RpcCap::SharedSessionLease)
            || a.grant.revision != scope.revision
            || !within_grant(&a.grant, scope.asked)
            || consent_mode(state, &a.agent, scope.recipient, a.grant.owner_user_id).await?
                != scope.consent_mode
            || ((!policy.allowed_user_ids.is_empty() || !policy.allowed_role_ids.is_empty())
                && !policy.allowed_user_ids.contains(&scope.recipient))
        {
            return Err(ApiError::Forbidden("Shared device policy changed".into()));
        }
        let tenant = state.tenants.find_by_id(a.agent.tenant_id).await?;
        use meshharbor_db::models::RcFeaturePolicy;
        if effective.contains(Permissions::FILES)
            && (tenant.settings.rc_session.files == RcFeaturePolicy::Off
                || (tenant.settings.rc_session.files == RcFeaturePolicy::Ask
                    && scope.consent_mode == ConsentMode::Auto))
        {
            return Err(ApiError::Forbidden(
                "Organization no longer permits these file transfers".into(),
            ));
        }
        Ok::<(), ApiError>(())
    })
    .await
    .is_ok_and(|r| r.is_ok())
}
/// Exact session ID returned by Hub creation, never a user/device snapshot scan.
/// A storage outage also terminates; expiry and account/device/owner changes are live.
pub(crate) fn watch_session(state: RemoteState, session: ObjectId, scope: ShareScope) {
    if !state
        .fleet
        .rc_hub
        .claim_device_share_watch(session, scope.grant_id)
    {
        return;
    }
    state.shared_scopes.insert(session, scope.clone());
    tokio::spawn(async move {
        struct Remove {
            state: RemoteState,
            session: ObjectId,
        }
        impl Drop for Remove {
            fn drop(&mut self) {
                self.state.shared_scopes.remove(&self.session);
            }
        }
        let _remove = Remove {
            state: state.clone(),
            session,
        };
        loop {
            let Some((agent, user, effective)) = state.fleet.rc_hub.session_grant(session) else {
                return;
            };
            if agent != scope.device
                || user != scope.recipient
                || !(effective - scope.asked).is_empty()
            {
                let _ = state
                    .fleet
                    .rc_hub
                    .terminate(session, EndReason::AdminTerminated);
                return;
            }
            let valid = live_scope_valid(&state, &scope, effective).await;
            if !valid {
                let _ = state
                    .fleet
                    .rc_hub
                    .terminate(session, EndReason::AdminTerminated);
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });
}
#[derive(Serialize)]
pub struct SharedRemoteDevice {
    pub id: String,
    pub name: String,
    pub display_name: Option<String>,
    /// Public key for this exact device; used by the existing end-to-end answer verifier.
    pub peer_auth_key: String,
    pub os: meshharbor_remote_control::models::OsKind,
    pub capabilities: meshharbor_remote_control::models::AgentCaps,
    pub permissions: meshharbor_db::models::DeviceSharePermissions,
    pub share_grant_id: String,
    pub expires_at_ms: i64,
}
fn narrow_remote_device_permissions(
    grant: &DeviceShareGrant,
    invite_ceiling: Option<&InviteShareCeiling>,
    host_features: Option<DeviceAccessFeatures>,
    now: DateTime<Utc>,
) -> Result<(DeviceSharePermissions, DateTime<Utc>), ApiError> {
    if !grant.live_at(now) {
        return Err(ApiError::Forbidden("Device share has expired".into()));
    }
    let op_deadline =
        |op: DeviceShareOperation, feature: DeviceAccessFeature| -> Option<DateTime<Utc>> {
            if !grant.allows(op) {
                return None;
            }
            if host_features.is_some_and(|f| !f.allows(feature)) {
                return None;
            }
            let ceiling_until = match invite_ceiling {
                Some(c) => c.deadline_for(op).filter(|&until| until > now)?,
                None => grant.expires_at,
            };
            let until = grant.expires_at.min(ceiling_until);
            (until > now).then_some(until)
        };

    let ssh_until = op_deadline(DeviceShareOperation::Ssh, DeviceAccessFeature::Ssh);
    let view_until = op_deadline(
        DeviceShareOperation::DesktopView,
        DeviceAccessFeature::DesktopView,
    );
    let control_until = view_until.and_then(|v| {
        op_deadline(
            DeviceShareOperation::DesktopControl,
            DeviceAccessFeature::DesktopControl,
        )
        .map(|c| v.min(c))
    });
    let files_read_until = op_deadline(DeviceShareOperation::FilesRead, DeviceAccessFeature::Files);
    let files_write_until = files_read_until.and_then(|r| {
        op_deadline(DeviceShareOperation::FilesWrite, DeviceAccessFeature::Files).map(|w| r.min(w))
    });

    let narrowed = DeviceSharePermissions {
        ssh: ssh_until.is_some(),
        desktop_view: view_until.is_some(),
        desktop_control: control_until.is_some(),
        files_read: files_read_until.is_some(),
        files_write: files_write_until.is_some(),
    };

    let has_desktop = narrowed.desktop_view;
    let has_files = narrowed.files_read && narrowed.files_write;
    if !has_desktop && !has_files {
        return Err(ApiError::Forbidden(
            "This share has no supported desktop or bidirectional-file capability".into(),
        ));
    }

    // Compute `effective_expires_at` strictly over the permitted remote ops so
    // revoked capabilities or SSH-only invitation rows never distort remote UI
    // expiry or overstate combined session lifetime.
    let mut effective_until: Option<DateTime<Utc>> = None;
    let mut tighten = |until: DateTime<Utc>| {
        effective_until = Some(match effective_until {
            Some(cur) => cur.min(until),
            None => until,
        });
    };
    if let Some(u) = view_until {
        tighten(u);
    }
    if let Some(u) = control_until {
        tighten(u);
    }
    if has_files && let Some(u) = files_write_until {
        tighten(u);
    }

    let effective_expires_at = effective_until.ok_or_else(|| {
        ApiError::Forbidden(
            "This share has no supported desktop or bidirectional-file capability".into(),
        )
    })?;
    Ok((narrowed, effective_expires_at))
}

/// A recipient sees ONLY this explicitly shared device, never the owner's fleet/tenant.
pub async fn device(
    State(state): State<RemoteState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<SharedRemoteDevice>, ApiError> {
    let id =
        ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid share ID".into()))?;
    let g = DeviceShareDao::new(&state.db).find_by_id(id).await?;
    if g.recipient_user_id != auth.user_id {
        return Err(ApiError::NotFound("Share not found".into()));
    }
    let mut a = authorize_metadata_view(&state.core, auth.user_id, g.device_id, Some(id)).await?;
    // Narrow the local response before deriving the displayed expiry. An
    // operation the recipient cannot use must not contribute a deadline.
    let access = grants::access(
        &state.core,
        a.agent.tenant_id,
        auth.user_id,
        None,
        g.device_id,
    )
    .await;
    let p = &mut a.grant.permissions;
    p.ssh &= access.allows(grants::Capability::Ssh);
    p.desktop_view &= access.permits_session(Permissions::VIEW);
    p.desktop_control &= access.permits_session(Permissions::VIEW | Permissions::INPUT);
    p.files_read &= access.permits_session(Permissions::FILES);
    p.files_write &= p.files_read;
    let host_features = meshharbor_mod_fleet::device_invite::features_for_shared_grant(
        &state.fleet,
        a.grant.device_id,
        a.grant.owner_user_id,
    )
    .await?;
    let now = now_ms_truncated();
    let (permissions, effective_expires_at) =
        narrow_remote_device_permissions(&a.grant, a.invite_ceiling.as_ref(), host_features, now)?;
    Ok(Json(SharedRemoteDevice {
        id: a.grant.device_id.to_hex(),
        name: a.agent.name,
        display_name: a.agent.display_name,
        peer_auth_key: a.agent.peer_auth_key,
        os: a.agent.os,
        capabilities: a.agent.capabilities,
        permissions,
        share_grant_id: id.to_hex(),
        expires_at_ms: effective_expires_at.timestamp_millis(),
    }))
}

/// Authenticated agent only. No heartbeat, cached approval, or user frame renews authority.
pub(crate) async fn renew_lease(
    state: &RemoteState,
    ctx: &meshharbor_core::AgentCtx,
    session: ObjectId,
    grant: ObjectId,
    epoch: String,
    challenge_id: u64,
) {
    if epoch.len() != 36 || challenge_id == 0 {
        return;
    }
    let Some(scope) = state.shared_scopes.get(&session).map(|e| e.clone()) else {
        return;
    };
    let hub = &state.fleet.rc_hub;
    let Some(lease) = hub.shared_lease(session) else {
        return;
    };
    let Some((agent, user, effective)) = hub.session_grant(session) else {
        return;
    };
    if agent != ctx.agent_id
        || agent != scope.device
        || user != scope.recipient
        || grant != scope.grant_id
        || lease.grant_id != grant
        || lease.lease_epoch != epoch
        || !(effective - scope.asked).is_empty()
        || !state
            .shared_lease_limiter
            .check_bounded(ctx.agent_id, session, 40)
    {
        return;
    }
    if !live_scope_valid(state, &scope, effective).await {
        let _ = hub.terminate(session, EndReason::AdminTerminated);
        return;
    }
    // The check may have yielded to a revoke/termination: never revive a removed session.
    if hub.shared_lease(session).as_ref() != Some(&lease) {
        return;
    }
    let _ = ctx.tx.try_send(
        meshharbor_remote_control::signaling::ServerMsg::SharedLeaseRenewal {
            session_id: session,
            grant_id: grant,
            lease_epoch: epoch,
            challenge_id,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_remote_control::models::{AgentCaps, RpcCap};

    fn caps(rpc: &[RpcCap]) -> AgentCaps {
        AgentCaps {
            rpc: rpc.iter().map(|c| c.wire().to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn files_gate_strips_files_for_an_agent_without_the_verb_and_refuses_files_alone() {
        let old = caps(&[RpcCap::SharedSessionLease]);
        let view_files = Permissions::VIEW | Permissions::INPUT | Permissions::FILES;
        let g = files_gate_for(&old, Some("alice"), view_files).unwrap();
        assert_eq!(g.permissions, Permissions::VIEW | Permissions::INPUT);
        assert_eq!(g.account, None, "no account rides a session without FILES");
        assert!(files_gate_for(&old, Some("alice"), Permissions::FILES).is_err());
        // View/control alone never consults the verb.
        let v = files_gate_for(&old, None, Permissions::VIEW).unwrap();
        assert_eq!(v.permissions, Permissions::VIEW);
    }

    #[test]
    fn files_gate_carries_only_a_valid_share_account_to_a_capable_agent() {
        let new = caps(&[RpcCap::SharedSessionLease, RpcCap::SharedFilesAsAccount]);
        let g = files_gate_for(&new, Some("alice"), Permissions::FILES).unwrap();
        assert_eq!(g.permissions, Permissions::FILES);
        assert_eq!(g.account.as_deref(), Some("alice"));
        // No account: FILES stays, the device decides by its own privilege.
        let none = files_gate_for(&new, None, Permissions::FILES).unwrap();
        assert_eq!((none.permissions, none.account), (Permissions::FILES, None));
        // A name the share rule refuses never reaches the device.
        for bad in ["", "Root", "a b", "../x", "x".repeat(33).as_str()] {
            let g = files_gate_for(&new, Some(bad), Permissions::FILES).unwrap();
            assert_eq!(g.account, None, "{bad:?}");
        }
    }

    #[test]
    fn files_gate_verb_match_is_equality_not_prefix() {
        let mut c = caps(&[RpcCap::SharedSessionLease]);
        c.rpc.push("shared-files-as-account-v0".into());
        c.rpc.push("shared-files".into());
        let g = files_gate_for(&c, Some("alice"), Permissions::VIEW | Permissions::FILES).unwrap();
        assert_eq!(g.permissions, Permissions::VIEW);
    }

    #[test]
    fn device_share_remote_ceiling_refuses_extra_services_and_read_only_files() {
        for p in [
            Permissions::CLIPBOARD,
            Permissions::AUDIO,
            Permissions::RECORD,
            Permissions::PRIVACY,
            Permissions::INPUT,
        ] {
            assert!(requested_operation(p).is_err())
        }
        let now = now_ms_truncated();
        let mut g = DeviceShareGrant {
            id: None,
            device_id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            owner_user_id: ObjectId::new(),
            recipient_user_id: ObjectId::new(),
            permissions: Default::default(),
            tcp_ports: vec![],
            created_at: now,
            expires_at: now,
            revoked_at: None,
            revision: 0,
            ssh_account: None,
        };
        g.permissions.files_read = true;
        assert!(!within_grant(&g, Permissions::FILES));
        g.permissions.files_write = true;
        assert!(within_grant(&g, Permissions::FILES));
        assert!(!within_grant(&g, Permissions::VIEW));
        assert_eq!(
            requested_operation(Permissions::VIEW).unwrap(),
            DeviceShareOperation::DesktopView
        );
        assert_eq!(
            requested_operation(Permissions::VIEW | Permissions::INPUT).unwrap(),
            DeviceShareOperation::DesktopControl
        );
        assert_eq!(
            requested_operation(Permissions::FILES).unwrap(),
            DeviceShareOperation::FilesWrite
        );
        assert_eq!(
            requested_operations(Permissions::VIEW | Permissions::INPUT | Permissions::FILES),
            vec![
                DeviceShareOperation::DesktopView,
                DeviceShareOperation::DesktopControl,
                DeviceShareOperation::FilesWrite,
            ]
        );
    }

    #[test]
    fn narrow_remote_device_permissions_preserves_files_when_desktop_revoked_and_strips_revoked_ops()
     {
        let now = meshharbor_id::from_millis(1_000_000);
        let grant_until = meshharbor_id::from_millis(9_000_000);
        let files_until = meshharbor_id::from_millis(3_000_000);
        let ssh_until = meshharbor_id::from_millis(8_000_000);
        let view_until = meshharbor_id::from_millis(4_000_000);
        let ctrl_until = meshharbor_id::from_millis(2_500_000);

        let full_grant = DeviceShareGrant {
            id: Some(ObjectId::new()),
            device_id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            owner_user_id: ObjectId::new(),
            recipient_user_id: ObjectId::new(),
            permissions: DeviceSharePermissions {
                ssh: true,
                desktop_view: true,
                desktop_control: true,
                files_read: true,
                files_write: true,
            },
            tcp_ports: vec![],
            created_at: now,
            expires_at: grant_until,
            revoked_at: None,
            revision: 0,
            ssh_account: Some("alice".into()),
        };

        // 1. Invite narrowed to files-only (plus longer SSH): MUST NOT lock out files
        // and MUST NOT advertise revoked desktop permissions or leak SSH deadline.
        let files_only_features = DeviceAccessFeatures {
            files: true,
            ssh: true,
            ..DeviceAccessFeatures::none()
        };
        let files_only_ceiling = InviteShareCeiling::from_operation_deadlines(
            ssh_until,
            files_only_features,
            Some(ssh_until),
            None,
            None,
            Some(files_until),
            None,
        );
        let (narrowed, eff_until) = narrow_remote_device_permissions(
            &full_grant,
            Some(&files_only_ceiling),
            Some(files_only_features),
            now,
        )
        .expect("files-only narrowing must remain accessible for remote files");
        assert!(!narrowed.desktop_view);
        assert!(!narrowed.desktop_control);
        assert!(narrowed.files_read);
        assert!(narrowed.files_write);
        assert!(narrowed.ssh);
        assert_eq!(eff_until, files_until);

        // 2. Invite narrowed to desktop_view + desktop_control (no files):
        // strips files, keeps view+control, clamps expiry to control's tighter deadline.
        let desktop_features = DeviceAccessFeatures {
            desktop_view: true,
            desktop_control: true,
            ..DeviceAccessFeatures::none()
        };
        let desktop_ceiling = InviteShareCeiling::from_operation_deadlines(
            view_until,
            desktop_features,
            None,
            Some(view_until),
            Some(ctrl_until),
            None,
            None,
        );
        let (narrowed_desktop, eff_desktop) = narrow_remote_device_permissions(
            &full_grant,
            Some(&desktop_ceiling),
            Some(desktop_features),
            now,
        )
        .unwrap();
        assert!(narrowed_desktop.desktop_view);
        assert!(narrowed_desktop.desktop_control);
        assert!(!narrowed_desktop.files_read);
        assert!(!narrowed_desktop.files_write);
        assert!(!narrowed_desktop.ssh);
        assert_eq!(eff_desktop, ctrl_until);

        // 3. Invite narrowed to ssh-only: remote endpoint refuses cleanly with 403.
        let ssh_only_features = DeviceAccessFeatures {
            ssh: true,
            ..DeviceAccessFeatures::none()
        };
        let ssh_only_ceiling = InviteShareCeiling::from_operation_deadlines(
            ssh_until,
            ssh_only_features,
            Some(ssh_until),
            None,
            None,
            None,
            None,
        );
        assert!(
            narrow_remote_device_permissions(
                &full_grant,
                Some(&ssh_only_ceiling),
                Some(ssh_only_features),
                now,
            )
            .is_err()
        );
    }
}
