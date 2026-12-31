// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit recipient-only embedded SSH bridge for cross-account device shares.
//!
//! Not a tenant/overlay principal: original tunnel tenant guards remain
//! untouched and this route never calls overlay join, enrolls a tunnel-client,
//! registers DNS, or forwards an arbitrary host/port.
//!
//! v7.20.0: Unified under standard `mh ssh <device>` — the recipient's enrolled
//! daemon authenticates over its agent WebSocket (`ClientMsg::SshRequest`), the
//! server evaluates both the share PDP and the recipient's source-device
//! `management_grants` ceiling, and mints a single-use, 60-second, key-bound
//! bridge ticket redeemed here over WebSocket.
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
    extractors::auth::AuthUser,
    grants,
};
use meshharbor_db::models::DeviceShareOperation;
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::{
    models::{
        Agent, AgentStatus, ConsentMode, OsKind, RpcCap, SshAccountMode, SshMode, SshPolicy,
        ssh_limits,
    },
    signaling::{
        ClientMsg, CloseReason, ServerMsg, SharedSessionLease, SharedSshBridgeInfo, SharedSshSetup,
        SshBridgeKind,
    },
};
use meshharbor_services::{
    auth::{SharedSshBridgeMint, SuperadminSshBridgeMint, sha256_hex},
    dao::device_share::DeviceShareDao,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, mpsc};

#[derive(Clone)]
pub(crate) struct AgentOriginAuthority {
    pub origin_agent_id: ObjectId,
    pub origin_tenant_id: ObjectId,
    pub grants_revision: Option<i64>,
}

#[derive(Clone)]
pub(crate) enum BridgeAuth {
    ShareGrant {
        grant: ObjectId,
        revision: u32,
        policy: SshPolicy,
    },
    SuperadminDevice {
        grants_revision: i64,
        allow_file_transfer: bool,
        requested_account: Option<String>,
    },
}

#[derive(Clone)]
pub(crate) struct SharedSshSession {
    pub id: ObjectId,
    pub tenant_id: ObjectId,
    pub ssh_grant_id: String,
    pub device: ObjectId,
    pub recipient: ObjectId,
    pub auth: BridgeAuth,
    pub session_end_ms: i64,
    pub origin: AgentOriginAuthority,
    pub(crate) connection: Option<meshharbor_mod_fleet::hub::ControlConnection>,
    pub lease: SharedSessionLease,
    pub outbound: mpsc::Sender<ServerMsg>,
    pub last_challenge: Arc<AtomicU64>,
    pub prepared: Arc<Mutex<Option<tokio::sync::oneshot::Sender<bool>>>>,
}

/// Result of authorizing a daemon-originated `mh ssh <target>` against an
/// active cross-account received share.
pub(crate) struct PreparedAgentSharedSsh {
    pub share_id: ObjectId,
    pub host_pubkey: String,
    pub expires_at_ms: u64,
    pub bridge: SharedSshBridgeInfo,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

#[derive(Deserialize)]
pub struct ConnectQuery {
    pub public_key: String,
    #[serde(default)]
    pub session_secs: u64,
}

#[derive(Deserialize)]
pub struct SuperadminConnectQuery {
    /// Target tenant ID (24-hex ObjectId) — keeps multi-pod LB routing pinned
    /// directly to the target device's pod.
    pub tid: String,
    pub public_key: String,
    #[serde(default)]
    pub session_secs: u64,
}

fn deny(message: &str) -> ApiError {
    ApiError::Forbidden(message.into())
}

/// The account a shared session becomes: the share's own, re-validated on every read.
pub(crate) fn shared_account(grant: &meshharbor_db::models::DeviceShareGrant) -> Option<String> {
    grant
        .ssh_account
        .clone()
        .filter(|a| meshharbor_db::models::device_share::valid_share_account(a))
}

/// Common target-side SSH share policy check shared by metadata lookup,
/// daemon-originated `mh ssh` ticket minting, and live WebSocket dispatch/renewal.
async fn target_policy(
    state: &NetworkState,
    user: ObjectId,
    grant: ObjectId,
) -> Result<SharedDeviceAccess, ApiError> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let access = authorize_grant(&state.core, user, grant, DeviceShareOperation::Ssh).await?;
        let a = &access.agent;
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

        let tenant = state.tenants.find_by_id(a.tenant_id).await?;
        if !tenant.settings.remote_ssh_enabled {
            return Err(deny("The organization has disabled embedded SSH"));
        }
        if shared_account(&access.grant).is_none() {
            return Err(deny(
                "This SSH share names no device account; ask the owner to share it again",
            ));
        }
        if !matches!(a.os, OsKind::Linux | OsKind::Macos) {
            return Err(deny(
                "SSH sharing is available for Linux and macOS devices",
            ));
        }
        let (gates, _) = a.ssh_policy.clone().split();
        if crate::routes::agent_ssh::routes_ssh_via_service(state, a, SshAccountMode::Named, false)
        {
            return Err(deny(
                "This device policy requires its SYSTEM-service SSH bridge, which sharing does not yet support",
            ));
        }
        if gates.mode != SshMode::On {
            return Err(deny("The device's SSH policy does not permit this recipient"));
        }
        let p = &a.access_policy;
        if (!p.allowed_user_ids.is_empty() || !p.allowed_role_ids.is_empty())
            && !p.allowed_user_ids.contains(&user)
        {
            return Err(deny(
                "The device access allowlist does not permit this recipient",
            ));
        }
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

/// Full source + target PDP for a daemon-authenticated recipient device.
async fn pdp_agent_origin(
    state: &NetworkState,
    recipient: ObjectId,
    grant: ObjectId,
    origin_tenant_id: ObjectId,
    origin_agent_id: ObjectId,
    expected_grants_revision: Option<Option<i64>>,
    expected_grant_revision: Option<u32>,
) -> Result<(SharedDeviceAccess, Option<i64>), ApiError> {
    let origin_agent = state
        .fleet
        .agents
        .find_live_in_tenant(origin_tenant_id, origin_agent_id)
        .await
        .map_err(|_| deny("Originating device is not active"))?;
    if origin_agent.owner_user_id != recipient
        || origin_agent.external_contained
        || origin_agent.is_guest
        || origin_agent.ephemeral
        || !origin_agent.ssh_policy.can_originate
        || !matches!(
            meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, origin_agent_id)
                .await,
            Ok(None)
        )
    {
        return Err(deny(
            "This device is not permitted to originate shared SSH sessions",
        ));
    }
    let access = target_policy(state, recipient, grant).await?;
    if let Some(exp) = expected_grant_revision
        && access.grant.revision != exp
    {
        return Err(deny("Share authorization has changed"));
    }
    let rev = grants::authorize_shared_ssh_origin(
        &state.core,
        recipient,
        &access,
        origin_tenant_id,
        origin_agent_id,
    )
    .await?;
    if let Some(exp) = expected_grants_revision
        && rev != exp
    {
        return Err(deny("Management policy revision has changed"));
    }
    Ok((access, rev))
}

/// Resolve a `mh ssh <target>` string against active cross-account SSH shares
/// received by `origin.owner_user_id`, authorize both source and target via the
/// server PDP, and mint a single-use, 60-second, key-bound WebSocket bridge ticket.
///
/// Returns `Ok(None)` only when NO active received share matches `target`
/// (allowing the caller to surface the standard "no device named ..." error).
/// Returns `Err(reason)` whenever a share matched (or was ambiguous) and was refused.
pub(crate) async fn prepare_agent_shared_ssh(
    state: &NetworkState,
    origin: &Agent,
    target: &str,
    public_key: &str,
    session_secs: u64,
    supports_shared_bridge: bool,
) -> Result<Option<PreparedAgentSharedSsh>, String> {
    let Some(origin_agent_id) = origin.id else {
        return Ok(None);
    };
    let recipient = origin.owner_user_id;
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    // Contained / guest / temporary / invited / non-originating / unpinned
    // managed-domain origins must NEVER discover or enumerate the account's
    // received cross-account shares.
    let now = now_ms_truncated();
    if origin.external_contained
        || origin.is_guest
        || origin.ephemeral
        || !origin.ssh_policy.can_originate
        || !matches!(
            meshharbor_core::containment::is_agent_contained(&state.core, origin_agent_id, now)
                .await,
            Ok(false)
        )
        || !matches!(
            meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, origin_agent_id)
                .await,
            Ok(None)
        )
        || !matches!(
            grants::origin_can_access_received_shares(
                &state.core,
                recipient,
                origin.tenant_id,
                origin_agent_id,
            )
            .await,
            Ok(true)
        )
    {
        return Ok(None);
    }

    let dao = DeviceShareDao::new(&state.core.db);
    let target_oid = ObjectId::parse_str(trimmed).ok();
    let grants = if let Some(oid) = target_oid
        && let Ok(grant) = dao.find_by_id(oid).await
        && grant.recipient_user_id == recipient
        && grant.live_at(now)
        && grant.tenant_id != origin.tenant_id
        && grant.owner_user_id != recipient
    {
        vec![grant]
    } else {
        match dao.list_active_for_recipient(recipient, now).await {
            Ok(list) => list,
            Err(_) => return Ok(None),
        }
    };
    if grants.is_empty() {
        return Ok(None);
    }

    // Load live target agents + owner usernames for matched active shares.
    let target_lower = trimmed.to_ascii_lowercase();
    let qualified = trimmed
        .split_once('/')
        .map(|(owner, dev)| (owner.trim().to_ascii_lowercase(), dev.trim().to_ascii_lowercase()));

    struct Candidate {
        grant: meshharbor_db::models::DeviceShareGrant,
        agent: Agent,
        owner_label: String,
    }

    let mut exact_id_matches: Vec<Candidate> = Vec::new();
    let mut qualified_matches: Vec<Candidate> = Vec::new();
    let mut name_matches: Vec<Candidate> = Vec::new();
    let mut display_matches: Vec<Candidate> = Vec::new();

    for grant in grants {
        if !grant.live_at(now)
            || grant.tenant_id == origin.tenant_id
            || grant.owner_user_id == recipient
        {
            continue;
        }
        let Ok(agent) = state
            .fleet
            .agents
            .find_live_in_tenant(grant.tenant_id, grant.device_id)
            .await
        else {
            continue;
        };
        if agent.owner_user_id != grant.owner_user_id
            || agent.status == meshharbor_remote_control::models::AgentStatus::Quarantined
        {
            continue;
        }
        let owner_label = state
            .users
            .find_by_id(grant.owner_user_id)
            .await
            .map(|u| {
                if !u.username.trim().is_empty() {
                    u.username
                } else {
                    u.email
                }
            })
            .unwrap_or_else(|_| grant.owner_user_id.to_hex());

        let is_exact_id = target_oid.is_some_and(|oid| {
            grant.id == Some(oid) || grant.device_id == oid
        });
        if is_exact_id {
            exact_id_matches.push(Candidate {
                grant,
                agent,
                owner_label,
            });
            continue;
        }
        if let Some((ref owner_q, ref dev_q)) = qualified {
            let owner_ok = owner_label.eq_ignore_ascii_case(owner_q)
                || grant.owner_user_id.to_hex().eq_ignore_ascii_case(owner_q);
            let dev_ok = agent.name.eq_ignore_ascii_case(dev_q)
                || agent
                    .display_name
                    .as_deref()
                    .is_some_and(|d| d.trim().eq_ignore_ascii_case(dev_q));
            if owner_ok && dev_ok {
                qualified_matches.push(Candidate {
                    grant,
                    agent,
                    owner_label,
                });
                continue;
            }
        }
        if agent.name.to_ascii_lowercase() == target_lower {
            name_matches.push(Candidate {
                grant,
                agent,
                owner_label,
            });
        } else if agent
            .display_name
            .as_deref()
            .is_some_and(|d| d.trim().to_ascii_lowercase() == target_lower)
        {
            display_matches.push(Candidate {
                grant,
                agent,
                owner_label,
            });
        }
    }

    let bucket = if !exact_id_matches.is_empty() {
        exact_id_matches
    } else if !qualified_matches.is_empty() {
        qualified_matches
    } else if !name_matches.is_empty() {
        name_matches
    } else if !display_matches.is_empty() {
        display_matches
    } else {
        return Ok(None);
    };

    // Deduplicate multiple active grants for the same `(owner_user_id, device_id)`,
    // preferring an SSH-capable grant and then the longest-lived/newest grant.
    let mut deduped_by_device: std::collections::HashMap<(ObjectId, ObjectId), Candidate> =
        std::collections::HashMap::new();
    for cand in bucket {
        let key = (cand.grant.owner_user_id, cand.grant.device_id);
        let replace = match deduped_by_device.get(&key) {
            None => true,
            Some(existing) => {
                (
                    cand.grant.permissions.ssh,
                    cand.grant.expires_at,
                    cand.grant.created_at,
                    cand.grant.id,
                ) > (
                    existing.grant.permissions.ssh,
                    existing.grant.expires_at,
                    existing.grant.created_at,
                    existing.grant.id,
                )
            }
        };
        if replace {
            deduped_by_device.insert(key, cand);
        }
    }
    let mut chosen_list: Vec<Candidate> = deduped_by_device.into_values().collect();
    chosen_list.sort_by(|a, b| {
        a.agent
            .name
            .to_ascii_lowercase()
            .cmp(&b.agent.name.to_ascii_lowercase())
            .then_with(|| a.grant.id.cmp(&b.grant.id))
    });
    if chosen_list.len() > 1 {
        let ssh_only: Vec<_> = chosen_list
            .iter()
            .filter(|c| c.grant.permissions.ssh)
            .collect();
        if ssh_only.len() == 1 {
            chosen_list.retain(|c| c.grant.permissions.ssh);
        } else {
            let hints: Vec<String> = chosen_list
                .iter()
                .map(|c| {
                    let sid = c.grant.id.map(|id| id.to_hex()).unwrap_or_default();
                    if c.owner_label.contains('@') {
                        format!("{} (share {sid})", c.agent.name)
                    } else {
                        format!("{}/{} (share {sid})", c.owner_label, c.agent.name)
                    }
                })
                .collect();
            return Err(format!(
                "multiple shared devices match {target:?}: {} — qualify with share ID or `<owner>/<device>`",
                hints.join(", ")
            ));
        }
    }

    let candidate = chosen_list.into_iter().next().unwrap();
    if !supports_shared_bridge {
        return Err(
            "connecting to shared devices with `mh ssh` requires updating MeshHarbor on this device to v7.20+"
                .into(),
        );
    }
    let Some(share_id) = candidate.grant.id else {
        return Err("shared device grant is missing an id".into());
    };
    if !candidate.grant.permissions.ssh {
        return Err(format!(
            "{}: this device share does not include SSH permission",
            candidate.agent.name
        ));
    }
    if public_key.len() > 1024 || !crate::routes::agent_ssh::is_supported_public_key(public_key) {
        return Err("a valid Ed25519 ephemeral public key is required".into());
    }

    let (access, grants_revision) = pdp_agent_origin(
        state,
        recipient,
        share_id,
        origin.tenant_id,
        origin_agent_id,
        None,
        None,
    )
    .await
    .map_err(|e| e.to_string())?;

    let Some(account) = shared_account(&access.grant) else {
        return Err("this SSH share names no device account".into());
    };

    let max_secs = ssh_limits::clamp_session_secs(session_secs);
    let now_ms = now_ms_truncated().timestamp_millis();
    let effective_ms = access.effective_expires_at.timestamp_millis();
    let Some((session_end_ms, clamped_secs)) =
        compute_anchored_session_end(now_ms, effective_ms, max_secs)
    else {
        return Err("shared SSH grant has expired".into());
    };

    let (token, _) = state
        .core
        .auth
        .issue_shared_ssh_bridge_token(SharedSshBridgeMint {
            recipient_user_id: recipient,
            share_grant_id: share_id,
            device_id: access.grant.device_id,
            origin_agent_id,
            origin_tenant_id: origin.tenant_id,
            public_key: public_key.to_string(),
            session_secs: clamped_secs,
            grants_revision,
            grant_revision: access.grant.revision,
        })
        .map_err(|e| format!("failed to mint shared SSH bridge token: {e}"))?;

    Ok(Some(PreparedAgentSharedSsh {
        share_id,
        host_pubkey: access.agent.ssh_host_pubkey.clone(),
        expires_at_ms: session_end_ms.max(0) as u64,
        bridge: SharedSshBridgeInfo {
            kind: SshBridgeKind::Share,
            share_id: share_id.to_hex(),
            device_id: access.grant.device_id.to_hex(),
            target_tenant_id: None,
            account,
            token,
        },
    }))
}

struct SuperadminBridgeAccess {
    agent: Agent,
    grants_revision: i64,
    allow_file_transfer: bool,
    account_mode: SshAccountMode,
    account: Option<String>,
}

/// Live PDP for the isolated cross-tenant Superadmin SSH/SFTP bridge.
/// Enforces canonical `superadmin_management_device_checked`, origin
/// `can_originate`, `Capability::Ssh` (and `Capability::Files` for SFTP),
/// active target tenant, non-quarantined live target, and pod affinity.
#[allow(clippy::too_many_arguments)]
async fn pdp_superadmin_bridge(
    state: &NetworkState,
    operator: ObjectId,
    origin_tenant_id: ObjectId,
    origin_agent_id: ObjectId,
    target_tenant_id: ObjectId,
    device_id: ObjectId,
    expected_grants_revision: Option<i64>,
    requested_account: Option<&str>,
    require_local_hub_online: bool,
) -> Result<SuperadminBridgeAccess, ApiError> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let now = now_ms_truncated();
        let origin_agent = state
            .fleet
            .agents
            .find_live_in_tenant(origin_tenant_id, origin_agent_id)
            .await
            .map_err(|_| deny("Originating device is not active"))?;
        if origin_agent.owner_user_id != operator
            || origin_agent.external_contained
            || origin_agent.is_guest
            || origin_agent.ephemeral
            || !origin_agent.ssh_policy.can_originate
            || !matches!(
                meshharbor_core::containment::is_agent_contained(
                    &state.core,
                    origin_agent_id,
                    now,
                )
                .await,
                Ok(false)
            )
            || !matches!(
                meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, origin_agent_id)
                    .await,
                Ok(None)
            )
        {
            return Err(deny(
                "This device is not permitted to originate superadmin SSH bridge sessions",
            ));
        }

        let Some(proof) = grants::platform::superadmin_management_device_checked(
            &state.core,
            operator,
            origin_tenant_id,
            origin_agent_id,
        )
        .await?
        else {
            return Err(deny(
                "Superadmin management device verification failed",
            ));
        };
        if let Some(exp) = expected_grants_revision
            && proof.policy_revision != exp
        {
            return Err(deny("Management policy revision has changed"));
        }

        let target_tenant = state
            .tenants
            .find_by_id(target_tenant_id)
            .await
            .map_err(|_| deny("Target organization is not active"))?;
        if target_tenant.deleted_at.is_some() || target_tenant.is_archived {
            return Err(deny("Target organization is not active"));
        }

        let agent = state
            .fleet
            .agents
            .find_live_in_tenant(target_tenant_id, device_id)
            .await
            .map_err(|_| deny("Target device is not active"))?;
        if agent.status == AgentStatus::Quarantined {
            return Err(deny("Target device is quarantined"));
        }

        let decision = grants::access(
            &state.core,
            target_tenant_id,
            operator,
            Some(origin_agent_id),
            device_id,
        )
        .await;
        if !decision.allows(grants::Capability::Ssh) {
            return Err(deny("Superadmin SSH capability denied for this target"));
        }
        let allow_file_transfer = decision.allows(grants::Capability::Files);

        if require_local_hub_online
            && (!state.fleet.rc_hub.is_agent_online(device_id)
                || state.fleet.rc_hub.agent_org(device_id) != Some(target_tenant_id))
        {
            return Err(deny(
                "Target device is not currently connected on this server",
            ));
        }
        for cap in [
            RpcCap::Ssh,
            RpcCap::SharedSessionLease,
            RpcCap::SharedSshStream,
        ] {
            if !agent.capabilities.has_rpc(cap) {
                return Err(deny(
                    "Target agent version does not support isolated superadmin SSH/SFTP bridge — upgrade target agent to 9.6.0+",
                ));
            }
        }
        if agent.ssh_host_pubkey.is_empty() {
            return Err(deny("Target device has not published an SSH host key"));
        }

        let (account_mode, account) = match requested_account
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(acc) => {
                if !meshharbor_db::models::device_share::valid_share_account(acc) {
                    return Err(deny("Requested SSH account name is invalid"));
                }
                (SshAccountMode::Named, Some(acc.to_string()))
            }
            None => (SshAccountMode::Daemon, None),
        };

        Ok(SuperadminBridgeAccess {
            agent,
            grants_revision: proof.policy_revision,
            allow_file_transfer,
            account_mode,
            account,
        })
    })
    .await
    .map_err(|_| deny("Superadmin SSH bridge policy lookup timed out"))?
}

/// Prepare an isolated cross-tenant WebRTC DC Superadmin SSH/SFTP bridge ticket
/// for a verified superadmin management device (`mh ssh` / `mh cp`).
pub(crate) async fn prepare_superadmin_bridge_ssh(
    state: &NetworkState,
    origin: &Agent,
    target: &Agent,
    public_key: &str,
    session_secs: u64,
    supports_shared_bridge: bool,
    requested_account: Option<&str>,
) -> Result<PreparedAgentSharedSsh, String> {
    if !supports_shared_bridge {
        return Err(
            "cross-org superadmin SSH/SFTP bridge requires updating MeshHarbor on this device"
                .into(),
        );
    }
    let Some(origin_agent_id) = origin.id else {
        return Err("origin device missing id".into());
    };
    let Some(target_agent_id) = target.id else {
        return Err("target device missing id".into());
    };
    if public_key.len() > 1024 || !crate::routes::agent_ssh::is_supported_public_key(public_key) {
        return Err("a valid Ed25519 ephemeral public key is required".into());
    }

    // Ticket issuance may run on the origin tenant's pod while the target is
    // connected to the target tenant's pod; the client connects to
    // `/api/superadmin/devices/{device_id}/ssh/ws?tid={target_tenant_id}`
    // where `connect_superadmin` enforces `require_local_hub_online = true`.
    let access = pdp_superadmin_bridge(
        state,
        origin.owner_user_id,
        origin.tenant_id,
        origin_agent_id,
        target.tenant_id,
        target_agent_id,
        None,
        requested_account,
        false,
    )
    .await
    .map_err(|e| e.to_string())?;

    let clamped_secs = ssh_limits::clamp_session_secs(session_secs);
    let now_ms = now_ms_truncated().timestamp_millis();
    let session_end_ms = now_ms.saturating_add((clamped_secs as i64).saturating_mul(1_000));

    let (token, _) = state
        .core
        .auth
        .issue_superadmin_ssh_bridge_token(SuperadminSshBridgeMint {
            operator_user_id: origin.owner_user_id,
            device_id: target_agent_id,
            target_tenant_id: target.tenant_id,
            origin_agent_id,
            origin_tenant_id: origin.tenant_id,
            public_key: public_key.to_string(),
            session_secs: clamped_secs,
            grants_revision: access.grants_revision,
            requested_account: access.account.clone(),
        })
        .map_err(|e| format!("failed to mint superadmin SSH bridge token: {e}"))?;

    Ok(PreparedAgentSharedSsh {
        share_id: target_agent_id,
        host_pubkey: access.agent.ssh_host_pubkey.clone(),
        expires_at_ms: session_end_ms.max(0) as u64,
        bridge: SharedSshBridgeInfo {
            kind: SshBridgeKind::Superadmin,
            share_id: String::new(),
            device_id: target_agent_id.to_hex(),
            target_tenant_id: Some(target.tenant_id.to_hex()),
            account: access.account.unwrap_or_default(),
            token,
        },
    })
}

/// Web UI metadata lookup for a received SSH share (`GET /api/device-shares/{id}/ssh`).
pub async fn metadata(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<SharedSshDevice>, ApiError> {
    let id =
        ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid share ID".into()))?;
    let a = target_policy(&state, auth.user_id, id).await?;
    if !grants::share_ceiling(&state.core, auth.user_id, &a)
        .await
        .allows(grants::Capability::Ssh)
    {
        return Err(grants::denied());
    }
    Ok(Json(SharedSshDevice {
        id: a.grant.device_id.to_hex(),
        name: a.agent.name,
        host_pubkey: a.agent.ssh_host_pubkey,
        account: shared_account(&a.grant),
    }))
}

/// Isolated single-device shared SSH WebSocket bridge (`GET /api/device-shares/{id}/ssh/ws`).
///
/// Accepts ONLY a single-use, 60-second, key-bound `TokenType::SharedSsh` bridge
/// ticket minted by [`prepare_agent_shared_ssh`]. Ambient browser cookies and
/// general account access tokens are unconditionally rejected.
pub async fn connect(
    State(state): State<NetworkState>,
    Path(id): Path<String>,
    Query(q): Query<ConnectQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let Some(bearer) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return Err(ApiError::Unauthorized(
            "Shared SSH WebSocket requires an explicit bridge bearer".into(),
        ));
    };
    let id =
        ObjectId::parse_str(id).map_err(|_| ApiError::BadRequest("Invalid share ID".into()))?;
    if q.public_key.len() > 1024
        || !crate::routes::agent_ssh::is_supported_public_key(&q.public_key)
    {
        return Err(ApiError::BadRequest(
            "A valid Ed25519 ephemeral public key is required".into(),
        ));
    }

    let claims = state
        .core
        .auth
        .verify_shared_ssh_bridge_token(bearer)
        .map_err(|_| ApiError::Unauthorized("Invalid or expired shared SSH bridge token".into()))?;
    let recipient = ObjectId::parse_str(&claims.sub)
        .map_err(|_| ApiError::Unauthorized("Invalid recipient in bridge token".into()))?;

    if claims.share_grant_id != id || sha256_hex(&q.public_key) != claims.public_key_sha256 {
        return Err(deny("Shared SSH bridge token binding mismatch"));
    }

    let (access, _) = pdp_agent_origin(
        &state,
        recipient,
        id,
        claims.origin_tenant_id,
        claims.origin_agent_id,
        Some(claims.grants_revision),
        Some(claims.grant_revision),
    )
    .await?;

    if access.grant.device_id != claims.device_id {
        return Err(deny("Shared SSH device binding mismatch"));
    }

    let slot = state
        .shared_ssh_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| deny("Shared SSH session capacity reached"))?;

    if !state.ssh_rate_limiter.check_bounded(
        recipient,
        access.grant.device_id,
        ssh_limits::RATE_LIMIT_PER_MINUTE,
    ) {
        return Err(deny("Shared SSH request rate exceeded"));
    }

    // Fail-closed single-use replay protection.
    match state
        .core
        .used_tokens
        .try_claim(&claims.jti, "shared_ssh_bridge")
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return Err(ApiError::Unauthorized(
                "Shared SSH bridge token has already been used".into(),
            ));
        }
        Err(_) => {
            return Err(ApiError::ServiceUnavailable(
                "Token replay ledger unavailable".into(),
            ));
        }
    }

    let origin = AgentOriginAuthority {
        origin_agent_id: claims.origin_agent_id,
        origin_tenant_id: claims.origin_tenant_id,
        grants_revision: claims.grants_revision,
    };
    let max_session_secs = claims.session_secs;
    let grant_revision = claims.grant_revision;
    let sid = ObjectId::new();
    Ok(ws.max_message_size(64 * 1024).on_upgrade(move |socket| {
        run(
            state,
            socket,
            recipient,
            origin,
            id,
            grant_revision,
            max_session_secs,
            q,
            slot,
            sid,
        )
    }))
}

/// Isolated cross-tenant Superadmin SSH/SFTP WebSocket bridge
/// (`GET /api/superadmin/devices/{device_id}/ssh/ws?tid=...`).
///
/// Accepts ONLY a single-use, 60-second, key-bound `TokenType::SuperadminSsh`
/// bridge ticket (`sasb_` jti) minted by [`prepare_superadmin_bridge_ssh`].
pub async fn connect_superadmin(
    State(state): State<NetworkState>,
    Path(device_id): Path<String>,
    Query(q): Query<SuperadminConnectQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let Some(bearer) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return Err(ApiError::Unauthorized(
            "Superadmin SSH bridge requires an explicit bridge bearer".into(),
        ));
    };
    let device_id = ObjectId::parse_str(&device_id)
        .map_err(|_| ApiError::BadRequest("Invalid device ID".into()))?;
    let target_tenant_id = ObjectId::parse_str(&q.tid)
        .map_err(|_| ApiError::BadRequest("Invalid target tenant ID".into()))?;
    if q.public_key.len() > 1024
        || !crate::routes::agent_ssh::is_supported_public_key(&q.public_key)
    {
        return Err(ApiError::BadRequest(
            "A valid Ed25519 ephemeral public key is required".into(),
        ));
    }

    let claims = state
        .core
        .auth
        .verify_superadmin_ssh_bridge_token(bearer)
        .map_err(|_| {
            ApiError::Unauthorized("Invalid or expired superadmin SSH bridge token".into())
        })?;
    let operator = ObjectId::parse_str(&claims.sub)
        .map_err(|_| ApiError::Unauthorized("Invalid operator in bridge token".into()))?;

    if claims.device_id != device_id
        || claims.target_tenant_id != target_tenant_id
        || sha256_hex(&q.public_key) != claims.public_key_sha256
    {
        return Err(deny("Superadmin SSH bridge token binding mismatch"));
    }

    let _access = pdp_superadmin_bridge(
        &state,
        operator,
        claims.origin_tenant_id,
        claims.origin_agent_id,
        target_tenant_id,
        device_id,
        Some(claims.grants_revision),
        claims.requested_account.as_deref(),
        true,
    )
    .await?;

    let slot = state
        .shared_ssh_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| deny("Bridge SSH session capacity reached"))?;

    if !state.ssh_rate_limiter.check_bounded(
        operator,
        device_id,
        ssh_limits::RATE_LIMIT_PER_MINUTE,
    ) {
        return Err(deny("Superadmin SSH bridge request rate exceeded"));
    }

    match state
        .core
        .used_tokens
        .try_claim(&claims.jti, "superadmin_ssh_bridge")
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return Err(ApiError::Unauthorized(
                "Superadmin SSH bridge token has already been used".into(),
            ));
        }
        Err(_) => {
            return Err(ApiError::ServiceUnavailable(
                "Token replay ledger unavailable".into(),
            ));
        }
    }

    let origin = AgentOriginAuthority {
        origin_agent_id: claims.origin_agent_id,
        origin_tenant_id: claims.origin_tenant_id,
        grants_revision: Some(claims.grants_revision),
    };
    let max_session_secs = claims.session_secs;
    let grants_revision = claims.grants_revision;
    let requested_account = claims.requested_account;
    let sid = ObjectId::new();
    Ok(ws.max_message_size(64 * 1024).on_upgrade(move |socket| {
        run_superadmin(
            state,
            socket,
            operator,
            origin,
            target_tenant_id,
            device_id,
            grants_revision,
            requested_account,
            max_session_secs,
            q,
            slot,
            sid,
        )
    }))
}

impl SharedSshSession {
    fn connected(&self, state: &NetworkState) -> bool {
        self.connection
            .as_ref()
            .is_none_or(|c| c.current(&state.fleet.rc_hub))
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
        hub.send_to_agent(self.device, msg)
    }

    fn send(&self, state: &NetworkState, msg: ServerMsg) -> bool {
        self.connected(state) && self.enqueue(state, msg).is_ok()
    }
}

async fn valid(state: &NetworkState, s: &SharedSshSession) -> bool {
    let now_ms = now_ms_truncated().timestamp_millis();
    if now_ms >= s.session_end_ms || !s.connected(state) {
        return false;
    }
    match &s.auth {
        BridgeAuth::ShareGrant {
            grant,
            revision,
            policy,
        } => pdp_agent_origin(
            state,
            s.recipient,
            *grant,
            s.origin.origin_tenant_id,
            s.origin.origin_agent_id,
            Some(s.origin.grants_revision),
            Some(*revision),
        )
        .await
        .is_ok_and(|(a, _)| {
            a.grant.revision == *revision
                && a.grant.device_id == s.device
                && a.agent.ssh_policy == *policy
        }),
        BridgeAuth::SuperadminDevice {
            grants_revision,
            allow_file_transfer,
            requested_account,
        } => pdp_superadmin_bridge(
            state,
            s.recipient,
            s.origin.origin_tenant_id,
            s.origin.origin_agent_id,
            s.tenant_id,
            s.device,
            Some(*grants_revision),
            requested_account.as_deref(),
            true,
        )
        .await
        .is_ok_and(|a| {
            a.grants_revision == *grants_revision
                && a.agent.id == Some(s.device)
                && (!*allow_file_transfer || a.allow_file_transfer)
        }),
    }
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
    let _ = s.enqueue(state, msg);
}

/// Force-disconnect a live shared SSH bridge on this pod, fenced to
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

pub(crate) async fn handle_prepared(
    state: &NetworkState,
    ctx: &AgentCtx,
    sid: ObjectId,
    ok: bool,
) {
    let Some(s) = state.shared_ssh_sessions.get(&sid).map(|e| e.clone()) else {
        return;
    };
    if !s.accepts(state, ctx) {
        return;
    }
    if let Some(tx) = s.prepared.lock().await.take() {
        let _ = tx.send(ok);
    }
}

pub(crate) async fn handle_lease_challenge(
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
    if !s.accepts(state, ctx) || s.lease.grant_id != grant || s.lease.lease_epoch != epoch {
        return;
    }
    let now = now_ms_truncated().timestamp_millis().max(0) as u64;
    let prev = s.last_challenge.load(Ordering::Relaxed);
    let (min_gap_ms, max_per_minute) = match s.auth {
        // Superadmin bridges emit 2s lease challenges (30/min) against a 12s
        // dead-man's switch; keep the limiter bounded yet safely above 30/min.
        BridgeAuth::SuperadminDevice { .. } => (1_000, ssh_limits::RATE_LIMIT_PER_MINUTE.max(60)),
        BridgeAuth::ShareGrant { .. } => (5_000, ssh_limits::RATE_LIMIT_PER_MINUTE),
    };
    if now.saturating_sub(prev) < min_gap_ms
        || !state
            .ssh_shared_lease_limiter
            .check_bounded(s.device, s.id, max_per_minute)
    {
        return;
    }
    s.last_challenge.store(now, Ordering::Relaxed);
    if !valid(state, &s).await {
        terminate(state, sid, &s);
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

#[allow(clippy::too_many_arguments)]
async fn run(
    state: NetworkState,
    socket: WebSocket,
    recipient: ObjectId,
    origin: AgentOriginAuthority,
    grant: ObjectId,
    grant_revision: u32,
    max_session_secs: u64,
    q: ConnectQuery,
    _slot: tokio::sync::OwnedSemaphorePermit,
    sid: ObjectId,
) {
    let Ok((access, _)) = pdp_agent_origin(
        &state,
        recipient,
        grant,
        origin.origin_tenant_id,
        origin.origin_agent_id,
        Some(origin.grants_revision),
        Some(grant_revision),
    )
    .await
    else {
        return;
    };
    let effective_expires_at_ms = access.effective_expires_at.timestamp_millis();
    let requested = if q.session_secs == 0 {
        max_session_secs
    } else {
        q.session_secs.min(max_session_secs)
    };
    let bounded_secs = ssh_limits::clamp_session_secs(requested).min(max_session_secs);
    let start_now_ms = now_ms_truncated().timestamp_millis();
    let Some((session_end_ms, session_secs)) =
        compute_anchored_session_end(start_now_ms, effective_expires_at_ms, bounded_secs)
    else {
        return;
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
            origin,
            user: recipient,
            lease_grant_id: grant,
            auth: BridgeAuth::ShareGrant {
                grant,
                revision: access.grant.revision,
                policy: access.agent.ssh_policy.clone(),
            },
            session_end_ms,
            session_secs,
            account_mode: SshAccountMode::Named,
            account: Some(account),
            consent_mode: if access.agent.ssh_policy.clone().split().1.consent_mode
                == Some(ConsentMode::Auto)
            {
                ConsentMode::Auto
            } else {
                ConsentMode::Prompt
            },
            superadmin_override: false,
            allow_file_transfer: false,
            public_key: q.public_key,
            tenant_id: access.agent.tenant_id,
            device: access.grant.device_id,
            owner: access.grant.owner_user_id,
        },
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_superadmin(
    state: NetworkState,
    socket: WebSocket,
    operator: ObjectId,
    origin: AgentOriginAuthority,
    target_tenant_id: ObjectId,
    device_id: ObjectId,
    grants_revision: i64,
    requested_account: Option<String>,
    max_session_secs: u64,
    q: SuperadminConnectQuery,
    _slot: tokio::sync::OwnedSemaphorePermit,
    sid: ObjectId,
) {
    let Ok(access) = pdp_superadmin_bridge(
        &state,
        operator,
        origin.origin_tenant_id,
        origin.origin_agent_id,
        target_tenant_id,
        device_id,
        Some(grants_revision),
        requested_account.as_deref(),
        true,
    )
    .await
    else {
        return;
    };
    let requested = if q.session_secs == 0 {
        max_session_secs
    } else {
        q.session_secs.min(max_session_secs)
    };
    let session_secs = ssh_limits::clamp_session_secs(requested).min(max_session_secs);
    if session_secs == 0 {
        return;
    }
    let start_now_ms = now_ms_truncated().timestamp_millis();
    let session_end_ms = start_now_ms.saturating_add((session_secs as i64).saturating_mul(1_000));
    deliver(
        state,
        socket,
        _slot,
        Dispatch {
            sid,
            origin,
            user: operator,
            // Synthetic session-bound lease ID verified identically on SharedSshSetup
            // and TunnelSdpOffer by target shared_lease.rs.
            lease_grant_id: sid,
            auth: BridgeAuth::SuperadminDevice {
                grants_revision: access.grants_revision,
                allow_file_transfer: access.allow_file_transfer,
                requested_account,
            },
            session_end_ms,
            session_secs,
            account_mode: access.account_mode,
            account: access.account,
            consent_mode: ConsentMode::Auto,
            superadmin_override: true,
            allow_file_transfer: access.allow_file_transfer,
            public_key: q.public_key,
            tenant_id: target_tenant_id,
            device: device_id,
            owner: access.agent.owner_user_id,
        },
    )
    .await;
}

struct Dispatch {
    sid: ObjectId,
    origin: AgentOriginAuthority,
    user: ObjectId,
    lease_grant_id: ObjectId,
    auth: BridgeAuth,
    session_end_ms: i64,
    session_secs: u64,
    account_mode: SshAccountMode,
    account: Option<String>,
    consent_mode: ConsentMode,
    superadmin_override: bool,
    allow_file_transfer: bool,
    public_key: String,
    tenant_id: ObjectId,
    device: ObjectId,
    owner: ObjectId,
}

async fn deliver(
    state: NetworkState,
    mut socket: WebSocket,
    _slot: tokio::sync::OwnedSemaphorePermit,
    d: Dispatch,
) {
    let Dispatch {
        sid,
        origin,
        user,
        lease_grant_id,
        auth,
        session_end_ms,
        session_secs,
        account_mode,
        account,
        consent_mode,
        superadmin_override,
        allow_file_transfer,
        public_key,
        tenant_id,
        device,
        owner,
    } = d;
    let start_now_ms = now_ms_truncated().timestamp_millis();
    let (out, mut rx) = mpsc::channel(64);
    let (prepared_tx, prepared_rx) = tokio::sync::oneshot::channel();
    let lease = SharedSessionLease {
        grant_id: lease_grant_id,
        lease_epoch: uuid::Uuid::new_v4().to_string(),
        account: None,
    };
    let ssh_grant_id = ObjectId::new().to_hex();
    let connection = state.fleet.rc_hub.control_connection(device, tenant_id);
    let origin_agent_id = origin.origin_agent_id;
    let origin_tenant_id = origin.origin_tenant_id;
    let share_grant_opt = match &auth {
        BridgeAuth::ShareGrant { grant, .. } => Some(*grant),
        BridgeAuth::SuperadminDevice { .. } => None,
    };
    let s = SharedSshSession {
        connection,
        id: sid,
        tenant_id,
        ssh_grant_id: ssh_grant_id.clone(),
        origin,
        device,
        recipient: user,
        auth,
        session_end_ms,
        lease: lease.clone(),
        outbound: out.clone(),
        last_challenge: Arc::new(AtomicU64::new(0)),
        prepared: Arc::new(Mutex::new(Some(prepared_tx))),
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
    let who = state
        .users
        .find_by_id(user)
        .await
        .map(|u| {
            if !u.display_name.trim().is_empty() {
                u.display_name
            } else {
                u.username
            }
        })
        .unwrap_or_else(|_| user.to_hex());
    let origin_name = state
        .fleet
        .agents
        .find_live_in_tenant(origin_tenant_id, origin_agent_id)
        .await
        .map(|a| a.name)
        .unwrap_or_else(|_| origin_agent_id.to_hex());
    let (caller, audit_source, ran_as_label) = match share_grant_opt {
        Some(grant) => (
            format!("{who} (via {origin_name} / share {grant})"),
            "device_share",
            "embedded_shared_stream",
        ),
        None => (
            format!("{who} (via {origin_name} / superadmin)"),
            "superadmin_bridge",
            "embedded_superadmin_bridge",
        ),
    };
    let setup = SharedSshSetup {
        device_id: s.device,
        owner_user_id: owner,
        return_context: None,
        recipient_user_id: user,
        shared_lease: lease.clone(),
        ssh_grant_id: ssh_grant_id.clone(),
        public_key,
        caller,
        account_mode,
        account,
        consent_mode: Some(consent_mode),
        expires_at_ms: (start_now_ms.max(0) as u64)
            .saturating_add(ssh_limits::GRANT_TTL_SECS * 1000)
            .min(session_end_ms.max(0) as u64),
        session_secs,
        superadmin_override,
        allow_file_transfer,
    };
    let audit = meshharbor_remote_control::models::SshAuditEvent {
        id: None,
        tenant_id,
        agent_id: s.device,
        user_id: user,
        origin_agent_id: Some(origin_agent_id),
        grant_id: Some(setup.ssh_grant_id.clone()),
        source: audit_source.into(),
        session_id: Some(sid),
        caller: setup.caller.clone(),
        account_mode: Some(setup.account_mode.wire().into()),
        session_secs: Some(session_secs),
        at: now_ms_truncated(),
        denied: None,
        ran_as: Some(ran_as_label.into()),
    };
    if !s.send(
        &state,
        ServerMsg::SharedSshSetup {
            session_id: sid,
            setup,
        },
    ) {
        return;
    }
    if !matches!(
        tokio::time::timeout(Duration::from_secs(5), prepared_rx).await,
        Ok(Ok(true))
    ) {
        return;
    }
    let _ = state.ssh_audit.record(audit.clone()).await;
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
            origin_agent_id: Some(origin_agent_id),
            grant_id: Some(ssh_grant_id.clone()),
            shared_session_id: Some(sid),
            share_grant_id: share_grant_opt,
            source: audit_source.into(),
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
    let mut session_ice: Vec<meshharbor_remote_control::signaling::IceServer> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut revocations = state.core.control_cache.revocation_tx.subscribe();
    loop {
        tokio::select! {
            rev = revocations.recv() => {
                let relevant = match rev {
                    Ok(RevocationEvent::UserRevoked { user_id }) => user_id == s.recipient,
                    Ok(RevocationEvent::NativeSessionRevoked { user_id, .. }) => user_id == s.recipient,
                    Ok(RevocationEvent::AgentRevoked { agent_id, .. }) => {
                        agent_id == s.device || agent_id == origin_agent_id
                    }
                    Ok(RevocationEvent::TenantSecurityBumped { tenant_id: tid }) => {
                        tid == s.tenant_id || tid == origin_tenant_id
                    }
                    Ok(RevocationEvent::OverlayKeyRevoked { .. }) => false,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => true,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => false,
                };
                if relevant && !valid(&state, &s).await {
                    break;
                }
            }
            _ = tick.tick() => {
                if !valid(&state, &s).await {
                    break;
                }
            }
            msg = rx.recv() => {
                let Some(msg) = msg else { break; };
                let ended = matches!(msg, ServerMsg::TunnelTerminate { .. } | ServerMsg::TcpClosed { .. });
                if !matches!(
                    tokio::time::timeout(
                        Duration::from_millis(750),
                        socket.send(Message::Text(serde_json::to_string(&msg).unwrap_or_default().into())),
                    )
                    .await,
                    Ok(Ok(()))
                ) || ended {
                    break;
                }
            }
            incoming = socket.recv() => {
                let Some(Ok(msg)) = incoming else { break; };
                let Message::Text(text) = msg else {
                    if matches!(msg, Message::Close(_)) { break; } else { continue; }
                };
                let Ok(msg) = serde_json::from_str::<ClientMsg>(&text) else { break; };
                if !valid(&state, &s).await { break; }
                match msg {
                    ClientMsg::TunnelHello { .. } => {},
                    ClientMsg::TunnelOpen { agent_id, transport, derp_pubkey, open_nonce }
                        if !opened && agent_id == s.device && transport == "webrtc-dc-v1" && derp_pubkey.is_none() =>
                    {
                        opened = true;
                        let ice = meshharbor_remote_control::turn_creds::ice_servers_for(
                            &meshharbor_remote_control::turn_creds::charged(&sid.to_hex(), &tenant_id.to_hex()),
                            state.turn_map.cfg_for(None),
                        );
                        // FR-124 — apply strict zone filtering before handing the identical
                        // filtered list to TunnelOpened and TunnelSdpOffer. For platform
                        // superadmin cross-tenant bridges, mirror Remote Control's
                        // `viewer_zone_ice` (enforce the target tenant's zone strictly without
                        // letting the superadmin's home-tenant strict zone strip ICE servers
                        // needed to reach an overseas target).
                        let ice = if superadmin_override {
                            crate::overlay::zone_filtered_ice_for_target(
                                &state,
                                s.tenant_id,
                                s.device,
                                ice,
                            )
                            .await
                        } else {
                            crate::overlay::zone_filtered_ice(
                                &state,
                                [
                                    (
                                        origin_tenant_id,
                                        &meshharbor_remote_control::models::NodeRef::Agent {
                                            agent_id: origin_agent_id,
                                        },
                                    ),
                                    (
                                        s.tenant_id,
                                        &meshharbor_remote_control::models::NodeRef::Agent {
                                            agent_id: s.device,
                                        },
                                    ),
                                ],
                                ice,
                            )
                            .await
                        };
                        session_ice = ice.clone();
                        let m = ServerMsg::TunnelOpened {
                            session_id: sid,
                            transport: "webrtc-dc-v1".into(),
                            dc_pool_size: 8,
                            sctp_rwnd_bytes: 8 * 1024 * 1024,
                            ice_servers: ice,
                            quic_auth_token: None,
                            open_nonce,
                        };
                        if out.try_send(m).is_err() { break; }
                    }
                    ClientMsg::TunnelSdpOffer { session_id, sdp } if opened && !offered && session_id == sid => {
                        offered = true;
                        if !s.send(&state, ServerMsg::TunnelSdpOffer { session_id: sid, sdp, shared_lease: Some(lease.clone()), ice_servers: session_ice.clone() }) {
                            break;
                        }
                    }
                    ClientMsg::TunnelIce { session_id, candidate } if offered && session_id == sid => {
                        if !s.send(&state, ServerMsg::TunnelIce { session_id: sid, candidate }) { break; }
                    }
                    ClientMsg::SharedSshConnect { session_id, flow_id } if offered && flow.is_none() && session_id == sid => {
                        flow = Some(flow_id);
                        if !s.send(&state, ServerMsg::SharedSshForward { session_id: sid, flow_id }) { break; }
                    }
                    ClientMsg::TcpHalfClose { session_id, flow_id, direction } if flow == Some(flow_id) && session_id == sid => {
                        if !s.send(&state, ServerMsg::TcpHalfClose { session_id: sid, flow_id, direction }) { break; }
                    }
                    ClientMsg::TcpClosed { session_id, .. } | ClientMsg::TunnelTerminate { session_id, .. } if session_id == sid => break,
                    // No overlay join, device/netmap registration, UDP, arbitrary TCP,
                    // second flow, cross-account onward share, or SSH lease from user.
                    _ => break,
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
        let effective_expires_at_ms = 1_010_000;

        let (session_end_ms, session_secs) =
            compute_anchored_session_end(start_now_ms, effective_expires_at_ms, 3600)
                .expect("10s remaining should start");
        assert_eq!(session_secs, 10);
        assert_eq!(session_end_ms, effective_expires_at_ms);

        let post_setup_now_ms = start_now_ms + 4_000;
        let rem = remaining_secs_until(session_end_ms, post_setup_now_ms).unwrap();
        assert_eq!(rem, 6);
        assert!(session_end_ms <= effective_expires_at_ms);

        assert_eq!(
            remaining_secs_until(session_end_ms, effective_expires_at_ms),
            None
        );
        assert_eq!(
            remaining_secs_until(session_end_ms, effective_expires_at_ms + 500),
            None
        );

        let (shorter_end, shorter_secs) =
            compute_anchored_session_end(start_now_ms, start_now_ms + 600_000, 30).unwrap();
        assert_eq!(shorter_secs, 30);
        assert_eq!(shorter_end, start_now_ms + 30_000);

        assert_eq!(
            compute_anchored_session_end(start_now_ms, start_now_ms + 500, 60),
            None
        );
    }
}
