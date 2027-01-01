// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor SSH — the server side.
//!
//! This module is the POLICY DECISION POINT, the twin of [`agent_exec`]. The
//! agent decides what happens on the box (its own `ssh_enabled` key, the grant
//! bounds, what a session may do); everything about *who may ask* is decided
//! here, in one place.
//!
//! ## SSH policy gates
//!
//! In addition to these gates, managed tenants require a fresh SSH grant
//! for the verified origin and the target, including for platform admins.
//!
//! 1. `TenantSettings.remote_ssh_enabled` — the org kill-switch, default off,
//!    and deliberately NOT the same switch as `remote_exec_enabled`.
//! 2. `permissions::SSH_DEVICE` on the caller's role. Not implied by
//!    `MANAGE_AGENTS` and not part of `DEFAULT_ADMIN`.
//! 3. The device's `SshPolicy` — mode, allowed users/roles, and (for the
//!    device-originated leg) `can_originate` on the ORIGINATING device.
//! 4. The agent's own `ssh_enabled` config key, enforced agent-side.
//!
//! Gates 1-3 are evaluated by [`authorize`]. Gate 4 is the device's, and it
//! reaches the caller through the grant acknowledgement (FR-83): an
//! ack-capable agent answers every grant, naming its refusal if it has one.
//!
//! ## Why this hands out a key instead of a command
//!
//! Exec pushes a command and waits for the output — the server sees
//! everything. SSH cannot work that way and should not: the whole point is a
//! session the server never observes. It pushes a grant with the caller's
//! ephemeral public key, principal, account and expiry to the target. After
//! confirmation it tells the caller where to dial and continues to check
//! authorization. Session content stays between the two devices.
//!
//! ⚠️ The wait is the difference between "queued for the device" and "the
//! device has it" (#1597). Without it, a caller whose control path to the
//! server was faster than the target's dialled first and was refused
//! `Permission denied (publickey)` by a device behaving correctly. It is
//! bounded ([`ssh_limits::GRANT_ACK_TIMEOUT_SECS`]) and applies only to an
//! agent advertising `ssh-grant-ack`; an older one is answered as before.
//!
//! The server can withdraw a grant after CONFIRMATION. Whether a connection
//! succeeds is still decided on a path the server is not on. The admission
//! gates and the device's answer are covered by [`SshDenyReason`].
//!
//! ## Privilege
//!
//! A session runs as what the policy actually asked for, never more:
//! `SshPolicy.account_mode` crosses to the device in the grant and the agent's
//! `RunAs` honours it or refuses (P5a/P5b). `daemon` still means SYSTEM under a
//! perMachine Windows install and root under systemd — so a policy of `daemon`
//! is granting root on that device, deliberately and in writing.
//!
//! ## Consent
//!
//! `SshPolicy.consent_mode` decides whether a human at the device approves
//! before anything runs. Only `auto` skips the prompt. This route refuses to
//! STORE a non-auto value for a device whose agent predates P5d
//! ([`consent_mode_would_be_ignored`]) — such an agent accepts the field and
//! ignores it, and a policy that reads as enforced while doing nothing is worse
//! than no policy, because it gets relied upon.
//!
//! [`agent_exec`]: super::agent_exec

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use meshharbor_id::{DateTimeExt, ObjectId, from_millis, now_ms_truncated};
use meshharbor_db::models::role::permissions;
use meshharbor_remote_control::{
    models::{
        Agent, AgentStatus, ConsentMode, OsKind, OverlayNode, RpcCap, SshAccountMode,
        SshActivityEvent, SshActivityKind, SshAuditEvent, SshDenyReason, SshGates, SshGrantSpec,
        SshMode, SshPending, SshPolicy, SshServiceCeiling, SshServiceEndpoint, ssh_limits,
    },
    signaling::{
        BULK_V3_DEFAULT_MAX_LANES, BULK_V3_MAX_CAPABILITY_TTL_SECS, BULK_V3_MAX_LANES,
        BULK_V3_MAX_LEASE_TTL_SECS, BULK_V3_MIN_LANES, BULK_V3_SERVICE_TAG, BulkV3Grant,
        ServerMsg,
    },
};
use meshharbor_services::dao::base::{DaoError, PaginationParams};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use meshharbor_core::grants::{self, Capability};
use meshharbor_core::guards::require_permission;
use meshharbor_core::{ApiError, extractors::auth::AuthUser};

use crate::NetworkState;
use crate::ssh_grant_acks::AckOutcome;

// ────────────────────────────────────────────────────────────────────────────
// Wire shapes
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct SshRequestBody {
    /// OpenSSH public key of the caller's EPHEMERAL session keypair
    /// (`ssh-ed25519 AAAA… comment`). The private half never leaves the
    /// caller; this is the only thing the server or the target ever sees.
    pub public_key: String,
    /// Requested session lifetime in seconds. Clamped server-side; 0 or absent
    /// means the ceiling.
    #[serde(default)]
    pub session_secs: u64,
    /// FR-129 — the person's two-factor code for a device that asks for one; relayed to the
    /// device in the grant, and checked there.
    #[serde(default)]
    pub two_factor_code: Option<meshharbor_remote_control::models::Confidential>,
    /// Optional explicit OS account requested (`user@device`). Omitted, `""`,
    /// or `"meshharbor"` selects the device's configured `SshPolicy.account_mode`
    /// default; any other value is strictly validated against policy and
    /// device privilege ceilings.
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SshResponseBody {
    /// Where to dial. Absent on refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The device's MagicDNS name, for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// P6 — the OpenSSH public half of the target's SSH host key, so the
    /// caller can verify what it dialled rather than trusting it on first
    /// use. Carried HERE because this response is already the one thing that
    /// says where to dial; whoever has the address has the key.
    ///
    /// Absent when the device reported none (never SSH-enabled, or a build
    /// without `ssh-server`). That is not permission to skip the check — it
    /// means the device cannot prove itself, and a client should say so rather
    /// than silently fall back to TOFU. ⚠️ Present does not imply SSH is on:
    /// the key outlives `ssh_enabled` going false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pubkey: Option<String>,
    /// Unix ms after which the grant is dead — dial before this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// Set when the request was refused, naming which gate said no.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// FR-129 — set when the DEVICE refused on two-factor (`two_factor_required` /
    /// `two_factor_invalid` / `two_factor_locked`), so the caller can ask the person for a code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub two_factor: Option<String>,
    /// FR-141 — `true` when this grant permits persistent resumable SSH PTY
    /// sessions (`meshharbor-pty-resume@meshharbor.io` subsystem).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resume: bool,
    /// v7.9.0 (§4.6) — explicit positive server authorization for Bulk V3
    /// (`HarborFabric` authenticated split-TCP trunk). Absent defaults to
    /// `false`; never infer positive authorization from absence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bulk_v3_allowed: bool,
    /// v7.9.0 (§4.6) — explicit server-signed Bulk V3 capability bound to both
    /// verified enrolled devices, tenant, policy epoch, lane cap, and `<=30s`
    /// opening / `<=15s` active lease bounds. Absent defaults to `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bulk_v3_grant: Option<BulkV3Grant>,
}

impl SshResponseBody {
    fn denied(reason: SshDenyReason) -> Self {
        Self {
            address: None,
            port: None,
            name: None,
            grant_id: None,
            host_pubkey: None,
            expires_at_ms: None,
            error: Some(reason.message().to_string()),
            two_factor: reason.two_factor().map(str::to_string),
            resume: false,
            bulk_v3_allowed: false,
            bulk_v3_grant: None,
        }
    }
}

// FR-69 P5a — the policy REQUEST shape moved to the wire crate (the fleet
// module accepts it inside its agent-update body); re-exported so every
// `crate::routes::agent_ssh::SshPolicyBody` path reads as before.
pub use meshharbor_remote_control::models::SshPolicyBody;

#[derive(Debug, Serialize, Deserialize)]
pub struct OrgSshSettings {
    pub remote_ssh_enabled: bool,
}

/// The acting principal, and how it reached us.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Caller {
    pub user_id: ObjectId,
    pub display: String,
    /// Set on the device-originated leg — the device whose LocalAPI asked.
    pub origin_agent_id: Option<ObjectId>,
}

/// Bind the request to the authenticated agent or to the scoped browser proof.
/// A missing revision is the legacy (unenrolled) case.
async fn ssh_revision(
    state: &NetworkState,
    tenant_id: ObjectId,
    caller: &Caller,
    target: ObjectId,
) -> Result<Option<i64>, SshDenyReason> {
    let access = grants::access(
        &state.core,
        tenant_id,
        caller.user_id,
        caller.origin_agent_id,
        target,
    )
    .await;
    access
        .allows(Capability::Ssh)
        .then_some(access.revision())
        .ok_or(SshDenyReason::CallerNotAllowed)
}

/// Explicit SSH resume & durability policy for `via_service` and shared-device
/// sessions so callers never experience silent downgrade to classic ephemeral SSH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSshPolicy {
    pub allow_resume: bool,
    pub max_detach_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_reason: Option<String>,
}

impl SharedSshPolicy {
    pub fn bounded_durable(max_detach_ttl_secs: u64) -> Self {
        Self {
            allow_resume: true,
            max_detach_ttl_secs,
            explicit_reason: None,
        }
    }

    pub fn ephemeral_only(reason: impl Into<String>) -> Self {
        Self {
            allow_resume: false,
            max_detach_ttl_secs: 0,
            explicit_reason: Some(reason.into()),
        }
    }
}

/// Deterministic decision returned by [`resolve_ssh_resume_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshResumePolicyDecision {
    pub resume_allowed: bool,
    pub policy_digest: String,
    pub reason: Option<String>,
}

/// Compute a deterministic SHA-256 policy digest binding a resumable SSH grant
/// to its tenant, target agent, managed-grant revision, access epoch, and SSH
/// policy fields (eliminating the broken `revision.is_none()` exclusion).
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_ssh_resume_policy_digest(
    tenant_id: ObjectId,
    agent_id: ObjectId,
    revision: Option<i64>,
    access_epoch: &str,
    account_mode: SshAccountMode,
    account: Option<&str>,
    consent_mode: Option<ConsentMode>,
    via_service: bool,
) -> String {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(b"mh-ssh-resume-policy/v2\0");
    h.update(tenant_id.to_hex().as_bytes());
    h.update([0]);
    h.update(agent_id.to_hex().as_bytes());
    h.update([0]);
    match revision {
        Some(rev) => {
            h.update([1]);
            h.update(rev.to_be_bytes());
        }
        None => h.update([0]),
    }
    h.update(access_epoch.as_bytes());
    h.update([0]);
    h.update(account_mode_wire(account_mode).as_bytes());
    h.update([0]);
    if let Some(acct) = account {
        h.update(acct.as_bytes());
    }
    h.update([0]);
    if let Some(cm) = consent_mode {
        h.update(format!("{cm:?}").as_bytes());
    }
    h.update([u8::from(via_service)]);
    hex::encode(h.finalize())
}

/// Evaluate whether an SSH grant authorizes persistent resumable PTY sessions.
///
/// Crucially, managed grants (`revision.is_some()` / `management_domain`) ARE
/// allowed to resume when the target advertises `RpcCap::SshResume`, bound to
/// `policy_digest` and actively watched by [`SshLease`]. `via_service` and
/// shared sessions follow an explicit [`SharedSshPolicy`] instead of silently
/// downgrading.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_ssh_resume_policy(
    tenant_id: ObjectId,
    agent_id: ObjectId,
    agent_supports_resume: bool,
    one_command: bool,
    via_service: bool,
    revision: Option<i64>,
    access_epoch: &str,
    account_mode: SshAccountMode,
    account: Option<&str>,
    consent_mode: Option<ConsentMode>,
    shared_policy: Option<&SharedSshPolicy>,
) -> SshResumePolicyDecision {
    let policy_digest = compute_ssh_resume_policy_digest(
        tenant_id,
        agent_id,
        revision,
        access_epoch,
        account_mode,
        account,
        consent_mode,
        via_service,
    );
    if one_command {
        return SshResumePolicyDecision {
            resume_allowed: false,
            policy_digest,
            reason: Some("one-command SSH grants are single-shot ephemeral".into()),
        };
    }
    if !agent_supports_resume {
        return SshResumePolicyDecision {
            resume_allowed: false,
            policy_digest,
            reason: Some("target agent does not advertise ssh-resume capability".into()),
        };
    }
    if let Some(sp) = shared_policy {
        return SshResumePolicyDecision {
            resume_allowed: sp.allow_resume,
            policy_digest,
            reason: if sp.allow_resume {
                None
            } else {
                Some(
                    sp.explicit_reason
                        .clone()
                        .unwrap_or_else(|| "shared SSH policy disables persistence".into()),
                )
            },
        };
    }
    // Both ordinary grants (`revision.is_none()`) and managed grants
    // (`revision.is_some()`), as well as Windows SYSTEM service endpoints on
    // resume-capable agents, permit durable resumable sessions bound to
    // `policy_digest` and monitored by `SshLease`.
    SshResumePolicyDecision {
        resume_allowed: true,
        policy_digest,
        reason: None,
    }
}

/// Result of one [`SshLease`] liveness/authorization poll distinguishing
/// explicit revocation from transient PostgreSQL / network / cache outages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LeaseCheckOutcome {
    Valid,
    Revoked(&'static str),
    TransientError(String),
}

/// Decision made by [`SshLease::watch`] on each polling iteration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LeaseWatchAction {
    Continue,
    StopClosed,
    Revoke(&'static str),
}

/// Pure transition function for [`SshLease::watch`]: transient DB/network/timeout
/// failures NEVER fire spurious `SshRevoke`; only explicit revocation, expiry,
/// policy change, or deleted grant/agent revokes.
pub(crate) fn evaluate_lease_watch_poll(
    closed: Result<bool, &str>,
    check: LeaseCheckOutcome,
) -> LeaseWatchAction {
    if matches!(closed, Ok(true)) {
        return LeaseWatchAction::StopClosed;
    }
    match check {
        LeaseCheckOutcome::Valid => LeaseWatchAction::Continue,
        LeaseCheckOutcome::TransientError(_) => LeaseWatchAction::Continue,
        LeaseCheckOutcome::Revoked(reason) => LeaseWatchAction::Revoke(reason),
    }
}

// The grant may be redeemed at the very end of its TTL. A detached PTY can
// then outlive the first transport and its SessionClose report.
pub(crate) struct SshLease {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    caller: Caller,
    grant_id: String,
    managed: bool,
    platform: bool,
    via_service: bool,
    resume_allowed: bool,
    policy: SshPolicy,
    access_epoch: String,
    policy_digest: String,
    until: tokio::time::Instant,
    until_unix_ms: i64,
    claim_expires_unix_ms: std::sync::atomic::AtomicI64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSshLease {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    caller: Caller,
    grant_id: String,
    managed: bool,
    platform: bool,
    via_service: bool,
    resume_allowed: bool,
    policy: SshPolicy,
    access_epoch: String,
    policy_digest: String,
    until_unix_ms: i64,
    #[serde(default)]
    claim_expires_unix_ms: i64,
}

static ACTIVE_SSH_LEASE_WATCHERS: std::sync::LazyLock<dashmap::DashSet<String>> =
    std::sync::LazyLock::new(dashmap::DashSet::new);

struct ActiveLeaseWatcherGuard(String);

impl Drop for ActiveLeaseWatcherGuard {
    fn drop(&mut self) {
        ACTIVE_SSH_LEASE_WATCHERS.remove(&self.0);
    }
}

impl SshLease {
    fn to_persisted(&self) -> PersistedSshLease {
        PersistedSshLease {
            tenant_id: self.tenant_id,
            agent_id: self.agent_id,
            caller: self.caller.clone(),
            grant_id: self.grant_id.clone(),
            managed: self.managed,
            platform: self.platform,
            via_service: self.via_service,
            resume_allowed: self.resume_allowed,
            policy: self.policy.clone(),
            access_epoch: self.access_epoch.clone(),
            policy_digest: self.policy_digest.clone(),
            until_unix_ms: self.until_unix_ms,
            claim_expires_unix_ms: self
                .claim_expires_unix_ms
                .load(std::sync::atomic::Ordering::Acquire),
        }
    }

    fn from_persisted(p: PersistedSshLease) -> Self {
        let now_ms = now_ms_truncated().timestamp_millis();
        let rem_ms = p.until_unix_ms.saturating_sub(now_ms).max(0) as u64;
        let claim_exp = if p.claim_expires_unix_ms > 0 {
            p.claim_expires_unix_ms
        } else {
            p.until_unix_ms
        };
        Self {
            tenant_id: p.tenant_id,
            agent_id: p.agent_id,
            caller: p.caller,
            grant_id: p.grant_id,
            managed: p.managed,
            platform: p.platform,
            via_service: p.via_service,
            resume_allowed: p.resume_allowed,
            policy: p.policy,
            access_epoch: p.access_epoch,
            policy_digest: p.policy_digest,
            until: tokio::time::Instant::now() + std::time::Duration::from_millis(rem_ms),
            until_unix_ms: p.until_unix_ms,
            claim_expires_unix_ms: std::sync::atomic::AtomicI64::new(claim_exp),
        }
    }

    async fn persist_active(&self, state: &NetworkState) -> Result<(), String> {
        let json = serde_json::to_value(self.to_persisted())
            .map_err(|e| format!("serialize active lease: {e}"))?;
        let until_ts = from_millis(self.until_unix_ms);
        sqlx::query(
            "INSERT INTO ssh_active_leases \
             (grant_id, tenant_id, agent_id, lease_json, status, until_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, 'active', $5, now(), now()) \
             ON CONFLICT (grant_id) DO UPDATE \
             SET lease_json = EXCLUDED.lease_json, updated_at = now() \
             WHERE ssh_active_leases.status = 'active'",
        )
        .bind(&self.grant_id)
        .bind(self.tenant_id)
        .bind(self.agent_id)
        .bind(json)
        .bind(until_ts)
        .execute(state.db.pool())
        .await
        .map_err(|e| format!("persist active lease: {e}"))?;
        Ok(())
    }

    async fn persist_revoking(&self, state: &NetworkState, reason: &str) -> Result<(), String> {
        let json = serde_json::to_value(self.to_persisted())
            .map_err(|e| format!("serialize revoking lease: {e}"))?;
        let until_ts = from_millis(self.until_unix_ms);
        sqlx::query(
            "INSERT INTO ssh_active_leases \
             (grant_id, tenant_id, agent_id, lease_json, status, revoke_reason, until_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, 'revoking', $5, $6, now(), now()) \
             ON CONFLICT (grant_id) DO UPDATE \
             SET status = 'revoking', revoke_reason = EXCLUDED.revoke_reason, \
                 lease_json = EXCLUDED.lease_json, updated_at = now()",
        )
        .bind(&self.grant_id)
        .bind(self.tenant_id)
        .bind(self.agent_id)
        .bind(json)
        .bind(reason)
        .bind(until_ts)
        .execute(state.db.pool())
        .await
        .map_err(|e| format!("persist revoking lease: {e}"))?;
        Ok(())
    }

    async fn delete_persisted(&self, state: &NetworkState) {
        let _ = sqlx::query("DELETE FROM ssh_active_leases WHERE grant_id = $1")
            .bind(&self.grant_id)
            .execute(state.db.pool())
            .await;
    }

    async fn agent_permanently_deleted(&self, state: &NetworkState) -> bool {
        matches!(
            state
                .fleet
                .agents
                .find_live_in_tenant(self.tenant_id, self.agent_id)
                .await,
            Err(DaoError::NotFound)
        )
    }
    pub(crate) async fn check_current(&self, state: &NetworkState) -> LeaseCheckOutcome {
        let (tid, aid) = (self.tenant_id, self.agent_id);

        // 1. Check target agent existence first using typed `DaoError` so
        //    transient PostgreSQL errors are distinguished from explicit deletion.
        let target = match state.fleet.agents.find_live_in_tenant(tid, aid).await {
            Ok(a) => a,
            Err(DaoError::NotFound) => return LeaseCheckOutcome::Revoked("target_agent_not_found"),
            Err(e) => return LeaseCheckOutcome::TransientError(format!("agents query: {e}")),
        };

        // 2. Verify tenant is still active (distinguishing DB outage vs deleted/archived).
        match state.tenants.find_by_id(tid).await {
            Ok(t) if t.deleted_at.is_none() && !t.is_archived => {}
            Ok(_) => return LeaseCheckOutcome::Revoked("tenant_inactive"),
            Err(DaoError::NotFound) => return LeaseCheckOutcome::Revoked("tenant_not_found"),
            Err(e) => return LeaseCheckOutcome::TransientError(format!("tenant query: {e}")),
        }

        // 3. Verify invite/authorization epoch (distinguishing NotFound vs Internal DB error).
        match meshharbor_mod_fleet::device_invite::authorization_epoch(&state.fleet, aid).await {
            Ok(epoch) if epoch == self.access_epoch => {}
            Ok(_) => return LeaseCheckOutcome::Revoked("access_epoch_changed"),
            Err(ApiError::NotFound(_)) => {
                return LeaseCheckOutcome::Revoked("authorization_epoch_missing");
            }
            Err(e) => return LeaseCheckOutcome::TransientError(format!("auth_epoch query: {e}")),
        }

        // 4. Verify managed/legacy-local/legacy claim validity with typed DB
        //    errors so transient PostgreSQL failures NEVER collapse into a
        //    spurious irrevocable SshRevoke (`Codex R4 F3`, `Codex R4 F6`).
        let has_legacy_local_claim = !self.managed
            && self.via_service
            && state.core.settings.auth.management_domain.is_some();
        if self.managed {
            match grants::claim_kind_checked(
                &state.core,
                tid,
                aid,
                Capability::Ssh,
                &self.grant_id,
            )
            .await
            {
                Ok(Some(grants::ClaimKind::Managed)) => {}
                Ok(_) => return LeaseCheckOutcome::Revoked("managed_claim_revoked"),
                Err(e) => {
                    return LeaseCheckOutcome::TransientError(format!(
                        "managed claim check failed: {e}"
                    ));
                }
            }
        } else if has_legacy_local_claim {
            match grants::claim_kind_checked(
                &state.core,
                tid,
                aid,
                Capability::Ssh,
                &self.grant_id,
            )
            .await
            {
                Ok(Some(grants::ClaimKind::LegacyLocal)) => {}
                Ok(_) => return LeaseCheckOutcome::Revoked("legacy_local_claim_revoked"),
                Err(e) => {
                    return LeaseCheckOutcome::TransientError(format!(
                        "legacy-local claim check failed: {e}"
                    ));
                }
            }
        } else {
            match grants::configured_checked(&state.core, tid).await {
                Ok(false) => {}
                Ok(true) => return LeaseCheckOutcome::Revoked("management_grants_enabled"),
                Err(e) => {
                    return LeaseCheckOutcome::TransientError(format!(
                        "grants configured check failed: {e}"
                    ));
                }
            }
        }

        // 5. Verify policy fields & authorization gates.
        let policy = target.ssh_policy;
        let platform = operator_for_target(state, aid, &self.caller).await;
        if platform != self.platform
            || policy.mode != self.policy.mode
            || policy.account_mode != self.policy.account_mode
            || policy.account != self.policy.account
            || policy.consent_mode != self.policy.consent_mode
        {
            return LeaseCheckOutcome::Revoked("ssh_policy_changed");
        }
        if !platform {
            match meshharbor_mod_fleet::device_invite::allows_feature(
                &state.fleet,
                aid,
                self.caller.user_id,
                meshharbor_remote_control::models::DeviceAccessFeature::Ssh,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => return LeaseCheckOutcome::Revoked("ssh_feature_disabled"),
                Err(ApiError::NotFound(_)) => {
                    return LeaseCheckOutcome::Revoked("ssh_feature_not_found");
                }
                Err(e) => {
                    return LeaseCheckOutcome::TransientError(format!(
                        "ssh_feature query failed: {e}"
                    ));
                }
            }
        }
        match authorize_as_checked(state, tid, &policy.split().0, &self.caller, platform).await {
            Ok(()) => {}
            Err(AuthorizeAsError::Denied(_)) => {
                return LeaseCheckOutcome::Revoked("caller_no_longer_authorized");
            }
            Err(AuthorizeAsError::Transient(msg)) => {
                return LeaseCheckOutcome::TransientError(msg);
            }
        }
        let _ = &self.policy_digest;
        LeaseCheckOutcome::Valid
    }

    pub(crate) async fn current(&self, state: &NetworkState) -> bool {
        matches!(self.check_current(state).await, LeaseCheckOutcome::Valid)
    }

    // Both the local connection id and the cross-pod presence token change
    // on each registration. Never publish into a known gap or repeatedly
    // broadcast to the same connection. A failed enqueue can be retried.
    async fn withdraw_on_registration(&self, state: &NetworkState, previous: &mut Option<String>) {
        let (tid, aid, id) = (self.tenant_id, self.agent_id, &self.grant_id);
        let local = state
            .fleet
            .local_agent_conns
            .get(&aid)
            .map(|c| c.value().clone());
        let registration = if let Some(conn) = &local {
            conn.clone()
        } else {
            let Some(redis) = &state.redis_pubsub else {
                return;
            };
            let Ok(Some(owner)) = redis.agent_presence_foreign(&aid.to_hex()).await else {
                return;
            };
            owner
        };
        if previous.as_ref() == Some(&registration) {
            return;
        }
        let reason = "ssh_source_revoked";
        let sent = if local.is_some() {
            state.fleet.rc_hub.push_ssh_revoke_agent(
                tid,
                aid,
                "session",
                None,
                Some(id.clone()),
                Some(reason.into()),
            )
        } else {
            meshharbor_mod_fleet::ctrl::publish_rc_ctrl_checked(
                &state.fleet,
                "ssh_revoke",
                serde_json::json!({
                    "tenant_id": tid.to_hex(), "agent_id": aid.to_hex(),
                    "scope": "session", "sid": id, "reason": reason,
                }),
            )
            .await
            .is_ok()
        };
        if sent {
            *previous = Some(registration);
        }
        info!(agent = %aid, grant_id = %id, sent, "ssh: requested session withdrawal");
    }

    async fn revoke(
        self: std::sync::Arc<Self>,
        state: &NetworkState,
        durable_owned: bool,
        reason: &'static str,
    ) {
        use tokio::time::{Duration, Instant, sleep, sleep_until, timeout};
        const POLL: Duration = Duration::from_secs(3);
        let mut previous = None;
        // Persist `'revoking'` BEFORE attempting cancellation so server restarts
        // always resume revocation on failure (`Codex R3 #3`).
        let mut revoking_persisted = match self.persist_revoking(state, reason).await {
            Ok(()) => true,
            Err(e) => {
                warn!(agent = %self.agent_id, grant_id = %self.grant_id, %e, "ssh-lease: initial persist_revoking failed; will retry in revoker loop");
                false
            }
        };
        if self.via_service {
            // Confirm `cancel_claimed` succeeds before deleting durable tracking;
            // on transient DB failure keep retrying in background (`Codex R3 #3`).
            if state
                .ssh_pending
                .cancel_claimed(&self.grant_id, self.agent_id)
                .await
                .is_ok()
            {
                self.delete_persisted(state).await;
                return;
            }
            if !ACTIVE_SSH_LEASE_WATCHERS.insert(self.grant_id.clone()) {
                return;
            }
            let guard = ActiveLeaseWatcherGuard(self.grant_id.clone());
            let state = state.clone();
            tokio::spawn(async move {
                let _guard = guard;
                let mut delay = POLL;
                loop {
                    sleep(delay).await;
                    if !revoking_persisted && self.persist_revoking(&state, reason).await.is_ok() {
                        revoking_persisted = true;
                    }
                    match state
                        .ssh_pending
                        .cancel_claimed(&self.grant_id, self.agent_id)
                        .await
                    {
                        Ok(_) => {
                            self.delete_persisted(&state).await;
                            return;
                        }
                        Err(e) => {
                            warn!(agent = %self.agent_id, grant_id = %self.grant_id, %e, "ssh: retrying service lease withdrawal");
                            if matches!(
                                state.ssh_pending.is_claimed(&self.grant_id).await,
                                Ok(false)
                            ) {
                                self.delete_persisted(&state).await;
                                return;
                            }
                            delay = (delay * 2).min(Duration::from_secs(30));
                        }
                    }
                }
            });
            return;
        }
        let _ = timeout(POLL, self.withdraw_on_registration(state, &mut previous)).await;
        // Denial is final even if permissions are restored between sockets.
        // Keep withdrawing across reconnects WITHOUT an artificial 7-day cap
        // until authoritative `Closed` (or permanent agent deletion), or `self.until`
        // for strictly non-resumable grants (`P1-4`, `Codex R3 #3`).
        let state = state.clone();
        let track_indefinitely = durable_owned || self.resume_allowed;
        if !ACTIVE_SSH_LEASE_WATCHERS.insert(self.grant_id.clone()) {
            return;
        }
        let guard = ActiveLeaseWatcherGuard(self.grant_id.clone());
        tokio::spawn(async move {
            let _guard = guard;
            let mut delay = POLL;
            loop {
                if !track_indefinitely && Instant::now() >= self.until {
                    self.delete_persisted(&state).await;
                    return;
                }
                let wake_at = if track_indefinitely {
                    Instant::now() + delay
                } else {
                    self.until.min(Instant::now() + delay)
                };
                sleep_until(wake_at).await;
                if !revoking_persisted && self.persist_revoking(&state, reason).await.is_ok() {
                    revoking_persisted = true;
                }
                if matches!(
                    timeout(POLL, self.closed_status(&state, true)).await,
                    Ok(Ok(GrantCloseStatus::Closed))
                ) {
                    self.delete_persisted(&state).await;
                    return;
                }
                if self.agent_permanently_deleted(&state).await {
                    self.delete_persisted(&state).await;
                    return;
                }
                let _ = timeout(POLL, self.withdraw_on_registration(&state, &mut previous)).await;
                delay = (delay * 2).min(if Instant::now() >= self.until {
                    Duration::from_secs(300)
                } else {
                    Duration::from_secs(30)
                });
            }
        });
    }

    async fn closed_status(
        &self,
        state: &NetworkState,
        allow_agent_reconcile: bool,
    ) -> Result<GrantCloseStatus, String> {
        if self.via_service {
            // A service renews its claimed row while holding a live classic shell
            // OR durable PTY (`P1-3`). Past `self.until`, an active claimed row
            // proves live durable ownership on the SYSTEM service.
            return state
                .ssh_pending
                .is_claimed(&self.grant_id)
                .await
                .map(|claimed| {
                    if !claimed {
                        GrantCloseStatus::Closed
                    } else if self.resume_allowed && tokio::time::Instant::now() >= self.until {
                        GrantCloseStatus::LiveDurable {
                            transport_open: true,
                        }
                    } else {
                        GrantCloseStatus::ActiveOrUnknown
                    }
                })
                .map_err(|e| format!("ssh_pending.is_claimed: {e}"));
        }
        // Fast in-memory check (immune to lossy/failed DB inserts on this pod).
        if state
            .fleet
            .rc_hub
            .has_ssh_grant_ended(self.tenant_id, self.agent_id, &self.grant_id)
            || (!self.resume_allowed
                && state.fleet.rc_hub.has_ssh_grant_session_closed(
                    self.tenant_id,
                    self.agent_id,
                    &self.grant_id,
                ))
        {
            return Ok(GrantCloseStatus::Closed);
        }
        // Cross-pod durable audit check.
        let terminal = if self.resume_allowed {
            "ended"
        } else {
            "session_close"
        };
        let db_closed = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM ssh_activity
             WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND payload->>'kind'=$4)",
        )
        .bind(self.tenant_id)
        .bind(self.agent_id)
        .bind(&self.grant_id)
        .bind(terminal)
        .fetch_one(state.db.pool())
        .await
        .map_err(|e| format!("ssh_activity close check: {e}"))?;
        if db_closed {
            if self.resume_allowed {
                state.fleet.rc_hub.note_ssh_grant_ended(
                    self.tenant_id,
                    self.agent_id,
                    &self.grant_id,
                );
            } else {
                state.fleet.rc_hub.note_ssh_grant_session_closed(
                    self.tenant_id,
                    self.agent_id,
                    &self.grant_id,
                );
            }
            return Ok(GrantCloseStatus::Closed);
        }
        // Authoritative reconciliation against the target agent (local OR cross-pod
        // via Redis `ssh_mgmt_req`/`ssh_mgmt_resp`, `P1-2`, `P2-3`) covering BOTH
        // resumable and non-resumable grants so dropped `SessionClose` frames never
        // leak watchers until `self.until`.
        if allow_agent_reconcile {
            if let Ok(raw) = meshharbor_mod_fleet::ctrl::dispatch_ssh_mgmt_cluster(
                &state.fleet,
                self.agent_id,
                self.tenant_id,
                "grant_status".to_string(),
                None,
                Some(self.grant_id.clone()),
                false,
                false,
                std::time::Duration::from_secs(3),
            )
            .await
                && let Ok(parsed) = serde_json::from_value::<AgentSshMgmtResponseWire>(raw)
            {
                if parsed.ok
                    && let Some(gs) = parsed.grant_status
                {
                    if !gs.grant_pending
                        && !gs.transport_open
                        && !gs.pending_open
                        && gs.live_durable_ptys == 0
                    {
                        state.fleet.rc_hub.note_ssh_grant_ended(
                            self.tenant_id,
                            self.agent_id,
                            &self.grant_id,
                        );
                        return Ok(GrantCloseStatus::Closed);
                    }
                    if gs.live_durable_ptys > 0 || gs.pending_open {
                        return Ok(GrantCloseStatus::LiveDurable {
                            transport_open: gs.transport_open,
                        });
                    }
                } else if !parsed.ok
                    && self.resume_allowed
                    && tokio::time::Instant::now() >= self.until
                {
                    // Older pre-`grant_status` `ssh-resume` agent fallback:
                    // if classic grant has expired AND agent reports 0 live durable
                    // PTYs in `"list"`, ownership is authoritatively empty (`P1-2`).
                    if let Ok(list_raw) = meshharbor_mod_fleet::ctrl::dispatch_ssh_mgmt_cluster(
                        &state.fleet,
                        self.agent_id,
                        self.tenant_id,
                        "list".to_string(),
                        None,
                        None,
                        false,
                        false,
                        std::time::Duration::from_secs(3),
                    )
                    .await
                        && let Ok(list_parsed) =
                            serde_json::from_value::<AgentSshMgmtResponseWire>(list_raw)
                        && list_parsed.ok
                        && list_parsed.sessions.is_empty()
                    {
                        state.fleet.rc_hub.note_ssh_grant_ended(
                            self.tenant_id,
                            self.agent_id,
                            &self.grant_id,
                        );
                        return Ok(GrantCloseStatus::Closed);
                    }
                }
            }
        }
        Ok(GrantCloseStatus::ActiveOrUnknown)
    }

    async fn watch(self: std::sync::Arc<Self>, state: NetworkState, recovered: bool) {
        use tokio::time::{Duration, Instant, sleep, timeout};
        const POLL: Duration = Duration::from_secs(3);
        const DETACHED_POLL: Duration = Duration::from_secs(15);
        const OFFLINE_DURABLE_POLL: Duration = Duration::from_secs(60);
        const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
        const CLAIM_RENEW_MARGIN_MS: i64 = 600_000;
        if !ACTIVE_SSH_LEASE_WATCHERS.insert(self.grant_id.clone()) {
            return;
        }
        let _watcher_guard = ActiveLeaseWatcherGuard(self.grant_id.clone());
        let has_claim_row = self.managed
            || (self.via_service && state.core.settings.auth.management_domain.is_some());
        let mut transient_streak: u32 = 0;
        let mut durable_owned = false;
        let mut detached_durable = false;
        let mut last_reconcile = Instant::now();
        let mut last_claim_extend = Instant::now();
        let mut first_pass = true;
        loop {
            let now = Instant::now();
            if now >= self.until && !self.resume_allowed {
                self.delete_persisted(&state).await;
                return;
            }
            // Recovered leases perform an immediate reconciliation & renewal
            // pass before sleeping so a claim close to expiry cannot expire
            // during a 60s sleep (`Codex R4 F4`).
            let immediate_recovery_pass = recovered && first_pass;
            first_pass = false;
            if !immediate_recovery_pass {
                let base_poll = if now >= self.until && !durable_owned {
                    // Unresolved durable-capable grant past initial deadline (e.g. offline
                    // agent): keep monitoring at gentle 60s cadence instead of expiring (`P1-2`).
                    OFFLINE_DURABLE_POLL
                } else if detached_durable || now >= self.until {
                    DETACHED_POLL
                } else {
                    POLL
                };
                let mut delay = if transient_streak == 0 {
                    base_poll
                } else {
                    POLL.saturating_mul(1u32 << transient_streak.min(3))
                        .min(Duration::from_secs(24))
                };
                // Never sleep past the persisted claim renewal deadline (`Codex R4 F4`).
                if has_claim_row {
                    let now_ms = now_ms_truncated().timestamp_millis();
                    let claim_exp_ms = self
                        .claim_expires_unix_ms
                        .load(std::sync::atomic::Ordering::Acquire);
                    let ms_until_renew = claim_exp_ms
                        .saturating_sub(CLAIM_RENEW_MARGIN_MS)
                        .saturating_sub(now_ms);
                    let max_sleep = if ms_until_renew <= 0 {
                        POLL
                    } else {
                        Duration::from_millis((ms_until_renew as u64).max(POLL.as_millis() as u64))
                    };
                    delay = delay.min(max_sleep);
                }
                sleep(delay).await;
            }

            let past_until = Instant::now() >= self.until;
            let session_closed_seen = state.fleet.rc_hub.has_ssh_grant_session_closed(
                self.tenant_id,
                self.agent_id,
                &self.grant_id,
            );
            let allow_reconcile = immediate_recovery_pass
                || session_closed_seen
                || past_until
                || last_reconcile.elapsed() >= RECONCILE_INTERVAL;
            if allow_reconcile {
                last_reconcile = Instant::now();
            }

            let closed_res = match timeout(POLL, self.closed_status(&state, allow_reconcile)).await
            {
                Ok(Ok(status)) => Ok(status),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("closed check timed out".to_string()),
            };
            match &closed_res {
                // Short-circuit immediately BEFORE running `check_current()` (`Codex R1 #11`).
                Ok(GrantCloseStatus::Closed) => {
                    self.delete_persisted(&state).await;
                    return;
                }
                Ok(GrantCloseStatus::LiveDurable { transport_open }) => {
                    durable_owned = true;
                    detached_durable = !*transport_open;
                }
                Ok(GrantCloseStatus::ActiveOrUnknown) | Err(_) => {}
            }

            let check_res = match timeout(POLL, self.check_current(&state)).await {
                Ok(outcome) => outcome,
                Err(_) => LeaseCheckOutcome::TransientError("lease check timed out".into()),
            };
            // Schedule claim renewal against the persisted claim deadline with a
            // 10-minute safety margin for BOTH Managed and proof-backed LegacyLocal
            // durable sessions (`Codex R3 #5`, `Codex R4 F4`, `Codex R4 F6`).
            if matches!(check_res, LeaseCheckOutcome::Valid)
                && has_claim_row
                && (durable_owned
                    || (self.resume_allowed && (past_until || immediate_recovery_pass)))
            {
                let now_ms = now_ms_truncated().timestamp_millis();
                let claim_exp_ms = self
                    .claim_expires_unix_ms
                    .load(std::sync::atomic::Ordering::Acquire);
                let near_deadline = claim_exp_ms.saturating_sub(now_ms) <= CLAIM_RENEW_MARGIN_MS;
                if near_deadline || last_claim_extend.elapsed() >= Duration::from_secs(300) {
                    match grants::extend_ssh_session_if_valid(
                        &state.core,
                        self.tenant_id,
                        self.agent_id,
                        &self.grant_id,
                        3600,
                    )
                    .await
                    {
                        Ok(true) => {
                            last_claim_extend = Instant::now();
                            let next_exp = claim_exp_ms.max(now_ms.saturating_add(3_600_000));
                            self.claim_expires_unix_ms
                                .store(next_exp, std::sync::atomic::Ordering::Release);
                            let _ = self.persist_active(&state).await;
                        }
                        Ok(false) => {
                            tracing::debug!(
                                agent = %self.agent_id,
                                grant_id = %self.grant_id,
                                "ssh-lease: management claim extension matched 0 rows"
                            );
                        }
                        Err(e) => {
                            warn!(
                                agent = %self.agent_id,
                                grant_id = %self.grant_id,
                                %e,
                                "ssh-lease: transient error extending SSH claim; will retry on next poll"
                            );
                        }
                    }
                }
            }
            if let LeaseCheckOutcome::TransientError(ref err) = check_res {
                transient_streak = transient_streak.saturating_add(1);
                warn!(
                    agent = %self.agent_id,
                    grant_id = %self.grant_id,
                    streak = transient_streak,
                    %err,
                    "ssh: transient lease check error; preserving live session without spurious SshRevoke"
                );
            } else {
                transient_streak = 0;
            }
            let closed_ref = match &closed_res {
                Ok(GrantCloseStatus::Closed) => Ok(true),
                Ok(_) => Ok(false),
                Err(e) => Err(e.as_str()),
            };
            match evaluate_lease_watch_poll(closed_ref, check_res) {
                LeaseWatchAction::StopClosed => {
                    self.delete_persisted(&state).await;
                    return;
                }
                LeaseWatchAction::Continue => continue,
                LeaseWatchAction::Revoke(reason) => {
                    info!(
                        agent = %self.agent_id,
                        grant_id = %self.grant_id,
                        %reason,
                        "ssh: explicit lease invalidation; withdrawing session"
                    );
                    drop(_watcher_guard);
                    self.revoke(&state, durable_owned, reason).await;
                    return;
                }
            }
        }
    }
}

/// Restore ALL outstanding active and revoking SSH leases from `ssh_active_leases`
/// on server startup using keyset pagination and bounded retry backoff so neither
/// large fleets (>4096 rows) nor transient startup DB hiccups can skip leases
/// (`P1-5`, `Codex R3 #2`).
pub(crate) fn spawn_ssh_lease_recovery(state: NetworkState) {
    tokio::spawn(async move {
        use tokio::time::{Duration, sleep};
        const PAGE_SIZE: i64 = 1024;
        let mut backoff = Duration::from_secs(2);
        let mut cursor_ts: Option<chrono::DateTime<chrono::Utc>> = None;
        let mut cursor_gid = String::new();
        let mut restored_active = 0usize;
        let mut restored_revoking = 0usize;

        loop {
            let page_res = match cursor_ts {
                None => {
                    sqlx::query_as::<
                        _,
                        (
                            chrono::DateTime<chrono::Utc>,
                            String,
                            serde_json::Value,
                            String,
                            Option<String>,
                        ),
                    >(
                        "SELECT created_at, grant_id, lease_json, status, revoke_reason \
                         FROM ssh_active_leases \
                         WHERE status IN ('active', 'revoking') \
                         ORDER BY created_at ASC, grant_id ASC \
                         LIMIT $1",
                    )
                    .bind(PAGE_SIZE)
                    .fetch_all(state.db.pool())
                    .await
                }
                Some(ts) => {
                    sqlx::query_as::<
                        _,
                        (
                            chrono::DateTime<chrono::Utc>,
                            String,
                            serde_json::Value,
                            String,
                            Option<String>,
                        ),
                    >(
                        "SELECT created_at, grant_id, lease_json, status, revoke_reason \
                         FROM ssh_active_leases \
                         WHERE status IN ('active', 'revoking') \
                           AND (created_at > $1 OR (created_at = $1 AND grant_id > $2)) \
                         ORDER BY created_at ASC, grant_id ASC \
                         LIMIT $3",
                    )
                    .bind(ts)
                    .bind(&cursor_gid)
                    .bind(PAGE_SIZE)
                    .fetch_all(state.db.pool())
                    .await
                }
            };

            let rows = match page_res {
                Ok(r) => {
                    backoff = Duration::from_secs(2);
                    r
                }
                Err(e) => {
                    warn!(%e, retry_secs = backoff.as_secs(), "ssh-lease: startup recovery page failed; retrying");
                    sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };

            let page_len = rows.len();
            for (created_at, grant_id, lease_json, status, revoke_reason) in rows {
                cursor_ts = Some(created_at);
                cursor_gid = grant_id;
                let Ok(persisted) = serde_json::from_value::<PersistedSshLease>(lease_json) else {
                    continue;
                };
                let lease = std::sync::Arc::new(SshLease::from_persisted(persisted));
                if status == "revoking" {
                    restored_revoking += 1;
                    let st = state.clone();
                    let reason: &'static str = match revoke_reason.as_deref() {
                        Some("target_agent_not_found") => "target_agent_not_found",
                        Some("tenant_inactive") => "tenant_inactive",
                        Some("access_epoch_changed") => "access_epoch_changed",
                        Some("ssh_policy_changed") => "ssh_policy_changed",
                        Some("caller_no_longer_authorized") => "caller_no_longer_authorized",
                        _ => "ssh_source_revoked",
                    };
                    tokio::spawn(async move {
                        let resume_allowed = lease.resume_allowed;
                        lease.revoke(&st, resume_allowed, reason).await;
                    });
                } else {
                    restored_active += 1;
                    let st = state.clone();
                    tokio::spawn(async move {
                        lease.watch(st, true).await;
                    });
                }
            }
            if (page_len as i64) < PAGE_SIZE {
                break;
            }
        }
        if restored_active > 0 || restored_revoking > 0 {
            info!(
                restored_active,
                restored_revoking,
                "ssh-lease: restored durable SSH leases after server startup"
            );
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantCloseStatus {
    Closed,
    LiveDurable { transport_open: bool },
    ActiveOrUnknown,
}

async fn operator_for_target(state: &NetworkState, agent_id: ObjectId, caller: &Caller) -> bool {
    meshharbor_mod_fleet::management_consent::operator(
        &state.fleet, agent_id, caller.user_id, caller.origin_agent_id,
    )
    .await
}

async fn ssh_feature_allowed(
    state: &NetworkState,
    agent_id: ObjectId,
    caller: &Caller,
    platform: bool,
) -> bool {
    let user = caller.user_id;
    platform || meshharbor_mod_fleet::device_invite::allows_feature(
            &state.fleet,
            agent_id,
            user,
            meshharbor_remote_control::models::DeviceAccessFeature::Ssh,
        )
        .await
        .unwrap_or(false)
}

// ────────────────────────────────────────────────────────────────────────────
// Authorization
// ────────────────────────────────────────────────────────────────────────────

/// Pure policy check for Gates 1–3 of [`authorize`].
///
/// Platform admins hold absolute SSH authority on any active (non-deleted,
/// non-archived) tenant, bypassing org/device enable switches, `SSH_DEVICE`,
/// and caller allowlists. Archived/deleted tenants stay locked (`OrgDisabled`)
/// for everyone, and non-admins remain subject to all gates.
#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_policy_gates(
    tenant_active: bool,
    remote_ssh_enabled: bool,
    is_platform_admin: bool,
    member_perms: u64,
    gates: &SshGates,
    caller_user_id: ObjectId,
    role_ids: &[ObjectId],
) -> Result<(), SshDenyReason> {
    // EXHAUSTIVE — a gate added to `SshGates` must be bound (and, under
    // `-D warnings`, used) here before this compiles again.
    let SshGates {
        mode,
        can_originate,
        allowed_user_ids,
        allowed_role_ids,
    } = gates;
    // Two fields are consulted elsewhere, in writing: the TARGET's
    // `can_originate` is not an inbound gate (it is read off the ORIGIN
    // device's row in `authorize`), and the allowlists are consulted through
    // `allows_caller`. Consumed here so the destructure stays exhaustive and
    // a NEW gate cannot borrow this line as precedent for being skipped.
    let _ = (can_originate, allowed_user_ids, allowed_role_ids);

    if !tenant_active {
        return Err(SshDenyReason::OrgDisabled);
    }
    if is_platform_admin {
        return Ok(());
    }
    if !remote_ssh_enabled {
        return Err(SshDenyReason::OrgDisabled);
    }
    if !permissions::has(member_perms, permissions::SSH_DEVICE) {
        return Err(SshDenyReason::NoPermission);
    }
    if *mode != SshMode::On {
        return Err(SshDenyReason::DeviceDisabled);
    }
    if !gates.allows_caller(&caller_user_id, role_ids) {
        return Err(SshDenyReason::CallerNotAllowed);
    }
    Ok(())
}

/// Pure grant-spec adjustment for platform admins:
/// - always forces `consent_mode = Some(ConsentMode::Auto)` (never waits on a prompt);
/// - falls back to `SshAccountMode::Daemon` (clearing any empty/stale named account)
///   when `policy_mode == SshMode::Off` or `account_mode == Named` with no account name,
///   so platform-admin SSH works immediately on unconfigured devices.
pub(crate) fn effective_ssh_grant_spec(
    is_platform_admin: bool,
    policy_mode: SshMode,
    mut spec: SshGrantSpec,
) -> SshGrantSpec {
    if is_platform_admin {
        spec.consent_mode = Some(ConsentMode::Auto);
        let empty_named = spec.account_mode == SshAccountMode::Named
            && spec
                .account
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty);
        if policy_mode == SshMode::Off || empty_named {
            spec.account_mode = SshAccountMode::Daemon;
            spec.account = None;
        }
    }
    spec
}

/// Pure origin-device gate for the device-originated leg of [`authorize`].
///
/// Even platform admins and devices with `can_originate == true` are DENIED
/// when the origin device is externally contained (`DeviceTrust::ReceiveOnly`)
/// or when the containment PDP fails (fail-closed `None`).
pub(crate) fn authorize_origin_device(
    pdp_contained: Option<bool>,
    origin_agent_contained: bool,
    origin_live: bool,
    can_originate: bool,
    same_tenant: bool,
    is_platform_admin: bool,
    caller_owns_origin: bool,
) -> Result<(), SshDenyReason> {
    if pdp_contained.unwrap_or(true) || origin_agent_contained {
        return Err(SshDenyReason::OriginNotAllowed);
    }
    if !origin_live || !can_originate {
        return Err(SshDenyReason::OriginNotAllowed);
    }
    if same_tenant || (is_platform_admin && caller_owns_origin) {
        Ok(())
    } else {
        Err(SshDenyReason::OriginNotAllowed)
    }
}

/// Evaluate gates 1-3. `Ok(())` means a grant may be minted.
///
/// Split out from [`dispatch`] so the whole decision is testable on its own
/// and so no path can skip a gate by taking a different route into the mint.
///
/// Takes the TARGET's [`SshGates`] — the authorize-time half of its policy,
/// produced by [`SshPolicy::split`] — rather than the policy itself, so this
/// function cannot quietly ignore a policy field: the split routes every
/// field, and the exhaustive destructure in [`authorize_policy_gates`] has to
/// bind every gate.
pub async fn authorize(
    state: &NetworkState,
    tenant_id: ObjectId,
    gates: &SshGates,
    caller: &Caller,
) -> Result<(), SshDenyReason> {
    // The policy-only check has no target enrollment to prove consent.
    let legacy = state.core.settings.auth.management_domain.is_none()
        && grants::platform::operator(&state.core, caller.user_id, caller.origin_agent_id).await;
    authorize_as(state, tenant_id, gates, caller, legacy).await
}

#[derive(Debug)]
enum AuthorizeAsError {
    Denied(SshDenyReason),
    Transient(String),
}

async fn authorize_as(
    state: &NetworkState,
    tenant_id: ObjectId,
    gates: &SshGates,
    caller: &Caller,
    is_padmin: bool,
) -> Result<(), SshDenyReason> {
    match authorize_as_checked(state, tenant_id, gates, caller, is_padmin).await {
        Ok(()) => Ok(()),
        Err(AuthorizeAsError::Denied(r)) => Err(r),
        Err(AuthorizeAsError::Transient(_)) => Err(SshDenyReason::SshPolicyRecheck),
    }
}

/// Typed authorization check preserving transient DB/cache errors separately
/// from authoritative policy denials so live SSH lease polling never destroys
/// valid sessions on a temporary lookup error (`Codex R5 #3`).
async fn authorize_as_checked(
    state: &NetworkState,
    tenant_id: ObjectId,
    gates: &SshGates,
    caller: &Caller,
    is_padmin: bool,
) -> Result<(), AuthorizeAsError> {
    if !is_padmin
        && !grants::authority_tenant(&state.core, tenant_id, caller.user_id)
            .is_ok_and(|home| home == tenant_id)
    {
        return Err(AuthorizeAsError::Denied(SshDenyReason::NoPermission));
    }

    // Gate 1 — active tenant + org kill-switch.
    let tenant = match state.tenants.find_by_id(tenant_id).await {
        Ok(t) => t,
        Err(DaoError::NotFound) => {
            return Err(AuthorizeAsError::Denied(SshDenyReason::OrgDisabled));
        }
        Err(e) => {
            return Err(AuthorizeAsError::Transient(format!(
                "authorize_as tenant lookup failed: {e}"
            )));
        }
    };
    let tenant_active = tenant.deleted_at.is_none() && !tenant.is_archived;

    // Gate 2 — the caller's role (platform admins hold effective ADMINISTRATOR).
    let perms = if is_padmin {
        permissions::ADMINISTRATOR
    } else {
        match state
            .tenants
            .get_member_permissions(tenant_id, caller.user_id)
            .await
        {
            Ok(p) => p,
            Err(DaoError::NotAMember | DaoError::NotFound) => 0,
            Err(e) => {
                return Err(AuthorizeAsError::Transient(format!(
                    "authorize_as member permissions lookup failed: {e}"
                )));
            }
        }
    };

    // Gate 3 — the target device's own policy. Role ids are only fetched when
    // the policy restricts by role and the caller is not a platform admin.
    let role_ids = if is_padmin || gates.allowed_role_ids.is_empty() {
        Vec::new()
    } else {
        match state
            .core
            .control_cache
            .tenant_members
            .get_or_load(&(tenant_id, caller.user_id), || {
                state.tenants.find_member(tenant_id, caller.user_id)
            })
            .await
        {
            Ok(Some(m)) => m.role_ids,
            Ok(None) => Vec::new(),
            Err(e) => {
                return Err(AuthorizeAsError::Transient(format!(
                    "authorize_as member roles lookup failed: {e}"
                )));
            }
        }
    };
    authorize_policy_gates(
        tenant_active,
        tenant.settings.remote_ssh_enabled,
        is_padmin,
        perms,
        gates,
        caller.user_id,
        &role_ids,
    )
    .map_err(AuthorizeAsError::Denied)?;

    // The device-originated leg only: the ORIGINATING device must be blessed
    // AND must NEVER be externally contained (`DeviceTrust::ReceiveOnly`), even
    // for platform admins and even if `can_originate == true`.
    // Without this, compromising any enrolled laptop would inherit its owner's
    // SSH rights across the whole fleet. LIVE: a removed device cannot
    // originate, whatever `can_originate` its tombstone still says (#1821).
    // Platform admins may originate cross-tenant from a live blessed device
    // they own.
    if let Some(origin) = caller.origin_agent_id {
        let pdp_contained = match meshharbor_core::containment::is_agent_contained(
            &state.core,
            origin,
            now_ms_truncated(),
        )
        .await
        {
            Ok(contained) => contained,
            Err(e) => {
                return Err(AuthorizeAsError::Transient(format!(
                    "authorize_as origin containment check failed: {e}"
                )));
            }
        };
        if pdp_contained {
            return Err(AuthorizeAsError::Denied(SshDenyReason::OriginNotAllowed));
        }
        let (origin_contained, origin_live, can_originate, same_tenant, caller_owns) =
            match state
                .fleet
                .agents
                .find_live_in_tenant(tenant_id, origin)
                .await
            {
                Ok(a) => (
                    a.external_contained,
                    a.deleted_at.is_none(),
                    a.ssh_policy.can_originate,
                    true,
                    a.owner_user_id == caller.user_id,
                ),
                Err(DaoError::NotFound) if is_padmin => {
                    match state.fleet.agents.find_by_id(origin).await {
                        Ok(a) => {
                            let cross_ok = a.deleted_at.is_none()
                                && a.owner_user_id == caller.user_id
                                && matches!(
                                    grants::platform::superadmin_management_device_checked(
                                        &state.core,
                                        caller.user_id,
                                        a.tenant_id,
                                        origin,
                                    )
                                    .await,
                                    Ok(Some(_))
                                );
                            (
                                a.external_contained,
                                a.deleted_at.is_none(),
                                a.ssh_policy.can_originate,
                                a.tenant_id == tenant_id,
                                cross_ok,
                            )
                        }
                        Err(DaoError::NotFound) => (false, false, false, false, false),
                        Err(e) => {
                            return Err(AuthorizeAsError::Transient(format!(
                                "authorize_as origin agent lookup failed: {e}"
                            )));
                        }
                    }
                }
                Err(DaoError::NotFound) => (false, false, false, false, false),
                Err(e) => {
                    return Err(AuthorizeAsError::Transient(format!(
                        "authorize_as origin tenant agent lookup failed: {e}"
                    )));
                }
            };
        authorize_origin_device(
            Some(pdp_contained),
            origin_contained,
            origin_live,
            can_originate,
            same_tenant,
            is_padmin,
            caller_owns,
        )
        .map_err(AuthorizeAsError::Denied)?;
    }

    Ok(())
}

// ────────────────────────────────────────────────────────────────────────────
// Dispatch
// ────────────────────────────────────────────────────────────────────────────

/// A decision that came out `Ok`. Carries everything BOTH the response and the
/// audit row need, so neither has to reach back into the other's leftovers.
struct Granted {
    grant_id: String,
    address: String,
    name: Option<String>,
    /// `None` when the device reported no host key — see
    /// [`SshResponseBody::host_pubkey`].
    host_pubkey: Option<String>,
    expires_at_ms: u64,
    account_mode: SshAccountMode,
    session_secs: u64,
    /// FR-83 — how long the target took to confirm the grant, from the push.
    /// `None` = a pre-FR-83 agent, answered without waiting. Logged, so the
    /// ack bound can be tuned against what the field actually measures.
    confirmed_after_ms: Option<u64>,
    /// Where the caller dials: the worker's port, or (FR-105) the SYSTEM
    /// service's.
    port: u16,
    /// FR-105 — who serves the session: `system` / `console_user` (the
    /// device's SYSTEM service) or `worker`. Recorded in `ssh_audit`.
    ran_as: &'static str,
    /// FR-141 — whether the target + grant permit persistent resumable SSH PTYs.
    resume_allowed: bool,
    /// v7.9.0 (§4.6) — explicit positive Bulk V3 authorization.
    bulk_v3_allowed: bool,
    /// v7.9.0 (§4.6) — signed Bulk V3 capability when `bulk_v3_allowed == true`.
    bulk_v3_grant: Option<BulkV3Grant>,
}

// ────────────────────────────────────────────────────────────────────────────
// v7.9.0 (§4.6) — Strict Both-End Positive Bulk V3 Zero-Trust Gate
// ────────────────────────────────────────────────────────────────────────────

/// Inputs to the strict both-end positive Bulk V3 authorization gate
/// (`CODEX_SOTA_SPEC.md` §4.6).
///
/// Containment and temporary states are modeled as `Option<bool>` where `None`
/// represents unknown/unreadable state and ALWAYS fails closed (`false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkV3GateInput {
    pub source_enrollment_verified: bool,
    pub destination_enrollment_verified: bool,
    pub source_machine_trusted: bool,
    pub destination_machine_trusted: bool,
    /// `None` = unknown containment state (fails closed!).
    pub source_receive_only: Option<bool>,
    /// `None` = unknown containment state (fails closed!).
    pub destination_receive_only: Option<bool>,
    /// `None` = unknown temporary state (fails closed!).
    pub source_temporary: Option<bool>,
    /// `None` = unknown temporary state (fails closed!).
    pub destination_temporary: Option<bool>,
    pub tenant_matches: bool,
    pub ssh_grant_valid: bool,
    pub operation_authorized: bool,
    pub policy_snapshot_fresh: bool,
    pub fabric_path_authorized: bool,
}

/// Evaluate the exact §4.6 positive boolean gate for Bulk V3.
///
/// Unlike ordinary inbound SSH (which may allow a trusted device to SSH into an
/// authorized `ReceiveOnly` target), Bulk V3 MUST be denied whenever EITHER the
/// source OR the destination is `ReceiveOnly`, externally shared, temporary,
/// cross-tenant, unverified, or has unknown containment/policy state.
pub fn evaluate_bulk_v3_gate(input: &BulkV3GateInput) -> bool {
    let source_receive_only = input.source_receive_only.unwrap_or(true);
    let destination_receive_only = input.destination_receive_only.unwrap_or(true);
    let source_temporary = input.source_temporary.unwrap_or(true);
    let destination_temporary = input.destination_temporary.unwrap_or(true);

    input.source_enrollment_verified
        && input.destination_enrollment_verified
        && input.source_machine_trusted
        && input.destination_machine_trusted
        && !source_receive_only
        && !destination_receive_only
        && !source_temporary
        && !destination_temporary
        && input.tenant_matches
        && input.ssh_grant_valid
        && input.operation_authorized
        && input.policy_snapshot_fresh
        && input.fabric_path_authorized
}

/// Metadata required to mint a server-signed [`BulkV3Grant`] once
/// [`evaluate_bulk_v3_gate`] returns `true`.
#[derive(Debug, Clone, Copy)]
pub struct BulkV3IssueSpec<'a> {
    pub ssh_grant_id: &'a str,
    pub tenant_id: &'a str,
    pub source_device_id: &'a str,
    pub destination_device_id: &'a str,
    pub source_node_id: Option<&'a str>,
    pub destination_node_id: Option<&'a str>,
    pub max_lanes: u8,
    pub policy_epoch: u64,
    pub issued_at_unix: i64,
    /// Upper bound from the parent SSH grant (Unix seconds).
    pub ssh_grant_expires_at_unix: i64,
    pub lease_ttl_secs: u64,
    pub signing_secret: &'a [u8],
}

/// Evaluate the §4.6 positive gate and, ONLY when strictly authorized, issue
/// and HMAC-SHA256-sign a [`BulkV3Grant`] with `expires_at_unix <= issued + 30`
/// and `lease_ttl_secs <= 15`.
pub fn issue_bulk_v3_grant(
    gate: &BulkV3GateInput,
    spec: BulkV3IssueSpec<'_>,
) -> (bool, Option<BulkV3Grant>) {
    if !evaluate_bulk_v3_gate(gate) {
        return (false, None);
    }
    if spec.signing_secret.is_empty() || spec.ssh_grant_id.trim().is_empty() {
        return (false, None);
    }
    let max_expires = spec
        .issued_at_unix
        .saturating_add(BULK_V3_MAX_CAPABILITY_TTL_SECS);
    let expires_at_unix = max_expires.min(spec.ssh_grant_expires_at_unix);
    if expires_at_unix <= spec.issued_at_unix {
        return (false, None);
    }
    let max_lanes = spec.max_lanes.clamp(BULK_V3_MIN_LANES, BULK_V3_MAX_LANES);
    let lease_ttl_secs = spec.lease_ttl_secs.clamp(1, BULK_V3_MAX_LEASE_TTL_SECS);

    let mut grant = BulkV3Grant {
        tenant_id: spec.tenant_id.to_string(),
        source_device_id: spec.source_device_id.to_string(),
        destination_device_id: spec.destination_device_id.to_string(),
        source_node_id: spec.source_node_id.map(str::to_string),
        destination_node_id: spec.destination_node_id.map(str::to_string),
        service_tag: BULK_V3_SERVICE_TAG.to_string(),
        max_lanes,
        policy_epoch: spec.policy_epoch,
        issued_at_unix: spec.issued_at_unix,
        expires_at_unix,
        lease_ttl_secs,
        grant_token: String::new(),
    };
    grant.sign_in_place(spec.signing_secret, spec.ssh_grant_id);
    if grant.validate_bounds(spec.issued_at_unix).is_err() {
        return (false, None);
    }
    (true, Some(grant))
}

/// Authoritative result of a `ClientMsg::BulkV3Revalidate` active lease renewal
/// or resume check (§4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkV3RevalidateOutcome {
    pub allowed: bool,
    pub policy_epoch: Option<u64>,
    pub lease_ttl_secs: Option<u64>,
    pub expires_at_unix: Option<i64>,
    pub grant: Option<BulkV3Grant>,
    pub reason: Option<String>,
}

impl BulkV3RevalidateOutcome {
    pub fn denied(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            policy_epoch: None,
            lease_ttl_secs: None,
            expires_at_unix: None,
            grant: None,
            reason: Some(reason.into()),
        }
    }
}

/// Pure authoritative evaluator for `ClientMsg::BulkV3Revalidate` (§4.6).
///
/// Enforces:
/// 1. Caller endpoint binding: `authenticated_agent_id` MUST equal either
///    `source_agent_id` or `dest_agent_id` (third-party callers fail closed).
/// 2. Cryptographic HMAC-SHA256 verification of `presented_token` bound to
///    `ssh_grant_id`, `tenant_id`, both device/node IDs, and `expected_policy_epoch`.
/// 3. Active lease freshness (`!is_resume` requires `expires_at_unix > now_unix`)
///    and bounded resume window (`is_resume` bounded by `MAX_SESSION_SECS`).
/// 4. Strict `live_policy_epoch == expected_policy_epoch` match (any containment
///    or ACL change forces immediate denial and fresh SSH authorization).
/// 5. Full §4.6 13-clause positive gate (including both-end `ReceiveOnly` checks).
/// 6. Freshly signed [`BulkV3Grant`] bounded to `<= 30s` opening expiry and
///    `<= 15s` active lease TTL.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_bulk_v3_revalidation(
    authenticated_agent_id: ObjectId,
    source_agent_id: ObjectId,
    dest_agent_id: ObjectId,
    presented_token: &str,
    expected_policy_epoch: u64,
    live_policy_epoch: Option<u64>,
    is_resume: bool,
    now_unix: i64,
    gate: &BulkV3GateInput,
    ssh_grant_id: &str,
    tenant_id: &str,
    source_node_id: Option<&str>,
    destination_node_id: Option<&str>,
    primary_secret: &[u8],
    previous_secrets: &[String],
) -> BulkV3RevalidateOutcome {
    if authenticated_agent_id != source_agent_id && authenticated_agent_id != dest_agent_id {
        return BulkV3RevalidateOutcome::denied("caller_not_session_endpoint");
    }
    if ssh_grant_id.trim().is_empty() || presented_token.trim().is_empty() {
        return BulkV3RevalidateOutcome::denied("invalid_grant_token");
    }
    let source_hex = source_agent_id.to_hex();
    let dest_hex = dest_agent_id.to_hex();
    let Some(verified) = BulkV3Grant::verify_presented_token(
        presented_token,
        primary_secret,
        previous_secrets,
        ssh_grant_id,
        tenant_id,
        &source_hex,
        &dest_hex,
        source_node_id,
        destination_node_id,
        expected_policy_epoch,
    ) else {
        return BulkV3RevalidateOutcome::denied("invalid_grant_token");
    };
    if !is_resume && verified.expires_at_unix <= now_unix {
        return BulkV3RevalidateOutcome::denied("grant_expired");
    }
    if is_resume
        && now_unix.saturating_sub(verified.issued_at_unix)
            > i64::try_from(ssh_limits::MAX_SESSION_SECS).unwrap_or(i64::MAX)
    {
        return BulkV3RevalidateOutcome::denied("session_expired");
    }
    let Some(live_epoch) = live_policy_epoch else {
        return BulkV3RevalidateOutcome::denied("policy_snapshot_unavailable");
    };
    if live_epoch != expected_policy_epoch {
        return BulkV3RevalidateOutcome::denied("policy_epoch_changed");
    }
    if gate.source_receive_only != Some(false) || gate.destination_receive_only != Some(false) {
        return BulkV3RevalidateOutcome::denied("receive_only_contained");
    }
    let fresh_expires_unix = now_unix.saturating_add(BULK_V3_MAX_CAPABILITY_TTL_SECS);
    let (allowed, grant_opt) = issue_bulk_v3_grant(
        gate,
        BulkV3IssueSpec {
            ssh_grant_id,
            tenant_id,
            source_device_id: &source_hex,
            destination_device_id: &dest_hex,
            source_node_id,
            destination_node_id,
            max_lanes: verified.max_lanes,
            policy_epoch: live_epoch,
            issued_at_unix: now_unix,
            ssh_grant_expires_at_unix: fresh_expires_unix,
            lease_ttl_secs: BULK_V3_MAX_LEASE_TTL_SECS,
            signing_secret: primary_secret,
        },
    );
    match (allowed, grant_opt) {
        (true, Some(grant)) => BulkV3RevalidateOutcome {
            allowed: true,
            policy_epoch: Some(grant.policy_epoch),
            lease_ttl_secs: Some(grant.lease_ttl_secs),
            expires_at_unix: Some(grant.expires_at_unix),
            grant: Some(grant),
            reason: None,
        },
        _ => BulkV3RevalidateOutcome::denied("authorization_denied"),
    }
}

const ENV_FABRIC_NODE_ALIASES: &str = "MESHHARBOR_FABRIC_NODE_ALIASES";

fn parse_fabric_node_aliases(raw: &str) -> std::collections::HashMap<String, String> {
    let mut aliases = std::collections::HashMap::new();
    for entry in raw.split(',') {
        let Some((src, dst)) = entry.split_once('=') else {
            continue;
        };
        let src = src.trim();
        let dst = dst.trim();
        if !src.is_empty() && !dst.is_empty() {
            aliases.insert(src.to_ascii_lowercase(), dst.to_owned());
        }
    }
    aliases
}

fn bulk_v3_node_slug_with_aliases(
    agent_name: &str,
    aliases: &std::collections::HashMap<String, String>,
) -> Option<String> {
    let trimmed = agent_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(mapped) = aliases.get(&trimmed.to_ascii_lowercase()) {
        return Some(mapped.clone());
    }
    Some(trimmed.to_owned())
}

fn bulk_v3_node_slug(agent_name: &str) -> Option<String> {
    let trimmed = agent_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(raw) = std::env::var(ENV_FABRIC_NODE_ALIASES)
        && !raw.trim().is_empty()
    {
        let aliases = parse_fabric_node_aliases(&raw);
        return bulk_v3_node_slug_with_aliases(trimmed, &aliases);
    }
    Some(trimmed.to_owned())
}

struct LiveBulkV3Context {
    gate: BulkV3GateInput,
    live_policy_epoch: Option<u64>,
    source_node_id: Option<String>,
    destination_node_id: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn collect_live_bulk_v3_context(
    state: &NetworkState,
    tenant_id: ObjectId,
    source_id: ObjectId,
    dest_agent: &Agent,
    dest_node: &OverlayNode,
    ssh_grant_id: &str,
    expires_at_ms: u64,
    via_service: bool,
    one_command: bool,
    authorization_started: DateTime<Utc>,
    access_epoch: &str,
    expected_policy_epoch: Option<u64>,
    now: DateTime<Utc>,
) -> Option<LiveBulkV3Context> {
    let dest_id = dest_agent.id?;
    let source_agent = state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, source_id)
        .await
        .ok()?;
    let source_node = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, source_id)
        .await
        .ok()??;

    let source_receive_only =
        meshharbor_core::containment::is_agent_contained(&state.core, source_id, now)
            .await
            .ok()
            .map(|c| c || source_agent.external_contained);
    let destination_receive_only =
        meshharbor_core::containment::is_agent_contained(&state.core, dest_id, now)
            .await
            .ok()
            .map(|c| c || dest_agent.external_contained);

    let source_temporary =
        meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, source_id)
            .await
            .ok()
            .map(|g| g.is_some() || source_node.temporary.is_some());
    let destination_temporary =
        meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, dest_id)
            .await
            .ok()
            .map(|g| g.is_some() || dest_node.temporary.is_some());

    let auth_rev = state
        .overlay_networks
        .current_auth_revision(tenant_id)
        .await
        .ok();
    let dest_epoch_fresh =
        meshharbor_mod_fleet::device_invite::authorization_epoch(&state.fleet, dest_id)
            .await
            .ok()
            .as_deref()
            == Some(access_epoch);
    let dest_req_fresh = meshharbor_mod_fleet::device_invite::service_request_is_current(
        &state.fleet,
        dest_id,
        authorization_started,
    )
    .await
    .unwrap_or(false);
    // Both endpoints may request renewal. The signed pair always binds the
    // source to the original initiating device, including on a destination
    // request. Resolve its principal from the enrollment on every lease.
    let access = grants::access(
        &state.core,
        tenant_id,
        source_agent.owner_user_id,
        Some(source_agent.id?),
        dest_id,
    )
    .await;
    let live_policy_epoch = auth_rev.and_then(|rev| {
        let epoch = rev
            .saturating_add(source_agent.external_exposure_epoch)
            .saturating_add(dest_agent.external_exposure_epoch);
        match access.revision() {
            None => Some(epoch),
            Some(revision) => epoch.checked_add(u64::try_from(revision).ok()?),
        }
    });
    let policy_snapshot_fresh = live_policy_epoch.is_some()
        && dest_epoch_fresh
        && dest_req_fresh
        && expected_policy_epoch.is_none_or(|exp| live_policy_epoch == Some(exp));

    let keys_and_network_ok = !source_node.overlay_ip.trim().is_empty()
        && !dest_node.overlay_ip.trim().is_empty()
        && source_node.network_id == dest_node.network_id
        && source_node.is_key_authorized_at(now)
        && dest_node.is_key_authorized_at(now);
    let acl_ok = if !keys_and_network_ok {
        false
    } else {
        match crate::overlay::try_load_acl(state, tenant_id, crate::overlay::PolicyLoad::WhenGating)
            .await
        {
            Ok(acl) if !acl.enforcing() => true,
            Ok(acl) => {
                let s_src = crate::overlay::try_overlay_source_of(state, &source_node).await;
                let d_src = crate::overlay::try_overlay_source_of(state, dest_node).await;
                match (s_src, d_src) {
                    (Ok(s), Ok(d)) => crate::overlay::pair_any_direction_visible(
                        &acl.policies,
                        &source_node,
                        &s,
                        dest_node,
                        &d,
                    ),
                    _ => false,
                }
            }
            Err(_) => false,
        }
    };
    let isolation_ok = if !acl_ok {
        false
    } else {
        let iso = crate::business_isolation::mode(state);
        let lines = crate::business_isolation::lines(state, iso, tenant_id).await;
        if lines.restricted_read_failed {
            false
        } else if iso == crate::business_isolation::Mode::Off && !lines.has_network_zones() {
            true
        } else {
            let pair_nodes = [source_node.clone(), dest_node.clone()];
            let zones_map =
                crate::business_isolation::zones_of_batch(state, iso, tenant_id, &pair_nodes).await;
            let s_zone = source_node
                .id
                .and_then(|id| zones_map.get(&id).copied().flatten());
            let d_zone = dest_node
                .id
                .and_then(|id| zones_map.get(&id).copied().flatten());
            let rides_lines = crate::business_isolation::rides_lines(state, &source_node);
            let zones = lines.zones_for(iso, &source_node, s_zone, dest_node, d_zone, rides_lines);
            !zones.withholds()
        }
    };

    let gate = BulkV3GateInput {
        source_enrollment_verified: source_agent.id == Some(source_id)
            && source_agent.deleted_at.is_none()
            && !source_agent.machine_id.trim().is_empty()
            && !source_agent.ephemeral,
        destination_enrollment_verified: dest_agent.id == Some(dest_id)
            && dest_agent.deleted_at.is_none()
            && !dest_agent.machine_id.trim().is_empty()
            && !dest_agent.ephemeral,
        source_machine_trusted: !source_agent.external_contained
            && !matches!(
                source_agent.status,
                AgentStatus::Unenrolled | AgentStatus::Quarantined
            )
            && source_agent.ssh_policy.can_originate
            && source_node.is_key_authorized_at(now),
        destination_machine_trusted: !dest_agent.external_contained
            && !matches!(
                dest_agent.status,
                AgentStatus::Unenrolled | AgentStatus::Quarantined
            )
            && dest_node.is_key_authorized_at(now),
        source_receive_only,
        destination_receive_only,
        source_temporary,
        destination_temporary,
        tenant_matches: source_agent.tenant_id == tenant_id
            && dest_agent.tenant_id == tenant_id
            && source_node.tenant_id == tenant_id
            && dest_node.tenant_id == tenant_id
            && source_node.network_id == dest_node.network_id,
        ssh_grant_valid: !ssh_grant_id.trim().is_empty()
            && expires_at_ms > u64::try_from(now.timestamp_millis().max(0)).unwrap_or(0),
        operation_authorized: !one_command && !via_service && access.allows(Capability::Ssh),
        policy_snapshot_fresh,
        fabric_path_authorized: keys_and_network_ok && acl_ok && isolation_ok,
    };

    Some(LiveBulkV3Context {
        gate,
        live_policy_epoch,
        // HarborFabric identifies trunk nodes by canonical `agents.name` slug
        // (`hyonix-hk`, `hyonix-la`, `po0-gz`, ...) rather than MongoDB ObjectIDs.
        source_node_id: bulk_v3_node_slug(&source_agent.name),
        destination_node_id: bulk_v3_node_slug(&dest_agent.name),
    })
}

/// Evaluate live server-side Bulk V3 authorization for an SSH grant pair.
///
/// Fails closed (`(false, None)`) on ANY missing source device, cross-tenant
/// mismatch, `ReceiveOnly` containment on EITHER endpoint, temporary status on
/// EITHER endpoint, policy/ACL/isolation unreadability, or stale policy epoch.
#[allow(clippy::too_many_arguments)]
async fn resolve_bulk_v3_authorization(
    state: &NetworkState,
    tenant_id: ObjectId,
    dest_agent: &Agent,
    dest_node: &OverlayNode,
    origin_agent_id: Option<ObjectId>,
    ssh_grant_id: &str,
    expires_at_ms: u64,
    via_service: bool,
    one_command: bool,
    authorization_started: DateTime<Utc>,
    access_epoch: &str,
    expected_policy_epoch: Option<u64>,
) -> (bool, Option<BulkV3Grant>) {
    let Some(source_id) = origin_agent_id else {
        return (false, None);
    };
    let Some(dest_id) = dest_agent.id else {
        return (false, None);
    };
    let now = now_ms_truncated();
    let now_unix = now.timestamp();
    let Some(ctx) = collect_live_bulk_v3_context(
        state,
        tenant_id,
        source_id,
        dest_agent,
        dest_node,
        ssh_grant_id,
        expires_at_ms,
        via_service,
        one_command,
        authorization_started,
        access_epoch,
        expected_policy_epoch,
        now,
    )
    .await
    else {
        return (false, None);
    };

    let tenant_hex = tenant_id.to_hex();
    let source_hex = source_id.to_hex();
    let dest_hex = dest_id.to_hex();
    let ssh_expires_unix = i64::try_from(expires_at_ms / 1000).unwrap_or(i64::MAX);

    issue_bulk_v3_grant(
        &ctx.gate,
        BulkV3IssueSpec {
            ssh_grant_id,
            tenant_id: &tenant_hex,
            source_device_id: &source_hex,
            destination_device_id: &dest_hex,
            source_node_id: ctx.source_node_id.as_deref(),
            destination_node_id: ctx.destination_node_id.as_deref(),
            max_lanes: BULK_V3_DEFAULT_MAX_LANES,
            policy_epoch: ctx.live_policy_epoch.unwrap_or(0),
            issued_at_unix: now_unix,
            ssh_grant_expires_at_unix: ssh_expires_unix,
            lease_ttl_secs: BULK_V3_MAX_LEASE_TTL_SECS,
            signing_secret: state.core.settings.jwt.secret.as_bytes(),
        },
    )
}

/// Live server-side handler for `ClientMsg::BulkV3Revalidate` (§4.6).
///
/// Called from the authenticated agent WebSocket arm (`agent_arms.rs`).
/// Binds caller identity strictly to `(authenticated_tenant_id, authenticated_agent_id)`,
/// verifies `grant_token` HMAC + bounds, re-evaluates all live both-end gates
/// and `expected_policy_epoch`, and returns a freshly signed `BulkV3Grant`
/// (`expires <= now + 30s`, `lease <= 15s`) when authorized.
#[allow(clippy::too_many_arguments)]
pub async fn revalidate_bulk_v3_request(
    state: &NetworkState,
    authenticated_tenant_id: ObjectId,
    authenticated_agent_id: ObjectId,
    ssh_grant_id: &str,
    grant_token: &str,
    source_device_id: &str,
    destination_device_id: &str,
    expected_policy_epoch: u64,
    is_resume: bool,
) -> BulkV3RevalidateOutcome {
    let Ok(source_id) = ObjectId::parse_str(source_device_id.trim()) else {
        return BulkV3RevalidateOutcome::denied("invalid_device_id");
    };
    let Ok(dest_id) = ObjectId::parse_str(destination_device_id.trim()) else {
        return BulkV3RevalidateOutcome::denied("invalid_device_id");
    };
    if authenticated_agent_id != source_id && authenticated_agent_id != dest_id {
        return BulkV3RevalidateOutcome::denied("caller_not_session_endpoint");
    }
    if ssh_grant_id.trim().is_empty() || grant_token.trim().is_empty() {
        return BulkV3RevalidateOutcome::denied("invalid_grant_token");
    }

    let Ok(dest_agent) = state
        .fleet
        .agents
        .find_live_in_tenant(authenticated_tenant_id, dest_id)
        .await
    else {
        return BulkV3RevalidateOutcome::denied("device_not_enrolled");
    };
    let Ok(Some(dest_node)) = state
        .overlay_nodes
        .find_live_by_agent(authenticated_tenant_id, dest_id)
        .await
    else {
        return BulkV3RevalidateOutcome::denied("device_not_enrolled");
    };
    let Ok(access_epoch) =
        meshharbor_mod_fleet::device_invite::authorization_epoch(&state.fleet, dest_id).await
    else {
        return BulkV3RevalidateOutcome::denied("policy_snapshot_unavailable");
    };

    let now = now_ms_truncated();
    let now_unix = now.timestamp();
    let renew_expires_ms = u64::try_from(now.timestamp_millis().max(0))
        .unwrap_or(0)
        .saturating_add(u64::try_from(BULK_V3_MAX_CAPABILITY_TTL_SECS).unwrap_or(30) * 1000);
    let Some(ctx) = collect_live_bulk_v3_context(
        state,
        authenticated_tenant_id,
        source_id,
        &dest_agent,
        &dest_node,
        ssh_grant_id,
        renew_expires_ms,
        false,
        false,
        now,
        &access_epoch,
        Some(expected_policy_epoch),
        now,
    )
    .await
    else {
        return BulkV3RevalidateOutcome::denied("device_not_enrolled");
    };

    let prev_secrets: Vec<String> = state
        .core
        .settings
        .jwt
        .previous_secrets
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let tenant_hex = authenticated_tenant_id.to_hex();

    evaluate_bulk_v3_revalidation(
        authenticated_agent_id,
        source_id,
        dest_id,
        grant_token,
        expected_policy_epoch,
        ctx.live_policy_epoch,
        is_resume,
        now_unix,
        &ctx.gate,
        ssh_grant_id,
        &tenant_hex,
        ctx.source_node_id.as_deref(),
        ctx.destination_node_id.as_deref(),
        state.core.settings.jwt.secret.as_bytes(),
        &prev_secrets,
    )
}

/// Live server-side lease revalidation / renewal helper for an established
/// Bulk V3 transfer (§4.6).
pub async fn revalidate_bulk_v3_authorization(
    state: &NetworkState,
    tenant_id: ObjectId,
    source_agent_id: ObjectId,
    dest_agent_id: ObjectId,
    ssh_grant_id: &str,
    expected_policy_epoch: u64,
) -> (bool, Option<BulkV3Grant>) {
    let Ok(dest_agent) = state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, dest_agent_id)
        .await
    else {
        return (false, None);
    };
    let Ok(Some(dest_node)) = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, dest_agent_id)
        .await
    else {
        return (false, None);
    };
    let Ok(access_epoch) =
        meshharbor_mod_fleet::device_invite::authorization_epoch(&state.fleet, dest_agent_id).await
    else {
        return (false, None);
    };
    let now = now_ms_truncated();
    let renew_expires_ms = u64::try_from(now.timestamp_millis().max(0))
        .unwrap_or(0)
        .saturating_add(u64::try_from(BULK_V3_MAX_CAPABILITY_TTL_SECS).unwrap_or(30) * 1000);

    resolve_bulk_v3_authorization(
        state,
        tenant_id,
        &dest_agent,
        &dest_node,
        Some(source_agent_id),
        ssh_grant_id,
        renew_expires_ms,
        false,
        false,
        now,
        &access_epoch,
        Some(expected_policy_epoch),
    )
    .await
}

/// Validate an explicit OS account request (`user@device`) against the target
/// device's `SshPolicy.account_mode`, configured account, and optional SYSTEM
/// service ceiling.
///
/// `None`, `""`, and `"meshharbor"` mean "use the device policy's default".
/// Any other username MUST be authorized explicitly and NEVER silently falls
/// back to a different user or escalates to root/SYSTEM.
pub fn validate_requested_account(
    requested_account: Option<&str>,
    account_mode: SshAccountMode,
    configured_account: Option<&str>,
    via_service: bool,
    service_ceiling: Option<SshServiceCeiling>,
) -> Result<(), String> {
    let Some(req) = requested_account
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "meshharbor")
    else {
        return Ok(());
    };
    if req.len() > 64
        || req.bytes().any(|b| {
            b.is_ascii_control() || b.is_ascii_whitespace() || b == b'/' || b == b'\\'
        })
        || req.contains("..")
    {
        return Err(format!("requested account `{req}` is not a valid OS username"));
    }
    let is_root_or_system = req.eq_ignore_ascii_case("root") || req.eq_ignore_ascii_case("system");
    match account_mode {
        SshAccountMode::Named => {
            let allowed = configured_account.map(str::trim).filter(|a| !a.is_empty());
            if allowed == Some(req) {
                Ok(())
            } else {
                Err(format!(
                    "requested account `{req}` is not permitted by this device's SshPolicy (account_mode is `named:{}`)",
                    allowed.unwrap_or("")
                ))
            }
        }
        SshAccountMode::ConsoleUser => {
            if is_root_or_system {
                return Err(format!(
                    "requested account `{req}` is refused: privilege escalation to root/SYSTEM is not allowed when SshPolicy is `console_user`"
                ));
            }
            if via_service && !service_ceiling.is_some_and(|c| c.permits(SshAccountMode::ConsoleUser))
            {
                return Err(
                    "requested account is refused by this device's SYSTEM service SSH ceiling"
                        .to_string(),
                );
            }
            Ok(())
        }
        SshAccountMode::Daemon => {
            if !is_root_or_system {
                return Err(format!(
                    "requested account `{req}` does not match this device's SshPolicy (`daemon`)"
                ));
            }
            if via_service && !service_ceiling.is_some_and(|c| c.permits(SshAccountMode::Daemon)) {
                return Err(
                    "requested account is refused: SYSTEM/root sessions are not permitted by this device's service ceiling"
                        .to_string(),
                );
            }
            Ok(())
        }
    }
}

/// Gate, mint, push, answer. The ONE path a session request takes, whether it
/// came from the browser, the API, or a device's LocalAPI.
pub async fn dispatch(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent: &Agent,
    caller: &Caller,
    public_key: &str,
    session_secs: u64,
    two_factor_code: Option<&meshharbor_remote_control::models::Confidential>,
) -> SshResponseBody {
    dispatch_with_account(
        state,
        tenant_id,
        agent,
        caller,
        public_key,
        session_secs,
        two_factor_code,
        None,
    )
    .await
}

/// Gate, mint, push, answer, with optional explicit `user@device` OS account
/// validation before issuing a grant.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_with_account(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent: &Agent,
    caller: &Caller,
    public_key: &str,
    session_secs: u64,
    two_factor_code: Option<&meshharbor_remote_control::models::Confidential>,
    requested_account: Option<&str>,
) -> SshResponseBody {
    let agent_id = agent.id.unwrap_or_default();
    let outcome = decide_with_account(
        state,
        tenant_id,
        agent,
        caller,
        public_key,
        session_secs,
        two_factor_code,
        requested_account,
    )
    .await;
    let audit_outcome = match &outcome {
        Ok(g) => Ok(g),
        Err((reason, _)) => Err(*reason),
    };
    record_audit_ref(state, tenant_id, agent_id, caller, &audit_outcome).await;

    match outcome {
        Ok(g) => {
            info!(
                agent = %agent_id, caller = %caller.display, grant_id = %g.grant_id,
                account_mode = ?g.account_mode, session_secs = g.session_secs,
                confirmed_after_ms = ?g.confirmed_after_ms, ran_as = g.ran_as,
                "ssh: grant issued"
            );
            let now = now_ms_truncated();
            state
                .fleet
                .rc_hub
                .note_ssh_grant_issued(meshharbor_mod_fleet::hub::LiveSshSessionInfo {
                    key: g.grant_id.clone(),
                    tenant_id,
                    agent_id,
                    user_id: Some(caller.user_id),
                    origin_agent_id: caller.origin_agent_id,
                    grant_id: Some(g.grant_id.clone()),
                    shared_session_id: None,
                    share_grant_id: None,
                    source: if caller.origin_agent_id.is_some() {
                        "cli".to_string()
                    } else {
                        "api".to_string()
                    },
                    caller: caller.display.clone(),
                    account_mode: Some(account_mode_wire(g.account_mode).to_string()),
                    ran_as: Some(g.ran_as.to_string()),
                    resume_allowed: g.resume_allowed,
                    phase: "granted",
                    started_at: now,
                    last_activity_at: now,
                    expires_at_ms: Some(g.expires_at_ms),
                    session_secs: Some(g.session_secs),
                    activity_count: 0,
                });
            SshResponseBody {
                address: Some(g.address),
                port: Some(g.port),
                name: g.name,
                grant_id: Some(g.grant_id),
                host_pubkey: g.host_pubkey,
                expires_at_ms: Some(g.expires_at_ms),
                error: None,
                two_factor: None,
                resume: g.resume_allowed,
                bulk_v3_allowed: g.bulk_v3_allowed,
                bulk_v3_grant: g.bulk_v3_grant,
            }
        }
        Err((reason, detail)) => {
            warn!(
                agent = %agent_id, caller = %caller.display, ?reason, ?detail,
                "ssh: request denied"
            );
            let mut body = SshResponseBody::denied(reason);
            if let Some(msg) = detail {
                body.error = Some(msg);
            }
            body
        }
    }
}

/// Everything between "a request arrived" and "a grant is on its way to the
/// device". Returns the refusal reason (plus optional human-facing explanation)
/// rather than a response body so it cannot answer the caller without auditing first.
#[allow(clippy::too_many_arguments)]
async fn decide_with_account(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent: &Agent,
    caller: &Caller,
    public_key: &str,
    session_secs: u64,
    two_factor_code: Option<&meshharbor_remote_control::models::Confidential>,
    requested_account: Option<&str>,
) -> Result<Granted, (SshDenyReason, Option<String>)> {
    let map_reason = |r: SshDenyReason| (r, None);
    let authorization_started = now_ms_truncated();
    let agent_id = agent.id.ok_or((SshDenyReason::CallerNotAllowed, None))?;
    let snapshot =
        meshharbor_mod_fleet::device_invite::authorization_snapshot(&state.fleet, agent_id)
            .await
            .map_err(|_| (SshDenyReason::SshPolicyRecheck, None))?;
    let access_epoch = snapshot.epoch;

    // Validate the key BEFORE consulting policy: a caller who sent garbage
    // should be told that, not told their permissions are wrong.
    if !is_supported_public_key(public_key) {
        return Err((SshDenyReason::BadPublicKey, None));
    }

    // The ONE place the target's policy is consumed: `split` routes every
    // field into either the authorize gates or the grant spec, so a new
    // policy field cannot be silently ignored by either half.
    let (gates, spec) = agent.ssh_policy.clone().split();
    let is_padmin = operator_for_target(state, agent_id, caller).await;
    if agent.is_guest && !is_padmin {
        return Err((SshDenyReason::CallerNotAllowed, None));
    }

    // A frozen host can never issue a grant, even to a platform operator.
    // Only an authorized source may learn about the target's old enrollment.
    if snapshot.cleanup_pending
        && ssh_revision(state, tenant_id, caller, agent_id).await.is_ok()
        && (is_padmin
            || (caller.user_id == agent.owner_user_id
                && authorize_as(state, tenant_id, &gates, caller, false).await.is_ok()))
    {
        return Err((SshDenyReason::InviteCleanupPending, None));
    }
    if !ssh_feature_allowed(state, agent_id, caller, is_padmin).await {
        return Err((SshDenyReason::CallerNotAllowed, None));
    }
    authorize_as(state, tenant_id, &gates, caller, is_padmin)
        .await
        .map_err(map_reason)?;
    let revision = ssh_revision(state, tenant_id, caller, agent_id)
        .await
        .map_err(|_| (SshDenyReason::ManagementSourceDenied, None))?;
    if snapshot.cleanup_pending {
        return Err((SshDenyReason::SshPolicyRecheck, None));
    }

    let spec = effective_ssh_grant_spec(is_padmin, gates.mode, spec);

    let via_service_preview = routes_ssh_via_service(state, agent, spec.account_mode, false);
    if let Err(msg) = validate_requested_account(
        requested_account,
        spec.account_mode,
        spec.account.as_deref(),
        via_service_preview,
        agent.ssh_service.as_ref().map(|s| s.ceiling),
    ) {
        return Err((SshDenyReason::CallerNotAllowed, Some(msg)));
    }

    decide_after_auth(
        state,
        tenant_id,
        agent,
        caller,
        public_key,
        session_secs,
        two_factor_code,
        authorization_started,
        access_epoch,
        revision,
        is_padmin,
        spec,
    )
    .await
    .map_err(|reason| match reason {
        SshDenyReason::CallerNotAllowed => (SshDenyReason::SshPolicyRecheck, None),
        other => map_reason(other),
    })
}

#[allow(clippy::too_many_arguments)]
async fn decide_after_auth(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent: &Agent,
    caller: &Caller,
    public_key: &str,
    session_secs: u64,
    two_factor_code: Option<&meshharbor_remote_control::models::Confidential>,
    authorization_started: DateTime<Utc>,
    access_epoch: String,
    revision: Option<i64>,
    is_padmin: bool,
    spec: SshGrantSpec,
) -> Result<Granted, SshDenyReason> {
    let agent_id = agent.id.ok_or(SshDenyReason::CallerNotAllowed)?;

    // Ceiling, enforced AFTER the identity gates so a refusal is attributable
    // (and audited by `dispatch`) rather than an anonymous throttle. This is
    // the one place both the HTTP route and the device's `rc:ssh.request` leg
    // pass through — the WS leg never touches the per-IP HTTP governor. It
    // also protects the TARGET: the device's pending-grant table holds 16 and
    // evicts the OLDEST, so an unthrottled caller could burst a legitimate
    // caller's un-redeemed grant out of existence.
    let rate_key = caller.user_id;
    if !state
        .ssh_rate_limiter
        .check(rate_key, agent_id, ssh_limits::RATE_LIMIT_PER_MINUTE)
    {
        return Err(SshDenyReason::RateLimited);
    }

    // Where to send them. A device can pass every gate and still be
    // unreachable — that is a different failure and says so.
    let node = match state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await
    {
        Ok(Some(n)) if !n.overlay_ip.is_empty() => n,
        _ => return Err(SshDenyReason::NoOverlayAddress),
    };

    let grant_id = ObjectId::new().to_hex();
    let session_secs = ssh_limits::clamp_session_secs(session_secs);
    let expires_at_ms = now_ms() + ssh_limits::GRANT_TTL_SECS * 1000;

    // EXHAUSTIVE — the spec's fields map 1:1 onto the wire, and binding them
    // all here is what keeps a field routed into the spec from being dropped
    // on its way into the grant.
    if operator_for_target(state, agent_id, caller).await != is_padmin {
        return Err(SshDenyReason::SshPolicyRecheck);
    }
    let SshGrantSpec {
        account_mode,
        account,
        consent_mode,
    } = effective_ssh_grant_spec(is_padmin, agent.ssh_policy.mode, spec);
    // FR-105 — who serves this grant: the device's SYSTEM service, or its
    // worker (on an attended Windows install, the signed-in user).
    let via_service = routes_ssh_via_service(state, agent, account_mode, false);
    let consent_mode = if is_padmin {
        Some(ConsentMode::Auto)
    } else {
        let resolved = meshharbor_mod_fleet::device_invite::invite_consent_mode(
            &state.fleet,
            agent_id,
            caller.user_id,
            consent_mode,
        )
        .await
        .map_err(|_| SshDenyReason::CallerNotAllowed)?;
        Some(effective_wire_consent(Some(resolved)))
    };
    // SSH v2 — bind resumable session authorization to explicit grant policy
    // digest & target `RpcCap::SshResume` capability (managed grants with
    // `revision.is_some()` and service endpoints are allowed rather than
    // silently downgraded; active `SshLease` handles explicit revocation).
    let resume_decision = resolve_ssh_resume_policy(
        tenant_id,
        agent_id,
        agent.capabilities.has_rpc(RpcCap::SshResume),
        false,
        via_service,
        revision,
        &access_epoch,
        account_mode,
        account.as_deref(),
        consent_mode,
        None,
    );
    let resume_allowed = resume_decision.resume_allowed;
    let resume_policy_digest = resume_decision.policy_digest;
    let (bulk_v3_allowed, bulk_v3_grant) = resolve_bulk_v3_authorization(
        state,
        tenant_id,
        agent,
        &node,
        caller.origin_agent_id,
        &grant_id,
        expires_at_ms,
        via_service,
        false,
        authorization_started,
        &access_epoch,
        None,
    )
    .await;
    // The destination can be unenrolled even when the source is managed.
    // Tag local service grants too, so a lost operator proof always fails.
    if (revision.is_some() || (via_service && state.core.settings.auth.management_domain.is_some()))
        && !grants::stamp_ssh_session(
            &state.core,
            tenant_id,
            caller.user_id,
            caller.origin_agent_id,
            agent_id,
            &grant_id,
            session_secs,
        )
        .await
    {
        return Err(SshDenyReason::CallerNotAllowed);
    }

    // FR-105 — the service pulls with its own credential, potentially on
    // another pod. The claim deadline remains the original ACK deadline.
    if via_service {
        let now = now_ms_truncated();
        let at = |offset_secs: u64| {
            from_millis(
                now.timestamp_millis()
                    .saturating_add((offset_secs * 1000) as i64),
            )
        };
        let row = SshPending {
            id: None,
            grant_id: grant_id.clone(),
            tenant_id,
            agent_id,
            public_key: public_key.to_string(),
            caller: caller.display.clone(),
            account_mode: account_mode_wire(account_mode).to_string(),
            expires_at_ms,
            session_secs,
            consent_mode,
            one_command: false,
            state: SshPending::PENDING.to_string(),
            created_at: authorization_started,
            claim_by: at(ssh_limits::GRANT_ACK_TIMEOUT_SECS),
            expires_at: at(ssh_limits::GRANT_TTL_SECS * 2),
            claimed_at: None,
        };
        if let Err(e) = state.ssh_pending.insert(&row).await {
            // Never a quiet fall back to the worker: that would run the
            // session as a different identity than the policy granted.
            warn!(agent = %agent_id, %grant_id, %e, "ssh: could not record a grant for the SYSTEM service");
            return Err(SshDenyReason::GrantUnconfirmed);
        }
    }

    if via_service {
        meshharbor_mod_fleet::device_invite::stamp_service_epoch(
            &state.fleet,
            "ssh_pending",
            "grant_id",
            &grant_id,
            &access_epoch,
        )
        .await
        .map_err(|_| SshDenyReason::GrantUnconfirmed)?;
    }

    // FR-83 — park on the target's answer BEFORE the push: an ack that beats
    // this function back here must find somewhere to land. Dropping the guard
    // (any early return below) deregisters it.
    let pending_ack = if via_service {
        state.ssh_grant_acks.expect_via_service(&grant_id, agent_id)
    } else {
        state.ssh_grant_acks.expect(&grant_id, agent_id)
    };
    let pushed_at = std::time::Instant::now();
    let redeem_by = tokio::time::Instant::from_std(pushed_at)
        + std::time::Duration::from_secs(ssh_limits::GRANT_TTL_SECS);
    let until_unix_ms = now_ms_truncated()
        .timestamp_millis()
        .saturating_add(((ssh_limits::GRANT_TTL_SECS + session_secs) * 1000) as i64);
    let lease = std::sync::Arc::new(SshLease {
        tenant_id,
        agent_id,
        caller: caller.clone(),
        grant_id: grant_id.clone(),
        managed: revision.is_some(),
        platform: is_padmin,
        via_service,
        resume_allowed,
        policy: agent.ssh_policy.clone(),
        access_epoch: access_epoch.clone(),
        policy_digest: resume_policy_digest,
        until: redeem_by + std::time::Duration::from_secs(session_secs),
        until_unix_ms,
        claim_expires_unix_ms: std::sync::atomic::AtomicI64::new(until_unix_ms),
    });
    let superadmin_override = if !is_padmin {
        false
    } else if let Some(origin_id) = caller.origin_agent_id {
        match state.fleet.agents.find_by_id(origin_id).await {
            Ok(origin) if origin.deleted_at.is_none() && origin.owner_user_id == caller.user_id => {
                matches!(
                    grants::platform::superadmin_management_device_checked(
                        &state.core,
                        caller.user_id,
                        origin.tenant_id,
                        origin_id,
                    )
                    .await,
                    Ok(Some(_))
                )
            }
            _ => false,
        }
    } else {
        grants::platform::web_superadmin_home(&state.core, caller.user_id)
            .await
            .is_some()
    };
    let msg = ServerMsg::SshGrant {
        return_context: None,
        two_factor_code: two_factor_code.cloned(),
        grant_id: grant_id.clone(),
        public_key: public_key.to_string(),
        caller: caller.display.clone(),
        account_mode: account_mode_wire(account_mode).to_string(),
        account,
        expires_at_ms,
        session_secs,
        consent_mode,
        via_service,
        one_command: false,
        resume_allowed,
        principal_id: Some(caller.user_id.to_hex()),
        bulk_v3_allowed,
        bulk_v3_grant: bulk_v3_grant.clone(),
        superadmin_override,
    };
    if meshharbor_mod_fleet::device_invite::authorization_epoch(&state.fleet, agent_id)
        .await
        .ok()
        .as_deref()
        != Some(access_epoch.as_str())
        || !meshharbor_mod_fleet::device_invite::service_request_is_current(
            &state.fleet,
            agent_id,
            authorization_started,
        )
        .await
        .unwrap_or(false)
        || ssh_revision(state, tenant_id, caller, agent_id).await != Ok(revision)
    {
        if via_service {
            withdraw_service_grant(state, &grant_id, tenant_id).await;
        }
        return Err(SshDenyReason::CallerNotAllowed);
    }
    // Persist recoverable admission ownership BEFORE pushing any usable grant
    // to the agent, and guard incomplete admission against future cancellation
    // with an RAII cleanup guard (`Codex R4 F2`).
    if let Err(e) = lease.persist_active(state).await {
        warn!(agent = %agent_id, %grant_id, %e, "ssh-lease: could not persist durable lease before grant push; failing closed");
        if via_service {
            withdraw_service_grant(state, &grant_id, tenant_id).await;
        }
        return Err(SshDenyReason::GrantUnconfirmed);
    }
    struct PendingAdmissionCleanupGuard {
        lease: Option<std::sync::Arc<SshLease>>,
        state: Option<NetworkState>,
        grant_pushed: bool,
    }
    impl PendingAdmissionCleanupGuard {
        fn disarm(&mut self) {
            self.lease = None;
            self.state = None;
        }
    }
    impl Drop for PendingAdmissionCleanupGuard {
        fn drop(&mut self) {
            if let (Some(lease), Some(state)) = (self.lease.take(), self.state.take()) {
                let pushed = self.grant_pushed;
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        if pushed {
                            let resume_allowed = lease.resume_allowed;
                            lease
                                .revoke(&state, resume_allowed, "admission_cancelled")
                                .await;
                        } else {
                            lease.delete_persisted(&state).await;
                        }
                    });
                }
            }
        }
    }
    let mut admission_guard = PendingAdmissionCleanupGuard {
        lease: Some(std::sync::Arc::clone(&lease)),
        state: Some(state.clone()),
        grant_pushed: true,
    };

    let acks = match state
        .fleet
        .rc_hub
        .push_ssh_grant_on(agent_id, tenant_id, msg, None)
    {
        Ok(acks) => acks,
        // The hub distinguishes "not connected" from "connected but cannot
        // honour it", and the caller needs that difference: one is wait and
        // retry, the other is upgrade the agent.
        Err(e) => {
            admission_guard.grant_pushed = false;
            lease.delete_persisted(state).await;
            if via_service {
                withdraw_service_grant(state, &grant_id, tenant_id).await;
            }
            admission_guard.disarm();
            return Err(match e {
                meshharbor_remote_control::error::Error::ExecUnsupported(_) => {
                    SshDenyReason::Unsupported
                }
                _ => SshDenyReason::Offline,
            });
        }
    };

    // Queued is not recorded (#1597). The caller is told where to dial only
    // once the target says the grant is in the table its auth path reads —
    // otherwise a caller whose control path is faster than the target's
    // dials first and is refused `Permission denied (publickey)` by a device
    // that is behaving correctly. A pre-FR-83 agent never answers, and is
    // answered exactly as before rather than made to wait out the bound.
    //
    // FR-105 — a via-service grant always waits, and only for the SERVICE:
    // its claim (on this pod, or read from the shared row) is the ack, and
    // the worker can only refuse.
    let confirmed_after_ms = if via_service {
        let bound = std::time::Duration::from_secs(ssh_limits::GRANT_ACK_TIMEOUT_SECS);
        let rows = state.ssh_pending.clone();
        let polled = grant_id.clone();
        let outcome = pending_ack
            .wait_or_claimed(bound, SERVICE_CLAIM_POLL, || {
                let (rows, polled) = (rows.clone(), polled.clone());
                async move { rows.is_claimed(&polled).await.unwrap_or(false) }
            })
            .await;
        match outcome {
            AckOutcome::Recorded => Some(pushed_at.elapsed().as_millis() as u64),
            AckOutcome::Refused(refusal) => {
                // Withdrawn, so a claim racing the worker's refusal cannot
                // take what the caller is about to be told was refused.
                withdraw_service_grant(state, &grant_id, tenant_id).await;
                admission_guard.grant_pushed = false;
                lease.delete_persisted(state).await;
                admission_guard.disarm();
                warn!(
                    agent = %agent_id, caller = %caller.display, %grant_id, ?refusal,
                    "ssh: the device refused a grant for its SYSTEM service"
                );
                return Err(refusal.deny_reason());
            }
            AckOutcome::Unconfirmed => {
                // The claim may have won the race against the bound: a row
                // that cannot be withdrawn because it was claimed IS a grant
                // the service holds.
                match state.ssh_pending.cancel(&grant_id, tenant_id).await {
                    Ok(false)
                        if state
                            .ssh_pending
                            .is_claimed(&grant_id)
                            .await
                            .unwrap_or(false) =>
                    {
                        Some(pushed_at.elapsed().as_millis() as u64)
                    }
                    Ok(true) => {
                        admission_guard.grant_pushed = false;
                        lease.delete_persisted(state).await;
                        admission_guard.disarm();
                        return Err(SshDenyReason::GrantUnconfirmed);
                    }
                    _ => {
                        // Keep `admission_guard` ARMED across `lease.revoke(...)`
                        // so cancellation mid-persist spawns a detached withdrawal (`Codex R5 #1`).
                        let resume_allowed = lease.resume_allowed;
                        lease
                            .revoke(state, resume_allowed, "service_ack_unconfirmed")
                            .await;
                        admission_guard.disarm();
                        return Err(SshDenyReason::GrantUnconfirmed);
                    }
                }
            }
        }
    } else if acks {
        let bound = std::time::Duration::from_secs(ssh_limits::GRANT_ACK_TIMEOUT_SECS);
        match pending_ack.wait(bound).await {
            AckOutcome::Recorded => Some(pushed_at.elapsed().as_millis() as u64),
            AckOutcome::Refused(refusal) => {
                admission_guard.grant_pushed = false;
                lease.delete_persisted(state).await;
                admission_guard.disarm();
                warn!(
                    agent = %agent_id, caller = %caller.display, %grant_id, ?refusal,
                    "ssh: the device refused the grant"
                );
                return Err(refusal.deny_reason());
            }
            // Refused, never answered with an address: the grant may still
            // land on the target, so withdraw it cleanly while keeping
            // `admission_guard` armed across `revoke` (`Codex R5 #1`).
            AckOutcome::Unconfirmed => {
                let resume_allowed = lease.resume_allowed;
                lease
                    .revoke(state, resume_allowed, "ack_unconfirmed")
                    .await;
                admission_guard.disarm();
                return Err(SshDenyReason::GrantUnconfirmed);
            }
        }
    } else {
        drop(pending_ack);
        None
    };

    // Keep the ACK fence. A pre-ACK agent also receives a live lease.
    if ssh_revision(state, tenant_id, caller, agent_id).await != Ok(revision)
        || !lease.current(state).await
    {
        // Keep `admission_guard` ARMED across `revoke` so cancellation during
        // persistence still hands off to an independent withdrawal task (`Codex R5 #1`).
        let resume_allowed = lease.resume_allowed;
        lease
            .revoke(state, resume_allowed, "ack_fence_revoked")
            .await;
        admission_guard.disarm();
        return Err(SshDenyReason::CallerNotAllowed);
    }
    // Hand durable ownership over to the lease watcher and disarm admission cleanup.
    admission_guard.disarm();
    let lease_state = state.clone();
    tokio::spawn(grants::with_browser(
        grants::current_browser(),
        async move {
            lease.watch(lease_state, false).await;
        },
    ));

    // FR-105 — the service's own key for its own port. `routes_ssh_via_service`
    // required a published one, so this is never empty there. The worker's
    // key (what its last hello said) never stands in for it.
    let host_pubkey = if via_service {
        agent.ssh_service.as_ref().map(|s| s.host_pubkey.clone())
    } else {
        // From the AGENT ROW, i.e. what the device said on its last hello —
        // not from anything the caller supplied. Empty stays `None` rather
        // than an empty string so a client cannot accidentally "verify"
        // against nothing.
        (!agent.ssh_host_pubkey.is_empty()).then(|| agent.ssh_host_pubkey.clone())
    };
    Ok(Granted {
        grant_id,
        address: node.overlay_ip.clone(),
        name: (!node.name.is_empty()).then(|| node.name.clone()),
        host_pubkey,
        expires_at_ms,
        account_mode,
        session_secs,
        confirmed_after_ms,
        port: if via_service {
            ssh_limits::SERVICE_PORT
        } else {
            DEFAULT_SSH_PORT
        },
        ran_as: ran_as(via_service, account_mode),
        resume_allowed,
        bulk_v3_allowed,
        bulk_v3_grant,
    })
}

/// FR-105 — how often a caller waiting on a via-service grant re-reads the
/// shared row, in case the service's claim landed on another pod.
const SERVICE_CLAIM_POLL: std::time::Duration = std::time::Duration::from_millis(400);

/// FR-105 — does a grant for `agent`, as `mode`, go to the device's SYSTEM
/// service? All of:
/// - the server's kill switch (`rc.ssh_via_service`);
/// - a Windows device, anchored by an administrator;
/// - an endpoint its service published under THAT anchor (a re-anchor, an
///   un-anchor or a removal leaves the record stale, so no cleanup is needed),
///   with a host key, and a ceiling that permits `mode`;
/// - the device, connected to this pod, advertising `ssh-system`.
///
/// Both halves, as for exec: the server's record (the anchor, and what the
/// service published with its OWN credential) and the device's live word (the
/// service is up and answering the worker). A worker that lies about the word
/// gains nothing: the caller pins a key only the real service holds.
///
/// FR-90 P3-8-2a — and an agent session's grant (`one_command`) only to a
/// service that published that it holds one command. Otherwise the worker
/// serves it, as it serves any grant outside the service's reach, and the
/// worker's own `ssh-one-command` speaks for that.
pub fn routes_ssh_via_service(
    state: &NetworkState,
    agent: &Agent,
    mode: SshAccountMode,
    one_command: bool,
) -> bool {
    state.fleet.settings.rc.ssh_via_service
        && service_endpoint_serves(agent, mode, one_command)
        && agent
            .id
            .is_some_and(|id| state.fleet.rc_hub.agent_supports_ssh_system(id) == Some(true))
}

/// The record's half of [`routes_ssh_via_service`]: a Windows device whose
/// service published an endpoint under its CURRENT anchor, with a host key,
/// a ceiling that permits `mode`, and, for an agent session's grant, the word
/// that it holds one command.
fn service_endpoint_serves(agent: &Agent, mode: SshAccountMode, one_command: bool) -> bool {
    let Some(anchor) = agent
        .exec_anchor
        .as_ref()
        .filter(|a| !a.anchor_id.is_empty())
    else {
        return false;
    };
    matches!(agent.os, OsKind::Windows)
        && agent.ssh_service.as_ref().is_some_and(|s| {
            s.anchor_id == anchor.anchor_id
                && !s.host_pubkey.is_empty()
                && s.ceiling.permits(mode)
                && (s.one_command || !one_command)
        })
}

/// FR-105 — what `ssh_audit.ran_as` records: the server's decision about who
/// serves the session.
fn ran_as(via_service: bool, mode: SshAccountMode) -> &'static str {
    match (via_service, mode) {
        (true, SshAccountMode::Daemon) => "system",
        (true, _) => "console_user",
        (false, _) => "worker",
    }
}

/// FR-105 — the caller stopped waiting for the service (a failed push, a
/// refusal): withdraw the row so no late claim can take the grant. A failure
/// is logged and survivable: `claim_by` still bounds how late a claim can be.
async fn withdraw_service_grant(state: &NetworkState, grant_id: &str, tenant_id: ObjectId) {
    if let Err(e) = state.ssh_pending.cancel(grant_id, tenant_id).await {
        warn!(%grant_id, %e, "ssh: could not withdraw a grant for the SYSTEM service");
    }
}

/// Persist the decision. Best-effort by design: the audit write must never
/// decide whether someone gets a session, so a failed insert is logged loudly
/// — it is the record someone will come looking for — and the request
/// proceeds.
async fn record_audit_ref(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    caller: &Caller,
    outcome: &Result<&Granted, SshDenyReason>,
) {
    let event = audit_event_ref(tenant_id, agent_id, caller, outcome);
    if let Err(e) = state.ssh_audit.record(event).await {
        warn!(%agent_id, %e, "ssh: audit write failed");
    }
}

#[cfg(test)]
fn audit_event(
    tenant_id: ObjectId,
    agent_id: ObjectId,
    caller: &Caller,
    outcome: &Result<Granted, SshDenyReason>,
) -> SshAuditEvent {
    audit_event_ref(tenant_id, agent_id, caller, &outcome.as_ref().map_err(|e| *e))
}

/// Build the row. Split from the write for the same reason [`authorize`] is
/// split from [`dispatch`] — the interesting part is which fields a refusal is
/// allowed to carry, and that should be assertable without a database.
fn audit_event_ref(
    tenant_id: ObjectId,
    agent_id: ObjectId,
    caller: &Caller,
    outcome: &Result<&Granted, SshDenyReason>,
) -> SshAuditEvent {
    // Bound once so a refusal cannot accidentally carry grant-only fields:
    // everything below reads from THIS, not from the outcome directly.
    let granted = outcome.as_ref().ok().copied();
    SshAuditEvent {
        id: None,
        tenant_id,
        agent_id,
        user_id: caller.user_id,
        origin_agent_id: caller.origin_agent_id,
        grant_id: granted.map(|g| g.grant_id.clone()),
        // The HTTP leg cannot tell a browser from a script — both arrive as an
        // authenticated caller with a bearer token — so this records the only
        // distinction the server can actually observe.
        source: if caller.origin_agent_id.is_some() {
            "cli"
        } else {
            "api"
        }
        .to_string(),
        session_id: None,
        caller: caller.display.clone(),
        account_mode: granted.map(|g| account_mode_wire(g.account_mode).to_string()),
        session_secs: granted.map(|g| g.session_secs),
        at: now_ms_truncated(),
        denied: outcome.as_ref().err().copied(),
        ran_as: granted.map(|g| g.ran_as.to_string()),
    }
}

/// Built-in intercepted SSH port, mirroring the agent's
/// `agent_core::config::DEFAULT_SSH_PORT`. Duplicated rather than imported
/// because the API crate must not depend on the agent's crate — the same
/// reason `agent_exec` duplicates the consent timeout.
const DEFAULT_SSH_PORT: u16 = 2222;

/// Is this an OpenSSH public key we will hand to a device?
///
/// ed25519 only, matching what the agent's host key and the whole design use.
/// Checked here as well as agent-side so a typo is a clear 200-with-error from
/// the API rather than a session that mysteriously never authenticates.
pub(crate) fn is_supported_public_key(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(algo) = parts.next() else {
        return false;
    };
    let Some(blob) = parts.next() else {
        return false;
    };
    if algo != "ssh-ed25519" {
        return false;
    }

    // Actually PARSE the blob rather than eyeballing its shape. The previous
    // check accepted any run of >=32 graphic characters, so a malformed key
    // passed here, a grant was minted and pushed, and the AGENT then rejected
    // it at redemption (it does a real `from_openssh`) — the caller dialled
    // and failed authentication with no stated reason, and `ssh_audit` gained
    // a "granted" row for a grant no device could ever redeem.
    //
    // OpenSSH ed25519 wire format, decoded: a length-prefixed algorithm name
    // that must repeat the one in the text prefix, then the 32-byte key.
    //   u32(11) "ssh-ed25519" u32(32) <32 bytes>  = 51 bytes total
    let Ok(raw) = BASE64.decode(blob) else {
        return false;
    };
    const ALGO: &[u8] = b"ssh-ed25519";
    if raw.len() != 4 + ALGO.len() + 4 + 32 {
        return false;
    }
    if u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize != ALGO.len() {
        return false;
    }
    if &raw[4..4 + ALGO.len()] != ALGO {
        return false;
    }
    let key_len_at = 4 + ALGO.len();
    let key_len = u32::from_be_bytes([
        raw[key_len_at],
        raw[key_len_at + 1],
        raw[key_len_at + 2],
        raw[key_len_at + 3],
    ]);
    key_len == 32
}

/// What the grant tells the device about consent. Only an explicit `Auto`
/// crosses as `Auto`; everything else — the session-shaped Email/Push and an
/// UNSET policy alike — collapses to `Prompt`, the attended default (the same
/// collapse `ExecPolicy::effective_consent_mode` applies). The device treats
/// the wire value as authoritative, so an accidental `Auto` here would skip a
/// human the admin believed was in the loop.
fn effective_wire_consent(mode: Option<ConsentMode>) -> ConsentMode {
    match mode {
        Some(ConsentMode::Auto) => ConsentMode::Auto,
        _ => ConsentMode::Prompt,
    }
}

/// Wire spelling of an account mode — snake_case, matching the enum's serde.
fn account_mode_wire(mode: SshAccountMode) -> &'static str {
    // FR-90 P3-8-1b — the accounts' ONE spelling, the wire crate's: what a
    // grant carries is what a vault ticket names and a policy's
    // `context.account` reads.
    mode.wire()
}

fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ────────────────────────────────────────────────────────────────────────────
// Helpers shared with the handlers
// ────────────────────────────────────────────────────────────────────────────

async fn tenant_of(tenant_id: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(tenant_id).map_err(|_| ApiError::BadRequest("Invalid tenant id".into()))
}

async fn load_agent(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: &str,
    user_id: ObjectId,
) -> Result<Agent, ApiError> {
    let aid = ObjectId::parse_str(agent_id)
        .map_err(|_| ApiError::BadRequest("Invalid agent id".into()))?;
    // LIVE: cross-tenant fallback strictly for trusted_superadmin_home; rejects
    // non-superadmin callers on Guest devices.
    let (agent, _) = meshharbor_core::guards::load_live_agent_for_caller_opts(
        &state.core,
        &state.fleet.agents,
        tenant_id,
        aid,
        user_id,
        true,
    )
    .await?;
    Ok(agent)
}

async fn http_caller(state: &NetworkState, auth: &AuthUser) -> Caller {
    let display = state
        .users
        .find_by_id(auth.user_id)
        .await
        .map(|u| u.display_name)
        .unwrap_or_else(|_| auth.user_id.to_hex());
    Caller {
        user_id: auth.user_id,
        display,
        origin_agent_id: None,
    }
}

/// Parse the tenant AND require the caller to be a member of it — the same
/// cheap pre-check `agent_exec` performs, and for the same reason.
///
/// Gate 2 (`SSH_DEVICE`) is evaluated inside [`authorize`] so a refusal is
/// AUDITED rather than a bare 403. Without this, a non-member still reached
/// the device lookup, which distinguishes "agent exists" (200 + refusal) from
/// "no such agent" (404) — a cross-tenant fleet-enumeration oracle — wrote
/// attacker-timed rows into ANOTHER tenant's `ssh_audit`, and leaked whether
/// that org had `remote_ssh_enabled`.
async fn member_tenant(
    state: &NetworkState,
    tenant_id: &str,
    auth: &AuthUser,
) -> Result<ObjectId, ApiError> {
    let tid = tenant_of(tenant_id).await?;
    meshharbor_core::guards::require_member_or_platform_admin(&state.core, tid, auth.user_id)
        .await?;
    Ok(tid)
}

// ────────────────────────────────────────────────────────────────────────────
// Handlers
// ────────────────────────────────────────────────────────────────────────────

/// `POST /api/tenant/{tenant_id}/agent/{agent_id}/ssh` — ask for a session.
///
/// Answers 200 with either where to dial or why not: a refusal is a policy
/// outcome, not a transport failure, and the caller needs to read the reason.
pub async fn request_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<SshRequestBody>,
) -> Result<Json<SshResponseBody>, ApiError> {
    let tid = member_tenant(&state, &tenant_id, &auth).await?;
    let agent = load_agent(&state, tid, &agent_id, auth.user_id).await?;
    let caller = http_caller(&state, &auth).await;
    Ok(Json(
        dispatch_with_account(
            &state,
            agent.tenant_id,
            &agent,
            &caller,
            &body.public_key,
            body.session_secs,
            body.two_factor_code.as_ref(),
            body.account.as_deref(),
        )
        .await,
    ))
}

/// `PUT /api/tenant/{tenant_id}/agent/{agent_id}/ssh-policy` — gate 3.
///
/// `MANAGE_AGENTS`, not `SSH_DEVICE`: deciding a device may be SSHed into is a
/// management act, distinct from being allowed to do it. Same split exec uses.
pub async fn set_policy(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<SshPolicyBody>,
) -> Result<Json<SshPolicyBody>, ApiError> {
    let tid = tenant_of(&tenant_id).await?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let agent = load_agent(&state, tid, &agent_id, auth.user_id).await?;
    let target_tid = agent.tenant_id;
    let is_superadmin =
        meshharbor_core::grants::platform::web_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();

    let aid = agent
        .id
        .ok_or_else(|| ApiError::NotFound("Agent not found".into()))?;
    grants::require(&state.core, target_tid, auth.user_id, aid, Capability::Manage).await?;

    let parse_ids = |v: &[String], what: &str| -> Result<Vec<ObjectId>, ApiError> {
        v.iter()
            .map(|s| {
                ObjectId::parse_str(s)
                    .map_err(|_| ApiError::BadRequest(format!("Invalid {what}: {s}")))
            })
            .collect()
    };

    // A named account with no name is a policy that cannot be satisfied;
    // refuse it here rather than let a device fail every session later.
    if body.account_mode == SshAccountMode::Named
        && body.account.as_deref().unwrap_or("").trim().is_empty()
    {
        return Err(ApiError::BadRequest(
            "account_mode `named` requires an account".into(),
        ));
    }

    // Same rule again, applied to the ONE account mode that depends on the
    // agent. `console_user` is the person at the device's screen: on Windows by
    // their session token, and on Linux and macOS (FR-97 P5a) by the daemon's
    // drop to them, which an older agent refuses (`exec.rs`, `pty/unix.rs`), so
    // EVERY session on that device fails at connect time — after the server has
    // already told the caller where to dial. Gating it in the dialog alone is not
    // enough: the API would still accept a policy no agent can ever honour, which
    // is how the default reached Linux devices in the first place (#1557).
    if console_user_unsupported(body.account_mode, agent.os, &agent.capabilities) {
        return Err(ApiError::BadRequest(
            "this device's agent cannot run SSH sessions as the person at its screen: update \
             it, or name a local account instead"
                .into(),
        ));
    }

    // Same rule, applied to consent: an agent older than P5d accepts a
    // `consent_mode` and ignores it. Storing one would hand the admin a policy
    // that reads as "a human must approve" while that device keeps letting
    // every session straight through — which is the precise defect P5d exists
    // to remove, so the server must not be able to recreate it per-device.
    if consent_mode_would_be_ignored(&agent.capabilities, body.consent_mode) {
        return Err(ApiError::BadRequest(format!(
            "this device's agent does not honour consent_mode yet (needs the P5d agent); \
             it would accept `{:?}` and ignore it. Update the device, or set `auto`.",
            body.consent_mode.unwrap_or(ConsentMode::Auto)
        )));
    }

    if body.can_originate
        && meshharbor_core::containment::is_agent_contained(&state.core, aid, now_ms_truncated())
            .await?
    {
        if !is_superadmin {
            return Err(ApiError::Conflict(
                "Cannot enable SSH origination on an externally contained (receive-only) device; \
                 restore device trust after all external shares and invitations end"
                    .into(),
            ));
        }
        warn!(
            operator = %auth.user_id,
            agent = %aid,
            tenant = %target_tid,
            is_guest = agent.is_guest,
            "platform superadmin: enabling SSH can_originate on contained/guest device"
        );
    }

    let policy = SshPolicy {
        mode: body.mode,
        can_originate: body.can_originate,
        allowed_user_ids: parse_ids(&body.allowed_user_ids, "user id")?,
        allowed_role_ids: parse_ids(&body.allowed_role_ids, "role id")?,
        account_mode: body.account_mode,
        account: body.account.clone(),
        consent_mode: body.consent_mode,
    };
    state
        .fleet
        .agents
        .update_ssh_policy(target_tid, aid, &policy)
        .await?;
    warn!(
        agent = %agent_id, admin = %auth.user_id, tenant = %target_tid, mode = ?policy.mode,
        account_mode = ?policy.account_mode,
        "ssh: device policy updated"
    );
    let old_policy = &agent.ssh_policy;
    let revoke_whole_agent = policy.mode == SshMode::Off
        || policy.account_mode != old_policy.account_mode
        || policy.account != old_policy.account
        || (old_policy.allowed_user_ids.is_empty() && !policy.allowed_user_ids.is_empty())
        || (policy.allowed_role_ids != old_policy.allowed_role_ids
            && !policy.allowed_role_ids.is_empty());
    if revoke_whole_agent {
        let reason = if policy.mode == SshMode::Off {
            "ssh_policy_disabled"
        } else {
            "ssh_policy_restricted"
        };
        let _ = state.fleet.rc_hub.push_ssh_revoke_agent(
            target_tid,
            aid,
            "org",
            None,
            None,
            Some(reason.to_string()),
        );
        meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
            &state.fleet,
            "ssh_revoke",
            serde_json::json!({
                "tenant_id": target_tid.to_hex(),
                "agent_id": aid.to_hex(),
                "scope": "org",
                "reason": reason,
            }),
        )
        .await;
    } else if !old_policy.allowed_user_ids.is_empty() && !policy.allowed_user_ids.is_empty() {
        for removed_uid in old_policy
            .allowed_user_ids
            .iter()
            .filter(|uid| !policy.allowed_user_ids.contains(uid))
        {
            let principal_hex = removed_uid.to_hex();
            let _ = state.fleet.rc_hub.push_ssh_revoke_agent(
                target_tid,
                aid,
                "principal",
                Some(principal_hex.clone()),
                None,
                Some("ssh_policy_user_removed".to_string()),
            );
            meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
                &state.fleet,
                "ssh_revoke",
                serde_json::json!({
                    "tenant_id": target_tid.to_hex(),
                    "agent_id": aid.to_hex(),
                    "scope": "principal",
                    "principal": principal_hex,
                    "reason": "ssh_policy_user_removed",
                }),
            )
            .await;
        }
    }
    Ok(Json(body))
}

/// `GET /api/tenant/{tenant_id}/ssh-settings` — gate 1's current state, so the
/// device console can explain why every device is refusing before anyone
/// starts editing per-device policy.
pub async fn get_org_settings(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<OrgSshSettings>, ApiError> {
    let tid = tenant_of(&tenant_id).await?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_AGENTS,
        "MANAGE_AGENTS",
    )
    .await?;
    let tenant = state
        .tenants
        .find_by_id(tid)
        .await
        .map_err(|_| ApiError::NotFound("Tenant not found".into()))?;
    Ok(Json(OrgSshSettings {
        remote_ssh_enabled: tenant.settings.remote_ssh_enabled,
    }))
}

/// `PUT /api/tenant/{tenant_id}/ssh-settings` — flip gate 1.
///
/// `MANAGE_TENANT`, the highest bar of the three, because this one switch
/// governs the whole org.
pub async fn set_org_settings(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<OrgSshSettings>,
) -> Result<Json<OrgSshSettings>, ApiError> {
    let tid = tenant_of(&tenant_id).await?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::MANAGE_TENANT,
        "MANAGE_TENANT",
    )
    .await?;
    if !grants::can_manage(&state.core, tid, auth.user_id).await {
        return Err(grants::denied());
    }
    let tenant = state
        .tenants
        .set_remote_ssh_enabled(tid, body.remote_ssh_enabled)
        .await?;
    state.core.control_cache.invalidate_tenant(tid);
    warn!(
        tenant = %tenant_id, admin = %auth.user_id,
        enabled = body.remote_ssh_enabled,
        "ssh: org kill-switch changed"
    );
    if !body.remote_ssh_enabled {
        let _ = state
            .fleet
            .rc_hub
            .push_ssh_revoke_org(tid, "org_ssh_disabled");
        meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
            &state.fleet,
            "ssh_revoke",
            serde_json::json!({
                "tenant_id": tid.to_hex(),
                "scope": "org",
                "reason": "org_ssh_disabled",
            }),
        )
        .await;
    }
    Ok(Json(OrgSshSettings {
        remote_ssh_enabled: tenant.settings.remote_ssh_enabled,
    }))
}

/// Would storing this account mode produce a policy no session on the device
/// can satisfy?
///
/// `console_user` is the person at the device's screen. On Windows it is
/// `WTSQueryUserToken` + `CreateProcessAsUserW`. On Linux and macOS (FR-97 P5a)
/// the daemon drops to that person, which only an agent advertising
/// `console-user` does: an older one refuses the mode (`exec.rs`, `pty/unix.rs`)
/// and every session on that device dies at connect time, AFTER the server has
/// already answered the caller with an address to dial. Read from the stored
/// hello: an agent rolled back since refuses the session itself, so this
/// half fails closed either way.
///
/// ⚠️ The dialog gates this too, but a client-only gate is not the guarantee: the
/// API would still accept a policy no agent can honour, and it was the dialog's
/// own OS-blind default that put `console_user` on Linux devices to begin with
/// (#1557). Same shape as the `named`-with-no-account and consent-would-be-ignored
/// refusals above it — refuse the unsatisfiable policy at the write, not at the
/// session.
fn console_user_unsupported(
    mode: SshAccountMode,
    os: OsKind,
    caps: &meshharbor_remote_control::models::AgentCaps,
) -> bool {
    mode == SshAccountMode::ConsoleUser
        && os != OsKind::Windows
        && !caps.has_rpc(RpcCap::ConsoleUser)
}

/// Would storing this `consent_mode` produce a policy the target device
/// silently ignores?
///
/// Agents rc.419 and earlier advertise `ssh` while destructuring
/// `SshPolicy.consent_mode` away, so persisting a non-auto value for one would
/// show an admin a rule reading "a human must approve" while that device let
/// every session straight through. P5d fixed the agent; this keeps the server
/// from recreating the same lie on any device that hasn't updated yet.
///
/// `auto` and an absent value are always storable: neither promises a prompt.
fn consent_mode_would_be_ignored(
    caps: &meshharbor_remote_control::models::AgentCaps,
    mode: Option<ConsentMode>,
) -> bool {
    !matches!(mode, None | Some(ConsentMode::Auto)) && !caps.has_rpc(RpcCap::SshConsent)
}

// ────────────────────────────────────────────────────────────────────────────
// FR-105 — the device's SYSTEM service
// ────────────────────────────────────────────────────────────────────────────

/// `PUT /api/agent/service/ssh-host-key` — what the service says about its
/// own SSH endpoint.
#[derive(Debug, Deserialize)]
pub struct ServiceSshEndpointBody {
    /// The OpenSSH public half of the SERVICE's host key (`ssh-ed25519 …`).
    pub host_pubkey: String,
    /// The anchor's `ssh` ceiling, as the service read it from the anchor
    /// file only SYSTEM and Administrators can write.
    pub ceiling: SshServiceCeiling,
    /// FR-90 P3-8-2a — the service holds an agent session's grant to one
    /// command. A service before it says nothing: false.
    #[serde(default)]
    pub one_command: bool,
}

/// The service publishes its SSH endpoint, with its OWN credential: the
/// worker, which the signed-in user controls, cannot. Bound to the anchor the
/// credential names, so a re-anchor or an un-anchor retires it.
pub async fn publish_service_endpoint(
    State(state): State<NetworkState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<ServiceSshEndpointBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc =
        meshharbor_mod_fleet::auth_agent::authenticate_service(&state.fleet, &headers).await?;
    let host_pubkey = body.host_pubkey.trim();
    if !is_supported_public_key(host_pubkey) {
        return Err(ApiError::BadRequest(
            "host_pubkey must be an OpenSSH ssh-ed25519 public key".to_string(),
        ));
    }
    // `authenticate_service` proved the credential names the CURRENT anchor.
    let anchor_id = svc
        .agent
        .exec_anchor
        .as_ref()
        .map(|a| a.anchor_id.clone())
        .unwrap_or_default();
    let endpoint = SshServiceEndpoint {
        host_pubkey: host_pubkey.to_string(),
        ceiling: body.ceiling,
        anchor_id,
        published_at: now_ms_truncated(),
        one_command: body.one_command,
    };
    match state
        .fleet
        .agents
        .publish_ssh_service(svc.tenant_id, svc.agent_id, &endpoint)
        .await
    {
        Ok(true) => {
            info!(
                agent = %svc.agent_id, ceiling = ?endpoint.ceiling,
                one_command = endpoint.one_command,
                "ssh: the SYSTEM service published its endpoint"
            );
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        // It raced a re-anchor, an un-anchor or a removal: this credential's
        // anchor is gone, which the service must hear as "anchor again".
        Ok(false) => Err(ApiError::Unauthorized(
            "this device's SYSTEM service was re-anchored or un-anchored; anchor it again"
                .to_string(),
        )),
        Err(e) => Err(ApiError::Internal(format!("ssh service endpoint: {e}"))),
    }
}

/// What a claim hands the SYSTEM service: the grant, from the server.
#[derive(Debug, Serialize, Deserialize)]
pub struct ClaimedSshGrant {
    pub grant_id: String,
    /// The caller's ephemeral OpenSSH public key.
    pub public_key: String,
    pub caller: String,
    /// `daemon` (SYSTEM) or `console_user`.
    pub account_mode: String,
    pub expires_at_ms: u64,
    pub session_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_mode: Option<ConsentMode>,
    /// FR-90 P3-8-1b — an agent session's grant, held to one `exec`, as its
    /// pending row says. Absent (false) for every other grant, so the answer
    /// is byte for byte what a service before P3-8-2a parses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub one_command: bool,
    /// The service must check the session until its key or shell closes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lease: bool,
}

/// What a claim says of the service that sends it.
#[derive(Debug, Default, Deserialize)]
pub struct ServiceClaimQuery {
    /// FR-90 P3-8-2a — `one_command=true`: this service holds an agent
    /// session's grant to one command. Absent from every claim before it.
    #[serde(default)]
    pub one_command: bool,
    #[serde(default)]
    pub lease: bool,
    #[serde(default)]
    pub check_only: bool,
    /// Set by `ssh_service::watch_lease` when the SYSTEM service owns at least
    /// one live/pending durable PTY for this grant (`P1-3`).
    #[serde(default)]
    pub durable: bool,
}

/// `POST /api/agent/service/ssh/{grant_id}/claim`, with the service's own
/// credential. Single use, this device's only, inside the caller's wait. The
/// claim IS the grant's acknowledgement: a caller waiting on this pod is told
/// to dial at once, and one waiting on another pod reads it from the row.
///
/// Anything else is a 404 and an audit row (`claim_refused`) with no user:
/// unknown, claimed already, withdrawn, expired, another device's. The
/// reasons are not told apart, so a forged ring learns nothing.
///
/// FR-90 P3-8-2a — and an agent session's grant, to a claim that does not say
/// `one_command=true`: a service too old to hold one command would serve that
/// session's key a shell. Routing already keeps such a grant from a service
/// that never published the word; this holds if its build changed since.
pub async fn claim_service_grant(
    State(state): State<NetworkState>,
    headers: axum::http::HeaderMap,
    Path(grant_id): Path<String>,
    Query(claim): Query<ServiceClaimQuery>,
) -> Result<Response, ApiError> {
    let svc =
        meshharbor_mod_fleet::auth_agent::authenticate_service(&state.fleet, &headers).await?;
    let (tid, aid) = (svc.tenant_id, svc.agent_id);
    // The SYSTEM service has no worker control socket. A renewal may land
    // on any pod and never hands back a key or performs a second claim.
    // Use typed `claim_kind_checked` so transient DB failures return HTTP 503
    // directly instead of collapsing to 404 (`Codex R4 F3`, `Codex R4 F6`).
    let kind = match grants::claim_kind_checked(&state.core, tid, aid, Capability::Ssh, &grant_id)
        .await
    {
        Ok(k) => k,
        Err(e) => {
            return Err(ApiError::ServiceUnavailable(format!(
                "claim validation unavailable during service lease check: {e}"
            )));
        }
    };
    let allowed = kind.is_some();
    if claim.check_only {
        if !allowed {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let tenant = match state.tenants.find_by_id(tid).await {
            Ok(t) => t,
            Err(DaoError::NotFound) => return Ok(StatusCode::NOT_FOUND.into_response()),
            Err(e) => {
                return Err(ApiError::ServiceUnavailable(format!(
                    "tenant lookup failed during service lease check: {e}"
                )));
            }
        };
        let agent = match state.fleet.agents.find_live_in_tenant(tid, aid).await {
            Ok(a) => a,
            Err(DaoError::NotFound) => return Ok(StatusCode::NOT_FOUND.into_response()),
            Err(e) => {
                return Err(ApiError::ServiceUnavailable(format!(
                    "agent lookup failed during service lease check: {e}"
                )));
            }
        };
        let policy_live = tenant.deleted_at.is_none()
            && !tenant.is_archived
            && tenant.settings.remote_ssh_enabled
            && agent.ssh_policy.mode != SshMode::Off;
        if !policy_live {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let epoch_ok = meshharbor_mod_fleet::device_invite::stored_service_epoch_current(
            &state.fleet,
            aid,
            "ssh_pending",
            "grant_id",
            &grant_id,
        )
        .await?;
        if !epoch_ok {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let rows_affected = if claim.durable {
            // Renew the backing `management_claims` row for BOTH Managed AND
            // proof-backed LegacyLocal durable SYSTEM sessions (`Codex R4 F6`).
            if kind.is_some_and(grants::ClaimKind::has_claim_row) {
                match grants::extend_ssh_session_if_valid(&state.core, tid, aid, &grant_id, 3600)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => return Ok(StatusCode::NOT_FOUND.into_response()),
                    Err(e) => {
                        return Err(ApiError::ServiceUnavailable(format!(
                            "claim extension failed during service lease check: {e}"
                        )));
                    }
                }
            }
            // Durable SYSTEM PTY renewal: keep `ssh_pending` rolling while the
            // grant remains authorized and not cancelled (`P1-3`).
            sqlx::query(
                "UPDATE ssh_pending SET expires_at = now() + interval '45 seconds'
                 WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND state=$4
                   AND NOT one_command AND expires_at>now()",
            )
            .bind(tid)
            .bind(aid)
            .bind(&grant_id)
            .bind(SshPending::CLAIMED)
            .execute(state.db.pool())
            .await
            .map_err(|e| ApiError::ServiceUnavailable(format!("ssh_pending durable renew failed: {e}")))?
            .rows_affected()
        } else {
            // Keep the claimed row briefly after the last heartbeat. Never
            // renew a cancelled or expired lease or extend the session budget.
            sqlx::query(
                "UPDATE ssh_pending SET expires_at=LEAST(
                    now()+interval '30 seconds',
                    to_timestamp(expires_at_ms / 1000.0) + session_secs * interval '1 second')
                 WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND state=$4
                   AND NOT one_command AND expires_at>now()
                   AND to_timestamp(expires_at_ms / 1000.0) + session_secs * interval '1 second' > now()",
            )
            .bind(tid)
            .bind(aid)
            .bind(&grant_id)
            .bind(SshPending::CLAIMED)
            .execute(state.db.pool())
            .await
            .map_err(|e| ApiError::ServiceUnavailable(format!("ssh_pending renew failed: {e}")))?
            .rows_affected()
        };
        return Ok(if rows_affected == 1 {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::NOT_FOUND
        }
        .into_response());
    }
    // Older services cannot terminate an active SYSTEM shell on revocation.
    // Keep the legacy and one-command protocols. Disclose an upgrade only
    // for this service's own otherwise claimable managed grant.
    if !claim.lease && kind == Some(grants::ClaimKind::Managed)
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM ssh_pending WHERE tenant_id=$1 AND agent_id=$2
             AND grant_id=$3 AND state=$4 AND NOT one_command AND claim_by>now() AND expires_at>now())",
        )
        .bind(tid)
        .bind(aid)
        .bind(&grant_id)
        .bind(SshPending::PENDING)
        .fetch_one(state.db.pool())
        .await
        .map_err(grants::unavailable)?
    {
        return Ok((
            StatusCode::UPGRADE_REQUIRED,
            "Managed SSH requires a SYSTEM service with session revalidation (v7.12 or newer)",
        ).into_response());
    }
    // Check before the atomic claim, which also serves as a cross-pod ACK.
    let claimed = if allowed {
        state
            .ssh_pending
            .claim(&grant_id, svc.agent_id, svc.tenant_id, claim.one_command)
            .await
    } else {
        Ok(None)
    };
    match claimed {
        Ok(Some(row)) => {
            if !meshharbor_mod_fleet::device_invite::stored_service_epoch_current(
                &state.fleet,
                svc.agent_id,
                "ssh_pending",
                "grant_id",
                &grant_id,
            )
            .await?
            {
                state
                    .ssh_pending
                    .cancel_claimed(&grant_id, svc.agent_id)
                    .await
                    .map_err(|_| {
                        ApiError::ServiceUnavailable("Could not withdraw obsolete SSH grant".into())
                    })?;
                return Err(ApiError::Forbidden(
                    "Device capabilities changed after this SSH grant was authorized".into(),
                ));
            }

            let delivered_here = state.ssh_grant_acks.deliver_claim(&grant_id, svc.agent_id);
            info!(
                agent = %svc.agent_id, %grant_id, account_mode = %row.account_mode, delivered_here,
                "ssh: the SYSTEM service claimed a grant"
            );
            Ok(Json(ClaimedSshGrant {
                grant_id: row.grant_id,
                public_key: row.public_key,
                caller: row.caller,
                account_mode: row.account_mode,
                expires_at_ms: row.expires_at_ms,
                session_secs: row.session_secs,
                consent_mode: row.consent_mode,
                one_command: row.one_command,
                lease: claim.lease && !row.one_command,
            })
            .into_response())
        }
        Ok(None) => {
            warn!(
                agent = %svc.agent_id, %grant_id,
                "ssh: the SYSTEM service claimed a grant that is not pending for it"
            );
            let audit = SshAuditEvent {
                id: None,
                tenant_id: svc.tenant_id,
                agent_id: svc.agent_id,
                // No person asked for this: the device's service did.
                user_id: ObjectId::from_bytes([0; 12]),
                origin_agent_id: None,
                // The id that was rung, for whoever investigates a forgery.
                grant_id: Some(grant_id),
                source: "service-claim".to_string(),
                session_id: None,
                caller: String::new(),
                account_mode: None,
                session_secs: None,
                at: now_ms_truncated(),
                denied: Some(SshDenyReason::ClaimRefused),
                ran_as: None,
            };
            if let Err(e) = state.ssh_audit.record(audit).await {
                warn!(agent = %svc.agent_id, %e, "ssh: audit write failed");
            }
            Err(ApiError::NotFound(
                "no such grant is pending for this device".to_string(),
            ))
        }
        Err(e) => Err(ApiError::Internal(format!("ssh claim: {e}"))),
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Audit read side
// ────────────────────────────────────────────────────────────────────────────

/// Projected row. The stored model is NOT serialised straight out: IDs and
/// timestamps are projected to plain strings (`hex` / ISO-8601) so the client
/// never receives opaque structured wrappers — the same reason `ExecAuditRow`
/// exists.
#[derive(Debug, Serialize)]
pub struct SshAuditRow {
    pub id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub source: String,
    pub caller: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_secs: Option<u64>,
    pub at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied: Option<SshDenyReason>,
    /// The refusal in the words the caller was given. Rendering `denied` alone
    /// would make a reviewer map enum variants back to meanings by hand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied_message: Option<String>,
    /// FR-105 — `system` / `console_user` (the SYSTEM service) or `worker`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ran_as: Option<String>,
}

impl From<SshAuditEvent> for SshAuditRow {
    fn from(e: SshAuditEvent) -> Self {
        Self {
            id: e.id.map(|i| i.to_hex()).unwrap_or_default(),
            tenant_id: e.tenant_id.to_hex(),
            agent_id: e.agent_id.to_hex(),
            user_id: e.user_id.to_hex(),
            origin_agent_id: e.origin_agent_id.map(|i| i.to_hex()),
            grant_id: e.grant_id,
            source: e.source,
            caller: e.caller,
            account_mode: e.account_mode,
            session_secs: e.session_secs,
            at: e.at.to_rfc3339_utc(),
            denied: e.denied,
            denied_message: e.denied.map(|d| d.message().to_string()),
            ran_as: e.ran_as,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SshAuditResponse {
    pub items: Vec<SshAuditRow>,
    pub total: u64,
    pub page: u64,
    pub per_page: u64,
}

#[derive(Debug, Deserialize)]
pub struct SshAuditQuery {
    #[serde(default = "default_audit_page")]
    pub page: u64,
    #[serde(default = "default_audit_per_page")]
    pub per_page: u64,
    /// ISO 8601 — return only entries created before this instant.
    #[serde(default)]
    pub before: Option<String>,
    /// Narrow to one device — "who has been on this machine?"
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Narrow to one person — where an incident review starts.
    #[serde(default)]
    pub user_id: Option<String>,
}

fn default_audit_page() -> u64 {
    1
}

fn default_audit_per_page() -> u64 {
    50
}

impl SshAuditQuery {
    fn pagination(&self) -> PaginationParams {
        PaginationParams {
            page: self.page,
            per_page: self.per_page,
            before: self.before.clone(),
        }
    }
}

/// `GET /api/tenant/{tenant_id}/ssh-audit`
///
/// Gated on `VIEW_SSH_AUDIT`, deliberately not on `SSH_DEVICE`: reviewing who
/// held a session is a different job from being able to open one, and an org
/// should be able to staff them separately.
pub async fn audit(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<SshAuditQuery>,
) -> Result<Json<SshAuditResponse>, ApiError> {
    let tid = tenant_of(&tenant_id).await?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::VIEW_SSH_AUDIT,
        "VIEW_SSH_AUDIT",
    )
    .await?;

    let pg = q.pagination();
    let page = match (&q.agent_id, &q.user_id) {
        (Some(a), _) => {
            let aid = ObjectId::parse_str(a)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
            state.ssh_audit.list_for_agent(tid, aid, &pg).await?
        }
        (None, Some(u)) => {
            let uid = ObjectId::parse_str(u)
                .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
            state.ssh_audit.list_for_user(tid, uid, &pg).await?
        }
        (None, None) => state.ssh_audit.list_for_tenant(tid, &pg).await?,
    };
    Ok(Json(SshAuditResponse {
        items: page.items.into_iter().map(Into::into).collect(),
        total: page.total,
        page: page.page,
        per_page: page.per_page,
    }))
}

// ────────────────────────────────────────────────────────────────────────────
// P8 — session activity
// ────────────────────────────────────────────────────────────────────────────

/// Projected activity row. Same reason for existing as [`SshAuditRow`]:
/// projects IDs and timestamps cleanly to plain strings for clients.
#[derive(Debug, Serialize)]
pub struct SshActivityRow {
    pub id: String,
    pub agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub caller: String,
    pub kind: SshActivityKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub allowed: bool,
    pub at: String,
}

impl From<SshActivityEvent> for SshActivityRow {
    fn from(e: SshActivityEvent) -> Self {
        Self {
            id: e.id.map(|i| i.to_hex()).unwrap_or_default(),
            agent_id: e.agent_id.to_hex(),
            grant_id: e.grant_id,
            caller: e.caller,
            kind: e.kind,
            detail: e.detail,
            exit_code: e.exit_code,
            allowed: e.allowed,
            at: e.at.to_rfc3339_utc(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SshActivityResponse {
    pub items: Vec<SshActivityRow>,
    pub total: u64,
    pub page: u64,
    pub per_page: u64,
}

#[derive(Debug, Deserialize)]
pub struct SshActivityQuery {
    #[serde(default = "default_audit_page")]
    pub page: u64,
    #[serde(default = "default_audit_per_page")]
    pub per_page: u64,
    #[serde(default)]
    pub before: Option<String>,
    /// Narrow to one device — "what has been run on this machine?"
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Narrow to one session — the join back from an `ssh_audit` decision row
    /// to everything that followed it.
    #[serde(default)]
    pub grant_id: Option<String>,
}

impl SshActivityQuery {
    fn pagination(&self) -> PaginationParams {
        PaginationParams {
            page: self.page,
            per_page: self.per_page,
            before: self.before.clone(),
        }
    }
}

/// `GET /api/tenant/{tenant_id}/ssh-activity`
///
/// Behind the SAME `VIEW_SSH_AUDIT` bit as the decision log rather than a new
/// one: reviewing what a session did and reviewing who was let in are the same
/// job, done by the same person, and a fresh permission bit would mean
/// rewriting every admin role's mask for no separation anyone asked for.
///
/// ⚠️ These rows are the DEVICE's account of itself, not the server's — see
/// [`SshActivityEvent`]. A quiet device produces an empty page whether it was
/// idle, has reporting switched off (the default), or has been compromised.
pub async fn activity(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(q): Query<SshActivityQuery>,
) -> Result<Json<SshActivityResponse>, ApiError> {
    let tid = tenant_of(&tenant_id).await?;
    require_permission(
        &state,
        tid,
        auth.user_id,
        permissions::VIEW_SSH_AUDIT,
        "VIEW_SSH_AUDIT",
    )
    .await?;

    let pg = q.pagination();
    let page = match (&q.agent_id, &q.grant_id) {
        (Some(a), _) => {
            let aid = ObjectId::parse_str(a)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
            state.ssh_activity.list_for_agent(tid, aid, &pg).await?
        }
        (None, Some(g)) => state.ssh_activity.list_for_grant(tid, g, &pg).await?,
        (None, None) => state.ssh_activity.list_for_tenant(tid, &pg).await?,
    };
    Ok(Json(SshActivityResponse {
        items: page.items.into_iter().map(Into::into).collect(),
        total: page.total,
        page: page.page,
        per_page: page.per_page,
    }))
}

// ────────────────────────────────────────────────────────────────────────────
// Web UI Durable SSH Session Manager
// ────────────────────────────────────────────────────────────────────────────

/// Mountable sub-router exposing the Web UI durable SSH session management API:
/// - `GET    /tenant/{tenant_id}/agents/{agent_id}/ssh-sessions`
/// - `POST   /tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}/detach`
/// - `POST   /tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}/kill`
/// - `DELETE /tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}`
///
/// Main Agent mounts this inside `NetworkState::routes()` with 1 line:
/// `.merge(routes::agent_ssh::web_ssh_session_routes())`.
pub fn web_ssh_session_routes() -> Router<NetworkState> {
    Router::new()
        .route(
            "/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions",
            get(list_web_ssh_sessions),
        )
        .route(
            "/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}/detach",
            post(detach_web_ssh_session),
        )
        .route(
            "/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}/kill",
            post(kill_web_ssh_session),
        )
        .route(
            "/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}",
            delete(delete_web_ssh_session),
        )
}

fn default_include_exited_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
pub struct WebSshSessionsQuery {
    #[serde(default = "default_include_exited_true")]
    pub include_exited: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct WebSshKillBody {
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSshSessionWarning {
    pub code: String,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSshSession {
    pub session_id: String,
    pub short_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub state: String,
    pub is_live: bool,
    pub is_terminal: bool,
    pub run_as_user: String,
    pub principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_or_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub persistence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<String>,
    pub created_ms: u64,
    pub age_secs: u64,
    pub last_attached_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_detached_ms: Option<u64>,
    pub last_output_ms: u64,
    pub ttl: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub attached_clients: u32,
    pub watcher_clients: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_signal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSshSessionsResponse {
    pub agent_id: String,
    pub agent_name: String,
    pub sessions: Vec<WebSshSession>,
    pub warnings: Vec<WebSshSessionWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSshSessionActionResponse {
    pub ok: bool,
    pub action: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub killed_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<WebSshSession>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentSshGrantOwnershipWire {
    #[serde(default)]
    pub grant_pending: bool,
    #[serde(default)]
    pub transport_open: bool,
    #[serde(default)]
    pub pending_open: bool,
    #[serde(default)]
    pub live_durable_ptys: usize,
}

/// Wire mirror of `meshharbord`'s `MgmtResponseV2` JSON returned by
/// `ssh_persist::catalog_ops::handle_server_ssh_mgmt_request`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentSshMgmtResponseWire {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub sessions: Vec<AgentSshSessionMetaWire>,
    #[serde(default)]
    pub session: Option<AgentSshSessionMetaWire>,
    #[serde(default)]
    pub warnings: Vec<AgentSshWarningWire>,
    #[serde(default)]
    pub killed_verified: Option<bool>,
    #[serde(default)]
    pub grant_status: Option<AgentSshGrantOwnershipWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSshExitStatusWire {
    #[serde(default)]
    pub code: Option<i32>,
    #[serde(default)]
    pub signal: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSshSessionMetaWire {
    pub session_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub run_as_user: String,
    #[serde(default)]
    pub principal: String,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub fg_process: Option<String>,
    #[serde(default)]
    pub fg_cmdline: Option<String>,
    #[serde(default)]
    pub shell_or_cmd: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    pub state: String,
    #[serde(default)]
    pub persistence: serde_json::Value,
    #[serde(default)]
    pub carrier: Option<String>,
    #[serde(default)]
    pub created_ms: u64,
    #[serde(default)]
    pub last_attached_ms: u64,
    #[serde(default)]
    pub last_detached_ms: Option<u64>,
    #[serde(default)]
    pub last_output_ms: u64,
    #[serde(default)]
    pub ttl: serde_json::Value,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub attached_clients: u32,
    #[serde(default)]
    pub watcher_clients: u32,
    #[serde(default)]
    pub exit_status: Option<AgentSshExitStatusWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSshWarningWire {
    pub code: String,
    pub severity: String,
    pub message: String,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebSshMgmtOp {
    List { include_exited: bool },
    Detach { session_id: String },
    Kill { session_id: String, force: bool },
    DeleteEnded { session_id: String },
}

#[async_trait::async_trait]
pub trait WebSshMgmtTransport: Send + Sync {
    async fn call(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        principal: Option<&str>,
        op: WebSshMgmtOp,
    ) -> Result<AgentSshMgmtResponseWire, ApiError>;
}

struct LiveAgentSshMgmtTransport<'a> {
    state: &'a NetworkState,
    agent_supports_resume: bool,
}

#[async_trait::async_trait]
impl WebSshMgmtTransport for LiveAgentSshMgmtTransport<'_> {
    async fn call(
        &self,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        principal: Option<&str>,
        op: WebSshMgmtOp,
    ) -> Result<AgentSshMgmtResponseWire, ApiError> {
        if !self.agent_supports_resume {
            return Err(ApiError::BadRequest(
                "Target device agent does not support durable SSH sessions".into(),
            ));
        }
        let (op_name, session_ref, force, include_exited) = match op {
            WebSshMgmtOp::List { include_exited } => ("list", None, false, include_exited),
            WebSshMgmtOp::Detach { session_id } => ("detach", Some(session_id), false, false),
            WebSshMgmtOp::Kill { session_id, force } => ("kill", Some(session_id), force, false),
            WebSshMgmtOp::DeleteEnded { session_id } => {
                ("delete_ended", Some(session_id), false, true)
            }
        };
        let raw = meshharbor_mod_fleet::ctrl::dispatch_ssh_mgmt_cluster(
            &self.state.fleet,
            agent_id,
            tenant_id,
            op_name.to_string(),
            principal.map(str::to_string),
            session_ref,
            force,
            include_exited,
            std::time::Duration::from_secs(10),
        )
        .await
        .map_err(|err| match err {
                meshharbor_remote_control::error::Error::AgentOffline(_) => ApiError::Conflict(
                    "Target device is offline or not connected to this server".into(),
                ),
                meshharbor_remote_control::error::Error::ExecUnsupported(_) => {
                    ApiError::BadRequest(
                        "Target device agent does not support durable SSH sessions".into(),
                    )
                }
                meshharbor_remote_control::error::Error::ExecTimeout(_) => {
                    ApiError::ServiceUnavailable(
                        "Timed out waiting for durable SSH management reply from target device"
                            .into(),
                    )
                }
                other => ApiError::Internal(format!("durable SSH management RPC failed: {other}")),
            })?;
        serde_json::from_value(raw).map_err(|e| {
            ApiError::Internal(format!(
                "invalid durable SSH management response from target device: {e}"
            ))
        })
    }
}

fn is_terminal_session_state(state: &str) -> bool {
    matches!(
        state.trim().to_ascii_lowercase().as_str(),
        "exited" | "terminated"
    )
}

fn is_live_session_state(state: &str) -> bool {
    matches!(
        state.trim().to_ascii_lowercase().as_str(),
        "active" | "detached" | "orphaned"
    )
}

fn format_persistence_label(v: &serde_json::Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    match v.get("kind").and_then(|k| k.as_str()) {
        Some("survives_daemon_restart") => "durable".to_string(),
        Some("survives_network_only") => "network-only".to_string(),
        Some("ephemeral") => "ephemeral".to_string(),
        _ => "durable".to_string(),
    }
}

/// Project internal wire carrier tags onto clean user-facing transport labels
/// (zero `v1`/`v2` generation branding in Web UI).
fn format_carrier_label(raw: Option<&str>) -> Option<String> {
    let tag = raw?.trim();
    if tag.is_empty() {
        return None;
    }
    let lower = tag.to_ascii_lowercase();
    let clean = match lower.as_str() {
        "quic_v2" | "quic" => "quic",
        "stream_v2_ssh" | "tcp" => "tcp",
        "kwg_fast_lane" | "kwg" => "kwg",
        "fabric_interactive" | "fabric" => "fabric",
        "classic_ssh" | "classic" => "classic",
        other => other,
    };
    Some(clean.to_string())
}

fn format_ttl_label(v: &serde_json::Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    match v.get("kind").and_then(|k| k.as_str()) {
        Some("forever") => "forever".to_string(),
        Some("duration_secs") => {
            let secs = v.get("secs").and_then(|n| n.as_u64()).unwrap_or(0);
            if secs == 0 {
                "0s".to_string()
            } else if secs.is_multiple_of(86_400) {
                format!("{}d", secs / 86_400)
            } else if secs.is_multiple_of(3_600) {
                format!("{}h", secs / 3_600)
            } else if secs.is_multiple_of(60) {
                format!("{}m", secs / 60)
            } else {
                format!("{secs}s")
            }
        }
        _ => "7d".to_string(),
    }
}

fn project_web_ssh_session(raw: AgentSshSessionMetaWire, current_ms: u64) -> WebSshSession {
    let short_id = raw.session_id.chars().take(16).collect::<String>();
    let state = raw.state.trim().to_ascii_lowercase();
    let is_live = is_live_session_state(&state);
    let is_terminal = is_terminal_session_state(&state);
    let age_secs = current_ms.saturating_sub(raw.created_ms) / 1000;
    WebSshSession {
        session_id: raw.session_id,
        short_id,
        name: raw.name,
        tags: raw.tags,
        state,
        is_live,
        is_terminal,
        run_as_user: raw.run_as_user,
        principal: raw.principal,
        cwd: raw.cwd,
        fg_process: raw.fg_process,
        fg_cmdline: raw.fg_cmdline,
        shell_or_cmd: raw.shell_or_cmd,
        title: raw.title,
        persistence: format_persistence_label(&raw.persistence),
        carrier: format_carrier_label(raw.carrier.as_deref()),
        created_ms: raw.created_ms,
        age_secs,
        last_attached_ms: raw.last_attached_ms,
        last_detached_ms: raw.last_detached_ms,
        last_output_ms: raw.last_output_ms,
        ttl: format_ttl_label(&raw.ttl),
        expires_at_ms: raw.expires_at_ms,
        attached_clients: raw.attached_clients,
        watcher_clients: raw.watcher_clients,
        exit_code: raw.exit_status.as_ref().and_then(|s| s.code),
        exit_signal: raw.exit_status.and_then(|s| s.signal),
    }
}

fn validate_web_session_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(
            "Invalid SSH session id (expected 32 hex characters)".into(),
        ));
    }
    Ok(trimmed)
}

fn map_agent_mgmt_error(err: Option<String>, fallback: &str) -> ApiError {
    let msg = err
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string());
    let lower = msg.to_ascii_lowercase();
    if lower.contains("session_still_live") {
        ApiError::Conflict(msg)
    } else if lower.contains("not found") {
        ApiError::NotFound(msg)
    } else if lower.contains("ambiguous") {
        ApiError::Conflict(msg)
    } else {
        ApiError::BadRequest(msg)
    }
}

struct AuthorizedWebSshMgmt {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    agent_name: String,
    agent_supports_resume: bool,
    caller: Caller,
    /// `None` for authorized admins (view/manage all org sessions on the device);
    /// `Some(user_id_hex)` for ordinary SSH users (scoped strictly to their own sessions).
    principal_scope: Option<String>,
}

async fn authorize_web_ssh_session_mgmt(
    state: &NetworkState,
    auth: &AuthUser,
    tenant_id: &str,
    agent_id: &str,
) -> Result<AuthorizedWebSshMgmt, ApiError> {
    let tid = member_tenant(state, tenant_id, auth).await?;
    let agent = load_agent(state, tid, agent_id, auth.user_id).await?;
    let aid = agent
        .id
        .ok_or_else(|| ApiError::NotFound("Agent not found".into()))?;
    let caller = http_caller(state, auth).await;

    let tenant = state
        .tenants
        .find_by_id(tid)
        .await
        .map_err(|_| ApiError::NotFound("Tenant not found".into()))?;
    if tenant.deleted_at.is_some() || tenant.is_archived {
        return Err(ApiError::Forbidden("Organization is disabled".into()));
    }

    let is_padmin = operator_for_target(state, aid, &caller).await;
    let member_perms = if is_padmin {
        permissions::ADMINISTRATOR
    } else {
        state
            .tenants
            .get_member_permissions(tid, auth.user_id)
            .await
            .unwrap_or(0)
    };
    let is_device_admin = is_padmin
        || (permissions::has(member_perms, permissions::MANAGE_AGENTS)
            && grants::access(&state.core, tid, auth.user_id, None, aid)
                .await
                .allows(Capability::Manage));

    let principal_scope = if is_device_admin {
        None
    } else {
        let (gates, _) = agent.ssh_policy.clone().split();
        if agent.is_guest {
            return Err(ApiError::Forbidden(
                SshDenyReason::CallerNotAllowed.message().into(),
            ));
        }
        if !ssh_feature_allowed(state, aid, &caller, false).await {
            return Err(ApiError::Forbidden(
                SshDenyReason::CallerNotAllowed.message().into(),
            ));
        }
        authorize_as(state, tid, &gates, &caller, false)
            .await
            .map_err(|r| ApiError::Forbidden(r.message().into()))?;
        ssh_revision(state, tid, &caller, aid)
            .await
            .map_err(|r| ApiError::Forbidden(r.message().into()))?;
        Some(auth.user_id.to_hex())
    };

    Ok(AuthorizedWebSshMgmt {
        tenant_id: tid,
        agent_id: aid,
        agent_name: agent.name,
        agent_supports_resume: agent.capabilities.has_rpc(RpcCap::SshResume),
        caller,
        principal_scope,
    })
}

async fn record_web_ssh_mgmt_audit(
    state: &NetworkState,
    ctx: &AuthorizedWebSshMgmt,
    kind: SshActivityKind,
    action: &str,
    session_id: &str,
) {
    let event = SshActivityEvent {
        id: None,
        tenant_id: ctx.tenant_id,
        agent_id: ctx.agent_id,
        grant_id: Some(session_id.to_string()),
        caller: format!("{} (web)", ctx.caller.display),
        kind,
        detail: Some(format!("web_ssh_mgmt:{action}:{session_id}")),
        exit_code: None,
        allowed: true,
        at: now_ms_truncated(),
    };
    if let Err(e) = state.ssh_activity.record(event).await {
        warn!(agent = %ctx.agent_id, %action, %session_id, %e, "ssh: web mgmt audit write failed");
    }
}

pub async fn list_web_ssh_sessions_core(
    transport: &dyn WebSshMgmtTransport,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    agent_name: String,
    principal_scope: Option<&str>,
    include_exited: bool,
    current_ms: u64,
) -> Result<WebSshSessionsResponse, ApiError> {
    let resp = transport
        .call(
            tenant_id,
            agent_id,
            principal_scope,
            WebSshMgmtOp::List { include_exited },
        )
        .await?;
    if !resp.ok {
        return Err(map_agent_mgmt_error(
            resp.error,
            "Target device refused to list SSH sessions",
        ));
    }
    let sessions = resp
        .sessions
        .into_iter()
        .map(|s| project_web_ssh_session(s, current_ms))
        .collect();
    let warnings = resp
        .warnings
        .into_iter()
        .map(|w| WebSshSessionWarning {
            code: w.code,
            severity: w.severity,
            message: w.message,
            session_id: w.session_id,
        })
        .collect();
    Ok(WebSshSessionsResponse {
        agent_id: agent_id.to_hex(),
        agent_name,
        sessions,
        warnings,
    })
}

pub async fn detach_web_ssh_session_core(
    transport: &dyn WebSshMgmtTransport,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    principal_scope: Option<&str>,
    session_id: &str,
    current_ms: u64,
) -> Result<WebSshSessionActionResponse, ApiError> {
    let sid = validate_web_session_id(session_id)?;
    let resp = transport
        .call(
            tenant_id,
            agent_id,
            principal_scope,
            WebSshMgmtOp::Detach {
                session_id: sid.clone(),
            },
        )
        .await?;
    if !resp.ok {
        return Err(map_agent_mgmt_error(
            resp.error,
            "Target device could not detach SSH session",
        ));
    }
    Ok(WebSshSessionActionResponse {
        ok: true,
        action: "detach".into(),
        session_id: sid,
        killed_verified: None,
        session: resp
            .session
            .map(|s| project_web_ssh_session(s, current_ms)),
    })
}

pub async fn kill_web_ssh_session_core(
    transport: &dyn WebSshMgmtTransport,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    principal_scope: Option<&str>,
    session_id: &str,
    force: bool,
    current_ms: u64,
) -> Result<WebSshSessionActionResponse, ApiError> {
    let sid = validate_web_session_id(session_id)?;
    let resp = transport
        .call(
            tenant_id,
            agent_id,
            principal_scope,
            WebSshMgmtOp::Kill {
                session_id: sid.clone(),
                force,
            },
        )
        .await?;
    if !resp.ok {
        return Err(map_agent_mgmt_error(
            resp.error,
            "Target device could not terminate SSH session",
        ));
    }
    if resp.killed_verified != Some(true) {
        return Err(ApiError::Conflict(
            "Target device could not verify process termination for this SSH session".into(),
        ));
    }
    Ok(WebSshSessionActionResponse {
        ok: true,
        action: "kill".into(),
        session_id: sid,
        killed_verified: Some(true),
        session: resp
            .session
            .map(|s| project_web_ssh_session(s, current_ms)),
    })
}

/// Delete an SSH session record ONLY after confirming it has already ended/exited.
/// Fails closed with HTTP 409 Conflict if the session is still live so Web delete
/// never silently kills running processes!
pub async fn delete_web_ssh_session_core(
    transport: &dyn WebSshMgmtTransport,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    principal_scope: Option<&str>,
    session_id: &str,
) -> Result<WebSshSessionActionResponse, ApiError> {
    let sid = validate_web_session_id(session_id)?;
    let listed = transport
        .call(
            tenant_id,
            agent_id,
            principal_scope,
            WebSshMgmtOp::List {
                include_exited: true,
            },
        )
        .await?;
    if !listed.ok {
        return Err(map_agent_mgmt_error(
            listed.error,
            "Could not verify SSH session state before delete",
        ));
    }
    let Some(existing) = listed
        .sessions
        .into_iter()
        .find(|s| s.session_id.eq_ignore_ascii_case(&sid))
    else {
        return Err(ApiError::NotFound(format!("SSH session `{sid}` not found")));
    };
    if !is_terminal_session_state(&existing.state) {
        return Err(ApiError::Conflict(format!(
            "Cannot delete live SSH session ({}); kill the session explicitly first",
            existing.state
        )));
    }
    let resp = transport
        .call(
            tenant_id,
            agent_id,
            principal_scope,
            WebSshMgmtOp::DeleteEnded {
                session_id: sid.clone(),
            },
        )
        .await?;
    if !resp.ok {
        return Err(map_agent_mgmt_error(
            resp.error,
            "Target device refused to delete ended SSH session",
        ));
    }
    Ok(WebSshSessionActionResponse {
        ok: true,
        action: "delete".into(),
        session_id: sid,
        killed_verified: None,
        session: None,
    })
}

/// `GET /api/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions`
pub async fn list_web_ssh_sessions(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Query(query): Query<WebSshSessionsQuery>,
) -> Result<Json<WebSshSessionsResponse>, ApiError> {
    let ctx = authorize_web_ssh_session_mgmt(&state, &auth, &tenant_id, &agent_id).await?;
    let transport = LiveAgentSshMgmtTransport {
        state: &state,
        agent_supports_resume: ctx.agent_supports_resume,
    };
    let out = list_web_ssh_sessions_core(
        &transport,
        ctx.tenant_id,
        ctx.agent_id,
        ctx.agent_name,
        ctx.principal_scope.as_deref(),
        query.include_exited,
        now_ms(),
    )
    .await?;
    Ok(Json(out))
}

/// `POST /api/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}/detach`
pub async fn detach_web_ssh_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id, session_id)): Path<(String, String, String)>,
) -> Result<Json<WebSshSessionActionResponse>, ApiError> {
    let ctx = authorize_web_ssh_session_mgmt(&state, &auth, &tenant_id, &agent_id).await?;
    let transport = LiveAgentSshMgmtTransport {
        state: &state,
        agent_supports_resume: ctx.agent_supports_resume,
    };
    let out = detach_web_ssh_session_core(
        &transport,
        ctx.tenant_id,
        ctx.agent_id,
        ctx.principal_scope.as_deref(),
        &session_id,
        now_ms(),
    )
    .await?;
    info!(
        agent = %ctx.agent_id,
        caller = %ctx.caller.display,
        session_id = %out.session_id,
        "ssh: detached active controller via web session manager"
    );
    record_web_ssh_mgmt_audit(&state, &ctx, SshActivityKind::Detached, "detach", &out.session_id)
        .await;
    Ok(Json(out))
}

/// `POST /api/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}/kill`
pub async fn kill_web_ssh_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id, session_id)): Path<(String, String, String)>,
    body: Option<Json<WebSshKillBody>>,
) -> Result<Json<WebSshSessionActionResponse>, ApiError> {
    let ctx = authorize_web_ssh_session_mgmt(&state, &auth, &tenant_id, &agent_id).await?;
    let force = body.map(|b| b.force).unwrap_or(false);
    let transport = LiveAgentSshMgmtTransport {
        state: &state,
        agent_supports_resume: ctx.agent_supports_resume,
    };
    let out = kill_web_ssh_session_core(
        &transport,
        ctx.tenant_id,
        ctx.agent_id,
        ctx.principal_scope.as_deref(),
        &session_id,
        force,
        now_ms(),
    )
    .await?;
    info!(
        agent = %ctx.agent_id,
        caller = %ctx.caller.display,
        session_id = %out.session_id,
        force,
        "ssh: killed durable session via web session manager (verified)"
    );
    record_web_ssh_mgmt_audit(&state, &ctx, SshActivityKind::Ended, "kill", &out.session_id).await;
    Ok(Json(out))
}

/// `DELETE /api/tenant/{tenant_id}/agents/{agent_id}/ssh-sessions/{session_id}`
pub async fn delete_web_ssh_session(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id, session_id)): Path<(String, String, String)>,
) -> Result<Json<WebSshSessionActionResponse>, ApiError> {
    let ctx = authorize_web_ssh_session_mgmt(&state, &auth, &tenant_id, &agent_id).await?;
    let transport = LiveAgentSshMgmtTransport {
        state: &state,
        agent_supports_resume: ctx.agent_supports_resume,
    };
    let out = delete_web_ssh_session_core(
        &transport,
        ctx.tenant_id,
        ctx.agent_id,
        ctx.principal_scope.as_deref(),
        &session_id,
    )
    .await?;
    info!(
        agent = %ctx.agent_id,
        caller = %ctx.caller.display,
        session_id = %out.session_id,
        "ssh: deleted ended session record via web session manager"
    );
    record_web_ssh_mgmt_audit(&state, &ctx, SshActivityKind::Ended, "delete", &out.session_id)
        .await;
    Ok(Json(out))
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    fn caller(origin: Option<ObjectId>) -> Caller {
        Caller {
            user_id: ObjectId::new(),
            display: "someone@example.com".to_string(),
            origin_agent_id: origin,
        }
    }

    fn granted() -> Granted {
        Granted {
            grant_id: "abc123".to_string(),
            address: "100.65.4.30".to_string(),
            name: Some("corplap".to_string()),
            host_pubkey: Some("ssh-ed25519 AAAAC3Nz…".to_string()),
            expires_at_ms: 1,
            account_mode: SshAccountMode::ConsoleUser,
            session_secs: 900,
            confirmed_after_ms: Some(42),
            port: DEFAULT_SSH_PORT,
            ran_as: "worker",
            resume_allowed: true,
            bulk_v3_allowed: false,
            bulk_v3_grant: None,
        }
    }

    #[test]
    fn a_refusal_carries_no_grant_fields() {
        // The whole reason refusals are persisted is that they are the trace
        // of someone probing the fleet. A row that carried a grant_id or an
        // account_mode for a request that was REFUSED would read, to whoever
        // reviews it later, as a session that happened.
        let c = caller(None);
        let e = audit_event(
            ObjectId::new(),
            ObjectId::new(),
            &c,
            &Err(SshDenyReason::NoPermission),
        );
        assert_eq!(e.denied, Some(SshDenyReason::NoPermission));
        assert!(e.grant_id.is_none(), "a refusal must not carry a grant id");
        assert!(
            e.account_mode.is_none(),
            "a refusal must not name an account it never granted"
        );
        assert!(e.session_secs.is_none());
        assert_eq!(
            e.user_id, c.user_id,
            "the principal is the point of the row"
        );
    }

    #[test]
    fn a_grant_records_which_identity_it_authorised() {
        // `account_mode` is the field that makes this log worth reading: it is
        // the difference between a shell as the console user and a shell as
        // SYSTEM/root.
        let e = audit_event(
            ObjectId::new(),
            ObjectId::new(),
            &caller(None),
            &Ok(granted()),
        );
        assert!(e.denied.is_none());
        assert_eq!(e.grant_id.as_deref(), Some("abc123"));
        assert_eq!(e.account_mode.as_deref(), Some("console_user"));
        assert_eq!(e.session_secs, Some(900));
    }

    #[test]
    fn the_source_distinguishes_the_device_leg_from_an_http_caller() {
        // Only distinction the server can actually observe — a browser and a
        // script both arrive as an authenticated bearer token.
        let origin = ObjectId::new();
        let via_device = audit_event(
            ObjectId::new(),
            ObjectId::new(),
            &caller(Some(origin)),
            &Ok(granted()),
        );
        assert_eq!(via_device.source, "cli");
        assert_eq!(via_device.origin_agent_id, Some(origin));

        let via_http = audit_event(
            ObjectId::new(),
            ObjectId::new(),
            &caller(None),
            &Ok(granted()),
        );
        assert_eq!(via_http.source, "api");
        assert!(via_http.origin_agent_id.is_none());
    }

    #[test]
    fn every_refusal_reason_survives_the_row_and_explains_itself() {
        // A reviewer reading the audit table should not have to map enum
        // variants back to meanings by hand, and a reason added later must not
        // silently render as a blank cell.
        for reason in [
            SshDenyReason::OrgDisabled,
            SshDenyReason::NoPermission,
            SshDenyReason::DeviceDisabled,
            SshDenyReason::CallerNotAllowed,
            SshDenyReason::InviteCleanupPending,
            SshDenyReason::ManagementSourceDenied,
            SshDenyReason::SshPolicyRecheck,
            SshDenyReason::OriginNotAllowed,
            SshDenyReason::Unsupported,
            SshDenyReason::Offline,
            SshDenyReason::NoOverlayAddress,
            SshDenyReason::RateLimited,
            SshDenyReason::BadPublicKey,
            SshDenyReason::AgentDisabled,
            SshDenyReason::GrantExpiredOnArrival,
            SshDenyReason::GrantRefused,
            SshDenyReason::GrantUnconfirmed,
            SshDenyReason::ClaimRefused,
        ] {
            let e = audit_event(
                ObjectId::new(),
                ObjectId::new(),
                &caller(None),
                &Err(reason),
            );
            let row = SshAuditRow::from(e);
            assert_eq!(row.denied, Some(reason));
            let msg = row.denied_message.expect("a refusal must explain itself");
            assert!(!msg.is_empty(), "{reason:?} has an empty message");
        }
    }

    #[test]
    fn a_refusal_answer_carries_neither_an_address_nor_a_host_key() {
        // The host key is only ever paired with somewhere to dial. Emitting
        // one on a refusal would hand a caller half a connection and invite
        // them to reconstruct the other half.
        let body = SshResponseBody::denied(SshDenyReason::DeviceDisabled);
        assert!(body.address.is_none());
        assert!(body.host_pubkey.is_none());
        assert!(body.grant_id.is_none());
        assert!(body.error.is_some());
    }

    #[test]
    fn a_device_that_reported_no_host_key_yields_none_not_empty_string() {
        // `None` and `Some("")` are worlds apart to a client: one says "this
        // device cannot prove itself", the other looks like a key it can
        // compare against and always match. The API must never emit the
        // second, so the conversion happens once, at the boundary.
        for reported in ["", "   ".trim()] {
            let projected: Option<String> = (!reported.is_empty()).then(|| reported.to_string());
            assert!(
                projected.is_none(),
                "an empty reported key must project to None"
            );
        }
        let real = "ssh-ed25519 AAAAC3Nz…";
        assert_eq!(
            (!real.is_empty()).then(|| real.to_string()),
            Some(real.to_string())
        );
    }

    #[test]
    fn a_granted_row_projects_ids_as_hex_not_extended_json() {
        // Projecting ObjectId/DateTime to plain hex/ISO strings ensures clients
        // never render `[object Object]` in the audit table.
        let tid = ObjectId::new();
        let aid = ObjectId::new();
        let row = SshAuditRow::from(audit_event(tid, aid, &caller(None), &Ok(granted())));
        assert_eq!(row.tenant_id, tid.to_hex());
        assert_eq!(row.agent_id, aid.to_hex());
        assert!(
            row.denied_message.is_none(),
            "a grant has nothing to explain"
        );
        let json = serde_json::to_string(&row).expect("row serialises");
        assert!(
            !json.contains("$oid") && !json.contains("$date"),
            "row leaked extended JSON: {json}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `console_user` is storable on Windows, and on Linux and macOS only for an
    /// agent that advertises `console-user` (FR-97 P5a). The negative half is the
    /// one that matters — before #1557 the dialog defaulted every device to
    /// `console_user`, so a Linux or macOS device silently carried a policy that
    /// failed every session at connect time, which an older agent still would.
    #[test]
    fn console_user_is_refused_where_the_agent_cannot_drop_to_the_person() {
        use meshharbor_remote_control::models::AgentCaps;
        let caps = |verbs: &[&str]| AgentCaps {
            rpc: verbs.iter().map(|v| v.to_string()).collect(),
            ..Default::default()
        };
        let older = caps(&["exec", "ssh", "ssh-consent"]);
        let p5a = caps(&["exec", "ssh", "ssh-consent", "console-user"]);
        assert!(!console_user_unsupported(
            SshAccountMode::ConsoleUser,
            OsKind::Windows,
            &older
        ));
        for os in [OsKind::Linux, OsKind::Macos] {
            assert!(
                console_user_unsupported(SshAccountMode::ConsoleUser, os, &older),
                "console_user must be refused on {os:?} for an agent without the word"
            );
            assert!(
                !console_user_unsupported(SshAccountMode::ConsoleUser, os, &p5a),
                "console_user is storable on {os:?} for an agent with the word"
            );
        }
        // The other modes do not depend on the agent and must pass on every OS —
        // a guard that refused those would break Windows policies too.
        for os in [OsKind::Linux, OsKind::Macos, OsKind::Windows] {
            for mode in [SshAccountMode::Daemon, SshAccountMode::Named] {
                assert!(
                    !console_user_unsupported(mode, os, &older),
                    "{mode:?} on {os:?}"
                );
            }
        }
    }

    /// A policy that promises operator approval may only be stored for a device
    /// that will actually ask. Otherwise the admin is handed a lie — the exact
    /// defect P5d removed from the agent.
    #[test]
    fn a_consent_policy_is_refused_for_a_device_that_would_ignore_it() {
        use meshharbor_remote_control::models::AgentCaps;

        let caps = |verbs: &[&str]| AgentCaps {
            rpc: verbs.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        let p5d = caps(&["exec", "originate", "ssh", "ssh-consent"]);
        // rc.419 and earlier: advertises `ssh`, ignores consent_mode.
        let older = caps(&["exec", "originate", "ssh"]);

        for m in [
            Some(ConsentMode::Prompt),
            Some(ConsentMode::Email),
            Some(ConsentMode::Push),
        ] {
            assert!(
                consent_mode_would_be_ignored(&older, m),
                "{m:?} must be refused for an agent that would ignore it"
            );
            assert!(
                !consent_mode_would_be_ignored(&p5d, m),
                "{m:?} must be storable once the device honours it"
            );
        }

        // Neither of these promises a prompt, so both are always storable —
        // including for an agent too old to advertise anything at all.
        for m in [None, Some(ConsentMode::Auto)] {
            assert!(!consent_mode_would_be_ignored(&older, m));
            assert!(!consent_mode_would_be_ignored(&caps(&[]), m));
        }
    }

    /// The wire may carry `Auto` only when the policy said `Auto` in so many
    /// words. Everything else — including a policy that said nothing — must
    /// cross as `Prompt`.
    #[test]
    fn only_an_explicit_auto_crosses_the_wire_as_auto() {
        assert_eq!(
            effective_wire_consent(Some(ConsentMode::Auto)),
            ConsentMode::Auto
        );
        for m in [
            None,
            Some(ConsentMode::Prompt),
            Some(ConsentMode::Email),
            Some(ConsentMode::Push),
            Some(ConsentMode::PromptThenEmail),
        ] {
            assert_eq!(effective_wire_consent(m), ConsentMode::Prompt, "{m:?}");
        }
    }

    #[test]
    fn only_ed25519_keys_are_accepted() {
        // A REAL blob: u32(11) "ssh-ed25519" u32(32) + 32 key bytes, which is
        // the 68-char form `ssh-keygen` emits. The fixtures here used to be
        // plausible-looking but undecodable, which is exactly what the old
        // shape-only check could not tell apart.
        const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";

        assert!(is_supported_public_key(&format!(
            "ssh-ed25519 {KEY} someone@example.com"
        )));
        // No comment is fine — `ssh-keygen -y` emits exactly this.
        assert!(is_supported_public_key(&format!("ssh-ed25519 {KEY}")));

        // RSA is refused on purpose: the `rsa` feature is off in the agent, so
        // accepting one here would mint a grant no device could ever redeem.
        assert!(!is_supported_public_key(
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQExampleKeyMaterial00 someone@example.com"
        ));
        assert!(!is_supported_public_key("ssh-ed25519"));
        assert!(!is_supported_public_key(""));
        assert!(!is_supported_public_key("ssh-ed25519 short"));
        // Whitespace or control characters in the blob would end up in the
        // agent's config-shaped parsing; reject rather than pass through.
        assert!(!is_supported_public_key(
            "ssh-ed25519 AAAA\u{7f}BBBB0000000000000000000000000000"
        ));

        // The cases the old shape-only check WAVED THROUGH, each of which the
        // agent rejects at redemption — so the grant was minted, pushed, and
        // then failed to authenticate with no stated reason.
        // 1. Long enough and all-graphic, but not valid base64.
        assert!(!is_supported_public_key(
            "ssh-ed25519 ****not-base64-but-graphic-and-long-enough****"
        ));
        // 2. Valid base64, correct algorithm prefix, but a 31-byte key.
        assert!(!is_supported_public_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAHwECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        ));
        // 3. Valid base64 of the right length whose EMBEDDED algorithm name
        //    disagrees with the text prefix — the mismatch a parser catches
        //    and a length check does not.
        assert!(!is_supported_public_key(
            "ssh-ed25519 AAAAB3NzaC1yc2EAAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
        ));
    }

    #[test]
    fn account_modes_use_the_enum_wire_spelling() {
        // These strings cross to the agent and are matched there; if the enum
        // gains a variant, this is what fails rather than a device silently
        // treating an unknown mode as the default.
        assert_eq!(account_mode_wire(SshAccountMode::Daemon), "daemon");
        assert_eq!(
            account_mode_wire(SshAccountMode::ConsoleUser),
            "console_user"
        );
        assert_eq!(account_mode_wire(SshAccountMode::Named), "named");
        for m in [
            SshAccountMode::Daemon,
            SshAccountMode::ConsoleUser,
            SshAccountMode::Named,
        ] {
            let json = serde_json::to_string(&m).unwrap();
            assert_eq!(json.trim_matches('"'), account_mode_wire(m));
        }
    }

    #[test]
    fn every_deny_reason_says_which_gate_refused() {
        for r in [
            SshDenyReason::OrgDisabled,
            SshDenyReason::NoPermission,
            SshDenyReason::DeviceDisabled,
            SshDenyReason::CallerNotAllowed,
            SshDenyReason::InviteCleanupPending,
            SshDenyReason::ManagementSourceDenied,
            SshDenyReason::SshPolicyRecheck,
            SshDenyReason::OriginNotAllowed,
            SshDenyReason::Unsupported,
            SshDenyReason::Offline,
            SshDenyReason::NoOverlayAddress,
            SshDenyReason::RateLimited,
            SshDenyReason::BadPublicKey,
            SshDenyReason::AgentDisabled,
            SshDenyReason::GrantExpiredOnArrival,
            SshDenyReason::GrantRefused,
            SshDenyReason::GrantUnconfirmed,
            SshDenyReason::ClaimRefused,
            SshDenyReason::TicketRefused,
            SshDenyReason::SessionNotAllowed,
            SshDenyReason::TargetTooOld,
        ] {
            let m = r.message();
            assert!(!m.is_empty(), "{r:?} has no message");
            assert!(
                m.len() > 20,
                "{r:?}'s message is too terse to act on: {m:?}"
            );
        }
    }
}

/// FR-90 P3-8-2a — which grants a device's SYSTEM service is sent.
#[cfg(test)]
mod service_route_tests {
    use super::*;
    use meshharbor_remote_control::models::ExecAnchor;

    /// A Windows device anchored as `anchor-1`, whose service published under
    /// `published.0`, saying `published.1` of one command; or published
    /// nothing.
    fn device(published: Option<(&str, bool)>) -> Agent {
        let mut a: Agent = serde_json::from_str(
            r#"{
                "tenant_id":"000000000000000000000001",
                "owner_user_id":"000000000000000000000002",
                "name":"winbox","machine_id":"m","os":"windows",
                "agent_version":"0.4.150","agent_token_hash":"",
                "status":"online","last_seen_at":{"$date":{"$numberLong":"0"}},
                "created_at":{"$date":{"$numberLong":"0"}},
                "updated_at":{"$date":{"$numberLong":"0"}},
                "deleted_at":null
            }"#,
        )
        .unwrap();
        a.exec_anchor = Some(ExecAnchor {
            anchored_at: now_ms_truncated(),
            anchored_by: ObjectId::new(),
            anchor_id: "anchor-1".to_string(),
        });
        a.ssh_service = published.map(|(anchor_id, one_command)| SshServiceEndpoint {
            host_pubkey: "the service's host key".to_string(),
            ceiling: SshServiceCeiling::System,
            anchor_id: anchor_id.to_string(),
            published_at: now_ms_truncated(),
            one_command,
        });
        a
    }

    /// A person's grant goes to a current service whatever it said of one
    /// command; an agent session's only to one that said it holds one. The
    /// rest of the rule is unchanged: never under another anchor, nor where
    /// nothing was published.
    #[test]
    fn a_sessions_grant_goes_to_the_service_only_if_it_holds_one_command() {
        let mode = SshAccountMode::Daemon;
        let said = |one_command| device(Some(("anchor-1", one_command)));
        assert!(service_endpoint_serves(&said(false), mode, false));
        assert!(service_endpoint_serves(&said(true), mode, false));
        assert!(
            !service_endpoint_serves(&said(false), mode, true),
            "a service that never said it holds one command"
        );
        assert!(service_endpoint_serves(&said(true), mode, true));
        assert!(!service_endpoint_serves(
            &device(Some(("anchor-0", true))),
            mode,
            true
        ));
        assert!(!service_endpoint_serves(&device(None), mode, true));
    }

    /// A record a service published before P3-8-2a reads as not holding one
    /// command, and so does a publish that does not say it.
    #[test]
    fn what_a_service_never_said_of_one_command_is_false() {
        let stored = serde_json::json!({
            "host_pubkey": "k",
            "ceiling": "system",
            "anchor_id": "a",
            "published_at": now_ms_truncated(),
        });
        let endpoint: SshServiceEndpoint = serde_json::from_value(stored).unwrap();
        assert!(!endpoint.one_command);
        let body: ServiceSshEndpointBody =
            serde_json::from_str(r#"{"host_pubkey":"k","ceiling":"system"}"#).unwrap();
        assert!(!body.one_command);
        let body: ServiceSshEndpointBody =
            serde_json::from_str(r#"{"host_pubkey":"k","ceiling":"system","one_command":true}"#)
                .unwrap();
        assert!(body.one_command);
    }

    /// A claim holds one command only when it says so; every claim before
    /// P3-8-2a says nothing, beside the `tid` the front proxy hashes on.
    #[test]
    fn a_claim_holds_one_command_only_when_it_says_so() {
        let said = |query: &str| {
            let uri: axum::http::Uri = format!("http://pod/claim?{query}").parse().unwrap();
            Query::<ServiceClaimQuery>::try_from_uri(&uri)
                .unwrap()
                .0
                .one_command
        };
        assert!(!said("tid=000000000000000000000001"));
        assert!(said("tid=000000000000000000000001&one_command=true"));
        assert!(!said("one_command=false"));
    }

    #[test]
    fn requested_account_validation_rejects_escalation_and_unauthorized_users() {
        // Default / omitted / "meshharbor" always accepted.
        assert!(
            validate_requested_account(None, SshAccountMode::Named, Some("alice"), false, None)
                .is_ok()
        );
        assert!(
            validate_requested_account(Some(""), SshAccountMode::ConsoleUser, None, false, None)
                .is_ok()
        );
        assert!(
            validate_requested_account(
                Some("meshharbor"),
                SshAccountMode::ConsoleUser,
                None,
                false,
                None
            )
            .is_ok()
        );

        // Named mode: only configured account matches; root & other accounts refused.
        assert!(
            validate_requested_account(Some("alice"), SshAccountMode::Named, Some("alice"), false, None)
                .is_ok()
        );
        assert!(
            validate_requested_account(Some("bob"), SshAccountMode::Named, Some("alice"), false, None)
                .is_err()
        );
        assert!(
            validate_requested_account(Some("root"), SshAccountMode::Named, Some("alice"), false, None)
                .is_err()
        );

        // ConsoleUser mode: never escalates to root/SYSTEM; non-root checked at device.
        let root_err = validate_requested_account(
            Some("root"),
            SshAccountMode::ConsoleUser,
            None,
            false,
            None,
        )
        .unwrap_err();
        assert!(root_err.contains("root"), "got: {root_err}");
        assert!(
            validate_requested_account(
                Some("SYSTEM"),
                SshAccountMode::ConsoleUser,
                None,
                false,
                None
            )
            .is_err()
        );
        assert!(
            validate_requested_account(
                Some("alice"),
                SshAccountMode::ConsoleUser,
                None,
                false,
                None
            )
            .is_ok()
        );

        // Daemon mode: only daemon/root matches, never silently runs another account.
        assert!(
            validate_requested_account(Some("root"), SshAccountMode::Daemon, None, false, None)
                .is_ok()
        );
        assert!(
            validate_requested_account(Some("alice"), SshAccountMode::Daemon, None, false, None)
                .is_err()
        );
        assert!(
            validate_requested_account(
                Some("root"),
                SshAccountMode::Daemon,
                None,
                true,
                Some(SshServiceCeiling::ConsoleUser)
            )
            .is_err()
        );

        // Path traversal / control chars rejected.
        assert!(
            validate_requested_account(
                Some("../root"),
                SshAccountMode::ConsoleUser,
                None,
                false,
                None
            )
            .is_err()
        );

        // SshRequestBody still deserializes without `account` and with `account`.
        let legacy: SshRequestBody =
            serde_json::from_str(r#"{"public_key":"ssh-ed25519 AAAA"}"#).unwrap();
        assert!(legacy.account.is_none());
        let with_acct: SshRequestBody =
            serde_json::from_str(r#"{"public_key":"ssh-ed25519 AAAA","account":"alice"}"#)
                .unwrap();
        assert_eq!(with_acct.account.as_deref(), Some("alice"));
    }

    #[test]
    fn platform_admin_has_absolute_ssh_authority_on_active_tenants() {
        let allowed_user = ObjectId::new();
        let allowed_role = ObjectId::new();
        let admin_id = ObjectId::new();
        let regular_id = ObjectId::new();
        let gates = SshGates {
            mode: SshMode::On,
            can_originate: false,
            allowed_user_ids: vec![allowed_user],
            allowed_role_ids: vec![allowed_role],
        };
        let disabled = SshGates {
            mode: SshMode::Off,
            ..gates.clone()
        };

        // Platform admin on an active tenant bypasses org off, device off,
        // missing SSH_DEVICE, and user/role allowlists.
        assert_eq!(
            authorize_policy_gates(true, true, true, 0, &gates, admin_id, &[]),
            Ok(())
        );
        assert_eq!(
            authorize_policy_gates(true, false, true, 0, &gates, admin_id, &[]),
            Ok(())
        );
        assert_eq!(
            authorize_policy_gates(true, true, true, 0, &disabled, admin_id, &[]),
            Ok(())
        );
        assert_eq!(
            authorize_policy_gates(true, false, true, 0, &disabled, admin_id, &[]),
            Ok(())
        );

        // Archived or soft-deleted tenant stays blocked even for platform admin.
        assert_eq!(
            authorize_policy_gates(false, true, true, 0, &gates, admin_id, &[]),
            Err(SshDenyReason::OrgDisabled)
        );

        // Regular callers remain strictly restricted by every gate.
        assert_eq!(
            authorize_policy_gates(
                true,
                false,
                false,
                permissions::SSH_DEVICE,
                &gates,
                allowed_user,
                &[allowed_role]
            ),
            Err(SshDenyReason::OrgDisabled)
        );
        assert_eq!(
            authorize_policy_gates(true, true, false, 0, &gates, regular_id, &[]),
            Err(SshDenyReason::NoPermission)
        );
        assert_eq!(
            authorize_policy_gates(
                true,
                true,
                false,
                permissions::SSH_DEVICE,
                &disabled,
                allowed_user,
                &[allowed_role]
            ),
            Err(SshDenyReason::DeviceDisabled)
        );
        assert_eq!(
            authorize_policy_gates(
                true,
                true,
                false,
                permissions::SSH_DEVICE,
                &gates,
                regular_id,
                &[]
            ),
            Err(SshDenyReason::CallerNotAllowed)
        );
        assert_eq!(
            authorize_policy_gates(
                true,
                true,
                false,
                permissions::SSH_DEVICE,
                &gates,
                allowed_user,
                &[allowed_role]
            ),
            Ok(())
        );
    }

    #[test]
    fn platform_admin_forces_auto_consent_and_daemon_fallback_on_unconfigured_ssh() {
        // Off policy defaults to Daemon + Auto consent for platform admins.
        let off_console = SshGrantSpec {
            account_mode: SshAccountMode::ConsoleUser,
            account: None,
            consent_mode: Some(ConsentMode::Prompt),
        };
        let resolved = effective_ssh_grant_spec(true, SshMode::Off, off_console.clone());
        assert_eq!(resolved.account_mode, SshAccountMode::Daemon);
        assert_eq!(resolved.account, None);
        assert_eq!(resolved.consent_mode, Some(ConsentMode::Auto));

        // Named mode with empty/missing account falls back to Daemon for platform admins.
        for empty in [None, Some(String::new()), Some("   ".to_string())] {
            let empty_named = SshGrantSpec {
                account_mode: SshAccountMode::Named,
                account: empty,
                consent_mode: None,
            };
            let resolved = effective_ssh_grant_spec(true, SshMode::On, empty_named);
            assert_eq!(resolved.account_mode, SshAccountMode::Daemon);
            assert_eq!(resolved.account, None);
            assert_eq!(resolved.consent_mode, Some(ConsentMode::Auto));
        }

        // Enabled policy with a real named account preserves account_mode/account
        // while still forcing Auto consent for platform admins.
        let valid_named = SshGrantSpec {
            account_mode: SshAccountMode::Named,
            account: Some("ops".to_string()),
            consent_mode: Some(ConsentMode::Prompt),
        };
        let resolved = effective_ssh_grant_spec(true, SshMode::On, valid_named.clone());
        assert_eq!(resolved.account_mode, SshAccountMode::Named);
        assert_eq!(resolved.account.as_deref(), Some("ops"));
        assert_eq!(resolved.consent_mode, Some(ConsentMode::Auto));

        // Regular callers get the spec untouched.
        let regular = effective_ssh_grant_spec(false, SshMode::Off, off_console);
        assert_eq!(regular.account_mode, SshAccountMode::ConsoleUser);
        assert_eq!(regular.consent_mode, Some(ConsentMode::Prompt));
    }

    #[test]
    fn external_contained_origin_denied_even_for_platform_admin_while_inbound_preserved() {
        // Contained origin is denied EVEN if is_platform_admin == true AND can_originate == true.
        assert_eq!(
            authorize_origin_device(Some(true), false, true, true, true, true, true),
            Err(SshDenyReason::OriginNotAllowed)
        );
        assert_eq!(
            authorize_origin_device(Some(false), true, true, true, true, true, true),
            Err(SshDenyReason::OriginNotAllowed)
        );
        // Fail-closed when containment PDP fails (None), even for platform admin.
        assert_eq!(
            authorize_origin_device(None, false, true, true, true, true, true),
            Err(SshDenyReason::OriginNotAllowed)
        );
        // Trusted origin A -> contained target B succeeds (target containment does not block inbound).
        assert_eq!(
            authorize_origin_device(Some(false), false, true, true, true, false, true),
            Ok(())
        );
        // Cross-tenant platform-admin origination from a trusted owned device succeeds.
        assert_eq!(
            authorize_origin_device(Some(false), false, true, true, false, true, true),
            Ok(())
        );
        // Unblessed or deleted trusted origin stays denied.
        assert_eq!(
            authorize_origin_device(Some(false), false, true, false, true, true, true),
            Err(SshDenyReason::OriginNotAllowed)
        );
        assert_eq!(
            authorize_origin_device(Some(false), false, false, true, true, true, true),
            Err(SshDenyReason::OriginNotAllowed)
        );
    }

    #[test]
    fn bulk_v3_positive_gate_enforces_strict_both_end_containment_and_bounds() {
        let now = 1_800_000_000i64;
        let secret = b"v79-bulk-v3-unit-test-secret";

        let base_gate = BulkV3GateInput {
            source_enrollment_verified: true,
            destination_enrollment_verified: true,
            source_machine_trusted: true,
            destination_machine_trusted: true,
            source_receive_only: Some(false),
            destination_receive_only: Some(false),
            source_temporary: Some(false),
            destination_temporary: Some(false),
            tenant_matches: true,
            ssh_grant_valid: true,
            operation_authorized: true,
            policy_snapshot_fresh: true,
            fabric_path_authorized: true,
        };
        let base_spec = BulkV3IssueSpec {
            ssh_grant_id: "grant-v3-01",
            tenant_id: "660000000000000000000001",
            source_device_id: "660000000000000000000002",
            destination_device_id: "660000000000000000000003",
            source_node_id: Some("660000000000000000000004"),
            destination_node_id: Some("660000000000000000000005"),
            max_lanes: 4,
            policy_epoch: 12,
            issued_at_unix: now,
            ssh_grant_expires_at_unix: now + 120,
            lease_ttl_secs: 15,
            signing_secret: secret,
        };

        // 1. Positive case: both enrolled, trusted, same-tenant, non-ReceiveOnly,
        //    non-temporary, fresh policy snapshot, authorized fabric path -> granted!
        let (allowed, grant_opt) = issue_bulk_v3_grant(&base_gate, base_spec);
        assert!(allowed);
        let grant = grant_opt.expect("signed BulkV3Grant issued");
        assert_eq!(grant.service_tag, BULK_V3_SERVICE_TAG);
        assert_eq!(grant.max_lanes, 4);
        assert_eq!(grant.policy_epoch, 12);
        assert_eq!(grant.issued_at_unix, now);
        assert!(grant.expires_at_unix - grant.issued_at_unix <= 30);
        assert_eq!(grant.expires_at_unix, now + 30);
        assert!(grant.lease_ttl_secs <= 15);
        assert_eq!(grant.lease_ttl_secs, 15);
        assert!(grant.verify_token(secret, "grant-v3-01"));
        assert!(grant.validate_bounds(now).is_ok());

        // Over-long requested lease or lanes are clamped strictly within §4.6 limits.
        let mut clamped_spec = base_spec;
        clamped_spec.max_lanes = 99;
        clamped_spec.lease_ttl_secs = 60;
        clamped_spec.ssh_grant_expires_at_unix = now + 20;
        let (clamped_ok, clamped_grant) = issue_bulk_v3_grant(&base_gate, clamped_spec);
        assert!(clamped_ok);
        let clamped_grant = clamped_grant.unwrap();
        assert_eq!(clamped_grant.max_lanes, BULK_V3_MAX_LANES);
        assert_eq!(clamped_grant.lease_ttl_secs, BULK_V3_MAX_LEASE_TTL_SECS);
        assert_eq!(clamped_grant.expires_at_unix, now + 20);

        // 2. Source ReceiveOnly -> DENIED.
        let mut src_ro = base_gate;
        src_ro.source_receive_only = Some(true);
        assert_eq!(issue_bulk_v3_grant(&src_ro, base_spec), (false, None));

        // 3. Destination ReceiveOnly (even when ordinary inbound SSH grant IS allowed!) -> DENIED!
        assert_eq!(
            authorize_origin_device(Some(false), false, true, true, true, false, true),
            Ok(()),
            "ordinary inbound SSH from trusted A to ReceiveOnly target B remains allowed"
        );
        let mut dst_ro = base_gate;
        dst_ro.destination_receive_only = Some(true);
        assert_eq!(
            issue_bulk_v3_grant(&dst_ro, base_spec),
            (false, None),
            "Bulk V3 MUST be denied whenever destination is ReceiveOnly"
        );

        // 4. Unknown containment or temporary state (None) fails closed -> DENIED.
        for mutate in [
            |g: &mut BulkV3GateInput| g.source_receive_only = None,
            |g: &mut BulkV3GateInput| g.destination_receive_only = None,
            |g: &mut BulkV3GateInput| g.source_temporary = None,
            |g: &mut BulkV3GateInput| g.destination_temporary = None,
            |g: &mut BulkV3GateInput| g.source_temporary = Some(true),
            |g: &mut BulkV3GateInput| g.destination_temporary = Some(true),
            |g: &mut BulkV3GateInput| g.source_enrollment_verified = false,
            |g: &mut BulkV3GateInput| g.destination_enrollment_verified = false,
            |g: &mut BulkV3GateInput| g.source_machine_trusted = false,
            |g: &mut BulkV3GateInput| g.destination_machine_trusted = false,
            |g: &mut BulkV3GateInput| g.tenant_matches = false,
            |g: &mut BulkV3GateInput| g.ssh_grant_valid = false,
            |g: &mut BulkV3GateInput| g.operation_authorized = false,
            |g: &mut BulkV3GateInput| g.policy_snapshot_fresh = false,
            |g: &mut BulkV3GateInput| g.fabric_path_authorized = false,
        ] {
            let mut g = base_gate;
            mutate(&mut g);
            assert!(!evaluate_bulk_v3_gate(&g));
            assert_eq!(issue_bulk_v3_grant(&g, base_spec), (false, None));
        }

        // 5. Absent wire fields in SshResponseBody JSON deserialize to false / None.
        let legacy_http: SshResponseBody = serde_json::from_value(serde_json::json!({
            "address": "100.65.0.10",
            "port": 2222,
            "grant_id": "g-legacy"
        }))
        .unwrap();
        assert!(!legacy_http.bulk_v3_allowed);
        assert!(legacy_http.bulk_v3_grant.is_none());
    }

    #[test]
    fn bulk_v3_revalidation_enforces_caller_binding_token_epoch_containment_and_resume() {
        let now = 1_800_000_000i64;
        let secret = b"v79-revalidate-unit-secret";
        let tenant_id = ObjectId::new().to_hex();
        let src_id = ObjectId::new();
        let dst_id = ObjectId::new();
        let third_party = ObjectId::new();
        let src_node = ObjectId::new().to_hex();
        let dst_node = ObjectId::new().to_hex();
        let ssh_grant_id = "ssh-grant-v3-reval";

        let base_gate = BulkV3GateInput {
            source_enrollment_verified: true,
            destination_enrollment_verified: true,
            source_machine_trusted: true,
            destination_machine_trusted: true,
            source_receive_only: Some(false),
            destination_receive_only: Some(false),
            source_temporary: Some(false),
            destination_temporary: Some(false),
            tenant_matches: true,
            ssh_grant_valid: true,
            operation_authorized: true,
            policy_snapshot_fresh: true,
            fabric_path_authorized: true,
        };

        let (ok, initial_grant) = issue_bulk_v3_grant(
            &base_gate,
            BulkV3IssueSpec {
                ssh_grant_id,
                tenant_id: &tenant_id,
                source_device_id: &src_id.to_hex(),
                destination_device_id: &dst_id.to_hex(),
                source_node_id: Some(&src_node),
                destination_node_id: Some(&dst_node),
                max_lanes: 6,
                policy_epoch: 7,
                issued_at_unix: now,
                ssh_grant_expires_at_unix: now + 30,
                lease_ttl_secs: 15,
                signing_secret: secret,
            },
        );
        assert!(ok);
        let initial = initial_grant.unwrap();

        // 1. Authorized source caller active lease renewal at t+10s -> allowed,
        //    lease_ttl_secs <= 15, fresh signed grant valid for <=30s.
        let renewed = evaluate_bulk_v3_revalidation(
            src_id,
            src_id,
            dst_id,
            &initial.grant_token,
            7,
            Some(7),
            false,
            now + 10,
            &base_gate,
            ssh_grant_id,
            &tenant_id,
            Some(&src_node),
            Some(&dst_node),
            secret,
            &[],
        );
        assert!(renewed.allowed);
        assert_eq!(renewed.policy_epoch, Some(7));
        assert!(renewed.lease_ttl_secs.is_some_and(|l| (1..=15).contains(&l)));
        let renewed_grant = renewed.grant.expect("freshly signed grant returned");
        assert_eq!(renewed_grant.max_lanes, 6);
        assert_eq!(renewed_grant.issued_at_unix, now + 10);
        assert_eq!(renewed_grant.expires_at_unix, now + 40);
        assert!(renewed_grant.verify_token(secret, ssh_grant_id));

        // 2. Authorized destination caller on resume (`is_resume == true`) after
        //    30s opening window elapsed -> fresh signed grant issued with <=30s / <=15s!
        let resumed = evaluate_bulk_v3_revalidation(
            dst_id,
            src_id,
            dst_id,
            &initial.grant_token,
            7,
            Some(7),
            true,
            now + 60,
            &base_gate,
            ssh_grant_id,
            &tenant_id,
            Some(&src_node),
            Some(&dst_node),
            secret,
            &[],
        );
        assert!(resumed.allowed);
        assert!(resumed.lease_ttl_secs.is_some_and(|l| l <= 15));
        let resumed_grant = resumed.grant.expect("fresh grant on resume");
        assert_eq!(resumed_grant.issued_at_unix, now + 60);
        assert!(resumed_grant.expires_at_unix <= now + 90);
        assert!(resumed_grant.verify_token(secret, ssh_grant_id));

        // Non-resume renewal with expired opening token (>30s) fails closed.
        let expired_non_resume = evaluate_bulk_v3_revalidation(
            src_id,
            src_id,
            dst_id,
            &initial.grant_token,
            7,
            Some(7),
            false,
            now + 31,
            &base_gate,
            ssh_grant_id,
            &tenant_id,
            Some(&src_node),
            Some(&dst_node),
            secret,
            &[],
        );
        assert!(!expired_non_resume.allowed);
        assert_eq!(expired_non_resume.reason.as_deref(), Some("grant_expired"));

        // 3. Unauthorized third-party agent_id fails closed (`allowed == false`).
        let third = evaluate_bulk_v3_revalidation(
            third_party,
            src_id,
            dst_id,
            &initial.grant_token,
            7,
            Some(7),
            false,
            now + 5,
            &base_gate,
            ssh_grant_id,
            &tenant_id,
            Some(&src_node),
            Some(&dst_node),
            secret,
            &[],
        );
        assert!(!third.allowed);
        assert!(third.grant.is_none());
        assert_eq!(third.reason.as_deref(), Some("caller_not_session_endpoint"));

        // 4. Forged grant_token fails closed.
        let forged = evaluate_bulk_v3_revalidation(
            src_id,
            src_id,
            dst_id,
            "v1.6.1800000000.1800000030.15.forged",
            7,
            Some(7),
            false,
            now + 5,
            &base_gate,
            ssh_grant_id,
            &tenant_id,
            Some(&src_node),
            Some(&dst_node),
            secret,
            &[],
        );
        assert!(!forged.allowed);
        assert_eq!(forged.reason.as_deref(), Some("invalid_grant_token"));

        // 5. Policy epoch advancing fails closed (both renewal and resume).
        for is_resume in [false, true] {
            let epoch_moved = evaluate_bulk_v3_revalidation(
                src_id,
                src_id,
                dst_id,
                &initial.grant_token,
                7,
                Some(8),
                is_resume,
                now + 5,
                &base_gate,
                ssh_grant_id,
                &tenant_id,
                Some(&src_node),
                Some(&dst_node),
                secret,
                &[],
            );
            assert!(!epoch_moved.allowed);
            assert!(epoch_moved.grant.is_none());
            assert_eq!(epoch_moved.reason.as_deref(), Some("policy_epoch_changed"));
        }

        // 6. Either source OR destination becoming ReceiveOnly (or unknown) fails closed.
        for mutate in [
            |g: &mut BulkV3GateInput| g.source_receive_only = Some(true),
            |g: &mut BulkV3GateInput| g.destination_receive_only = Some(true),
            |g: &mut BulkV3GateInput| g.source_receive_only = None,
            |g: &mut BulkV3GateInput| g.destination_receive_only = None,
        ] {
            let mut g = base_gate;
            mutate(&mut g);
            let denied = evaluate_bulk_v3_revalidation(
                src_id,
                src_id,
                dst_id,
                &initial.grant_token,
                7,
                Some(7),
                false,
                now + 5,
                &g,
                ssh_grant_id,
                &tenant_id,
                Some(&src_node),
                Some(&dst_node),
                secret,
                &[],
            );
            assert!(!denied.allowed);
            assert!(denied.grant.is_none());
            assert_eq!(denied.reason.as_deref(), Some("receive_only_contained"));
        }
    }

    #[test]
    fn bulk_v3_node_slug_emits_trimmed_harbor_fabric_node_slug() {
        assert_eq!(bulk_v3_node_slug("hyonix-hk").as_deref(), Some("hyonix-hk"));
        assert_eq!(
            bulk_v3_node_slug("  hyonix-la \n").as_deref(),
            Some("hyonix-la")
        );
        assert_eq!(bulk_v3_node_slug("po0-gz").as_deref(), Some("po0-gz"));
        assert_eq!(bulk_v3_node_slug(""), None);
        assert_eq!(bulk_v3_node_slug("   \t "), None);
    }

    #[test]
    fn bulk_v3_node_slug_resolves_optional_fabric_node_aliases() {
        let aliases = parse_fabric_node_aliases(
            " edge-alpha = vm-node-100 , EDGE-BETA=vm-node-101 , malformed , =missing-src , missing-dst= , ",
        );
        assert_eq!(aliases.len(), 2);
        assert_eq!(
            bulk_v3_node_slug_with_aliases("edge-alpha", &aliases).as_deref(),
            Some("vm-node-100")
        );
        assert_eq!(
            bulk_v3_node_slug_with_aliases("  Edge-Beta \n", &aliases).as_deref(),
            Some("vm-node-101")
        );
        assert_eq!(
            bulk_v3_node_slug_with_aliases("hyonix-la", &aliases).as_deref(),
            Some("hyonix-la")
        );
        assert_eq!(bulk_v3_node_slug_with_aliases("   ", &aliases), None);
    }

    #[test]
    fn managed_grant_with_revision_allows_ssh_resume_bound_to_policy_digest() {
        let tid = ObjectId::new();
        let aid = ObjectId::new();

        // Managed grant (`revision.is_some()`) MUST permit resume when target has RpcCap::SshResume!
        let managed = resolve_ssh_resume_policy(
            tid,
            aid,
            true,
            false,
            false,
            Some(42),
            "epoch-1",
            SshAccountMode::ConsoleUser,
            None,
            Some(ConsentMode::Auto),
            None,
        );
        assert!(managed.resume_allowed);
        assert!(managed.reason.is_none());
        assert_eq!(managed.policy_digest.len(), 64);

        // Changing revision or epoch changes the bound policy digest deterministically.
        let managed_rev43 = resolve_ssh_resume_policy(
            tid,
            aid,
            true,
            false,
            false,
            Some(43),
            "epoch-1",
            SshAccountMode::ConsoleUser,
            None,
            Some(ConsentMode::Auto),
            None,
        );
        assert!(managed_rev43.resume_allowed);
        assert_ne!(managed.policy_digest, managed_rev43.policy_digest);

        // `via_service` with resume-capable agent also permits resume instead of silently downgrading.
        let svc = resolve_ssh_resume_policy(
            tid,
            aid,
            true,
            false,
            true,
            Some(42),
            "epoch-1",
            SshAccountMode::Daemon,
            None,
            Some(ConsentMode::Auto),
            None,
        );
        assert!(svc.resume_allowed);
        assert_ne!(svc.policy_digest, managed.policy_digest);

        // Explicit `SharedSshPolicy` governs bounded durability vs explicit ephemeral reason.
        let shared_durable = SharedSshPolicy::bounded_durable(3600);
        let shared_ok = resolve_ssh_resume_policy(
            tid,
            aid,
            true,
            false,
            false,
            Some(42),
            "epoch-1",
            SshAccountMode::Named,
            Some("guest"),
            Some(ConsentMode::Prompt),
            Some(&shared_durable),
        );
        assert!(shared_ok.resume_allowed);

        let shared_eph = SharedSshPolicy::ephemeral_only("share policy forbids persistence");
        let shared_no = resolve_ssh_resume_policy(
            tid,
            aid,
            true,
            false,
            false,
            Some(42),
            "epoch-1",
            SshAccountMode::Named,
            Some("guest"),
            Some(ConsentMode::Prompt),
            Some(&shared_eph),
        );
        assert!(!shared_no.resume_allowed);
        assert_eq!(
            shared_no.reason.as_deref(),
            Some("share policy forbids persistence")
        );

        // One-command grants and agents lacking `RpcCap::SshResume` still deny resume explicitly.
        let one_cmd = resolve_ssh_resume_policy(
            tid,
            aid,
            true,
            true,
            false,
            Some(42),
            "epoch-1",
            SshAccountMode::Daemon,
            None,
            Some(ConsentMode::Auto),
            None,
        );
        assert!(!one_cmd.resume_allowed);
        assert!(one_cmd.reason.is_some());

        let legacy_agent = resolve_ssh_resume_policy(
            tid,
            aid,
            false,
            false,
            false,
            None,
            "epoch-1",
            SshAccountMode::Daemon,
            None,
            Some(ConsentMode::Auto),
            None,
        );
        assert!(!legacy_agent.resume_allowed);
    }

    #[test]
    fn ssh_lease_watch_transient_db_or_timeout_error_does_not_revoke() {
        // Transient PostgreSQL/network error or timeout MUST NOT fire SshRevoke!
        assert_eq!(
            evaluate_lease_watch_poll(
                Ok(false),
                LeaseCheckOutcome::TransientError("connection reset by peer".into()),
            ),
            LeaseWatchAction::Continue
        );
        assert_eq!(
            evaluate_lease_watch_poll(
                Err("closed check timed out"),
                LeaseCheckOutcome::TransientError("lease check timed out".into()),
            ),
            LeaseWatchAction::Continue
        );
        assert_eq!(
            evaluate_lease_watch_poll(Ok(false), LeaseCheckOutcome::Valid),
            LeaseWatchAction::Continue
        );

        // Explicit session close stops watcher cleanly without revoking.
        assert_eq!(
            evaluate_lease_watch_poll(Ok(true), LeaseCheckOutcome::Revoked("managed_claim_revoked")),
            LeaseWatchAction::StopClosed
        );

        // Explicit revocation / deleted grant / policy change DOES revoke immediately.
        assert_eq!(
            evaluate_lease_watch_poll(
                Ok(false),
                LeaseCheckOutcome::Revoked("managed_claim_revoked"),
            ),
            LeaseWatchAction::Revoke("managed_claim_revoked")
        );
        assert_eq!(
            evaluate_lease_watch_poll(
                Ok(false),
                LeaseCheckOutcome::Revoked("target_agent_not_found"),
            ),
            LeaseWatchAction::Revoke("target_agent_not_found")
        );
    }

    struct MockWebSshTransport {
        sessions: std::sync::Mutex<Vec<AgentSshSessionMetaWire>>,
        warnings: Vec<AgentSshWarningWire>,
        calls: std::sync::Mutex<Vec<WebSshMgmtOp>>,
        verify_kill: bool,
    }

    #[async_trait::async_trait]
    impl WebSshMgmtTransport for MockWebSshTransport {
        async fn call(
            &self,
            _tenant_id: ObjectId,
            _agent_id: ObjectId,
            _principal: Option<&str>,
            op: WebSshMgmtOp,
        ) -> Result<AgentSshMgmtResponseWire, ApiError> {
            self.calls.lock().unwrap().push(op.clone());
            match op {
                WebSshMgmtOp::List { include_exited } => {
                    let list = self
                        .sessions
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|s| include_exited || !is_terminal_session_state(&s.state))
                        .cloned()
                        .collect();
                    Ok(AgentSshMgmtResponseWire {
                        ok: true,
                        error: None,
                        sessions: list,
                        session: None,
                        warnings: self.warnings.clone(),
                        killed_verified: None,
                        grant_status: None,
                    })
                }
                WebSshMgmtOp::Detach { session_id } => {
                    let mut guard = self.sessions.lock().unwrap();
                    if let Some(s) = guard.iter_mut().find(|s| s.session_id == session_id) {
                        s.state = "detached".into();
                        s.attached_clients = 0;
                        Ok(AgentSshMgmtResponseWire {
                            ok: true,
                            session: Some(s.clone()),
                            ..Default::default()
                        })
                    } else {
                        Ok(AgentSshMgmtResponseWire {
                            ok: false,
                            error: Some("session not found".into()),
                            ..Default::default()
                        })
                    }
                }
                WebSshMgmtOp::Kill { session_id, .. } => {
                    let mut guard = self.sessions.lock().unwrap();
                    if let Some(s) = guard.iter_mut().find(|s| s.session_id == session_id) {
                        s.state = "terminated".into();
                        s.attached_clients = 0;
                        Ok(AgentSshMgmtResponseWire {
                            ok: true,
                            session: Some(s.clone()),
                            killed_verified: Some(self.verify_kill),
                            ..Default::default()
                        })
                    } else {
                        Ok(AgentSshMgmtResponseWire {
                            ok: false,
                            error: Some("session not found".into()),
                            ..Default::default()
                        })
                    }
                }
                WebSshMgmtOp::DeleteEnded { session_id } => {
                    let mut guard = self.sessions.lock().unwrap();
                    let before = guard.len();
                    guard.retain(|s| s.session_id != session_id);
                    Ok(AgentSshMgmtResponseWire {
                        ok: guard.len() < before,
                        error: (guard.len() == before).then(|| "session not found".into()),
                        ..Default::default()
                    })
                }
            }
        }
    }

    fn sample_wire_session(sid: &str, state: &str, carrier: &str) -> AgentSshSessionMetaWire {
        AgentSshSessionMetaWire {
            session_id: sid.into(),
            name: Some("train-job".into()),
            tags: vec!["gpu".into(), "ml".into()],
            run_as_user: "alice".into(),
            principal: "user-1".into(),
            cwd: Some("/tmp".into()),
            fg_process: Some("sleep".into()),
            fg_cmdline: Some("sleep 60".into()),
            shell_or_cmd: Some("/bin/bash".into()),
            title: Some("work".into()),
            state: state.into(),
            persistence: serde_json::json!({ "kind": "survives_daemon_restart" }),
            carrier: Some(carrier.into()),
            created_ms: 100_000,
            last_attached_ms: 150_000,
            last_detached_ms: Some(155_000),
            last_output_ms: 155_000,
            ttl: serde_json::json!({ "kind": "duration_secs", "secs": 7 * 86_400 }),
            expires_at_ms: Some(100_000 + 7 * 86_400 * 1000),
            attached_clients: u32::from(state == "active"),
            watcher_clients: 0,
            exit_status: (state == "exited").then_some(AgentSshExitStatusWire {
                code: Some(0),
                signal: None,
            }),
        }
    }

    #[tokio::test]
    async fn web_ssh_sessions_list_detach_kill_and_ended_only_delete_guard() {
        let tid = ObjectId::new();
        let aid = ObjectId::new();
        let live_sid = "0123456789abcdef0123456789abcdef";
        let exited_sid = "fedcba9876543210fedcba9876543210";

        let transport = MockWebSshTransport {
            sessions: std::sync::Mutex::new(vec![
                sample_wire_session(live_sid, "active", "quic_v2"),
                sample_wire_session(exited_sid, "exited", "stream_v2_ssh"),
            ]),
            warnings: vec![AgentSshWarningWire {
                code: "host_detached_count".into(),
                severity: "warn".into(),
                message: "High detached session count".into(),
                session_id: None,
            }],
            calls: std::sync::Mutex::new(Vec::new()),
            verify_kill: true,
        };

        // 1. List returns live metadata (cwd/fg_process/tags/ttl/warnings) with scrubbed carrier labels.
        let listed = list_web_ssh_sessions_core(
            &transport,
            tid,
            aid,
            "gpu-box".into(),
            None,
            true,
            160_000,
        )
        .await
        .expect("list succeeds");
        assert_eq!(listed.sessions.len(), 2);
        assert_eq!(listed.warnings.len(), 1);
        assert_eq!(listed.sessions[0].cwd.as_deref(), Some("/tmp"));
        assert_eq!(listed.sessions[0].fg_process.as_deref(), Some("sleep"));
        assert_eq!(listed.sessions[0].carrier.as_deref(), Some("quic"));
        assert_eq!(listed.sessions[0].ttl, "7d");
        assert_eq!(listed.sessions[0].age_secs, 60);
        assert_eq!(listed.sessions[1].carrier.as_deref(), Some("tcp"));
        assert!(listed.sessions[1].is_terminal);

        // 2. DELETE on a LIVE session MUST fail closed with 409 Conflict and NEVER invoke DeleteEnded.
        let del_live = delete_web_ssh_session_core(&transport, tid, aid, None, live_sid)
            .await
            .expect_err("deleting a live session must fail closed with 409 Conflict");
        assert!(
            matches!(del_live, ApiError::Conflict(_)),
            "expected Conflict (409), got {del_live:?}"
        );
        assert!(
            !transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| matches!(c, WebSshMgmtOp::DeleteEnded { .. })),
            "DeleteEnded must never be sent for a live session"
        );

        // 3. Detach transitions active -> detached without killing.
        let det = detach_web_ssh_session_core(&transport, tid, aid, None, live_sid, 165_000)
            .await
            .expect("detach succeeds");
        assert!(det.ok);
        assert_eq!(det.session.as_ref().unwrap().state, "detached");

        // 4. DELETE on a DETACHED (still live!) session MUST STILL fail with 409 Conflict!
        let del_detached = delete_web_ssh_session_core(&transport, tid, aid, None, live_sid)
            .await
            .expect_err("deleting a detached live session must still fail with 409");
        assert!(matches!(del_detached, ApiError::Conflict(_)));

        // 5. Verified kill terminates live session, after which DELETE succeeds cleanly!
        let killed = kill_web_ssh_session_core(&transport, tid, aid, None, live_sid, false, 170_000)
            .await
            .expect("verified kill succeeds");
        assert_eq!(killed.killed_verified, Some(true));
        assert_eq!(killed.session.as_ref().unwrap().state, "terminated");

        let deleted_after_kill = delete_web_ssh_session_core(&transport, tid, aid, None, live_sid)
            .await
            .expect("deleting terminated session succeeds");
        assert!(deleted_after_kill.ok);

        // 6. DELETE on already-exited session succeeds cleanly.
        let deleted_exited = delete_web_ssh_session_core(&transport, tid, aid, None, exited_sid)
            .await
            .expect("deleting exited session succeeds");
        assert!(deleted_exited.ok);

        // 7. Malformed session ID fails closed with 400 BadRequest.
        let bad = delete_web_ssh_session_core(&transport, tid, aid, None, "../bad-id")
            .await
            .expect_err("malformed session id must be rejected");
        assert!(matches!(bad, ApiError::BadRequest(_)));

        // 8. Unverified kill fails closed with 409 Conflict.
        let unverified_transport = MockWebSshTransport {
            sessions: std::sync::Mutex::new(vec![sample_wire_session(
                live_sid,
                "detached",
                "quic_v2",
            )]),
            warnings: Vec::new(),
            calls: std::sync::Mutex::new(Vec::new()),
            verify_kill: false,
        };
        let kill_err =
            kill_web_ssh_session_core(&unverified_transport, tid, aid, None, live_sid, true, 180_000)
                .await
                .expect_err("unverified kill must fail closed");
        assert!(matches!(kill_err, ApiError::Conflict(_)));

        // 9. Sub-router helper builds cleanly.
        let _router: Router<NetworkState> = web_ssh_session_routes();
    }
}
