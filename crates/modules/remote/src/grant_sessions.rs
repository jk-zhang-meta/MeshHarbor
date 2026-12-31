// SPDX-License-Identifier: AGPL-3.0-only
//! Bind an enrolled controller's browser proof to the Hub's exact session.
//! A proof is only a lookup key. Each use rechecks the current grant.

use std::{sync::Arc, time::Duration};

use meshharbor_core::grants::{self, BrowserProof};
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::{device_invite, management_consent};
use meshharbor_remote_control::{
    models::{AgentStatus, EndReason, FeaturePolicy},
    permissions::Permissions,
    session::FileChildPolicySnapshot,
};

use crate::RemoteState;

pub(crate) const DENIED: &str = "Device grants do not permit this session";

pub(crate) enum Refusal {
    Denied,
    Unavailable,
}

pub(crate) struct Binding {
    tenant: ObjectId,
    user: ObjectId,
    agent: ObjectId,
    browser: Option<BrowserProof>,
    operator: Option<Operator>,
    trusted_superadmin: bool,
    same_account: bool,
    remote_scope: Option<RemoteScopeBinding>,
}

/// Target-scoped Desktop Companion superadmin-device remote control binding.
/// Strictly bound to `(home_tenant_id, source_agent_id, policy_revision,
/// native_sid, target_tenant_id, target_agent_id)` and enforces Rule 8's
/// same-account clipboard boundary on every admission and watchdog check.
#[derive(Clone)]
pub(crate) struct RemoteScopeBinding {
    pub(crate) scope: grants::pairing::VerifiedRemoteScope,
    pub(crate) same_account: bool,
    pub(crate) policy: Option<FileChildPolicySnapshot>,
    pub(crate) requested: Permissions,
}

/// A device's management consent is separate from the browser's platform
/// confirmation. Pin both to the admission. A later opt-in starts a new
/// authorization epoch and cannot revive a session from a previous one.
#[derive(Clone)]
pub(crate) struct Operator {
    epoch: String,
    policy: Option<FileChildPolicySnapshot>,
    requested: Permissions,
    trusted_superadmin: bool,
}

impl Operator {
    pub(crate) fn new(
        epoch: String,
        policy: Option<FileChildPolicySnapshot>,
        requested: Permissions,
        trusted_superadmin: bool,
    ) -> Self {
        Self {
            epoch,
            policy,
            requested,
            trusted_superadmin,
        }
    }

    async fn current(
        &self,
        state: &RemoteState,
        binding: &Binding,
        held: Permissions,
    ) -> Result<bool, Refusal> {
        if !self.requested.contains(held) || held.is_empty() {
            return Ok(false);
        }
        let agent = match state
            .fleet
            .agents
            .find_live_in_tenant(binding.tenant, binding.agent)
            .await
        {
            Ok(agent) => agent,
            Err(meshharbor_services::dao::base::DaoError::NotFound) => return Ok(false),
            Err(_) => return Err(Refusal::Unavailable),
        };
        let tenant = match state.tenants.find_by_id(binding.tenant).await {
            Ok(tenant) => tenant,
            Err(meshharbor_services::dao::base::DaoError::NotFound) => return Ok(false),
            Err(_) => return Err(Refusal::Unavailable),
        };
        if agent.status == AgentStatus::Quarantined
            || tenant.deleted_at.is_some()
            || tenant.is_archived
        {
            return Ok(false);
        }
        if self.trusted_superadmin {
            if !binding.same_account && held.contains(Permissions::CLIPBOARD) {
                return Ok(false);
            }
            if grants::platform::web_superadmin_home(&state.core, binding.user)
                .await
                .is_none()
            {
                return Ok(false);
            }
            if self.policy.is_some()
                && self.policy
                    != FileChildPolicySnapshot::new(
                        tenant.security_revision(),
                        agent.access_policy_revision(),
                    )
            {
                return Ok(false);
            }
            return Ok(true);
        }
        let policy = crate::session_policy::wire(&tenant.settings.rc_session);
        if self.policy
            != FileChildPolicySnapshot::new(
                tenant.security_revision(),
                agent.access_policy_revision(),
            )
            || (held.contains(Permissions::FILES) && policy.files != FeaturePolicy::On)
            || (held.contains(Permissions::CLIPBOARD) && policy.clipboard != FeaturePolicy::On)
        {
            return Ok(false);
        }
        match operator_epoch(state, binding.user, binding.agent).await {
            Ok(epoch) => Ok(epoch.as_ref() == Some(&self.epoch)),
            Err(Refusal::Denied) => Ok(false),
            Err(Refusal::Unavailable) => Err(Refusal::Unavailable),
        }
    }
}

/// Only direct sessions may select this path. A personal browser, a share
/// and a device's own receipt never supply platform authority.
pub(crate) async fn operator_epoch(
    state: &RemoteState,
    user: ObjectId,
    agent: ObjectId,
) -> Result<Option<String>, Refusal> {
    if state.settings.auth.management_domain.is_none()
        || !grants::platform::active_for(user)
        || !management_consent::operator(&state.fleet, agent, user, None).await
    {
        return Ok(None);
    }
    let snapshot = device_invite::authorization_snapshot(&state.fleet, agent)
        .await
        .map_err(|_| Refusal::Unavailable)?;
    if snapshot.cleanup_pending {
        return Err(Refusal::Denied);
    }
    Ok(Some(snapshot.epoch))
}

/// Removing deployment configuration must never promote a device with
/// management history back into unrestricted legacy administration.
pub(crate) async fn managed_or_historical(state: &RemoteState, agent: ObjectId) -> bool {
    state.settings.auth.management_domain.is_some()
        || management_consent::has_history(&state.fleet, agent)
            .await
            .unwrap_or(true)
}

async fn ordinary_scope(
    state: &RemoteState,
    tenant: ObjectId,
    user: ObjectId,
    agent: ObjectId,
) -> Result<(), Refusal> {
    if !managed_or_historical(state, agent).await {
        return Ok(());
    }
    // A configured operator without this device's opt-in can still act
    // locally as a member. No platform role supplies that membership.
    if !grants::authority_tenant(&state.core, tenant, user).is_ok_and(|home| home == tenant) {
        return Err(Refusal::Denied);
    }
    match state.tenants.find_member(tenant, user).await {
        Ok(Some(member)) if !member.is_pending => Ok(()),
        Ok(_) => Err(Refusal::Denied),
        Err(_) => Err(Refusal::Unavailable),
    }
}

/// A legacy admission has no paired authority. Its watcher still observes
/// first enrollment, including during a pending consent prompt.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorize(
    state: &RemoteState,
    tenant: ObjectId,
    user: ObjectId,
    agent: ObjectId,
    permissions: Permissions,
    operator: Option<Operator>,
    trusted_superadmin: bool,
    same_account: bool,
    remote_scope: Option<RemoteScopeBinding>,
) -> Result<Option<Binding>, Refusal> {
    if trusted_superadmin {
        if !same_account && permissions.contains(Permissions::CLIPBOARD) {
            return Err(Refusal::Denied);
        }
        if grants::platform::web_superadmin_home(&state.core, user)
            .await
            .is_none()
        {
            return Err(Refusal::Denied);
        }
        return Ok(Some(Binding {
            tenant,
            user,
            agent,
            browser: grants::current_browser(),
            operator,
            trusted_superadmin: true,
            same_account,
            remote_scope: None,
        }));
    }
    if let Some(rs_bind) = remote_scope {
        if !rs_bind.same_account && permissions.contains(Permissions::CLIPBOARD) {
            return Err(Refusal::Denied);
        }
        let Some(live_rs) =
            grants::pairing::verify_remote_scope(&state.core, user, tenant, agent)
                .await
                .map_err(|_| Refusal::Unavailable)?
        else {
            return Err(Refusal::Denied);
        };
        if live_rs != rs_bind.scope {
            return Err(Refusal::Denied);
        }
        let access =
            grants::access(&state.core, tenant, user, Some(live_rs.source_agent_id), agent).await;
        if access.revision() == Some(-1) {
            return Err(Refusal::Unavailable);
        }
        if !access.permits_session(permissions) {
            return Err(Refusal::Denied);
        }
        return Ok(Some(Binding {
            tenant,
            user,
            agent,
            browser: Some(grants::current_browser().ok_or(Refusal::Denied)?),
            operator: None,
            trusted_superadmin: false,
            same_account: rs_bind.same_account,
            remote_scope: Some(rs_bind),
        }));
    }
    if operator.is_none() {
        ordinary_scope(state, tenant, user, agent).await?;
    }
    let access = grants::access(&state.core, tenant, user, None, agent).await;
    if access.revision() == Some(-1) {
        return Err(Refusal::Unavailable);
    }
    if !access.permits_session(permissions) {
        return Err(Refusal::Denied);
    }
    if access.revision().is_none() {
        if operator.is_some() {
            return Err(Refusal::Denied);
        }
        return Ok(None);
    }
    let browser = if operator.is_some() {
        Some(grants::current_browser().ok_or(Refusal::Denied)?)
    } else {
        grants::current_browser()
    };
    Ok(Some(Binding {
        tenant,
        user,
        agent,
        browser,
        operator,
        trusted_superadmin: false,
        same_account,
        remote_scope: None,
    }))
}

/// A reconnecting device cannot supply the controller's identity. Only reuse
/// a binding for the same session and the same parties read from its row.
pub(crate) fn saved_browser(
    state: &RemoteState,
    session: ObjectId,
    tenant: ObjectId,
    user: ObjectId,
    agent: ObjectId,
) -> Option<BrowserProof> {
    let b = state.grant_sessions.get(&session)?;
    if b.tenant != tenant || b.user != user || b.agent != agent {
        return None;
    }
    b.browser.clone()
}

/// Rechecks the original mode and lease for the exact Hub session. Never
/// upgrade a personal or shared session because the viewer entered platform
/// mode later, or downgrade a revoked operator session to personal access.
pub(crate) async fn bound_operator(
    state: &RemoteState,
    session: ObjectId,
    tenant: ObjectId,
    user: ObjectId,
    agent: ObjectId,
    held: Permissions,
) -> Result<Option<Operator>, Refusal> {
    let Some(binding) = state
        .grant_sessions
        .get(&session)
        .map(|entry| Arc::clone(entry.value()))
    else {
        // A share has its own independent watcher. For a direct session a
        // lost operator binding cannot prove which admission the host saw.
        if state.settings.auth.management_domain.is_some()
            && state.fleet.rc_hub.shared_lease(session).is_none()
            && grants::platform::configured_operator(&state.core)
                .map_or(true, |op| op.is_some_and(|(_, actor)| actor == user))
        {
            return Err(Refusal::Denied);
        }
        return Ok(None);
    };
    if binding.tenant != tenant || binding.user != user || binding.agent != agent {
        return Err(Refusal::Denied);
    }
    if !binding.is_operator() && !binding.trusted_superadmin && binding.remote_scope.is_none() {
        return Ok(None);
    }
    if !binding.permits(state, held).await
        || !state
            .grant_sessions
            .get(&session)
            .is_some_and(|entry| Arc::ptr_eq(&entry, &binding))
    {
        return Err(Refusal::Denied);
    }
    Ok(binding
        .operator
        .clone()
        .or_else(|| {
            binding
                .trusted_superadmin
                .then(|| Operator::new(String::new(), None, held, true))
        })
        .or_else(|| {
            binding
                .remote_scope
                .as_ref()
                .map(|rs| Operator::new(String::new(), rs.policy, held, true))
        }))
}

/// The Hub supplies every party for an unpaired legacy session, including
/// external and relayed requests. Once enrolled, no absent proof can pass.
pub(crate) fn watch(state: &RemoteState, session: ObjectId, binding: Option<Binding>) {
    let binding = match binding {
        Some(binding) => binding,
        None => {
            let Some(p) = state.fleet.rc_hub.held_parties(session) else {
                return;
            };
            Binding {
                tenant: p.tenant_id,
                user: p.controller_user_id,
                agent: p.agent_id,
                browser: None,
                operator: None,
                trusted_superadmin: false,
                same_account: true,
                remote_scope: None,
            }
        }
    };
    binding.watch(state.clone(), session);
}

impl Binding {
    pub(crate) fn is_operator(&self) -> bool {
        self.operator.is_some()
    }

    /// True when this binding is a cross-account superadmin (Web or device)
    /// remote-control session and must strip `Permissions::CLIPBOARD` per Rule 8.
    pub(crate) fn strips_clipboard(&self) -> bool {
        (self.trusted_superadmin && !self.same_account)
            || self
                .remote_scope
                .as_ref()
                .is_some_and(|rs| !rs.same_account)
    }

    /// True for a delegated management-domain operator (NOT Web superadmin),
    /// whose permissions are clamped to `operator_permissions()`.
    pub(crate) fn is_delegated_operator(&self) -> bool {
        self.operator.is_some() && !self.trusted_superadmin
    }

    /// The limiter and slot reservation can wait on other services after
    /// admission. Recheck the exact enrollment immediately before dispatch.
    pub(crate) async fn ready(
        &self,
        state: &RemoteState,
        policy: meshharbor_mod_fleet::hub::OrgPolicy,
    ) -> bool {
        if self.trusted_superadmin {
            return grants::platform::web_superadmin_home(&state.core, self.user)
                .await
                .is_some();
        }
        if let Some(rs_bind) = &self.remote_scope {
            return self.permits(state, rs_bind.requested).await;
        }
        let Some(operator) = self.operator.as_ref() else {
            return true;
        };
        let (held, _, _) = meshharbor_mod_fleet::hub::feature_grant(
            operator.requested,
            false,
            policy,
            None,
            meshharbor_remote_control::models::ConsentMode::Auto,
            false,
        );
        self.permits(state, held).await
    }

    async fn permits(&self, state: &RemoteState, held: Permissions) -> bool {
        matches!(self.check_permits(state, held).await, Ok(true))
    }

    /// Distinguishes an explicit denial (`Ok(false)`) from a transient storage
    /// error (`Err(Refusal::Unavailable)`), so the live session watcher does
    /// not falsely terminate an active session with `AdminTerminated` during a
    /// brief database I/O spike while still enforcing immediate revocation on
    /// explicit permission changes.
    async fn check_permits(&self, state: &RemoteState, held: Permissions) -> Result<bool, Refusal> {
        if self.trusted_superadmin {
            if !self.same_account && held.contains(Permissions::CLIPBOARD) {
                return Ok(false);
            }
            if grants::platform::web_superadmin_home(&state.core, self.user)
                .await
                .is_none()
            {
                return Ok(false);
            }
            if let Some(operator) = &self.operator {
                return operator.current(state, self, held).await;
            }
            let agent = match state
                .fleet
                .agents
                .find_live_in_tenant(self.tenant, self.agent)
                .await
            {
                Ok(a) => a,
                Err(meshharbor_services::dao::base::DaoError::NotFound) => return Ok(false),
                Err(_) => return Err(Refusal::Unavailable),
            };
            let tenant = match state.tenants.find_by_id(self.tenant).await {
                Ok(t) => t,
                Err(meshharbor_services::dao::base::DaoError::NotFound) => return Ok(false),
                Err(_) => return Err(Refusal::Unavailable),
            };
            return Ok(agent.status != AgentStatus::Quarantined
                && tenant.deleted_at.is_none()
                && !tenant.is_archived);
        }
        if let Some(rs_bind) = &self.remote_scope {
            if !rs_bind.same_account && held.contains(Permissions::CLIPBOARD) {
                return Ok(false);
            }
            if !rs_bind.requested.contains(held) || held.is_empty() {
                return Ok(false);
            }
            let Some(browser) = grants::current_browser() else {
                return Ok(false);
            };
            if !self
                .browser
                .as_ref()
                .is_some_and(|prior| prior.same_remote_scope(&browser, self.tenant, self.agent))
            {
                return Ok(false);
            }
            let Some(live_rs) =
                grants::pairing::verify_remote_scope(&state.core, self.user, self.tenant, self.agent)
                    .await
                    .map_err(|_| Refusal::Unavailable)?
            else {
                return Ok(false);
            };
            if live_rs != rs_bind.scope {
                return Ok(false);
            }
            let agent = match state
                .fleet
                .agents
                .find_live_in_tenant(self.tenant, self.agent)
                .await
            {
                Ok(a) => a,
                Err(meshharbor_services::dao::base::DaoError::NotFound) => return Ok(false),
                Err(_) => return Err(Refusal::Unavailable),
            };
            let tenant = match state.tenants.find_by_id(self.tenant).await {
                Ok(t) => t,
                Err(meshharbor_services::dao::base::DaoError::NotFound) => return Ok(false),
                Err(_) => return Err(Refusal::Unavailable),
            };
            if agent.status == AgentStatus::Quarantined
                || tenant.deleted_at.is_some()
                || tenant.is_archived
            {
                return Ok(false);
            }
            if rs_bind.policy.is_some()
                && rs_bind.policy
                    != FileChildPolicySnapshot::new(
                        tenant.security_revision(),
                        agent.access_policy_revision(),
                    )
            {
                return Ok(false);
            }
            let access = grants::access(
                &state.core,
                self.tenant,
                self.user,
                Some(rs_bind.scope.source_agent_id),
                self.agent,
            )
            .await;
            if access.revision() == Some(-1) {
                return Err(Refusal::Unavailable);
            }
            return Ok(access.permits_session(held));
        }
        if let Some(operator) = &self.operator {
            let Ok(home) = grants::authority_tenant(&state.core, self.tenant, self.user) else {
                return Ok(false);
            };
            let Some(browser) = grants::current_browser() else {
                return Ok(false);
            };
            if !self
                .browser
                .as_ref()
                .is_some_and(|prior| prior.same_platform(&browser, home))
            {
                return Ok(false);
            }
            if !operator.current(state, self, held).await? {
                return Ok(false);
            }
        } else if self.browser.is_some() {
            match ordinary_scope(state, self.tenant, self.user, self.agent).await {
                Ok(()) => {}
                Err(Refusal::Denied) => return Ok(false),
                Err(Refusal::Unavailable) => return Err(Refusal::Unavailable),
            }
        }
        let access = grants::access(&state.core, self.tenant, self.user, None, self.agent).await;
        if access.revision() == Some(-1) {
            return Err(Refusal::Unavailable);
        }
        Ok(access.permits_session(held))
    }

    fn watch(self, state: RemoteState, session: ObjectId) {
        /// Per-probe budget for the background grant recheck. High enough to
        /// ride out a 1–3s Postgres checkpoint spike without false kills.
        const WATCH_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
        /// Consecutive transient DB/timeout failures tolerated before failing
        /// closed. Explicit denials (`Ok(false)`) still terminate immediately.
        const MAX_TRANSIENT_FAILURES: u8 = 3;

        let binding = Arc::new(self);
        state.grant_sessions.insert(session, binding.clone());
        tokio::spawn(async move {
            let hub = &state.fleet.rc_hub;
            let window = if binding.browser.is_some() {
                meshharbor_mod_fleet::resume_scope::capped_window(
                    state.settings.rc.session_resume_secs,
                )
            } else {
                // No saved proof to retain through a device's disconnect.
                0
            };
            let mut detached = None;
            let mut transient_failures: u8 = 0;
            // A viewer may rejoin on a freshly paired connection while an
            // earlier check is awaiting storage. Only the latest binding acts.
            let current = |_: &ObjectId, v: &Arc<Binding>| Arc::ptr_eq(v, &binding);
            loop {
                if !state
                    .grant_sessions
                    .get(&session)
                    .is_some_and(|v| Arc::ptr_eq(&v, &binding))
                {
                    return;
                }
                if let Some(p) = hub.held_parties(session) {
                    detached = None;
                    if p.tenant_id != binding.tenant
                        || p.agent_id != binding.agent
                        || p.controller_user_id != binding.user
                    {
                        tracing::warn!(
                            session = %session.to_hex(),
                            agent = %binding.agent.to_hex(),
                            "grant watcher: session party mismatch — terminating"
                        );
                        if state.grant_sessions.remove_if(&session, current).is_some() {
                            let _ = hub.terminate(session, EndReason::AdminTerminated);
                        }
                        return;
                    }
                    match tokio::time::timeout(
                        WATCH_PROBE_TIMEOUT,
                        grants::with_browser(
                            binding.browser.clone(),
                            binding.check_permits(&state, p.permissions),
                        ),
                    )
                    .await
                    {
                        Ok(Ok(true)) => {
                            transient_failures = 0;
                        }
                        Ok(Ok(false)) => {
                            tracing::info!(
                                session = %session.to_hex(),
                                agent = %binding.agent.to_hex(),
                                user = %binding.user.to_hex(),
                                "grant watcher: access revoked or policy changed — terminating"
                            );
                            if state.grant_sessions.remove_if(&session, current).is_some() {
                                let _ = hub.terminate(session, EndReason::AdminTerminated);
                            }
                            return;
                        }
                        Ok(Err(Refusal::Denied)) => {
                            tracing::info!(
                                session = %session.to_hex(),
                                agent = %binding.agent.to_hex(),
                                user = %binding.user.to_hex(),
                                "grant watcher: access denied — terminating"
                            );
                            if state.grant_sessions.remove_if(&session, current).is_some() {
                                let _ = hub.terminate(session, EndReason::AdminTerminated);
                            }
                            return;
                        }
                        Ok(Err(Refusal::Unavailable)) | Err(_) => {
                            transient_failures = transient_failures.saturating_add(1);
                            tracing::warn!(
                                session = %session.to_hex(),
                                agent = %binding.agent.to_hex(),
                                consecutive = transient_failures,
                                limit = MAX_TRANSIENT_FAILURES,
                                "grant watcher: transient DB/timeout error during recheck"
                            );
                            if transient_failures >= MAX_TRANSIENT_FAILURES {
                                if state.grant_sessions.remove_if(&session, current).is_some() {
                                    let _ = hub.terminate(session, EndReason::AdminTerminated);
                                }
                                return;
                            }
                        }
                    }
                } else if detached
                    .get_or_insert_with(tokio::time::Instant::now)
                    .elapsed()
                    >= Duration::from_secs(u64::from(window))
                {
                    state.grant_sessions.remove_if(&session, current);
                    return;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
}
