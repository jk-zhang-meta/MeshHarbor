// SPDX-License-Identifier: AGPL-3.0-only
//! An SSH activity report is necessary but cannot confer authority. Bind to
//! the original session, controlling principal, grant and local connection.
use super::{
    broker::{Registration, Work},
    rules::Approved,
};
use crate::{
    NetworkState,
    routes::agent_ssh::SshLease,
    shared_ssh::{self, SharedSshSession},
};
use meshharbor_core::grants::{self, BrowserProof};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::hub::ControlConnection;
use meshharbor_remote_control::signaling::ReturnContext;
use std::sync::Arc;

enum Origin {
    Share {
        session: ObjectId,
        account: String,
    },
    Invite {
        lease: Arc<SshLease>,
        browser: Option<BrowserProof>,
    },
}

pub(super) struct Parent {
    origin: Origin,
    pub actor: ObjectId,
    pub tenant: ObjectId,
    pub device: ObjectId,
    pub grant: String,
    pub until: i64,
    source: ObjectId,
    revision: u32,
    pub(super) connection: ControlConnection,
}

pub(crate) fn shared_context(
    state: &NetworkState,
    s: &SharedSshSession,
    account: &str,
) -> Option<(ReturnContext, Registration)> {
    if matches!(s.authority, shared_ssh::SessionAuthority::Return(_)) {
        return None;
    }
    state.return_access.register(Parent {
        actor: s.recipient,
        tenant: s.tenant_id,
        device: s.device,
        grant: s.ssh_grant_id.clone(),
        until: s.session_end_ms,
        source: s.grant,
        revision: s.revision,
        connection: s.connection.clone()?,
        origin: Origin::Share {
            session: s.id,
            account: account.into(),
        },
    })
}

pub(crate) async fn invite_context(
    state: &NetworkState,
    lease: Arc<SshLease>,
    session_secs: u64,
) -> Option<(ReturnContext, Registration)> {
    let (actor, tenant, device, grant) = lease.work_identity()?;
    let connection = state.fleet.rc_hub.control_connection(device, tenant)?;
    let mut eligible = meshharbor_mod_fleet::device_invite::live_for_agent(&state.fleet, device)
        .await
        .ok()?
        .into_iter()
        .filter(|row| {
            row.inviter_user_id == actor
                && row.tenant_id == tenant
                && row.agent_id == Some(device)
                && !row.revocation_pending
                && !row.activation_pending
                && row.features.as_ref().is_some_and(|f| f.valid() && f.ssh)
        });
    let row = eligible.next()?;
    if eligible.next().is_some() {
        return None;
    }
    let until = now_ms_truncated()
        .timestamp_millis()
        .saturating_add((session_secs * 1000) as i64)
        .min(row.access_until.timestamp_millis());
    state.return_access.register(Parent {
        actor,
        tenant,
        device,
        grant: grant.into(),
        until,
        source: row.id,
        revision: row.features_revision,
        connection,
        origin: Origin::Invite {
            lease,
            browser: grants::current_browser(),
        },
    })
}

impl Parent {
    pub(super) fn matches(&self, rule: &Approved) -> bool {
        self.device == rule.device_id
            && self.tenant == rule.source_tenant
            && self.source == rule.source_id
            && self.revision == rule.source_revision
            && match &self.origin {
                Origin::Share { account, .. } => {
                    rule.source_kind == "share"
                        && rule.source_account.as_deref() == Some(account.as_str())
                }
                Origin::Invite { .. } => {
                    rule.source_kind == "invite" && rule.source_account.is_none()
                }
            }
    }
}

impl Work {
    pub(super) fn connected(&self, state: &NetworkState) -> bool {
        let p = &self.parent;
        if !self.active() || !p.connection.current(&state.fleet.rc_hub) {
            return false;
        }
        let Some(live) = state.fleet.rc_hub.get_live_ssh(p.tenant, &p.grant) else {
            return false;
        };
        if live.user_id != Some(p.actor)
            || live.agent_id != p.device
            || live.grant_id.as_ref() != Some(&p.grant)
            || live.phase != "active"
            || live.resume_allowed
        {
            return false;
        }
        match &p.origin {
            Origin::Share { session, .. } => {
                live.shared_session_id == Some(*session)
                    && live.share_grant_id == Some(p.source)
                    && state.shared_ssh_sessions.contains_key(session)
            }
            Origin::Invite { .. } => live.shared_session_id.is_none(),
        }
    }

    pub(super) async fn current(&self, state: &NetworkState) -> bool {
        if !self.connected(state) {
            return false;
        }
        let p = &self.parent;
        let valid = match &p.origin {
            Origin::Share { session, .. } => {
                let Some(s) = state
                    .shared_ssh_sessions
                    .get(session)
                    .map(|s| s.value().clone())
                else {
                    return false;
                };
                s.ssh_grant_id == p.grant
                    && s.grant == p.source
                    && s.revision == p.revision
                    && s.device == p.device
                    && s.recipient == p.actor
                    && s.tenant_id == p.tenant
                    && shared_ssh::parent_valid(state, &s).await
            }
            Origin::Invite { lease, browser } => {
                grants::with_browser(browser.clone(), lease.current(state)).await
            }
        };
        valid && self.connected(state)
    }
}

#[cfg(test)]
impl Parent {
    pub(super) fn fixture(ctx: &meshharbor_core::AgentCtx, connection: ControlConnection) -> Self {
        Self {
            origin: Origin::Share {
                session: ObjectId::new(),
                account: "worker".into(),
            },
            actor: ObjectId::new(),
            tenant: ctx.tenant_id,
            device: ctx.agent_id,
            grant: ObjectId::new().to_hex(),
            until: now_ms_truncated().timestamp_millis() + 60_000,
            source: ObjectId::new(),
            revision: 1,
            connection,
        }
    }
}
