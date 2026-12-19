// SPDX-License-Identifier: AGPL-3.0-only
//! Bind an enrolled controller's browser proof to the Hub's exact session.
//! A proof is only a lookup key. Each use rechecks the current grant.

use std::{sync::Arc, time::Duration};

use meshharbor_core::grants::{self, BrowserProof};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::{models::EndReason, permissions::Permissions};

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
}

/// A legacy admission has no paired authority. Its watcher still observes
/// first enrollment, including during a pending consent prompt.
pub(crate) async fn authorize(
    state: &RemoteState,
    tenant: ObjectId,
    user: ObjectId,
    agent: ObjectId,
    permissions: Permissions,
) -> Result<Option<Binding>, Refusal> {
    let access = grants::access(&state.core, tenant, user, None, agent).await;
    if access.revision() == Some(-1) {
        return Err(Refusal::Unavailable);
    }
    if !access.permits_session(permissions) {
        return Err(Refusal::Denied);
    }
    if access.revision().is_none() {
        return Ok(None);
    }
    Ok(Some(Binding {
        tenant,
        user,
        agent,
        browser: Some(grants::current_browser().ok_or(Refusal::Denied)?),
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
            }
        }
    };
    binding.watch(state.clone(), session);
}

impl Binding {
    fn watch(self, state: RemoteState, session: ObjectId) {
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
                    let allowed = p.tenant_id == binding.tenant
                        && p.agent_id == binding.agent
                        && p.controller_user_id == binding.user
                        && tokio::time::timeout(
                            Duration::from_secs(3),
                            grants::with_browser(
                                binding.browser.clone(),
                                grants::access(
                                    &state.core,
                                    binding.tenant,
                                    binding.user,
                                    None,
                                    binding.agent,
                                ),
                            ),
                        )
                        .await
                        .is_ok_and(|a| a.permits_session(p.permissions));
                    if !allowed {
                        if state.grant_sessions.remove_if(&session, current).is_some() {
                            let _ = hub.terminate(session, EndReason::AdminTerminated);
                        }
                        return;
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
