// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! The controller's side of remote desktop (FR-69 P6): the `rc:*` frames a
//! browser tab sends over the user socket — the authz + consent-mode gate
//! for `rc:session.request`, the dispatch into the Hub, and the cross-pod
//! paths when the agent is homed on another pod (relay first, rehome
//! second). The host's user socket keeps the upgrade, the Hub registration
//! of the controller's sender and the pump; it hands each `rc:*` text frame
//! to [`handle_controller_frame`] with that sender, and treats a `false` as
//! "not ours".

use meshharbor_core::grants;
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::hub::{DispatchCtx, OrgPolicy};
use meshharbor_mod_fleet::management_consent;
use meshharbor_mod_fleet::nudge::{note_agent_offline_evidence, spawn_agent_nudge};
use meshharbor_remote_control::{
    models::{ConsentMode, FeaturePolicy},
    permissions::Permissions,
    signaling::{ClientMsg, Role, ServerMsg},
};
use tracing::{info, warn};

use crate::{RemoteState, grant_sessions};

/// One controller frame, with what the socket knows about the connection
/// that sent it.
pub struct ControllerFrame<'a> {
    pub user_id: ObjectId,
    /// The controller's display name (what the host's consent prompt shows).
    pub controller_name: &'a str,
    /// The Hub-registered sender for this browser connection: how replies
    /// and errors reach the tab.
    pub controller_tx: &'a meshharbor_remote_control::session::ClientTx,
    /// The raw text frame (parsed here, not by the socket).
    pub text: &'a str,
    /// PR-1 rehome — the affinity key this connection dialed with (`None` =
    /// a key-less dial) and when it established.
    pub dialed_tid: Option<&'a str>,
    pub conn_established_ms: i64,
    /// PR-2 relay — the connection id the owner pod's proxy routes replies to.
    pub connection_id: &'a str,
}

// Only this module can construct the post-authentication/PDP token. It owns
// the exact parsed request and current sender; no wire or relay DTO carries it.
struct LocalPdpRequest {
    request: ClientMsg,
    user_id: ObjectId,
    controller_tx: meshharbor_remote_control::session::ClientTx,
    policy_snapshot: Option<meshharbor_remote_control::session::FileChildPolicySnapshot>,
}

#[derive(Default)]
struct RequestOrigin {
    local_pdp_verified: bool,
    snapshot: Option<meshharbor_remote_control::session::FileChildPolicySnapshot>,
    binding: Option<grant_sessions::Binding>,
    missing_agent: Option<ObjectId>,
}

/// FR-101 P4a — how many session requests one caller may send one device in a
/// minute. No legitimate client comes near it. The viewer's reconnect ladder
/// (250 ms doubling to a steady 8 s, `RC_RECONNECT_LADDER_MS`) asks about a
/// dozen times in its first minute, so this leaves room for several tabs at
/// once. A refusal still spends a slot (`RateLimiter::check`), so a caller who
/// keeps hammering stays refused for the window, and `rate_limited` is not a
/// code the viewer retries.
pub const SESSION_REQUESTS_PER_MINUTE: u32 = 60;

/// The whole controller path for one `rc:*` frame: the authz gate, the
/// session-request ceiling, then the dispatch. Returns `false` when the frame
/// was not an `rc:*` message at all
/// (the socket then runs its other arms); a denial is answered on the
/// controller's sender and counts as handled.
pub async fn handle_controller_frame(state: &RemoteState, frame: ControllerFrame<'_>) -> bool {
    if matches!(
        serde_json::from_str::<ClientMsg>(frame.text),
        Ok(ClientMsg::SharedLeaseChallenge { .. })
    ) {
        let _ = frame.controller_tx.try_send(ServerMsg::Error {
            session_id: None,
            code: "permission_denied".into(),
            message: "Shared lease challenges are authenticated-agent-only".into(),
            open_nonce: None,
        });
        return true;
    }
    // FR-52 P3c — an external-access login is not a session: it has its own
    // gates and never reaches the Hub. Before the authz gate below, which
    // would judge an outsider by a membership they do not have.
    if let Some(handled) = crate::extauth::intercept(state, &frame) {
        return handled;
    }
    // Authorization + consent-mode gate for `rc:session.request`
    // (self-control / admin / REMOTE_CONTROL + per-device allowlist +
    // quarantine). A non-request rc:* message resolves to `Ok(Prompt)` and
    // falls straight through to dispatch (the mode is unused for it).
    let mut origin = RequestOrigin::default();
    let authz = match resolve_session_authz_with_origin(
        state,
        frame.user_id,
        frame.text,
        &mut origin,
    )
    .await
    {
        Ok(a) => a,
        Err(reason) => {
            warn!(user_id = ?frame.user_id, %reason, "rc:session.request denied by authz gate");
            let _ = frame.controller_tx.try_send(ServerMsg::Error {
                session_id: None,
                code: "permission_denied".to_string(),
                message: reason,
                open_nonce: None,
            });
            return true;
        }
    };
    if let Some(agent_id) = origin.missing_agent {
        let e = meshharbor_remote_control::Error::AgentOffline(agent_id.to_hex());
        let _ = frame.controller_tx.try_send(ServerMsg::Error {
            session_id: None,
            code: error_code(&e).into(),
            message: e.to_string(),
            open_nonce: None,
        });
        return true;
    }
    // FR-101 P4a — the ceiling, checked AFTER the authz gate, as exec's is.
    // A refusal then names a caller who was allowed to ask at all, and a
    // caller who was not never spends a slot. Session requests ride the
    // control WS, which the per-IP HTTP governor never sees: without this a
    // signed-in caller could ask one device for sessions as fast as the socket
    // carries them, each a consent prompt in front of the person there.
    if let Ok(ClientMsg::SessionRequest { agent_id, .. }) =
        serde_json::from_str::<ClientMsg>(frame.text)
        && !state.session_request_limiter.check(
            frame.user_id,
            agent_id,
            SESSION_REQUESTS_PER_MINUTE,
        )
    {
        warn!(
            user_id = %frame.user_id,
            %agent_id,
            limit = SESSION_REQUESTS_PER_MINUTE,
            "rc:session.request refused: over the per-device ceiling"
        );
        let _ = frame.controller_tx.try_send(ServerMsg::Error {
            session_id: None,
            code: "rate_limited".to_string(),
            message: format!(
                "Too many session requests to this device: at most {SESSION_REQUESTS_PER_MINUTE} a \
                 minute. Wait a minute and connect again."
            ),
            open_nonce: None,
        });
        return true;
    }
    let local_pdp_request = match serde_json::from_str::<ClientMsg>(frame.text) {
        Ok(
            request @ ClientMsg::SessionRequest {
                share_grant_id: None,
                ..
            },
        ) if origin.local_pdp_verified
            && !authz.silent_monitor
            && matches!(authz.mode, ConsentMode::Auto | ConsentMode::Prompt)
            && authz.override_reason.is_none() =>
        {
            Some(LocalPdpRequest {
                request,
                user_id: frame.user_id,
                controller_tx: frame.controller_tx.clone(),
                policy_snapshot: origin.snapshot,
            })
        }
        _ => None,
    };
    dispatch_controller_rc(
        state,
        local_pdp_request,
        origin.binding,
        frame.user_id,
        frame.controller_name,
        frame.controller_tx,
        frame.text,
        authz.mode,
        authz.override_reason,
        authz.input_mode,
        authz.tenant_name,
        authz.may_record,
        authz.rc_overlay,
        authz.session_policy,
        authz.max_duration,
        authz.idle_secs,
        authz.lock_on_end,
        authz.org_session_cap,
        authz.silent_monitor,
        authz.superadmin_override,
        frame.dialed_tid,
        frame.conn_established_ms,
        frame.connection_id,
    )
    .await
}

/// Route a parsed `rc:*` message coming from a controller browser tab.
/// Returns `true` if the message was handled, `false` if it wasn't rc:*.
#[allow(clippy::too_many_arguments)]
async fn dispatch_controller_rc(
    state: &RemoteState,
    local_pdp_request: Option<LocalPdpRequest>,
    binding: Option<grant_sessions::Binding>,
    user_id: ObjectId,
    controller_name: &str,
    controller_tx: &meshharbor_remote_control::session::ClientTx,
    text: &str,
    consent_mode: ConsentMode,
    override_reason: Option<String>,
    // P6 — the device's `AccessPolicy.input_mode` (resolved by the authz
    // gate alongside `consent_mode`); forwarded to the agent's arbiter.
    input_mode: Option<meshharbor_remote_control::models::InputMode>,
    // Multi-org — the org name the host's consent prompt should name
    // (resolved by the same gate).
    tenant_name: Option<String>,
    // FR-85 P3 — may this controller record (resolved by the same gate)?
    may_record: bool,
    // #1882 — may the session use the overlay (the device's policy, resolved
    // by the same gate)?
    rc_overlay: bool,
    // FR-101 P2 — the org's session policy (resolved by the same gate).
    session_policy: OrgPolicy,
    // FR-101 P4b — the org's maximum session length (the same gate).
    max_duration: Option<std::time::Duration>,
    // P4b-2 — the idle limit, org's and device's (the same gate).
    idle_secs: Option<u32>,
    // FR-99 P3b — the device's lock ask (the same gate).
    lock_on_end: Option<meshharbor_remote_control::models::LockOnEnd>,
    // FR-115 P3 — the device org's concurrent-session cap (the same gate).
    org_session_cap: Option<u32>,
    // 0.5.0 — server-validated admin silent monitor (watch + optional takeover).
    silent_monitor: bool,
    // Server-attested superadmin remote desktop override (never client-settable).
    superadmin_override: bool,
    // PR-1 rehome direction inputs: the affinity key this conn DIALED
    // with (None = key-less legacy/racy dial) and when it established.
    dialed_tid: Option<&str>,
    conn_established_ms: i64,
    // PR-2 relay: this browser socket's connection id - the address the
    // owner pod's proxy pump routes replies back to.
    connection_id: &str,
) -> bool {
    let hub = &state.fleet.rc_hub;
    let (mut parsed, local_pdp, local_pdp_snapshot) = match local_pdp_request {
        Some(token) => {
            if token.user_id != user_id || !token.controller_tx.same_channel(controller_tx) {
                return true; // private-token identity mismatch: never downgrade into legacy dispatch
            }
            (token.request, true, token.policy_snapshot)
        }
        None => match serde_json::from_str::<ClientMsg>(text) {
            Ok(parsed) => (parsed, false, None),
            Err(_) => return false,
        },
    };
    if binding
        .as_ref()
        .is_some_and(grant_sessions::Binding::is_delegated_operator)
        && let ClientMsg::SessionRequest { permissions, .. } = &mut parsed
    {
        // Clients routinely ask for RECORD and optionally AUDIO or PRIVACY.
        // These are outside voluntary management for delegated operators,
        // whereas trusted-workspace Super-Admin retains full capabilities.
        *permissions &= operator_permissions();
    }
    if binding
        .as_ref()
        .is_some_and(grant_sessions::Binding::strips_clipboard)
        && let ClientMsg::SessionRequest { permissions, .. } = &mut parsed
    {
        // Rule 8: cross-account superadmin-device desktop remote control
        // strictly excludes clipboard synchronization.
        *permissions = superadmin_remote_scope_permissions(*permissions, false);
    }
    if let ClientMsg::SessionQuality {
        session_id,
        rx_loss_permille,
        tx_loss_permille,
        freeze_count,
        candidate_type,
        escaped,
        ..
    } = &parsed
    {
        hub.record_session_quality(
            *session_id,
            user_id,
            *rx_loss_permille,
            *tx_loss_permille,
            *freeze_count,
            candidate_type.as_deref(),
            *escaped,
        );
        return true;
    }
    // Consent may have sat unanswered for some time. Check the actual grant
    // before forwarding a new or renegotiated media offer to this device.
    if let ClientMsg::SdpOffer { session_id, .. } = &parsed
        && let Some(p) = hub.held_parties(*session_id)
        && p.controller_user_id == user_id
        && !match grant_sessions::bound_operator(
            state,
            *session_id,
            p.tenant_id,
            user_id,
            p.agent_id,
            p.permissions,
        )
        .await
        {
            Ok(Some(_)) => true,
            Ok(None) => grants::access(&state.core, p.tenant_id, user_id, None, p.agent_id)
                .await
                .permits_session(p.permissions),
            Err(_) => false,
        }
    {
        let _ = controller_tx.try_send(ServerMsg::Error {
            session_id: Some(*session_id),
            code: "permission_denied".into(),
            message: grant_sessions::DENIED.into(),
            open_nonce: None,
        });
        return true;
    }
    let file_child_session_id = match &parsed {
        ClientMsg::FileChildReserve { session_id, .. }
        | ClientMsg::FileSdpOffer { session_id, .. }
        | ClientMsg::FileIce { session_id, .. }
        | ClientMsg::FileChildComplete { session_id, .. }
        | ClientMsg::FileChildRevokeAck { session_id, .. }
        | ClientMsg::FileSdpAnswer { session_id, .. } => Some(*session_id),
        _ => None,
    };
    let mut file_child_watch_ctx = None;
    if let ClientMsg::FileChildReserve {
        session_id,
        direction,
        ..
    }
    | ClientMsg::FileSdpOffer {
        session_id,
        direction,
        ..
    } = &parsed
    {
        match hub.session_file_child_target_for_direction(
            *session_id,
            user_id,
            controller_tx,
            *direction,
        ) {
            Ok((agent_id, tenant_id, _)) => {
                let current_snapshot = resolve_file_child_policy_snapshot(
                    state,
                    *session_id,
                    user_id,
                    agent_id,
                    tenant_id,
                )
                .await;
                match hub.admit_file_child_policy_snapshot_for_direction(
                    *session_id,
                    user_id,
                    controller_tx,
                    *direction,
                    current_snapshot,
                ) {
                    Ok(start_watch) => {
                        file_child_watch_ctx =
                            Some((*session_id, agent_id, tenant_id, start_watch));
                    }
                    Err(e) => {
                        let message = refusal_message(state, &e).await;
                        let _ = controller_tx.try_send(ServerMsg::Error {
                            session_id: Some(*session_id),
                            code: controller_error_code(&e, true).to_string(),
                            message,
                            open_nonce: None,
                        });
                        return true;
                    }
                }
            }
            Err(e) => {
                let message = refusal_message(state, &e).await;
                let _ = controller_tx.try_send(ServerMsg::Error {
                    session_id: error_session_id(&e).or(Some(*session_id)),
                    code: controller_error_code(&e, true).to_string(),
                    message,
                    open_nonce: None,
                });
                return true;
            }
        }
    }
    let is_session_request = matches!(&parsed, ClientMsg::SessionRequest { .. });
    // FR-130 P1b-2 — the viewer's half of a held session, all of it inert at
    // window 0. Its rejoin is answered here, on the pod its socket reached
    // (`crate::rejoin`). A request first ends what it `replaces` and what is
    // held for this person on that device, before the org's slot below is
    // claimed. And an end the controller asks for of a session no hub here
    // holds is written to the row (`crate::row_end`); the hub's own dispatch
    // then finds nothing of it to end, as before.
    match &parsed {
        ClientMsg::SessionRejoin { session_id } => {
            let viewer = crate::rejoin::Viewer {
                user_id,
                name: controller_name,
                tx: controller_tx,
                connection_id,
            };
            crate::rejoin::rejoin(state, viewer, *session_id).await;
            return true;
        }
        ClientMsg::SessionRequest {
            agent_id, replaces, ..
        } if !silent_monitor => {
            crate::row_end::before_request(state, user_id, *agent_id, *replaces).await;
        }
        ClientMsg::Terminate {
            session_id, reason, ..
        } => {
            crate::row_end::controller_end(state, user_id, *session_id, *reason).await;
        }
        _ => {}
    }
    // FR-115 P3b — on the pod that owns the device, the org's cap is a
    // cluster-wide slot, claimed here because the hub is synchronous: the
    // org's own sessions and the external ones run for it share one count.
    // A device on another pod is claimed for there, when the relay lands.
    let mut org_session_cap = org_session_cap;
    let mut slot = None;
    if let ClientMsg::SessionRequest { agent_id, .. } = &parsed
        && let Some(cap) = org_session_cap
        && crate::slots::enabled(state)
        && let Some(org) = hub.agent_org(*agent_id)
    {
        use crate::slots::SlotDecision;
        use meshharbor_core::cluster::session_slots::SlotScope;
        match crate::slots::claim(state, SlotScope::Org(org), user_id, *agent_id, cap).await {
            SlotDecision::Claimed(lease) => {
                slot = Some(lease);
                org_session_cap = None; // the slot IS the count
            }
            SlotDecision::Fallback => {}
            SlotDecision::Full {
                cap,
                holder_user,
                holder_agent,
            } => {
                let e = meshharbor_remote_control::Error::OrgSessionLimit {
                    cap,
                    holder_user,
                    holder_agent,
                };
                let _ = controller_tx.try_send(ServerMsg::Error {
                    session_id: None,
                    code: error_code(&e).to_string(),
                    message: refusal_message(state, &e).await,
                    open_nonce: None,
                });
                return true;
            }
        }
    }
    let continues = if let ClientMsg::SessionRequest {
        agent_id,
        share_grant_id: None,
        continues_from: Some(prev_sid),
        ..
    } = &parsed
    {
        crate::row_end::validate_continues_from(state, user_id, *agent_id, Some(*prev_sid)).await
    } else {
        None
    };
    let mut ctx = DispatchCtx {
        role: Role::Controller,
        user_id: Some(user_id),
        agent_id: None,
        controller_name: Some(controller_name.to_string()),
        controller_tx: Some(controller_tx.clone()),
        consent_mode,
        // PR-2: the relay needs its own copy after ctx takes this one.
        override_reason: override_reason.clone(),
        input_mode,
        tenant_name: tenant_name.clone(),
        may_record,
        rc_overlay,
        session_policy,
        max_duration,
        idle_secs,
        lock_on_end,
        org_session_cap,
        slot: slot.clone(),
        // Set below by the share gate, and only for a shared request.
        share_files_account: None,
        continues,
        silent_monitor,
        superadmin_override,
    };
    // …and so does the cross-pod relay, for the same reason.
    let relay_tenant_name = tenant_name;
    // Recheck the share at the actual creation site, not just a UI/check endpoint.
    // The files gate runs here too: what FILES becomes on THIS agent (stripped
    // for one that would run a recipient's file operations as root/SYSTEM) and
    // the share account the device runs them as.
    let shared_scope = match crate::device_share::scope_for_request(state, user_id, &parsed)
        .await
        .and_then(|v| {
            v.map(|(scope, access)| {
                crate::device_share::files_gate(&access, scope.asked).map(|gate| (scope, gate))
            })
            .transpose()
        }) {
        Ok(v) => v.map(|(mut scope, gate)| {
            scope.consent_mode = ctx.consent_mode;
            scope.asked = gate.permissions;
            if let ClientMsg::SessionRequest { permissions, .. } = &mut parsed {
                *permissions = gate.permissions;
            }
            ctx.share_files_account = gate.account;
            scope
        }),
        Err(reason) => {
            if let Some(lease) = &slot {
                crate::slots::release_unused(state, lease, None).await;
            }
            let _ = controller_tx.try_send(ServerMsg::Error {
                session_id: None,
                code: "permission_denied".into(),
                message: reason,
                open_nonce: None,
            });
            return true;
        }
    };
    if let Some(binding) = &binding
        && !binding.ready(state, session_policy).await
    {
        if let Some(lease) = &slot {
            crate::slots::release_unused(state, lease, None).await;
        }
        let _ = controller_tx.try_send(ServerMsg::Error {
            session_id: None,
            code: "permission_denied".into(),
            message: grant_sessions::DENIED.into(),
            open_nonce: None,
        });
        return true;
    }
    let mut created_session = None;
    let dispatched = if local_pdp {
        hub.dispatch_local_pdp_session_request(&ctx, parsed, local_pdp_snapshot)
            .map(|id| created_session = id)
    } else {
        hub.dispatch_capturing_session(&ctx, parsed, &mut created_session)
    };
    if let Some((session_id, agent_id, tenant_id, start_watch)) = file_child_watch_ctx {
        if dispatched.is_ok() {
            if start_watch || hub.ensure_file_child_watch_started(session_id) {
                watch_file_child_session(
                    state.clone(),
                    session_id,
                    user_id,
                    controller_tx.clone(),
                    agent_id,
                    tenant_id,
                );
            }
        } else {
            hub.release_file_child_watch_if_idle(session_id);
        }
    }
    let managed = binding.is_some();
    if dispatched.is_ok()
        && let Some(session) = created_session
    {
        if let Some(scope) = shared_scope {
            crate::device_share::watch_session(state.clone(), session, scope);
        } else {
            grant_sessions::watch(state, session, binding);
        }
    }
    // FR-115 P3b — a slot the hub did not take (it refused, or coalesced the
    // request into a session that already exists) goes back now.
    if let Some(lease) = &slot {
        let created = hub.session_snapshot(lease.session).map(|_| lease.session);
        crate::slots::release_unused(state, lease, created).await;
    }
    if let Err(e) = dispatched {
        warn!(%user_id, %e, "rc:* dispatch failed (controller)");
        // C-2 rehome: a SessionRequest that missed the LOCAL hub while a
        // FOREIGN pod holds a fresh presence record is a cross-pod split,
        // not a real offline. Tell the controller which state it's in
        // (`agent_on_other_pod` → the UI force-redials its WS and retries
        // once) and nudge the owning pod to cycle the agent's WS if idle —
        // both ends then re-land at the current LB hash. Probe budget
        // 250 ms; on any probe failure fall through to the honest
        // `agent_offline`.
        if is_session_request
            && let meshharbor_remote_control::error::Error::AgentOffline(agent_hex) = &e
            && let Some(redis) = &state.redis_pubsub
            && let Ok(Ok(Some(owner))) = tokio::time::timeout(
                std::time::Duration::from_millis(250),
                redis.agent_presence_foreign(agent_hex),
            )
            .await
        {
            note_agent_offline_evidence(state, agent_hex.clone(), "controller_session");
            meshharbor_core::cluster::metrics::bump(
                &meshharbor_core::cluster::metrics::RC_REHOME_TOTAL,
            );
            let record = meshharbor_core::cluster::directory::OwnerRecord::parse(&owner);
            let owner_pod = record
                .as_ref()
                .map(|r| r.pod_id.clone())
                .unwrap_or_default();
            let agent_since_ms = record.map(|r| r.since_ms).unwrap_or(0);
            // PR-2 relay FIRST: make the cross-pod session WORK now;
            // convergence (controller re-key, or the agent's own next
            // natural reconnect) proceeds without user-visible errors.
            // No nudge on the relay path - an idle-nudge racing the
            // relayed create would tear the session it just built.
            // The legacy relay carries no browser proof. For an enrolled
            // target, take the existing rehome path and pair on the owner pod.
            if !managed && let Ok(frame_val) = serde_json::from_str::<serde_json::Value>(text) {
                match crate::relay::relay_rc_frame(
                    state,
                    &owner_pod,
                    connection_id,
                    user_id,
                    controller_name,
                    consent_mode,
                    &override_reason,
                    input_mode,
                    &relay_tenant_name,
                    may_record,
                    rc_overlay,
                    session_policy,
                    max_duration,
                    idle_secs,
                    lock_on_end,
                    org_session_cap,
                    silent_monitor,
                    superadmin_override,
                    &frame_val,
                )
                .await
                {
                    Ok(None) => {
                        info!(
                            %user_id,
                            agent = %agent_hex,
                            %owner_pod,
                            "cross-pod rc miss: relayed to owner pod"
                        );
                        return true;
                    }
                    Ok(Some((code, message))) => {
                        // The owner's Hub answered authoritatively
                        // (agent_busy, permission_denied, ...) - same
                        // surface as a local dispatch failure.
                        let _ = controller_tx.try_send(ServerMsg::Error {
                            session_id: None,
                            code,
                            message,
                            open_nonce: None,
                        });
                        return true;
                    }
                    Err(()) => { /* relay unavailable - PR-1 path below */ }
                }
            }
            // PR-1 direction rule: only a correctly-keyed conn that is
            // provably NEWER than the agent's registration justifies
            // nudging the agent; every other shape means the CONTROLLER
            // is the mis-placed party (the 2026-08-04 incident) and a
            // nudge would bounce a correctly-homed, possibly busy agent.
            // One agent lookup for its tenant; on failure the helper
            // falls back to controller-moves (never nudge on doubt).
            let agent_tenant_hex = match ObjectId::parse_str(agent_hex) {
                Ok(aid) => state
                    .fleet
                    .agents
                    .find_by_id(aid)
                    .await
                    .map(|a| a.tenant_id.to_hex())
                    .unwrap_or_default(),
                Err(_) => String::new(),
            };
            let direction = meshharbor_mod_fleet::nudge::rehome_direction(
                dialed_tid,
                &agent_tenant_hex,
                conn_established_ms,
                agent_since_ms,
                state.settings.rc.rehome_direction_guard_ms,
            );
            match direction {
                meshharbor_mod_fleet::nudge::RehomeDirection::ControllerMove { reason } => {
                    meshharbor_core::cluster::metrics::bump(
                        &meshharbor_core::cluster::metrics::RC_REHOME_CONTROLLER_TOTAL,
                    );
                    info!(
                        %user_id,
                        agent = %agent_hex,
                        %owner_pod,
                        ?dialed_tid,
                        reason,
                        "cross-pod rc miss: controller re-dials (nudge suppressed)"
                    );
                }
                meshharbor_mod_fleet::nudge::RehomeDirection::NudgeAgent => {
                    info!(
                        %user_id,
                        agent = %agent_hex,
                        %owner_pod,
                        "cross-pod rc miss: agent judged parked; nudging owner pod"
                    );
                    spawn_agent_nudge(&state.fleet, owner_pod, agent_hex.clone());
                }
            }
            // Pod identity stays in server logs; the wire carries only
            // the actionable fact (the UI re-keys + redials on it).
            let _ = controller_tx.try_send(ServerMsg::Error {
                session_id: None,
                code: "agent_on_other_pod".to_string(),
                message: "agent is homed on another pod; re-dial and retry".to_string(),
                open_nonce: None,
            });
            return true;
        }
        // PR-2: a session-scoped frame (answer / ice / terminate) whose
        // session lives on another pod - this conn relayed its create
        // there. Forward it: the owner holding the session dispatches;
        // an owner that lost it answers session_not_found, which is the
        // honest surface either way.
        if matches!(
            &e,
            meshharbor_remote_control::error::Error::SessionNotFound(_)
        ) {
            let owners: Vec<String> = state
                .remote_rc_conns
                .get(connection_id)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            if !owners.is_empty()
                && let Ok(frame_val) = serde_json::from_str::<serde_json::Value>(text)
            {
                let mut refusal: Option<(String, String)> = None;
                for owner in owners {
                    match crate::relay::relay_rc_frame(
                        state,
                        &owner,
                        connection_id,
                        user_id,
                        controller_name,
                        consent_mode,
                        &override_reason,
                        input_mode,
                        &relay_tenant_name,
                        may_record,
                        rc_overlay,
                        session_policy,
                        max_duration,
                        idle_secs,
                        lock_on_end,
                        org_session_cap,
                        silent_monitor,
                        superadmin_override,
                        &frame_val,
                    )
                    .await
                    {
                        Ok(None) => return true,
                        Ok(Some(cm)) => refusal = Some(cm),
                        Err(()) => {}
                    }
                }
                if let Some((code, message)) = refusal {
                    let _ = controller_tx.try_send(ServerMsg::Error {
                        session_id: error_session_id(&e),
                        code,
                        message,
                        open_nonce: None,
                    });
                    return true;
                }
            }
        }
        // Phase A-1 split-evidence probe for the remaining offline paths
        // (non-session-request messages, probe timeouts).
        if let meshharbor_remote_control::error::Error::AgentOffline(agent_hex) = &e {
            note_agent_offline_evidence(state, agent_hex.clone(), "controller_session");
        }
        // Surface the failure to the controller so the UI can exit its
        // "Requesting session…" spinner instead of hanging. Best-effort —
        // the controller may already be closing.
        let message = refusal_message(state, &e).await;
        let _ = controller_tx.try_send(ServerMsg::Error {
            session_id: error_session_id(&e).or(file_child_session_id),
            code: controller_error_code(&e, file_child_session_id.is_some()).to_string(),
            message,
            open_nonce: None,
        });
    }
    true
}

/// The message a refused controller reads. `e.to_string()` for every error
/// but FR-115's session cap, where the hub hands over only ids: those become
/// who holds the slot and on which device, so the person asking can end
/// that session or upgrade. A lookup that fails falls back to the plain
/// sentence, never to an error of its own.
pub(crate) async fn refusal_message(
    state: &RemoteState,
    e: &meshharbor_remote_control::Error,
) -> String {
    let meshharbor_remote_control::Error::OrgSessionLimit {
        cap,
        holder_user,
        holder_agent,
    } = e
    else {
        return e.to_string();
    };
    let who = match ObjectId::parse_str(holder_user) {
        Ok(uid) => state
            .users
            .find_by_id(uid)
            .await
            .ok()
            .map(|u| u.display_name)
            .filter(|n| !n.trim().is_empty()),
        Err(_) => None,
    };
    let device = match ObjectId::parse_str(holder_agent) {
        Ok(aid) => state
            .fleet
            .agents
            .find_by_id(aid)
            .await
            .ok()
            .map(|a| a.display_name.unwrap_or(a.name))
            .filter(|n| !n.trim().is_empty()),
        Err(_) => None,
    };
    let at_a_time = if *cap == 1 {
        "one remote session at a time".to_string()
    } else {
        format!("{cap} remote sessions at a time")
    };
    let holder = match (who, device) {
        (Some(w), Some(d)) => format!("{w} is connected to {d} right now"),
        (Some(w), None) => format!("{w} is in a session right now"),
        (None, Some(d)) => format!("a session to {d} is open right now"),
        (None, None) => "a session is open right now".to_string(),
    };
    // A cap above one is Pro's, one per billed seat: it already has "one per
    // user", so the way past it is a session ending or Business.
    let way_out = if *cap == 1 {
        "End that session, or upgrade the plan for one remote session per user."
    } else {
        "End a session, or move to Business for sessions without a cap."
    };
    format!("Your organization's plan runs {at_a_time}, and {holder}. {way_out}")
}

/// Result of the session authz gate: the effective consent mode plus a VALIDATED
/// admin break-glass reason (Phase 5). `override_reason` is `Some` only when an
/// `ADMINISTRATOR` force-started a device they don't own with a non-empty reason
/// — in which case `mode` is `Auto` (consent skipped) and the Hub records an
/// `AdminOverride` audit.
pub struct SessionAuthz {
    pub mode: ConsentMode,
    pub override_reason: Option<String>,
    /// P6 — the device's `AccessPolicy.input_mode` (None = free default).
    pub input_mode: Option<meshharbor_remote_control::models::InputMode>,
    /// Multi-org — display name of the organization this session happens in,
    /// so the host's consent prompt can say WHICH org is asking. Resolved
    /// from the agent row the gate already loads. `None` on the early-out
    /// paths (non-session-request, unknown agent) where no prompt follows.
    pub tenant_name: Option<String>,
    /// FR-85 P3 — may this controller RECORD the device's screen? The
    /// device's owner, an ADMINISTRATOR, or a holder of
    /// `RECORD_REMOTE_SCREEN` — and ⚠️ never under break-glass: that path
    /// forces `ConsentMode::Auto`, and a forced, unconsented session that
    /// could also record would be covert monitoring (docs §11.4). The hub
    /// strips `Permissions::RECORD` from the grant when this is false.
    pub may_record: bool,
    /// #1882 — the device's `AccessPolicy.rc_overlay`, resolved: may the
    /// session's ICE use the WireGuard overlay? Like `input_mode` it is the
    /// DEVICE's setting and rides every allowed outcome; `false` on the
    /// early-out paths, which never build a session.
    pub rc_overlay: bool,
    /// FR-101 P2 — the org's session policy for clipboard, files and audio,
    /// from the tenant row this gate already reads. It binds every
    /// controller, the owner and break-glass included (the hub decides what
    /// `ask` means for each). [`OrgPolicy::Unavailable`] on the early-out
    /// paths and when the row could not be read, so a database blip refuses
    /// the features instead of granting them on a guess.
    pub session_policy: OrgPolicy,
    /// FR-101 P4b — the org's maximum session length, from the same tenant
    /// row; every controller is bound by it. `None` when unset, on the
    /// early-out paths, and when the row could not be read: no limit, the
    /// behaviour from before it, rather than ending sessions on a guess.
    pub max_duration: Option<std::time::Duration>,
    /// FR-101 P4b-2 — the idle limit in seconds: the shorter of the org's
    /// (the same tenant row) and the device's own
    /// (`AccessPolicy::auto_terminate_idle_minutes`). The device keeps it.
    /// `None` when neither sets one and on the early-out paths; an unreadable
    /// tenant row leaves the device's own, never a guess at the org's.
    pub idle_secs: Option<u32>,
    /// FR-99 P3b — what the device's access policy asks of the session's end
    /// (`AccessPolicy::lock_on_end_ask`). It binds every controller, the
    /// owner and break-glass included: it describes the device, not who is
    /// asking. `None` when nothing is asked and on the early-out paths.
    pub lock_on_end: Option<meshharbor_remote_control::models::LockOnEnd>,
    /// FR-115 P3 — how many remote sessions the device's org may run at once
    /// ([`org_session_cap_of`]), counted by the hub that owns the device. It
    /// binds every controller, the owner and break-glass included. `None`
    /// for an unlimited plan, with the kill switch off, on the early-out
    /// paths, and when the tenant row could not be read.
    pub org_session_cap: Option<u32>,
    /// 0.5.0 — server-validated admin silent monitoring session (watch +
    /// optional takeover of an active RC session on this device).
    pub silent_monitor: bool,
    /// Server-attested superadmin remote desktop override (Rule 8: target
    /// auto-consents and bypasses 2FA when `!cfg.protected`).
    pub superadmin_override: bool,
}

impl SessionAuthz {
    fn allow(mode: ConsentMode) -> Self {
        Self {
            mode,
            override_reason: None,
            input_mode: None,
            tenant_name: None,
            may_record: false,
            rc_overlay: false,
            session_policy: OrgPolicy::Unavailable,
            max_duration: None,
            idle_secs: None,
            lock_on_end: None,
            org_session_cap: None,
            silent_monitor: false,
            superadmin_override: false,
        }
    }
    fn allow_with_input(
        mode: ConsentMode,
        input_mode: Option<meshharbor_remote_control::models::InputMode>,
        tenant_name: Option<String>,
        rc_overlay: bool,
        session_policy: OrgPolicy,
    ) -> Self {
        Self {
            mode,
            override_reason: None,
            input_mode,
            tenant_name,
            may_record: false,
            rc_overlay,
            session_policy,
            max_duration: None,
            idle_secs: None,
            lock_on_end: None,
            org_session_cap: None,
            silent_monitor: false,
            superadmin_override: false,
        }
    }
    /// FR-85 P3 — set whether this allowed controller may record.
    fn recording(mut self, may_record: bool) -> Self {
        self.may_record = may_record;
        self
    }
    /// FR-101 P4b — set the org's maximum session length and (P4b-2) the
    /// idle limit.
    fn limited(
        mut self,
        max_duration: Option<std::time::Duration>,
        idle_secs: Option<u32>,
    ) -> Self {
        self.max_duration = max_duration;
        self.idle_secs = idle_secs;
        self
    }
    /// FR-99 P3b — set the device's lock ask.
    fn lock_ask(
        mut self,
        lock_on_end: Option<meshharbor_remote_control::models::LockOnEnd>,
    ) -> Self {
        self.lock_on_end = lock_on_end;
        self
    }
    /// FR-115 P3 — set the org's concurrent-session cap.
    fn capped(mut self, org_session_cap: Option<u32>) -> Self {
        self.org_session_cap = org_session_cap;
        self
    }
}

/// Interactive session policy/limit context shared by
/// [`decide_admin_interactive_authz`] and `resolve_session_authz_with_origin`.
struct InteractiveSessionContext {
    input_mode: Option<meshharbor_remote_control::models::InputMode>,
    tenant_name: Option<String>,
    rc_overlay: bool,
    session_policy: OrgPolicy,
    max_duration: Option<std::time::Duration>,
    idle_secs: Option<u32>,
    lock_on_end: Option<meshharbor_remote_control::models::LockOnEnd>,
    org_session_cap: Option<u32>,
}

/// Pure authz decision for platform-admin absolute control vs org-admin
/// interactive sessions (including Phase 5 break-glass). Returns
/// `(SessionAuthz, local_pdp_verified)`.
fn decide_admin_interactive_authz(
    is_padmin: bool,
    mode: ConsentMode,
    override_reason: Option<String>,
    ctx: InteractiveSessionContext,
) -> (SessionAuthz, bool) {
    if is_padmin {
        return (
            SessionAuthz {
                mode: ConsentMode::Auto,
                override_reason: None,
                input_mode: ctx.input_mode,
                tenant_name: ctx.tenant_name,
                may_record: true,
                rc_overlay: ctx.rc_overlay,
                session_policy: OrgPolicy::Read(
                    meshharbor_remote_control::models::SessionPolicy::default(),
                ),
                max_duration: None,
                idle_secs: None,
                lock_on_end: None,
                org_session_cap: None,
                silent_monitor: false,
                superadmin_override: true,
            },
            true,
        );
    }
    // Phase 5 break-glass: an ADMINISTRATOR may SKIP consent, but only with a
    // non-empty reason. A blank/absent reason ⇒ the admin gets the device's
    // normal consent mode (no forced override).
    if let Some(reason) = override_reason.filter(|r| !r.trim().is_empty()) {
        return (
            SessionAuthz {
                mode: ConsentMode::Auto,
                override_reason: Some(reason),
                input_mode: ctx.input_mode,
                tenant_name: ctx.tenant_name,
                // ⚠️ FR-85 P3 — never record under break-glass (§11.4): the
                // consent was skipped, so recording would be covert.
                may_record: false,
                rc_overlay: ctx.rc_overlay,
                // FR-101 P2 — the org's policy binds break-glass too; its
                // `Auto` keeps no `ask` feature, since nobody was asked.
                session_policy: ctx.session_policy,
                // FR-101 P4b — and so does its maximum session length.
                max_duration: ctx.max_duration,
                // P4b-2 — and the idle limit: an unattended forced session
                // left open is the forgotten session the limit exists for.
                idle_secs: ctx.idle_secs,
                // FR-99 P3b — and the lock ask: a forced session is the one
                // whose end most needs the screen locked behind it.
                lock_on_end: ctx.lock_on_end,
                // FR-115 P3 — and the org's session cap: break-glass is a
                // session like any other, and the refusal names the session
                // holding the slot, which an ADMINISTRATOR can end.
                org_session_cap: ctx.org_session_cap,
                silent_monitor: false,
                superadmin_override: false,
            },
            false,
        );
    }
    (
        SessionAuthz::allow_with_input(
            mode,
            ctx.input_mode,
            ctx.tenant_name,
            ctx.rc_overlay,
            ctx.session_policy,
        )
        .recording(true)
        .limited(ctx.max_duration, ctx.idle_secs)
        .lock_ask(ctx.lock_on_end)
        .capped(ctx.org_session_cap),
        true,
    )
}

/// FR-115 P3 — an org's concurrent-session cap from its plan and billed seats
/// (Free: one; Pro: one per seat); `None` for an unlimited plan.
/// ESTABLISHED like the device cap: `plan_enforcement` does not soften it.
/// It landed with no org over it (the FR-115 census: peaks of four and three,
/// both on unlimited plans), so no grandfathering arises.
pub(crate) fn org_session_cap_of(t: &meshharbor_db::models::Tenant) -> Option<u32> {
    let n = t.limits().max_concurrent_sessions;
    (n != u32::MAX).then_some(n)
}

/// Match the Hub's silent-monitor clamp before applying either ceiling.
fn requested_permissions(asked: Permissions, silent: bool) -> Result<Permissions, String> {
    if !silent {
        return Ok(asked);
    }
    let clamped = asked & (Permissions::VIEW | Permissions::INPUT);
    if !clamped.contains(Permissions::VIEW) {
        return Err("silent monitoring requires VIEW permission".into());
    }
    Ok(clamped)
}

fn operator_permissions() -> Permissions {
    Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD | Permissions::FILES
}

/// Permission ceiling for a target-scoped superadmin-device desktop remote
/// control session. Enforces Rule 8: clipboard sync is strictly restricted to
/// the same account (`same_account == true`).
fn superadmin_remote_scope_permissions(requested: Permissions, same_account: bool) -> Permissions {
    let mut ceiling = Permissions::VIEW
        | Permissions::INPUT
        | Permissions::FILES
        | Permissions::AUDIO
        | Permissions::RECORD
        | Permissions::PRIVACY;
    if same_account {
        ceiling |= Permissions::CLIPBOARD;
    }
    requested & ceiling
}

/// Pure authz decision for a target-scoped superadmin-device desktop remote
/// control session (`__Secure-mh_remote_scope`): `ConsentMode::Auto`, full
/// interactive capabilities, and `session_policy.clipboard = Off` whenever
/// `agent.owner_user_id != controller_user_id`.
fn decide_superadmin_remote_scope_authz(
    same_account: bool,
    ctx: InteractiveSessionContext,
) -> (SessionAuthz, bool) {
    let mut policy = meshharbor_remote_control::models::SessionPolicy::default();
    if !same_account {
        policy.clipboard = FeaturePolicy::Off;
    }
    (
        SessionAuthz {
            mode: ConsentMode::Auto,
            override_reason: None,
            input_mode: ctx.input_mode,
            tenant_name: ctx.tenant_name,
            may_record: true,
            rc_overlay: ctx.rc_overlay,
            session_policy: OrgPolicy::Read(policy),
            max_duration: None,
            idle_secs: None,
            lock_on_end: None,
            org_session_cap: None,
            silent_monitor: false,
            superadmin_override: true,
        },
        true,
    )
}

/// Audio is also negotiated independently of its permission bit. The Hub
/// adds FILES to a legacy desktop triple, so explicitly close that path
/// whenever an operator didn't ask for files.
fn operator_policy(policy: OrgPolicy, requested: Permissions) -> OrgPolicy {
    let OrgPolicy::Read(mut policy) = policy else {
        return OrgPolicy::Unavailable;
    };
    policy.audio = FeaturePolicy::Off;
    if !requested.contains(Permissions::FILES) {
        policy.files = FeaturePolicy::Off;
    }
    OrgPolicy::Read(policy)
}

/// Authorization + consent-mode gate for `rc:session.request` — the Hub can't
/// do this because the `remote_control` crate sits below `services` in the dep
/// graph and has no access to tenant roles. Returns `Ok(SessionAuthz)` for an
/// allowed request, or `Err(reason)` to DENY. A non-`SessionRequest` rc:* message
/// returns `Ok(allow(Prompt))` — those are intra-session and the mode is unused.
///
/// Layers (coarse→fine authz): quarantine → self-control → tenant capability
/// (`ADMINISTRATOR` / `REMOTE_CONTROL`) → per-agent allowlist (empty = no
/// per-device restriction). Consent mode: self-control → `Auto`; else the
/// device's `effective_consent_mode()`. **Break-glass (Phase 5):** an
/// `ADMINISTRATOR` who sends a non-empty `override_reason` for a device they
/// don't own gets `Auto` (consent skipped) + the reason carried through for the
/// `AdminOverride` audit.
pub async fn resolve_session_authz(
    state: &RemoteState,
    controller_user_id: ObjectId,
    text: &str,
) -> Result<SessionAuthz, String> {
    resolve_session_authz_with_origin(
        state,
        controller_user_id,
        text,
        &mut RequestOrigin::default(),
    )
    .await
}

// Only actual known-agent allow branches attest the local creation source.
async fn resolve_session_authz_with_origin(
    state: &RemoteState,
    controller_user_id: ObjectId,
    text: &str,
    origin: &mut RequestOrigin,
) -> Result<SessionAuthz, String> {
    use meshharbor_db::models::role::permissions;
    use meshharbor_remote_control::models::AgentStatus;
    use meshharbor_services::dao::base::DaoError;

    let Ok(
        ref msg @ ClientMsg::SessionRequest {
            agent_id,
            permissions: asked,
            silent_monitor,
            share_grant_id,
            ref override_reason,
            ..
        },
    ) = serde_json::from_str::<ClientMsg>(text)
    else {
        return Ok(SessionAuthz::allow(ConsentMode::Prompt));
    };
    let effective_perms = requested_permissions(asked, silent_monitor)?;
    if share_grant_id.is_some() {
        if silent_monitor {
            return Err("silent monitoring cannot be combined with a device share".to_string());
        }
        // An explicit share checks the holder's ceiling for the share owner,
        // the exact recipient and their Grants at admission and renewal.
        // The inviter's rights remain separate from the recipient's.
        return crate::device_share::session_authz(state, controller_user_id, msg).await;
    }
    let is_trusted_superadmin =
        grants::platform::web_superadmin_home(&state.core, controller_user_id)
            .await
            .is_some();
    let operator = if silent_monitor && !is_trusted_superadmin {
        None
    } else {
        grant_sessions::operator_epoch(state, controller_user_id, agent_id)
            .await
            .map_err(|_| grant_sessions::DENIED)?
    };
    let override_reason = override_reason.clone();

    // A legacy, local registration can still receive the old prompt-only
    // fallback. A missing row must never skip Grants in an enrolled org.
    let agent = match state.fleet.agents.find_by_id(agent_id).await {
        Ok(a) if a.deleted_at.is_none() => a,
        stale @ (Ok(_) | Err(DaoError::NotFound)) => {
            if !is_trusted_superadmin && operator.is_none() {
                let ceiling = meshharbor_mod_fleet::device_invite::features_for_caller(
                    &state.fleet,
                    agent_id,
                    controller_user_id,
                )
                .await
                .map_err(|_| "Could not verify device access selection".to_string())?;
                if ceiling.is_some_and(|f| !f.permits_session(effective_perms)) {
                    return Err(
                        "The personal or temporary device holder has not allowed these capabilities for this caller".into(),
                    );
                }
            }
            if let Some(org) = state.fleet.rc_hub.agent_org(agent_id) {
                if grant_sessions::managed_or_historical(state, agent_id).await
                    || stale.is_ok_and(|a| a.tenant_id != org)
                    || grants::configured(&state.core, org).await
                {
                    return Err(grant_sessions::DENIED.into());
                }
            } else {
                origin.missing_agent = Some(agent_id);
            }
            return Ok(SessionAuthz::allow(ConsentMode::Prompt));
        }
        Err(_) => return Err("Could not verify device access".into()),
    };
    let remote_scope = if !is_trusted_superadmin && !silent_monitor {
        grants::pairing::verify_remote_scope(
            &state.core,
            controller_user_id,
            agent.tenant_id,
            agent_id,
        )
        .await
        .map_err(|_| grant_sessions::DENIED)?
    } else {
        None
    };
    let same_account = agent.owner_user_id == controller_user_id;
    let effective_perms = if is_trusted_superadmin {
        // Authenticated Web super-admin (normal `:443` or `:57006`) retains full
        // interactive capabilities while strictly enforcing Rule 8 (cross-account
        // sessions NEVER sync clipboard).
        if same_account {
            effective_perms
        } else {
            let permitted = superadmin_remote_scope_permissions(effective_perms, false);
            if permitted.is_empty() {
                return Err(grant_sessions::DENIED.into());
            }
            permitted
        }
    } else if remote_scope.is_some() {
        let permitted = superadmin_remote_scope_permissions(effective_perms, same_account);
        if permitted.is_empty() {
            return Err(grant_sessions::DENIED.into());
        }
        // Align with `hub.rs` legacy default (`VIEW|INPUT|CLIPBOARD` -> `+FILES`
        // for same-account non-external viewers) BEFORE recording the watchdog's
        // `requested` bound and checking `grants::access`.
        if same_account && permitted == Permissions::default() {
            permitted | Permissions::FILES
        } else {
            permitted
        }
    } else if operator.is_some() {
        let permitted = effective_perms & operator_permissions();
        if permitted.is_empty() {
            return Err(grant_sessions::DENIED.into());
        }
        permitted
    } else {
        let ceiling = meshharbor_mod_fleet::device_invite::features_for_caller(
            &state.fleet,
            agent_id,
            controller_user_id,
        )
        .await
        .map_err(|_| "Could not verify device access selection".to_string())?;
        if ceiling.is_some_and(|f| !f.permits_session(effective_perms)) {
            return Err(
                "The personal or temporary device holder has not allowed these capabilities for this caller".into(),
            );
        }
        effective_perms
    };
    if agent.status == AgentStatus::Quarantined {
        return Err("device is quarantined; new sessions are blocked".to_string());
    }
    if state
        .fleet
        .rc_hub
        .agent_org(agent_id)
        .is_some_and(|id| id != agent.tenant_id)
    {
        return Err("Device organization changed, reconnect and try again".into());
    }
    // P6 — the device's input arbitration mode rides every allowed outcome.
    let input_mode = agent.access_policy.input_mode;
    // #1882 — and so does whether its sessions may use the overlay.
    let rc_overlay = agent.access_policy.rc_overlay_allowed();
    // FR-99 P3b — and what its sessions ask of their end. The device takes
    // the stricter of this and its own setting, so it can only tighten.
    let lock_on_end = agent.access_policy.lock_on_end_ask();

    // Multi-org — the organization name the host's consent prompt will show.
    // One extra read, and only on a real session request (the early-outs above
    // never reach here). A failed lookup degrades the prompt to the agent's own
    // org label rather than failing the session.
    // The SAME read answers "is this org archived?", which must refuse the
    // session: an archived org stops acting (`routes::tenant::archive`).
    // A configured management domain requires proof of a live org for all
    // direct sessions. Legacy non-platform requests retain the prompt fallback.
    let is_padmin = is_trusted_superadmin
        || management_consent::legacy_operator(&state.fleet, agent_id, controller_user_id).await;

    let tenant = state.tenants.find_by_id(agent.tenant_id).await.ok();
    if tenant.as_ref().is_some_and(|t| t.deleted_at.is_some())
        || (tenant.is_none()
            && (is_padmin
                || remote_scope.is_some()
                || grant_sessions::managed_or_historical(state, agent_id).await))
    {
        return Err("this organization is gone; new sessions are blocked".to_string());
    }
    if tenant.as_ref().is_some_and(|t| t.is_archived) {
        return Err("this organization is archived; new sessions are blocked".to_string());
    }
    // FR-101 P2 — the org's session policy, from the same read. A row we
    // could not see refuses the features rather than guessing they are on.
    let session_policy = match tenant.as_ref() {
        Some(t) => OrgPolicy::Read(crate::session_policy::wire(&t.settings.rc_session)),
        None => OrgPolicy::Unavailable,
    };
    // FR-101 P4b — and its maximum session length, if it set one.
    let max_duration = tenant
        .as_ref()
        .and_then(|t| t.settings.rc_limits.max_secs)
        .map(|secs| std::time::Duration::from_secs(u64::from(secs)));
    // P4b-2 — and its idle limit, held to the device's own when that one is
    // shorter: a device may tighten its org's limit, never loosen it. A row
    // we could not see leaves the device's own, never a guess at the org's.
    let idle_secs = meshharbor_remote_control::models::stricter_idle_limit(
        tenant.as_ref().and_then(|t| t.settings.rc_limits.idle_secs),
        agent.access_policy.idle_limit_secs(),
    );
    // FR-115 P3 — the org's concurrent-session cap, from its plan and billed
    // seats; the hub that owns the device counts against it. A row we could
    // not see is no cap (never refuse on a guess), and `rc.org_session_cap`
    // is the kill switch. A server that sells no plans caps nobody
    // (`Core::plans_sold`: self-hosting is unlimited).
    let org_session_cap = if state.settings.rc.org_session_cap && state.plans_sold {
        tenant.as_ref().and_then(org_session_cap_of)
    } else {
        None
    };
    let snapshot = tenant.as_ref().and_then(|t| {
        meshharbor_remote_control::session::FileChildPolicySnapshot::new(
            t.security_revision(),
            agent.access_policy_revision(),
        )
    });
    let tenant_name = tenant.map(|t| t.name);
    let managed = operator.is_some();
    let remote_scope_binding = remote_scope.map(|scope| grant_sessions::RemoteScopeBinding {
        scope,
        same_account,
        policy: snapshot,
        requested: effective_perms,
    });
    origin.binding = grant_sessions::authorize(
        state,
        agent.tenant_id,
        controller_user_id,
        agent_id,
        effective_perms,
        if remote_scope_binding.is_some() {
            None
        } else {
            operator.map(|epoch| {
                grant_sessions::Operator::new(
                    epoch,
                    snapshot,
                    effective_perms,
                    is_trusted_superadmin,
                )
            })
        },
        is_trusted_superadmin,
        same_account,
        remote_scope_binding,
    )
    .await
    .map_err(|_| grant_sessions::DENIED)?;
    if is_trusted_superadmin && !silent_monitor {
        info!(
            operator = %controller_user_id,
            agent = %agent_id,
            tenant = %agent.tenant_id,
            same_account,
            is_guest = agent.is_guest,
            "platform superadmin: authorized remote desktop session"
        );
        let (authz, pdp_verified) = decide_superadmin_remote_scope_authz(
            same_account,
            InteractiveSessionContext {
                input_mode,
                tenant_name,
                rc_overlay,
                session_policy,
                max_duration,
                idle_secs,
                lock_on_end,
                org_session_cap,
            },
        );
        origin.local_pdp_verified = pdp_verified;
        origin.snapshot = snapshot;
        return Ok(authz);
    }
    if remote_scope.is_some() && !silent_monitor {
        info!(
            operator = %controller_user_id,
            agent = %agent_id,
            tenant = %agent.tenant_id,
            same_account,
            is_guest = agent.is_guest,
            "superadmin management device: authorized target-scoped remote desktop session"
        );
        let (authz, pdp_verified) = decide_superadmin_remote_scope_authz(
            same_account,
            InteractiveSessionContext {
                input_mode,
                tenant_name,
                rc_overlay,
                session_policy,
                max_duration,
                idle_secs,
                lock_on_end,
                org_session_cap,
            },
        );
        origin.local_pdp_verified = pdp_verified;
        origin.snapshot = snapshot;
        return Ok(authz);
    }
    if managed && !is_trusted_superadmin {
        origin.local_pdp_verified = true;
        origin.snapshot = snapshot;
        return Ok(SessionAuthz::allow_with_input(
            ConsentMode::Auto,
            input_mode,
            tenant_name,
            rc_overlay,
            operator_policy(session_policy, effective_perms),
        )
        .limited(max_duration, idle_secs)
        .lock_ask(lock_on_end)
        .capped(org_session_cap));
    }
    if agent.is_guest && !is_padmin {
        return Err(grant_sessions::DENIED.into());
    }

    // 0.5.0 — Admin silent monitoring (watch + optional takeover of an active
    // remote control session). Requires org ADMINISTRATOR or both
    // VIEW_REMOTE_AUDIT and REMOTE_CONTROL in the device's org. Non-admin
    // operators remain subject to the device's access allowlist, and temporary
    // device invites stay bound to their inviter/allowed roles.
    if silent_monitor {
        let perms = if is_padmin {
            permissions::ADMINISTRATOR
        } else {
            state
                .tenants
                .get_member_permissions(agent.tenant_id, controller_user_id)
                .await
                .unwrap_or(0)
        };
        let is_org_admin = is_padmin || permissions::has(perms, permissions::ADMINISTRATOR);
        let allowed = is_org_admin
            || (permissions::has(perms, permissions::VIEW_REMOTE_AUDIT)
                && permissions::has(perms, permissions::REMOTE_CONTROL));
        if !allowed {
            return Err("you don't have permission to monitor remote sessions".to_string());
        }
        // Respect temporary-device invite bounds for regular org admins/members;
        // platform admins retain full cross-account oversight on active tenants.
        if !is_padmin
            && state.settings.auth.native_device_invite_enabled
            && agent.owner_user_id != controller_user_id
        {
            match meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id).await
            {
                Ok(None) => {}
                Ok(Some(grant)) => {
                    let roles = state
                        .tenants
                        .member_role_ids(agent.tenant_id, controller_user_id)
                        .await
                        .unwrap_or_default();
                    if !grant.allows(Some(controller_user_id), &roles) {
                        return Err(
                            "this is a temporary device; only the person who invited it can monitor it"
                                .to_string(),
                        );
                    }
                }
                Err(_) => {
                    return Err("could not verify this device's access; please retry".to_string());
                }
            }
        }
        // For non-ADMINISTRATOR operators, enforce the device's user/role allowlist.
        if !is_org_admin && agent.owner_user_id != controller_user_id {
            let policy = &agent.access_policy;
            if !policy.allowed_user_ids.is_empty() || !policy.allowed_role_ids.is_empty() {
                let mut permitted = policy.allowed_user_ids.contains(&controller_user_id);
                if !permitted && !policy.allowed_role_ids.is_empty() {
                    let role_ids = state
                        .tenants
                        .member_role_ids(agent.tenant_id, controller_user_id)
                        .await
                        .unwrap_or_default();
                    permitted = role_ids.iter().any(|r| policy.allowed_role_ids.contains(r));
                }
                if !permitted {
                    return Err(
                        "this device's access policy does not allow you to monitor it".to_string(),
                    );
                }
            }
        }
        if is_trusted_superadmin {
            info!(
                operator = %controller_user_id,
                agent = %agent_id,
                tenant = %agent.tenant_id,
                is_guest = agent.is_guest,
                "platform superadmin: authorized silent monitor session"
            );
        }
        return Ok(SessionAuthz {
            mode: ConsentMode::Auto,
            override_reason: None,
            input_mode,
            tenant_name,
            may_record: false,
            rc_overlay,
            session_policy: OrgPolicy::Read(Default::default()),
            max_duration: None,
            idle_secs: None,
            lock_on_end: None,
            org_session_cap: None,
            silent_monitor: true,
            superadmin_override: is_trusted_superadmin,
        });
    }

    // Legacy deployment without a management domain: on any active
    // tenant's live non-quarantined device, platform admins get immediate
    // unrestricted interactive control (`ConsentMode::Auto`, `may_record: true`,
    // all session features `On`, no duration/idle/lock/session-cap limits, no
    // break-glass required, bypassing `prompt_owner`, temporary-device invite
    // bounds, and per-device allowlists) with full file-child support.
    if is_padmin {
        let (mut authz, pdp_verified) = decide_admin_interactive_authz(
            true,
            ConsentMode::Auto,
            None,
            InteractiveSessionContext {
                input_mode,
                tenant_name,
                rc_overlay,
                session_policy,
                max_duration,
                idle_secs,
                lock_on_end,
                org_session_cap,
            },
        );
        // `superadmin_override` requires verified superadmin management-device
        // or trusted-superadmin-home proof, never `legacy_operator()`.
        authz.superadmin_override = is_trusted_superadmin;
        origin.local_pdp_verified = pdp_verified;
        origin.snapshot = snapshot;
        return Ok(authz);
    }

    // Controlling your OWN device is always allowed. Whether it also
    // auto-consents is now the DEVICE's call (FR-27): `prompt_owner` unset —
    // every pre-FR-27 row, and the default — keeps the historical shortcut,
    // because unattended access to your own headless boxes is the common case
    // and prompting them asks a machine nobody is sitting at.
    //
    // ⚠️ This shortcut is why the consent picker looked broken. It short-circuits
    // BEFORE `effective_consent_mode()` is ever read, so on a fleet where one
    // person owns every device the setting had no observable effect at all —
    // and nothing on screen said so. The UI now labels it, and this flag is how
    // an owner opts into being asked (a shared workstation, or field-testing the
    // attended modes without a second account).
    if agent.owner_user_id == controller_user_id {
        // FR-85 P3 — the owner may record their own device.
        origin.local_pdp_verified = true;
        origin.snapshot = snapshot;
        return Ok(SessionAuthz::allow_with_input(
            agent.access_policy.owner_consent_mode(),
            input_mode,
            tenant_name,
            rc_overlay,
            session_policy,
        )
        .recording(true)
        .limited(max_duration, idle_secs)
        .lock_ask(lock_on_end)
        .capped(org_session_cap));
    }

    // Temporary devices — past the inviter (the device's owner, above), only
    // a member holding one of the invitation's extra roles may control it,
    // and an org ADMINISTRATOR is no exception: "only the person who invited
    // it" is the promise the invitation made. Platform admins are handled
    // above before this branch. Fails CLOSED on an unreadable store.
    if state.settings.auth.native_device_invite_enabled {
        match meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id).await {
            Ok(None) => {}
            Ok(Some(grant)) => {
                let roles = state
                    .tenants
                    .member_role_ids(agent.tenant_id, controller_user_id)
                    .await
                    .unwrap_or_default();
                if !grant.allows(Some(controller_user_id), &roles) {
                    return Err(
                        "this is a temporary device; only the person who invited it can control it"
                            .to_string(),
                    );
                }
            }
            Err(_) => {
                return Err("could not verify this device's access; please retry".to_string());
            }
        }
    }

    // The effective mode for an allowed non-owner controller (attended default).
    let mode = meshharbor_mod_fleet::device_invite::invite_consent_mode(
        &state.fleet,
        agent_id,
        controller_user_id,
        agent.access_policy.consent_mode,
    )
    .await
    .map_err(|e| e.to_string())?;

    let perms = state
        .tenants
        .get_member_permissions(agent.tenant_id, controller_user_id)
        .await
        .unwrap_or(0);
    if permissions::has(perms, permissions::ADMINISTRATOR) {
        let (authz, pdp_verified) = decide_admin_interactive_authz(
            false,
            mode,
            override_reason,
            InteractiveSessionContext {
                input_mode,
                tenant_name,
                rc_overlay,
                session_policy,
                max_duration,
                idle_secs,
                lock_on_end,
                org_session_cap,
            },
        );
        if pdp_verified {
            origin.local_pdp_verified = true;
            origin.snapshot = snapshot;
        }
        return Ok(authz);
    }
    if !permissions::has(perms, permissions::REMOTE_CONTROL) {
        return Err("you don't have permission to control others' devices".to_string());
    }
    // FR-85 P3 — past the ADMINISTRATOR branch, recording is its own grant.
    let may_record = permissions::has(perms, permissions::RECORD_REMOTE_SCREEN);

    // Per-agent allowlist. Empty ⇒ no per-device restriction (any operator may
    // request; consent is the real gate). Non-empty ⇒ user or a role must match.
    let policy = &agent.access_policy;
    if policy.allowed_user_ids.is_empty() && policy.allowed_role_ids.is_empty() {
        origin.local_pdp_verified = true;
        origin.snapshot = snapshot;
        return Ok(SessionAuthz::allow_with_input(
            mode,
            input_mode,
            tenant_name.clone(),
            rc_overlay,
            session_policy,
        )
        .recording(may_record)
        .limited(max_duration, idle_secs)
        .lock_ask(lock_on_end)
        .capped(org_session_cap));
    }
    if policy.allowed_user_ids.contains(&controller_user_id) {
        origin.local_pdp_verified = true;
        origin.snapshot = snapshot;
        return Ok(SessionAuthz::allow_with_input(
            mode,
            input_mode,
            tenant_name.clone(),
            rc_overlay,
            session_policy,
        )
        .recording(may_record)
        .limited(max_duration, idle_secs)
        .lock_ask(lock_on_end)
        .capped(org_session_cap));
    }
    let role_ids = state
        .tenants
        .member_role_ids(agent.tenant_id, controller_user_id)
        .await
        .unwrap_or_default();
    if policy.allowed_role_ids.iter().any(|r| role_ids.contains(r)) {
        origin.local_pdp_verified = true;
        origin.snapshot = snapshot;
        return Ok(SessionAuthz::allow_with_input(
            mode,
            input_mode,
            tenant_name.clone(),
            rc_overlay,
            session_policy,
        )
        .recording(may_record)
        .limited(max_duration, idle_secs)
        .lock_ask(lock_on_end)
        .capped(org_session_cap));
    }
    Err("you're not on this device's control allowlist".to_string())
}

/// X14 — re-verify live tenant and agent policies and extract the monotonic
/// `(tenant.security_revision(), agent.access_policy_revision())` pair for
/// download-only file child capability. Any lookup failure, missing/non-positive
/// revision, quarantine, org archival, `files: off`, or allowlist tightening
/// returns `None` (fail closed).
async fn resolve_file_child_policy_snapshot(
    state: &RemoteState,
    session_id: ObjectId,
    controller_user_id: ObjectId,
    agent_id: ObjectId,
    tenant_id: ObjectId,
) -> Option<meshharbor_remote_control::session::FileChildPolicySnapshot> {
    use meshharbor_db::models::{RcFeaturePolicy, role::permissions};
    use meshharbor_remote_control::models::AgentStatus;

    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let agent = state.fleet.agents.find_by_id(agent_id).await.ok()?;
        if agent.deleted_at.is_some()
            || agent.status == AgentStatus::Quarantined
            || agent.tenant_id != tenant_id
        {
            return None;
        }
        let tenant = state.tenants.find_by_id(tenant_id).await.ok()?;
        if tenant.deleted_at.is_some() || tenant.is_archived {
            return None;
        }
        if grants::platform::web_superadmin_home(&state.core, controller_user_id)
            .await
            .is_some()
        {
            return meshharbor_remote_control::session::FileChildPolicySnapshot::new(
                tenant.security_revision(),
                agent.access_policy_revision(),
            );
        }
        if grant_sessions::bound_operator(
            state,
            session_id,
            tenant_id,
            controller_user_id,
            agent_id,
            Permissions::FILES,
        )
        .await
        .ok()?
        .is_some()
        {
            return meshharbor_remote_control::session::FileChildPolicySnapshot::new(
                tenant.security_revision(),
                agent.access_policy_revision(),
            );
        }
        if grant_sessions::authorize(
            state,
            tenant_id,
            controller_user_id,
            agent_id,
            Permissions::FILES,
            None,
            false,
            agent.owner_user_id == controller_user_id,
            None,
        )
        .await
        .is_err()
            || meshharbor_mod_fleet::device_invite::features_for_caller(
                &state.fleet,
                agent_id,
                controller_user_id,
            )
            .await
            .ok()?
            .is_some_and(|f| !f.permits_session(Permissions::FILES))
        {
            return None;
        }
        let is_padmin =
            management_consent::legacy_operator(&state.fleet, agent_id, controller_user_id).await;
        if is_padmin {
            return meshharbor_remote_control::session::FileChildPolicySnapshot::new(
                tenant.security_revision(),
                agent.access_policy_revision(),
            );
        }
        if agent.is_guest {
            return None;
        }
        if tenant.settings.rc_session.files == RcFeaturePolicy::Off {
            return None;
        }
        let effective_mode = if agent.owner_user_id == controller_user_id {
            agent.access_policy.owner_consent_mode()
        } else {
            meshharbor_mod_fleet::device_invite::invite_consent_mode(
                &state.fleet,
                agent_id,
                controller_user_id,
                agent.access_policy.consent_mode,
            )
            .await
            .ok()?
        };
        if tenant.settings.rc_session.files == RcFeaturePolicy::Ask
            && effective_mode != ConsentMode::Prompt
        {
            return None;
        }
        if agent.owner_user_id != controller_user_id {
            let perms = state
                .tenants
                .get_member_permissions(tenant_id, controller_user_id)
                .await
                .ok()?;
            if !permissions::has(perms, permissions::ADMINISTRATOR) {
                if !permissions::has(perms, permissions::REMOTE_CONTROL) {
                    return None;
                }
                let policy = &agent.access_policy;
                if !policy.allowed_user_ids.is_empty() || !policy.allowed_role_ids.is_empty() {
                    let user_allowed = policy.allowed_user_ids.contains(&controller_user_id);
                    let role_allowed = if user_allowed {
                        true
                    } else {
                        let role_ids = state
                            .tenants
                            .member_role_ids(tenant_id, controller_user_id)
                            .await
                            .ok()?;
                        policy.allowed_role_ids.iter().any(|r| role_ids.contains(r))
                    };
                    if !user_allowed && !role_allowed {
                        return None;
                    }
                }
            }
        }
        meshharbor_remote_control::session::FileChildPolicySnapshot::new(
            tenant.security_revision(),
            agent.access_policy_revision(),
        )
    })
    .await
    .ok()
    .flatten()
}

/// X14 — background watchdog for an active file-child-enabled parent session:
/// polls PostgreSQL every 1 second while at least one `Reserved` or `Active` file
/// child slot exists, exiting when idle (`file_children.is_empty()`) and
/// restarting on the next `rc:file.child.reserve`. Immediately triggers
/// irreversible child revocation (`rc:file.child.revoke` + 5 s fail-closed ACK
/// deadline) when any policy revision or permission gate changes.
fn watch_file_child_session(
    state: RemoteState,
    session_id: ObjectId,
    user_id: ObjectId,
    controller_tx: meshharbor_remote_control::session::ClientTx,
    agent_id: ObjectId,
    tenant_id: ObjectId,
) {
    tokio::spawn(grants::with_browser(
        grants::current_browser(),
        async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                match state.fleet.rc_hub.poll_file_child_watch_target(
                    session_id,
                    user_id,
                    &controller_tx,
                ) {
                    Ok(true) => {}
                    Ok(false) | Err(_) => return,
                }
                let current_snapshot = resolve_file_child_policy_snapshot(
                    &state, session_id, user_id, agent_id, tenant_id,
                )
                .await;
                if state
                    .fleet
                    .rc_hub
                    .admit_file_child_policy_snapshot(
                        session_id,
                        user_id,
                        &controller_tx,
                        current_snapshot,
                    )
                    .is_err()
                {
                    return;
                }
                if state
                    .fleet
                    .rc_hub
                    .release_file_child_watch_if_idle(session_id)
                {
                    return;
                }
            }
        },
    ));
}
/// X14 — child-specific error code emitted when a file-child signaling frame
/// (`rc:file.child.*` / `rc:file.sdp.*` / `rc:file.ice`) fails on an existing
/// parent session so the browser closes only its child transports without
/// sniffing error messages or masking parent-session errors.
pub const FILE_CHILD_ERROR_CODE: &str = "file_child_error";

pub fn controller_error_code(
    e: &meshharbor_remote_control::Error,
    is_file_child_msg: bool,
) -> &'static str {
    if is_file_child_msg && !matches!(e, meshharbor_remote_control::Error::SessionNotFound(_)) {
        FILE_CHILD_ERROR_CODE
    } else {
        error_code(e)
    }
}

/// Stable short code for the wire. Exhaustive match so a new
/// `remote_control::Error` variant triggers a compile error here rather
/// than silently being reported as "internal".
pub fn error_code(e: &meshharbor_remote_control::Error) -> &'static str {
    use meshharbor_remote_control::Error::*;
    match e {
        AgentOffline(_) => "agent_offline",
        AgentNotFound(_) => "agent_not_found",
        AgentBusy => "agent_busy",
        // FR-115 P3 — a code of its own: the action is "end a session or
        // upgrade", not "the device is busy", and the viewer must not retry.
        OrgSessionLimit { .. } => "org_session_limit",
        SessionNotFound(_) => "session_not_found",
        BadPhase(_, _) => "bad_phase",
        ConsentDenied => "consent_denied",
        ConsentTimeout => "consent_timeout",
        PermissionDenied(_) => "permission_denied",
        BadMessage(_) => "bad_message",
        SendFailed => "send_failed",
        // Fleet RPC. Distinct codes because the operator actions differ:
        // "update the agent" vs "the device stopped answering".
        ExecUnsupported(_) => "exec_unsupported",
        ExecTimeout(_) => "exec_timeout",
        Sqlx(_) => "internal",
        Json(_) => "internal",
    }
}

/// If the underlying error references a specific session, extract its id
/// so the controller UI can route the error to the right spinner instead
/// of assuming it's about the most recently attempted session.
fn error_session_id(e: &meshharbor_remote_control::Error) -> Option<ObjectId> {
    use meshharbor_remote_control::Error::*;
    match e {
        SessionNotFound(hex) => ObjectId::parse_str(hex).ok(),
        BadPhase(hex, _) => ObjectId::parse_str(hex).ok(),
        _ => None,
    }
}

/// FR-130 — what the gate a request runs says, run again at a resume: the
/// device's claim and the viewer's rejoin (spec §4.4). Three ways, so a read
/// that fails is never taken for a yes or a no (P1b-1's review, H1).
pub(crate) enum ResumeGate {
    /// Allowed, with what a claim arms again: the org's maximum length and
    /// its session cap.
    Allow {
        max_duration: Option<std::time::Duration>,
        org_session_cap: Option<u32>,
        binding: Option<grant_sessions::Binding>,
    },
    /// Refused: the device or its org is gone, quarantined or archived, or
    /// the person may no longer control the device.
    Deny(String),
    /// A read failed, so the gate decided nothing. The caller refuses the
    /// resume as `agent_disconnect` and writes nothing: the viewer's redial
    /// then runs the whole gate, consent included.
    Unknown(String),
}

/// One read the resume gate makes: a missing row (the device removed, the
/// org gone, the person no longer a member) is a refusal; any other failure
/// is no answer.
fn gate_read<T>(
    read: Result<T, meshharbor_services::dao::base::DaoError>,
    missing: &str,
    what: &str,
) -> Result<T, ResumeGate> {
    use meshharbor_services::dao::base::DaoError;
    match read {
        Ok(v) => Ok(v),
        Err(DaoError::NotFound | DaoError::NotAMember) => {
            Err(ResumeGate::Deny(missing.to_string()))
        }
        Err(e) => Err(ResumeGate::Unknown(format!("{what}: {e}"))),
    }
}

/// FR-130 — the gate a new `rc:session.request` runs, run again for a
/// session `controller_user_id` already had on `agent_id`, a device of
/// `tenant_id`, holding `permissions` (spec §4.4, "The claim"; the rejoin,
/// §4.5). The same decisions as [`resolve_session_authz`] makes for a
/// request, in the same order:
///
/// 1. the ceiling a personal or temporary device's holder set for this
///    caller still permits what the session holds;
/// 2. the device is live in its org and not quarantined, the org is there
///    and not archived;
/// 3. the person is the device's owner, or
/// 4. on a temporary device, one of the people its invitation allows, and
/// 5. an ADMINISTRATOR, or a member still holding `REMOTE_CONTROL` and on
///    the device's allowlist.
///
/// For a managed session the original browser confirmation and the host's
/// enrollment consent must both still be valid at the original epoch.
/// The device's session prompt is not re-run. What the DEVICE checks for
/// a new session (its two-factor code,
/// FR-129; its protected switch, FR-127) is not re-run either, for the same
/// reason, and is never skipped for a new one: a resume opens nothing, and a
/// viewer's redial is an ordinary request that meets every one of them.
///
/// A session opened through a device share never reaches this gate: its row
/// is marked `external`, and the claim refuses it first.
pub(crate) async fn resume_gate(
    state: &RemoteState,
    // None is the viewer's routing probe on a pod with no held session.
    // Both sites that actually bind a viewer or a device supply the ID.
    session: Option<ObjectId>,
    controller_user_id: ObjectId,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    permissions: meshharbor_remote_control::permissions::Permissions,
) -> ResumeGate {
    use meshharbor_db::models::role::permissions as bits;
    use meshharbor_remote_control::models::AgentStatus;

    state
        .resume_gate_runs
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let deny = || ResumeGate::Deny(grant_sessions::DENIED.into());
    let operator = match session {
        Some(id) => {
            match grant_sessions::bound_operator(
                state,
                id,
                tenant_id,
                controller_user_id,
                agent_id,
                permissions,
            )
            .await
            {
                Ok(operator) => operator,
                Err(_) => return deny(),
            }
        }
        None => None,
    };
    let is_trusted_superadmin =
        grants::platform::web_superadmin_home(&state.core, controller_user_id)
            .await
            .is_some();
    let remote_scope = if !is_trusted_superadmin {
        match grants::pairing::verify_remote_scope(
            &state.core,
            controller_user_id,
            tenant_id,
            agent_id,
        )
        .await
        {
            Ok(rs) => rs,
            Err(_) => {
                return ResumeGate::Unknown("remote scope grant could not be read".into());
            }
        }
    } else {
        None
    };
    let route_epoch = if session.is_none()
        && remote_scope.is_none()
        && (is_trusted_superadmin || operator_permissions().contains(permissions))
    {
        match grant_sessions::operator_epoch(state, controller_user_id, agent_id).await {
            Ok(epoch) => epoch,
            Err(_) => return deny(),
        }
    } else {
        None
    };
    let managed = is_trusted_superadmin
        || remote_scope.is_some()
        || operator.is_some()
        || route_epoch.is_some();
    // A changed holder ceiling forces a new request through consent.
    if !managed {
        match meshharbor_mod_fleet::device_invite::features_for_caller(
            &state.fleet,
            agent_id,
            controller_user_id,
        )
        .await
        {
            Ok(Some(ceiling)) if !ceiling.permits_session(permissions) => {
                return ResumeGate::Deny(
                    "the device's holder no longer allows these capabilities for this caller"
                        .to_string(),
                );
            }
            Ok(_) => {}
            Err(e) => {
                return ResumeGate::Unknown(format!(
                    "the device access selection could not be read: {e:?}"
                ));
            }
        }
    }
    let agent = match gate_read(
        state
            .fleet
            .agents
            .find_live_in_tenant(tenant_id, agent_id)
            .await,
        "the device was removed",
        "the device could not be read",
    ) {
        Ok(a) => a,
        Err(gate) => return gate,
    };
    if agent.status == AgentStatus::Quarantined {
        return ResumeGate::Deny("the device is quarantined".to_string());
    }
    let tenant = match gate_read(
        state.tenants.find_by_id(agent.tenant_id).await,
        "the organization is gone",
        "the organization could not be read",
    ) {
        Ok(t) => t,
        Err(gate) => return gate,
    };
    if tenant.deleted_at.is_some() {
        return ResumeGate::Deny("the organization is gone".to_string());
    }
    if tenant.is_archived {
        return ResumeGate::Deny("the organization is archived".to_string());
    }
    let same_account = agent.owner_user_id == controller_user_id;
    let remote_scope_binding = remote_scope.map(|scope| grant_sessions::RemoteScopeBinding {
        scope,
        same_account,
        policy: meshharbor_remote_control::session::FileChildPolicySnapshot::new(
            tenant.security_revision(),
            agent.access_policy_revision(),
        ),
        requested: permissions,
    });
    let binding = match grant_sessions::authorize(
        state,
        tenant_id,
        controller_user_id,
        agent_id,
        permissions,
        if remote_scope_binding.is_some() {
            None
        } else {
            operator.or_else(|| {
                route_epoch.map(|epoch| {
                    grant_sessions::Operator::new(epoch, None, permissions, is_trusted_superadmin)
                })
            })
        },
        is_trusted_superadmin,
        same_account,
        remote_scope_binding,
    )
    .await
    {
        Ok(binding) => binding,
        Err(grant_sessions::Refusal::Unavailable) => {
            return ResumeGate::Unknown("device grants could not be read".into());
        }
        Err(grant_sessions::Refusal::Denied) => {
            return ResumeGate::Deny(grant_sessions::DENIED.into());
        }
    };
    if is_trusted_superadmin
        || remote_scope.is_some()
        || management_consent::legacy_operator(&state.fleet, agent_id, controller_user_id).await
    {
        return ResumeGate::Allow {
            max_duration: None,
            org_session_cap: None,
            binding,
        };
    }
    let allow = ResumeGate::Allow {
        binding,
        max_duration: tenant
            .settings
            .rc_limits
            .max_secs
            .map(|secs| std::time::Duration::from_secs(u64::from(secs))),
        org_session_cap: if state.settings.rc.org_session_cap && state.plans_sold {
            org_session_cap_of(&tenant)
        } else {
            None
        },
    };
    if managed {
        return allow;
    }
    if agent.is_guest {
        return ResumeGate::Deny(grant_sessions::DENIED.into());
    }
    if agent.owner_user_id == controller_user_id {
        return allow;
    }
    // A temporary device: only the people its invitation allows, as at a
    // request. An invitation that ended during the gap ends the session here.
    if state.settings.auth.native_device_invite_enabled {
        match meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id).await {
            Ok(None) => {}
            Ok(Some(grant)) => {
                let roles = match gate_read(
                    state
                        .tenants
                        .member_role_ids(agent.tenant_id, controller_user_id)
                        .await,
                    "no longer a member of the device's organization",
                    "the member's roles could not be read",
                ) {
                    Ok(r) => r,
                    Err(gate) => return gate,
                };
                if !grant.allows(Some(controller_user_id), &roles) {
                    return ResumeGate::Deny(
                        "a temporary device: no longer one of the people its invitation allows"
                            .to_string(),
                    );
                }
            }
            Err(e) => {
                return ResumeGate::Unknown(format!(
                    "the temporary device's access could not be read: {e:?}"
                ));
            }
        }
    }
    let perms = match gate_read(
        state
            .tenants
            .get_member_permissions(agent.tenant_id, controller_user_id)
            .await,
        "no longer a member of the device's organization",
        "the membership could not be read",
    ) {
        Ok(p) => p,
        Err(gate) => return gate,
    };
    if bits::has(perms, bits::ADMINISTRATOR) {
        return allow;
    }
    if !bits::has(perms, bits::REMOTE_CONTROL) {
        return ResumeGate::Deny("no longer allowed to control others' devices".to_string());
    }
    let policy = &agent.access_policy;
    if (policy.allowed_user_ids.is_empty() && policy.allowed_role_ids.is_empty())
        || policy.allowed_user_ids.contains(&controller_user_id)
    {
        return allow;
    }
    match gate_read(
        state
            .tenants
            .member_role_ids(agent.tenant_id, controller_user_id)
            .await,
        "no longer a member of the device's organization",
        "the member's roles could not be read",
    ) {
        Ok(roles) if policy.allowed_role_ids.iter().any(|r| roles.contains(r)) => allow,
        Ok(_) => ResumeGate::Deny("no longer on the device's control allowlist".to_string()),
        Err(gate) => gate,
    }
}

#[cfg(test)]
mod resume_gate_tests {
    use super::*;

    #[test]
    fn managed_remote_keeps_org_and_device_feature_restrictions() {
        use meshharbor_remote_control::models::SessionPolicy;

        let allowed = operator_permissions();
        assert!(
            !allowed.intersects(Permissions::RECORD | Permissions::AUDIO | Permissions::PRIVACY)
        );
        let org = OrgPolicy::Read(SessionPolicy {
            clipboard: FeaturePolicy::Ask,
            ..Default::default()
        });
        let host = SessionPolicy {
            files: FeaturePolicy::Off,
            ..Default::default()
        };
        let (granted, audio, _) = meshharbor_mod_fleet::hub::feature_grant(
            allowed,
            true,
            operator_policy(org, allowed),
            Some(host),
            ConsentMode::Auto,
            true,
        );
        assert_eq!(granted, Permissions::VIEW | Permissions::INPUT);
        assert!(!audio);
        assert_eq!(
            operator_policy(OrgPolicy::Unavailable, allowed),
            OrgPolicy::Unavailable
        );
    }

    #[test]
    fn grant_checks_use_the_same_monitor_permissions_as_the_hub() {
        let full =
            Permissions::VIEW | Permissions::INPUT | Permissions::FILES | Permissions::CLIPBOARD;
        assert_eq!(requested_permissions(full, false), Ok(full));
        assert_eq!(
            requested_permissions(full, true),
            Ok(Permissions::VIEW | Permissions::INPUT)
        );
        assert_eq!(
            requested_permissions(Permissions::VIEW, true),
            Ok(Permissions::VIEW)
        );
        assert!(requested_permissions(Permissions::INPUT, true).is_err());
    }

    /// FR-130 (P1b-1's review, H1) — the resume gate's reads: a row that is
    /// not there (the device removed, the org gone, the person not a member)
    /// refuses; any other failure decides nothing, so a database that cannot
    /// answer neither resumes a session nor ends a healthy one.
    #[test]
    fn a_resume_gate_read_refuses_a_missing_row_and_decides_nothing_on_a_failure() {
        use meshharbor_services::dao::base::DaoError;
        assert!(matches!(
            gate_read(Ok::<u8, DaoError>(7), "gone", "read"),
            Ok(7)
        ));
        for missing in [DaoError::NotFound, DaoError::NotAMember] {
            assert!(matches!(
                gate_read::<u8>(Err(missing), "gone", "read"),
                Err(ResumeGate::Deny(reason)) if reason == "gone"
            ));
        }
        for failed in [
            DaoError::Validation("x".into()),
            DaoError::Forbidden("x".into()),
            DaoError::DuplicateKey {
                constraint: None,
                detail: "x".into(),
            },
        ] {
            assert!(matches!(
                gate_read::<u8>(Err(failed), "gone", "read"),
                Err(ResumeGate::Unknown(_))
            ));
        }
    }

    #[test]
    fn platform_admin_gets_absolute_control_while_org_admin_keeps_consent_rules() {
        use meshharbor_remote_control::models::{FeaturePolicy, LockOnEnd, SessionPolicy};
        use std::time::Duration;

        let restrictive = OrgPolicy::Read(SessionPolicy {
            clipboard: FeaturePolicy::Off,
            files: FeaturePolicy::Off,
            audio: FeaturePolicy::Ask,
        });
        let make_ctx = || InteractiveSessionContext {
            input_mode: None,
            tenant_name: Some("Foreign Org".into()),
            rc_overlay: true,
            session_policy: restrictive,
            max_duration: Some(Duration::from_secs(600)),
            idle_secs: Some(120),
            lock_on_end: Some(LockOnEnd::Always),
            org_session_cap: Some(1),
        };

        // Platform admin on a foreign tenant's Prompt-mode device: immediate
        // ConsentMode::Auto, may_record = true, unrestricted clipboard/files/audio,
        // no limits/caps, no break-glass reason required, local_pdp_verified = true.
        let (padmin_authz, padmin_pdp) =
            decide_admin_interactive_authz(true, ConsentMode::Prompt, None, make_ctx());
        assert!(padmin_pdp);
        assert_eq!(padmin_authz.mode, ConsentMode::Auto);
        assert_eq!(padmin_authz.override_reason, None);
        assert!(padmin_authz.may_record);
        assert!(!padmin_authz.silent_monitor);
        assert_eq!(
            padmin_authz.session_policy,
            OrgPolicy::Read(SessionPolicy {
                clipboard: FeaturePolicy::On,
                files: FeaturePolicy::On,
                audio: FeaturePolicy::On,
            })
        );
        assert_eq!(padmin_authz.max_duration, None);
        assert_eq!(padmin_authz.idle_secs, None);
        assert_eq!(padmin_authz.lock_on_end, None);
        assert_eq!(padmin_authz.org_session_cap, None);

        // Non-platform-admin org ADMINISTRATOR without break-glass reason keeps
        // the device's Prompt consent mode and org policy/limits.
        let (org_admin_authz, org_admin_pdp) =
            decide_admin_interactive_authz(false, ConsentMode::Prompt, None, make_ctx());
        assert!(org_admin_pdp);
        assert_eq!(org_admin_authz.mode, ConsentMode::Prompt);
        assert_eq!(org_admin_authz.override_reason, None);
        assert!(org_admin_authz.may_record);
        assert_eq!(org_admin_authz.session_policy, restrictive);
        assert_eq!(org_admin_authz.max_duration, Some(Duration::from_secs(600)));
        assert_eq!(org_admin_authz.idle_secs, Some(120));
        assert_eq!(org_admin_authz.lock_on_end, Some(LockOnEnd::Always));
        assert_eq!(org_admin_authz.org_session_cap, Some(1));

        // Non-platform-admin org ADMINISTRATOR with explicit break-glass reason
        // still skips consent with may_record = false and org policy/limits intact.
        let (bg_authz, bg_pdp) = decide_admin_interactive_authz(
            false,
            ConsentMode::Prompt,
            Some("incident-42".into()),
            make_ctx(),
        );
        assert!(!bg_pdp);
        assert_eq!(bg_authz.mode, ConsentMode::Auto);
        assert_eq!(bg_authz.override_reason.as_deref(), Some("incident-42"));
        assert!(!bg_authz.may_record);
        assert_eq!(bg_authz.session_policy, restrictive);
        assert_eq!(bg_authz.max_duration, Some(Duration::from_secs(600)));
        assert_eq!(bg_authz.idle_secs, Some(120));
        assert_eq!(bg_authz.lock_on_end, Some(LockOnEnd::Always));
        assert_eq!(bg_authz.org_session_cap, Some(1));

        // Delegated management-domain operator clamps away RECORD|AUDIO|PRIVACY and forces audio=Off.
        let full_requested = Permissions::VIEW
            | Permissions::INPUT
            | Permissions::CLIPBOARD
            | Permissions::FILES
            | Permissions::AUDIO
            | Permissions::RECORD
            | Permissions::PRIVACY;
        let clamped = full_requested & operator_permissions();
        assert!(!clamped.contains(Permissions::RECORD));
        assert!(!clamped.contains(Permissions::AUDIO));
        assert!(!clamped.contains(Permissions::PRIVACY));
        assert_eq!(
            operator_policy(
                OrgPolicy::Read(SessionPolicy {
                    clipboard: FeaturePolicy::On,
                    files: FeaturePolicy::On,
                    audio: FeaturePolicy::On,
                }),
                Permissions::VIEW | Permissions::INPUT,
            ),
            OrgPolicy::Read(SessionPolicy {
                clipboard: FeaturePolicy::On,
                files: FeaturePolicy::Off,
                audio: FeaturePolicy::Off,
            })
        );
    }

    #[test]
    fn superadmin_remote_scope_strips_cross_account_clipboard_per_rule8() {
        use meshharbor_remote_control::models::{FeaturePolicy, LockOnEnd, SessionPolicy};
        use std::time::Duration;

        let full = Permissions::VIEW
            | Permissions::INPUT
            | Permissions::CLIPBOARD
            | Permissions::FILES
            | Permissions::AUDIO
            | Permissions::RECORD
            | Permissions::PRIVACY;

        // Cross-account target (`same_account == false`): full VIEW|INPUT|FILES|AUDIO|RECORD|PRIVACY
        // with ConsentMode::Auto, strictly stripping Permissions::CLIPBOARD and clipboard policy Off!
        let cross_perms = superadmin_remote_scope_permissions(full, false);
        assert!(cross_perms.contains(Permissions::VIEW));
        assert!(cross_perms.contains(Permissions::INPUT));
        assert!(cross_perms.contains(Permissions::FILES));
        assert!(cross_perms.contains(Permissions::AUDIO));
        assert!(cross_perms.contains(Permissions::RECORD));
        assert!(cross_perms.contains(Permissions::PRIVACY));
        assert!(
            !cross_perms.contains(Permissions::CLIPBOARD),
            "Rule 8: cross-account superadmin-device RC MUST strip Permissions::CLIPBOARD"
        );

        let ctx = InteractiveSessionContext {
            input_mode: None,
            tenant_name: Some("Other Org".into()),
            rc_overlay: true,
            session_policy: OrgPolicy::Read(SessionPolicy {
                clipboard: FeaturePolicy::On,
                files: FeaturePolicy::Off,
                audio: FeaturePolicy::Off,
            }),
            max_duration: Some(Duration::from_secs(600)),
            idle_secs: Some(60),
            lock_on_end: Some(LockOnEnd::Always),
            org_session_cap: Some(1),
        };
        let (cross_authz, cross_pdp) = decide_superadmin_remote_scope_authz(false, ctx);
        assert!(cross_pdp);
        assert_eq!(cross_authz.mode, ConsentMode::Auto);
        assert!(cross_authz.may_record);
        assert_eq!(
            cross_authz.session_policy,
            OrgPolicy::Read(SessionPolicy {
                clipboard: FeaturePolicy::Off,
                files: FeaturePolicy::On,
                audio: FeaturePolicy::On,
            })
        );
        let (granted_cross, audio_cross, _) = meshharbor_mod_fleet::hub::feature_grant(
            cross_perms,
            true,
            cross_authz.session_policy,
            None,
            cross_authz.mode,
            true,
        );
        assert!(!granted_cross.contains(Permissions::CLIPBOARD));
        assert!(granted_cross.contains(Permissions::FILES));
        assert!(audio_cross);

        // Same-account target (`same_account == true`, e.g., superadmin's own guest device):
        // retains Permissions::CLIPBOARD and FeaturePolicy::On.
        let same_perms = superadmin_remote_scope_permissions(full, true);
        assert!(same_perms.contains(Permissions::CLIPBOARD));
        let (same_authz, _) = decide_superadmin_remote_scope_authz(
            true,
            InteractiveSessionContext {
                input_mode: None,
                tenant_name: Some("Home Org".into()),
                rc_overlay: true,
                session_policy: OrgPolicy::Read(SessionPolicy::default()),
                max_duration: None,
                idle_secs: None,
                lock_on_end: None,
                org_session_cap: None,
            },
        );
        assert_eq!(
            same_authz.session_policy,
            OrgPolicy::Read(SessionPolicy {
                clipboard: FeaturePolicy::On,
                files: FeaturePolicy::On,
                audio: FeaturePolicy::On,
            })
        );
    }
}
