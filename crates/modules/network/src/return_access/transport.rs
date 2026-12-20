// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    broker::{Fingerprint, Pending, Started, fingerprint},
    denied, parse_id,
    rules::{self, Approved},
};
use crate::{NetworkState, routes::agent_ssh::is_supported_public_key, shared_ssh};
use axum::{
    Json,
    extract::{Path, Query, State, WebSocketUpgrade},
    http::{
        HeaderMap,
        header::{AUTHORIZATION, COOKIE, ORIGIN},
    },
    response::Response,
};
use meshharbor_core::{
    ApiError,
    grants::{self, BrowserProof},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::hub::ControlConnection;
use meshharbor_remote_control::models::{RpcCap, SshPolicy, ssh_limits};
use meshharbor_services::auth::Claims;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    public_key: String,
    session_secs: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Confirmation {
    code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Connect {
    public_key: String,
}

fn credential(headers: &HeaderMap, prefix: &str, purpose: &[u8]) -> Result<Fingerprint, ApiError> {
    // Native callers only. No ambient cookies, user JWT or websocket protocols.
    if headers.contains_key(COOKIE)
        || headers.contains_key(ORIGIN)
        || headers.get_all(AUTHORIZATION).iter().count() != 1
    {
        return Err(denied());
    }
    let raw = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix(prefix))
        .filter(|v| {
            v.len() == 64
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
        .ok_or_else(denied)?;
    Ok(fingerprint(purpose, raw))
}

fn key_valid(k: &str) -> bool {
    k.len() == 80
        && k.starts_with("ssh-ed25519 ")
        && !k[12..].contains(char::is_whitespace)
        && is_supported_public_key(k)
}
const CHECK: Duration = Duration::from_secs(4);

pub(super) async fn start(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Json(q): Json<Request>,
) -> Result<Json<Started>, ApiError> {
    let ctx = credential(&headers, "Bearer mhctx_", b"context")?;
    if !(1..=3600).contains(&q.session_secs) || !key_valid(&q.public_key) {
        return Err(denied());
    }
    let work = state.return_access.candidate(&ctx).await?;
    if !tokio::time::timeout(CHECK, work.current(&state))
        .await
        .unwrap_or(false)
    {
        return Err(denied());
    }
    state
        .return_access
        .start(ctx, work, q.public_key, q.session_secs)
        .map(Json)
}

// Re-resolve the pre-existing rule with *the approving browser's* live
// pairing. Parent authority is restored separately inside Work::current.
pub(crate) struct Permit {
    pending: Arc<Pending>,
    claims: Claims,
    browser: BrowserProof,
    pub id: ObjectId,
    pub tenant: ObjectId,
    pub device: ObjectId,
    pub account: String,
    pub policy: SshPolicy,
    pub until: i64,
    policy_revision: i64,
    pub(crate) connection: ControlConnection,
    host_key: String,
    name: String,
}

fn target(state: &NetworkState, a: &Approved, actor: ObjectId) -> Option<ObjectId> {
    let agent = &a.target;
    let id = agent.id?;
    if agent.owner_user_id != actor
        || id == a.device_id
        || a.recipient_policy_revision < 1
        || state.fleet.rc_hub.agent_org(id) != Some(agent.tenant_id)
        || !state.fleet.rc_hub.is_agent_online(id)
        || !is_supported_public_key(&agent.ssh_host_pubkey)
        || ![
            RpcCap::Ssh,
            RpcCap::SshConsent,
            RpcCap::SharedSessionLease,
            RpcCap::SharedSshStream,
        ]
        .into_iter()
        .all(|cap| agent.capabilities.has_rpc(cap))
    {
        return None;
    }
    Some(id)
}

impl Permit {
    pub(crate) fn browser(&self) -> BrowserProof {
        self.browser.clone()
    }
    pub(crate) fn actor(&self) -> ObjectId {
        self.pending.work.parent.actor
    }
    pub(crate) async fn closed(&self) {
        self.pending.work.closed().await
    }
    /// Repeat the volatile checks after every asynchronous policy read and
    /// before dispatch. No device lookup can substitute a newer connection.
    pub(crate) fn connected(&self, state: &NetworkState) -> bool {
        self.pending.work.connected(state)
            && self.connection.current(&state.fleet.rc_hub)
            && now_ms_truncated().timestamp_millis() < self.until
    }
    pub(crate) async fn valid(&self, state: &NetworkState) -> bool {
        let actor = self.actor();
        let work = &self.pending.work;
        tokio::time::timeout(
            CHECK,
            grants::with_browser(Some(self.browser.clone()), async {
                if now_ms_truncated().timestamp_millis() >= self.until
                    || self.claims.sub != actor.to_hex()
                    || !work.active()
                    || meshharbor_core::admission::authorize_claims(&state.core, &self.claims)
                        .await
                        .is_err()
                    || !work.current(state).await
                {
                    return false;
                }
                let Ok(rule) = rules::authorize(state, actor, self.id).await else {
                    return false;
                };
                work.parent.matches(&rule)
                    && rule.id == self.id
                    && rule.ssh_account == self.account
                    && rule.expires_at_ms >= self.until
                    && rule.recipient_policy_revision == self.policy_revision
                    && rule.target.tenant_id == self.tenant
                    && rule.target.ssh_host_pubkey == self.host_key
                    && rule.target.ssh_policy == self.policy
                    && target(state, &rule, actor) == Some(self.device)
                    && self.connected(state)
            }),
        )
        .await
        .unwrap_or(false)
    }
}

pub(super) async fn approve(
    State(state): State<NetworkState>,
    Path(raw): Path<String>,
    super::Recipient(user): super::Recipient,
    Json(input): Json<Confirmation>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_id(&raw)?;
    let actor = user.user_id;
    let browser = grants::current_browser().ok_or_else(denied)?;
    if input.code.len() != 12
        || !input
            .code
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'A'..=b'F'))
    {
        return Err(denied());
    }
    let pending = state.return_access.pending(actor, &input.code)?;
    let rule = tokio::time::timeout(CHECK, rules::authorize(&state, actor, id))
        .await
        .map_err(|_| denied())??;
    if !pending.work.parent.matches(&rule) {
        return Err(denied());
    }
    let device = target(&state, &rule, actor).ok_or_else(denied)?;
    let connection = state
        .fleet
        .rc_hub
        .control_connection(device, rule.target.tenant_id)
        .ok_or_else(denied)?;
    let until = rule
        .expires_at_ms
        .min(pending.work.parent.until)
        .min(user.claims.exp.saturating_mul(1000));
    let permit = Arc::new(Permit {
        pending: pending.clone(),
        claims: user.claims,
        browser,
        id,
        device,
        connection,
        tenant: rule.target.tenant_id,
        account: rule.ssh_account,
        policy: rule.target.ssh_policy,
        policy_revision: rule.recipient_policy_revision,
        host_key: rule.target.ssh_host_pubkey,
        name: rule.target.name,
        until,
    });
    if !permit.valid(&state).await {
        return Err(denied());
    }
    state.return_access.approve(&pending, permit)?;
    Ok(Json(json!({"ok":true})))
}

async fn approved(
    state: &NetworkState,
    id: ObjectId,
    headers: &HeaderMap,
) -> Result<Option<Arc<Permit>>, ApiError> {
    let token = credential(headers, "Bearer mhpol_", b"poll")?;
    let approval = state.return_access.poll(id, &token)?;
    if let Some(p) = &approval
        && !p.valid(state).await
    {
        return Err(denied());
    }
    Ok(approval)
}
pub(super) async fn poll(
    State(state): State<NetworkState>,
    Path(raw): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let Some(p) = approved(&state, parse_id(&raw)?, &headers).await? else {
        return Ok(Json(json!({"state":"pending"})));
    };
    Ok(Json(
        json!({"state":"approved","id":p.device.to_hex(),"name":p.name,"host_pubkey":p.host_key}),
    ))
}

pub(super) async fn connect(
    State(state): State<NetworkState>,
    Path(raw): Path<String>,
    Query(q): Query<Connect>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let id = parse_id(&raw)?;
    let permit = approved(&state, id, &headers).await?.ok_or_else(denied)?;
    if q.public_key != permit.pending.public_key {
        return Err(denied());
    }
    let slot = state
        .shared_ssh_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| denied())?;
    if !state.ssh_rate_limiter.check_bounded(
        permit.actor(),
        permit.device,
        ssh_limits::RATE_LIMIT_PER_MINUTE,
    ) {
        return Err(denied());
    }
    let session_secs = permit.pending.session_secs;
    state.return_access.consume(id, &permit)?;
    Ok(ws.max_message_size(64 * 1024).on_upgrade(move |socket| {
        grants::with_browser(
            Some(permit.browser()),
            shared_ssh::run_return(state, socket, permit, q.public_key, session_secs, slot),
        )
    }))
}
