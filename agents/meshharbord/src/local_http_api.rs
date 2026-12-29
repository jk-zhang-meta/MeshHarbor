// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 LocalAPI HTTP Services Hub (`/api/local/*`).
//!
//! Conforms byte-for-byte to `wave1_api_contracts.md §1` and `wave2_contracts.md §1`:
//! - `GET /api/local/vpn/app-rules` / `PUT /api/local/vpn/app-rules`
//! - `GET /api/local/vpn/game-boost` / `PUT /api/local/vpn/game-boost` (with `fec_mode` & FEC telemetry)
//! - `POST /api/local/vpn/command` (typed revisioned `DeviceVPNService`)
//! - `GET /api/local/router/lan-policy` / `PUT /api/local/router/lan-policy`
//! - `POST /api/local/router/shellcrash-preview` (strictly read-only, ZERO CrashCore interaction)
//! - `POST /api/local/wol/send` (102-byte IEEE WoL magic packet on UDP ports 9/7)
//! - `GET /api/local/wol/interfaces` (zero-config physical LAN NIC MAC + IPv4 CIDRs)
//! - `POST /api/local/power` (safe host lock/sleep/reboot requiring `confirm: true`)
//! - `GET /api/local/quick-drop/config` / `PUT /api/local/quick-drop/config`
//! - `GET /api/local/quick-drop/status/{transfer_id}`
//! - `POST /api/local/quick-drop/{send,respond,cancel}`
//! - `GET /api/local/clipboard/config` / `PUT /api/local/clipboard/config`
//! - `GET /api/local/clipboard/history`
//! - `POST /api/local/clipboard/{push,apply}`
//! - `GET /api/local/forwards` / `POST /api/local/forwards` / `DELETE /api/local/forwards/{id}`
//!
//! Security boundary:
//! - Strictly loopback-only (`127.0.0.1` / `::1`) authenticated by an OS-user `0600`
//!   bearer token stored in `<data_dir>/local-http-api.json` (port + token).
//! - Never accessible from WAN or unauthenticated LAN peers!

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use anyhow::Result;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use meshharbor_node_core::clipboard_sync::{
    ClipboardApplyRequest, ClipboardPushRequest, ClipboardSyncConfig,
};
use meshharbor_node_core::port_forward::PortForwardSpec;
use meshharbor_node_core::quick_drop::{
    QuickDropCancelRequest, QuickDropConfig, QuickDropRespondRequest, QuickDropSendRequest,
};
use meshharbor_node_core::vpn_policy::{DeviceVpnCommandEnvelope, VpnAppRulesPayload};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

use crate::clipboard_sync_mgr::{ClipboardMgrError, ClipboardSyncManager};
use crate::local_forwards::{LocalForwardsError, LocalForwardsManager};
use crate::power::{HostPowerAction, HostPowerError, execute_host_power_action};
use crate::quick_drop_mgr::{QuickDropManager, QuickDropMgrError};
use crate::safe_browser::{
    AttachSafeBrowserPidRequest, CreateSafeBrowserSessionRequest, SafeBrowserError,
    SafeBrowserSessionManager,
};
use crate::ssh_persist::handoff::{
    HandoffError, HandoffManager, LocalCallerAuth, now_unix_ms as handoff_now_unix_ms,
};
use crate::ssh_persist::local_stream::{
    LocalSessionStreamHub, serve_local_session_stream_with_handoff_binding,
};
use crate::vpn::device_service::{DeviceVpnService, DeviceVpnServiceError};
use meshharbor_node_core::session::SessionKey;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use uuid::Uuid;

const MAX_LOCAL_API_BODY_BYTES: usize = 32 * 1024 * 1024; // Accommodates 20 MiB base64 image clipboard push
#[cfg(feature = "vpn-client")]
const MAX_SHELLCRASH_READONLY_BYTES: usize = 512 * 1024;
const LOCAL_HTTP_ENDPOINT_FILE: &str = "local-http-api.json";

/// Process-wide handle to the primary enrollment's 8.0.0 local services hub.
static PRIMARY_HUB: OnceLock<Arc<LocalServicesHub>> = OnceLock::new();

pub fn primary_hub() -> Option<Arc<LocalServicesHub>> {
    PRIMARY_HUB.get().cloned()
}

pub fn set_primary_hub(hub: Arc<LocalServicesHub>) {
    let _ = PRIMARY_HUB.set(hub);
}

pub struct LocalServicesHub {
    pub vpn_service: Arc<DeviceVpnService>,
    pub quick_drop: Arc<QuickDropManager>,
    pub clipboard: Arc<ClipboardSyncManager>,
    pub forwards: Arc<LocalForwardsManager>,
    pub safe_browser: Arc<SafeBrowserSessionManager>,
    pub handoff: Arc<HandoffManager>,
    pub session_stream: Arc<LocalSessionStreamHub>,
    /// Serializes epoch allocation and atomic `(principal, epoch)` transition application
    /// across BOTH `handoff` and `session_stream` so concurrent transitions can NEVER share
    /// or invert epochs across principals (`R8-A2`).
    pub account_transition_mu: std::sync::Mutex<()>,
}

impl LocalServicesHub {
    /// Synchronize the initial active principal on startup without bumping epoch when unchanged.
    pub fn sync_initial_account(&self, principal_id: &str) {
        let _transition_guard = self
            .account_transition_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = self.handoff.current_auth();
        let epoch = current.account_epoch.max(self.session_stream.account_epoch());
        if current.principal_id != principal_id || self.session_stream.account_epoch() != epoch {
            let _ = self
                .handoff
                .set_active_account(principal_id, epoch, handoff_now_unix_ms());
            self.session_stream.set_active_account(principal_id, epoch);
        } else {
            self.session_stream.set_active_principal_id(principal_id);
        }
    }

    /// Authoritative account transition hook (login, account switch, logout, credential revocation).
    ///
    /// Serialized under `account_transition_mu`, atomically advances `(principal, account_epoch)`
    /// on BOTH [`HandoffManager`] and [`LocalSessionStreamHub`], immediately aborting in-flight
    /// handoffs, actively cancelling/revoking any pending host-side handoff grants (`Board A F7`),
    /// and closing active binary streams (`P1 #8`, `R8-A2`).
    pub fn on_account_transition(&self, new_principal_id: &str, reason: &str) -> u64 {
        let (next_epoch, should_start_worker) = {
            let _transition_guard = self
                .account_transition_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let cur_epoch = self
                .handoff
                .current_auth()
                .account_epoch
                .max(self.session_stream.account_epoch());
            let next_epoch = cur_epoch.saturating_add(1);
            let now_ms = handoff_now_unix_ms();
            let disposed_pending = self
                .handoff
                .set_active_account(new_principal_id, next_epoch, now_ms);
            self.session_stream
                .set_active_account(new_principal_id, next_epoch);
            #[cfg(feature = "ssh-server")]
            let start_worker = if !disposed_pending.is_empty()
                || self.handoff.pending_cancellation_count() > 0
            {
                let reason_str = format!("account_epoch_changed:{reason}");
                for item in &disposed_pending {
                    self.handoff.enqueue_pending_cancellation(
                        item.handoff_id,
                        item.session_key,
                        reason_str.clone(),
                        now_ms,
                    );
                }
                true
            } else {
                false
            };
            #[cfg(not(feature = "ssh-server"))]
            let start_worker = {
                let _ = disposed_pending;
                false
            };
            (next_epoch, start_worker)
        };
        #[cfg(feature = "ssh-server")]
        if should_start_worker {
            self.ensure_handoff_cancellation_retry_worker();
        }
        #[cfg(not(feature = "ssh-server"))]
        let _ = should_start_worker;
        tracing::info!(
            account_epoch = next_epoch,
            principal = new_principal_id,
            reason,
            "local services hub advanced account_epoch and disposed prior streams/handoffs"
        );
        next_epoch
    }

    /// Ensure the single bounded background retry task draining
    /// `HandoffManager::pending_handoff_cancellations` is running (`Board A F2`, `F7`, `Board C #1`).
    #[cfg(feature = "ssh-server")]
    pub fn ensure_handoff_cancellation_retry_worker(&self) {
        if let Ok(rt) = tokio::runtime::Handle::try_current()
            && self.handoff.claim_cancellation_worker_slot()
        {
            let handoff = Arc::clone(&self.handoff);
            let session_stream = Arc::clone(&self.session_stream);
            let notify = handoff.cancel_notifier();
            rt.spawn(async move {
                let mut backoff_ms: u64 = 250;
                loop {
                    if handoff.pending_cancellation_count() == 0 {
                        backoff_ms = 250;
                        notify.notified().await;
                        continue;
                    }
                    let handoff_c = Arc::clone(&handoff);
                    let stream_c = Arc::clone(&session_stream);
                    let (_confirmed, remaining) = handoff
                        .drain_pending_cancellations_with(|item| {
                            let handoff_i = Arc::clone(&handoff_c);
                            let stream_i = Arc::clone(&stream_c);
                            async move {
                                use crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome;
                                match crate::ssh_persist::cancel_session_handoff_authoritative(
                                    item.session_key,
                                    item.handoff_id,
                                    item.reason.clone(),
                                    item.revoke_if_committed,
                                )
                                .await?
                                {
                                    HostHandoffCancelOutcome::Cancelled
                                    | HostHandoffCancelOutcome::SessionExited { .. } => {
                                        let now = handoff_now_unix_ms();
                                        let _ = handoff_i.confirm_aborted_from_host_cancellation(
                                            item.handoff_id,
                                            item.reason,
                                            now,
                                        );
                                        stream_i.remove_prepared_handoff_binding(item.handoff_id);
                                        Ok(true)
                                    }
                                    HostHandoffCancelOutcome::AlreadyCommitted {
                                        lease,
                                        confirmed_input_offset,
                                    } => {
                                        let now = handoff_now_unix_ms();
                                        let confirmed = apply_cancellation_already_committed(
                                            &handoff_i,
                                            &stream_i,
                                            &item,
                                            lease,
                                            confirmed_input_offset,
                                            now,
                                            |skey, lease, pid| async move {
                                                rollback_writer_lease_on_host(skey, &lease, &pid)
                                                    .await
                                            },
                                        )
                                        .await;
                                        Ok(confirmed)
                                    }
                                }
                            }
                        })
                        .await;
                    if remaining == 0 {
                        backoff_ms = 250;
                        continue;
                    }
                    let wait = std::time::Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(2_000);
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = notify.notified() => {
                            backoff_ms = 250;
                        }
                    }
                }
            });
        }
    }

    /// Start background desktop clipboard monitor (Apple Universal Clipboard auto-sync)
    /// and durable handoff cancellation retry worker (`Board A F7`).
    pub fn start_background_tasks(self: &Arc<Self>) {
        self.clipboard.spawn_desktop_monitor();
        #[cfg(feature = "ssh-server")]
        self.ensure_handoff_cancellation_retry_worker();
    }

    /// Spawn a dedicated loopback-only (`127.0.0.1`) HTTP/1.1 listener authenticated by an
    /// OS-user `0600` bearer token written to `<data_dir>/local-http-api.json` so `meshharbor-desktop`
    /// and `meshharbor-cli` can always reach `/api/local/*` even when LAN Web UI `:19090` is OFF.
    pub async fn spawn_loopback_http_server(
        self: &Arc<Self>,
        data_dir: &Path,
    ) -> Result<SocketAddr> {
        let preferred_port: u16 = std::env::var("MESHHARBORD_LOCAL_HTTP_PORT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(19091);
        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, preferred_port)).await {
            Ok(l) => l,
            Err(_) => TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?,
        };
        let bound = listener.local_addr()?;

        let mut token_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut token_bytes);
        let token = hex::encode(token_bytes);

        let info_path = data_dir.join(LOCAL_HTTP_ENDPOINT_FILE);
        let meta = serde_json::json!({
            "bind": format!("127.0.0.1:{}", bound.port()),
            "port": bound.port(),
            "token": token,
            "pid": std::process::id(),
        });
        write_atomic_0600_serialized(&info_path, &serde_json::to_vec_pretty(&meta)?)?;

        let hub = Arc::clone(self);
        let expected_token = Arc::new(token);
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    break;
                };
                if !is_loopback_ip(peer.ip()) {
                    continue;
                }
                let hub_c = Arc::clone(&hub);
                let tok_c = Arc::clone(&expected_token);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hub_r = Arc::clone(&hub_c);
                        let tok_r = Arc::clone(&tok_c);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_authenticated_local_request(hub_r, &tok_r, req).await,
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await;
                });
            }
        });

        tracing::info!(addr = %bound, file = %info_path.display(), "local HTTP API listening on loopback");
        Ok(bound)
    }
}

#[derive(Debug, Deserialize)]
struct LocalWolSendRequest {
    mac: String,
    #[serde(default)]
    broadcast_ip: Option<String>,
    #[serde(default = "default_wol_port")]
    port: u16,
}

const fn default_wol_port() -> u16 {
    9
}

#[derive(Debug, Deserialize)]
struct LocalPowerRequest {
    action: String,
    #[serde(default)]
    confirm: bool,
}

#[cfg(feature = "vpn-client")]
#[derive(Debug, Default, Deserialize)]
struct ShellCrashPreviewRequest {
    #[serde(default)]
    others_yaml: Option<String>,
    #[serde(default)]
    rules_yaml: Option<String>,
    #[serde(default)]
    user_yaml: Option<String>,
}

fn map_vpn_service_err(err: DeviceVpnServiceError) -> (StatusCode, serde_json::Value) {
    let status = match &err {
        DeviceVpnServiceError::Validation(_) => StatusCode::BAD_REQUEST,
        DeviceVpnServiceError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        DeviceVpnServiceError::OverrideRead(_)
        | DeviceVpnServiceError::Persistence(_)
        | DeviceVpnServiceError::Apply(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, serde_json::json!({ "error": err.to_string() }))
}

fn map_quick_drop_err(err: QuickDropMgrError) -> (StatusCode, serde_json::Value) {
    let status = match &err {
        QuickDropMgrError::Validation(_) => StatusCode::BAD_REQUEST,
        QuickDropMgrError::NotFound(_) => StatusCode::NOT_FOUND,
        QuickDropMgrError::Conflict(_) => StatusCode::CONFLICT,
        QuickDropMgrError::CapacityExceeded(_) => StatusCode::TOO_MANY_REQUESTS,
        QuickDropMgrError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        QuickDropMgrError::Persistence(_) => StatusCode::INTERNAL_SERVER_ERROR,
        QuickDropMgrError::Relay(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, serde_json::json!({ "error": err.to_string() }))
}

fn map_clipboard_err(err: ClipboardMgrError) -> (StatusCode, serde_json::Value) {
    let status = match &err {
        ClipboardMgrError::Validation(_) => StatusCode::BAD_REQUEST,
        ClipboardMgrError::NotFound(_) => StatusCode::NOT_FOUND,
        ClipboardMgrError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        ClipboardMgrError::Persistence(_) => StatusCode::INTERNAL_SERVER_ERROR,
        ClipboardMgrError::OsClipboardUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, serde_json::json!({ "error": err.to_string() }))
}

fn map_forwards_err(err: LocalForwardsError) -> (StatusCode, serde_json::Value) {
    let status = match &err {
        LocalForwardsError::Validation(_) => StatusCode::BAD_REQUEST,
        LocalForwardsError::NotFound(_) => StatusCode::NOT_FOUND,
        LocalForwardsError::Conflict(_) => StatusCode::CONFLICT,
        LocalForwardsError::Runtime(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, serde_json::json!({ "error": err.to_string() }))
}

fn map_power_err(err: HostPowerError) -> (StatusCode, serde_json::Value) {
    let status = match &err {
        HostPowerError::ConfirmationRequired => StatusCode::BAD_REQUEST,
        HostPowerError::Unsupported(_) => StatusCode::SERVICE_UNAVAILABLE,
        HostPowerError::ExecutionFailed(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, serde_json::json!({ "error": err.to_string() }))
}

#[derive(Debug, Deserialize)]
struct CreateHandoffApiRequest {
    session_key: SessionKey,
    expected_writer_gen: u64,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    now_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ClaimHandoffApiRequest {
    recipient_pid: u32,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    now_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitHandoffApiRequest {
    recipient_binding_id: Uuid,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    device_label: Option<String>,
    #[serde(default)]
    now_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct LocalSessionOpenRequest {
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    remote_user: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    initial_cols: Option<u16>,
    #[serde(default)]
    initial_rows: Option<u16>,
    #[serde(default)]
    record_opt_out: bool,
    #[serde(default)]
    notify_min_secs: Option<u64>,
    #[serde(default)]
    notify_on_nonzero: Option<bool>,
    #[serde(default)]
    notify_disabled: Option<bool>,
    #[serde(default)]
    operation_id: Option<Uuid>,
    #[serde(default)]
    issued_at_unix_ms: Option<u64>,
    #[serde(default)]
    expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    grant_prepare_id: Option<Uuid>,
    #[serde(default)]
    grant_expires_at_ms: Option<u64>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    grant_sig_b64: Option<String>,
    #[serde(default)]
    grant_nonce: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PrepareRemoteGrantApiRequest {
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    now_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct BindRemoteGrantApiRequest {
    prepare_id: Uuid,
    target_agent_id: String,
    grant_id: String,
    expires_at_ms: u64,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    now_ms: Option<u64>,
}

fn map_remote_grant_err(code: &'static str, detail: String) -> (StatusCode, serde_json::Value) {
    let status = match code {
        "account_epoch_changed" => StatusCode::CONFLICT,
        "remote_grant_prepare_not_found" => StatusCode::NOT_FOUND,
        "remote_grant_invalid" | "remote_grant_expired" => StatusCode::BAD_REQUEST,
        "internal_error" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::FORBIDDEN,
    };
    (
        status,
        serde_json::json!({
            "ok": false,
            "code": code,
            "error": detail,
        }),
    )
}

#[derive(Debug, Deserialize)]
struct LocalSessionControlRequest {
    session_id: Uuid,
    agent_id: String,
    host_incarnation: Uuid,
    action: String,
    #[serde(default)]
    expected_writer_gen: Option<u64>,
    #[serde(default)]
    deadline_ms: Option<u32>,
    #[serde(default)]
    quiesce_wait_ms: Option<u32>,
    #[serde(default)]
    signal: Option<String>,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    writer_gen: Option<u64>,
    #[serde(default)]
    binding_gen: Option<u64>,
    #[serde(default)]
    binding_id: Option<Uuid>,
    #[serde(default)]
    recipient_binding_id: Option<Uuid>,
    #[serde(default)]
    resize_seq: Option<u64>,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    request_id: Option<Uuid>,
    #[serde(default)]
    issued_at_unix_ms: Option<u64>,
    #[serde(default)]
    expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    device_label: Option<String>,
    #[serde(default)]
    notify_min_secs: Option<u32>,
    #[serde(default)]
    notify_on_nonzero: Option<bool>,
    #[serde(default)]
    notify_disabled: Option<bool>,
    #[serde(default)]
    grant_prepare_id: Option<Uuid>,
    #[serde(default)]
    grant_expires_at_ms: Option<u64>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    grant_sig_b64: Option<String>,
    #[serde(default)]
    grant_nonce: Option<String>,
}

/// Authorize an inbound remote QUIC peer + server-delivered account-level `SshGrant`
/// explicitly (`Board A N4`, `Board C #1`).
///
/// Guarantees:
/// - Rejects disabled remote SSH, cross-tenant peers, unlisted/ACL-denied overlay peers.
/// - Requires a valid, unexpired server-delivered `RemoteSessionGrant` (`resume_allowed == true`,
///   `one_command == false`, matching `tenant_id`, non-empty `grant.principal_id`).
/// - Verifies the Ed25519 signature against `grant.public_key` over the canonical transcript
///   and deduplicates `(grant_id, grant_nonce)` against replays.
/// - Binds `LocalCallerAuth.principal_id` STRICTLY to the server-verified `grant.principal_id`
///   (NEVER derived from `peer_agent_id` and NEVER trusting an unverified payload principal!).
/// - Resolves `account_epoch` strictly from THIS target daemon's own local epoch.
fn verify_remote_session_caller(
    hub: &LocalServicesHub,
    remote_ctx: &crate::ssh_persist::session_transport::RemoteQuicCallerContext,
) -> std::result::Result<LocalCallerAuth, (StatusCode, serde_json::Value)> {
    match hub.session_stream.verify_and_authorize_remote_session_grant(
        remote_ctx.local_tenant_id,
        remote_ctx.peer_tenant_id,
        remote_ctx.peer_agent_id,
        &remote_ctx.action,
        &remote_ctx.grant_id,
        &remote_ctx.grant_sig_b64,
        &remote_ctx.grant_nonce,
        handoff_now_unix_ms(),
    ) {
        Ok(verified_principal) => Ok(LocalCallerAuth {
            principal_id: verified_principal,
            account_epoch: hub.session_stream.account_epoch(),
        }),
        Err((code, detail)) => Err((
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": detail,
                "code": code,
            }),
        )),
    }
}

fn verify_local_session_caller(
    hub: &LocalServicesHub,
    principal_id: Option<String>,
    account_epoch: Option<u64>,
) -> std::result::Result<LocalCallerAuth, (StatusCode, serde_json::Value)> {
    let active = hub.handoff.current_auth();
    if let Some(ep) = account_epoch
        && ep != active.account_epoch
    {
        return Err((
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": format!("account_epoch mismatch: caller {ep}, active {}", active.account_epoch),
                "code": "unauthorized",
            }),
        ));
    }
    if let Some(ref pid) = principal_id
        && pid != &active.principal_id
    {
        return Err((
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": format!("principal_id mismatch: caller {pid}"),
                "code": "unauthorized",
            }),
        ));
    }
    Ok(LocalCallerAuth {
        principal_id: principal_id.unwrap_or(active.principal_id),
        account_epoch: account_epoch.unwrap_or(active.account_epoch),
    })
}

#[derive(Debug, Deserialize)]
struct AbortHandoffApiRequest {
    #[serde(default = "default_abort_reason")]
    reason: String,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    now_ms: Option<u64>,
}

fn default_abort_reason() -> String {
    "client_aborted".to_string()
}

fn map_handoff_err(err: HandoffError) -> (StatusCode, serde_json::Value) {
    let (status, code) = match &err {
        HandoffError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        HandoffError::Unauthorized(_) => (StatusCode::FORBIDDEN, "unauthorized"),
        HandoffError::AlreadyClaimed => (StatusCode::CONFLICT, "already_claimed"),
        HandoffError::Expired => (StatusCode::GONE, "expired"),
        HandoffError::InvalidState(_) => (StatusCode::CONFLICT, "invalid_state"),
        HandoffError::CapacityExceeded => (StatusCode::TOO_MANY_REQUESTS, "capacity_exceeded"),
    };
    (
        status,
        serde_json::json!({ "error": err.to_string(), "code": code }),
    )
}

fn resolve_handoff_caller(
    hub: &LocalServicesHub,
    principal_id: Option<String>,
    account_epoch: Option<u64>,
) -> LocalCallerAuth {
    let active = hub.handoff.current_auth();
    LocalCallerAuth {
        principal_id: principal_id.unwrap_or(active.principal_id),
        account_epoch: account_epoch.unwrap_or(active.account_epoch),
    }
}

fn parse_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key && !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

fn map_safe_browser_err(err: SafeBrowserError) -> (StatusCode, serde_json::Value) {
    let status = match &err {
        SafeBrowserError::Validation(_) => StatusCode::BAD_REQUEST,
        SafeBrowserError::NotFound(_) => StatusCode::NOT_FOUND,
        SafeBrowserError::Forbidden(_) => StatusCode::FORBIDDEN,
        SafeBrowserError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        SafeBrowserError::Conflict(_) => StatusCode::CONFLICT,
        SafeBrowserError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, serde_json::json!({ "error": err.to_string() }))
}

/// Desktop-only authenticated loopback endpoints strictly excluded from `local_web_ui.rs`.
pub async fn dispatch_desktop_only_local_api(
    hub: &LocalServicesHub,
    method: &Method,
    path: &str,
    _query: Option<&str>,
    body: &[u8],
) -> Option<(StatusCode, serde_json::Value)> {
    if !path.starts_with("/api/local/safe-browser") {
        return None;
    }
    if method == Method::GET && path == "/api/local/safe-browser/exits" {
        return Some(match hub.safe_browser.list_exits().await {
            Ok(exits) => (
                StatusCode::OK,
                serde_json::json!({ "ok": true, "exits": exits }),
            ),
            Err(e) => map_safe_browser_err(e),
        });
    }
    if method == Method::POST && path == "/api/local/safe-browser/sessions" {
        let req: CreateSafeBrowserSessionRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return Some((
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid safe-browser session payload: {e}") }),
                ));
            }
        };
        return Some(match hub.safe_browser.create_session(req).await {
            Ok(info) => (
                StatusCode::OK,
                serde_json::to_value(info).unwrap_or_default(),
            ),
            Err(e) => map_safe_browser_err(e),
        });
    }
    if let Some(rest) = path.strip_prefix("/api/local/safe-browser/sessions/") {
        if let Some(id) = rest.strip_suffix("/attach") {
            if method == Method::POST {
                let req: AttachSafeBrowserPidRequest = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => {
                        return Some((
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({ "error": format!("invalid attach payload: {e}") }),
                        ));
                    }
                };
                return Some(match hub.safe_browser.attach_pid(id, req.pid).await {
                    Ok(info) => (
                        StatusCode::OK,
                        serde_json::to_value(info).unwrap_or_default(),
                    ),
                    Err(e) => map_safe_browser_err(e),
                });
            }
        } else if let Some(id) = rest.strip_suffix("/renew") {
            if method == Method::POST {
                return Some(match hub.safe_browser.renew_session(id).await {
                    Ok(info) => (
                        StatusCode::OK,
                        serde_json::to_value(info).unwrap_or_default(),
                    ),
                    Err(e) => map_safe_browser_err(e),
                });
            }
        } else if let Some(id) = rest.strip_suffix("/probe-exit") {
            if method == Method::POST {
                return Some(match hub.safe_browser.probe_exit(id).await {
                    Ok(res) => (
                        StatusCode::OK,
                        serde_json::to_value(res).unwrap_or_default(),
                    ),
                    Err(e) => map_safe_browser_err(e),
                });
            }
        } else if !rest.contains('/') {
            if method == Method::GET {
                return Some(match hub.safe_browser.get_session(rest).await {
                    Ok(info) => (
                        StatusCode::OK,
                        serde_json::to_value(info).unwrap_or_default(),
                    ),
                    Err(e) => map_safe_browser_err(e),
                });
            }
            if method == Method::DELETE {
                return Some(match hub.safe_browser.delete_session(rest).await {
                    Ok(removed) => (
                        StatusCode::OK,
                        serde_json::json!({ "ok": true, "removed": removed }),
                    ),
                    Err(e) => map_safe_browser_err(e),
                });
            }
        }
    }
    Some((
        StatusCode::NOT_FOUND,
        serde_json::json!({ "error": format!("unknown safe-browser endpoint: {method} {path}") }),
    ))
}

/// Core `/api/local/*` dispatcher shared by both the dedicated loopback HTTP endpoint and
/// loopback-only requests arriving on the embedded panel server.
pub async fn dispatch_local_api(
    hub: &LocalServicesHub,
    method: &Method,
    path: &str,
    _query: Option<&str>,
    body: &[u8],
) -> (StatusCode, serde_json::Value) {
    // 1.3 VPN App-Level Process Split Tunneling Rules
    if method == Method::GET && path == "/api/local/vpn/app-rules" {
        let rules = crate::vpn::app_rules::load_app_rules(hub.vpn_service.vpn_data_dir());
        return (
            StatusCode::OK,
            serde_json::to_value(rules).unwrap_or_default(),
        );
    }
    if method == Method::PUT && path == "/api/local/vpn/app-rules" {
        let payload: VpnAppRulesPayload = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid app-rules payload: {e}") }),
                );
            }
        };
        return match hub.vpn_service.apply_app_rules(payload).await {
            Ok(saved) => (
                StatusCode::OK,
                serde_json::to_value(saved).unwrap_or_default(),
            ),
            Err(e) => map_vpn_service_err(e),
        };
    }
    if method == Method::GET && path == "/api/local/vpn/game-boost" {
        let vpn_dir = hub.vpn_service.vpn_data_dir();
        let put_lock = crate::vpn::game_boost::game_boost_put_lock(vpn_dir);
        let _put_guard = put_lock.lock().await;
        let cfg = hub.vpn_service.get_game_boost().await;
        let op_lock = crate::vpn::game_boost::game_boost_op_lock(vpn_dir);
        let _op_guard = op_lock.lock().await;
        let config_gen = crate::vpn::game_boost::current_game_boost_config_gen(vpn_dir);
        let (telemetry, entries, exits) = match crate::vpn::game_boost::reconcile_game_accel_runtime_at_gen(
            vpn_dir,
            &cfg,
            Some(config_gen),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(%e, "game-boost runtime reconcile during GET failed");
                let (en, ex, _) = crate::vpn::game_boost::collect_topology_context().await;
                let tel = crate::vpn::game_udp::GameAccelRuntime::for_data_dir(vpn_dir)
                    .telemetry_snapshot();
                (tel, en, ex)
            }
        };
        return (
            StatusCode::OK,
            crate::vpn::game_boost::to_wire_json(&cfg, &telemetry, &entries, &exits),
        );
    }
    if method == Method::PUT && path == "/api/local/vpn/game-boost" {
        let raw_val: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid game-boost payload: {e}") }),
                );
            }
        };
        let next_cfg = match crate::vpn::game_boost::parse_game_boost_wire_json(&raw_val) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid game-boost config: {e}") }),
                );
            }
        };
        let vpn_dir = hub.vpn_service.vpn_data_dir();
        let put_lock = crate::vpn::game_boost::game_boost_put_lock(vpn_dir);
        let _put_guard = put_lock.lock().await;

        let prev_cfg = hub.vpn_service.get_game_boost().await;
        let saved = match hub.vpn_service.apply_game_boost(next_cfg).await {
            Ok(saved) => saved,
            Err(e) => return map_vpn_service_err(e),
        };
        let config_gen = crate::vpn::game_boost::bump_game_boost_config_gen(vpn_dir);
        let op_lock = crate::vpn::game_boost::game_boost_op_lock(vpn_dir);
        let op_guard = op_lock.lock().await;
        let reconcile_res = crate::vpn::game_boost::reconcile_game_accel_runtime_at_gen(
            vpn_dir,
            &saved,
            Some(config_gen),
        )
        .await;
        let (telemetry, entries, exits) = match reconcile_res {
            Ok(v) => {
                drop(op_guard);
                v
            }
            Err(e) => {
                drop(op_guard);
                // Roll back persisted config + runtime cleanly on reconcile failure and
                // explicitly log + surface any rollback errors (`P1-08`).
                let err_msg = rollback_game_boost_put_failure(hub, vpn_dir, &prev_cfg, &e).await;
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": err_msg }),
                );
            }
        };
        return (
            StatusCode::OK,
            crate::vpn::game_boost::to_wire_json(&saved, &telemetry, &entries, &exits),
        );
    }
    if method == Method::POST && path == "/api/local/vpn/game-boost/probe" {
        let req: crate::vpn::game_udp::GameProbeRequest = if body.is_empty() {
            crate::vpn::game_udp::GameProbeRequest::default()
        } else {
            match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": format!("invalid game-boost probe request: {e}") }),
                    );
                }
            }
        };
        let vpn_dir = hub.vpn_service.vpn_data_dir();
        // Acquire locks, load LATEST authoritative config, reconcile under op_lock, and release
        // locks BEFORE executing the network UDP/STUN probe so a delayed probe can NEVER
        // re-reconcile stale config over a newer disable PUT (`P1-04`).
        let (cfg, entries, exits, selected_udp, runtime) = {
            let put_lock = crate::vpn::game_boost::game_boost_put_lock(vpn_dir);
            let _put_guard = put_lock.lock().await;
            let cfg = hub.vpn_service.get_game_boost().await;
            let op_lock = crate::vpn::game_boost::game_boost_op_lock(vpn_dir);
            let _op_guard = op_lock.lock().await;
            let config_gen = crate::vpn::game_boost::current_game_boost_config_gen(vpn_dir);
            let (entries, exits, vpn_running) =
                crate::vpn::game_boost::collect_topology_context().await;
            let runtime = crate::vpn::game_udp::GameAccelRuntime::for_data_dir(vpn_dir);
            if !runtime.is_shutdown() {
                if let Err(e) = runtime
                    .reconcile_at_config_gen(
                        Some(config_gen),
                        crate::vpn::game_boost::to_runtime_config(&cfg),
                        vpn_running,
                        &entries,
                        &exits,
                    )
                    .await
                {
                    tracing::warn!(%e, "game-boost runtime reconcile during probe prep failed");
                }
            }
            let snap = runtime.telemetry_snapshot();
            let selected_udp = crate::vpn::game_boost::resolve_selected_probe_udp_endpoint(
                &cfg, &snap, &entries, &exits,
            );
            (cfg, entries, exits, selected_udp, runtime)
        };
        let outcome = runtime.run_real_probe(req, selected_udp).await;
        let merged_config =
            crate::vpn::game_boost::to_wire_json(&cfg, &outcome.telemetry, &entries, &exits);
        return (
            StatusCode::OK,
            serde_json::json!({
                "ok": outcome.ok,
                "udp_echo_measured": outcome.udp_echo_measured,
                "stun_measured": outcome.stun_measured,
                "udp_target_used": outcome.udp_target_used,
                "stun_server_used": outcome.stun_server_used,
                "notes": outcome.notes,
                "telemetry": outcome.telemetry,
                "config": merged_config,
            }),
        );
    }

    // 1.7 Typed Revisioned DeviceVPNService command
    if method == Method::POST && path == "/api/local/vpn/command" {
        let env: DeviceVpnCommandEnvelope = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid vpn command envelope: {e}") }),
                );
            }
        };
        let resp = hub.vpn_service.execute(env).await;
        let status = if resp.conflict {
            StatusCode::CONFLICT
        } else if resp.ok {
            StatusCode::OK
        } else if let Some(err_str) = resp.error.as_deref() {
            let lower = err_str.to_ascii_lowercase();
            if lower.contains("unavailable") || lower.contains("not compiled") {
                StatusCode::SERVICE_UNAVAILABLE
            } else if lower.contains("persist")
                || lower.contains("override read")
                || lower.contains("apply failed")
            {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::BAD_REQUEST
            }
        } else {
            StatusCode::BAD_REQUEST
        };
        return (status, serde_json::to_value(resp).unwrap_or_default());
    }

    // Wave-2 §1: Router LAN Per-MAC/IP Policy & ShellCrash Strictly Read-Only Preview
    if method == Method::GET && path == "/api/local/router/lan-policy" {
        return handle_router_lan_policy_get(hub).await;
    }
    if method == Method::PUT && path == "/api/local/router/lan-policy" {
        return handle_router_lan_policy_put(hub, body).await;
    }
    if method == Method::POST && path == "/api/local/router/shellcrash-preview" {
        return handle_shellcrash_preview(body).await;
    }

    // Wave-2 §1: Wake-on-LAN Magic Packet (ports 9/7 only) + SOTA #3 Zero-Config Physical LAN NIC Discovery
    if method == Method::POST && path == "/api/local/wol/send" {
        return handle_wol_send(body).await;
    }
    if method == Method::GET && path == "/api/local/wol/interfaces" {
        let interfaces =
            tokio::task::spawn_blocking(crate::net_inventory::collect_physical_lan_interfaces)
                .await
                .unwrap_or_default();
        return (
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "interfaces": interfaces,
            }),
        );
    }

    // Wave-2 §1: Safe Host Power Control (requires `confirm: true`)
    if method == Method::POST && path == "/api/local/power" {
        return handle_power_action(body).await;
    }

    // 1.4 Cross-Platform Quick Drop
    if method == Method::GET && path == "/api/local/quick-drop/config" {
        return (
            StatusCode::OK,
            serde_json::to_value(hub.quick_drop.get_config()).unwrap_or_default(),
        );
    }
    if method == Method::GET {
        if let Some(tid) = path.strip_prefix("/api/local/quick-drop/status/") {
            if !tid.is_empty() && !tid.contains('/') {
                return match hub.quick_drop.transfer_status(tid) {
                    Some(view) => (
                        StatusCode::OK,
                        serde_json::to_value(view).unwrap_or_default(),
                    ),
                    None => (
                        StatusCode::NOT_FOUND,
                        serde_json::json!({
                            "error": format!("quick drop transfer `{tid}` not found")
                        }),
                    ),
                };
            }
        }
    }
    if method == Method::PUT && path == "/api/local/quick-drop/config" {
        let cfg: QuickDropConfig = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid quick-drop config: {e}") }),
                );
            }
        };
        return match hub.quick_drop.update_config(cfg) {
            Ok(saved) => (
                StatusCode::OK,
                serde_json::to_value(saved).unwrap_or_default(),
            ),
            Err(e) => map_quick_drop_err(e),
        };
    }
    if method == Method::POST && path == "/api/local/quick-drop/send" {
        let req: QuickDropSendRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid quick-drop send request: {e}") }),
                );
            }
        };
        return match hub.quick_drop.send(req).await {
            Ok(resp) => (
                StatusCode::OK,
                serde_json::to_value(resp).unwrap_or_default(),
            ),
            Err(e) => map_quick_drop_err(e),
        };
    }
    if method == Method::POST && path == "/api/local/quick-drop/respond" {
        let req: QuickDropRespondRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid quick-drop respond request: {e}") }),
                );
            }
        };
        return match hub.quick_drop.respond(req) {
            Ok(resp) => (
                StatusCode::OK,
                serde_json::to_value(resp).unwrap_or_default(),
            ),
            Err(e) => map_quick_drop_err(e),
        };
    }
    if method == Method::POST && path == "/api/local/quick-drop/cancel" {
        let req: QuickDropCancelRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid quick-drop cancel request: {e}") }),
                );
            }
        };
        return match hub.quick_drop.cancel(req) {
            Ok(resp) => (StatusCode::OK, resp),
            Err(e) => map_quick_drop_err(e),
        };
    }

    // 1.5 Universal Encrypted Clipboard Sync
    if method == Method::GET && path == "/api/local/clipboard/config" {
        return (
            StatusCode::OK,
            serde_json::to_value(hub.clipboard.get_config()).unwrap_or_default(),
        );
    }
    if method == Method::PUT && path == "/api/local/clipboard/config" {
        let cfg: ClipboardSyncConfig = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid clipboard config: {e}") }),
                );
            }
        };
        return match hub.clipboard.update_config(cfg) {
            Ok(saved) => (
                StatusCode::OK,
                serde_json::to_value(saved).unwrap_or_default(),
            ),
            Err(e) => map_clipboard_err(e),
        };
    }
    if method == Method::GET && path == "/api/local/clipboard/history" {
        return (
            StatusCode::OK,
            serde_json::to_value(hub.clipboard.history()).unwrap_or_default(),
        );
    }
    if method == Method::GET {
        if let Some(id) = path.strip_prefix("/api/local/clipboard/item/") {
            if !id.is_empty() && !id.contains('/') {
                return match hub.clipboard.get_item_payload(id) {
                    Some((meta, raw)) => {
                        use base64::Engine as _;
                        let content_b64 = if raw.is_empty() {
                            meta.content_b64.clone().unwrap_or_default()
                        } else {
                            base64::engine::general_purpose::STANDARD.encode(&raw)
                        };
                        (
                            StatusCode::OK,
                            serde_json::json!({
                                "id": meta.id,
                                "source_device_id": meta.source_device_id,
                                "source_device_name": meta.source_device_name,
                                "kind": meta.kind,
                                "preview": meta.preview,
                                "size_bytes": meta.size_bytes,
                                "sha256": meta.sha256,
                                "created_at_ms": meta.created_at_ms,
                                "content_b64": content_b64,
                                "image_mime": meta.image_mime,
                                "files": meta.files,
                                "transfer_source": meta.transfer_source,
                                "fetch_state": meta.fetch_state,
                                "transport": meta.transport,
                                "local_paths": meta.local_paths,
                            }),
                        )
                    }
                    None => (
                        StatusCode::NOT_FOUND,
                        serde_json::json!({ "error": format!("clipboard history item `{id}` not found") }),
                    ),
                };
            }
        }
    }
    if method == Method::POST && path == "/api/local/clipboard/push" {
        if let Ok(raw_val) = serde_json::from_slice::<serde_json::Value>(body) {
            let exp_epoch = raw_val
                .get("expected_account_epoch")
                .and_then(|v| v.as_u64());
            let exp_principal = raw_val
                .get("expected_principal_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if exp_epoch.is_some() || exp_principal.is_some() {
                if let Err(resp) = verify_local_session_caller(hub, exp_principal, exp_epoch) {
                    return resp;
                }
            }
        }
        let req: ClipboardPushRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid clipboard push request: {e}") }),
                );
            }
        };
        return match hub.clipboard.push(req, None, &[]).await {
            Ok(item) => (
                StatusCode::OK,
                serde_json::to_value(item).unwrap_or_default(),
            ),
            Err(e) => map_clipboard_err(e),
        };
    }
    if method == Method::POST && path == "/api/local/clipboard/apply" {
        let req: ClipboardApplyRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid clipboard apply request: {e}") }),
                );
            }
        };
        return match hub.clipboard.apply(req).await {
            Ok(outcome) => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "item": outcome.item,
                    "local_paths": outcome.local_paths,
                    "saved_paths": outcome.saved_paths,
                    "deferred_to_desktop_bridge": outcome.deferred_to_desktop_bridge,
                }),
            ),
            Err(e) => map_clipboard_err(e),
        };
    }

    // 1.6 Private Mesh Port Forward
    if method == Method::GET && path == "/api/local/forwards" {
        return (
            StatusCode::OK,
            serde_json::to_value(hub.forwards.list()).unwrap_or_default(),
        );
    }
    if method == Method::POST && path == "/api/local/forwards" {
        let spec: PortForwardSpec = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid port forward spec: {e}") }),
                );
            }
        };
        return match hub.forwards.create(spec).await {
            Ok(view) => (
                StatusCode::OK,
                serde_json::to_value(view).unwrap_or_default(),
            ),
            Err(e) => map_forwards_err(e),
        };
    }
    if method == Method::DELETE {
        if let Some(id) = path.strip_prefix("/api/local/forwards/") {
            if !id.is_empty() && !id.contains('/') {
                return match hub.forwards.delete(id).await {
                    Ok(_) => (
                        StatusCode::OK,
                        serde_json::json!({ "ok": true, "id": id }),
                    ),
                    Err(e) => map_forwards_err(e),
                };
            }
        }
    }

    // Authoritative daemon account_epoch query & desktop-coordinated transition (Board C P1 #6)
    if method == Method::GET && path == "/api/local/session/account-epoch" {
        let auth = hub.handoff.current_auth();
        let epoch = auth.account_epoch.max(hub.session_stream.account_epoch());
        return (
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "account_epoch": epoch,
                "principal_id": auth.principal_id,
            }),
        );
    }
    if method == Method::POST && path == "/api/local/session/account-epoch/transition" {
        let raw_val = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
        let principal = raw_val
            .get("principal_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let reason = raw_val
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("desktop_account_transition");
        let next_epoch = hub.on_account_transition(principal, reason);
        return (
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "account_epoch": next_epoch,
                "principal_id": principal,
            }),
        );
    }

    // Local recording events retrieval for Desktop Replay Studio (Board C P1 #15)
    if method == Method::GET
        && let Some(rest) = path.strip_prefix("/api/local/session/recording/")
        && let Some(sid_raw) = rest.strip_suffix("/events")
    {
        let Ok(sid) = Uuid::parse_str(sid_raw.trim()) else {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "invalid session_id UUID" }),
            );
        };
        #[cfg(feature = "ssh-server")]
        let rec_dir = crate::ssh_persist::recordings_dir_for(&crate::ssh_persist::state_dir())
            .join(sid.to_string());
        #[cfg(not(feature = "ssh-server"))]
        let rec_dir = crate::rc_continuity::platform_runtime_state_dir()
            .join("recordings")
            .join(sid.to_string());
        return match tokio::task::spawn_blocking(move || {
            crate::mhrec::export::export_replay_events(&rec_dir, 10_000, 2 * 1024 * 1024)
        })
        .await
        {
            Ok(Ok(report)) => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "session_id": sid,
                    "cols": report.cols,
                    "rows": report.rows,
                    "duration_ms": report.duration_ms,
                    "events": report.events,
                    "replaced_non_utf8_bytes": report.replaced_non_utf8_bytes,
                    "compaction_gaps": report.compaction_gaps,
                    "truncated": report.truncated,
                    "source": "local_mhrec",
                }),
            ),
            Ok(Err(e)) => (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": format!("local recording events unavailable: {e}") }),
            ),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": format!("recording read task failed: {e}") }),
            ),
        };
    }

    // Signed-in-account remote session grant `prepare` + `bind` endpoints (`Board A N4`)
    if method == Method::POST && path == "/api/local/session/remote-grant/prepare" {
        let req: PrepareRemoteGrantApiRequest = if body.is_empty() {
            PrepareRemoteGrantApiRequest::default()
        } else {
            match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": format!("invalid remote-grant prepare payload: {e}") }),
                    );
                }
            }
        };
        let caller = match verify_local_session_caller(hub, req.principal_id, req.account_epoch) {
            Ok(c) => c,
            Err(resp) => return resp,
        };
        let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);
        return match hub.session_stream.prepare_outbound_session_grant(
            caller.account_epoch,
            &caller.principal_id,
            now,
        ) {
            Ok((prepare_id, public_key)) => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "prepare_id": prepare_id,
                    "public_key": public_key,
                    "account_epoch": caller.account_epoch,
                    "principal_id": caller.principal_id,
                }),
            ),
            Err((code, detail)) => map_remote_grant_err(code, detail),
        };
    }
    if method == Method::POST && path == "/api/local/session/remote-grant/bind" {
        let req: BindRemoteGrantApiRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid remote-grant bind payload: {e}") }),
                );
            }
        };
        let caller = match verify_local_session_caller(hub, req.principal_id, req.account_epoch) {
            Ok(c) => c,
            Err(resp) => return resp,
        };
        let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);
        return match hub.session_stream.bind_prepared_outbound_session_grant(
            caller.account_epoch,
            &caller.principal_id,
            req.prepare_id,
            &req.target_agent_id,
            &req.grant_id,
            req.expires_at_ms,
            now,
        ) {
            Ok(()) => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "target_agent_id": req.target_agent_id.trim(),
                    "grant_id": req.grant_id.trim(),
                    "account_epoch": caller.account_epoch,
                    "principal_id": caller.principal_id,
                }),
            ),
            Err((code, detail)) => map_remote_grant_err(code, detail),
        };
    }

    // Local session open & control endpoints (`/api/local/session/open`, `/api/local/session/control`)
    if method == Method::POST && path == "/api/local/session/open" {
        return handle_local_session_open(hub, body).await;
    }
    if method == Method::POST && path == "/api/local/session/control" {
        return handle_local_session_control(hub, body).await;
    }

    // Zero-credential-on-argv Native Terminal Handoff endpoints (`/api/local/session/handoff*`)
    if method == Method::POST && path == "/api/local/session/handoff" {
        let req: CreateHandoffApiRequest = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid create handoff payload: {e}") }),
                );
            }
        };
        let caller = resolve_handoff_caller(hub, req.principal_id, req.account_epoch);
        let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);
        return match hub
            .handoff
            .create_handoff(&caller, req.session_key, req.expected_writer_gen, now)
        {
            Ok(tx) => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "handoff_id": tx.handoff_id,
                    "transaction": tx,
                }),
            ),
            Err(e) => map_handoff_err(e),
        };
    }
    if let Some(rest) = path.strip_prefix("/api/local/session/handoff/") {
        if let Some(id_raw) = rest.strip_suffix("/claim") {
            if method == Method::POST {
                let Ok(handoff_id) = Uuid::parse_str(id_raw) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": "invalid handoff_id UUID" }),
                    );
                };
                let req: ClaimHandoffApiRequest = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({ "error": format!("invalid claim handoff payload: {e}") }),
                        );
                    }
                };
                let caller = resolve_handoff_caller(hub, req.principal_id, req.account_epoch);
                let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);
                return match hub
                    .handoff
                    .claim_recipient(handoff_id, &caller, req.recipient_pid, now)
                {
                    Ok(tx) => {
                        if let meshharbor_node_core::session::HandoffState::Prepared {
                            recipient_binding_id,
                            ..
                        } = &tx.state
                        {
                            let _ = hub.session_stream.register_prepared_handoff_binding(
                                caller.account_epoch,
                                tx.session_key.session_id,
                                tx.session_key.host_incarnation,
                                tx.handoff_id,
                                *recipient_binding_id,
                            );
                        }
                        (
                            StatusCode::OK,
                            serde_json::json!({
                                "ok": true,
                                "transaction": tx,
                            }),
                        )
                    }
                    Err(e) => map_handoff_err(e),
                };
            }
        } else if let Some(id_raw) = rest.strip_suffix("/commit") {
            if method == Method::POST {
                let Ok(handoff_id) = Uuid::parse_str(id_raw) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": "invalid handoff_id UUID" }),
                    );
                };
                let req: CommitHandoffApiRequest = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({ "error": format!("invalid commit handoff payload: {e}") }),
                        );
                    }
                };
                let caller = resolve_handoff_caller(hub, req.principal_id, req.account_epoch);
                let captured_epoch = caller.account_epoch;
                let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);
                let device_label = req.device_label.clone();
                let caller_principal = caller.principal_id.clone();
                let stream_hub = Arc::clone(&hub.session_stream);
                let handoff_mgr = Arc::clone(&hub.handoff);
                return match hub
                    .handoff
                    .commit_handoff_async(
                        handoff_id,
                        &caller,
                        req.recipient_binding_id,
                        now,
                        move |hid, skey, expected_gen, rbid| async move {
                            #[cfg(feature = "ssh-server")]
                            {
                                use crate::ssh_persist::SessionHandoffCommitResult;
                                use crate::ssh_persist::handoff::HostCommitHandoffOutcome;
                                match crate::ssh_persist::commit_session_handoff(
                                    hid,
                                    skey,
                                    expected_gen,
                                    rbid,
                                    caller_principal.clone(),
                                    device_label,
                                )
                                .await?
                                {
                                    SessionHandoffCommitResult::Committed {
                                        lease,
                                        confirmed_input_offset,
                                    } => {
                                        if !stream_hub.record_local_writer_lease_if_epoch(
                                            captured_epoch,
                                            skey.session_id,
                                            skey.host_incarnation,
                                            lease.clone(),
                                        ) {
                                            rollback_writer_lease_on_host(
                                                skey,
                                                &lease,
                                                &caller_principal,
                                            )
                                            .await;
                                            return Err(
                                                "account_epoch_changed: account epoch changed while handoff commit IPC was in flight"
                                                    .to_string(),
                                            );
                                        }
                                        let new_gen = lease.writer_gen;
                                        handoff_mgr.record_committed_lease(
                                            hid,
                                            lease,
                                            confirmed_input_offset,
                                        );
                                        Ok(HostCommitHandoffOutcome::Committed {
                                            new_writer_gen: new_gen,
                                        })
                                    }
                                    SessionHandoffCommitResult::QuiescencePending {
                                        writer_gen,
                                        binding_gen,
                                        blocked_since_ms,
                                    } => {
                                        if stream_hub.account_epoch() != captured_epoch {
                                            // Enqueue durable host cancellation obligation so
                                            // transient IPC errors NEVER drop revocation (`Board A F7`)!
                                            let now_c = handoff_now_unix_ms();
                                            handoff_mgr.mark_handoff_disposed(hid, now_c);
                                            let obl_gen = handoff_mgr.enqueue_pending_cancellation(
                                                hid,
                                                skey,
                                                "account_epoch_changed",
                                                now_c,
                                            );
                                            if let Some(primary) = primary_hub() {
                                                primary.ensure_handoff_cancellation_retry_worker();
                                            }
                                            if let Ok(true) =
                                                crate::ssh_persist::cancel_session_handoff_or_confirm_exited(
                                                    skey,
                                                    hid,
                                                    "account_epoch_changed".to_string(),
                                                )
                                                .await
                                            {
                                                handoff_mgr
                                                    .mark_cancellation_confirmed_if_gen(hid, obl_gen);
                                            }
                                            return Err(
                                                "account_epoch_changed: account epoch changed while handoff entered quiescence"
                                                    .to_string(),
                                            );
                                        }
                                        Ok(HostCommitHandoffOutcome::PendingQuiescence {
                                            writer_gen,
                                            binding_gen,
                                            blocked_since_ms,
                                        })
                                    }
                                    SessionHandoffCommitResult::Rejected { reason } => {
                                        Ok(HostCommitHandoffOutcome::Rejected { reason })
                                    }
                                }
                            }
                            #[cfg(not(feature = "ssh-server"))]
                            {
                                let _ = (
                                    hid,
                                    skey,
                                    expected_gen,
                                    rbid,
                                    caller_principal,
                                    device_label,
                                    stream_hub,
                                    handoff_mgr,
                                    captured_epoch,
                                );
                                Err("ssh-server feature is disabled on this daemon".to_string())
                            }
                        },
                    )
                    .await
                {
                    Ok((tx, quiescence_pending)) => {
                        let lease_json = hub.handoff.committed_lease(handoff_id).map(
                            |(lease, confirmed_input_offset)| {
                                serde_json::json!({
                                    "writer_gen": lease.writer_gen,
                                    "binding_gen": lease.binding_gen,
                                    "binding_id": lease.binding_id,
                                    "confirmed_input_offset": confirmed_input_offset,
                                })
                            },
                        );
                        let mut resp_json = serde_json::json!({
                            "ok": true,
                            "quiescence_pending": quiescence_pending,
                            "transaction": tx,
                        });
                        if let Some(lj) = lease_json {
                            resp_json["lease"] = lj;
                        }
                        (StatusCode::OK, resp_json)
                    }
                    Err(HandoffError::InvalidState(ref msg))
                        if msg.contains("account_epoch_changed") =>
                    {
                        (
                            StatusCode::CONFLICT,
                            serde_json::json!({
                                "ok": false,
                                "code": "account_epoch_changed",
                                "error": msg,
                            }),
                        )
                    }
                    Err(e) => map_handoff_err(e),
                };
            }
        } else if let Some(id_raw) = rest.strip_suffix("/abort") {
            if method == Method::POST {
                let Ok(handoff_id) = Uuid::parse_str(id_raw) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": "invalid handoff_id UUID" }),
                    );
                };
                let req: AbortHandoffApiRequest = if body.is_empty() {
                    AbortHandoffApiRequest {
                        reason: default_abort_reason(),
                        principal_id: None,
                        account_epoch: None,
                        now_ms: None,
                    }
                } else {
                    match serde_json::from_slice(body) {
                        Ok(v) => v,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                serde_json::json!({ "error": format!("invalid abort handoff payload: {e}") }),
                            );
                        }
                    }
                };
                let caller = resolve_handoff_caller(hub, req.principal_id, req.account_epoch);
                let captured_epoch = caller.account_epoch;
                let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);

                // Validate caller & inspect state BEFORE mutating local state to `Aborted`
                // so `/abort` NEVER claims `host_cancelled: true` without host confirmation
                // (`Board A F2`, `Board C #1`)!
                let inspected = match hub.handoff.inspect_for_abort(handoff_id, &caller, now) {
                    Ok(tx) => tx,
                    Err(e) => return map_handoff_err(e),
                };

                if matches!(
                    inspected.state,
                    meshharbor_node_core::session::HandoffState::Committed { .. }
                ) {
                    let mut resp_json = serde_json::json!({
                        "ok": true,
                        "host_cancelled": false,
                        "cancellation_pending": false,
                        "pending_reconciliation": false,
                        "transaction": inspected,
                    });
                    if let Some((lease, confirmed_input_offset)) =
                        hub.handoff.committed_lease(handoff_id)
                    {
                        resp_json["lease"] = serde_json::json!({
                            "writer_gen": lease.writer_gen,
                            "binding_gen": lease.binding_gen,
                            "binding_id": lease.binding_id,
                            "confirmed_input_offset": confirmed_input_offset,
                        });
                    }
                    return (StatusCode::OK, resp_json);
                }

                if matches!(
                    inspected.state,
                    meshharbor_node_core::session::HandoffState::Aborted { .. }
                        | meshharbor_node_core::session::HandoffState::Expired
                ) && !hub.handoff.is_cancellation_pending(handoff_id)
                {
                    return (
                        StatusCode::OK,
                        serde_json::json!({
                            "ok": true,
                            "host_cancelled": true,
                            "cancellation_pending": false,
                            "pending_reconciliation": false,
                            "transaction": inspected,
                        }),
                    );
                }

                #[cfg(feature = "ssh-server")]
                {
                    use crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome;
                    let skey = inspected.session_key;
                    let prior_cancel = hub.handoff.pending_cancellation_for(handoff_id);
                    match crate::ssh_persist::cancel_session_handoff_authoritative(
                        skey,
                        handoff_id,
                        req.reason.clone(),
                        false,
                    )
                    .await
                    {
                        Ok(HostHandoffCancelOutcome::Cancelled)
                        | Ok(HostHandoffCancelOutcome::SessionExited { .. }) => {
                            let _ = hub.handoff.confirm_aborted_from_host_cancellation(
                                handoff_id,
                                req.reason.clone(),
                                now,
                            );
                            hub.session_stream
                                .remove_prepared_handoff_binding(handoff_id);
                            return match hub
                                .handoff
                                .abort_handoff(handoff_id, &caller, req.reason, now)
                            {
                                Ok(tx) => (
                                    StatusCode::OK,
                                    serde_json::json!({
                                        "ok": true,
                                        "host_cancelled": true,
                                        "cancellation_pending": false,
                                        "pending_reconciliation": false,
                                        "transaction": tx,
                                    }),
                                ),
                                Err(e) => map_handoff_err(e),
                            };
                        }
                        Ok(HostHandoffCancelOutcome::AlreadyCommitted {
                            lease,
                            confirmed_input_offset,
                        }) => {
                            hub.session_stream
                                .remove_prepared_handoff_binding(handoff_id);
                            let live_cancel = hub.handoff.pending_cancellation_for(handoff_id);
                            let same_epoch = hub.session_stream.account_epoch() == captured_epoch
                                && hub.handoff.current_auth().account_epoch == captured_epoch;
                            let obligation_unchanged = !hub
                                .handoff
                                .is_handoff_disposed_by_account_transition(handoff_id, now)
                                && live_cancel.as_ref().is_none_or(|live| {
                                    !live.revoke_if_committed
                                        && prior_cancel
                                            .as_ref()
                                            .is_some_and(|p| p.obligation_gen == live.obligation_gen)
                                });
                            if !same_epoch
                                || !obligation_unchanged
                                || !hub.session_stream.record_local_writer_lease_if_epoch(
                                    captured_epoch,
                                    skey.session_id,
                                    skey.host_incarnation,
                                    lease.clone(),
                                )
                            {
                                hub.handoff.enqueue_pending_cancellation(
                                    handoff_id,
                                    skey,
                                    "account_epoch_changed",
                                    now,
                                );
                                hub.ensure_handoff_cancellation_retry_worker();
                                let revoke_pid = if lease.principal_id.trim().is_empty() {
                                    caller.principal_id.as_str()
                                } else {
                                    lease.principal_id.as_str()
                                };
                                let _ = rollback_writer_lease_on_host(skey, &lease, revoke_pid).await;
                                return (
                                    StatusCode::CONFLICT,
                                    serde_json::json!({
                                        "ok": false,
                                        "code": "account_epoch_changed",
                                        "error": "account epoch changed while handoff abort discovered host commit",
                                    }),
                                );
                            }
                            if let Some(prev) = prior_cancel {
                                hub.handoff
                                    .mark_cancellation_confirmed_if_gen(handoff_id, prev.obligation_gen);
                            }
                            let wg = lease.writer_gen;
                            let lease_json = serde_json::json!({
                                "writer_gen": lease.writer_gen,
                                "binding_gen": lease.binding_gen,
                                "binding_id": lease.binding_id,
                                "confirmed_input_offset": confirmed_input_offset,
                            });
                            hub.handoff.record_committed_lease(
                                handoff_id,
                                lease,
                                confirmed_input_offset,
                            );
                            let committed_tx = hub
                                .handoff
                                .apply_reconciled_host_outcome(handoff_id, now, Some(wg), None)
                                .unwrap_or(inspected);
                            return (
                                StatusCode::OK,
                                serde_json::json!({
                                    "ok": true,
                                    "host_cancelled": false,
                                    "cancellation_pending": false,
                                    "pending_reconciliation": false,
                                    "transaction": committed_tx,
                                    "lease": lease_json,
                                }),
                            );
                        }
                        Err(err_detail) => {
                            // Host IPC failed or timed out: enqueue durable cancellation retry,
                            // preserve pending reconciliation, do NOT mutate to `Aborted`, and
                            // return `202 Accepted` with `host_cancelled: false, cancellation_pending: true`!
                            hub.handoff.enqueue_pending_cancellation_with_mode(
                                handoff_id,
                                skey,
                                req.reason,
                                false,
                                now,
                            );
                            hub.ensure_handoff_cancellation_retry_worker();
                            let latest_tx = hub
                                .handoff
                                .query_status(handoff_id, &caller, now)
                                .unwrap_or(inspected);
                            return (
                                StatusCode::ACCEPTED,
                                serde_json::json!({
                                    "ok": true,
                                    "host_cancelled": false,
                                    "cancellation_pending": true,
                                    "pending_reconciliation": true,
                                    "error": err_detail,
                                    "transaction": latest_tx,
                                }),
                            );
                        }
                    }
                }
                #[cfg(not(feature = "ssh-server"))]
                {
                    let _ = captured_epoch;
                    return match hub.handoff.abort_handoff(handoff_id, &caller, req.reason, now) {
                        Ok(tx) => (
                            StatusCode::OK,
                            serde_json::json!({
                                "ok": true,
                                "host_cancelled": true,
                                "cancellation_pending": false,
                                "pending_reconciliation": false,
                                "transaction": tx,
                            }),
                        ),
                        Err(e) => map_handoff_err(e),
                    };
                }
            }
        } else if !rest.contains('/') && method == Method::GET {
            let Ok(handoff_id) = Uuid::parse_str(rest) else {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": "invalid handoff_id UUID" }),
                );
            };
            let q_principal = parse_query_param(_query, "principal_id");
            let q_epoch = parse_query_param(_query, "account_epoch")
                .and_then(|v| v.parse::<u64>().ok());
            let q_now = parse_query_param(_query, "now_ms")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_else(handoff_now_unix_ms);
            let caller = resolve_handoff_caller(hub, q_principal, q_epoch);
            #[cfg(feature = "ssh-server")]
            let captured_epoch = caller.account_epoch;
            #[cfg(feature = "ssh-server")]
            if let Some(pending_cancel) = hub.handoff.pending_cancellation_for(handoff_id)
                && hub.handoff.query_status(handoff_id, &caller, q_now).is_ok()
            {
                use crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome;
                if let Ok(outcome) = crate::ssh_persist::cancel_session_handoff_authoritative(
                    pending_cancel.session_key,
                    handoff_id,
                    pending_cancel.reason.clone(),
                    pending_cancel.revoke_if_committed,
                )
                .await
                {
                    match outcome {
                        HostHandoffCancelOutcome::Cancelled
                        | HostHandoffCancelOutcome::SessionExited { .. } => {
                            hub.handoff.confirm_aborted_from_host_cancellation(
                                handoff_id,
                                pending_cancel.reason,
                                q_now,
                            );
                            hub.session_stream
                                .remove_prepared_handoff_binding(handoff_id);
                        }
                        HostHandoffCancelOutcome::AlreadyCommitted {
                            lease,
                            confirmed_input_offset,
                        } => {
                            let confirmed = apply_cancellation_already_committed(
                                &hub.handoff,
                                &hub.session_stream,
                                &pending_cancel,
                                lease,
                                confirmed_input_offset,
                                q_now,
                                |skey, lease, pid| async move {
                                    rollback_writer_lease_on_host(skey, &lease, &pid).await
                                },
                            )
                            .await;
                            if confirmed {
                                hub.handoff.mark_cancellation_confirmed_if_gen(
                                    handoff_id,
                                    pending_cancel.obligation_gen,
                                );
                            }
                        }
                    }
                }
            } else if hub.handoff.needs_host_reconciliation(handoff_id)
                && let Ok(pending_tx) = hub.handoff.query_status(handoff_id, &caller, q_now)
            {
                let skey = pending_tx.session_key;
                if let Ok(outcome) =
                    crate::ssh_persist::query_session_handoff_outcome(skey, handoff_id).await
                {
                    match outcome {
                        crate::ssh_pty_host::arbiter::HostHandoffOutcome::Committed {
                            lease,
                            confirmed_input_offset,
                        } => {
                            if !hub.session_stream.record_local_writer_lease_if_epoch(
                                captured_epoch,
                                skey.session_id,
                                skey.host_incarnation,
                                lease.clone(),
                            ) {
                                rollback_writer_lease_on_host(skey, &lease, &caller.principal_id)
                                    .await;
                            } else {
                                let wg = lease.writer_gen;
                                hub.handoff.record_committed_lease(
                                    handoff_id,
                                    lease,
                                    confirmed_input_offset,
                                );
                                hub.handoff.apply_reconciled_host_outcome(
                                    handoff_id,
                                    q_now,
                                    Some(wg),
                                    None,
                                );
                            }
                        }
                        crate::ssh_pty_host::arbiter::HostHandoffOutcome::PendingQuiescence {
                            writer_gen,
                            binding_gen,
                            blocked_since_ms,
                            ..
                        } => {
                            hub.handoff.record_reconciled_quiescence_pending(
                                handoff_id,
                                writer_gen,
                                binding_gen,
                                blocked_since_ms,
                                q_now,
                            );
                        }
                        crate::ssh_pty_host::arbiter::HostHandoffOutcome::Rejected { reason } => {
                            hub.handoff.apply_reconciled_host_outcome(
                                handoff_id,
                                q_now,
                                None,
                                Some(reason),
                            );
                        }
                        crate::ssh_pty_host::arbiter::HostHandoffOutcome::Unknown => {
                            hub.handoff
                                .clear_uncertain_if_host_unknown_and_expired(handoff_id, q_now);
                        }
                    }
                }
            }
            return match hub.handoff.query_status(handoff_id, &caller, q_now) {
                Ok(tx) => {
                    let quiescence_pending = hub.handoff.is_quiescence_pending(handoff_id).is_some();
                    let cancellation_pending = hub.handoff.is_cancellation_pending(handoff_id);
                    let pending_reconciliation =
                        hub.handoff.needs_host_reconciliation(handoff_id) || cancellation_pending;
                    let host_cancelled = !cancellation_pending
                        && matches!(
                            tx.state,
                            meshharbor_node_core::session::HandoffState::Aborted { .. }
                                | meshharbor_node_core::session::HandoffState::Expired
                        );
                    let lease_json = hub.handoff.committed_lease(handoff_id).map(
                        |(lease, confirmed_input_offset)| {
                            serde_json::json!({
                                "writer_gen": lease.writer_gen,
                                "binding_gen": lease.binding_gen,
                                "binding_id": lease.binding_id,
                                "confirmed_input_offset": confirmed_input_offset,
                            })
                        },
                    );
                    let mut resp_json = serde_json::json!({
                        "ok": true,
                        "quiescence_pending": quiescence_pending,
                        "cancellation_pending": cancellation_pending,
                        "host_cancelled": host_cancelled,
                        "pending_reconciliation": pending_reconciliation,
                        "transaction": tx,
                    });
                    if let Some(lj) = lease_json {
                        resp_json["lease"] = lj;
                    }
                    (StatusCode::OK, resp_json)
                }
                Err(e) => map_handoff_err(e),
            };
        }
    }

    (
        StatusCode::NOT_FOUND,
        serde_json::json!({ "error": "endpoint not found" }),
    )
}

/// Entrypoint invoked by `session_transport.rs` when handling an accepted authenticated
/// overlay QUIC `Open` RPC targeting THIS daemon (strictly local-only, explicitly authorized
/// against `remote_ctx`, and using THIS daemon's independent local epoch — `Board A N4`, `Board C #1`).
pub(crate) async fn execute_remote_session_open_on_primary(
    body_json: serde_json::Value,
    remote_ctx: crate::ssh_persist::session_transport::RemoteQuicCallerContext,
) -> (StatusCode, serde_json::Value) {
    let Some(hub) = primary_hub() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "error": "primary local services hub is not initialized" }),
        );
    };
    let bytes = serde_json::to_vec(&body_json).unwrap_or_default();
    handle_local_session_open_inner(&hub, &bytes, false, Some(&remote_ctx)).await
}

/// Entrypoint invoked by `session_transport.rs` when handling an accepted authenticated
/// overlay QUIC `Control` RPC targeting THIS daemon (strictly local-only, explicitly authorized
/// against `remote_ctx`, and using THIS daemon's independent local epoch — `Board A N4`, `Board C #1`).
pub(crate) async fn execute_remote_session_control_on_primary(
    body_json: serde_json::Value,
    remote_ctx: crate::ssh_persist::session_transport::RemoteQuicCallerContext,
) -> (StatusCode, serde_json::Value) {
    let Some(hub) = primary_hub() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "error": "primary local services hub is not initialized" }),
        );
    };
    let bytes = serde_json::to_vec(&body_json).unwrap_or_default();
    handle_local_session_control_inner(&hub, &bytes, false, Some(&remote_ctx)).await
}

/// Reconcile a host `AlreadyCommitted` response for a snapshotted [`PendingHandoffCancellation`]
/// under strict originating-epoch and obligation-revision fencing (`R7-A2`, `Board C #2`).
///
/// Guarantees:
/// - NEVER reads `session_stream.account_epoch()` as the epoch to cache the committed lease!
/// - Adopts the lease ONLY IF `session_stream.account_epoch() == item.originating_account_epoch`,
///   `handoff.current_auth().account_epoch == item.originating_account_epoch`, the handoff was
///   NOT disposed by an account transition, AND the live stored obligation still matches
///   `!revoke_if_committed && obligation_gen == item.obligation_gen`.
/// - Otherwise NEVER pollutes the newer epoch's lease cache; actively revokes/disconnects the
///   committed lease on the host (`SessionControlIntent::Disconnect`), returning `false` if
///   host disconnect fails so the upgraded obligation remains queued until host confirmation!
#[cfg(feature = "ssh-server")]
async fn apply_cancellation_already_committed<F, Fut>(
    handoff: &HandoffManager,
    session_stream: &LocalSessionStreamHub,
    item: &crate::ssh_persist::handoff::PendingHandoffCancellation,
    lease: meshharbor_node_core::session::WriterLease,
    confirmed_input_offset: u64,
    now_ms: u64,
    revoke_on_host: F,
) -> bool
where
    F: FnOnce(SessionKey, meshharbor_node_core::session::WriterLease, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    session_stream.remove_prepared_handoff_binding(item.handoff_id);
    let live_obligation = handoff.pending_cancellation_for(item.handoff_id);
    let current_handoff_auth = handoff.current_auth();
    let origin_pid = item.originating_principal_id.trim();
    let lease_pid = lease.principal_id.trim();
    let same_account = !origin_pid.is_empty()
        && session_stream.account_epoch() == item.originating_account_epoch
        && current_handoff_auth.account_epoch == item.originating_account_epoch
        && current_handoff_auth.principal_id == origin_pid
        && session_stream.active_principal_id() == origin_pid
        && (lease_pid.is_empty() || lease_pid == origin_pid);
    let obligation_unchanged_non_revoking = !item.revoke_if_committed
        && !handoff.is_handoff_disposed_by_account_transition(item.handoff_id, now_ms)
        && live_obligation.as_ref().is_some_and(|live| {
            !live.revoke_if_committed
                && live.obligation_gen == item.obligation_gen
                && live.originating_account_epoch == item.originating_account_epoch
                && live.originating_principal_id == item.originating_principal_id
        });

    if same_account
        && obligation_unchanged_non_revoking
        && session_stream.record_local_writer_lease_if_account_matches(
            item.originating_account_epoch,
            origin_pid,
            item.session_key.session_id,
            item.session_key.host_incarnation,
            lease.clone(),
        )
    {
        let wg = lease.writer_gen;
        handoff.record_committed_lease(item.handoff_id, lease, confirmed_input_offset);
        let _ = handoff.apply_reconciled_host_outcome(item.handoff_id, now_ms, Some(wg), None);
        return true;
    }

    let revoke_principal = if !lease_pid.is_empty() {
        lease_pid.to_string()
    } else if !origin_pid.is_empty() {
        origin_pid.to_string()
    } else {
        current_handoff_auth.principal_id
    };
    revoke_on_host(item.session_key, lease, revoke_principal).await
}

#[cfg(feature = "ssh-server")]
async fn rollback_writer_lease_on_host(
    session_key: SessionKey,
    lease: &meshharbor_node_core::session::WriterLease,
    principal_id: &str,
) -> bool {
    use meshharbor_node_core::pty_resume::now_unix_ms;
    use meshharbor_node_core::session::{
        ControlOutcome, SESSION_PROTOCOL_REVISION, SessionControlIntent, SessionControlRequest,
    };
    let now = now_unix_ms();
    let rb_req = SessionControlRequest {
        protocol_revision: SESSION_PROTOCOL_REVISION,
        request_id: Uuid::new_v4(),
        issued_at_unix_ms: now,
        expires_at_unix_ms: now.saturating_add(30_000),
        request_digest: [0u8; 32],
        session: session_key,
        intent: SessionControlIntent::Disconnect {
            writer_gen: lease.writer_gen,
            binding_gen: lease.binding_gen,
            binding_id: lease.binding_id,
        },
    }
    .with_computed_digest();
    match crate::ssh_persist::send_session_control(
        session_key,
        rb_req,
        principal_id.to_string(),
        Some("epoch-fence-rollback".to_string()),
        false,
    )
    .await
    {
        Ok(resp) => matches!(
            resp.outcome,
            ControlOutcome::Ok
                | ControlOutcome::SessionExited { .. }
                | ControlOutcome::SessionNotFound
                | ControlOutcome::BindingMismatch
                | ControlOutcome::Superseded { .. }
        ),
        Err(_) => crate::ssh_persist::lookup_session_entry_by_uuid(session_key.session_id)
            .is_none_or(|entry| entry.host_incarnation != session_key.host_incarnation),
    }
}

async fn handle_local_session_open(
    hub: &LocalServicesHub,
    body: &[u8],
) -> (StatusCode, serde_json::Value) {
    handle_local_session_open_inner(hub, body, true, None).await
}

#[cfg(not(feature = "ssh-server"))]
async fn handle_local_session_open_inner(
    _hub: &LocalServicesHub,
    _body: &[u8],
    _allow_remote_route: bool,
    _remote_ctx: Option<&crate::ssh_persist::session_transport::RemoteQuicCallerContext>,
) -> (StatusCode, serde_json::Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({ "error": "ssh-server feature is disabled on this daemon" }),
    )
}

/// Build the authoritative [`SessionDescriptor`] for `/api/local/session/open`,
/// preserving real server-verified `org_id` (`peer_tenant_id.to_hex()`) and `grant_id`
/// for remote-opened sessions so admin tenant/principal/grant revocation terminates them
/// cleanly (`Board A R6-A2`).
#[cfg(feature = "ssh-server")]
pub(crate) fn build_session_descriptor_for_open(
    sid: meshharbor_node_core::pty_resume::SessionId,
    agent_id_str: String,
    caller: &LocalCallerAuth,
    remote_ctx: Option<&crate::ssh_persist::session_transport::RemoteQuicCallerContext>,
    run_as: meshharbor_node_core::pty_resume::RunAsDescriptor,
    now: u64,
) -> meshharbor_node_core::pty_resume::SessionDescriptor {
    let (descriptor_org_id, descriptor_grant_id) = match remote_ctx {
        Some(rctx) => (
            rctx.peer_tenant_id.to_hex(),
            Some(rctx.grant_id.trim().to_string()).filter(|g| !g.is_empty()),
        ),
        None => ("local".to_string(), None),
    };
    meshharbor_node_core::pty_resume::SessionDescriptor {
        sid,
        org_id: descriptor_org_id,
        agent_id: agent_id_str,
        principal: caller.principal_id.clone(),
        grant_id: descriptor_grant_id,
        client_key_fp: format!("local-epoch-{}", caller.account_epoch),
        host_key_fp: "local-daemon".to_string(),
        run_as,
        mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
        cmd_digest: None,
        created_ms: now,
        deadline_ms: now.saturating_add(7 * 24 * 60 * 60 * 1000),
        detach_ttl_ms: 7 * 24 * 60 * 60 * 1000,
        orphan_ttl_ms: 10 * 60 * 1000,
        two_factor_at_ms: None,
        offline_iat_ms: None,
        offline_exp_ms: None,
        via_service: false,
        key_list_auth: false,
        policy_digest: "local-api".to_string(),
        epoch: caller.account_epoch,
    }
}

#[cfg(feature = "ssh-server")]
async fn handle_local_session_open_inner(
    hub: &LocalServicesHub,
    body: &[u8],
    allow_remote_route: bool,
    remote_ctx: Option<&crate::ssh_persist::session_transport::RemoteQuicCallerContext>,
) -> (StatusCode, serde_json::Value) {
    use meshharbor_node_core::pty_resume::{
        DEFAULT_RING_BYTES, RunAsDescriptor, SessionId, SessionMode,
        ipc::SpawnSpec, now_unix_ms,
    };
    use meshharbor_node_core::session::{NotifyPolicy, RecordingState};

    let req: LocalSessionOpenRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("invalid session open payload: {e}") }),
            );
        }
    };
    let caller = match remote_ctx {
        Some(rctx) => match verify_remote_session_caller(hub, rctx) {
            Ok(c) => c,
            Err(resp) => return resp,
        },
        None => match verify_local_session_caller(hub, req.principal_id, req.account_epoch) {
            Ok(c) => c,
            Err(resp) => return resp,
        },
    };

    // Remote target routing (`Board A F6`, `N4`, `Board C #1`): originating-account fencing
    // was enforced above against THIS daemon's local epoch; require a signed-in-account bound
    // grant for THIS EXACT `(account_epoch, target_agent_id, principal_id)` (NEVER falling back
    // to enrolled device owner!) and attach a cryptographically signed proof over QUIC!
    if allow_remote_route
        && let Some(ref requested_aid) = req.agent_id
        && hub.session_stream.is_remote_target_agent(requested_aid)
    {
        let target_aid = requested_aid.trim();
        let raw_json = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
        if let Some(prep_id) = req.grant_prepare_id {
            let (Some(gid), Some(exp_ms)) = (&req.grant_id, req.grant_expires_at_ms) else {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({
                        "ok": false,
                        "code": "remote_grant_invalid",
                        "error": "inline grant_prepare_id requires both grant_id and grant_expires_at_ms",
                    }),
                );
            };
            if let Err((code, detail)) = hub.session_stream.bind_prepared_outbound_session_grant(
                caller.account_epoch,
                &caller.principal_id,
                prep_id,
                target_aid,
                gid,
                exp_ms,
                handoff_now_unix_ms(),
            ) {
                return map_remote_grant_err(code, detail);
            }
        }
        let explicit_proof = match (req.grant_id, req.grant_sig_b64, req.grant_nonce) {
            (Some(grant_id), Some(grant_sig_b64), Some(grant_nonce)) => {
                Some(crate::ssh_persist::local_stream::RemoteSessionGrantProof {
                    grant_id,
                    grant_sig_b64,
                    grant_nonce,
                })
            }
            _ => None,
        };
        let proof = match hub.session_stream.acquire_and_sign_remote_grant_proof(
            caller.account_epoch,
            &caller.principal_id,
            target_aid,
            "open",
            explicit_proof,
        ) {
            Ok(p) => p,
            Err((code, detail)) => return map_remote_grant_err(code, detail),
        };
        return crate::ssh_persist::session_transport::remote_session_open(
            target_aid, raw_json, proof,
        )
        .await;
    }

    let cols = req.initial_cols.unwrap_or(120);
    let rows = req.initial_rows.unwrap_or(36);
    if let Err(e) = crate::ssh_persist::resource_broker().validate_geometry(cols, rows) {
        return (
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": e.to_string(), "code": "geometry_exceeded" }),
        );
    }

    let now = now_unix_ms();
    let agent_id_str = req
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| hub.session_stream.local_agent_id())
        .unwrap_or_else(|| meshharbor_id::ObjectId::new().to_hex());
    let sid = SessionId::generate();
    let remote_user = req
        .remote_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let run_as = match &remote_user {
        Some(u) => RunAsDescriptor::Named {
            username: u.clone(),
            uid: None,
            gid: None,
        },
        None => RunAsDescriptor::Daemon,
    };

    let descriptor = build_session_descriptor_for_open(
        sid,
        agent_id_str.clone(),
        &caller,
        remote_ctx,
        run_as,
        now,
    );
    let spec = SpawnSpec {
        mode: SessionMode::Pty,
        command: req.command.clone(),
        term: "xterm-256color".to_string(),
        cols,
        rows,
        run_as: descriptor.run_as.clone(),
        env: Vec::new(),
        ring_bytes: DEFAULT_RING_BYTES as u32,
    };
    let notify_policy = if req.notify_disabled == Some(true) {
        Some(NotifyPolicy::Never)
    } else if req.notify_min_secs.is_some() || req.notify_on_nonzero.is_some() {
        Some(NotifyPolicy::Custom {
            min_duration_secs: req.notify_min_secs.unwrap_or(60),
            on_nonzero_exit: req.notify_on_nonzero.unwrap_or(true),
        })
    } else {
        None
    };
    let open_envelope = req.operation_id.map(|op_id| {
        let issued = req.issued_at_unix_ms.unwrap_or(now);
        let expires = req
            .expires_at_unix_ms
            .unwrap_or_else(|| issued.saturating_add(24 * 60 * 60 * 1000));
        crate::ssh_persist::OpenSessionWalEnvelope {
            operation_id: op_id,
            issued_at_unix_ms: issued,
            expires_at_unix_ms: expires,
            caller_request_digest: None,
        }
    });
    let open_req_id = req.operation_id.map(|u| SessionId(*u.as_bytes()));
    let v2_opts = crate::ssh_persist::SpawnV2Options {
        name: req.name.clone(),
        tags: req.tags.clone(),
        ttl: None,
        desired_carrier: None,
        shell_or_cmd: req.command.clone(),
        host_name: None,
        record_opt_out: req.record_opt_out,
        notify_policy,
        open_envelope,
        cancel: None,
    };

    let (entry, replayed) = match crate::ssh_persist::spawn_session_idempotent_v2(
        descriptor,
        spec,
        open_req_id,
        v2_opts,
    )
    .await
    {
        Ok(crate::ssh_persist::IdempotentSpawnOutcome::Fresh(spawned)) => (spawned.entry, false),
        Ok(crate::ssh_persist::IdempotentSpawnOutcome::AlreadyStarted(existing_sid)) => {
            let uuid = Uuid::from_bytes(existing_sid.0);
            match crate::ssh_persist::lookup_session_entry_by_uuid(uuid) {
                Some(e) => (e, true),
                None => {
                    return (
                        StatusCode::NOT_FOUND,
                        serde_json::json!({ "error": format!("replayed session {uuid} is no longer live") }),
                    );
                }
            }
        }
        Err(reason) => {
            let status = match &reason {
                meshharbor_node_core::pty_resume::RefuseReason::Policy { .. } => {
                    StatusCode::BAD_REQUEST
                }
                meshharbor_node_core::pty_resume::RefuseReason::Busy { .. } => {
                    StatusCode::TOO_MANY_REQUESTS
                }
                meshharbor_node_core::pty_resume::RefuseReason::Expired => StatusCode::GONE,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            return (
                status,
                serde_json::json!({ "error": format!("failed to open session: {reason:?}") }),
            );
        }
    };

    let session_uuid = Uuid::from_bytes(entry.sid.0);
    let rec_state = if req.record_opt_out {
        RecordingState::Disabled
    } else if crate::ssh_persist::resource_broker()
        .envelope()
        .local_recording_blob_budget_bytes
        == 0
    {
        RecordingState::Unavailable
    } else {
        RecordingState::Active
    };
    let rec_state_wire = match rec_state {
        RecordingState::Active => "active",
        RecordingState::Compacted => "compacted",
        RecordingState::Complete => "complete",
        RecordingState::Disabled => "disabled",
        RecordingState::Unavailable => "unavailable",
        RecordingState::Interrupted => "interrupted",
    };
    let agent_oid = entry
        .descriptor
        .agent_id
        .parse::<meshharbor_id::ObjectId>()
        .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
    let skey = SessionKey {
        agent_id: agent_oid,
        session_id: session_uuid,
        host_incarnation: entry.host_incarnation,
    };
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "localhost".to_string());

    #[derive(serde::Serialize)]
    struct LocalOpenLatency {
        local_sched_ms: Option<f64>,
        transport_rtt_ms: Option<f64>,
        pty_commit_ms: Option<f64>,
        render_ms: Option<f64>,
    }
    #[derive(serde::Serialize)]
    struct LocalOpenRecordingManifest {
        session_id: String,
        host_incarnation: String,
        state: &'static str,
        pinned: bool,
        total_bytes: u64,
        duration_ms: u64,
        cols: u16,
        rows: u16,
        retained_ranges: Vec<serde_json::Value>,
        compaction_gaps: Vec<serde_json::Value>,
    }
    #[derive(serde::Serialize)]
    struct LocalSessionOpenResponse {
        ok: bool,
        replayed: bool,
        session: SessionKey,
        session_id: String,
        short_id: String,
        agent_id: String,
        host_incarnation: String,
        device_name: String,
        name: Option<String>,
        tags: Vec<String>,
        remote_user: String,
        principal_id: String,
        cwd: Option<String>,
        fg_process: Option<String>,
        process_state: &'static str,
        connectivity_state: &'static str,
        attachment_state: &'static str,
        recording_state: &'static str,
        pinned: bool,
        writer_gen: u64,
        writer_device: Option<String>,
        writer_principal: Option<String>,
        watcher_count: u32,
        carrier_kind: &'static str,
        carrier_rtt_ms: Option<f64>,
        created_at_ms: u64,
        last_activity_ms: u64,
        duration_secs: u64,
        exit_code: Option<i32>,
        cols: u16,
        rows: u16,
        metadata_revision: u64,
        persistence_caps: meshharbor_node_core::session::PersistenceCapabilities,
        latency: LocalOpenLatency,
        process_tree: Vec<serde_json::Value>,
        command_blocks: Vec<serde_json::Value>,
        recording_manifest: LocalOpenRecordingManifest,
        tail_lines: Vec<String>,
    }

    let resp_obj = LocalSessionOpenResponse {
        ok: true,
        replayed,
        session: skey,
        session_id: session_uuid.to_string(),
        short_id: entry.sid.short_hex(),
        agent_id: entry.descriptor.agent_id,
        host_incarnation: entry.host_incarnation.to_string(),
        device_name: hostname,
        name: entry.meta.name,
        tags: entry.meta.tags,
        remote_user: remote_user.unwrap_or_else(|| caller.principal_id.clone()),
        principal_id: entry.descriptor.principal,
        cwd: entry.meta.cwd,
        fg_process: entry.meta.fg_process,
        process_state: "running",
        connectivity_state: "online",
        attachment_state: "detached",
        recording_state: rec_state_wire,
        pinned: false,
        writer_gen: 0,
        writer_device: None,
        writer_principal: None,
        watcher_count: 0,
        carrier_kind: "direct",
        carrier_rtt_ms: None,
        created_at_ms: entry.descriptor.created_ms,
        last_activity_ms: entry
            .meta
            .last_output_ms
            .max(entry.meta.last_attached_ms)
            .max(entry.descriptor.created_ms),
        duration_secs: 0,
        exit_code: None,
        cols,
        rows,
        metadata_revision: entry.meta.revision,
        persistence_caps: entry.persistence_caps,
        latency: LocalOpenLatency {
            local_sched_ms: None,
            transport_rtt_ms: None,
            pty_commit_ms: None,
            render_ms: None,
        },
        process_tree: Vec::new(),
        command_blocks: Vec::new(),
        recording_manifest: LocalOpenRecordingManifest {
            session_id: session_uuid.to_string(),
            host_incarnation: entry.host_incarnation.to_string(),
            state: rec_state_wire,
            pinned: false,
            total_bytes: 0,
            duration_ms: 0,
            cols,
            rows,
            retained_ranges: Vec::new(),
            compaction_gaps: Vec::new(),
        },
        tail_lines: Vec::new(),
    };

    (
        StatusCode::OK,
        serde_json::to_value(resp_obj).unwrap_or_default(),
    )
}

async fn handle_local_session_control(
    hub: &LocalServicesHub,
    body: &[u8],
) -> (StatusCode, serde_json::Value) {
    handle_local_session_control_inner(hub, body, true, None).await
}

#[cfg(not(feature = "ssh-server"))]
async fn handle_local_session_control_inner(
    _hub: &LocalServicesHub,
    _body: &[u8],
    _allow_remote_route: bool,
    _remote_ctx: Option<&crate::ssh_persist::session_transport::RemoteQuicCallerContext>,
) -> (StatusCode, serde_json::Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({ "error": "ssh-server feature is disabled on this daemon" }),
    )
}

#[cfg(feature = "ssh-server")]
async fn handle_local_session_control_inner(
    hub: &LocalServicesHub,
    body: &[u8],
    allow_remote_route: bool,
    remote_ctx: Option<&crate::ssh_persist::session_transport::RemoteQuicCallerContext>,
) -> (StatusCode, serde_json::Value) {
    use meshharbor_node_core::pty_resume::now_unix_ms;
    use meshharbor_node_core::session::{
        ControlOutcome, DEFAULT_HANDOFF_DEADLINE_MS, DEFAULT_QUIESCE_WAIT_MS, NotifyPolicy,
        ProcessSignal, SESSION_PROTOCOL_REVISION, SessionControlIntent, SessionControlRequest,
    };

    let req: LocalSessionControlRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("invalid session control payload: {e}") }),
            );
        }
    };
    let caller = match remote_ctx {
        Some(rctx) => match verify_remote_session_caller(hub, rctx) {
            Ok(c) => c,
            Err(resp) => return resp,
        },
        None => match verify_local_session_caller(hub, req.principal_id, req.account_epoch) {
            Ok(c) => c,
            Err(resp) => return resp,
        },
    };

    // Remote target routing (`Board A F6`, `N4`, `Board C #1`): originating-account fencing
    // was enforced above against THIS daemon's local epoch; require a signed-in-account bound
    // grant for THIS EXACT `(account_epoch, target_agent_id, principal_id)` (NEVER falling back
    // to enrolled device owner!) and attach a cryptographically signed proof over QUIC!
    if allow_remote_route && hub.session_stream.is_remote_target_agent(&req.agent_id) {
        let target_aid = req.agent_id.trim();
        let raw_json = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
        if let Some(prep_id) = req.grant_prepare_id {
            let (Some(gid), Some(exp_ms)) = (&req.grant_id, req.grant_expires_at_ms) else {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({
                        "ok": false,
                        "code": "remote_grant_invalid",
                        "error": "inline grant_prepare_id requires both grant_id and grant_expires_at_ms",
                    }),
                );
            };
            if let Err((code, detail)) = hub.session_stream.bind_prepared_outbound_session_grant(
                caller.account_epoch,
                &caller.principal_id,
                prep_id,
                target_aid,
                gid,
                exp_ms,
                handoff_now_unix_ms(),
            ) {
                return map_remote_grant_err(code, detail);
            }
        }
        let explicit_proof = match (req.grant_id, req.grant_sig_b64, req.grant_nonce) {
            (Some(grant_id), Some(grant_sig_b64), Some(grant_nonce)) => {
                Some(crate::ssh_persist::local_stream::RemoteSessionGrantProof {
                    grant_id,
                    grant_sig_b64,
                    grant_nonce,
                })
            }
            _ => None,
        };
        let proof = match hub.session_stream.acquire_and_sign_remote_grant_proof(
            caller.account_epoch,
            &caller.principal_id,
            target_aid,
            "control",
            explicit_proof,
        ) {
            Ok(p) => p,
            Err((code, detail)) => return map_remote_grant_err(code, detail),
        };
        return crate::ssh_persist::session_transport::remote_session_control(
            target_aid, raw_json, proof,
        )
        .await;
    }

    // For inbound remote QUIC calls targeting an existing session on THIS daemon, enforce
    // session-owner principal authorization explicitly (`Board A N4`)!
    if remote_ctx.is_some()
        && let Some(entry) = crate::ssh_persist::lookup_session_entry_by_uuid(req.session_id)
        && (entry.descriptor.principal.is_empty()
            || entry.descriptor.principal != caller.principal_id)
    {
        return (
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": "remote caller principal is not authorized to control this session",
                "code": "remote_session_forbidden",
            }),
        );
    }

    let Ok(agent_oid) = req.agent_id.trim().parse::<meshharbor_id::ObjectId>() else {
        return (
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "invalid agent_id ObjectId" }),
        );
    };
    let session_key = SessionKey {
        agent_id: agent_oid,
        session_id: req.session_id,
        host_incarnation: req.host_incarnation,
    };
    // Capture THIS target daemon's local account epoch BEFORE awaiting any host IPC (`Board A F7`).
    let captured_epoch = caller.account_epoch;

    if req.action.trim().eq_ignore_ascii_case("notify_policy") {
        let policy = if req.notify_disabled == Some(true) {
            NotifyPolicy::Never
        } else {
            NotifyPolicy::Custom {
                min_duration_secs: u64::from(req.notify_min_secs.unwrap_or(60)),
                on_nonzero_exit: req.notify_on_nonzero.unwrap_or(true),
            }
        };
        return match crate::ssh_persist::update_session_notify_policy(session_key, policy).await {
            Ok(()) => {
                if hub.session_stream.account_epoch() != captured_epoch {
                    return (
                        StatusCode::CONFLICT,
                        serde_json::json!({
                            "ok": false,
                            "code": "account_epoch_changed",
                            "error": "account epoch changed while notify_policy IPC was in flight",
                        }),
                    );
                }
                (
                    StatusCode::OK,
                    serde_json::json!({ "ok": true, "status": "ok" }),
                )
            }
            Err(detail) => (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": detail }),
            ),
        };
    }

    let intent = match req.action.trim().to_ascii_lowercase().as_str() {
        "attach" => SessionControlIntent::Attach {
            quiesce_wait_ms: req.quiesce_wait_ms.unwrap_or(DEFAULT_QUIESCE_WAIT_MS),
        },
        "watch" => SessionControlIntent::Watch,
        "handoff" => {
            let Some(expected_writer_gen) = req.expected_writer_gen else {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": "handoff requires expected_writer_gen" }),
                );
            };
            let recipient_binding_id = req.recipient_binding_id.unwrap_or_else(Uuid::new_v4);
            SessionControlIntent::Handoff {
                expected_writer_gen,
                deadline_ms: req.deadline_ms.unwrap_or(DEFAULT_HANDOFF_DEADLINE_MS),
                recipient_binding_id,
            }
        }
        "steal" => SessionControlIntent::Steal {
            expected_writer_gen: req.expected_writer_gen,
            quiesce_wait_ms: req.quiesce_wait_ms.unwrap_or(DEFAULT_QUIESCE_WAIT_MS),
        },
        "detach" => SessionControlIntent::Detach {
            writer_gen: req.writer_gen.unwrap_or(0),
            binding_gen: req.binding_gen.unwrap_or(0),
            binding_id: req.binding_id.unwrap_or_else(Uuid::nil),
        },
        "disconnect" => SessionControlIntent::Disconnect {
            writer_gen: req.writer_gen.unwrap_or(0),
            binding_gen: req.binding_gen.unwrap_or(0),
            binding_id: req.binding_id.unwrap_or_else(Uuid::nil),
        },
        "resize" => {
            let (Some(cols), Some(rows)) = (req.cols, req.rows) else {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": "resize requires cols and rows" }),
                );
            };
            if let Err(e) = crate::ssh_persist::resource_broker().validate_geometry(cols, rows) {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": e.to_string(), "code": "geometry_exceeded" }),
                );
            }
            SessionControlIntent::Resize {
                writer_gen: req.writer_gen.unwrap_or(0),
                binding_gen: req.binding_gen.unwrap_or(0),
                binding_id: req.binding_id.unwrap_or_else(Uuid::nil),
                resize_seq: req.resize_seq.unwrap_or(1),
                cols,
                rows,
            }
        }
        "signal" => {
            let sig = match req
                .signal
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase()
                .as_str()
            {
                "INT" | "SIGINT" => ProcessSignal::Int,
                "TERM" | "SIGTERM" => ProcessSignal::Term,
                "HUP" | "SIGHUP" => ProcessSignal::Hup,
                "KILL" | "SIGKILL" => ProcessSignal::Kill,
                "QUIT" | "SIGQUIT" => ProcessSignal::Quit,
                "WINCH" | "SIGWINCH" => ProcessSignal::Winch,
                other => {
                    return (
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": format!("unsupported signal: {other}") }),
                    );
                }
            };
            SessionControlIntent::Signal { sig }
        }
        "kill" => SessionControlIntent::Kill {
            force: req.force.unwrap_or(false),
        },
        "query_status" => SessionControlIntent::QueryStatus,
        other => {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("unsupported session control action: {other}") }),
            );
        }
    };

    let now = now_unix_ms();
    let issued = req.issued_at_unix_ms.unwrap_or(now);
    let expires = req
        .expires_at_unix_ms
        .unwrap_or_else(|| issued.saturating_add(60_000));
    let ctrl_req = SessionControlRequest {
        protocol_revision: SESSION_PROTOCOL_REVISION,
        request_id: req.request_id.unwrap_or_else(Uuid::new_v4),
        issued_at_unix_ms: issued,
        expires_at_unix_ms: expires,
        request_digest: [0u8; 32],
        session: session_key,
        intent: intent.clone(),
    }
    .with_computed_digest();

    let caller_principal_for_rb = caller.principal_id.clone();
    let resp = match crate::ssh_persist::send_session_control(
        session_key,
        ctrl_req,
        caller.principal_id,
        req.device_label.or_else(|| Some("local-api".to_string())),
        false,
    )
    .await
    {
        Ok(r) => r,
        Err(detail) => {
            let status = if detail.contains("not found") {
                StatusCode::NOT_FOUND
            } else if detail.contains("mismatch") {
                StatusCode::CONFLICT
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            return (status, serde_json::json!({ "error": detail }));
        }
    };

    match &resp.outcome {
        ControlOutcome::Granted { lease } | ControlOutcome::HandoffCommitted { lease } => {
            // Fence against account disposal during async host IPC (`Board A F7`):
            // verify `current_account_epoch == captured_epoch` under the lease-cache lock
            // before recording; on transition, roll back the host lease and return 409!
            if !hub.session_stream.record_local_writer_lease_if_epoch(
                captured_epoch,
                session_key.session_id,
                session_key.host_incarnation,
                lease.clone(),
            ) {
                rollback_writer_lease_on_host(session_key, lease, &caller_principal_for_rb).await;
                return (
                    StatusCode::CONFLICT,
                    serde_json::json!({
                        "ok": false,
                        "code": "account_epoch_changed",
                        "error": "account epoch changed while session control IPC was in flight",
                    }),
                );
            }
            (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "status": "active",
                    "writer_gen": lease.writer_gen,
                    "binding_gen": lease.binding_gen,
                    "binding_id": lease.binding_id.to_string(),
                    "confirmed_input_offset": resp.confirmed_input_offset,
                    "outcome": resp.outcome,
                }),
            )
        }
        ControlOutcome::ObserverAttached { .. } => (
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "status": "watching",
                "confirmed_input_offset": resp.confirmed_input_offset,
                "outcome": resp.outcome,
            }),
        ),
        ControlOutcome::WriterOccupied {
            holder_device,
            holder_principal,
            writer_gen,
            active_binding_connected,
            idle_secs,
        } => (
            StatusCode::OK,
            serde_json::json!({
                "ok": false,
                "status": "writer_occupied",
                "writer_gen": writer_gen,
                "confirmed_input_offset": resp.confirmed_input_offset,
                "conflict": {
                    "session_id": session_key.session_id.to_string(),
                    "holder_device": holder_device.clone().unwrap_or_else(|| "unknown".to_string()),
                    "holder_principal": holder_principal,
                    "writer_gen": writer_gen,
                    "active_binding_connected": active_binding_connected,
                    "idle_secs": idle_secs,
                },
                "outcome": resp.outcome,
            }),
        ),
        ControlOutcome::QuiescencePending {
            writer_gen,
            binding_gen,
            blocked_since_ms,
        } => (
            StatusCode::OK,
            serde_json::json!({
                "ok": false,
                "status": "quiescence_pending",
                "writer_gen": writer_gen,
                "binding_gen": binding_gen,
                "blocked_since_ms": blocked_since_ms,
                "confirmed_input_offset": resp.confirmed_input_offset,
                "outcome": resp.outcome,
            }),
        ),
        ControlOutcome::RequestExpired { .. } => (
            StatusCode::OK,
            serde_json::json!({
                "ok": false,
                "status": "request_expired",
                "outcome": resp.outcome,
            }),
        ),
        ControlOutcome::Ok => {
            let status_str = match intent {
                SessionControlIntent::Detach { .. } | SessionControlIntent::Disconnect { .. } => {
                    if !hub.session_stream.clear_local_writer_lease_if_epoch(
                        captured_epoch,
                        session_key.session_id,
                        session_key.host_incarnation,
                    ) {
                        return (
                            StatusCode::CONFLICT,
                            serde_json::json!({
                                "ok": false,
                                "code": "account_epoch_changed",
                                "error": "account epoch changed while detach IPC was in flight",
                            }),
                        );
                    }
                    "detached"
                }
                SessionControlIntent::Kill { .. } => {
                    if !hub.session_stream.clear_local_writer_lease_if_epoch(
                        captured_epoch,
                        session_key.session_id,
                        session_key.host_incarnation,
                    ) {
                        return (
                            StatusCode::CONFLICT,
                            serde_json::json!({
                                "ok": false,
                                "code": "account_epoch_changed",
                                "error": "account epoch changed while kill IPC was in flight",
                            }),
                        );
                    }
                    "killed"
                }
                _ => "active",
            };
            (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "status": status_str,
                    "confirmed_input_offset": resp.confirmed_input_offset,
                    "outcome": resp.outcome,
                }),
            )
        }
        ControlOutcome::Status(summary) => (
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "status": if summary.exited { "killed" } else if summary.has_active_writer { "active" } else { "detached" },
                "writer_gen": summary.writer_gen,
                "binding_gen": summary.binding_gen,
                "summary": summary,
                "outcome": resp.outcome,
            }),
        ),
        ControlOutcome::SessionExited { exit_code } => (
            StatusCode::OK,
            serde_json::json!({
                "ok": false,
                "status": "killed",
                "message": format!("session exited ({exit_code:?})"),
                "outcome": resp.outcome,
            }),
        ),
        other => (
            StatusCode::CONFLICT,
            serde_json::json!({
                "ok": false,
                "status": "writer_occupied",
                "message": format!("{other:?}"),
                "outcome": other,
            }),
        ),
    }
}

/// Format & execute rollback after a `PUT /api/local/vpn/game-boost` runtime reconcile failure,
/// capturing BOTH persistence restoration and runtime reconciliation results (`P1-08`).
async fn rollback_game_boost_put_failure(
    hub: &LocalServicesHub,
    vpn_dir: &Path,
    prev_cfg: &meshharbor_node_core::vpn_policy::GameBoostConfig,
    reconcile_err: &anyhow::Error,
) -> String {
    let persist_rb = hub.vpn_service.apply_game_boost(prev_cfg.clone()).await;
    let rb_gen = crate::vpn::game_boost::bump_game_boost_config_gen(vpn_dir);
    let op_lock = crate::vpn::game_boost::game_boost_op_lock(vpn_dir);
    let _rb_op_guard = op_lock.lock().await;
    let runtime_rb = crate::vpn::game_boost::reconcile_game_accel_runtime_at_gen(
        vpn_dir,
        prev_cfg,
        Some(rb_gen),
    )
    .await;
    format_game_boost_rollback_error(reconcile_err, persist_rb.map(|_| ()), runtime_rb.map(|_| ()))
}

fn format_game_boost_rollback_error(
    reconcile_err: &anyhow::Error,
    persist_rb: std::result::Result<(), DeviceVpnServiceError>,
    runtime_rb: anyhow::Result<()>,
) -> String {
    let mut rb_errors: Vec<String> = Vec::new();
    if let Err(pe) = persist_rb {
        tracing::error!(
            reconcile_error = %reconcile_err,
            rollback_persist_error = %pe,
            "game-boost PUT rollback failed to restore persisted config"
        );
        rb_errors.push(format!("persisted config rollback failed: {pe}"));
    }
    if let Err(re) = runtime_rb {
        tracing::error!(
            reconcile_error = %reconcile_err,
            rollback_runtime_error = %re,
            "game-boost PUT rollback failed to restore GameAccelRuntime"
        );
        rb_errors.push(format!("runtime rollback failed: {re}"));
    }
    if rb_errors.is_empty() {
        format!("failed to reconcile pure-Rust GameAccelRuntime: {reconcile_err}")
    } else {
        format!(
            "failed to reconcile pure-Rust GameAccelRuntime: {reconcile_err}; rollback failures: {}",
            rb_errors.join("; ")
        )
    }
}

#[cfg(feature = "vpn-client")]
async fn handle_router_lan_policy_get(hub: &LocalServicesHub) -> (StatusCode, serde_json::Value) {
    match hub.vpn_service.get_router_lan_policy().await {
        Ok((stored, compiled)) => {
            let nat_cone_mode = normalize_nat_cone_mode_wire(
                &compiled.nat_cone_mode,
                stored.full_cone_supported,
            );
            (
                StatusCode::OK,
                serde_json::json!({
                    "rules": stored.rules,
                    "default_proxy_group": stored.default_proxy_group,
                    "full_cone_supported": stored.full_cone_supported,
                    "nat_cone_mode": nat_cone_mode,
                    "active_rule_count": compiled.active_rule_count,
                    "mihomo_rules": compiled.mihomo_rules,
                    "nftables_fw4_snippet": compiled.nftables_fw4_snippet,
                    "full_cone_clients": compiled.full_cone_clients,
                    "warnings": compiled.warnings,
                }),
            )
        }
        Err(e) => map_vpn_service_err(e),
    }
}

#[cfg(not(feature = "vpn-client"))]
async fn handle_router_lan_policy_get(_hub: &LocalServicesHub) -> (StatusCode, serde_json::Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({ "error": "router LAN policy requires vpn-client feature" }),
    )
}

#[cfg(feature = "vpn-client")]
async fn handle_router_lan_policy_put(
    hub: &LocalServicesHub,
    body: &[u8],
) -> (StatusCode, serde_json::Value) {
    let incoming: crate::vpn::device_service::StoredRouterLanPolicy =
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid router lan-policy payload: {e}") }),
                );
            }
        };
    match hub.vpn_service.apply_router_lan_policy(incoming).await {
        Ok((stored, compiled)) => {
            let nat_cone_mode = normalize_nat_cone_mode_wire(
                &compiled.nat_cone_mode,
                stored.full_cone_supported,
            );
            (
                StatusCode::OK,
                serde_json::json!({
                    "rules": stored.rules,
                    "default_proxy_group": stored.default_proxy_group,
                    "full_cone_supported": stored.full_cone_supported,
                    "nat_cone_mode": nat_cone_mode,
                    "active_rule_count": compiled.active_rule_count,
                    "mihomo_rules": compiled.mihomo_rules,
                    "nftables_fw4_snippet": compiled.nftables_fw4_snippet,
                    "full_cone_clients": compiled.full_cone_clients,
                    "warnings": compiled.warnings,
                }),
            )
        }
        Err(e) => map_vpn_service_err(e),
    }
}

#[cfg(not(feature = "vpn-client"))]
async fn handle_router_lan_policy_put(
    _hub: &LocalServicesHub,
    _body: &[u8],
) -> (StatusCode, serde_json::Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({ "error": "router LAN policy requires vpn-client feature" }),
    )
}

#[cfg(feature = "vpn-client")]
fn normalize_nat_cone_mode_wire(raw: &str, full_cone_supported: bool) -> &'static str {
    match raw {
        "fullcone" | "full_cone" => "full_cone",
        "persistent_snat_fallback" => "persistent_snat_fallback",
        _ if full_cone_supported => "full_cone",
        _ => "persistent_snat_fallback",
    }
}

#[cfg(feature = "vpn-client")]
async fn handle_shellcrash_preview(body: &[u8]) -> (StatusCode, serde_json::Value) {
    let req: ShellCrashPreviewRequest = if body.is_empty() {
        ShellCrashPreviewRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid shellcrash-preview payload: {e}") }),
                );
            }
        }
    };

    // STRICTLY READ-ONLY: never writes to disk and never inspects or signals CrashCore!
    let others = match req.others_yaml {
        Some(s) => s,
        None => read_shellcrash_file_readonly("others.yaml").unwrap_or_default(),
    };
    let rules = match req.rules_yaml {
        Some(s) => s,
        None => read_shellcrash_file_readonly("rules.yaml").unwrap_or_default(),
    };
    let user = match req.user_yaml {
        Some(s) => s,
        None => read_shellcrash_file_readonly("user.yaml").unwrap_or_default(),
    };
    if others.len() > MAX_SHELLCRASH_READONLY_BYTES
        || rules.len() > MAX_SHELLCRASH_READONLY_BYTES
        || user.len() > MAX_SHELLCRASH_READONLY_BYTES
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({ "error": "ShellCrash YAML exceeds 512 KiB preview ceiling" }),
        );
    }

    let preview = meshharbor_vpn_core::router_lan_policy::parse_shellcrash_readonly_with_user(
        &others, &rules, &user,
    );
    (
        StatusCode::OK,
        serde_json::to_value(preview).unwrap_or_default(),
    )
}

#[cfg(feature = "vpn-client")]
fn read_shellcrash_file_readonly(file_name: &str) -> Option<String> {
    const ROOTS: &[&str] = &["/data/ShellCrash/yamls", "/userdisk/ShellCrash/yamls"];
    for root in ROOTS {
        let p = Path::new(root).join(file_name);
        if let Ok(meta) = std::fs::metadata(&p)
            && meta.is_file()
            && meta.len() <= MAX_SHELLCRASH_READONLY_BYTES as u64
            && let Ok(content) = std::fs::read_to_string(&p)
        {
            return Some(content);
        }
    }
    None
}

#[cfg(not(feature = "vpn-client"))]
async fn handle_shellcrash_preview(_body: &[u8]) -> (StatusCode, serde_json::Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({ "error": "ShellCrash preview requires vpn-client feature" }),
    )
}

async fn handle_wol_send(body: &[u8]) -> (StatusCode, serde_json::Value) {
    let req: LocalWolSendRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("invalid wol/send payload: {e}") }),
            );
        }
    };
    let broadcast_ip: Ipv4Addr = match req
        .broadcast_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<Ipv4Addr>() {
            Ok(ip) if !ip.is_unspecified() => ip,
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid IPv4 broadcast_ip `{raw}`") }),
                );
            }
        },
        None => Ipv4Addr::BROADCAST,
    };

    #[cfg(feature = "vpn-client")]
    {
        let mac_bytes = match meshharbor_vpn_core::wol::parse_mac_address(&req.mac) {
            Ok(m) => m,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": e.to_string() }),
                );
            }
        };
        if let Err(e) = meshharbor_vpn_core::wol::validate_wol_port(req.port) {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": e.to_string() }),
            );
        }
        let port = req.port;
        let send_res = tokio::task::spawn_blocking(move || {
            meshharbor_vpn_core::wol::send_wol_magic_packet(mac_bytes, broadcast_ip, port)
        })
        .await;
        match send_res {
            Ok(Ok(bytes_sent)) => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "mac": meshharbor_vpn_core::wol::format_mac_address(mac_bytes),
                    "broadcast_ip": broadcast_ip.to_string(),
                    "port": port,
                    "bytes_sent": bytes_sent,
                }),
            ),
            Ok(Err(e)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": format!("failed to send WoL packet: {e:#}") }),
            ),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": format!("WoL task join failed: {e}") }),
            ),
        }
    }

    #[cfg(not(feature = "vpn-client"))]
    {
        let mac_bytes = match parse_wol_mac_fallback(&req.mac) {
            Ok(m) => m,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": e }),
                );
            }
        };
        if req.port != 9 && req.port != 7 {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("WoL UDP port must be 9 or 7, got {}", req.port) }),
            );
        }
        let mut pkt = [0u8; 102];
        pkt[..6].fill(0xFF);
        for i in 0..16 {
            pkt[6 + i * 6..12 + i * 6].copy_from_slice(&mac_bytes);
        }
        let target = SocketAddr::from((broadcast_ip, req.port));
        let send_res: Result<usize, std::io::Error> = async {
            let sock = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
            sock.set_broadcast(true)?;
            sock.send_to(&pkt, target).await
        }
        .await;
        match send_res {
            Ok(bytes_sent) => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "mac": format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
                    ),
                    "broadcast_ip": broadcast_ip.to_string(),
                    "port": req.port,
                    "bytes_sent": bytes_sent,
                }),
            ),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": format!("failed to send WoL packet: {e}") }),
            ),
        }
    }
}

#[cfg(not(feature = "vpn-client"))]
fn parse_wol_mac_fallback(raw: &str) -> Result<[u8; 6], String> {
    let trimmed = raw.trim();
    let hex_chars: String = if trimmed.len() == 12 {
        if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid bare hex MAC address: {raw:?}"));
        }
        trimmed.to_string()
    } else if trimmed.len() == 17 {
        let sep = trimmed.as_bytes()[2];
        if sep != b':' && sep != b'-' {
            return Err(format!("MAC separator must be ':' or '-': {raw:?}"));
        }
        let parts: Vec<&str> = trimmed.split(sep as char).collect();
        if parts.len() != 6
            || parts
                .iter()
                .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!("invalid separated MAC address: {raw:?}"));
        }
        parts.concat()
    } else {
        return Err(format!("invalid MAC address length: {raw:?}"));
    };
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex_chars[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex byte in MAC: {raw:?}"))?;
    }
    if mac == [0; 6] || mac == [0xFF; 6] || (mac[0] & 0x01) != 0 {
        return Err(format!("disallowed non-unicast MAC address: {raw:?}"));
    }
    Ok(mac)
}

async fn handle_power_action(body: &[u8]) -> (StatusCode, serde_json::Value) {
    let req: LocalPowerRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("invalid power payload: {e}") }),
            );
        }
    };
    let Some(action) = HostPowerAction::parse(&req.action) else {
        return (
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "error": format!("invalid power action {:?} (expected lock|sleep|reboot)", req.action)
            }),
        );
    };
    if !req.confirm {
        return map_power_err(HostPowerError::ConfirmationRequired);
    }
    match execute_host_power_action(action, req.confirm).await {
        Ok(()) => (
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "action": action.as_str(),
            }),
        ),
        Err(e) => map_power_err(e),
    }
}

async fn handle_authenticated_local_request(
    hub: Arc<LocalServicesHub>,
    expected_token: &str,
    mut req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if !verify_bearer(req.headers(), expected_token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &serde_json::json!({ "error": "missing or invalid local API bearer token" }),
        );
    }

    // Dedicated binary streaming LocalAPI channel (`/api/local/session/stream`),
    // completely isolated from HTTP request/response `localapi_pool` retry connections.
    if req.method() == Method::GET && req.uri().path() == "/api/local/session/stream" {
        return handle_session_stream_upgrade(hub, &mut req);
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let body = match read_bounded(req, MAX_LOCAL_API_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let (status, val) = match dispatch_desktop_only_local_api(
        &hub,
        &method,
        &path,
        query.as_deref(),
        &body,
    )
    .await
    {
        Some(res) => res,
        None => dispatch_local_api(&hub, &method, &path, query.as_deref(), &body).await,
    };
    json_response(status, &val)
}

fn handle_session_stream_upgrade(
    hub: Arc<LocalServicesHub>,
    req: &mut Request<Incoming>,
) -> Response<Full<Bytes>> {
    let upgrade_ws = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let ws_key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if !upgrade_ws || ws_key.is_none() {
        return json_response(
            StatusCode::UPGRADE_REQUIRED,
            &serde_json::json!({ "error": "websocket upgrade required for /api/local/session/stream" }),
        );
    }
    let accept_key = derive_accept_key(ws_key.unwrap().as_bytes());
    // Optional explicit recipient handoff binding ID via query param or header (`Board A F14`).
    let upgrade_handoff_binding_id = req
        .uri()
        .query()
        .and_then(|q| parse_query_param(Some(q), "handoff_binding_id"))
        .or_else(|| {
            req.headers()
                .get("x-meshharbor-handoff-binding-id")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
        })
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok());
    let on_upgrade = hyper::upgrade::on(req);
    let stream_hub = Arc::clone(&hub.session_stream);
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let ws = WebSocketStream::from_raw_socket(
                    TokioIo::new(upgraded),
                    Role::Server,
                    None,
                )
                .await;
                serve_local_session_stream_with_handoff_binding(
                    ws,
                    stream_hub,
                    upgrade_handoff_binding_id,
                )
                .await;
            }
            Err(e) => {
                tracing::debug!(%e, "local session stream websocket upgrade failed");
            }
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, HeaderValue::from_static("websocket"))
        .header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
        .header(
            header::HeaderName::from_static("sec-websocket-accept"),
            HeaderValue::from_str(&accept_key).unwrap_or_else(|_| HeaderValue::from_static("")),
        )
        .header(
            header::HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        )
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn verify_bearer(headers: &HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(tok) = raw
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| raw.trim().strip_prefix("bearer "))
    else {
        return false;
    };
    let a = Sha256::digest(tok.trim().as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    bool::from(a.ct_eq(&b))
}

async fn read_bounded(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Vec<u8>, Response<Full<Bytes>>> {
    let mut body = req.into_body();
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": format!("read body failed: {e}") }),
            )
        })?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &serde_json::json!({ "error": "request body too large" }),
                ));
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(out)
}

fn json_response(status: StatusCode, val: &serde_json::Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        )
        .header(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"))
        .body(Full::new(Bytes::from(bytes)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.is_loopback())
            .unwrap_or_else(|| v6.is_loopback()),
    }
}

#[cfg(test)]
pub(crate) fn test_hub_for_crate(dir: &Path) -> Arc<LocalServicesHub> {
    tests::test_hub(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::client_mgr::TunnelClientHub;
    use tokio::sync::watch;
    use tunnel_core::localapi::OverlayView;

    pub(crate) fn test_hub(dir: &Path) -> Arc<LocalServicesHub> {
        let vpn_dir = dir.join("vpn");
        std::fs::create_dir_all(&vpn_dir).unwrap();
        let vpn_service = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            vpn_dir,
            #[cfg(feature = "vpn-client")]
            None,
        );
        let quick_drop = QuickDropManager::new(
            dir.to_path_buf(),
            "507f1f77bcf86cd799439011".into(),
            "test-host".into(),
            String::new(),
            String::new(),
        );
        let clipboard = ClipboardSyncManager::new(
            dir.to_path_buf(),
            "507f1f77bcf86cd799439011".into(),
            "test-host".into(),
            String::new(),
            String::new(),
        );
        let (_tx, rx) = watch::channel(OverlayView::default());
        let forwards = LocalForwardsManager::new(TunnelClientHub::new("test".into()), rx);
        let safe_browser = SafeBrowserSessionManager::new();
        let handoff = Arc::new(HandoffManager::new("test-principal", 1));
        let session_stream = LocalSessionStreamHub::new(1);
        Arc::new(LocalServicesHub {
            vpn_service,
            quick_drop,
            clipboard,
            forwards,
            safe_browser,
            handoff,
            session_stream,
            account_transition_mu: std::sync::Mutex::new(()),
        })
    }

    #[tokio::test]
    async fn safe_browser_routes_are_strictly_desktop_only_and_excluded_from_web_ui_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());

        // Web-panel shared dispatcher (`dispatch_local_api`) MUST NOT expose Safe Browser routes!
        let (st_web, _) = dispatch_local_api(
            &hub,
            &Method::GET,
            "/api/local/safe-browser/exits",
            None,
            b"",
        )
        .await;
        assert_eq!(st_web, StatusCode::NOT_FOUND);

        // Authenticated Desktop-only loopback dispatcher serves `/api/local/safe-browser/*`.
        let desktop_res = dispatch_desktop_only_local_api(
            &hub,
            &Method::GET,
            "/api/local/safe-browser/exits",
            None,
            b"",
        )
        .await
        .expect("desktop-only dispatcher must handle safe-browser routes");
        #[cfg(feature = "vpn-client")]
        assert_eq!(desktop_res.0, StatusCode::OK);
        #[cfg(not(feature = "vpn-client"))]
        assert_eq!(desktop_res.0, StatusCode::SERVICE_UNAVAILABLE);

        let missing = dispatch_desktop_only_local_api(
            &hub,
            &Method::GET,
            "/api/local/safe-browser/sessions/sb-missing",
            None,
            b"",
        )
        .await
        .unwrap();
        assert_eq!(missing.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn maps_typed_domain_errors_and_guards_power_wol_and_game_fec() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());

        // 1. Missing quick-drop transfer -> 404 NOT_FOUND (not 400!)
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/quick-drop/respond",
            None,
            br#"{"transfer_id":"missing","accept":true}"#,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // 2. Oversized quick-drop text -> 413 PAYLOAD_TOO_LARGE
        let big_txt = "x".repeat(meshharbor_node_core::quick_drop::QUICK_DROP_MAX_TEXT_BYTES + 1);
        let send_body = serde_json::to_vec(&serde_json::json!({
            "target_device_id": "507f1f77bcf86cd799439022",
            "kind": "text",
            "text": big_txt,
        }))
        .unwrap();
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/quick-drop/send",
            None,
            &send_body,
        )
        .await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

        // 3. POST /api/local/power requires confirm: true -> 400 otherwise
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/power",
            None,
            br#"{"action":"reboot","confirm":false}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/power",
            None,
            br#"{"action":"destroy","confirm":true}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 4. POST /api/local/wol/send rejects non-standard port & invalid MAC with 400
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/wol/send",
            None,
            br#"{"mac":"aa:bb:cc:dd:ee:ff","broadcast_ip":"127.0.0.1","port":80}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/wol/send",
            None,
            br#"{"mac":"00:00:00:00:00:00","port":9}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 5. Game Boost FEC mode roundtrip on PUT /api/local/vpn/game-boost
        let (st, val) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/vpn/game-boost",
            None,
            br#"{"enabled":false,"active_preset_id":"cs2","region":"jp","fec_mode":{"mode":"xor_parity","group_size":4}}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(val["fec_mode"]["mode"], "xor_parity");
        assert_eq!(val["fec_mode"]["group_size"], 4);
        assert!(val["telemetry"].get("raw_loss_pct").is_some());
        assert!(val["telemetry"].get("effective_loss_pct").is_some());
        assert!(val["telemetry"].get("fec_recovered_packets").is_some());

        // Invalid FEC group_size -> 400
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/vpn/game-boost",
            None,
            br#"{"enabled":false,"active_preset_id":"cs2","region":"jp","fec_mode":{"mode":"xor_parity","group_size":99}}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 6. Audit A R4-P1-02: GET /api/local/quick-drop/status/{transfer_id} -> 404 unknown, 200 live!
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::GET,
            "/api/local/quick-drop/status/unknown-transfer-id",
            None,
            b"",
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let dl = dir.path().join("downloads");
        std::fs::create_dir_all(&dl).unwrap();
        let mut qcfg = hub.quick_drop.get_config();
        qcfg.download_dir = dl.to_string_lossy().to_string();
        hub.quick_drop.update_config(qcfg).unwrap();

        let payload = b"local api quick-drop status check";
        let sha = hex::encode(Sha256::digest(payload));
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload);
        hub.quick_drop
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": "qd-live-status-1",
                "kind": "file",
                "file_name": "hello.txt",
                "is_own_device": true,
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": b64,
            }))
            .unwrap();
        let (st, status_json) = dispatch_local_api(
            &hub,
            &Method::GET,
            "/api/local/quick-drop/status/qd-live-status-1",
            None,
            b"",
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{status_json}");
        assert_eq!(status_json["ok"], true);
        assert_eq!(status_json["transfer_id"], "qd-live-status-1");
        assert_eq!(status_json["status"], "completed");
        assert_eq!(status_json["bytes_sent"], payload.len());
        assert_eq!(status_json["bytes_total"], payload.len());
        assert!(status_json["saved_path"].as_str().is_some());

        // 7. SOTA #3: GET /api/local/wol/interfaces returns structured LAN interface list
        let (st, wol_json) = dispatch_local_api(
            &hub,
            &Method::GET,
            "/api/local/wol/interfaces",
            None,
            b"",
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{wol_json}");
        assert_eq!(wol_json["ok"], true);
        assert!(wol_json["interfaces"].is_array());
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn router_lan_policy_and_shellcrash_preview_endpoints_work_readonly() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());

        let (st, val) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/router/lan-policy",
            None,
            br#"{
                "rules": [{
                    "mac": "aa:bb:cc:dd:ee:11",
                    "ip": "192.168.1.50",
                    "label": "PS5",
                    "kind": "ps5",
                    "action": { "type": "group", "name": "HK-Gaming" },
                    "enabled": true
                }]
            }"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{val}");
        assert_eq!(val["active_rule_count"], 1);
        assert_eq!(val["full_cone_supported"], false);
        assert_eq!(val["nat_cone_mode"], "persistent_snat_fallback");

        let (st, preview) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/router/shellcrash-preview",
            None,
            r#"{
                "others_yaml": "tls-fallback:\n  enable: true\n  profiles:\n    \"🐟 漏网之鱼\":\n      mode: direct-race-proxies\n",
                "rules_yaml": "rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n"
            }"#
            .as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{preview}");
        assert_eq!(preview["read_only"], true);
    }

    #[tokio::test]
    async fn game_boost_sota_standalone_dual_selector_rs_parity_and_real_probe_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());

        // 1. PUT full SOTA dual-selector + RS(4,2) config with daily VPN completely OFF!
        let put_body = serde_json::to_vec(&serde_json::json!({
            "enabled": true,
            "standalone_without_vpn": true,
            "active_preset_id": "valorant",
            "entry_mode": "manual",
            "primary_entry_id": "po0-gz",
            "backup_entry_id": "tencent-sh",
            "dual_path_enabled": true,
            "exit_region": "jp",
            "exit_node_id": "jp-tokyo-01",
            "pin_during_match": true,
            "fec_policy": "rs_parity",
            "rs_k": 4,
            "rs_r": 2,
            "custom_processes": ["VALORANT-Win64-Shipping.exe"],
            "custom_cidrs": ["162.249.72.0/21"]
        }))
        .unwrap();
        let (st, val) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/vpn/game-boost",
            None,
            &put_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{val}");
        assert_eq!(val["enabled"], true);
        assert_eq!(val["engine_mode"], "pure_rust_native");
        assert_eq!(val["entry_mode"], "manual");
        assert_eq!(val["primary_entry_id"], "po0-gz");
        assert_eq!(val["backup_entry_id"], "tencent-sh");
        assert_eq!(val["exit_region"], "jp");
        assert_eq!(val["exit_node_id"], "jp-tokyo-01");
        assert_eq!(val["pin_during_match"], true);
        assert_eq!(val["fec_policy"], "rs_parity");
        assert_eq!(val["rs_k"], 4);
        assert_eq!(val["rs_r"], 2);
        assert_eq!(val["telemetry"]["fec_mode_active"], "rs_parity(4,2)");
        assert!(val["telemetry"]["local_udp_endpoint"].as_str().is_some());

        // 2. GET persists dual-selector + RS(4,2) + live standalone endpoint!
        let (st, got) =
            dispatch_local_api(&hub, &Method::GET, "/api/local/vpn/game-boost", None, b"").await;
        assert_eq!(st, StatusCode::OK, "{got}");
        assert_eq!(got["primary_entry_id"], "po0-gz");
        assert_eq!(got["backup_entry_id"], "tencent-sh");
        assert_eq!(got["exit_node_id"], "jp-tokyo-01");
        assert_eq!(got["fec_policy"], "rs_parity");
        assert_eq!(got["engine_mode"], "pure_rust_native");

        // 3. POST /api/local/vpn/game-boost/probe executes real UDP echo against live loopback responder
        let local_udp = got["telemetry"]["local_udp_endpoint"]
            .as_str()
            .unwrap()
            .to_string();
        let probe_body = serde_json::to_vec(&serde_json::json!({
            "udp_target": local_udp,
            "probe_count": 5,
            "timeout_ms": 250,
            "skip_default_stun": true
        }))
        .unwrap();
        let (st, probe_res) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/vpn/game-boost/probe",
            None,
            &probe_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{probe_res}");
        #[cfg(feature = "vpn-client")]
        {
            assert_eq!(probe_res["ok"], true);
            assert_eq!(probe_res["udp_echo_measured"], true);
            assert!(probe_res["telemetry"]["rtt_ms"].as_f64().is_some());
            assert!(probe_res["telemetry"]["jitter_ms"].as_f64().is_some());
            assert!(probe_res["telemetry"]["game_score"].as_f64().is_some());
        }
        #[cfg(not(feature = "vpn-client"))]
        {
            assert_eq!(probe_res["ok"], false);
        }

        // 4. Reject invalid RS parameters, identical primary/backup manual entries, AND wrong-typed JSON with 400 (`P1-09`)
        for bad_body in [
            br#"{"enabled":true,"fec_policy":"rs_parity","rs_k":4,"rs_r":9}"#.as_slice(),
            br#"{"enabled":true,"entry_mode":"manual","primary_entry_id":"po0-gz","backup_entry_id":"po0-gz"}"#,
            br#"{"enabled":"true"}"#,
            br#"{"enabled":true,"rs_k":-1}"#,
            br#"{"enabled":true,"custom_processes":["cs2.exe",123]}"#,
        ] {
            let (st, _) = dispatch_local_api(
                &hub,
                &Method::PUT,
                "/api/local/vpn/game-boost",
                None,
                bad_body,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
        }

        // 5. Legacy `target_proxy` with `/` preserved & clearing exit clears BOTH (`P1-10`)
        let (st, slash_val) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/vpn/game-boost",
            None,
            br#"{"enabled":true,"region":"hk","target_proxy":"HK/Gaming-01"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{slash_val}");
        assert_eq!(slash_val["region"], "hk");
        assert_eq!(slash_val["exit_region"], "hk");
        assert_eq!(slash_val["target_proxy"], "HK/Gaming-01");
        assert!(slash_val["exit_node_id"].is_null());

        let (st, cleared_val) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/vpn/game-boost",
            None,
            br#"{"enabled":true,"exit_region":"sg","exit_node_id":null,"target_proxy":null}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cleared_val}");
        assert!(cleared_val["exit_node_id"].is_null());
        assert!(cleared_val["target_proxy"].is_null());

        // Single atomic store: zero split `game-boost-sota.json` file (`P1-08`)
        assert!(!hub.vpn_service.vpn_data_dir().join("game-boost-sota.json").exists());

        // 6. Probe without configured/selected endpoint MUST NOT fall back to loopback (`P1-07`)
        let (st, no_target_probe) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/vpn/game-boost/probe",
            None,
            br#"{"skip_default_stun":true}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{no_target_probe}");
        assert_eq!(no_target_probe["ok"], false);
        assert_eq!(no_target_probe["udp_echo_measured"], false);
        assert!(no_target_probe["telemetry"]["rtt_ms"].is_null());

        // 7. Permanent shutdown prevents delayed GET from restarting adapter (`P1-04`)
        let rt = crate::vpn::game_udp::GameAccelRuntime::for_data_dir(hub.vpn_service.vpn_data_dir());
        rt.shutdown().await;
        let (st, after_shutdown) =
            dispatch_local_api(&hub, &Method::GET, "/api/local/vpn/game-boost", None, b"").await;
        assert_eq!(st, StatusCode::OK, "{after_shutdown}");
        assert_eq!(after_shutdown["engine_mode"], "stopped");
        assert!(after_shutdown["telemetry"]["local_udp_endpoint"].is_null());
    }

    #[tokio::test]
    async fn game_boost_concurrent_probe_and_disable_put_never_reapplies_stale_enabled_config() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());

        // 1. Enable Game Boost first.
        let (st, enabled_val) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/vpn/game-boost",
            None,
            br#"{"enabled":true,"standalone_without_vpn":true,"fec_policy":"rs_parity","rs_k":4,"rs_r":2}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{enabled_val}");
        assert_eq!(enabled_val["engine_mode"], "pure_rust_native");

        // 2. Launch a slow blackhole probe (200ms timeout) concurrently with a newer disable PUT!
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let probe_body = serde_json::to_vec(&serde_json::json!({
            "udp_target": blackhole_addr.to_string(),
            "probe_count": 2,
            "timeout_ms": 120,
            "skip_default_stun": true
        }))
        .unwrap();

        let hub_probe = Arc::clone(&hub);
        let hub_disable = Arc::clone(&hub);
        let probe_task = tokio::spawn(async move {
            dispatch_local_api(
                &hub_probe,
                &Method::POST,
                "/api/local/vpn/game-boost/probe",
                None,
                &probe_body,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let disable_task = tokio::spawn(async move {
            dispatch_local_api(
                &hub_disable,
                &Method::PUT,
                "/api/local/vpn/game-boost",
                None,
                br#"{"enabled":false,"standalone_without_vpn":true}"#,
            )
            .await
        });

        let (probe_res, dis_res) = tokio::join!(probe_task, disable_task);
        let (probe_st, _) = probe_res.unwrap();
        let (dis_st, dis_val) = dis_res.unwrap();
        assert_eq!(probe_st, StatusCode::OK);
        assert_eq!(dis_st, StatusCode::OK, "{dis_val}");
        assert_eq!(dis_val["enabled"], false);
        assert_eq!(dis_val["engine_mode"], "stopped");

        // Final runtime state MUST remain stopped — probe completion MUST NOT re-enable it (`P1-04`)!
        let rt = crate::vpn::game_udp::GameAccelRuntime::for_data_dir(hub.vpn_service.vpn_data_dir());
        let snap = rt.telemetry_snapshot();
        assert_eq!(snap.engine_mode, "stopped");
        assert!(snap.local_udp_endpoint.is_none());
        assert!(snap.active_primary_entry.is_none());
        assert!(snap.active_exit_node.is_none());

        // 3. Stale config_gen reconcile call MUST be rejected by monotonic config_gen fence (`P1-04`)!
        let stale_gen = crate::vpn::game_boost::current_game_boost_config_gen(
            hub.vpn_service.vpn_data_dir(),
        )
        .saturating_sub(1);
        let stale_enabled = crate::vpn::game_udp::GameAccelRuntimeConfig {
            enabled: true,
            standalone_without_vpn: true,
            ..Default::default()
        };
        let after_stale = rt
            .reconcile_at_config_gen(Some(stale_gen), stale_enabled, false, &[], &[])
            .await
            .unwrap();
        assert_eq!(after_stale.engine_mode, "stopped");
        assert!(after_stale.local_udp_endpoint.is_none());

        // 4. Verify rollback error formatting surfaces BOTH persistence and runtime rollback failures (`P1-08`)!
        let msg = format_game_boost_rollback_error(
            &anyhow::anyhow!("adapter bind failed"),
            Err(DeviceVpnServiceError::Persistence("disk full".into())),
            Err(anyhow::anyhow!("runtime restart failed")),
        );
        assert!(msg.contains("adapter bind failed"));
        assert!(msg.contains("persisted config rollback failed"));
        assert!(msg.contains("disk full"));
        assert!(msg.contains("runtime rollback failed"));
        assert!(msg.contains("runtime restart failed"));

        // 5. Verify P1-09 & P1-10 HTTP 400 / clearing contracts end-to-end
        for bad_null_or_ws in [
            br#"{"enabled":null}"#.as_slice(),
            br#"{"rs_k":null}"#,
            br#"{"primary_entry_id":"po0-gz\n"}"#,
            br#"{"custom_processes":[" cs2.exe"]}"#,
        ] {
            let (st, _) = dispatch_local_api(
                &hub,
                &Method::PUT,
                "/api/local/vpn/game-boost",
                None,
                bad_null_or_ws,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
        }

        // Clearing exit_node_id clears stale target_proxy too (`P1-10`)
        let (st, cleared) = dispatch_local_api(
            &hub,
            &Method::PUT,
            "/api/local/vpn/game-boost",
            None,
            br#"{"enabled":false,"exit_region":"sg","exit_node_id":null,"target_proxy":"HK/Stale-01"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cleared}");
        assert!(cleared["exit_node_id"].is_null());
        assert!(cleared["target_proxy"].is_null());

        rt.shutdown().await;
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    struct LiveTestSessionGuard {
        sid: meshharbor_node_core::pty_resume::SessionId,
        key: SessionKey,
        host_task: tokio::task::JoinHandle<Result<(), String>>,
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    impl Drop for LiveTestSessionGuard {
        fn drop(&mut self) {
            crate::ssh_persist::unregister_test_session_entry(self.sid);
            self.host_task.abort();
        }
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    async fn spawn_live_test_session_for_local_api(
        dir: &Path,
        command: &str,
    ) -> LiveTestSessionGuard {
        use meshharbor_node_core::pty_resume::{
            DEFAULT_RING_BYTES, RunAsDescriptor, SessionDescriptor, SessionId, SessionMode,
            ipc::{IpcFrame, SpawnSpec},
            now_unix_ms,
        };
        use crate::ssh_persist::{SessionEntry, SpawnV2Options};
        use crate::ssh_pty_host::{HOST_IPC_MAX_V2, HostBootstrapMeta};

        let sid = SessionId::generate();
        let agent_oid = meshharbor_id::ObjectId::new();
        let now = now_unix_ms();
        let desc = SessionDescriptor {
            sid,
            org_id: "local".into(),
            agent_id: agent_oid.to_hex(),
            principal: "local".into(),
            grant_id: None,
            client_key_fp: "test-local-fp".into(),
            host_key_fp: "test-host-fp".into(),
            run_as: RunAsDescriptor::Daemon,
            mode: SessionMode::Pty,
            cmd_digest: None,
            created_ms: now,
            deadline_ms: now + 600_000,
            detach_ttl_ms: 600_000,
            orphan_ttl_ms: 600_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "test".into(),
            epoch: 1,
        };
        let sessions_dir = dir.join("sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        let endpoint = sessions_dir
            .join(format!("{}.sock", sid.to_hex()))
            .to_string_lossy()
            .into_owned();
        let desc_json = serde_json::to_vec(&desc).unwrap();
        let host_incarnation = Uuid::new_v4();
        let meta = HostBootstrapMeta {
            endpoint: endpoint.clone(),
            descriptor_json: desc_json.clone(),
            seal: [0u8; 32],
            scope_unit: None,
            job_name: None,
            allowed_uid: Some(unsafe { libc::geteuid() }),
            allowed_sid: None,
            resume_secret: Some([0x42u8; 32]),
            sessions_dir: Some(sessions_dir),
            v2_ttl: None,
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: Some(host_incarnation),
            windows_staging_fallback: None,
            record_opt_out: true,
            recording_dir: None,
            local_recording_blob_budget_bytes: 0,
            recording_session_cap_bytes: None,
        };
        let host_task = tokio::spawn(crate::ssh_pty_host::run_host_for_test(meta));

        let mut stream = loop {
            match tokio::net::UnixStream::connect(&endpoint).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        };
        let hello = match IpcFrame::read_from(&mut stream).await.unwrap() {
            Some(IpcFrame::HostHello(h)) => h,
            other => panic!("expected HostHello, got {other:?}"),
        };
        let spec = SpawnSpec {
            mode: SessionMode::Pty,
            command: Some(command.to_string()),
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            run_as: RunAsDescriptor::Daemon,
            env: Vec::new(),
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        IpcFrame::Spawn(spec).write_to(&mut stream).await.unwrap();
        let child_pid = match IpcFrame::read_from(&mut stream).await.unwrap() {
            Some(IpcFrame::Spawned(s)) => Some(s.child_pid),
            other => panic!("expected Spawned, got {other:?}"),
        };
        drop(stream);

        let actual_incarnation = hello.host_incarnation.unwrap_or(host_incarnation);
        let v2_meta = crate::ssh_persist::catalog_ops::build_session_metadata(
            &desc,
            &hello.persist,
            false,
            DEFAULT_RING_BYTES as u32,
            &SpawnV2Options::default(),
            None,
        );
        let entry = SessionEntry {
            sid,
            host_incarnation: actual_incarnation,
            endpoint,
            descriptor: desc,
            descriptor_json: desc_json,
            seal: [0u8; 32],
            persist: hello.persist.clone(),
            persistence_caps: crate::ssh_persist::fallback_persistence_caps(&hello.persist),
            host_supports_resize_px: true,
            host_supports_v2: hello.ipc_max >= HOST_IPC_MAX_V2,
            scope_unit: None,
            job_name: None,
            child_pid,
            attached: false,
            attach_gen: 0,
            last_detached_ms: now,
            revoking: false,
            failed_revoke: false,
            meta: v2_meta,
        };
        crate::ssh_persist::register_test_session_entry(entry);
        LiveTestSessionGuard {
            sid,
            key: SessionKey {
                agent_id: agent_oid,
                session_id: Uuid::from_bytes(sid.0),
                host_incarnation: actual_incarnation,
            },
            host_task,
        }
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn handoff_http_endpoints_enforce_single_claim_auth_expiry_and_300s_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        // Disable PTY echo so writing real input `x` does not echo extra output bytes
        // into the deterministic 8-byte credit window test below.
        let live = spawn_live_test_session_for_local_api(
            dir.path(),
            "stty -echo 2>/dev/null; exec sleep 30",
        )
        .await;
        let session_key = live.key;
        let t0 = handoff_now_unix_ms();

        // 0. Attach an incumbent writer via POST /api/local/session/control so the real
        //    target `ssh-pty-host` SessionArbiter mints authoritative writer_gen = 1!
        let attach_body = serde_json::to_vec(&serde_json::json!({
            "session_id": session_key.session_id,
            "agent_id": session_key.agent_id.to_hex(),
            "host_incarnation": session_key.host_incarnation,
            "action": "attach",
        }))
        .unwrap();
        let (st, attached) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &attach_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{attached}");
        assert_eq!(attached["ok"], true);
        assert_eq!(attached["writer_gen"], 1);

        // 1. POST /api/local/session/handoff -> CreateHandoff expecting writer_gen = 1
        let create_body = serde_json::to_vec(&serde_json::json!({
            "session_key": session_key,
            "expected_writer_gen": 1,
            "now_ms": t0,
        }))
        .unwrap();
        let (st, created) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/handoff",
            None,
            &create_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{created}");
        let handoff_id = created["handoff_id"].as_str().unwrap().to_string();

        // 2. Wrong account_epoch or wrong principal_id -> 403 Forbidden
        let bad_epoch_body = serde_json::to_vec(&serde_json::json!({
            "recipient_pid": 5555,
            "account_epoch": 999,
            "now_ms": t0 + 500,
        }))
        .unwrap();
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{handoff_id}/claim"),
            None,
            &bad_epoch_body,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 3. First claim succeeds -> Prepared { recipient_binding_id, recipient_pid }
        let claim_body = serde_json::to_vec(&serde_json::json!({
            "recipient_pid": 5555,
            "now_ms": t0 + 1_000,
        }))
        .unwrap();
        let (st, claimed) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{handoff_id}/claim"),
            None,
            &claim_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{claimed}");
        let rbid = claimed["transaction"]["state"]["recipient_binding_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 4. Second claim gets 409 Conflict (already_claimed)!
        let (st, dup) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{handoff_id}/claim"),
            None,
            &claim_body,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{dup}");
        assert_eq!(dup["code"], "already_claimed");

        // 4b. Client-supplied `new_writer_gen` override MUST be rejected (`P1 #3`)!
        let spoofed_commit = serde_json::to_vec(&serde_json::json!({
            "recipient_binding_id": rbid,
            "new_writer_gen": 999,
            "now_ms": t0 + 1_500,
        }))
        .unwrap();
        let (st, spoof_resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{handoff_id}/commit"),
            None,
            &spoofed_commit,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "client-selected new_writer_gen override must be rejected: {spoof_resp}"
        );

        // 5. Commit consumes exact recipient_binding_id on REAL target `ssh-pty-host`
        //    SessionArbiter -> returns host-minted authoritative `new_writer_gen: 2`!
        let commit_body = serde_json::to_vec(&serde_json::json!({
            "recipient_binding_id": rbid,
            "now_ms": t0 + 2_000,
        }))
        .unwrap();
        let (st, committed) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{handoff_id}/commit"),
            None,
            &commit_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{committed}");
        assert_eq!(committed["transaction"]["state"]["state"], "committed");
        assert_eq!(committed["transaction"]["state"]["new_writer_gen"], 2);

        // Verify the live host's arbiter really transitioned to writer_gen = 2!
        let status_body = serde_json::to_vec(&serde_json::json!({
            "session_id": session_key.session_id,
            "agent_id": session_key.agent_id.to_hex(),
            "host_incarnation": session_key.host_incarnation,
            "action": "query_status",
        }))
        .unwrap();
        let (st, qstatus) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &status_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{qstatus}");
        assert_eq!(qstatus["writer_gen"], 2);

        // 6. GET /api/local/session/handoff/{id} retains terminal outcome 250s later!
        let (st, queried) = dispatch_local_api(
            &hub,
            &Method::GET,
            &format!("/api/local/session/handoff/{handoff_id}"),
            Some(&format!("now_ms={}", t0 + 250_000)),
            b"",
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{queried}");
        assert_eq!(queried["transaction"]["state"]["state"], "committed");
        assert_eq!(queried["transaction"]["state"]["new_writer_gen"], 2);

        // 7. Expired prepare_ttl returns 410 Gone!
        let (st, exp_created) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/handoff",
            None,
            &create_body,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let exp_id = exp_created["handoff_id"].as_str().unwrap();
        let late_claim = serde_json::to_vec(&serde_json::json!({
            "recipient_pid": 6666,
            "now_ms": t0 + 35_000,
        }))
        .unwrap();
        let (st, exp_res) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{exp_id}/claim"),
            None,
            &late_claim,
        )
        .await;
        assert_eq!(st, StatusCode::GONE, "{exp_res}");
        assert_eq!(exp_res["code"], "expired");
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn dedicated_local_binary_session_stream_enforces_credits_fencing_and_barrier() {
        use crate::ssh_persist::local_stream::LocalStreamBackendEvent;
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tunnel_core::localapi::session_stream::{
            ClientFenceAction, ClientStreamFence, SessionStreamControl, SessionStreamFrame,
            SessionStreamFrameKind, SessionStreamHello, SessionStreamRole, SnapshotBarrierPayload,
        };

        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        // Disable PTY echo so writing real input `x` does not echo extra output bytes
        // into the deterministic 8-byte credit window test below.
        let live = spawn_live_test_session_for_local_api(
            dir.path(),
            "stty -echo 2>/dev/null; exec sleep 30",
        )
        .await;
        let session_id = live.key.session_id;
        let host_incarnation = live.key.host_incarnation;

        // Spawn an ephemeral authenticated loopback HTTP+upgrade server.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = Arc::new("test-local-stream-bearer-token".to_string());
        let hub_srv = Arc::clone(&hub);
        let tok_srv = Arc::clone(&token);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let h = Arc::clone(&hub_srv);
                let t = Arc::clone(&tok_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hc = Arc::clone(&h);
                        let tc = Arc::clone(&t);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_authenticated_local_request(hc, &tc, req).await,
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await;
                });
            }
        });

        let url = format!("ws://127.0.0.1:{}/api/local/session/stream", addr.port());
        let mut req = url.into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
        );
        let (mut ws, resp) = tokio_tungstenite::connect_async(req)
            .await
            .expect("connect dedicated binary session stream");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers()
                .get("x-accel-buffering")
                .and_then(|v| v.to_str().ok()),
            Some("no")
        );

        let stream_id = Uuid::new_v4();
        let mut client_fence = ClientStreamFence::new(1, stream_id);

        // Send Hello bound to the REAL live `ssh-pty-host` with tight 8-byte initial credit window.
        let hello = SessionStreamHello {
            agent_id: live.key.agent_id.to_hex(),
            session_id,
            host_incarnation,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 8,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id,
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        ws.send(Message::Binary(hello_frame.encode().unwrap().into()))
            .await
            .unwrap();

        // Expect Ready, followed by targeted LeaseGrant for this Writer stream (`Board A F14`).
        let Message::Binary(ready_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Ready");
        };
        let ready = SessionStreamFrame::decode(&ready_raw).unwrap();
        assert_eq!(ready.kind, SessionStreamFrameKind::Ready);

        let Message::Binary(lg_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary LeaseGrant Control frame");
        };
        let lg_frame = SessionStreamFrame::decode(&lg_raw).unwrap();
        match client_fence.accept_frame(lg_frame).unwrap() {
            ClientFenceAction::DeliverControl(cf) => {
                let ctrl: SessionStreamControl = serde_json::from_slice(&cf.payload).unwrap();
                assert!(
                    matches!(
                        ctrl,
                        SessionStreamControl::LeaseGrant {
                            writer_gen: 1,
                            binding_gen: 1,
                            confirmed_input_offset: 0,
                            ..
                        }
                    ),
                    "expected LeaseGrant(wg=1,bg=1,off=0), got {ctrl:?}"
                );
            }
            other => panic!("expected LeaseGrant DeliverControl, got {other:?}"),
        }

        // Publish 14 bytes of live output -> host emits ONLY first 8 bytes and pauses!
        hub.session_stream.publish_session_event(
            session_id,
            LocalStreamBackendEvent::Output {
                start_offset: 0,
                bytes: b"12345678ABCDEF".to_vec(),
            },
        );
        let Message::Binary(out1_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Output");
        };
        let out1 = SessionStreamFrame::decode(&out1_raw).unwrap();
        match client_fence.accept_frame(out1).unwrap() {
            ClientFenceAction::DeliverOutput {
                start_offset,
                bytes,
                ..
            } => {
                assert_eq!(start_offset, 0);
                assert_eq!(bytes, b"12345678");
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // While credits == 0, send real Input (written to REAL PTY!) + Control::Ping -> BOTH succeed!
        let input_f = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            stream_id,
            1,
            b"x".to_vec(),
        );
        ws.send(Message::Binary(input_f.encode().unwrap().into()))
            .await
            .unwrap();
        let Message::Binary(ack_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary InputAck");
        };
        let ack = SessionStreamFrame::decode(&ack_raw).unwrap();
        assert_eq!(ack.kind, SessionStreamFrameKind::InputAck);
        let (written_off, _, _) = ack.decode_input_ack().unwrap();
        assert_eq!(written_off, 1);

        let ping_f = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            1,
            stream_id,
            1,
            serde_json::to_vec(&SessionStreamControl::Ping { seq: 77 }).unwrap(),
        );
        ws.send(Message::Binary(ping_f.encode().unwrap().into()))
            .await
            .unwrap();
        let Message::Binary(pong_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Pong");
        };
        let pong = SessionStreamFrame::decode(&pong_raw).unwrap();
        assert_eq!(pong.kind, SessionStreamFrameKind::Control);
        assert_eq!(
            serde_json::from_slice::<SessionStreamControl>(&pong.payload).unwrap(),
            SessionStreamControl::Pong { seq: 77 }
        );

        // Now explicitly replenish 8 bytes -> remaining 6 bytes ("ABCDEF") arrive!
        let repl = client_fence.build_credit_replenish(8);
        ws.send(Message::Binary(repl.encode().unwrap().into()))
            .await
            .unwrap();
        let Message::Binary(out2_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Output part 2");
        };
        let out2 = SessionStreamFrame::decode(&out2_raw).unwrap();
        match client_fence.accept_frame(out2).unwrap() {
            ClientFenceAction::DeliverOutput {
                start_offset,
                bytes,
                ..
            } => {
                assert_eq!(start_offset, 8);
                assert_eq!(bytes, b"ABCDEF");
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // Push SnapshotBarrier -> client receives gen=2, acks atomically!
        hub.session_stream.publish_session_event(
            session_id,
            LocalStreamBackendEvent::SnapshotBarrier(SnapshotBarrierPayload {
                barrier_seq: 0,
                at_offset: 14,
                resize_seq: 1,
                cols: 120,
                rows: 40,
                degraded: false,
                state_b64: String::new(),
                parser_carry_b64: String::new(),
            }),
        );
        let Message::Binary(bar_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary SnapshotBarrier");
        };
        let bar = SessionStreamFrame::decode(&bar_raw).unwrap();
        let bar_ack = match client_fence.accept_frame(bar).unwrap() {
            ClientFenceAction::InstallSnapshotBarrier {
                output_generation,
                ack_frame,
                ..
            } => {
                assert_eq!(output_generation, 2);
                ack_frame
            }
            other => panic!("unexpected action: {other:?}"),
        };
        ws.send(Message::Binary(bar_ack.encode().unwrap().into()))
            .await
            .unwrap();

        // Create an in-flight handoff, then call `hub.on_account_transition` (`P1 #8`):
        // BOTH the active binary stream AND the pending handoff are immediately disposed!
        let auth_before = hub.handoff.current_auth();
        let tx = hub
            .handoff
            .create_handoff(&auth_before, live.key, 1, handoff_now_unix_ms())
            .unwrap();
        let new_epoch = hub.on_account_transition("new-account", "test_account_switch");
        assert_eq!(new_epoch, 2);

        let Message::Binary(close_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Close on account_epoch change");
        };
        let close_f = SessionStreamFrame::decode(&close_raw).unwrap();
        assert_eq!(close_f.kind, SessionStreamFrameKind::Close);
        assert_eq!(close_f.payload, b"account_epoch_changed");

        // Verify the prior-epoch handoff was aborted & old caller rejected!
        assert!(matches!(
            hub.handoff
                .query_status(tx.handoff_id, &auth_before, handoff_now_unix_ms()),
            Err(HandoffError::Unauthorized(_))
        ));

        srv.abort();
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn live_local_stream_pty_echo_and_backpressure_snapshot_barrier_resync() {
        use crate::ssh_persist::local_stream::LocalStreamBackendEvent;
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tunnel_core::localapi::session_stream::{
            ClientFenceAction, ClientStreamFence, MAX_HOST_PENDING_OUTPUT_BYTES,
            SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello, SessionStreamRole,
        };

        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        // Real PTY running `cat`: bytes written via `/api/local/session/stream` MUST reach the OS
        // PTY, trigger OS-confirmed `InputAck`, and echo back as real live `Output` frames (`P1 #2`).
        let live = spawn_live_test_session_for_local_api(dir.path(), "cat").await;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = Arc::new("test-live-pty-stream-token".to_string());
        let hub_srv = Arc::clone(&hub);
        let tok_srv = Arc::clone(&token);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let h = Arc::clone(&hub_srv);
                let t = Arc::clone(&tok_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hc = Arc::clone(&h);
                        let tc = Arc::clone(&t);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_authenticated_local_request(hc, &tc, req).await,
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await;
                });
            }
        });

        let url = format!("ws://127.0.0.1:{}/api/local/session/stream", addr.port());
        let mut req = url.clone().into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let stream_id = Uuid::new_v4();
        let mut fence = ClientStreamFence::new(1, stream_id);
        let hello = SessionStreamHello {
            agent_id: live.key.agent_id.to_hex(),
            session_id: live.key.session_id,
            host_incarnation: live.key.host_incarnation,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 64 * 1024,
            handoff_binding_id: None,
        };
        ws.send(Message::Binary(
            SessionStreamFrame::new(
                SessionStreamFrameKind::Hello,
                1,
                stream_id,
                1,
                serde_json::to_vec(&hello).unwrap(),
            )
            .encode()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        let Message::Binary(r_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(
            SessionStreamFrame::decode(&r_raw).unwrap().kind,
            SessionStreamFrameKind::Ready
        );

        // Send real input into `cat` PTY -> verify OS-confirmed InputAck AND live PTY output!
        let payload = b"MESHHARBOR_LIVE_PTY\n";
        ws.send(Message::Binary(
            SessionStreamFrame::new(
                SessionStreamFrameKind::Input,
                1,
                stream_id,
                1,
                payload.to_vec(),
            )
            .encode()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();

        let mut got_ack = false;
        let mut collected = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !(got_ack
            && collected
                .windows(b"MESHHARBOR_LIVE_PTY".len())
                .any(|w| w == b"MESHHARBOR_LIVE_PTY"))
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for OS InputAck + PTY echo; got_ack={got_ack}, out={:?}",
                String::from_utf8_lossy(&collected)
            );
            let msg = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let Message::Binary(raw) = msg else { continue };
            let f = SessionStreamFrame::decode(&raw).unwrap();
            match f.kind {
                SessionStreamFrameKind::InputAck => {
                    let (off, _, _) = f.decode_input_ack().unwrap();
                    assert_eq!(off, payload.len() as u64);
                    got_ack = true;
                }
                SessionStreamFrameKind::Output => {
                    if let ClientFenceAction::DeliverOutput { bytes, .. } =
                        fence.accept_frame(f).unwrap()
                    {
                        collected.extend_from_slice(&bytes);
                    }
                }
                _ => {}
            }
        }
        drop(ws);

        // Now verify P1 #14 backpressure escalation: open an observer stream with tiny 8-byte
        // credit window, stall without replenishing, overflow > MAX_HOST_PENDING_OUTPUT_BYTES,
        // and verify host emits an authoritative SnapshotBarrier bumping `output_generation`!
        let mut req2 = url.into_client_request().unwrap();
        req2.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
        );
        let (mut ws2, _) = tokio_tungstenite::connect_async(req2).await.unwrap();
        let stream_id2 = Uuid::new_v4();
        let hello2 = SessionStreamHello {
            agent_id: live.key.agent_id.to_hex(),
            session_id: live.key.session_id,
            host_incarnation: live.key.host_incarnation,
            role: SessionStreamRole::Observer,
            initial_credit_bytes: 8,
            handoff_binding_id: None,
        };
        ws2.send(Message::Binary(
            SessionStreamFrame::new(
                SessionStreamFrameKind::Hello,
                1,
                stream_id2,
                1,
                serde_json::to_vec(&hello2).unwrap(),
            )
            .encode()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();

        // Drain Ready + initial SnapshotBarrier (since session already emitted output) and ack it.
        let mut cur_gen = 1u64;
        let mut cur_offset = 0u64;
        let mut saw_ready = false;
        let init_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < init_deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(200), ws2.next()).await {
                Ok(Some(Ok(Message::Binary(raw)))) => {
                    let f = SessionStreamFrame::decode(&raw).unwrap();
                    if f.kind == SessionStreamFrameKind::Ready {
                        saw_ready = true;
                    } else if f.kind == SessionStreamFrameKind::SnapshotBarrier {
                        let p: tunnel_core::localapi::session_stream::SnapshotBarrierPayload =
                            serde_json::from_slice(&f.payload).unwrap();
                        cur_gen = f.output_generation;
                        cur_offset = p.at_offset;
                        let ack = SessionStreamFrame::snapshot_barrier_ack(
                            1,
                            stream_id2,
                            cur_gen,
                            p.barrier_seq,
                        );
                        ws2.send(Message::Binary(ack.encode().unwrap().into()))
                            .await
                            .unwrap();
                        break;
                    }
                }
                _ => {
                    if saw_ready {
                        break;
                    }
                }
            }
        }
        assert!(saw_ready);

        // Overflow pending queue (> 512 KiB) while client holds 0 credits: MUST trigger a fresh
        // SnapshotBarrier with `output_generation == cur_gen + 1` instead of silently dropping!
        let big_chunk = vec![b'Z'; MAX_HOST_PENDING_OUTPUT_BYTES + 64];
        hub.session_stream.publish_session_event(
            live.key.session_id,
            LocalStreamBackendEvent::Output {
                start_offset: cur_offset,
                bytes: big_chunk,
            },
        );
        let mut saw_resync_barrier = false;
        let bp_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < bp_deadline {
            let Ok(Some(Ok(Message::Binary(raw)))) =
                tokio::time::timeout(std::time::Duration::from_secs(2), ws2.next()).await
            else {
                break;
            };
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::SnapshotBarrier && f.output_generation > cur_gen {
                saw_resync_barrier = true;
                break;
            }
        }
        assert!(
            saw_resync_barrier,
            "backpressure overflow must trigger authoritative SnapshotBarrier with bumped output_generation (P1 #14)"
        );

        srv.abort();
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn local_session_open_and_control_enforce_account_epoch_and_route_to_live_arbiter() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        // Disable PTY echo so writing real input `x` does not echo extra output bytes
        // into the deterministic 8-byte credit window test below.
        let live = spawn_live_test_session_for_local_api(
            dir.path(),
            "stty -echo 2>/dev/null; exec sleep 30",
        )
        .await;

        // 1. `/api/local/session/open` enforces account_epoch (403) and geometry cap (400)!
        let bad_epoch_open = serde_json::to_vec(&serde_json::json!({
            "agent_id": live.key.agent_id.to_hex(),
            "account_epoch": 999,
        }))
        .unwrap();
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/open",
            None,
            &bad_epoch_open,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let bad_geom_open = serde_json::to_vec(&serde_json::json!({
            "agent_id": live.key.agent_id.to_hex(),
            "initial_cols": 9999,
            "initial_rows": 9999,
        }))
        .unwrap();
        let (st, geom_resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/open",
            None,
            &bad_geom_open,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{geom_resp}");

        // 2. `/api/local/session/control` enforces account_epoch (403)!
        let bad_epoch_ctrl = serde_json::to_vec(&serde_json::json!({
            "session_id": live.key.session_id,
            "agent_id": live.key.agent_id.to_hex(),
            "host_incarnation": live.key.host_incarnation,
            "action": "attach",
            "account_epoch": 999,
        }))
        .unwrap();
        let (st, _) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &bad_epoch_ctrl,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 3. Attach -> QueryStatus -> Detach through live `ssh-pty-host` SessionArbiter!
        let attach_req = serde_json::to_vec(&serde_json::json!({
            "session_id": live.key.session_id,
            "agent_id": live.key.agent_id.to_hex(),
            "host_incarnation": live.key.host_incarnation,
            "action": "attach",
        }))
        .unwrap();
        let (st, attached) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &attach_req,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{attached}");
        assert_eq!(attached["ok"], true);
        assert_eq!(attached["status"], "active");
        let wg = attached["writer_gen"].as_u64().unwrap();
        let bg = attached["binding_gen"].as_u64().unwrap();
        let bid = attached["binding_id"].as_str().unwrap();

        // Second attach returns `writer_occupied` with conflict details!
        let (st, occ) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &attach_req,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{occ}");
        assert_eq!(occ["ok"], false);
        assert_eq!(occ["status"], "writer_occupied");
        assert_eq!(occ["conflict"]["writer_gen"], wg);

        // Detach with exact (writer_gen, binding_gen, binding_id) succeeds!
        let detach_req = serde_json::to_vec(&serde_json::json!({
            "session_id": live.key.session_id,
            "agent_id": live.key.agent_id.to_hex(),
            "host_incarnation": live.key.host_incarnation,
            "action": "detach",
            "writer_gen": wg,
            "binding_gen": bg,
            "binding_id": bid,
        }))
        .unwrap();
        let (st, detached) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &detach_req,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{detached}");
        assert_eq!(detached["ok"], true);
        assert_eq!(detached["status"], "detached");
    }

    #[cfg(feature = "ssh-server")]
    #[tokio::test]
    async fn remote_target_agent_open_and_control_fail_closed_502_never_spawn_locally() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let tenant_id = meshharbor_id::ObjectId::new().to_hex();
        let local_agent_id = meshharbor_id::ObjectId::new().to_hex();
        let remote_agent_id = meshharbor_id::ObjectId::new().to_hex();
        hub.session_stream.set_local_tenant_id(Some(tenant_id));
        hub.session_stream
            .set_local_agent_id(Some(local_agent_id.clone()));

        // Without a signed-in-account bound grant, remote Open/Control MUST fail closed 403!
        let open_body = serde_json::to_vec(&serde_json::json!({
            "agent_id": remote_agent_id,
            "command": "echo should_never_run_locally",
        }))
        .unwrap();
        let (st_no_grant, resp_no_grant) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/open",
            None,
            &open_body,
        )
        .await;
        assert_eq!(st_no_grant, StatusCode::FORBIDDEN, "{resp_no_grant}");
        assert_eq!(resp_no_grant["code"], "remote_session_grant_required");

        // Prepare + bind a user-authenticated remote grant -> now dialer is absent so
        // Open and Control MUST fail closed 502 `remote_target_unreachable` and NEVER spawn locally!
        let (prep_st, prep_resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/remote-grant/prepare",
            None,
            b"{}",
        )
        .await;
        assert_eq!(prep_st, StatusCode::OK, "{prep_resp}");
        let prep_id = prep_resp["prepare_id"].as_str().unwrap().to_string();
        let bind_body = serde_json::to_vec(&serde_json::json!({
            "prepare_id": prep_id,
            "target_agent_id": remote_agent_id,
            "grant_id": "g-unreachable-test",
            "expires_at_ms": handoff_now_unix_ms() + 120_000,
        }))
        .unwrap();
        let (bind_st, bind_resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/remote-grant/bind",
            None,
            &bind_body,
        )
        .await;
        assert_eq!(bind_st, StatusCode::OK, "{bind_resp}");

        let (st, resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/open",
            None,
            &open_body,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_GATEWAY, "{resp}");
        assert_eq!(resp["code"], "remote_target_unreachable");

        // Control targeting a DIFFERENT agent_id MUST ALSO fail closed 502!
        let ctrl_body = serde_json::to_vec(&serde_json::json!({
            "agent_id": remote_agent_id,
            "session_id": Uuid::new_v4(),
            "host_incarnation": Uuid::new_v4(),
            "action": "query_status",
        }))
        .unwrap();
        let (ctrl_st, ctrl_resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &ctrl_body,
        )
        .await;
        assert_eq!(ctrl_st, StatusCode::BAD_GATEWAY, "{ctrl_resp}");
        assert_eq!(ctrl_resp["code"], "remote_target_unreachable");
    }

    #[tokio::test]
    async fn account_epoch_disposal_fences_lease_cache_against_late_async_completions() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let captured_epoch = hub.session_stream.account_epoch();
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let lease = meshharbor_node_core::session::WriterLease {
            writer_id: Uuid::new_v4(),
            writer_gen: 7,
            binding_gen: 1,
            binding_id: Uuid::new_v4(),
            principal_id: "alice".to_string(),
            device_label: Some("desktop".to_string()),
            input_stream_id: Uuid::new_v4(),
            capability_token: meshharbor_node_core::session::OpaqueRevocableToken::new(
                "tok-epoch-test",
            ),
        };

        // Simulate account logout / switch while an async host IPC was in flight.
        let next_epoch = hub.on_account_transition("other-account", "test_logout");
        assert!(next_epoch > captured_epoch);

        // Late completion captured under the old epoch MUST be rejected and NEVER mutate new epoch!
        assert!(
            !hub.session_stream
                .record_local_writer_lease_if_epoch(captured_epoch, sid, inc, lease.clone()),
            "stale epoch lease write must be fenced out after account disposal"
        );
        assert!(
            !hub.session_stream
                .clear_local_writer_lease_if_epoch(captured_epoch, sid, inc),
            "stale epoch lease clear must be fenced out after account disposal"
        );
        // Active new epoch writes still succeed cleanly.
        assert!(
            hub.session_stream
                .record_local_writer_lease_if_epoch(next_epoch, sid, inc, lease)
        );
    }

    #[test]
    fn remote_quic_caller_authz_enforces_server_ssh_grants_signatures_nonces_and_account_isolation()
    {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, RemoteSessionGrant, sign_remote_session_grant_proof,
        };
        use crate::ssh_persist::session_transport::RemoteQuicCallerContext;
        use ring::signature::KeyPair as _;

        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let tenant = meshharbor_id::ObjectId::new();
        let other_tenant = meshharbor_id::ObjectId::new();
        let peer_agent = meshharbor_id::ObjectId::new();
        let unlisted_peer = meshharbor_id::ObjectId::new();

        let rng = ring::rand::SystemRandom::new();
        let gen_kp = || {
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let pub_str =
                crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref())
                    .unwrap();
            (pkcs8.as_ref().to_vec(), pub_str)
        };
        let (alice_sk, alice_pk) = gen_kp();
        let (bob_sk, bob_pk) = gen_kp();
        let (wrong_sk, _) = gen_kp();
        let future_exp = handoff_now_unix_ms() + 120_000;
        let past_exp = handoff_now_unix_ms().saturating_sub(5_000);

        hub.session_stream.set_local_tenant_id(Some(tenant.to_hex()));
        hub.session_stream.set_remote_ssh_enabled(true);
        hub.sync_initial_account("local-target-owner");
        // Advance target daemon's local epoch (completely independent of source daemon's epoch!).
        let target_epoch =
            hub.on_account_transition("local-target-owner", "target_independent_bump");
        assert!(target_epoch >= 2);

        let mk_ctx = |peer_tid, peer_aid, action: &str, gid: &str, sig: &str, nonce: &str| {
            RemoteQuicCallerContext {
                local_tenant_id: tenant,
                peer_tenant_id: peer_tid,
                peer_agent_id: peer_aid,
                action: action.to_string(),
                grant_id: gid.to_string(),
                grant_sig_b64: sig.to_string(),
                grant_nonce: nonce.to_string(),
            }
        };

        // 0. Unlisted overlay peer MUST FAIL CLOSED with 403 (`Board A N4`)!
        let p_unlisted =
            sign_remote_session_grant_proof(&alice_sk, "g-alice", unlisted_peer, tenant, "open", "n0")
                .unwrap();
        let (st, body) = verify_remote_session_caller(
            &hub,
            &mk_ctx(
                tenant,
                unlisted_peer,
                "open",
                &p_unlisted.grant_id,
                &p_unlisted.grant_sig_b64,
                &p_unlisted.grant_nonce,
            ),
        )
        .unwrap_err();
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "remote_peer_unauthorized");

        // Populate server-authenticated overlay peer network ACL for `peer_agent`.
        hub.session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: peer_agent,
                ssh_allowed: true,
            });

        // 1. Network-reachable peer WITHOUT a server-delivered SshGrant MUST BE REJECTED (403)!
        let p_no_grant =
            sign_remote_session_grant_proof(&alice_sk, "g-absent", peer_agent, tenant, "open", "n1")
                .unwrap();
        let (st, body) = verify_remote_session_caller(
            &hub,
            &mk_ctx(
                tenant,
                peer_agent,
                "open",
                &p_no_grant.grant_id,
                &p_no_grant.grant_sig_b64,
                &p_no_grant.grant_nonce,
            ),
        )
        .unwrap_err();
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "remote_grant_not_found");

        // Register server-delivered account grants on target daemon for Alice, Bob, and negative cases.
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-alice".into(),
                tenant_id: tenant,
                principal_id: "user-alice".into(),
                public_key: alice_pk.clone(),
                expires_at_ms: future_exp,
                resume_allowed: true,
                one_command: false,
            });
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-bob".into(),
                tenant_id: tenant,
                principal_id: "user-bob".into(),
                public_key: bob_pk,
                expires_at_ms: future_exp,
                resume_allowed: true,
                one_command: false,
            });
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-expired".into(),
                tenant_id: tenant,
                principal_id: "user-alice".into(),
                public_key: alice_pk.clone(),
                expires_at_ms: past_exp,
                resume_allowed: true,
                one_command: false,
            });
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-no-resume".into(),
                tenant_id: tenant,
                principal_id: "user-alice".into(),
                public_key: alice_pk.clone(),
                expires_at_ms: future_exp,
                resume_allowed: false,
                one_command: false,
            });
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-one-cmd".into(),
                tenant_id: tenant,
                principal_id: "user-alice".into(),
                public_key: alice_pk.clone(),
                expires_at_ms: future_exp,
                resume_allowed: true,
                one_command: true,
            });
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-other-tenant".into(),
                tenant_id: other_tenant,
                principal_id: "user-alice".into(),
                public_key: alice_pk,
                expires_at_ms: future_exp,
                resume_allowed: true,
                one_command: false,
            });

        // 2. Cross-tenant peer MUST be rejected with 403 remote_tenant_mismatch!
        let p_cross =
            sign_remote_session_grant_proof(&alice_sk, "g-alice", peer_agent, other_tenant, "open", "n2")
                .unwrap();
        let (st, body) = verify_remote_session_caller(
            &hub,
            &mk_ctx(
                other_tenant,
                peer_agent,
                "open",
                &p_cross.grant_id,
                &p_cross.grant_sig_b64,
                &p_cross.grant_nonce,
            ),
        )
        .unwrap_err();
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "remote_tenant_mismatch");

        // 3. Expired, wrong-tenant, resume_allowed=false, one_command=true, bad-sig MUST all return 403!
        for (gid, sk, nonce, expected_code) in [
            ("g-expired", &alice_sk, "n-exp", "remote_grant_expired"),
            ("g-other-tenant", &alice_sk, "n-ot", "remote_grant_tenant_mismatch"),
            ("g-no-resume", &alice_sk, "n-nr", "remote_grant_resume_forbidden"),
            ("g-one-cmd", &alice_sk, "n-oc", "remote_grant_one_command_forbidden"),
            ("g-alice", &wrong_sk, "n-bad", "remote_grant_signature_invalid"),
        ] {
            let p = sign_remote_session_grant_proof(sk, gid, peer_agent, tenant, "open", nonce)
                .unwrap();
            let (st, body) = verify_remote_session_caller(
                &hub,
                &mk_ctx(tenant, peer_agent, "open", &p.grant_id, &p.grant_sig_b64, &p.grant_nonce),
            )
            .unwrap_err();
            assert_eq!(st, StatusCode::FORBIDDEN, "grant {gid}");
            assert_eq!(body["code"], expected_code, "grant {gid}");
        }

        // 4. Disabled remote SSH MUST return 403 remote_ssh_disabled even with valid grant!
        let p_alice_open =
            sign_remote_session_grant_proof(&alice_sk, "g-alice", peer_agent, tenant, "open", "na1")
                .unwrap();
        hub.session_stream.set_remote_ssh_enabled(false);
        let (st, body) = verify_remote_session_caller(
            &hub,
            &mk_ctx(
                tenant,
                peer_agent,
                "open",
                &p_alice_open.grant_id,
                &p_alice_open.grant_sig_b64,
                &p_alice_open.grant_nonce,
            ),
        )
        .unwrap_err();
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "remote_ssh_disabled");

        // 5. Two DIFFERENT signed-in accounts (`user-alice` and `user-bob`) on the SAME controlling
        //    device (`peer_agent`) resolve to completely distinct server-verified `principal_id`s
        //    and independent Control Plane authorization decisions!
        hub.session_stream.set_remote_ssh_enabled(true);
        let resolved_alice = verify_remote_session_caller(
            &hub,
            &mk_ctx(
                tenant,
                peer_agent,
                "open",
                &p_alice_open.grant_id,
                &p_alice_open.grant_sig_b64,
                &p_alice_open.grant_nonce,
            ),
        )
        .unwrap();
        assert_eq!(resolved_alice.principal_id, "user-alice");
        assert_eq!(resolved_alice.account_epoch, target_epoch);

        // Replaying Alice's exact `(grant_id, nonce)` MUST be rejected with 403!
        let (st, body) = verify_remote_session_caller(
            &hub,
            &mk_ctx(
                tenant,
                peer_agent,
                "open",
                &p_alice_open.grant_id,
                &p_alice_open.grant_sig_b64,
                &p_alice_open.grant_nonce,
            ),
        )
        .unwrap_err();
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "remote_grant_nonce_replayed");

        // Bob on the EXACT SAME controlling device (`peer_agent`) resolves to `user-bob`!
        let p_bob_ctrl =
            sign_remote_session_grant_proof(&bob_sk, "g-bob", peer_agent, tenant, "control", "nb1")
                .unwrap();
        let resolved_bob = verify_remote_session_caller(
            &hub,
            &mk_ctx(
                tenant,
                peer_agent,
                "control",
                &p_bob_ctrl.grant_id,
                &p_bob_ctrl.grant_sig_b64,
                &p_bob_ctrl.grant_nonce,
            ),
        )
        .unwrap();
        assert_eq!(resolved_bob.principal_id, "user-bob");
        assert_ne!(resolved_bob.principal_id, resolved_alice.principal_id);
        assert_eq!(resolved_bob.account_epoch, target_epoch);
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn two_accounts_on_same_controlling_device_cannot_control_each_others_remote_sessions() {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, RemoteSessionGrant, sign_remote_session_grant_proof,
        };
        use crate::ssh_persist::session_transport::RemoteQuicCallerContext;
        use ring::signature::KeyPair as _;

        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let tenant = meshharbor_id::ObjectId::new();
        let peer_agent = meshharbor_id::ObjectId::new();
        let target_agent = meshharbor_id::ObjectId::new();
        hub.session_stream.set_local_tenant_id(Some(tenant.to_hex()));
        hub.session_stream
            .set_local_agent_id(Some(target_agent.to_hex()));
        hub.session_stream.set_remote_ssh_enabled(true);
        hub.session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: peer_agent,
                ssh_allowed: true,
            });

        let rng = ring::rand::SystemRandom::new();
        let gen_kp = || {
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let pub_str =
                crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref())
                    .unwrap();
            (pkcs8.as_ref().to_vec(), pub_str)
        };
        let (alice_sk, alice_pk) = gen_kp();
        let (bob_sk, bob_pk) = gen_kp();
        let exp = handoff_now_unix_ms() + 120_000;
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-alice-iso".into(),
                tenant_id: tenant,
                principal_id: "acct-alice".into(),
                public_key: alice_pk,
                expires_at_ms: exp,
                resume_allowed: true,
                one_command: false,
            });
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-bob-iso".into(),
                tenant_id: tenant,
                principal_id: "acct-bob".into(),
                public_key: bob_pk,
                expires_at_ms: exp,
                resume_allowed: true,
                one_command: false,
            });

        // Register a live session owned by `acct-alice`.
        let sid_uuid = Uuid::new_v4();
        let sid = meshharbor_node_core::pty_resume::SessionId(*sid_uuid.as_bytes());
        let inc = Uuid::new_v4();
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: tenant.to_hex(),
            agent_id: target_agent.to_hex(),
            principal: "acct-alice".into(),
            grant_id: Some("g-alice-iso".into()),
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            dir.path().join("unused.sock").to_string_lossy().into_owned(),
            desc,
        );

        let ctrl_body = serde_json::to_vec(&serde_json::json!({
            "agent_id": target_agent.to_hex(),
            "session_id": sid_uuid,
            "host_incarnation": inc,
            "action": "query_status",
        }))
        .unwrap();

        // Bob (on the SAME controlling device `peer_agent`) attempts to control Alice's session -> 403!
        let bob_proof = sign_remote_session_grant_proof(
            &bob_sk,
            "g-bob-iso",
            peer_agent,
            tenant,
            "control",
            "nonce-bob-iso",
        )
        .unwrap();
        let bob_ctx = RemoteQuicCallerContext {
            local_tenant_id: tenant,
            peer_tenant_id: tenant,
            peer_agent_id: peer_agent,
            action: "control".into(),
            grant_id: bob_proof.grant_id,
            grant_sig_b64: bob_proof.grant_sig_b64,
            grant_nonce: bob_proof.grant_nonce,
        };
        let (st, resp) =
            handle_local_session_control_inner(&hub, &ctrl_body, false, Some(&bob_ctx)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
        assert_eq!(resp["code"], "remote_session_forbidden");

        // Alice (on the same controlling device) passes principal ownership check (fails only on
        // unused mock socket connect, NEVER with 403 remote_session_forbidden!).
        let alice_proof = sign_remote_session_grant_proof(
            &alice_sk,
            "g-alice-iso",
            peer_agent,
            tenant,
            "control",
            "nonce-alice-iso",
        )
        .unwrap();
        let alice_ctx = RemoteQuicCallerContext {
            local_tenant_id: tenant,
            peer_tenant_id: tenant,
            peer_agent_id: peer_agent,
            action: "control".into(),
            grant_id: alice_proof.grant_id,
            grant_sig_b64: alice_proof.grant_sig_b64,
            grant_nonce: alice_proof.grant_nonce,
        };
        let (st_a, resp_a) =
            handle_local_session_control_inner(&hub, &ctrl_body, false, Some(&alice_ctx)).await;
        assert_ne!(
            st_a,
            StatusCode::FORBIDDEN,
            "Alice must be authorized for her own session; got {resp_a}"
        );

        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn web_watch_outer_snapshot_barrier_ack_and_web_takeover_resume_lease_work_end_to_end() {
        use base64::Engine as _;
        use meshharbor_remote_control::signaling::ClientMsg;
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind,
            SnapshotBarrierPayload,
        };

        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let live = spawn_live_test_session_for_local_api(
            dir.path(),
            "/bin/sh -c 'echo SNAP_INIT_LINE; cat'",
        )
        .await;
        // Let initial echo produce bytes so Watch receives a SnapshotBarrier.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        // Part A (`Board C #5`): Execute HTTP Steal to mint a writer lease, then open replacement
        // E2EE browser bridge passing `resume_lease = Some((binding_id, writer_gen, binding_gen))`!
        let steal_body = serde_json::to_vec(&serde_json::json!({
            "agent_id": live.key.agent_id.to_hex(),
            "session_id": live.key.session_id,
            "host_incarnation": live.key.host_incarnation,
            "action": "steal",
        }))
        .unwrap();
        let (st_st, st_resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &steal_body,
        )
        .await;
        assert_eq!(st_st, StatusCode::OK, "{st_resp}");
        let wg = st_resp["writer_gen"].as_u64().unwrap();
        let bg = st_resp["binding_gen"].as_u64().unwrap();
        let bid = Uuid::parse_str(st_resp["binding_id"].as_str().unwrap()).unwrap();

        let attach_stream_id = Uuid::new_v4();
        let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<ClientMsg>(128);
        let live_sid = live.key.session_id;
        let attach_bridge = tokio::spawn(async move {
            crate::ssh_persist::local_stream::run_remote_bridge_stream(
                attach_stream_id,
                live_sid,
                "attach".into(),
                "local".into(),
                64 * 1024,
                Some((bid, wg, bg)),
                in_rx,
                out_tx,
                None,
            )
            .await;
        });

        let (cli_hs_st, cli_hs) =
            crate::ssh_persist::e2ee::TestSessionStreamE2eeClient::begin_handshake().unwrap();
        in_tx
            .send(
                SessionStreamFrame::cipher_handshake(1, attach_stream_id, &cli_hs)
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .await
            .unwrap();
        let agent_hs_msg = tokio::time::timeout(std::time::Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let agent_hs_frame = match agent_hs_msg {
            ClientMsg::SshSessionStreamFrame { payload_b64, .. } => {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(payload_b64)
                    .unwrap();
                SessionStreamFrame::decode(&raw).unwrap()
            }
            other => panic!("expected agent CipherHandshake, got {other:?}"),
        };
        let mut attach_cipher =
            crate::ssh_persist::e2ee::TestSessionStreamE2eeClient::complete_handshake(
                cli_hs_st,
                &agent_hs_frame.decode_cipher_handshake().unwrap(),
                attach_stream_id,
                live_sid,
                "attach",
            )
            .unwrap();

        let mut granted_lease: Option<(u64, u64, Uuid)> = None;
        let mut got_input_ack = false;
        let mut saw_echo = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && !(got_input_ack && saw_echo) {
            let Ok(Some(msg)) =
                tokio::time::timeout(std::time::Duration::from_millis(400), out_rx.recv()).await
            else {
                continue;
            };
            if let ClientMsg::SshSessionStreamFrame { payload_b64, .. } = msg {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(payload_b64)
                    .unwrap();
                let outer = SessionStreamFrame::decode(&raw).unwrap();
                if outer.kind == SessionStreamFrameKind::CipherPayload {
                    let inner = attach_cipher.decrypt_agent_frame(&outer).unwrap();
                    match inner.kind {
                        SessionStreamFrameKind::Control => {
                            if let Ok(SessionStreamControl::LeaseGrant {
                                writer_gen,
                                binding_gen,
                                binding_id,
                                ..
                            }) = serde_json::from_slice::<SessionStreamControl>(&inner.payload)
                            {
                                assert_eq!(writer_gen, wg, "CommitReconnect must preserve writer_gen");
                                assert!(binding_gen > bg, "CommitReconnect must advance binding_gen");
                                granted_lease = Some((writer_gen, binding_gen, binding_id));
                                // Send Resize + real PTY Input over E2EE!
                                let resize_f = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Control,
                                    1,
                                    attach_stream_id,
                                    inner.output_generation,
                                    serde_json::to_vec(&SessionStreamControl::Resize {
                                        writer_gen,
                                        binding_gen,
                                        binding_id,
                                        resize_seq: 1,
                                        cols: 100,
                                        rows: 30,
                                    })
                                    .unwrap(),
                                );
                                in_tx
                                    .send(
                                        attach_cipher
                                            .encrypt_client_frame(&resize_f, 1)
                                            .unwrap()
                                            .encode()
                                            .unwrap(),
                                    )
                                    .await
                                    .unwrap();
                                let input_f = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Input,
                                    1,
                                    attach_stream_id,
                                    inner.output_generation,
                                    b"TAKEOVER_OK_TOKEN\n".to_vec(),
                                );
                                in_tx
                                    .send(
                                        attach_cipher
                                            .encrypt_client_frame(&input_f, 1)
                                            .unwrap()
                                            .encode()
                                            .unwrap(),
                                    )
                                    .await
                                    .unwrap();
                            }
                        }
                        SessionStreamFrameKind::SnapshotBarrier => {
                            let bp: SnapshotBarrierPayload =
                                serde_json::from_slice(&inner.payload).unwrap();
                            let ack = SessionStreamFrame::snapshot_barrier_ack(
                                inner.account_epoch,
                                attach_stream_id,
                                inner.output_generation,
                                bp.barrier_seq,
                            );
                            in_tx.send(ack.encode().unwrap()).await.unwrap();
                        }
                        SessionStreamFrameKind::InputAck => {
                            got_input_ack = true;
                        }
                        SessionStreamFrameKind::Output => {
                            let (_, bytes) = inner.decode_output().unwrap();
                            if bytes
                                .windows(b"TAKEOVER_OK_TOKEN".len())
                                .any(|w| w == b"TAKEOVER_OK_TOKEN")
                            {
                                saw_echo = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(
            granted_lease.is_some(),
            "replacement browser socket with resume_lease must receive LeaseGrant"
        );
        assert!(got_input_ack, "replacement writer socket must commit PTY input");
        assert!(saw_echo, "replacement writer socket must echo PTY input");

        // Part B (`Board B #6`, `Board C #6`): Open Watch stream on same session, acknowledge
        // encrypted SnapshotBarrier with OUTER unencrypted SnapshotBarrierAck, and verify live
        // output resumes cleanly while decrypted Input stays rejected!
        let watch_stream_id = Uuid::new_v4();
        let (w_in_tx, w_in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let (w_out_tx, mut w_out_rx) = tokio::sync::mpsc::channel::<ClientMsg>(128);
        let watch_bridge = tokio::spawn(async move {
            crate::ssh_persist::local_stream::run_remote_bridge_stream(
                watch_stream_id,
                live_sid,
                "watch".into(),
                "local".into(),
                64 * 1024,
                None,
                w_in_rx,
                w_out_tx,
                None,
            )
            .await;
        });
        let (w_hs_st, w_hs) =
            crate::ssh_persist::e2ee::TestSessionStreamE2eeClient::begin_handshake().unwrap();
        w_in_tx
            .send(
                SessionStreamFrame::cipher_handshake(1, watch_stream_id, &w_hs)
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .await
            .unwrap();
        let w_agent_hs_msg =
            tokio::time::timeout(std::time::Duration::from_secs(3), w_out_rx.recv())
                .await
                .unwrap()
                .unwrap();
        let w_agent_hs_frame = match w_agent_hs_msg {
            ClientMsg::SshSessionStreamFrame { payload_b64, .. } => {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(payload_b64)
                    .unwrap();
                SessionStreamFrame::decode(&raw).unwrap()
            }
            other => panic!("expected Watch agent CipherHandshake, got {other:?}"),
        };
        let mut watch_cipher =
            crate::ssh_persist::e2ee::TestSessionStreamE2eeClient::complete_handshake(
                w_hs_st,
                &w_agent_hs_frame.decode_cipher_handshake().unwrap(),
                watch_stream_id,
                live_sid,
                "watch",
            )
            .unwrap();

        let mut watch_saw_barrier = false;
        let mut watch_saw_live = false;
        let mut w_seen_kinds: Vec<String> = Vec::new();
        let w_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(6);
        while tokio::time::Instant::now() < w_deadline && !watch_saw_live {
            let msg = match tokio::time::timeout(
                std::time::Duration::from_millis(400),
                w_out_rx.recv(),
            )
            .await
            {
                Ok(Some(m)) => m,
                Ok(None) => {
                    panic!(
                        "Watch outbound channel closed unexpectedly (seen={w_seen_kinds:?})"
                    );
                }
                Err(_) => continue,
            };
            match msg {
                ClientMsg::SshSessionStreamClosed { reason, .. } => {
                    panic!("Watch stream closed unexpectedly before SnapshotBarrier: {reason} (seen={w_seen_kinds:?})");
                }
                ClientMsg::SshSessionStreamFrame { payload_b64, .. } => {
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(payload_b64)
                        .unwrap();
                    let outer = SessionStreamFrame::decode(&raw).unwrap();
                    if outer.kind == SessionStreamFrameKind::CipherPayload {
                        let inner = watch_cipher.decrypt_agent_frame(&outer).unwrap();
                        w_seen_kinds.push(format!("{:?}", inner.kind));
                        match inner.kind {
                            SessionStreamFrameKind::SnapshotBarrier => {
                                let bp: SnapshotBarrierPayload =
                                    serde_json::from_slice(&inner.payload).unwrap();
                                watch_saw_barrier = true;
                                // Send OUTER unencrypted SnapshotBarrierAck!
                                let ack = SessionStreamFrame::snapshot_barrier_ack(
                                    inner.account_epoch,
                                    watch_stream_id,
                                    inner.output_generation,
                                    bp.barrier_seq,
                                );
                                w_in_tx.send(ack.encode().unwrap()).await.unwrap();
                                // Trigger fresh output via the active writer so Watch proves post-barrier flow!
                                let ping_in = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Input,
                                    1,
                                    attach_stream_id,
                                    1,
                                    b"WATCH_LIVE_AFTER_ACK\n".to_vec(),
                                );
                                in_tx
                                    .send(
                                        attach_cipher
                                            .encrypt_client_frame(&ping_in, 1)
                                            .unwrap()
                                            .encode()
                                            .unwrap(),
                                    )
                                    .await
                                    .unwrap();
                            }
                            SessionStreamFrameKind::Output => {
                                let (_, bytes) = inner.decode_output().unwrap();
                                if bytes
                                    .windows(b"WATCH_LIVE_AFTER_ACK".len())
                                    .any(|w| w == b"WATCH_LIVE_AFTER_ACK")
                                {
                                    watch_saw_live = true;
                                }
                            }
                            SessionStreamFrameKind::Error => {
                                panic!(
                                    "Watch stream received unexpected Error: {}",
                                    String::from_utf8_lossy(&inner.payload)
                                );
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(watch_saw_barrier, "Watch stream must receive initial SnapshotBarrier");
        assert!(
            watch_saw_live,
            "outer SnapshotBarrierAck must unblock Watch stream so live output continues"
        );

        // Verify decrypted Input on Watch mode is STILL rejected!
        let bad_in = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            watch_stream_id,
            1,
            b"blocked\n".to_vec(),
        );
        w_in_tx
            .send(
                watch_cipher
                    .encrypt_client_frame(&bad_in, 1)
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut saw_ro_err = false;
        for _ in 0..10 {
            let Ok(Some(msg)) =
                tokio::time::timeout(std::time::Duration::from_millis(300), w_out_rx.recv()).await
            else {
                break;
            };
            if let ClientMsg::SshSessionStreamFrame { payload_b64, .. } = msg {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(payload_b64)
                    .unwrap();
                let outer = SessionStreamFrame::decode(&raw).unwrap();
                if outer.kind == SessionStreamFrameKind::CipherPayload {
                    let inner = watch_cipher.decrypt_agent_frame(&outer).unwrap();
                    if inner.kind == SessionStreamFrameKind::Error
                        && String::from_utf8_lossy(&inner.payload).contains("read-only")
                    {
                        saw_ro_err = true;
                        break;
                    }
                }
            }
        }
        assert!(saw_ro_err, "Watch mode must strictly reject decrypted Input");

        drop(w_in_tx);
        drop(in_tx);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), watch_bridge).await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), attach_bridge).await;
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn daemon_handoff_abort_confirms_host_tombstone_handles_commit_race_and_retries_ipc_failure()
    {
        use crate::ssh_pty_host::arbiter::{CallerIdentity, SessionArbiter};
        use crate::ssh_pty_host::{
            IPC_SESSION_CONTROL_RESP, IPC_SESSION_HANDOFF_CANCEL, IPC_SESSION_HANDOFF_CANCEL_RESP,
            IPC_SESSION_HANDOFF_COMMIT, IPC_SESSION_HANDOFF_QUERY, IPC_SESSION_HANDOFF_QUERY_RESP,
            SessionControlIpcResponse, SessionHandoffCancelIpcRequest,
            SessionHandoffCancelIpcResponse, SessionHandoffCommitIpcRequest,
            SessionHandoffQueryIpcRequest, SessionHandoffQueryIpcResponse,
        };
        use meshharbor_node_core::pty_resume::frame::{read_raw_frame, write_raw_frame};
        use meshharbor_node_core::pty_resume::ipc::{HostHelloFrame, HostState, IpcFrame};
        use meshharbor_node_core::pty_resume::{
            PersistStatus, RunAsDescriptor, SessionDescriptor, SessionId, SessionMode,
        };
        use meshharbor_node_core::session::{
            ControlOutcome, InputFrame, SESSION_PROTOCOL_REVISION, SessionControlIntent,
            SessionControlRequest,
        };
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let hub = test_hub(tmp.path());
        let sock_path = tmp.path().join("arbiter-abort-e2e.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let agent_oid = meshharbor_id::ObjectId::new();
        let sid_uuid = Uuid::new_v4();
        let sid = SessionId(*sid_uuid.as_bytes());
        let inc = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: agent_oid,
            session_id: sid_uuid,
            host_incarnation: inc,
        };
        let desc = SessionDescriptor {
            sid,
            org_id: "local".into(),
            agent_id: agent_oid.to_hex(),
            principal: "local".into(),
            grant_id: None,
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: RunAsDescriptor::Daemon,
            mode: SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        let arbiter = Arc::new(StdMutex::new(SessionArbiter::new(skey, 80, 24)));
        let fail_ipc = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::new(AtomicBool::new(false));

        // Live Unix-socket host driven directly by real `SessionArbiter`!
        let arb_srv = Arc::clone(&arbiter);
        let fail_srv = Arc::clone(&fail_ipc);
        let stop_srv_c = Arc::clone(&stop_srv);
        let desc_srv = desc.clone();
        let srv_task = tokio::spawn(async move {
            loop {
                if stop_srv_c.load(Ordering::Acquire) {
                    break;
                }
                let Ok(Ok((mut sock, _))) =
                    tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                        .await
                else {
                    continue;
                };
                if fail_srv.load(Ordering::Acquire) {
                    // Simulate host IPC failure / abrupt drop before replying!
                    drop(sock);
                    continue;
                }
                let hello = IpcFrame::HostHello(HostHelloFrame {
                    ipc_min: 1,
                    ipc_max: 2,
                    build: "test".into(),
                    descriptor_json: serde_json::to_vec(&desc_srv).unwrap(),
                    seal: [0u8; 32],
                    state: HostState::Running,
                    s2c_head: 0,
                    c2s_next: 0,
                    attached: false,
                    child_pid: None,
                    exit_status: None,
                    persist: PersistStatus::survives(),
                    scope_unit: None,
                    job_name: None,
                    host_incarnation: Some(inc),
                    host_pid: Some(std::process::id()),
                });
                if hello.write_to(&mut sock).await.is_err() {
                    continue;
                }
                if let Ok(Some((tag, body))) = read_raw_frame(&mut sock).await {
                    let now_ms = handoff_now_unix_ms();
                    match tag {
                        IPC_SESSION_HANDOFF_COMMIT => {
                            let req: SessionHandoffCommitIpcRequest =
                                serde_json::from_slice(&body).unwrap();
                            let hid = req.handoff_id.unwrap();
                            let (outcome, offset) = {
                                let mut a = arb_srv.lock().unwrap();
                                let (out, _) = a.commit_handoff_transaction(
                                    hid,
                                    req.expected_writer_gen,
                                    req.recipient_binding_id,
                                    CallerIdentity {
                                        principal_id: req.recipient_principal_id,
                                        device_label: req.recipient_device_label,
                                    },
                                    now_ms,
                                );
                                let off = a.active_written_offset();
                                (out, off)
                            };
                            let resp = SessionControlIpcResponse {
                                outcome,
                                snapshot: None,
                                host_incarnation: inc,
                                confirmed_input_offset: offset,
                                active_binding_id: None,
                            };
                            let _ = write_raw_frame(
                                &mut sock,
                                IPC_SESSION_CONTROL_RESP,
                                &serde_json::to_vec(&resp).unwrap(),
                            )
                            .await;
                        }
                        IPC_SESSION_HANDOFF_CANCEL => {
                            let req: SessionHandoffCancelIpcRequest =
                                serde_json::from_slice(&body).unwrap();
                            let outcome = {
                                let mut a = arb_srv.lock().unwrap();
                                let (out, _, _) = a.cancel_handoff_transaction_authoritative(
                                    req.handoff_id,
                                    &req.reason,
                                    req.revoke_if_committed,
                                    now_ms,
                                );
                                out
                            };
                            let resp = SessionHandoffCancelIpcResponse {
                                handoff_id: req.handoff_id,
                                outcome,
                                host_incarnation: inc,
                            };
                            let _ = write_raw_frame(
                                &mut sock,
                                IPC_SESSION_HANDOFF_CANCEL_RESP,
                                &serde_json::to_vec(&resp).unwrap(),
                            )
                            .await;
                        }
                        IPC_SESSION_HANDOFF_QUERY => {
                            let req: SessionHandoffQueryIpcRequest =
                                serde_json::from_slice(&body).unwrap();
                            let outcome = arb_srv.lock().unwrap().handoff_outcome(req.handoff_id);
                            let resp = SessionHandoffQueryIpcResponse {
                                handoff_id: req.handoff_id,
                                outcome,
                                host_incarnation: inc,
                            };
                            let _ = write_raw_frame(
                                &mut sock,
                                IPC_SESSION_HANDOFF_QUERY_RESP,
                                &serde_json::to_vec(&resp).unwrap(),
                            )
                            .await;
                        }
                        _ => {}
                    }
                }
            }
        });

        // Helper: attach incumbent writer & optionally start a blocked OS write on `SessionArbiter`.
        let attach_incumbent = |blocked_write: bool| {
            let now = handoff_now_unix_ms();
            let mut a = arbiter.lock().unwrap();
            let req = SessionControlRequest {
                protocol_revision: SESSION_PROTOCOL_REVISION,
                request_id: Uuid::new_v4(),
                issued_at_unix_ms: now,
                expires_at_unix_ms: now + 60_000,
                request_digest: [0u8; 32],
                session: skey,
                intent: SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            }
            .with_computed_digest();
            let (out, _) = a.handle_control(
                &req,
                CallerIdentity {
                    principal_id: "local".into(),
                    device_label: Some("desktop".into()),
                },
                now,
            );
            let lease = match out {
                ControlOutcome::Granted { lease } => lease,
                other => panic!("expected Granted, got {other:?}"),
            };
            if blocked_write {
                let _ = a.accept_input(
                    &InputFrame {
                        session: skey,
                        writer_gen: lease.writer_gen,
                        binding_gen: lease.binding_gen,
                        binding_id: lease.binding_id,
                        input_stream_id: lease.input_stream_id,
                        offset: 0,
                        bytes: bytes::Bytes::from_static(b"blocked"),
                    },
                    now + 1,
                );
                assert!(a.has_in_flight_os_write());
            }
            lease
        };

        // --- Case 1: Blocked write -> `/abort` cancels on host with tombstone -> returns
        //     `host_cancelled: true` -> write finishes -> host NEVER promotes! ---
        let lease1 = attach_incumbent(true);
        let t0 = handoff_now_unix_ms();
        let (st, created1) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/handoff",
            None,
            &serde_json::to_vec(&serde_json::json!({
                "session_key": skey,
                "expected_writer_gen": lease1.writer_gen,
                "now_ms": t0,
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{created1}");
        let hid1 = Uuid::parse_str(created1["handoff_id"].as_str().unwrap()).unwrap();
        let (st, claimed1) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid1}/claim"),
            None,
            &serde_json::to_vec(&serde_json::json!({ "recipient_pid": 1111, "now_ms": t0 + 10 }))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{claimed1}");
        let rbid1 = claimed1["transaction"]["state"]["recipient_binding_id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, commit1) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid1}/commit"),
            None,
            &serde_json::to_vec(&serde_json::json!({
                "recipient_binding_id": rbid1,
                "now_ms": t0 + 20,
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{commit1}");
        assert_eq!(commit1["quiescence_pending"], true);

        let (st_ab1, ab1) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid1}/abort"),
            None,
            &serde_json::to_vec(&serde_json::json!({ "reason": "deadline_timeout", "now_ms": t0 + 30 }))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ab1, StatusCode::OK, "{ab1}");
        assert_eq!(ab1["host_cancelled"], true);
        assert_eq!(ab1["cancellation_pending"], false);
        assert_eq!(ab1["transaction"]["state"]["state"], "aborted");

        // Blocked OS write finishes now -> host MUST NOT promote the tombstoned handoff!
        {
            let mut a = arbiter.lock().unwrap();
            assert!(a.is_handoff_cancelled(hid1));
            let rep = a.on_os_write_progress(7, true, t0 + 40);
            assert!(
                rep.promoted.is_none(),
                "host MUST NEVER promote tombstoned handoff after blocked write completes"
            );
            assert!(a.active_writer().is_none());
        }

        // --- Case 2: Commit beats `/abort` -> `/abort` returns `Committed` with `host_cancelled: false`! ---
        let lease2 = attach_incumbent(false);
        let t1 = handoff_now_unix_ms();
        let (_, created2) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/handoff",
            None,
            &serde_json::to_vec(&serde_json::json!({
                "session_key": skey,
                "expected_writer_gen": lease2.writer_gen,
                "now_ms": t1,
            }))
            .unwrap(),
        )
        .await;
        let hid2 = Uuid::parse_str(created2["handoff_id"].as_str().unwrap()).unwrap();
        let (_, claimed2) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid2}/claim"),
            None,
            &serde_json::to_vec(&serde_json::json!({ "recipient_pid": 2222, "now_ms": t1 + 10 }))
                .unwrap(),
        )
        .await;
        let rbid2 = Uuid::parse_str(
            claimed2["transaction"]["state"]["recipient_binding_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        // Simulate host commit beating `/abort` (e.g. quiescence settled or commit reply lost)!
        let committed_gen = {
            let mut a = arbiter.lock().unwrap();
            let (out, _) = a.commit_handoff_transaction(
                hid2,
                lease2.writer_gen,
                rbid2,
                CallerIdentity {
                    principal_id: "local".into(),
                    device_label: Some("native".into()),
                },
                t1 + 15,
            );
            match out {
                ControlOutcome::HandoffCommitted { lease } => lease.writer_gen,
                other => panic!("expected HandoffCommitted, got {other:?}"),
            }
        };
        let (st_ab2, ab2) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid2}/abort"),
            None,
            &serde_json::to_vec(&serde_json::json!({ "reason": "deadline_timeout", "now_ms": t1 + 20 }))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ab2, StatusCode::OK, "{ab2}");
        assert_eq!(ab2["host_cancelled"], false);
        assert_eq!(ab2["cancellation_pending"], false);
        assert_eq!(ab2["transaction"]["state"]["state"], "committed");
        assert_eq!(
            ab2["transaction"]["state"]["new_writer_gen"].as_u64(),
            Some(committed_gen)
        );
        assert_eq!(ab2["lease"]["writer_gen"].as_u64(), Some(committed_gen));
        assert_eq!(
            arbiter.lock().unwrap().active_writer().map(|w| w.writer_gen),
            Some(committed_gen),
            "host must preserve committed writer when commit beats /abort"
        );

        // Detach writer 2 so Case 3 starts clean with a blocked write.
        {
            let mut a = arbiter.lock().unwrap();
            let aw = a.active_writer().unwrap().clone();
            let ab = aw.active_binding.unwrap();
            let det = SessionControlRequest {
                protocol_revision: SESSION_PROTOCOL_REVISION,
                request_id: Uuid::new_v4(),
                issued_at_unix_ms: t1 + 25,
                expires_at_unix_ms: t1 + 60_000,
                request_digest: [0u8; 32],
                session: skey,
                intent: SessionControlIntent::Detach {
                    writer_gen: aw.writer_gen,
                    binding_gen: ab.binding_gen,
                    binding_id: ab.binding_id,
                },
            }
            .with_computed_digest();
            let _ = a.handle_control(
                &det,
                CallerIdentity {
                    principal_id: "local".into(),
                    device_label: None,
                },
                t1 + 25,
            );
        }

        // --- Case 3: Host IPC failure -> `/abort` returns `202 Accepted` with
        //     `host_cancelled: false, cancellation_pending: true` and retries until host confirms! ---
        let lease3 = attach_incumbent(true);
        let t2 = handoff_now_unix_ms();
        let (_, created3) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/handoff",
            None,
            &serde_json::to_vec(&serde_json::json!({
                "session_key": skey,
                "expected_writer_gen": lease3.writer_gen,
                "now_ms": t2,
            }))
            .unwrap(),
        )
        .await;
        let hid3 = Uuid::parse_str(created3["handoff_id"].as_str().unwrap()).unwrap();
        let (_, claimed3) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid3}/claim"),
            None,
            &serde_json::to_vec(&serde_json::json!({ "recipient_pid": 3333, "now_ms": t2 + 10 }))
                .unwrap(),
        )
        .await;
        let rbid3 = claimed3["transaction"]["state"]["recipient_binding_id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, commit3) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid3}/commit"),
            None,
            &serde_json::to_vec(&serde_json::json!({
                "recipient_binding_id": rbid3,
                "now_ms": t2 + 20,
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{commit3}");
        assert_eq!(commit3["quiescence_pending"], true);

        // Inject host IPC failure BEFORE calling `/abort`!
        fail_ipc.store(true, Ordering::Release);
        let (st_ab3, ab3) = dispatch_local_api(
            &hub,
            &Method::POST,
            &format!("/api/local/session/handoff/{hid3}/abort"),
            None,
            &serde_json::to_vec(&serde_json::json!({ "reason": "deadline_timeout", "now_ms": t2 + 30 }))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ab3, StatusCode::ACCEPTED, "{ab3}");
        assert_eq!(ab3["host_cancelled"], false);
        assert_eq!(ab3["cancellation_pending"], true);
        assert_eq!(ab3["pending_reconciliation"], true);
        assert_eq!(
            ab3["transaction"]["state"]["state"], "prepared",
            "failed host IPC abort MUST NOT falsely mutate transaction to Aborted"
        );
        assert!(hub.handoff.is_cancellation_pending(hid3));

        // While IPC is still failing, GET /handoff/{id} reports cancellation_pending = true!
        let (st_q3, q3) = dispatch_local_api(
            &hub,
            &Method::GET,
            &format!("/api/local/session/handoff/{hid3}"),
            None,
            b"",
        )
        .await;
        assert_eq!(st_q3, StatusCode::OK, "{q3}");
        assert_eq!(q3["cancellation_pending"], true);
        assert_eq!(q3["host_cancelled"], false);
        assert_eq!(q3["pending_reconciliation"], true);

        // Restore host IPC -> background retry worker / GET reconciles cancellation to confirmed!
        fail_ipc.store(false, Ordering::Release);
        let mut confirmed_via_retry = false;
        for _ in 0..40 {
            if !hub.handoff.is_cancellation_pending(hid3) {
                confirmed_via_retry = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            confirmed_via_retry,
            "background retry worker must retry until host confirms cancellation"
        );
        let (st_q3_done, q3_done) = dispatch_local_api(
            &hub,
            &Method::GET,
            &format!("/api/local/session/handoff/{hid3}"),
            None,
            b"",
        )
        .await;
        assert_eq!(st_q3_done, StatusCode::OK, "{q3_done}");
        assert_eq!(q3_done["cancellation_pending"], false);
        assert_eq!(q3_done["host_cancelled"], true);
        assert_eq!(q3_done["transaction"]["state"]["state"], "aborted");

        // Completing the blocked OS write after retry-confirmed cancellation MUST NOT promote!
        {
            let mut a = arbiter.lock().unwrap();
            assert!(a.is_handoff_cancelled(hid3));
            let rep = a.on_os_write_progress(7, true, t2 + 100);
            assert!(
                rep.promoted.is_none(),
                "retry-confirmed cancellation tombstone must prevent delayed promotion"
            );
            assert!(a.active_writer().is_none());
        }

        stop_srv.store(true, Ordering::Release);
        let _ = srv_task.await;
        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
    }

    #[cfg(feature = "ssh-server")]
    #[tokio::test]
    async fn signed_in_account_remote_grant_prepare_bind_isolates_accounts_and_never_falls_back_to_owner()
    {
        use crate::ssh_persist::local_stream::{AuthorizedRemotePeer, RemoteSessionGrant};
        use crate::ssh_persist::session_transport::RemoteQuicCallerContext;

        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let tenant = meshharbor_id::ObjectId::new();
        let origin_agent = meshharbor_id::ObjectId::new();
        let target_agent = meshharbor_id::ObjectId::new();

        hub.session_stream.set_local_tenant_id(Some(tenant.to_hex()));
        hub.session_stream
            .set_local_agent_id(Some(origin_agent.to_hex()));
        hub.session_stream.set_remote_ssh_enabled(true);
        hub.session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: origin_agent,
                ssh_allowed: true,
            });

        // Account A (`acct-alice`) signs in on this daemon.
        let epoch_a = hub.on_account_transition("acct-alice", "login_alice");

        // Without binding a signed-in-account grant, remote Open fails closed 403 `remote_session_grant_required`!
        let open_remote = serde_json::to_vec(&serde_json::json!({
            "agent_id": target_agent.to_hex(),
            "principal_id": "acct-alice",
            "account_epoch": epoch_a,
            "command": "echo hi",
        }))
        .unwrap();
        let (st, resp) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/open",
            None,
            &open_remote,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
        assert_eq!(resp["code"], "remote_session_grant_required");

        // Account A prepares an ephemeral Ed25519 keypair, receives a server-minted grant for `acct-alice`, and binds it!
        let (st_pa, pa) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/remote-grant/prepare",
            None,
            &serde_json::to_vec(&serde_json::json!({
                "principal_id": "acct-alice",
                "account_epoch": epoch_a,
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(st_pa, StatusCode::OK, "{pa}");
        let prep_a = pa["prepare_id"].as_str().unwrap().to_string();
        let pub_a = pa["public_key"].as_str().unwrap().to_string();
        assert!(pub_a.starts_with("ssh-ed25519 "));

        let exp = handoff_now_unix_ms() + 120_000;
        // Register the server-delivered `SshGrant` on target bound to `acct-alice` + `pub_a`.
        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "grant-acct-alice".into(),
                tenant_id: tenant,
                principal_id: "acct-alice".into(),
                public_key: pub_a,
                expires_at_ms: exp,
                resume_allowed: true,
                one_command: false,
            });
        let (st_ba, ba) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/remote-grant/bind",
            None,
            &serde_json::to_vec(&serde_json::json!({
                "prepare_id": prep_a,
                "target_agent_id": target_agent.to_hex(),
                "grant_id": "grant-acct-alice",
                "expires_at_ms": exp,
                "principal_id": "acct-alice",
                "account_epoch": epoch_a,
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(st_ba, StatusCode::OK, "{ba}");

        let proof_a = hub
            .session_stream
            .acquire_and_sign_remote_grant_proof(
                epoch_a,
                "acct-alice",
                &target_agent.to_hex(),
                "open",
                None,
            )
            .expect("Account A bound grant must sign proof");
        let resolved_a = verify_remote_session_caller(
            &hub,
            &RemoteQuicCallerContext {
                local_tenant_id: tenant,
                peer_tenant_id: tenant,
                peer_agent_id: origin_agent,
                action: "open".into(),
                grant_id: proof_a.grant_id,
                grant_sig_b64: proof_a.grant_sig_b64,
                grant_nonce: proof_a.grant_nonce,
            },
        )
        .expect("target must authorize Account A proof");
        assert_eq!(resolved_a.principal_id, "acct-alice");

        // Switch to Account B (`acct-bob`) on the SAME daemon!
        let epoch_b = hub.on_account_transition("acct-bob", "switch_to_bob");
        assert!(epoch_b > epoch_a);

        // (a) Without binding Bob's own user-authenticated grant, BOTH Open AND Control MUST
        //     fail closed with `403 remote_session_grant_required` — NEVER falling back to device
        //     owner or reusing Alice's grant!
        let open_bob_unbound = serde_json::to_vec(&serde_json::json!({
            "agent_id": target_agent.to_hex(),
            "principal_id": "acct-bob",
            "account_epoch": epoch_b,
            "command": "echo bob",
        }))
        .unwrap();
        let (st_bu, resp_bu) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/open",
            None,
            &open_bob_unbound,
        )
        .await;
        assert_eq!(st_bu, StatusCode::FORBIDDEN, "{resp_bu}");
        assert_eq!(resp_bu["code"], "remote_session_grant_required");

        let ctrl_bob_unbound = serde_json::to_vec(&serde_json::json!({
            "agent_id": target_agent.to_hex(),
            "session_id": Uuid::new_v4(),
            "host_incarnation": Uuid::new_v4(),
            "action": "query_status",
            "principal_id": "acct-bob",
            "account_epoch": epoch_b,
        }))
        .unwrap();
        let (st_cbu, resp_cbu) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/control",
            None,
            &ctrl_bob_unbound,
        )
        .await;
        assert_eq!(st_cbu, StatusCode::FORBIDDEN, "{resp_cbu}");
        assert_eq!(resp_cbu["code"], "remote_session_grant_required");

        // (b) Account B calls `prepare` + `bind` (also verifying inline prepare+bind works!) ->
        //     resolves strictly to `acct-bob`, distinct from `acct-alice`!
        let (st_pb, pb) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/remote-grant/prepare",
            None,
            &serde_json::to_vec(&serde_json::json!({
                "principal_id": "acct-bob",
                "account_epoch": epoch_b,
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(st_pb, StatusCode::OK, "{pb}");
        let prep_b = pb["prepare_id"].as_str().unwrap().to_string();
        let pub_b = pb["public_key"].as_str().unwrap().to_string();

        hub.session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "grant-acct-bob".into(),
                tenant_id: tenant,
                principal_id: "acct-bob".into(),
                public_key: pub_b,
                expires_at_ms: exp,
                resume_allowed: true,
                one_command: false,
            });
        // Bind inline via `/api/local/session/open` (hits 502 unreachable since dialer isn't started,
        // proving inline atomic bind succeeded and passed the 403 gate!).
        let open_bob_inline = serde_json::to_vec(&serde_json::json!({
            "agent_id": target_agent.to_hex(),
            "principal_id": "acct-bob",
            "account_epoch": epoch_b,
            "grant_prepare_id": prep_b,
            "grant_id": "grant-acct-bob",
            "grant_expires_at_ms": exp,
            "command": "echo bob",
        }))
        .unwrap();
        let (st_bi, resp_bi) = dispatch_local_api(
            &hub,
            &Method::POST,
            "/api/local/session/open",
            None,
            &open_bob_inline,
        )
        .await;
        assert_eq!(st_bi, StatusCode::BAD_GATEWAY, "{resp_bi}");
        assert_eq!(resp_bi["code"], "remote_target_unreachable");

        let proof_b = hub
            .session_stream
            .acquire_and_sign_remote_grant_proof(
                epoch_b,
                "acct-bob",
                &target_agent.to_hex(),
                "control",
                None,
            )
            .expect("Account B inline-bound grant must sign proof");
        let resolved_b = verify_remote_session_caller(
            &hub,
            &RemoteQuicCallerContext {
                local_tenant_id: tenant,
                peer_tenant_id: tenant,
                peer_agent_id: origin_agent,
                action: "control".into(),
                grant_id: proof_b.grant_id,
                grant_sig_b64: proof_b.grant_sig_b64,
                grant_nonce: proof_b.grant_nonce,
            },
        )
        .expect("target must authorize Account B proof");
        assert_eq!(resolved_b.principal_id, "acct-bob");
        assert_ne!(resolved_b.principal_id, resolved_a.principal_id);

        // Requesting a proof under Account A's old epoch OR wrong principal MUST fail closed!
        assert_eq!(
            hub.session_stream
                .acquire_and_sign_remote_grant_proof(
                    epoch_a,
                    "acct-alice",
                    &target_agent.to_hex(),
                    "open",
                    None,
                )
                .unwrap_err()
                .0,
            "account_epoch_changed"
        );
        assert_eq!(
            hub.session_stream
                .acquire_and_sign_remote_grant_proof(
                    epoch_b,
                    "acct-alice",
                    &target_agent.to_hex(),
                    "open",
                    None,
                )
                .unwrap_err()
                .0,
            "remote_session_grant_required"
        );
    }

    #[cfg(feature = "ssh-server")]
    #[tokio::test]
    async fn cancellation_retry_across_account_transition_never_pollutes_new_epoch_and_retains_upgraded_revocation()
    {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let hub = test_hub_for_crate(tmp.path());
        let epoch_1 = hub.on_account_transition("acct-alice", "login_alice");
        assert_eq!(hub.session_stream.account_epoch(), epoch_1);
        assert_eq!(hub.handoff.current_auth().account_epoch, epoch_1);

        let now = handoff_now_unix_ms();
        let alice = LocalCallerAuth {
            principal_id: "acct-alice".into(),
            account_epoch: epoch_1,
        };
        let skey = SessionKey {
            agent_id: meshharbor_id::ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let tx = hub.handoff.create_handoff(&alice, skey, 1, now).unwrap();
        let prep = hub
            .handoff
            .claim_recipient(tx.handoff_id, &alice, 4242, now + 10)
            .unwrap();
        let recipient_binding_id = match prep.state {
            meshharbor_node_core::session::HandoffState::Prepared {
                recipient_binding_id,
                ..
            } => recipient_binding_id,
            other => panic!("expected Prepared, got {other:?}"),
        };

        // Enqueue non-revoking `/abort` cancellation obligation in epoch 1 (`revoke_if_committed = false`).
        let gen1 = hub.handoff.enqueue_pending_cancellation_with_mode(
            tx.handoff_id,
            skey,
            "client_abort",
            false,
            now + 20,
        );
        let snap = hub.handoff.pending_cancellation_for(tx.handoff_id).unwrap();
        assert_eq!(snap.originating_account_epoch, epoch_1);
        assert!(!snap.revoke_if_committed);
        assert_eq!(snap.obligation_gen, gen1);

        let old_alice_lease = meshharbor_node_core::session::WriterLease {
            writer_id: Uuid::new_v4(),
            writer_gen: 2,
            binding_gen: 1,
            binding_id: recipient_binding_id,
            principal_id: "acct-alice".into(),
            device_label: Some("native-cli".into()),
            input_stream_id: Uuid::new_v4(),
            capability_token: meshharbor_node_core::session::OpaqueRevocableToken::new(
                "alice-lease-tok",
            ),
        };

        // Sweep 1: snapshot taken with `(revoke_if_committed = false, epoch = epoch_1, gen = gen1)`.
        // While host IPC is in flight, account transitions to `acct-bob` (`epoch_2`), upgrading the
        // obligation to `revoke_if_committed = true` (`gen2 > gen1`), AND host IPC returns `AlreadyCommitted`.
        // First simulate host `Disconnect` failing transiently -> obligation MUST stay queued and
        // epoch_2's lease cache MUST NEVER be polluted!
        let disconnect_calls = Arc::new(AtomicUsize::new(0));
        let disconnect_succeeds = Arc::new(AtomicBool::new(false));
        let epoch_2_holder = Arc::new(std::sync::atomic::AtomicU64::new(0));

        let (confirmed_1, remaining_1) = hub
            .handoff
            .drain_pending_cancellations_with({
                let hub_c = Arc::clone(&hub);
                let lease_c = old_alice_lease.clone();
                let disc_calls = Arc::clone(&disconnect_calls);
                let disc_ok = Arc::clone(&disconnect_succeeds);
                let ep2_out = Arc::clone(&epoch_2_holder);
                move |item| {
                    let hub_i = Arc::clone(&hub_c);
                    let lease_i = lease_c.clone();
                    let disc_calls_i = Arc::clone(&disc_calls);
                    let disc_ok_i = Arc::clone(&disc_ok);
                    let ep2_i = Arc::clone(&ep2_out);
                    async move {
                        assert_eq!(item.originating_account_epoch, epoch_1);
                        assert!(!item.revoke_if_committed);
                        assert_eq!(item.obligation_gen, gen1);

                        // Account transition fires while host IPC is in flight!
                        let ep2 = hub_i.on_account_transition("acct-bob", "switch_to_bob");
                        ep2_i.store(ep2, Ordering::SeqCst);

                        // Host IPC returns `AlreadyCommitted` for epoch 1's lease!
                        let ok = apply_cancellation_already_committed(
                            &hub_i.handoff,
                            &hub_i.session_stream,
                            &item,
                            lease_i,
                            256,
                            now + 50,
                            |_skey, lease_arg, pid_arg| {
                                let calls = Arc::clone(&disc_calls_i);
                                let allow = Arc::clone(&disc_ok_i);
                                async move {
                                    assert_eq!(pid_arg, "acct-alice");
                                    assert_eq!(lease_arg.writer_gen, 2);
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    allow.load(Ordering::SeqCst)
                                }
                            },
                        )
                        .await;
                        assert!(
                            !ok,
                            "failed host Disconnect MUST return false so upgraded obligation stays queued"
                        );
                        Ok(ok)
                    }
                }
            })
            .await;

        let epoch_2 = epoch_2_holder.load(Ordering::SeqCst);
        assert!(epoch_2 > epoch_1);
        assert_eq!(confirmed_1, 0);
        assert_eq!(remaining_1, 1);
        assert_eq!(disconnect_calls.load(Ordering::SeqCst), 1);

        // Epoch 2's lease cache MUST NEVER contain epoch 1's lease!
        assert!(
            hub.session_stream
                .lookup_local_writer_lease(epoch_2, skey.session_id, skey.host_incarnation, 2)
                .is_none(),
            "epoch 2 lease cache MUST NEVER be polluted with epoch 1's AlreadyCommitted lease"
        );
        assert!(
            hub.handoff.committed_lease(tx.handoff_id).is_none(),
            "disposed epoch 1 handoff MUST NOT repopulate committed_leases"
        );

        let upgraded = hub.handoff.pending_cancellation_for(tx.handoff_id).unwrap();
        assert!(upgraded.revoke_if_committed);
        assert_eq!(upgraded.originating_account_epoch, epoch_1);
        assert!(upgraded.obligation_gen > gen1);

        // Even if the stale `gen1` attempt had succeeded on Disconnect and returned `Ok(true)`,
        // generation-fenced removal MUST retain the upgraded obligation until the upgraded attempt confirms!
        assert!(
            !hub.handoff
                .mark_cancellation_confirmed_if_gen(tx.handoff_id, gen1),
            "stale gen1 confirmation must NOT erase upgraded obligation"
        );
        assert_eq!(hub.handoff.pending_cancellation_count(), 1);

        // Sweep 2 runs with the upgraded `revoke_if_committed = true` obligation and host confirms revocation!
        disconnect_succeeds.store(true, Ordering::SeqCst);
        let (confirmed_2, remaining_2) = hub
            .handoff
            .drain_pending_cancellations_with({
                let hub_c = Arc::clone(&hub);
                let lease_c = old_alice_lease.clone();
                let disc_calls = Arc::clone(&disconnect_calls);
                let disc_ok = Arc::clone(&disconnect_succeeds);
                move |item| {
                    let hub_i = Arc::clone(&hub_c);
                    let lease_i = lease_c.clone();
                    let disc_calls_i = Arc::clone(&disc_calls);
                    let disc_ok_i = Arc::clone(&disc_ok);
                    async move {
                        assert!(item.revoke_if_committed);
                        assert_eq!(item.originating_account_epoch, epoch_1);
                        assert_eq!(item.obligation_gen, upgraded.obligation_gen);
                        let ok = apply_cancellation_already_committed(
                            &hub_i.handoff,
                            &hub_i.session_stream,
                            &item,
                            lease_i,
                            256,
                            now + 100,
                            |_skey, _lease_arg, _pid_arg| {
                                let calls = Arc::clone(&disc_calls_i);
                                let allow = Arc::clone(&disc_ok_i);
                                async move {
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    allow.load(Ordering::SeqCst)
                                }
                            },
                        )
                        .await;
                        assert!(ok);
                        Ok(ok)
                    }
                }
            })
            .await;

        assert_eq!(confirmed_2, 1);
        assert_eq!(remaining_2, 0);
        assert_eq!(disconnect_calls.load(Ordering::SeqCst), 2);
        assert!(
            hub.session_stream
                .lookup_local_writer_lease(epoch_2, skey.session_id, skey.host_incarnation, 2)
                .is_none(),
            "epoch 2 lease cache must remain unpolluted after host-confirmed revocation"
        );
    }

    #[cfg(feature = "ssh-server")]
    #[tokio::test]
    async fn concurrent_account_transitions_serialize_epochs_and_fence_principal_changes() {
        use meshharbor_node_core::session::{OpaqueRevocableToken, WriterLease};
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let base_epoch = hub.on_account_transition("acct-init", "init");

        // 1. Fire 16 concurrent transitions from parallel OS threads: every call MUST get a
        //    strictly unique monotonic epoch, and final `(epoch, principal)` MUST agree across
        //    BOTH `handoff` and `session_stream` (`R8-A2`).
        let mut handles = Vec::new();
        for i in 0..16usize {
            let hub_c = Arc::clone(&hub);
            handles.push(std::thread::spawn(move || {
                hub_c.on_account_transition(&format!("acct-race-{i}"), "concurrent_switch")
            }));
        }
        let mut epochs = HashSet::new();
        for h in handles {
            epochs.insert(h.join().unwrap());
        }
        assert_eq!(epochs.len(), 16, "concurrent transitions MUST never share an epoch");
        let max_epoch = *epochs.iter().max().unwrap();
        assert_eq!(max_epoch, base_epoch + 16);
        assert_eq!(hub.handoff.current_auth().account_epoch, max_epoch);
        assert_eq!(hub.session_stream.account_epoch(), max_epoch);
        assert_eq!(
            hub.handoff.current_auth().principal_id,
            hub.session_stream.active_principal_id(),
            "final principal MUST stay synchronized across handoff and session_stream"
        );

        // 2. Defense-in-depth principal fence even if an epoch unexpectedly matched:
        //    an obligation created by `acct-alice` at epoch E MUST upgrade to `revoke_if_committed = true`
        //    and refuse lease adoption when `acct-bob` becomes active even at the same epoch E!
        let epoch_a = hub.on_account_transition("acct-alice", "login_alice");
        let skey = SessionKey {
            agent_id: meshharbor_id::ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let now = handoff_now_unix_ms();
        let caller_alice = LocalCallerAuth {
            principal_id: "acct-alice".into(),
            account_epoch: epoch_a,
        };
        let tx = hub
            .handoff
            .create_handoff(&caller_alice, skey, 1, now)
            .unwrap();
        let _ = hub.handoff.enqueue_pending_cancellation_with_mode(
            tx.handoff_id,
            skey,
            "client_abort",
            false,
            now + 10,
        );
        let stale_snapshot = hub.handoff.pending_cancellation_for(tx.handoff_id).unwrap();
        assert_eq!(stale_snapshot.originating_principal_id, "acct-alice");
        assert!(!stale_snapshot.revoke_if_committed);

        // Force a same-epoch principal change to prove defense-in-depth principal fencing.
        let _ = hub.handoff.set_active_account("acct-bob", epoch_a, now + 20);
        hub.session_stream.set_active_account("acct-bob", epoch_a);

        let upgraded = hub.handoff.pending_cancellation_for(tx.handoff_id).unwrap();
        assert!(
            upgraded.revoke_if_committed,
            "principal change MUST upgrade prior-principal obligation even at matching epoch"
        );
        assert!(upgraded.obligation_gen > stale_snapshot.obligation_gen);

        let alice_lease = WriterLease {
            writer_id: Uuid::new_v4(),
            writer_gen: 7,
            binding_gen: 3,
            binding_id: Uuid::new_v4(),
            principal_id: "acct-alice".into(),
            device_label: Some("alice-cli".into()),
            input_stream_id: Uuid::new_v4(),
            capability_token: OpaqueRevocableToken::new("tok-alice"),
        };
        let revoke_calls = Arc::new(AtomicUsize::new(0));
        let ok = apply_cancellation_already_committed(
            &hub.handoff,
            &hub.session_stream,
            &stale_snapshot,
            alice_lease,
            128,
            now + 30,
            {
                let calls = Arc::clone(&revoke_calls);
                move |_skey, lease_arg, pid_arg| async move {
                    assert_eq!(pid_arg, "acct-alice");
                    assert_eq!(lease_arg.writer_gen, 7);
                    calls.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
        )
        .await;
        assert!(ok);
        assert_eq!(revoke_calls.load(Ordering::SeqCst), 1);
        assert!(
            hub.session_stream
                .lookup_local_writer_lease(epoch_a, skey.session_id, skey.host_incarnation, 7)
                .is_none(),
            "acct-alice lease MUST NEVER enter acct-bob lease cache even if epoch matched"
        );
    }
}
