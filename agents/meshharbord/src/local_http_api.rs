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
use crate::ssh_persist::local_stream::{LocalSessionStreamHub, serve_local_session_stream};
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
}

impl LocalServicesHub {
    /// Start background desktop clipboard monitor (Apple Universal Clipboard auto-sync).
    pub fn start_background_tasks(self: &Arc<Self>) {
        self.clipboard.spawn_desktop_monitor();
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
struct CommitHandoffApiRequest {
    recipient_binding_id: Uuid,
    #[serde(default)]
    new_writer_gen: Option<u64>,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    account_epoch: Option<u64>,
    #[serde(default)]
    now_ms: Option<u64>,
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
                    Ok(tx) => (
                        StatusCode::OK,
                        serde_json::json!({
                            "ok": true,
                            "transaction": tx,
                        }),
                    ),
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
                let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);
                let override_gen = req.new_writer_gen;
                return match hub.handoff.commit_handoff(
                    handoff_id,
                    &caller,
                    req.recipient_binding_id,
                    now,
                    |_skey, expected_gen, _rbid| {
                        Ok(override_gen.unwrap_or_else(|| expected_gen.saturating_add(1)))
                    },
                ) {
                    Ok(tx) => (
                        StatusCode::OK,
                        serde_json::json!({
                            "ok": true,
                            "transaction": tx,
                        }),
                    ),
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
                let now = req.now_ms.unwrap_or_else(handoff_now_unix_ms);
                return match hub.handoff.abort_handoff(handoff_id, &caller, req.reason, now) {
                    Ok(tx) => (
                        StatusCode::OK,
                        serde_json::json!({
                            "ok": true,
                            "transaction": tx,
                        }),
                    ),
                    Err(e) => map_handoff_err(e),
                };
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
            return match hub.handoff.query_status(handoff_id, &caller, q_now) {
                Ok(tx) => (
                    StatusCode::OK,
                    serde_json::json!({
                        "ok": true,
                        "transaction": tx,
                    }),
                ),
                Err(e) => map_handoff_err(e),
            };
        }
    }

    (
        StatusCode::NOT_FOUND,
        serde_json::json!({ "error": "endpoint not found" }),
    )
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
                serve_local_session_stream(ws, stream_hub).await;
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
mod tests {
    use super::*;
    use crate::tunnel::client_mgr::TunnelClientHub;
    use tokio::sync::watch;
    use tunnel_core::localapi::OverlayView;

    fn test_hub(dir: &Path) -> Arc<LocalServicesHub> {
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

    #[tokio::test]
    async fn handoff_http_endpoints_enforce_single_claim_auth_expiry_and_300s_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let session_key = SessionKey {
            agent_id: meshharbor_id::ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let t0 = 10_000_000u64;

        // 1. POST /api/local/session/handoff -> CreateHandoff
        let create_body = serde_json::to_vec(&serde_json::json!({
            "session_key": session_key,
            "expected_writer_gen": 4,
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

        // 5. Commit consumes exact recipient_binding_id -> Committed { new_writer_gen: 5 }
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
        assert_eq!(committed["transaction"]["state"]["new_writer_gen"], 5);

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
        assert_eq!(queried["transaction"]["state"]["new_writer_gen"], 5);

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
        let session_id = Uuid::new_v4();
        let mut client_fence = ClientStreamFence::new(1, stream_id);

        // Send Hello with tight 8-byte initial credit window.
        let hello = SessionStreamHello {
            agent_id: "507f1f77bcf86cd799439011".into(),
            session_id,
            host_incarnation: Uuid::new_v4(),
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 8,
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

        // Expect Ready.
        let Message::Binary(ready_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Ready");
        };
        let ready = SessionStreamFrame::decode(&ready_raw).unwrap();
        assert_eq!(ready.kind, SessionStreamFrameKind::Ready);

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

        // While credits == 0, send Input + Control::Ping -> BOTH succeed immediately without blocking!
        let input_f = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            stream_id,
            1,
            vec![0x03],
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

        // Account epoch switch immediately disconnects active stream with Close!
        hub.session_stream.set_account_epoch(2);
        let Message::Binary(close_raw) = ws.next().await.unwrap().unwrap() else {
            panic!("expected binary Close on account_epoch change");
        };
        let close_f = SessionStreamFrame::decode(&close_raw).unwrap();
        assert_eq!(close_f.kind, SessionStreamFrameKind::Close);
        assert_eq!(close_f.payload, b"account_epoch_changed");

        srv.abort();
    }
}
