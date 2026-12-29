// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Dedicated Tauri IPC binary streaming channel bridging `desktop-ui` <-> local
//! `meshharbord` `GET /api/local/session/stream`.
//!
//! Hard isolation & fencing invariants:
//! - Completely isolated from `localapi_pool.rs` HTTP request/response retries.
//! - Speaks RFC 6455 binary WebSocket strictly to loopback `127.0.0.1` via
//!   cancellation-safe `tokio-tungstenite` (full FIN/continuation frame
//!   reassembly & ping/pong, Board C P1 #7), authenticated with the local daemon
//!   bearer token — zero unauthorized loopback WebSocket endpoints exposed to
//!   the WebView CSP.
//! - Synchronizes authoritative daemon `account_epoch` alongside Desktop's
//!   `current_auth_epoch()` so WebView reloads after native auth never mismatch
//!   (Board C P1 #6).
//! - Atomically reserves concurrent stream capacity and registers stream
//!   ownership BEFORE activating the async pump task (Board C P2 #14).
//! - Byte credits replenish exclusively via `cmd_terminal_stream_ack_bytes` after
//!   `xterm.write(chunk, cb)` completes.
//! - `SnapshotBarrier` frames advance `min_output_generation` and await explicit
//!   `cmd_terminal_stream_ack_barrier`.
//! - Any `account_epoch` transition immediately aborts all live streams, drops
//!   pending queues, and emits `meshharbor:terminal-stream-disposed`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::{SinkExt as _, StreamExt as _};
use meshharbor_localapi::session_stream::{
    DEFAULT_INITIAL_CREDIT_BYTES, MAX_SESSION_STREAM_CREDIT_WINDOW, MAX_SESSION_STREAM_FRAME_BYTES,
    SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
    SessionStreamRole, SnapshotBarrierPayload,
};
use serde::{Deserialize, Serialize};
use tauri::Emitter as _;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use uuid::Uuid;

/// Tauri event emitted for every fenced inbound session stream frame.
pub const EVENT_TERMINAL_STREAM_FRAME: &str = "meshharbor:terminal-stream-frame";

/// Tauri event emitted whenever streams are disposed on account switch / logout.
pub const EVENT_TERMINAL_STREAM_DISPOSED: &str = "meshharbor:terminal-stream-disposed";

/// Bounded outbound frame queue per active stream.
const OUTBOUND_QUEUE_CAP: usize = 128;

/// Maximum total concurrent desktop terminal streams.
const MAX_ACTIVE_DESKTOP_STREAMS: usize = 16;

struct ActiveStreamHandle {
    desktop_auth_epoch: u64,
    daemon_account_epoch: u64,
    stream_id: Uuid,
    min_output_generation: Arc<AtomicU64>,
    outbound_tx: mpsc::Sender<SessionStreamFrame>,
    abort_handle: tokio::task::AbortHandle,
}

enum StreamSlot {
    /// Atomically reserved while connecting/handshaking (prevents check-then-act overflow).
    Reserving { desktop_auth_epoch: u64 },
    /// Fully bound and registered BEFORE task activation.
    Active(ActiveStreamHandle),
}

static ACTIVE_STREAMS: LazyLock<Mutex<HashMap<Uuid, StreamSlot>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Authoritative cross-process auth epoch context returned by `cmd_terminal_wire_auth_context`.
#[derive(Debug, Clone, Serialize)]
pub struct WireAuthContext {
    pub desktop_auth_epoch: u64,
    pub daemon_account_epoch: u64,
    pub daemon_principal_id: String,
}

/// Request payload for `cmd_terminal_stream_open`.
#[derive(Debug, Clone, Deserialize)]
pub struct OpenTerminalStreamInput {
    /// Required desktop native `current_auth_epoch()` captured by UI (`> 0`).
    #[serde(default)]
    pub desktop_auth_epoch: Option<u64>,
    /// Legacy/dual wire alias carrying the same desktop auth epoch (validated for agreement if both present).
    #[serde(default)]
    pub account_epoch: Option<u64>,
    /// Optional daemon `account_epoch` fetched from `/api/local/session/account-epoch`.
    #[serde(default)]
    pub daemon_account_epoch: Option<u64>,
    /// Optional tenant OID for signed-in-account remote SSH grant acquisition (`Board A N4`).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub agent_id: String,
    pub session_id: String,
    pub host_incarnation: String,
    pub role: SessionStreamRole,
    #[serde(default)]
    pub initial_credit_bytes: Option<u32>,
}

impl OpenTerminalStreamInput {
    /// Extract and validate the REQUIRED non-zero desktop auth epoch.
    /// Rejects missing, zero, or conflicting `(desktop_auth_epoch, account_epoch)`.
    pub fn require_desktop_auth_epoch(&self) -> Result<u64, String> {
        match (self.desktop_auth_epoch, self.account_epoch) {
            (Some(a), Some(b)) if a != b => Err(format!(
                "AccountEpochMismatch: conflicting desktop_auth_epoch ({a}) and account_epoch ({b})"
            )),
            (Some(ep), _) | (None, Some(ep)) if ep > 0 => Ok(ep),
            _ => Err(
                "AccountEpochMismatch: desktop_auth_epoch is required for terminal stream open"
                    .to_string(),
            ),
        }
    }
}

/// Reply returned by `cmd_terminal_stream_open`.
#[derive(Debug, Clone, Serialize)]
pub struct OpenTerminalStreamOutput {
    pub stream_id: String,
    pub account_epoch: u64,
    pub daemon_account_epoch: u64,
    pub output_generation: u64,
    pub initial_credit_bytes: u32,
}

/// Event payload pushed to the WebView via `meshharbor:terminal-stream-frame`.
#[derive(Debug, Clone, Serialize)]
pub struct TerminalStreamEventPayload {
    pub account_epoch: u64,
    pub stream_id: String,
    pub output_generation: u64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pty_commit_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_sched_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub barrier: Option<SnapshotBarrierPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control: Option<SessionStreamControl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_initial_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_granted_credits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
}

/// Event payload emitted on `meshharbor:terminal-stream-disposed`.
#[derive(Debug, Clone, Serialize)]
pub struct TerminalStreamDisposedPayload {
    pub reason: String,
    pub disposed_count: usize,
    pub active_auth_epoch: u64,
}

/// Authoritative local daemon session identity resolved from
/// `GET /api/local/session/account-epoch` (plus live daemon `agent_id` when needed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DaemonSessionIdentity {
    pub account_epoch: u64,
    pub principal_id: String,
    pub local_agent_id: Option<String>,
}

/// Query authoritative `(account_epoch, principal_id)` strictly from local `meshharbord`
/// (`GET /api/local/session/account-epoch`), failing closed when the daemon is unreachable.
pub(crate) async fn resolve_daemon_account_epoch_strict() -> Result<(u64, String), String> {
    let val = crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::GET,
        "/api/local/session/account-epoch",
        None,
        3,
    )
    .await?;
    let epoch = val
        .get("account_epoch")
        .and_then(|v| v.as_u64())
        .filter(|&e| e > 0)
        .ok_or_else(|| "Local daemon returned invalid account_epoch".to_string())?;
    let principal = val
        .get("principal_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    Ok((epoch, principal))
}

/// Resolve authoritative local daemon `(account_epoch, principal_id, local_agent_id)`
/// so Desktop can reliably distinguish local vs. remote terminal targets (`Board A N4`).
pub(crate) async fn resolve_daemon_session_identity_strict() -> Result<DaemonSessionIdentity, String>
{
    let val = crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::GET,
        "/api/local/session/account-epoch",
        None,
        3,
    )
    .await?;
    let account_epoch = val
        .get("account_epoch")
        .and_then(|v| v.as_u64())
        .filter(|&e| e > 0)
        .ok_or_else(|| "Local daemon returned invalid account_epoch".to_string())?;
    let principal_id = val
        .get("principal_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mut local_agent_id = val
        .get("agent_id")
        .or_else(|| val.get("local_agent_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    if local_agent_id.is_none()
        && let Ok(node) = crate::localapi_pool::with_client(|c| {
            Box::pin(async move { c.status().await })
        })
        .await
    {
        local_agent_id = crate::commands::active_personal_device_id(&node)
            .or_else(|| {
                node.orgs
                    .iter()
                    .find(|o| o.primary)
                    .and_then(|o| o.agent_id.clone())
            })
            .or_else(|| {
                let nid = node.node_id.trim();
                (!nid.is_empty()).then(|| nid.to_string())
            })
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
    }

    if local_agent_id.is_none() {
        local_agent_id = crate::commands::cmd_status()
            .await
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
    }

    Ok(DaemonSessionIdentity {
        account_epoch,
        principal_id,
        local_agent_id,
    })
}

/// Ensure a signed-in-account remote SSH grant is prepared, minted by Control
/// Plane, and bound in local `meshharbord` BEFORE opening a terminal stream to
/// a remote `agent_id` (`Board A N4`).
#[allow(clippy::too_many_arguments)]
async fn ensure_remote_stream_grant_with<
    CheckEpoch,
    ResolveFallbackTenant,
    ResolveFallbackTenantFut,
    AcquireGrant,
    AcquireGrantFut,
>(
    desktop_auth_epoch: u64,
    daemon: &DaemonSessionIdentity,
    target_agent_id: &str,
    explicit_tenant_id: Option<&str>,
    check_epoch: CheckEpoch,
    resolve_fallback_tenant: ResolveFallbackTenant,
    acquire_remote_grant: AcquireGrant,
) -> Result<Option<crate::terminal_bridge::BoundRemoteGrant>, String>
where
    CheckEpoch: Fn(u64) -> Result<(), String>,
    ResolveFallbackTenant: FnOnce(u64) -> ResolveFallbackTenantFut,
    ResolveFallbackTenantFut: std::future::Future<Output = Result<Option<String>, String>>,
    AcquireGrant: FnOnce(u64, u64, String, String, String) -> AcquireGrantFut,
    AcquireGrantFut:
        std::future::Future<Output = Result<crate::terminal_bridge::BoundRemoteGrant, String>>,
{
    let Some(remote_aid) = crate::terminal_bridge::resolve_remote_target_agent_id(
        Some(target_agent_id),
        daemon.local_agent_id.as_deref(),
    ) else {
        return Ok(None);
    };

    let clean_explicit_tid = explicit_tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let resolved_tid = match clean_explicit_tid {
        Some(raw) => Some(crate::route_b_bridge::validate_oid(&raw, "tenant_id")?),
        None => {
            let fallback = resolve_fallback_tenant(desktop_auth_epoch).await?;
            check_epoch(desktop_auth_epoch)?;
            fallback
        }
    };

    let Some(tid) = resolved_tid else {
        if daemon.local_agent_id.is_some() {
            return Err(
                "Remote terminal stream open requires tenant_id to authorize signed-in account grant"
                    .to_string(),
            );
        }
        return Ok(None);
    };

    let valid_aid = crate::route_b_bridge::validate_oid(&remote_aid, "agent_id")?;
    check_epoch(desktop_auth_epoch)?;
    let bound = acquire_remote_grant(
        desktop_auth_epoch,
        daemon.account_epoch,
        daemon.principal_id.clone(),
        tid,
        valid_aid,
    )
    .await?;
    check_epoch(desktop_auth_epoch)?;
    Ok(Some(bound))
}

/// Ordered wire auth context resolution helper (testable independently of Tauri):
/// awaits any pending daemon account-transition synchronization BEFORE reading
/// `desktop_auth_epoch` and daemon identity, and revalidates `(epoch, signed_in)`
/// after the async daemon query so a delayed transition can NEVER race and close
/// a newly opened stream (Board C P2 #7).
async fn resolve_wire_auth_context_ordered<SyncF, SyncFut, ReadEpoch, IsSignedIn, ReadDaemon, ReadDaemonFut>(
    sync_transition: SyncF,
    read_epoch: ReadEpoch,
    is_signed_in: IsSignedIn,
    read_daemon: ReadDaemon,
) -> Result<WireAuthContext, String>
where
    SyncF: FnOnce() -> SyncFut,
    SyncFut: std::future::Future<Output = Result<(), String>>,
    ReadEpoch: Fn() -> u64,
    IsSignedIn: Fn() -> bool,
    ReadDaemon: FnOnce() -> ReadDaemonFut,
    ReadDaemonFut: std::future::Future<Output = Result<(u64, String), String>>,
{
    sync_transition().await?;
    if !is_signed_in() {
        return Err("Account is signed out or transitioning".to_string());
    }
    let desktop_auth_epoch = read_epoch();
    if desktop_auth_epoch == 0 {
        return Err("AccountEpochMismatch: invalid desktop_auth_epoch".to_string());
    }
    let (daemon_account_epoch, daemon_principal_id) = read_daemon().await?;
    if !is_signed_in() {
        return Err("Account signed out while resolving wire auth context".to_string());
    }
    let after_epoch = read_epoch();
    if after_epoch != desktop_auth_epoch {
        return Err(format!(
            "AccountEpochMismatch: epoch advanced from {desktop_auth_epoch} to {after_epoch} during wire auth sync"
        ));
    }
    Ok(WireAuthContext {
        desktop_auth_epoch,
        daemon_account_epoch,
        daemon_principal_id,
    })
}

/// Expose synchronized wire auth context (`desktop_auth_epoch` + `daemon_account_epoch`)
/// strictly AFTER any pending daemon account-transition synchronization completes
/// so a delayed transition can NEVER race and close a newly opened stream (Board C P2 #7).
#[tauri::command]
pub async fn cmd_terminal_wire_auth_context() -> Result<WireAuthContext, String> {
    resolve_wire_auth_context_ordered(
        || crate::route_b_bridge::ensure_daemon_account_transition_synced("wire_auth_context"),
        crate::commands::current_auth_epoch,
        crate::commands::is_terminal_signed_in,
        resolve_daemon_account_epoch_strict,
    )
    .await
}

/// Immediately abort and drop ALL live terminal binary streams and pending reservations.
/// Invoked synchronously on `bump_auth_epoch()`, account sign-out, and app exit.
pub fn dispose_all_streams(reason: &str) -> usize {
    let drained: Vec<StreamSlot> = {
        let mut guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain().map(|(_, h)| h).collect()
    };
    let mut active_count = 0usize;
    for slot in drained {
        if let StreamSlot::Active(handle) = slot {
            active_count += 1;
            handle.abort_handle.abort();
            drop(handle.outbound_tx);
        }
    }
    if active_count > 0 {
        tracing::info!(
            reason,
            disposed = active_count,
            "disposed active desktop terminal streams"
        );
    }
    active_count
}

fn validate_live_epoch(desktop_auth_epoch: u64) -> Result<(), String> {
    crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch)
}

/// Atomically check capacity and reserve a slot in a registry BEFORE opening any
/// transport or spawning any async task (Board C P2 #14).
fn try_reserve_slot(
    registry: &Mutex<HashMap<Uuid, StreamSlot>>,
    stream_id: Uuid,
    desktop_auth_epoch: u64,
    max_streams: usize,
) -> Result<(), String> {
    let mut guard = registry.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= max_streams {
        return Err("Maximum concurrent desktop terminal streams reached".to_string());
    }
    if guard.contains_key(&stream_id) {
        return Err("Duplicate stream_id reservation".to_string());
    }
    guard.insert(stream_id, StreamSlot::Reserving { desktop_auth_epoch });
    Ok(())
}

/// Promote a reserved slot to `Active` ONLY if the reservation is still live for the
/// exact same `desktop_auth_epoch` (never re-inserting a slot cleared by `dispose_all_streams`).
fn promote_reserved_slot(
    registry: &Mutex<HashMap<Uuid, StreamSlot>>,
    handle: ActiveStreamHandle,
) -> Result<(), ActiveStreamHandle> {
    let mut guard = registry.lock().unwrap_or_else(|e| e.into_inner());
    match guard.get(&handle.stream_id) {
        Some(StreamSlot::Reserving { desktop_auth_epoch })
            if *desktop_auth_epoch == handle.desktop_auth_epoch =>
        {
            guard.insert(handle.stream_id, StreamSlot::Active(handle));
            Ok(())
        }
        _ => Err(handle),
    }
}

struct ReservationCleanupGuard {
    stream_id: Uuid,
    armed: bool,
}

impl ReservationCleanupGuard {
    fn new(stream_id: Uuid) -> Self {
        Self {
            stream_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReservationCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(guard.get(&self.stream_id), Some(StreamSlot::Reserving { .. })) {
                guard.remove(&self.stream_id);
            }
        }
    }
}

fn send_fenced_frame(
    desktop_auth_epoch: u64,
    stream_id_raw: &str,
    output_generation: u64,
    build_frame: impl FnOnce(u64, Uuid, u64) -> SessionStreamFrame,
) -> Result<(), String> {
    validate_live_epoch(desktop_auth_epoch)?;
    let stream_id = Uuid::parse_str(stream_id_raw.trim())
        .map_err(|_| "Invalid stream_id UUID".to_string())?;
    let (tx, daemon_epoch) = {
        let guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(StreamSlot::Active(handle)) = guard.get(&stream_id) else {
            return Err("Terminal stream not found or already closed".to_string());
        };
        if handle.desktop_auth_epoch != desktop_auth_epoch || handle.stream_id != stream_id {
            return Err("Stream fence mismatch".to_string());
        }
        let min_gen = handle.min_output_generation.load(Ordering::Acquire);
        if output_generation < min_gen {
            return Err(format!(
                "StaleOutputGeneration: min {min_gen}, got {output_generation}"
            ));
        }
        (handle.outbound_tx.clone(), handle.daemon_account_epoch)
    };
    // Wire frame carries the synchronized daemon `account_epoch`!
    let frame = build_frame(daemon_epoch, stream_id, output_generation);
    tx.try_send(frame)
        .map_err(|_| "Terminal stream outbound queue saturated or closed".to_string())
}

async fn connect_local_session_ws(
    port: u16,
    token: &str,
) -> Result<tokio_tungstenite::WebSocketStream<TcpStream>, String> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| "Timed out connecting to local daemon stream endpoint".to_string())?
    .map_err(|e| format!("Failed connecting to local daemon stream endpoint: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let url = format!("ws://127.0.0.1:{port}/api/local/session/stream");
    let mut req = url
        .into_client_request()
        .map_err(|e| format!("Failed building local stream WS request: {e}"))?;
    let auth_val = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
        .map_err(|_| "Invalid local daemon bearer token".to_string())?;
    req.headers_mut().insert("Authorization", auth_val);

    let max_ws_len = MAX_SESSION_STREAM_FRAME_BYTES + 64;
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(max_ws_len);
    cfg.max_frame_size = Some(max_ws_len);

    let (ws, _resp) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::client_async_with_config(req, tcp, Some(cfg)),
    )
    .await
    .map_err(|_| "Timed out completing local daemon WebSocket handshake".to_string())?
    .map_err(|e| format!("Local daemon WebSocket handshake failed: {e}"))?;

    Ok(ws)
}

fn translate_inbound_frame(
    frame: &SessionStreamFrame,
    desktop_auth_epoch: u64,
    min_output_gen: &AtomicU64,
) -> Option<TerminalStreamEventPayload> {
    let current_min = min_output_gen.load(Ordering::Acquire);
    let sid = frame.stream_id.to_string();
    let base = |kind: &str| TerminalStreamEventPayload {
        account_epoch: desktop_auth_epoch,
        stream_id: sid.clone(),
        output_generation: frame.output_generation,
        kind: kind.to_string(),
        start_offset: None,
        data_b64: None,
        written_offset: None,
        pty_commit_ms: None,
        local_sched_ms: None,
        barrier: None,
        control: None,
        ready_initial_offset: None,
        ready_granted_credits: None,
        error: None,
        close_reason: None,
    };

    match frame.kind {
        SessionStreamFrameKind::Ready => {
            let mut ev = base("ready");
            if let Ok(ready) =
                serde_json::from_slice::<meshharbor_localapi::session_stream::SessionStreamReady>(
                    &frame.payload,
                )
            {
                ev.ready_initial_offset = Some(ready.initial_offset);
                ev.ready_granted_credits = Some(ready.granted_credit_bytes);
            }
            Some(ev)
        }
        SessionStreamFrameKind::Output => {
            if frame.output_generation < current_min {
                return None;
            }
            let (start_offset, bytes) = frame.decode_output().ok()?;
            let mut ev = base("output");
            ev.start_offset = Some(start_offset);
            ev.data_b64 = Some(BASE64.encode(bytes));
            Some(ev)
        }
        SessionStreamFrameKind::SnapshotBarrier => {
            if frame.output_generation < current_min {
                return None;
            }
            let barrier = serde_json::from_slice::<SnapshotBarrierPayload>(&frame.payload).ok()?;
            min_output_gen.fetch_max(frame.output_generation, Ordering::AcqRel);
            let mut ev = base("snapshot_barrier");
            ev.barrier = Some(barrier);
            Some(ev)
        }
        SessionStreamFrameKind::InputAck => {
            let (written_offset, pty_commit_ms, local_sched_ms) = frame.decode_input_ack().ok()?;
            let mut ev = base("input_ack");
            ev.written_offset = Some(written_offset);
            ev.pty_commit_ms = Some(pty_commit_ms);
            ev.local_sched_ms = Some(local_sched_ms);
            Some(ev)
        }
        SessionStreamFrameKind::Control => {
            let ctrl = serde_json::from_slice::<SessionStreamControl>(&frame.payload).ok()?;
            let mut ev = base("control");
            ev.control = Some(ctrl);
            Some(ev)
        }
        SessionStreamFrameKind::Error => {
            let mut ev = base("error");
            ev.error = Some(String::from_utf8_lossy(&frame.payload).to_string());
            Some(ev)
        }
        SessionStreamFrameKind::Close => {
            let mut ev = base("close");
            ev.close_reason = Some(String::from_utf8_lossy(&frame.payload).to_string());
            Some(ev)
        }
        SessionStreamFrameKind::Hello
        | SessionStreamFrameKind::Input
        | SessionStreamFrameKind::CreditReplenish
        | SessionStreamFrameKind::SnapshotBarrierAck
        | SessionStreamFrameKind::CipherHandshake
        | SessionStreamFrameKind::CipherPayload => None,
    }
}

/// Cancellation-safe WebSocket stream pump using split `tokio-tungstenite` sink/stream
/// (`ws_stream.next()` is cancel-safe across `tokio::select!` and automatically
/// reassembles FIN/continuation frames, Board C P1 #7).
async fn drive_ws_stream_pump<S, F, E>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    stream_id: Uuid,
    desktop_auth_epoch: u64,
    daemon_account_epoch: u64,
    min_output_gen: Arc<AtomicU64>,
    mut outbound_rx: mpsc::Receiver<SessionStreamFrame>,
    is_epoch_active: E,
    mut emit_event: F,
) -> Option<String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnMut(TerminalStreamEventPayload),
    E: Fn() -> bool,
{
    let (mut ws_sink, mut ws_stream) = ws.split();
    let close_reason: Option<String>;
    loop {
        if !is_epoch_active() {
            close_reason = Some("account_epoch_changed".to_string());
            break;
        }
        tokio::select! {
            maybe_out = outbound_rx.recv() => {
                let Some(frame) = maybe_out else {
                    close_reason = Some("client_closed".to_string());
                    break;
                };
                if let Ok(raw) = frame.encode()
                    && ws_sink.send(WsMessage::Binary(raw.into())).await.is_err()
                {
                    close_reason = Some("transport_write_failed".to_string());
                    break;
                }
            }
            maybe_in = ws_stream.next() => {
                match maybe_in {
                    Some(Ok(WsMessage::Binary(payload))) => {
                        if !is_epoch_active() {
                            close_reason = Some("account_epoch_changed".to_string());
                            break;
                        }
                        if let Ok(frame) = SessionStreamFrame::decode(&payload) {
                            if frame.account_epoch != daemon_account_epoch
                                || frame.stream_id != stream_id
                            {
                                continue;
                            }
                            let is_close = frame.kind == SessionStreamFrameKind::Close;
                            if let Some(ev) = translate_inbound_frame(
                                &frame,
                                desktop_auth_epoch,
                                &min_output_gen,
                            ) {
                                emit_event(ev);
                            }
                            if is_close {
                                close_reason = None;
                                break;
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(ping_payload))) => {
                        let _ = ws_sink.send(WsMessage::Pong(ping_payload)).await;
                    }
                    Some(Ok(WsMessage::Pong(_))) => {}
                    Some(Ok(WsMessage::Close(_))) => {
                        close_reason = Some("peer_closed".to_string());
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => {
                        close_reason = Some("transport_eof".to_string());
                        break;
                    }
                }
            }
        }
    }
    let _ = ws_sink.send(WsMessage::Close(None)).await;
    close_reason
}

/// Open a dedicated binary terminal stream isolated from `localapi_pool.rs`.
#[tauri::command]
pub async fn cmd_terminal_stream_open(
    app: tauri::AppHandle,
    input: OpenTerminalStreamInput,
) -> Result<OpenTerminalStreamOutput, String> {
    let desktop_auth_epoch = input.require_desktop_auth_epoch()?;
    validate_live_epoch(desktop_auth_epoch)?;
    let session_id = Uuid::parse_str(input.session_id.trim())
        .map_err(|_| "Invalid session_id UUID".to_string())?;
    let host_incarnation = Uuid::parse_str(input.host_incarnation.trim())
        .map_err(|_| "Invalid host_incarnation UUID".to_string())?;
    if input.agent_id.trim().is_empty() {
        return Err("Invalid agent_id".to_string());
    }
    let initial_credit = input
        .initial_credit_bytes
        .unwrap_or(DEFAULT_INITIAL_CREDIT_BYTES)
        .clamp(4096, MAX_SESSION_STREAM_CREDIT_WINDOW as u32);

    // Board C P2 #14: atomically check capacity AND reserve slot BEFORE connecting!
    let stream_id = Uuid::new_v4();
    try_reserve_slot(
        &ACTIVE_STREAMS,
        stream_id,
        desktop_auth_epoch,
        MAX_ACTIVE_DESKTOP_STREAMS,
    )?;
    let mut reserve_guard = ReservationCleanupGuard::new(stream_id);

    crate::route_b_bridge::ensure_daemon_account_transition_synced("terminal_stream_open")
        .await?;
    validate_live_epoch(desktop_auth_epoch)?;

    let daemon = resolve_daemon_session_identity_strict().await?;
    let daemon_epoch = daemon.account_epoch;
    validate_live_epoch(desktop_auth_epoch)?;
    if let Some(expected_daemon_ep) = input.daemon_account_epoch
        && expected_daemon_ep != daemon_epoch
    {
        return Err(format!(
            "AccountEpochMismatch: daemon epoch is {daemon_epoch}, caller passed {expected_daemon_ep}"
        ));
    }

    let normalized_agent_id = input.agent_id.trim().to_ascii_lowercase();
    let _bound_remote_grant = ensure_remote_stream_grant_with(
        desktop_auth_epoch,
        &daemon,
        &normalized_agent_id,
        input.tenant_id.as_deref(),
        validate_live_epoch,
        crate::terminal_bridge::resolve_active_tenant_id_for_epoch,
        |desktop_ep, d_epoch, principal_id, tid, target_aid| async move {
            crate::terminal_bridge::acquire_and_bind_remote_grant_for_epoch(
                desktop_ep,
                d_epoch,
                &principal_id,
                &tid,
                &target_aid,
                None,
            )
            .await
        },
    )
    .await?;
    validate_live_epoch(desktop_auth_epoch)?;

    let (port, token) = crate::route_b_bridge::resolve_local_daemon_http_endpoint(false)
        .await
        .ok_or_else(|| "Local MeshHarbor daemon streaming endpoint unavailable".to_string())?;
    validate_live_epoch(desktop_auth_epoch)?;

    let mut ws = connect_local_session_ws(port, &token).await?;
    validate_live_epoch(desktop_auth_epoch)?;

    let initial_output_gen: u64 = 1;
    let hello = SessionStreamHello {
        agent_id: normalized_agent_id,
        session_id,
        host_incarnation,
        role: input.role,
        initial_credit_bytes: initial_credit,
        handoff_binding_id: None,
    };
    let hello_payload =
        serde_json::to_vec(&hello).map_err(|e| format!("Failed encoding Hello: {e}"))?;
    let hello_frame = SessionStreamFrame::new(
        SessionStreamFrameKind::Hello,
        daemon_epoch,
        stream_id,
        initial_output_gen,
        hello_payload,
    );
    let encoded_hello = hello_frame
        .encode()
        .map_err(|e| format!("Failed framing Hello: {e}"))?;
    ws.send(WsMessage::Binary(encoded_hello.into()))
        .await
        .map_err(|e| format!("Failed sending stream Hello: {e}"))?;
    validate_live_epoch(desktop_auth_epoch)?;

    let (outbound_tx, outbound_rx) = mpsc::channel::<SessionStreamFrame>(OUTBOUND_QUEUE_CAP);
    let min_output_generation = Arc::new(AtomicU64::new(initial_output_gen));
    let min_gen_task = Arc::clone(&min_output_generation);
    let app_for_task = app.clone();

    // Start gate guarantees the Active handle is ALWAYS registered in ACTIVE_STREAMS
    // BEFORE the pump task executes its first iteration or teardown remove() (Board C P2 #14).
    let (start_tx, start_rx) = oneshot::channel::<()>();

    let join = tokio::spawn(async move {
        if start_rx.await.is_err() {
            return;
        }
        let close_reason = drive_ws_stream_pump(
            ws,
            stream_id,
            desktop_auth_epoch,
            daemon_epoch,
            Arc::clone(&min_gen_task),
            outbound_rx,
            || crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch).is_ok(),
            |ev| {
                let _ = app_for_task.emit(EVENT_TERMINAL_STREAM_FRAME, ev);
            },
        )
        .await;

        ACTIVE_STREAMS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);

        if let Some(reason) = close_reason
            && crate::commands::validate_terminal_auth_epoch(desktop_auth_epoch).is_ok()
        {
            let _ = app_for_task.emit(
                EVENT_TERMINAL_STREAM_FRAME,
                TerminalStreamEventPayload {
                    account_epoch: desktop_auth_epoch,
                    stream_id: stream_id.to_string(),
                    output_generation: min_gen_task.load(Ordering::Acquire),
                    kind: "close".to_string(),
                    start_offset: None,
                    data_b64: None,
                    written_offset: None,
                    pty_commit_ms: None,
                    local_sched_ms: None,
                    barrier: None,
                    control: None,
                    ready_initial_offset: None,
                    ready_granted_credits: None,
                    error: None,
                    close_reason: Some(reason),
                },
            );
        }
    });

    let handle = ActiveStreamHandle {
        desktop_auth_epoch,
        daemon_account_epoch: daemon_epoch,
        stream_id,
        min_output_generation,
        outbound_tx,
        abort_handle: join.abort_handle(),
    };

    if let Err(rejected) = promote_reserved_slot(&ACTIVE_STREAMS, handle) {
        rejected.abort_handle.abort();
        return Err("AccountEpochMismatch: stream reservation was disposed during open".to_string());
    }
    reserve_guard.disarm();
    let _ = start_tx.send(());

    Ok(OpenTerminalStreamOutput {
        stream_id: stream_id.to_string(),
        account_epoch: desktop_auth_epoch,
        daemon_account_epoch: daemon_epoch,
        output_generation: initial_output_gen,
        initial_credit_bytes: initial_credit,
    })
}

/// Send binary input bytes (preserving UTF-8 `onData` and raw `onBinary` separately).
#[tauri::command]
pub fn cmd_terminal_stream_send_input(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    data_b64: String,
) -> Result<(), String> {
    let bytes = BASE64
        .decode(data_b64.as_bytes())
        .map_err(|_| "Invalid base64 input payload".to_string())?;
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() > 64 * 1024 {
        return Err("Single input chunk exceeds 64 KiB cap".to_string());
    }
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::new(SessionStreamFrameKind::Input, ep, sid, out_gen, bytes)
    })
}

/// Replenish end-to-end byte credits strictly inside `xterm.write(chunk, cb)`.
#[tauri::command]
pub fn cmd_terminal_stream_ack_bytes(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    credit_bytes: u32,
) -> Result<(), String> {
    if credit_bytes == 0 || credit_bytes as usize > MAX_SESSION_STREAM_CREDIT_WINDOW {
        return Err("Invalid credit_bytes replenishment amount".to_string());
    }
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::credit_replenish(ep, sid, out_gen, credit_bytes)
    })
}

/// Acknowledge atomic `SnapshotBarrier` installation completion.
#[tauri::command]
pub fn cmd_terminal_stream_ack_barrier(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    barrier_seq: u64,
) -> Result<(), String> {
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::snapshot_barrier_ack(ep, sid, out_gen, barrier_seq)
    })
}

/// Send a control-plane message (`Resize`, `Signal`, `Detach`, `Ping`) never blocked by output credits.
#[tauri::command]
pub fn cmd_terminal_stream_control(
    account_epoch: u64,
    stream_id: String,
    output_generation: u64,
    control: SessionStreamControl,
) -> Result<(), String> {
    if let SessionStreamControl::Resize { cols, rows, .. } = &control
        && (*cols == 0 || *rows == 0 || *cols > 512 || *rows > 256)
    {
        return Err(format!(
            "Invalid terminal geometry {cols}x{rows} (must be 1..=512 x 1..=256)"
        ));
    }
    let payload =
        serde_json::to_vec(&control).map_err(|e| format!("Failed encoding control payload: {e}"))?;
    send_fenced_frame(account_epoch, &stream_id, output_generation, |ep, sid, out_gen| {
        SessionStreamFrame::new(SessionStreamFrameKind::Control, ep, sid, out_gen, payload)
    })
}

/// Close one active terminal binary stream cleanly.
#[tauri::command]
pub fn cmd_terminal_stream_close(
    account_epoch: u64,
    stream_id: String,
) -> Result<(), String> {
    validate_live_epoch(account_epoch)?;
    let parsed =
        Uuid::parse_str(stream_id.trim()).map_err(|_| "Invalid stream_id UUID".to_string())?;
    let removed = {
        let mut guard = ACTIVE_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(&parsed) {
            Some(StreamSlot::Active(h)) if h.desktop_auth_epoch != account_epoch => {
                return Err("Stream fence mismatch".to_string());
            }
            Some(StreamSlot::Reserving { desktop_auth_epoch })
                if *desktop_auth_epoch != account_epoch =>
            {
                return Err("Stream fence mismatch".to_string());
            }
            _ => guard.remove(&parsed),
        }
    };
    if let Some(StreamSlot::Active(handle)) = removed {
        let _ = handle.outbound_tx.try_send(SessionStreamFrame::new(
            SessionStreamFrameKind::Close,
            handle.daemon_account_epoch,
            parsed,
            handle.min_output_generation.load(Ordering::Acquire),
            b"client_close".to_vec(),
        ));
        handle.abort_handle.abort();
    }
    Ok(())
}

/// Explicitly dispose all streams when frontend observes an `account_epoch` boundary change.
#[tauri::command]
pub fn cmd_terminal_stream_dispose_epoch(
    app: tauri::AppHandle,
    reason: Option<String>,
) -> usize {
    let why = reason.unwrap_or_else(|| "frontend_account_epoch_dispose".to_string());
    let disposed = dispose_all_streams(&why);
    let _ = app.emit(
        EVENT_TERMINAL_STREAM_DISPOSED,
        TerminalStreamDisposedPayload {
            reason: why,
            disposed_count: disposed,
            active_auth_epoch: crate::commands::current_auth_epoch(),
        },
    );
    disposed
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

    #[test]
    fn atomic_slot_reservation_enforces_capacity_and_prevents_stale_promotion() {
        let reg: Mutex<HashMap<Uuid, StreamSlot>> = Mutex::new(HashMap::new());
        let s1 = Uuid::new_v4();
        let s2 = Uuid::new_v4();
        let s3 = Uuid::new_v4();

        try_reserve_slot(&reg, s1, 5, 2).unwrap();
        try_reserve_slot(&reg, s2, 5, 2).unwrap();
        assert!(try_reserve_slot(&reg, s3, 5, 2).is_err());

        // Clearing registry (simulating dispose_all_streams during connect) rejects stale promotion.
        reg.lock().unwrap().clear();
        let (tx, _rx) = mpsc::channel(4);
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let abort = rt.spawn(async {}).abort_handle();
        let handle = ActiveStreamHandle {
            desktop_auth_epoch: 5,
            daemon_account_epoch: 2,
            stream_id: s1,
            min_output_generation: Arc::new(AtomicU64::new(1)),
            outbound_tx: tx,
            abort_handle: abort,
        };
        assert!(promote_reserved_slot(&reg, handle).is_err());
        assert!(reg.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancellation_safe_ws_pump_reassembles_fragmented_frames_under_outbound_traffic() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream_id = Uuid::new_v4();
        let daemon_epoch = 3u64;
        let desktop_epoch = 7u64;

        let expected_payload = vec![b'Z'; 1024];
        let out_frame = SessionStreamFrame::output(daemon_epoch, stream_id, 1, 0, &expected_payload);
        let wire_bytes = out_frame.encode().unwrap();

        // Raw RFC 6455 server sending ONE binary message split across 3 continuation fragments
        // interleaved with a Ping control frame, while concurrently reading client outbound frames!
        let srv = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncReadExt as _;
            let mut req_buf = vec![0u8; 4096];
            let n = tcp.read(&mut req_buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_str.contains("Authorization: Bearer test-token"));
            let key = req_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let accept = derive_accept_key(key.as_bytes());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            tcp.write_all(resp.as_bytes()).await.unwrap();

            // Helper to write an unmasked server frame with explicit FIN & opcode.
            let write_srv_frame = |fin: bool, opcode: u8, data: &[u8]| -> Vec<u8> {
                let mut out = Vec::new();
                out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
                if data.len() <= 125 {
                    out.push(data.len() as u8);
                } else {
                    out.push(126);
                    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                }
                out.extend_from_slice(data);
                out
            };

            let cut1 = wire_bytes.len() / 3;
            let cut2 = (wire_bytes.len() * 2) / 3;

            // Fragment 1 (FIN=0, opcode=2 binary)
            tcp.write_all(&write_srv_frame(false, 0x2, &wire_bytes[..cut1]))
                .await
                .unwrap();
            tcp.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Interleaved Ping (FIN=1, opcode=9) mid-fragment!
            tcp.write_all(&write_srv_frame(true, 0x9, b"hb"))
                .await
                .unwrap();
            // Fragment 2 (FIN=0, opcode=0 continuation)
            tcp.write_all(&write_srv_frame(false, 0x0, &wire_bytes[cut1..cut2]))
                .await
                .unwrap();
            tcp.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Fragment 3 (FIN=1, opcode=0 continuation)
            tcp.write_all(&write_srv_frame(true, 0x0, &wire_bytes[cut2..]))
                .await
                .unwrap();
            // Close frame from server
            let close_frame = SessionStreamFrame::new(
                SessionStreamFrameKind::Close,
                daemon_epoch,
                stream_id,
                1,
                b"done".to_vec(),
            )
            .encode()
            .unwrap();
            tcp.write_all(&write_srv_frame(true, 0x2, &close_frame))
                .await
                .unwrap();
            tcp.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let ws = connect_local_session_ws(port, "test-token").await.unwrap();
        let (out_tx, out_rx) = mpsc::channel(16);
        // Queue concurrent outbound Input frames to contend with inbound fragmented reads in select!
        for i in 0..8u8 {
            out_tx
                .send(SessionStreamFrame::new(
                    SessionStreamFrameKind::Input,
                    daemon_epoch,
                    stream_id,
                    1,
                    vec![b'a' + i],
                ))
                .await
                .unwrap();
        }

        let mut received = Vec::new();
        let min_gen = Arc::new(AtomicU64::new(1));
        let _reason = drive_ws_stream_pump(
            ws,
            stream_id,
            desktop_epoch,
            daemon_epoch,
            min_gen,
            out_rx,
            || true,
            |ev| received.push(ev),
        )
        .await;
        srv.await.unwrap();

        let output_ev = received
            .iter()
            .find(|e| e.kind == "output")
            .expect("must reassemble fragmented output frame intact");
        assert_eq!(output_ev.account_epoch, desktop_epoch);
        assert_eq!(
            BASE64.decode(output_ev.data_b64.as_deref().unwrap()).unwrap(),
            expected_payload
        );
    }

    #[test]
    fn stale_output_generation_is_dropped_by_translator() {
        let min_gen = AtomicU64::new(3);
        let sid = Uuid::new_v4();
        let stale = SessionStreamFrame::output(1, sid, 2, 0, b"old");
        assert!(translate_inbound_frame(&stale, 9, &min_gen).is_none());

        let fresh = SessionStreamFrame::output(1, sid, 3, 128, b"fresh");
        let ev = translate_inbound_frame(&fresh, 9, &min_gen).unwrap();
        assert_eq!(ev.account_epoch, 9);
        assert_eq!(ev.kind, "output");
        assert_eq!(ev.start_offset, Some(128));
        assert_eq!(ev.data_b64.as_deref(), Some(BASE64.encode(b"fresh").as_str()));
    }

    #[test]
    fn snapshot_barrier_advances_min_output_generation() {
        let min_gen = AtomicU64::new(1);
        let sid = Uuid::new_v4();
        let barrier = SnapshotBarrierPayload {
            barrier_seq: 7,
            at_offset: 1024,
            resize_seq: 2,
            cols: 120,
            rows: 36,
            degraded: false,
            state_b64: BASE64.encode(b"screen"),
            parser_carry_b64: String::new(),
        };
        let frame = SessionStreamFrame::new(
            SessionStreamFrameKind::SnapshotBarrier,
            2,
            sid,
            4,
            serde_json::to_vec(&barrier).unwrap(),
        );
        let ev = translate_inbound_frame(&frame, 11, &min_gen).unwrap();
        assert_eq!(ev.kind, "snapshot_barrier");
        assert_eq!(ev.account_epoch, 11);
        assert_eq!(min_gen.load(Ordering::Acquire), 4);
    }

    #[tokio::test]
    async fn wire_auth_context_awaits_ordered_transition_before_exposing_new_epoch() {
        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let epoch = Arc::new(AtomicU64::new(1));
        let daemon_epoch = Arc::new(AtomicU64::new(1));

        let log_sync = Arc::clone(&log);
        let ep_sync = Arc::clone(&epoch);
        let dep_sync = Arc::clone(&daemon_epoch);

        let log_daemon = Arc::clone(&log);
        let dep_read = Arc::clone(&daemon_epoch);

        let ctx = resolve_wire_auth_context_ordered(
            move || async move {
                log_sync.lock().unwrap().push("daemon_transition_start");
                tokio::time::sleep(Duration::from_millis(15)).await;
                dep_sync.store(2, Ordering::Release);
                log_sync.lock().unwrap().push("daemon_transition_complete");
                ep_sync.store(2, Ordering::Release);
                log_sync.lock().unwrap().push("desktop_epoch_exposed");
                Ok(())
            },
            || epoch.load(Ordering::Acquire),
            || true,
            move || async move {
                log_daemon.lock().unwrap().push("read_daemon_context");
                Ok((dep_read.load(Ordering::Acquire), "user-b".to_string()))
            },
        )
        .await
        .expect("wire auth context must resolve after transition sync");

        assert_eq!(ctx.desktop_auth_epoch, 2);
        assert_eq!(ctx.daemon_account_epoch, 2);
        assert_eq!(ctx.daemon_principal_id, "user-b");
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "daemon_transition_start",
                "daemon_transition_complete",
                "desktop_epoch_exposed",
                "read_daemon_context"
            ]
        );
    }

    #[tokio::test]
    async fn wire_auth_context_rejects_sign_out_or_epoch_bump_during_async_daemon_query() {
        let epoch = Arc::new(AtomicU64::new(4));
        let ep_mut = Arc::clone(&epoch);
        let err = resolve_wire_auth_context_ordered(
            || async { Ok(()) },
            || epoch.load(Ordering::Acquire),
            || true,
            move || async move {
                ep_mut.store(5, Ordering::Release);
                Ok((5, "user-b".to_string()))
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("AccountEpochMismatch"));

        let signed_in = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let signed_mut = Arc::clone(&signed_in);
        let err2 = resolve_wire_auth_context_ordered(
            || async { Ok(()) },
            || 4,
            || signed_in.load(Ordering::Acquire),
            move || async move {
                signed_mut.store(false, Ordering::Release);
                Ok((4, "user-a".to_string()))
            },
        )
        .await
        .unwrap_err();
        assert!(err2.contains("signed out"));

        // Failed daemon transition sync MUST keep new wire context unavailable!
        let daemon_read_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let read_flag = Arc::clone(&daemon_read_called);
        let err3 = resolve_wire_auth_context_ordered(
            || async { Err("Local MeshHarbor daemon unreachable".to_string()) },
            || 4,
            || true,
            move || async move {
                read_flag.store(true, Ordering::Release);
                Ok((4, "user-a".to_string()))
            },
        )
        .await
        .unwrap_err();
        assert!(err3.contains("unreachable"));
        assert!(
            !daemon_read_called.load(Ordering::Acquire),
            "wire auth context must NOT be exposed when daemon transition sync fails"
        );
    }

    #[test]
    fn open_stream_input_accepts_dual_epoch_fields_and_rejects_missing_or_conflicting() {
        let base = serde_json::json!({
            "agent_id": "507f1f77bcf86cd799439011",
            "session_id": Uuid::new_v4().to_string(),
            "host_incarnation": Uuid::new_v4().to_string(),
            "role": "writer"
        });
        let missing: OpenTerminalStreamInput = serde_json::from_value(base.clone()).unwrap();
        assert!(missing.require_desktop_auth_epoch().is_err());

        let mut both = base.clone();
        both["desktop_auth_epoch"] = serde_json::json!(5);
        both["account_epoch"] = serde_json::json!(5);
        both["tenant_id"] = serde_json::json!("65f000000000000000000001");
        let ok: OpenTerminalStreamInput = serde_json::from_value(both).unwrap();
        assert_eq!(ok.require_desktop_auth_epoch().unwrap(), 5);
        assert_eq!(ok.tenant_id.as_deref(), Some("65f000000000000000000001"));

        let mut conflict = base;
        conflict["desktop_auth_epoch"] = serde_json::json!(5);
        conflict["account_epoch"] = serde_json::json!(6);
        let bad: OpenTerminalStreamInput = serde_json::from_value(conflict).unwrap();
        assert!(bad.require_desktop_auth_epoch().is_err());
    }

    #[tokio::test]
    async fn remote_stream_open_acquires_signed_in_grant_and_fails_closed_on_denial() {
        let tenant_id = "65f000000000000000000001";
        let local_agent = "65f000000000000000000010";
        let remote_agent = "65f000000000000000000033";
        let daemon = DaemonSessionIdentity {
            account_epoch: 8,
            principal_id: "signed-in-carol".to_string(),
            local_agent_id: Some(local_agent.to_string()),
        };

        // 1. Local target skips remote grant acquisition.
        let local_res = ensure_remote_stream_grant_with(
            15,
            &daemon,
            local_agent,
            Some(tenant_id),
            |ep| (ep == 15).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
            |_| async { Ok(None) },
            |_, _, _, _, _| async { Err("must not acquire grant for local agent".into()) },
        )
        .await
        .expect("local stream must skip remote grant");
        assert!(local_res.is_none());

        // 2. Remote target binds signed-in-account grant before WS connect.
        let bound = ensure_remote_stream_grant_with(
            15,
            &daemon,
            remote_agent,
            Some(tenant_id),
            |ep| (ep == 15).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
            |_| async { Ok(None) },
            |ep, d_ep, principal, tid, aid| async move {
                assert_eq!(ep, 15);
                assert_eq!(d_ep, 8);
                assert_eq!(principal, "signed-in-carol");
                assert_eq!(tid, tenant_id);
                assert_eq!(aid, remote_agent);
                Ok(crate::terminal_bridge::BoundRemoteGrant {
                    prepare_id: "prep-stream-1".to_string(),
                    grant_id: "grant-stream-1".to_string(),
                    expires_at_ms: 4_000_000_000_000,
                })
            },
        )
        .await
        .expect("remote stream must acquire grant")
        .expect("remote stream must return bound grant");
        assert_eq!(bound.grant_id, "grant-stream-1");

        // 3. Remote target with missing tenant_id fails closed.
        let err_missing = ensure_remote_stream_grant_with(
            15,
            &daemon,
            remote_agent,
            None,
            |ep| (ep == 15).then_some(()).ok_or_else(|| "AccountEpochMismatch".into()),
            |_| async { Ok(None) },
            |_, _, _, _, _| async { Err("should not reach acquire without tenant_id".into()) },
        )
        .await
        .unwrap_err();
        assert!(err_missing.contains("requires tenant_id"));

        // 4. Remote target fails closed when epoch changes mid-flight.
        let live_epoch = Arc::new(AtomicU64::new(15));
        let ep_chk = Arc::clone(&live_epoch);
        let ep_mut = Arc::clone(&live_epoch);
        let err_epoch = ensure_remote_stream_grant_with(
            15,
            &daemon,
            remote_agent,
            Some(tenant_id),
            move |ep| {
                let cur = ep_chk.load(Ordering::Acquire);
                (cur == ep).then_some(()).ok_or_else(|| "AccountEpochMismatch".into())
            },
            |_| async { Ok(None) },
            move |_, _, _, _, _| async move {
                ep_mut.store(16, Ordering::Release);
                Ok(crate::terminal_bridge::BoundRemoteGrant {
                    prepare_id: "prep-stream-stale".to_string(),
                    grant_id: "grant-stream-stale".to_string(),
                    expires_at_ms: 4_000_000_000_000,
                })
            },
        )
        .await
        .unwrap_err();
        assert!(err_epoch.contains("AccountEpochMismatch"));
    }
}
