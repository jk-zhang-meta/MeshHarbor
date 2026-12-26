//! Single-owner Agent WebSocket control plane and Dual-Identity HTTP fleet/SSH APIs
//! (Codex P0-1, P0-2, P0-6, P1).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::{SinkExt, StreamExt};
use meshharbor_remote_control::models::VpnTopologyPayload;
use meshharbor_remote_control::signaling::{
    AgentCloseReason, NetmapPeer, NetmapService, OverlayJoinRefusal, OverlayNetworkInfo,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ssh_key::PublicKey as SshPublicKey;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::auth::extract_error_message;
use crate::config::{MOBILE_AGENT_VERSION, decode_wg_key, http_to_ws_base};
use crate::error::{MobileError, Result};
use crate::overlay::{OverlayEngine, connect_protected_ws};
use crate::types::{AccountProfile, MobileOs, OverlayBridge, SharedSocketProtector};

/// Coalesced mobile WS cadence (unifies previous 25s ping + 30s heartbeat into one wakeup).
const WS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// Suppress redundant WS `Ping` when inbound traffic arrived within this window.
const WS_PING_SUPPRESS_WINDOW: Duration = Duration::from_secs(20);
const WS_RX_DEADLINE: Duration = Duration::from_secs(80);
const WS_BACKOFF_MAX: Duration = Duration::from_secs(15);
/// Hard raw HTTP body ceiling for `GET /api/account/clipboard/history` (10 MiB) so iOS
/// `MeshHarborTunnel` (`NEPacketTunnelProvider`) never buffers an unbounded response in RAM
/// (6 MiB raw ring budget -> ~8 MiB Base64 + JSON envelope < 10 MiB) (P1-15).
pub const MAX_CLIPBOARD_HISTORY_HTTP_BYTES: usize = 10 * 1024 * 1024;

/// Event sink callback delivering structured JSON events to Swift/Kotlin.
pub type EventCallback = Arc<dyn Fn(String) + Send + Sync>;

/// Optional listener invoked whenever the server pushes a live `rc:vpn.topology` frame,
/// carrying the originating `(account_id, conn_generation, payload)` for strict fencing.
pub type VpnTopologyCallback = Arc<dyn Fn(String, u64, VpnTopologyPayload) + Send + Sync>;

/// Optional listener invoked whenever the server pushes a live `rc:account.clipboard_sync`
/// frame, carrying `(account_id, conn_generation, item_json)` for strict fencing.
pub type ClipboardSyncCallback = Arc<dyn Fn(String, u64, Value) + Send + Sync>;

/// Optional listener invoked whenever the server pushes a live `rc:account.quick_drop`
/// frame, carrying `(account_id, conn_generation, payload_json)` for strict fencing.
pub type QuickDropSignalCallback = Arc<dyn Fn(String, u64, Value) + Send + Sync>;

/// Optional multi-dimensional filter parameters forwarded to `GET /api/tenant/{tid}/device`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeviceListFilterParams {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub presence: Option<String>,
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<u64>,
    #[serde(default)]
    pub per_page: Option<u64>,
}

/// Outbound request body for `POST /api/tenant/{tid}/agent/{aid}/ssh`.
#[derive(Debug, Clone, Serialize)]
pub struct SshGrantRequest {
    pub public_key: String,
    #[serde(default)]
    pub session_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub two_factor_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// Raw server JSON response shape for `POST /api/tenant/{tid}/agent/{aid}/ssh`.
#[derive(Debug, Clone, Deserialize)]
pub struct RawSshGrantResponse {
    pub address: Option<String>,
    pub port: Option<u16>,
    pub name: Option<String>,
    pub grant_id: Option<String>,
    pub host_pubkey: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub error: Option<String>,
    pub two_factor: Option<String>,
    #[serde(default)]
    pub resume: bool,
}

/// Strictly validated SSH grant (Codex P1: never accepts HTTP 200 with `error`,
/// missing/unparseable `host_pubkey`, expired deadline, or unresolved 2FA challenge).
#[derive(Debug, Clone)]
pub struct ValidatedSshGrant {
    pub address: String,
    pub port: u16,
    pub name: Option<String>,
    pub grant_id: Option<String>,
    pub host_pubkey_openssh: String,
    pub expected_host_key: SshPublicKey,
    pub expires_at_ms: Option<u64>,
    pub resume: bool,
}

/// Validate a raw SSH grant JSON payload with fail-closed Codex P1 invariants.
pub fn validate_ssh_grant_response(
    raw: RawSshGrantResponse,
    now_ms: u64,
) -> Result<ValidatedSshGrant> {
    if let Some(tf_code) = raw
        .two_factor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let msg = raw
            .error
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("two-factor authentication required by target device")
            .to_string();
        return Err(MobileError::TwoFactorRequired {
            code: tf_code.to_string(),
            message: msg,
        });
    }

    if let Some(err) = raw
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(MobileError::Ssh(err.to_string()));
    }

    let address = raw
        .address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MobileError::Ssh("SSH grant response missing target address".into()))?
        .to_string();

    let port = raw
        .port
        .filter(|p| *p > 0)
        .ok_or_else(|| MobileError::Ssh("SSH grant response missing valid target port".into()))?;

    // Strict fail-closed host key pinning: NEVER fall back to TOFU when `host_pubkey` is absent!
    let host_pubkey_openssh = raw
        .host_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MobileError::Ssh(
                "target device has not published an SSH host_pubkey — refusing TOFU connection"
                    .into(),
            )
        })?
        .to_string();

    let expected_host_key = SshPublicKey::from_openssh(&host_pubkey_openssh).map_err(|e| {
        MobileError::Ssh(format!(
            "target SSH host_pubkey is invalid OpenSSH format: {e}"
        ))
    })?;

    if let Some(exp) = raw.expires_at_ms
        && exp <= now_ms
    {
        return Err(MobileError::Ssh(format!(
            "SSH grant already expired (expires_at_ms={exp}, now_ms={now_ms})"
        )));
    }

    Ok(ValidatedSshGrant {
        address,
        port,
        name: raw.name,
        grant_id: raw.grant_id,
        host_pubkey_openssh,
        expected_host_key,
        expires_at_ms: raw.expires_at_ms,
        resume: raw.resume,
    })
}

/// Manages the single-owner Agent WebSocket connection and dual-identity HTTP API queries.
pub struct ControlPlane {
    http: reqwest::Client,
    os: MobileOs,
    overlay: Arc<OverlayEngine>,
    protector: SharedSocketProtector,
    event_cb: EventCallback,
    ws_generation: AtomicU64,
    conn_attempt_generation: AtomicU64,
    /// Monotonic lifecycle generation bumped on every connect/disconnect/pause so delayed
    /// reconnect triggers (e.g. RC-host stop after explicit `overlay.disconnect`) and
    /// in-flight netmap frames can never race past a teardown (P1-21).
    control_gen: AtomicU64,
    active_ws_session: RwLock<(u64, Option<String>)>,
    /// Serializes synchronous overlay netmap/delta/service/ticket mutations against
    /// `disconnect_agent` credential clearing so an in-flight frame can never apply after
    /// disconnect clears overlay credentials (P1-21).
    overlay_mutation_lock: Mutex<()>,
    ws_connected: AtomicBool,
    ws_task: Mutex<Option<JoinHandle<()>>>,
    ws_rebind: Arc<Notify>,
    instance_id: String,
    vpn_topology_cb: RwLock<Option<VpnTopologyCallback>>,
    clipboard_sync_cb: RwLock<Option<ClipboardSyncCallback>>,
    quick_drop_signal_cb: RwLock<Option<QuickDropSignalCallback>>,
}

impl ControlPlane {
    pub fn new(
        http: reqwest::Client,
        os: MobileOs,
        overlay: Arc<OverlayEngine>,
        protector: SharedSocketProtector,
        event_cb: EventCallback,
    ) -> Arc<Self> {
        Arc::new(Self {
            http,
            os,
            overlay,
            protector,
            event_cb,
            ws_generation: AtomicU64::new(0),
            conn_attempt_generation: AtomicU64::new(0),
            control_gen: AtomicU64::new(0),
            active_ws_session: RwLock::new((0, None)),
            overlay_mutation_lock: Mutex::new(()),
            ws_connected: AtomicBool::new(false),
            ws_task: Mutex::new(None),
            ws_rebind: Arc::new(Notify::new()),
            instance_id: Uuid::new_v4().to_string(),
            vpn_topology_cb: RwLock::new(None),
            clipboard_sync_cb: RwLock::new(None),
            quick_drop_signal_cb: RwLock::new(None),
        })
    }

    /// Register or clear the live `rc:vpn.topology` push callback.
    pub fn set_vpn_topology_callback(&self, cb: Option<VpnTopologyCallback>) {
        *self.vpn_topology_cb.write() = cb;
    }

    /// Register or clear the live `rc:account.clipboard_sync` push callback.
    pub fn set_clipboard_sync_callback(&self, cb: Option<ClipboardSyncCallback>) {
        *self.clipboard_sync_cb.write() = cb;
    }

    /// Register or clear the live `rc:account.quick_drop` push callback.
    pub fn set_quick_drop_signal_callback(&self, cb: Option<QuickDropSignalCallback>) {
        *self.quick_drop_signal_cb.write() = cb;
    }

    /// Returns `true` iff `(account_id, generation)` still matches the currently active WS session.
    pub fn is_ws_session_current(&self, account_id: &str, generation: u64) -> bool {
        let session = self.active_ws_session.read();
        session.0 == generation && session.1.as_deref() == Some(account_id)
    }

    /// Returns the current `(conn_generation, active_account_id)` tuple for session fencing.
    pub fn current_ws_session(&self) -> (u64, Option<String>) {
        self.active_ws_session.read().clone()
    }

    /// Monotonic control-plane lifecycle generation (bumped on connect, disconnect, and pause).
    pub fn control_generation(&self) -> u64 {
        self.control_gen.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) async fn handle_test_server_text(
        &self,
        text: &str,
        account_id: &str,
        generation: u64,
        is_invite_only: bool,
    ) {
        let mut sink = futures::sink::drain();
        let _ = self
            .handle_server_text(text, account_id, generation, is_invite_only, &mut sink)
            .await;
    }

    #[cfg(test)]
    pub(crate) fn set_test_ws_session(&self, account_id: Option<&str>) -> u64 {
        let mut session = self.active_ws_session.write();
        let generation = self.conn_attempt_generation.fetch_add(1, Ordering::SeqCst) + 1;
        *session = (generation, account_id.map(str::to_string));
        generation
    }

    #[cfg(test)]
    pub(crate) fn dispatch_test_vpn_topology(
        &self,
        account_id: &str,
        generation: u64,
        payload: VpnTopologyPayload,
    ) {
        if let Some(cb) = self.vpn_topology_cb.read().clone() {
            cb(account_id.to_string(), generation, payload);
        }
    }

    #[cfg(test)]
    pub(crate) fn dispatch_test_clipboard_sync(
        &self,
        account_id: &str,
        generation: u64,
        item: Value,
    ) {
        if let Some(cb) = self.clipboard_sync_cb.read().clone() {
            cb(account_id.to_string(), generation, item);
        }
    }

    #[cfg(test)]
    pub(crate) fn dispatch_test_quick_drop_signal(
        &self,
        account_id: &str,
        generation: u64,
        payload: Value,
    ) {
        if let Some(cb) = self.quick_drop_signal_cb.read().clone() {
            cb(account_id.to_string(), generation, payload);
        }
    }

    pub fn is_ws_connected(&self) -> bool {
        self.ws_connected.load(Ordering::Relaxed)
    }

    pub fn os(&self) -> MobileOs {
        self.os
    }

    fn emit_event(&self, event: Value) {
        if let Ok(s) = serde_json::to_string(&event) {
            (self.event_cb)(s);
        }
    }

    /// Start (or replace) the SINGLE-OWNER Agent WebSocket + Overlay DERP transport for `account`.
    pub fn connect_agent(self: &Arc<Self>, account: &AccountProfile) -> Result<()> {
        let agent_token = account
            .agent_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                MobileError::Auth("account is missing agent_token for control WS".into())
            })?
            .to_string();
        let tenant_id = account
            .tenant_id
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| MobileError::Auth("account is missing tenant_id".into()))?
            .to_string();
        let wg_priv_b64 = account
            .wg_private_key_b64
            .as_deref()
            .ok_or_else(|| MobileError::Config("account is missing wg_private_key_b64".into()))?;
        let wg_priv = decode_wg_key(wg_priv_b64)?;

        // Single-owner guarantee: configure overlay and advance generations atomically
        // under `overlay_mutation_lock`, then abort any prior agent WS before spawning.
        let account_id = account.id.clone();
        let loop_generation = {
            let _ov_guard = self.overlay_mutation_lock.lock();
            self.overlay.set_identity(wg_priv, account.is_invite_only);
            self.overlay.start_transport(
                account.server_url.clone(),
                agent_token.clone(),
                tenant_id.clone(),
            );
            let mut session = self.active_ws_session.write();
            let loop_gen = self.ws_generation.fetch_add(1, Ordering::SeqCst) + 1;
            let conn_gen = self.conn_attempt_generation.fetch_add(1, Ordering::SeqCst) + 1;
            self.control_gen.fetch_add(1, Ordering::SeqCst);
            *session = (conn_gen, Some(account_id.clone()));
            loop_gen
        };
        if let Some(prev) = self.ws_task.lock().take() {
            prev.abort();
        }
        self.ws_connected.store(false, Ordering::Relaxed);

        let cp = Arc::clone(self);
        let server_url = account.server_url.clone();
        let device_name = account.device_name.clone();
        let is_invite_only = account.is_invite_only;

        let handle = tokio::spawn(async move {
            cp.run_agent_ws_loop(
                loop_generation,
                account_id,
                server_url,
                agent_token,
                tenant_id,
                device_name,
                is_invite_only,
            )
            .await;
        });
        *self.ws_task.lock() = Some(handle);
        Ok(())
    }

    /// Disconnect the active Agent WebSocket and clear overlay credentials atomically
    /// under `overlay_mutation_lock` so no in-flight netmap frame can apply afterwards (P1-21).
    pub fn disconnect_agent(&self) {
        {
            let _ov_guard = self.overlay_mutation_lock.lock();
            let mut session = self.active_ws_session.write();
            let _loop_gen = self.ws_generation.fetch_add(1, Ordering::SeqCst) + 1;
            let conn_gen = self.conn_attempt_generation.fetch_add(1, Ordering::SeqCst) + 1;
            self.control_gen.fetch_add(1, Ordering::SeqCst);
            *session = (conn_gen, None);
            drop(session);
            self.overlay.clear_credentials();
        }
        if let Some(prev) = self.ws_task.lock().take() {
            prev.abort();
        }
        self.ws_connected.store(false, Ordering::Relaxed);
        self.emit_event(json!({ "type": "control.disconnected" }));
    }

    /// Yield the single-owner `role=agent` WS slot (e.g. while `RcManager::start_host`
    /// owns screen-sharing signaling) without tearing down active overlay WireGuard/DERP state.
    pub fn pause_agent_ws_keep_overlay(&self) -> bool {
        self.pause_agent_ws_keep_overlay_with_gen().is_some()
    }

    /// Like [`Self::pause_agent_ws_keep_overlay`], returning the monotonic `control_gen`
    /// recorded at pause time so an intervening explicit `overlay.disconnect` prevents
    /// automatic reconnection when RC host stops (P1-21).
    pub fn pause_agent_ws_keep_overlay_with_gen(&self) -> Option<u64> {
        let was_active = self.ws_task.lock().take().map(|h| h.abort()).is_some();
        if was_active {
            let _ov_guard = self.overlay_mutation_lock.lock();
            let mut session = self.active_ws_session.write();
            let _loop_gen = self.ws_generation.fetch_add(1, Ordering::SeqCst) + 1;
            let conn_gen = self.conn_attempt_generation.fetch_add(1, Ordering::SeqCst) + 1;
            let next_ctrl_gen = self.control_gen.fetch_add(1, Ordering::SeqCst) + 1;
            *session = (conn_gen, None);
            self.ws_connected.store(false, Ordering::Relaxed);
            Some(next_ctrl_gen)
        } else {
            None
        }
    }

    /// Wake the Agent WS loop to reconnect on a new mobile network (Wi-Fi <-> 5G).
    pub fn rebind_network(&self) {
        self.ws_rebind.notify_waiters();
    }

    async fn run_agent_ws_loop(
        self: Arc<Self>,
        loop_generation: u64,
        account_id: String,
        server_url: String,
        agent_token: String,
        tenant_id: String,
        device_name: String,
        is_invite_only: bool,
    ) {
        let mut backoff = Duration::from_secs(1);

        while self.ws_generation.load(Ordering::SeqCst) == loop_generation {
            let Ok(ws_base) = http_to_ws_base(&server_url) else {
                warn!("control ws: invalid server URL");
                return;
            };
            let ws_url = format!(
                "{ws_base}/ws?token={}&role=agent&tid={}",
                urlencoding::encode(&agent_token),
                urlencoding::encode(&tenant_id),
            );

            // Allocate a fresh per-attempt connection generation under the active-session
            // lock so delayed topology callbacks from a prior WebSocket socket can never
            // pass fencing after an automatic reconnect.
            let conn_generation = {
                let mut session = self.active_ws_session.write();
                if self.ws_generation.load(Ordering::SeqCst) != loop_generation {
                    return;
                }
                let conn_gen = self.conn_attempt_generation.fetch_add(1, Ordering::SeqCst) + 1;
                *session = (conn_gen, Some(account_id.clone()));
                conn_gen
            };

            match self
                .drive_single_ws(
                    loop_generation,
                    conn_generation,
                    &account_id,
                    &ws_url,
                    &device_name,
                    is_invite_only,
                )
                .await
            {
                WsExit::StopFatal => {
                    self.ws_connected.store(false, Ordering::Relaxed);
                    return;
                }
                WsExit::ReconnectImmediate => {
                    self.ws_connected.store(false, Ordering::Relaxed);
                    backoff = Duration::from_secs(1);
                }
                WsExit::ReconnectBackoff(was_connected) => {
                    self.ws_connected.store(false, Ordering::Relaxed);
                    if was_connected {
                        backoff = Duration::from_secs(1);
                    }
                    tokio::select! {
                        _ = self.ws_rebind.notified() => {
                            backoff = Duration::from_secs(1);
                        }
                        _ = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(WS_BACKOFF_MAX);
                        }
                    }
                }
            }
        }
    }

    async fn drive_single_ws(
        &self,
        loop_generation: u64,
        conn_generation: u64,
        account_id: &str,
        ws_url: &str,
        device_name: &str,
        is_invite_only: bool,
    ) -> WsExit {
        let ws = match connect_protected_ws(ws_url, &self.protector).await {
            Ok(ws) => ws,
            Err(e) => {
                debug!(%e, "control ws: connect failed");
                self.overlay
                    .set_last_error(Some(format!("Control WS: {e}")));
                return WsExit::ReconnectBackoff(false);
            }
        };

        let (mut tx, mut rx) = ws.split();

        // 1. Send `rc:agent.hello` immediately (VPN-only caps: has_input_permission = false).
        let hello = build_agent_hello_json(device_name, self.os);
        if let Err(e) = tx.send(Message::Text(hello.to_string().into())).await {
            warn!(%e, "control ws: failed sending rc:agent.hello");
            return WsExit::ReconnectBackoff(false);
        }

        // 2. Send `rc:overlay.join` immediately with required mobile capability flags.
        let join = build_overlay_join_json(&self.overlay.public_key_b64(), &self.instance_id);
        if let Err(e) = tx.send(Message::Text(join.to_string().into())).await {
            warn!(%e, "control ws: failed sending rc:overlay.join");
            return WsExit::ReconnectBackoff(false);
        }

        self.ws_connected.store(true, Ordering::Relaxed);
        self.overlay.set_last_error(None);
        info!("control ws: connected; sent rc:agent.hello + rc:overlay.join");
        self.emit_event(json!({ "type": "control.connected" }));

        // Coalesced single 30s cadence: always send required app heartbeat and check
        // independent RX liveness deadline; suppress redundant WS Ping when inbound
        // frames recently arrived (halving cellular radio wakeups).
        let mut cadence = tokio::time::interval(WS_HEARTBEAT_INTERVAL);
        cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        cadence.tick().await;

        let mut last_rx = Instant::now();

        loop {
            if self.ws_generation.load(Ordering::SeqCst) != loop_generation {
                return WsExit::StopFatal;
            }

            tokio::select! {
                _ = self.ws_rebind.notified() => {
                    info!("control ws: network rebind — cycling WS");
                    return WsExit::ReconnectImmediate;
                }
                _ = cadence.tick() => {
                    let silent = last_rx.elapsed();
                    if silent > WS_RX_DEADLINE {
                        warn!(silent_s = silent.as_secs(), "control ws: RX deadline exceeded — half-open socket");
                        return WsExit::ReconnectBackoff(true);
                    }
                    let hb = json!({
                        "t": "rc:agent.heartbeat",
                        "rss_mb": 0,
                        "cpu_pct": 0.0,
                        "active_sessions": 0
                    });
                    if tx.send(Message::Text(hb.to_string().into())).await.is_err() {
                        return WsExit::ReconnectBackoff(true);
                    }
                    if silent >= WS_PING_SUPPRESS_WINDOW
                        && tx.send(Message::Ping(Vec::new().into())).await.is_err()
                    {
                        return WsExit::ReconnectBackoff(true);
                    }
                }
                msg = rx.next() => {
                    match msg {
                        Some(Ok(Message::Text(text))) => {
                            last_rx = Instant::now();
                            match self
                                .handle_server_text(&text, account_id, conn_generation, is_invite_only, &mut tx)
                                .await
                            {
                                FrameAction::Continue => {}
                                FrameAction::StopFatal => return WsExit::StopFatal,
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            last_rx = Instant::now();
                            let _ = tx.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) | Some(Ok(Message::Frame(_))) => {
                            last_rx = Instant::now();
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            info!("control ws: closed by remote");
                            return WsExit::ReconnectBackoff(true);
                        }
                    }
                }
            }
        }
    }

    async fn handle_server_text<S>(
        &self,
        text: &str,
        account_id: &str,
        generation: u64,
        is_invite_only: bool,
        ws_tx: &mut S,
    ) -> FrameAction
    where
        S: futures::Sink<Message> + Unpin,
    {
        let Ok(val) = serde_json::from_str::<Value>(text) else {
            debug!("control ws: ignored non-JSON text frame");
            return FrameAction::Continue;
        };
        let Some(tag) = val.get("t").and_then(Value::as_str) else {
            return FrameAction::Continue;
        };

        match tag {
            "rc:overlay.netmap" => {
                #[derive(Deserialize)]
                struct NetmapFrame {
                    self_ip: String,
                    network: OverlayNetworkInfo,
                    #[serde(default)]
                    peers: Vec<NetmapPeer>,
                    #[serde(default)]
                    epoch: u64,
                }
                match serde_json::from_value::<NetmapFrame>(val) {
                    Ok(frame) => {
                        // Fence netmap mutation against `disconnect_agent()` under
                        // `overlay_mutation_lock` so an in-flight frame can NEVER apply
                        // after disconnect clears credentials (P1-21).
                        let applied = {
                            let _ov_guard = self.overlay_mutation_lock.lock();
                            if !self.is_ws_session_current(account_id, generation) {
                                return FrameAction::Continue;
                            }
                            self.overlay.apply_netmap(
                                &frame.self_ip,
                                &frame.network,
                                &frame.peers,
                            )
                        };
                        if let Err(e) = applied {
                            warn!(%e, "control ws: failed applying rc:overlay.netmap");
                        } else if self.is_ws_session_current(account_id, generation) {
                            if frame.epoch > 0 {
                                let ack = json!({
                                    "t": "rc:overlay.netmap_ack",
                                    "epoch": frame.epoch,
                                });
                                let _ = ws_tx.send(Message::Text(ack.to_string().into())).await;
                            }
                            if self.is_ws_session_current(account_id, generation) {
                                self.emit_event(json!({
                                    "type": "overlay.netmap",
                                    "self_ip": frame.self_ip,
                                    "peer_count": frame.peers.len(),
                                    "epoch": frame.epoch,
                                }));
                            }
                        }
                    }
                    Err(e) => warn!(%e, "control ws: failed parsing rc:overlay.netmap"),
                }
            }
            "rc:overlay.netmap_delta" => {
                #[derive(Deserialize)]
                struct DeltaFrame {
                    #[serde(default)]
                    epoch: u64,
                    #[serde(default)]
                    auth_revision: u64,
                    #[serde(default)]
                    upserts: Vec<NetmapPeer>,
                    #[serde(default)]
                    removes: Vec<String>,
                }
                match serde_json::from_value::<DeltaFrame>(val) {
                    Ok(frame) => {
                        {
                            let _ov_guard = self.overlay_mutation_lock.lock();
                            if !self.is_ws_session_current(account_id, generation) {
                                return FrameAction::Continue;
                            }
                            self.overlay.apply_netmap_delta(
                                frame.auth_revision,
                                &frame.upserts,
                                &frame.removes,
                            );
                        }
                        if self.is_ws_session_current(account_id, generation) {
                            if frame.epoch > 0 {
                                let ack = json!({
                                    "t": "rc:overlay.netmap_ack",
                                    "epoch": frame.epoch,
                                });
                                let _ = ws_tx.send(Message::Text(ack.to_string().into())).await;
                            }
                            if self.is_ws_session_current(account_id, generation) {
                                self.emit_event(json!({
                                    "type": "overlay.netmap_delta",
                                    "upserts": frame.upserts.len(),
                                    "removes": frame.removes.len(),
                                    "epoch": frame.epoch,
                                }));
                            }
                        }
                    }
                    Err(e) => warn!(%e, "control ws: failed parsing rc:overlay.netmap_delta"),
                }
            }
            "rc:overlay.service_map" => {
                // Codex invariant: NEVER synthesize or apply org service maps for temporary invite devices!
                if is_invite_only {
                    let _ov_guard = self.overlay_mutation_lock.lock();
                    if self.is_ws_session_current(account_id, generation) {
                        self.overlay.apply_service_map(0, &[]);
                    }
                    return FrameAction::Continue;
                }
                #[derive(Deserialize)]
                struct ServiceMapFrame {
                    #[serde(default)]
                    revision: u64,
                    #[serde(default)]
                    services: Vec<NetmapService>,
                }
                match serde_json::from_value::<ServiceMapFrame>(val) {
                    Ok(frame) => {
                        {
                            let _ov_guard = self.overlay_mutation_lock.lock();
                            if !self.is_ws_session_current(account_id, generation) {
                                return FrameAction::Continue;
                            }
                            self.overlay
                                .apply_service_map(frame.revision, &frame.services);
                        }
                        if self.is_ws_session_current(account_id, generation) {
                            self.emit_event(json!({
                                "type": "overlay.service_map",
                                "revision": frame.revision,
                                "count": frame.services.len(),
                            }));
                        }
                    }
                    Err(e) => warn!(%e, "control ws: failed parsing rc:overlay.service_map"),
                }
            }
            "rc:relay.derp_ticket" => {
                #[derive(Deserialize)]
                struct TicketFrame {
                    ticket: String,
                    exp: u64,
                }
                if let Ok(frame) = serde_json::from_value::<TicketFrame>(val) {
                    {
                        let _ov_guard = self.overlay_mutation_lock.lock();
                        if !self.is_ws_session_current(account_id, generation) {
                            return FrameAction::Continue;
                        }
                        self.overlay.set_derp_ticket(frame.ticket, frame.exp);
                    }
                    if self.is_ws_session_current(account_id, generation) {
                        self.emit_event(json!({
                            "type": "relay.derp_ticket",
                            "exp": frame.exp,
                        }));
                    }
                }
            }
            "rc:overlay.force_derp" => {
                #[derive(Deserialize)]
                struct ForceDerpFrame {
                    peer_node_id: String,
                    ttl_ms: u64,
                    #[serde(default)]
                    derp_url: Option<String>,
                }
                if let Ok(frame) = serde_json::from_value::<ForceDerpFrame>(val) {
                    let needs_ticket = frame.derp_url.is_some();
                    {
                        let _ov_guard = self.overlay_mutation_lock.lock();
                        if !self.is_ws_session_current(account_id, generation) {
                            return FrameAction::Continue;
                        }
                        self.overlay.apply_force_derp(
                            &frame.peer_node_id,
                            frame.ttl_ms,
                            frame.derp_url.clone(),
                        );
                    }
                    if self.is_ws_session_current(account_id, generation) {
                        if needs_ticket {
                            let req = json!({ "t": "rc:relay.derp_ticket_request" });
                            let _ = ws_tx.send(Message::Text(req.to_string().into())).await;
                        }
                        if self.is_ws_session_current(account_id, generation) {
                            self.emit_event(json!({
                                "type": "overlay.force_derp",
                                "peer_node_id": frame.peer_node_id,
                                "ttl_ms": frame.ttl_ms,
                            }));
                        }
                    }
                }
            }
            "rc:overlay.join_refused" => {
                #[derive(Deserialize)]
                struct RefusedFrame {
                    reason: OverlayJoinRefusal,
                    #[serde(default)]
                    detail: String,
                }
                if let Ok(frame) = serde_json::from_value::<RefusedFrame>(val) {
                    if !self.is_ws_session_current(account_id, generation) {
                        return FrameAction::Continue;
                    }
                    warn!(reason = ?frame.reason, detail = %frame.detail, "control ws: overlay join refused");
                    self.overlay.set_last_error(Some(frame.detail.clone()));
                    self.emit_event(json!({
                        "type": "overlay.join_refused",
                        "reason": frame.reason,
                        "detail": frame.detail,
                        "retryable": frame.reason.is_retryable(),
                    }));
                    if !frame.reason.is_retryable() {
                        return FrameAction::StopFatal;
                    }
                }
            }
            "rc:vpn.topology" => {
                if is_invite_only || !self.is_ws_session_current(account_id, generation) {
                    return FrameAction::Continue;
                }
                match serde_json::from_value::<VpnTopologyPayload>(val) {
                    Ok(payload) => {
                        if !self.is_ws_session_current(account_id, generation) {
                            return FrameAction::Continue;
                        }
                        self.emit_event(json!({
                            "type": "vpn.topology",
                            "account_id": account_id,
                            "conn_generation": generation,
                            "credential_rev": payload.credential_rev,
                            "exit_count": payload.exits.len(),
                            "entry_count": payload.entries.len(),
                            "gateway_count": payload.manageable_gateways.len(),
                        }));
                        if let Some(cb) = self.vpn_topology_cb.read().clone() {
                            cb(account_id.to_string(), generation, payload);
                        }
                    }
                    Err(e) => warn!(%e, "control ws: failed parsing rc:vpn.topology"),
                }
            }
            "rc:account.clipboard_sync" => {
                if is_invite_only || !self.is_ws_session_current(account_id, generation) {
                    return FrameAction::Continue;
                }
                if let Some(mut item) = val.get("item").cloned() {
                    if let Some(obj) = item.as_object_mut()
                        && !obj.contains_key("concealed")
                        && let Some(c) = val
                            .get("concealed")
                            .and_then(Value::as_bool)
                            .or_else(|| val.get("is_concealed").and_then(Value::as_bool))
                            .or_else(|| val.get("is_sensitive").and_then(Value::as_bool))
                            .or_else(|| val.get("sensitive").and_then(Value::as_bool))
                    {
                        obj.insert("concealed".to_string(), Value::Bool(c));
                    }
                    if let Some(cb) = self.clipboard_sync_cb.read().clone() {
                        cb(account_id.to_string(), generation, item);
                    }
                }
            }
            "rc:account.quick_drop" => {
                if !self.is_ws_session_current(account_id, generation) {
                    return FrameAction::Continue;
                }
                if let Some(payload) = val.get("payload").cloned()
                    && let Some(cb) = self.quick_drop_signal_cb.read().clone()
                {
                    cb(account_id.to_string(), generation, payload);
                }
            }
            "rc:agent.goodbye" => {
                #[derive(Deserialize)]
                struct GoodbyeFrame {
                    reason: AgentCloseReason,
                }
                if let Ok(frame) = serde_json::from_value::<GoodbyeFrame>(val) {
                    warn!(reason = ?frame.reason, "control ws: received rc:agent.goodbye");
                    self.emit_event(json!({
                        "type": "agent.goodbye",
                        "reason": frame.reason,
                    }));
                    if matches!(
                        frame.reason,
                        AgentCloseReason::AgentDeleted | AgentCloseReason::PolicyRejected
                    ) {
                        return FrameAction::StopFatal;
                    }
                }
            }
            other => {
                debug!(tag = other, "control ws: ignored unhandled server message");
            }
        }

        FrameAction::Continue
    }

    // ─── Dual-Identity User / Agent HTTP APIs ────────────────────────────────

    /// List devices via `GET /api/tenant/{tid}/device` (user session) or
    /// `GET /api/agent/self/devices` (agent token), forwarding optional two-tier
    /// filter parameters (`presence`, `access`, `os`, `role`, `owner_user_id`, `q`)
    /// with seamless older-server fallback, and ALWAYS annotating `"is_self"` accurately.
    pub async fn list_devices(
        &self,
        account: &AccountProfile,
        filter: &DeviceListFilterParams,
    ) -> Result<Value> {
        let want_self = matches!(filter.scope.as_deref(), Some("self"));
        let want_tenant = matches!(filter.scope.as_deref(), Some("tenant"));
        let self_overlay_ip = self.overlay.self_overlay_ip().map(|ip| ip.to_string());
        let self_wg_pub = self.overlay.public_key_b64();

        if !want_self
            && !account.is_invite_only
            && let (Some(user_tok), Some(tid)) = (
                account
                    .user_access_token
                    .as_deref()
                    .filter(|t| !t.is_empty()),
                account.tenant_id.as_deref().filter(|t| !t.is_empty()),
            )
        {
            let base_url = format!(
                "{}/api/tenant/{}/device",
                account.server_url,
                urlencoding::encode(tid)
            );
            let qs = build_device_list_query_string(filter);
            let url = if qs.is_empty() {
                base_url.clone()
            } else {
                format!("{base_url}?{qs}")
            };

            match self.http_get_json(&url, user_tok, None).await {
                Ok(mut v) => {
                    annotate_self_device(
                        &mut v,
                        account,
                        self_overlay_ip.as_deref(),
                        Some(&self_wg_pub),
                    );
                    return Ok(v);
                }
                Err(e) if !qs.is_empty() && e.to_string().contains("HTTP 400") => {
                    // Older server rejected a newer filter query param: retry plain listing
                    // so mobile client can seamlessly apply local fallback filtering.
                    debug!(%e, "device filter query rejected (HTTP 400); retrying plain listing");
                    let fallback_url = format!("{base_url}?per_page=100");
                    if let Ok(mut v) = self.http_get_json(&fallback_url, user_tok, None).await {
                        annotate_self_device(
                            &mut v,
                            account,
                            self_overlay_ip.as_deref(),
                            Some(&self_wg_pub),
                        );
                        return Ok(v);
                    }
                    if want_tenant {
                        return Err(e);
                    }
                }
                Err(e) if want_tenant => return Err(e),
                Err(e) => {
                    debug!(%e, "tenant device listing failed; falling back to /api/agent/self/devices");
                }
            }
        }

        let agent_tok = require_agent_token(account)?;
        let url = format!("{}/api/agent/self/devices?per_page=100", account.server_url);
        let mut v = self.http_get_json(&url, agent_tok, None).await?;
        annotate_self_device(
            &mut v,
            account,
            self_overlay_ip.as_deref(),
            Some(&self_wg_pub),
        );
        Ok(v)
    }

    /// List exposed private services via `GET /api/overlay/services` or `GET /api/agent/self/services`.
    /// Never synthesizes or returns org services for temporary invite devices!
    pub async fn list_services(
        &self,
        account: &AccountProfile,
        scope: Option<&str>,
    ) -> Result<Value> {
        if account.is_invite_only {
            return Ok(json!({
                "services": [],
                "temporary_restricted": true,
            }));
        }

        let want_self = matches!(scope, Some("self"));
        let want_tenant = matches!(scope, Some("tenant"));

        if !want_self
            && let (Some(user_tok), Some(tid)) = (
                account
                    .user_access_token
                    .as_deref()
                    .filter(|t| !t.is_empty()),
                account.tenant_id.as_deref().filter(|t| !t.is_empty()),
            )
        {
            let url = format!(
                "{}/api/overlay/services?tenant_id={}",
                account.server_url,
                urlencoding::encode(tid)
            );
            match self.http_get_json(&url, user_tok, Some(tid)).await {
                Ok(v) => return Ok(v),
                Err(e) if want_tenant => return Err(e),
                Err(e) => {
                    debug!(%e, "user /api/overlay/services failed; falling back to /api/agent/self/services");
                }
            }
        }

        let agent_tok = require_agent_token(account)?;
        let url = format!("{}/api/agent/self/services", account.server_url);
        self.http_get_json(&url, agent_tok, None).await
    }

    /// List ONLY approved exit nodes (`"0.0.0.0/0"` in approved routes), combining live
    /// netmap candidates with `GET /api/tenant/{tid}/overlay-node` when user session is available.
    pub async fn list_exit_nodes(&self, account: &AccountProfile) -> Result<Value> {
        let live_approved = self.overlay.list_approved_exit_nodes();

        let mut server_approved: Vec<Value> = Vec::new();
        if !account.is_invite_only
            && let (Some(user_tok), Some(tid)) = (
                account
                    .user_access_token
                    .as_deref()
                    .filter(|t| !t.is_empty()),
                account.tenant_id.as_deref().filter(|t| !t.is_empty()),
            )
        {
            let url = format!(
                "{}/api/tenant/{}/overlay-node",
                account.server_url,
                urlencoding::encode(tid)
            );
            if let Ok(raw) = self.http_get_json(&url, user_tok, None).await {
                let items = raw
                    .as_array()
                    .or_else(|| raw.get("nodes").and_then(Value::as_array))
                    .or_else(|| raw.get("items").and_then(Value::as_array));
                if let Some(nodes) = items {
                    for node in nodes {
                        if node_has_approved_default_route(node) {
                            server_approved.push(node.clone());
                        }
                    }
                }
            }
        }

        Ok(json!({
            "live_approved_exit_nodes": live_approved,
            "server_approved_exit_nodes": server_approved,
        }))
    }

    /// List GPU fleet via `GET /api/tenant/{tid}/gpu/fleet` or `GET /api/agent/self/gpu/fleet`.
    pub async fn list_gpu_fleet(
        &self,
        account: &AccountProfile,
        scope: Option<&str>,
    ) -> Result<Value> {
        let want_self = matches!(scope, Some("self"));
        let want_tenant = matches!(scope, Some("tenant"));

        if !want_self
            && !account.is_invite_only
            && let (Some(user_tok), Some(tid)) = (
                account
                    .user_access_token
                    .as_deref()
                    .filter(|t| !t.is_empty()),
                account.tenant_id.as_deref().filter(|t| !t.is_empty()),
            )
        {
            let url = format!(
                "{}/api/tenant/{}/gpu/fleet",
                account.server_url,
                urlencoding::encode(tid)
            );
            match self.http_get_json(&url, user_tok, None).await {
                Ok(v) => return Ok(v),
                Err(e) if want_tenant => return Err(e),
                Err(e) => {
                    debug!(%e, "tenant gpu fleet failed; falling back to /api/agent/self/gpu/fleet");
                }
            }
        }

        let agent_tok = require_agent_token(account)?;
        let url = format!("{}/api/agent/self/gpu/fleet", account.server_url);
        self.http_get_json(&url, agent_tok, None).await
    }

    /// Mint and strictly validate an ephemeral MeshHarbor SSH grant (`POST /api/tenant/{tid}/agent/{aid}/ssh`).
    pub async fn request_ssh_grant(
        &self,
        account: &AccountProfile,
        target_agent_id: &str,
        tenant_id_override: Option<&str>,
        req: &SshGrantRequest,
    ) -> Result<ValidatedSshGrant> {
        if account.is_invite_only {
            return Err(MobileError::Auth(
                "temporary invite accounts cannot originate user SSH sessions".into(),
            ));
        }
        let user_tok = account
            .user_access_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                MobileError::Auth("SSH requires a personal user session (sign in first)".into())
            })?;
        let tid = tenant_id_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| account.tenant_id.as_deref().filter(|s| !s.is_empty()))
            .ok_or_else(|| {
                MobileError::InvalidArgument("missing tenant_id for SSH grant".into())
            })?;
        let aid = target_agent_id.trim();
        if aid.is_empty() {
            return Err(MobileError::InvalidArgument(
                "target agent_id cannot be empty".into(),
            ));
        }

        let url = format!(
            "{}/api/tenant/{}/agent/{}/ssh",
            account.server_url,
            urlencoding::encode(tid),
            urlencoding::encode(aid),
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(user_tok)
            .json(req)
            .send()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            // Even on non-200, inspect for structured two_factor error first.
            if let Ok(raw) = serde_json::from_str::<RawSshGrantResponse>(&body)
                && let Some(tf) = raw
                    .two_factor
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                return Err(MobileError::TwoFactorRequired {
                    code: tf.to_string(),
                    message: raw.error.unwrap_or_else(|| extract_error_message(&body)),
                });
            }
            return Err(MobileError::Ssh(format!(
                "SSH grant request failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body)
            )));
        }

        let raw: RawSshGrantResponse = serde_json::from_str(&body)
            .map_err(|e| MobileError::Protocol(format!("invalid SSH grant response JSON: {e}")))?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        validate_ssh_grant_response(raw, now_ms)
    }

    // ─── Zero-Subscription Smart Mesh VPN Control Plane APIs ────────────────

    /// Fetch the user's RBAC-filtered Smart Mesh VPN topology via
    /// `GET /api/tenant/{tid}/vpn/topology` using the authenticated user token.
    pub async fn fetch_vpn_topology(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "Smart Mesh VPN topology")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/topology",
            account.server_url,
            urlencoding::encode(tid),
        );
        self.http_get_json(&url, user_tok, None).await
    }

    /// Fetch the enrolled device's Smart Mesh VPN topology via
    /// `GET /api/agent/self/vpn/topology` using the agent token (fallback for extension/daemon contexts).
    pub async fn fetch_agent_self_vpn_topology(&self, account: &AccountProfile) -> Result<Value> {
        if account.is_invite_only {
            return Err(MobileError::Auth(
                "temporary invite accounts cannot access Smart Mesh VPN".into(),
            ));
        }
        let agent_tok = require_agent_token(account)?;
        let url = format!("{}/api/agent/self/vpn/topology", account.server_url);
        self.http_get_json(&url, agent_tok, None).await
    }

    /// Fetch the user's current Smart Mesh VPN profile via
    /// `GET /api/tenant/{tid}/vpn/profile`.
    pub async fn fetch_vpn_profile(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "Smart Mesh VPN profile")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/profile",
            account.server_url,
            urlencoding::encode(tid),
        );
        self.http_get_json(&url, user_tok, None).await
    }

    /// List server-hosted VPN routing templates (`GET /api/tenant/{tid}/vpn/templates`).
    pub async fn fetch_vpn_templates(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "Smart Mesh VPN templates")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/templates",
            account.server_url,
            urlencoding::encode(tid),
        );
        self.http_get_json(&url, user_tok, None).await
    }

    /// Download a server-hosted VPN routing template JSON using the authenticated user session
    /// (`GET /api/tenant/{tid}/vpn/templates/{id}`), automatically falling back to agent-only auth
    /// (`GET /api/agent/self/vpn/templates/{id}`) when no user access token is present (e.g.
    /// iOS NetworkExtension or agent-only daemon contexts).
    /// Supports optional `If-None-Match` ETag (`Ok(None)` on `304 Not Modified`).
    pub async fn fetch_vpn_template(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        template_id: &str,
        if_none_match: Option<&str>,
    ) -> Result<Option<Value>> {
        if account.is_invite_only {
            return Err(MobileError::Auth(
                "temporary invite accounts cannot access Smart Mesh VPN template".into(),
            ));
        }
        let has_user_token = account
            .user_access_token
            .as_deref()
            .map(str::trim)
            .is_some_and(|t| !t.is_empty());
        if !has_user_token {
            return self
                .fetch_agent_self_vpn_template(account, template_id, if_none_match)
                .await;
        }
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "Smart Mesh VPN template")?;
        let id = require_non_empty_id(template_id, "template_id")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/templates/{}",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(tid),
            urlencoding::encode(id),
        );
        self.http_get_optional_etag_json(&url, user_tok, if_none_match)
            .await
    }

    /// Download a server-hosted VPN routing template JSON via
    /// `GET /api/agent/self/vpn/templates/{id}` using the enrolled device's `agent_token`.
    pub async fn fetch_agent_self_vpn_template(
        &self,
        account: &AccountProfile,
        template_id: &str,
        if_none_match: Option<&str>,
    ) -> Result<Option<Value>> {
        if account.is_invite_only {
            return Err(MobileError::Auth(
                "temporary invite accounts cannot access Smart Mesh VPN template".into(),
            ));
        }
        let agent_tok = require_agent_token(account)?;
        let id = require_non_empty_id(template_id, "template_id")?;
        let url = format!(
            "{}/api/agent/self/vpn/templates/{}",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(id),
        );
        self.http_get_optional_etag_json(&url, agent_tok, if_none_match)
            .await
    }

    async fn http_get_optional_etag_json(
        &self,
        url: &str,
        bearer_token: &str,
        if_none_match: Option<&str>,
    ) -> Result<Option<Value>> {
        let mut req = self.http.get(url).bearer_auth(bearer_token);
        if let Some(etag) = if_none_match.map(str::trim).filter(|s| !s.is_empty()) {
            let clean = etag.trim_start_matches("W/").trim_matches('"');
            if !clean.is_empty() {
                req = req.header("If-None-Match", format!("\"{clean}\""));
            }
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Network(format!(
                "GET {url} failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body)
            )));
        }
        let val = serde_json::from_str::<Value>(&body)
            .map_err(|e| MobileError::Protocol(format!("invalid JSON from {url}: {e}")))?;
        Ok(Some(val))
    }

    /// Persist the user's Smart Mesh VPN template preset, per-group selections, and custom rules
    /// via `PUT /api/tenant/{tid}/vpn/profile`.
    pub async fn save_vpn_profile(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        body: &Value,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "Smart Mesh VPN profile")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/profile",
            account.server_url,
            urlencoding::encode(tid),
        );
        self.http_put_json(&url, user_tok, body).await
    }

    /// Inspect a manageable remote router gateway via
    /// `GET /api/tenant/{tid}/vpn/gateway/{aid}`.
    pub async fn get_vpn_gateway(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        agent_id: &str,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "VPN router gateway status")?;
        let aid = require_non_empty_id(agent_id, "agent_id")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/gateway/{}",
            account.server_url,
            urlencoding::encode(tid),
            urlencoding::encode(aid),
        );
        self.http_get_json(&url, user_tok, None).await
    }

    /// Update a manageable remote router gateway's declarative configuration via
    /// `PUT /api/tenant/{tid}/vpn/gateway/{aid}/config`.
    pub async fn put_vpn_gateway_config(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        agent_id: &str,
        body: &Value,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "VPN router gateway config")?;
        let aid = require_non_empty_id(agent_id, "agent_id")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/gateway/{}/config",
            account.server_url,
            urlencoding::encode(tid),
            urlencoding::encode(aid),
        );
        self.http_put_json(&url, user_tok, body).await
    }

    /// Run a correlated latency probe from a remote router gateway via
    /// `POST /api/tenant/{tid}/vpn/gateway/{aid}/probe`.
    pub async fn probe_vpn_gateway(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        agent_id: &str,
        body: &Value,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "VPN router gateway probe")?;
        let aid = require_non_empty_id(agent_id, "agent_id")?;
        let url = format!(
            "{}/api/tenant/{}/vpn/gateway/{}/probe",
            account.server_url,
            urlencoding::encode(tid),
            urlencoding::encode(aid),
        );
        self.http_post_json(&url, user_tok, body).await
    }

    // ─── MeshHarbor 8.0.0 Control Plane REST APIs ───────────────────────────

    /// Sync VPN 1-Account-1-Sub & custom subscription preferences via
    /// `GET /api/agent/self/vpn/subscriptions` (preferred — includes canonical auto nodes
    /// without leaking bearer URLs), falling back to `GET /api/tenant/{tid}/vpn/profiles/subscriptions`.
    pub async fn fetch_vpn_subscriptions(&self, account: &AccountProfile) -> Result<Value> {
        if account.is_invite_only {
            return Err(MobileError::Auth(
                "temporary invite accounts cannot access VPN subscriptions".into(),
            ));
        }
        let base = account.server_url.trim_end_matches('/');
        if let Some(agent_tok) = account
            .agent_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let url = format!("{base}/api/agent/self/vpn/subscriptions");
            match self.http_get_json(&url, agent_tok, None).await {
                Ok(v) => return Ok(v),
                Err(err) => {
                    if account
                        .user_access_token
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                    {
                        return Err(err);
                    }
                    debug!(%err, "agent self vpn subscriptions fetch failed; trying user profile endpoint");
                }
            }
        }
        let (user_tok, tid) =
            require_user_token_and_tenant(account, None, "VPN subscriptions")?;
        let url = format!(
            "{base}/api/tenant/{}/vpn/profiles/subscriptions",
            urlencoding::encode(tid),
        );
        self.http_get_json(&url, user_tok, None).await
    }

    /// Persist VPN active/custom subscription preferences via
    /// `PUT /api/agent/self/vpn/subscriptions` (fallback: `PUT /api/tenant/{tid}/vpn/profiles/subscriptions`).
    pub async fn put_vpn_subscriptions(
        &self,
        account: &AccountProfile,
        body: &Value,
    ) -> Result<Value> {
        if account.is_invite_only {
            return Err(MobileError::Auth(
                "temporary invite accounts cannot modify VPN subscriptions".into(),
            ));
        }
        let base = account.server_url.trim_end_matches('/');
        if let Some(agent_tok) = account
            .agent_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let url = format!("{base}/api/agent/self/vpn/subscriptions");
            match self.http_put_json(&url, agent_tok, body).await {
                Ok(v) => return Ok(v),
                Err(err) => {
                    // P1-20: Never swallow HTTP 409 Conflict into the legacy user fallback;
                    // propagate 409 immediately so CAS retry re-fetches and merges!
                    let is_conflict = matches!(&err, MobileError::Network(m) if m.contains("(HTTP 409)"));
                    if is_conflict
                        || account
                            .user_access_token
                            .as_deref()
                            .map(str::trim)
                            .is_none_or(str::is_empty)
                    {
                        return Err(err);
                    }
                    debug!(%err, "agent self vpn subscriptions PUT failed; trying user profile endpoint");
                }
            }
        }
        let (user_tok, tid) =
            require_user_token_and_tenant(account, None, "VPN subscriptions")?;
        let url = format!(
            "{base}/api/tenant/{}/vpn/profiles/subscriptions",
            urlencoding::encode(tid),
        );
        self.http_put_json(&url, user_tok, body).await
    }

    /// Download an external Clash/Shadowrocket subscription feed with bounded size (`<= 4 MiB`),
    /// bounded redirects (`<= 5`), SSRF redirect validation, and FR-135 `.no_proxy()`.
    pub async fn fetch_external_subscription_feed(
        &self,
        url: &str,
        allow_loopback: bool,
    ) -> Result<String> {
        let validated =
            crate::vpn_v8::validate_external_subscription_url(url, allow_loopback)?;
        let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            if !allow_loopback
                && let Some(host) = attempt.url().host_str()
                && crate::vpn_v8::is_forbidden_ssrf_host(host)
            {
                return attempt.error("redirect blocked by SSRF policy");
            }
            if !matches!(attempt.url().scheme(), "http" | "https") {
                return attempt.error("redirect scheme must be http or https");
            }
            attempt.follow()
        });
        let client = crate::auth::build_http_client_builder()
            .redirect(redirect_policy)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .user_agent(format!("MeshHarborMobile/{MOBILE_AGENT_VERSION}"))
            .build()
            .map_err(MobileError::Http)?;

        let mut resp = client.get(&validated).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(MobileError::Network(format!(
                "subscription feed fetch failed (HTTP {})",
                status.as_u16()
            )));
        }
        if let Some(len) = resp.content_length()
            && len as usize > crate::vpn_v8::MAX_EXTERNAL_FEED_BYTES
        {
            return Err(MobileError::Network(format!(
                "subscription feed exceeds {} byte limit",
                crate::vpn_v8::MAX_EXTERNAL_FEED_BYTES
            )));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > crate::vpn_v8::MAX_EXTERNAL_FEED_BYTES {
                return Err(MobileError::Network(format!(
                    "subscription feed exceeds {} byte limit",
                    crate::vpn_v8::MAX_EXTERNAL_FEED_BYTES
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf).map_err(|_| {
            MobileError::Protocol("subscription feed response is not valid UTF-8".into())
        })
    }

    /// List standalone single-device shares (`GET /api/device-shares?direction=received|sent`).
    pub async fn list_device_shares(
        &self,
        account: &AccountProfile,
        direction: &str,
    ) -> Result<Value> {
        let user_tok = require_user_token_only(account, "device shares")?;
        let base = account.server_url.trim_end_matches('/');
        let url = format!(
            "{base}/api/device-shares?direction={}&per_page=100",
            urlencoding::encode(direction),
        );
        self.http_get_json(&url, user_tok, None).await
    }

    /// Create a standalone single-device share (`POST /api/device-shares`).
    pub async fn create_device_share(
        &self,
        account: &AccountProfile,
        body: &Value,
    ) -> Result<Value> {
        let user_tok = require_user_token_only(account, "create device share")?;
        let url = format!("{}/api/device-shares", account.server_url.trim_end_matches('/'));
        self.http_post_json(&url, user_tok, body).await
    }

    /// Revoke a standalone single-device share (`POST /api/device-shares/{share_id}/revoke`).
    pub async fn revoke_device_share(
        &self,
        account: &AccountProfile,
        share_id: &str,
        expected_revision: u32,
    ) -> Result<Value> {
        let user_tok = require_user_token_only(account, "revoke device share")?;
        let sid = require_non_empty_id(share_id, "share_id")?;
        let url = format!(
            "{}/api/device-shares/{}/revoke",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(sid),
        );
        self.http_post_json(&url, user_tok, &json!({ "expected_revision": expected_revision }))
            .await
    }

    /// List temporary device invitations (`GET /api/tenant/{tid}/device-invite`).
    pub async fn list_device_invites(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "device invites")?;
        let url = format!(
            "{}/api/tenant/{}/device-invite",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(tid),
        );
        self.http_get_json(&url, user_tok, None).await
    }

    /// Create a temporary device invitation (`POST /api/tenant/{tid}/device-invite`).
    pub async fn create_device_invite(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        body: &Value,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "create device invite")?;
        let url = format!(
            "{}/api/tenant/{}/device-invite",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(tid),
        );
        self.http_post_json(&url, user_tok, body).await
    }

    /// Revoke a temporary device invitation (`DELETE /api/tenant/{tid}/device-invite/{invite_id}`).
    pub async fn revoke_device_invite(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        invite_id: &str,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "revoke device invite")?;
        let iid = require_non_empty_id(invite_id, "invite_id")?;
        let url = format!(
            "{}/api/tenant/{}/device-invite/{}",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(tid),
            urlencoding::encode(iid),
        );
        self.http_delete_json(&url, user_tok).await
    }

    /// Post a Quick Drop relay action (`offer` / `chunk` / `accept` / `reject` / `cancel` / `status`)
    /// to `POST /api/account/quick-drop/relay`.
    pub async fn post_quick_drop_relay(
        &self,
        account: &AccountProfile,
        body: &Value,
    ) -> Result<Value> {
        let bearer = require_account_or_agent_token(account, "Quick Drop")?;
        let url = format!(
            "{}/api/account/quick-drop/relay",
            account.server_url.trim_end_matches('/')
        );
        self.http_post_json(&url, bearer, body).await
    }

    /// Post an authoritative Quick Drop receiver/sender status update (`completed` / `failed` / `sending`)
    /// back to `POST /api/account/quick-drop/relay` (`action = "status"`).
    #[allow(clippy::too_many_arguments)]
    pub async fn post_quick_drop_status(
        &self,
        account: &AccountProfile,
        transfer_id: &str,
        target_device_id: Option<&str>,
        kind: &str,
        status: &str,
        bytes_sent: u64,
        bytes_total: u64,
        error: Option<&str>,
    ) -> Result<Value> {
        let mut body = json!({
            "action": "status",
            "signal_type": "status",
            "transfer_id": transfer_id,
            "kind": kind,
            "status": status,
            "bytes_sent": bytes_sent,
            "bytes_total": bytes_total,
        });
        if let Some(tid) = target_device_id.map(str::trim).filter(|s| !s.is_empty()) {
            body["target_device_id"] = json!(tid);
        }
        if let Some(err) = error.map(str::trim).filter(|s| !s.is_empty()) {
            body["error"] = json!(err);
        }
        self.post_quick_drop_relay(account, &body).await
    }

    /// Poll authoritative Quick Drop transfer status via `GET /api/account/quick-drop/relay/{id}`.
    pub async fn get_quick_drop_status(
        &self,
        account: &AccountProfile,
        transfer_id: &str,
    ) -> Result<Value> {
        let bearer = require_account_or_agent_token(account, "Quick Drop status")?;
        let tid = require_non_empty_id(transfer_id, "transfer_id")?;
        let url = format!(
            "{}/api/account/quick-drop/relay/{}",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(tid),
        );
        self.http_get_json(&url, bearer, None).await
    }

    /// Push a Universal Clipboard item via `POST /api/account/clipboard/push`.
    pub async fn post_clipboard_push(
        &self,
        account: &AccountProfile,
        body: &Value,
    ) -> Result<Value> {
        let bearer = require_account_or_agent_token(account, "Universal Clipboard push")?;
        let url = format!(
            "{}/api/account/clipboard/push",
            account.server_url.trim_end_matches('/')
        );
        self.http_post_json(&url, bearer, body).await
    }

    /// Fetch unexpired Universal Clipboard history via `GET /api/account/clipboard/history`
    /// with a strict raw HTTP body ceiling (`MAX_CLIPBOARD_HISTORY_HTTP_BYTES`) to protect
    /// mobile/iOS PacketTunnel memory budgets (P1-15).
    pub async fn get_clipboard_history(&self, account: &AccountProfile) -> Result<Value> {
        self.get_clipboard_history_bounded(account, MAX_CLIPBOARD_HISTORY_HTTP_BYTES)
            .await
    }

    /// Bounded variant of [`Self::get_clipboard_history`] allowing explicit raw HTTP cap.
    pub async fn get_clipboard_history_bounded(
        &self,
        account: &AccountProfile,
        max_body_bytes: usize,
    ) -> Result<Value> {
        let bearer = require_account_or_agent_token(account, "Universal Clipboard history")?;
        let url = format!(
            "{}/api/account/clipboard/history",
            account.server_url.trim_end_matches('/')
        );
        self.http_get_json_bounded(&url, bearer, None, max_body_bytes)
            .await
    }

    /// Clear cloud Universal Clipboard history via `DELETE /api/account/clipboard`
    /// (falls back to `DELETE /api/account/clipboard/history` on 404/405).
    pub async fn delete_clipboard_history(&self, account: &AccountProfile) -> Result<Value> {
        let bearer = require_account_or_agent_token(account, "Universal Clipboard clear")?;
        let base = account.server_url.trim_end_matches('/');
        let primary = format!("{base}/api/account/clipboard");
        match self.http_delete_json(&primary, bearer).await {
            Ok(v) => Ok(v),
            Err(MobileError::Network(msg))
                if msg.contains("(HTTP 404)") || msg.contains("(HTTP 405)") =>
            {
                let fallback = format!("{base}/api/account/clipboard/history");
                self.http_delete_json(&fallback, bearer).await
            }
            Err(err) => Err(err),
        }
    }

    /// Dispatch a Wake-on-LAN relay command via `POST /api/tenant/{tid}/agents/{aid}/wol`.
    pub async fn wake_device_wol(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        agent_id: &str,
        body: &Value,
    ) -> Result<Value> {
        let (user_tok, tid) = require_user_token_and_tenant(account, tenant_id, "Wake-on-LAN")?;
        let aid = require_non_empty_id(agent_id, "agent_id")?;
        let url = format!(
            "{}/api/tenant/{}/agents/{}/wol",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(tid),
            urlencoding::encode(aid),
        );
        self.http_post_json(&url, user_tok, body).await
    }

    /// Dispatch a confirmed safe device power command via `POST /api/tenant/{tid}/agents/{aid}/power`.
    pub async fn control_device_power(
        &self,
        account: &AccountProfile,
        tenant_id: Option<&str>,
        agent_id: &str,
        body: &Value,
    ) -> Result<Value> {
        let (user_tok, tid) =
            require_user_token_and_tenant(account, tenant_id, "device power control")?;
        let aid = require_non_empty_id(agent_id, "agent_id")?;
        let url = format!(
            "{}/api/tenant/{}/agents/{}/power",
            account.server_url.trim_end_matches('/'),
            urlencoding::encode(tid),
            urlencoding::encode(aid),
        );
        self.http_post_json(&url, user_tok, body).await
    }

    async fn http_delete_json(&self, url: &str, bearer_token: &str) -> Result<Value> {
        let resp = self.http.delete(url).bearer_auth(bearer_token).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Network(format!(
                "DELETE {url} failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&text)
            )));
        }
        if text.trim().is_empty() {
            return Ok(json!({ "ok": true }));
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|e| MobileError::Protocol(format!("invalid JSON from {url}: {e}")))
    }

    async fn http_get_json(
        &self,
        url: &str,
        bearer_token: &str,
        tenant_header: Option<&str>,
    ) -> Result<Value> {
        let mut req = self.http.get(url).bearer_auth(bearer_token);
        if let Some(tid) = tenant_header {
            req = req.header("X-Tenant-Id", tid);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Network(format!(
                "GET {url} failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body)
            )));
        }
        serde_json::from_str::<Value>(&body)
            .map_err(|e| MobileError::Protocol(format!("invalid JSON from {url}: {e}")))
    }

    async fn http_get_json_bounded(
        &self,
        url: &str,
        bearer_token: &str,
        tenant_header: Option<&str>,
        max_body_bytes: usize,
    ) -> Result<Value> {
        let mut req = self.http.get(url).bearer_auth(bearer_token);
        if let Some(tid) = tenant_header {
            req = req.header("X-Tenant-Id", tid);
        }
        let mut resp = req.send().await?;
        let status = resp.status();
        if let Some(len) = resp.content_length()
            && len as usize > max_body_bytes
        {
            return Err(MobileError::Network(format!(
                "GET {url} response size {len} exceeds {max_body_bytes} byte limit"
            )));
        }
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > max_body_bytes {
                return Err(MobileError::Network(format!(
                    "GET {url} response exceeds {max_body_bytes} byte limit"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let body_text = String::from_utf8_lossy(&buf);
            return Err(MobileError::Network(format!(
                "GET {url} failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&body_text)
            )));
        }
        serde_json::from_slice::<Value>(&buf)
            .map_err(|e| MobileError::Protocol(format!("invalid JSON from {url}: {e}")))
    }

    async fn http_put_json(&self, url: &str, bearer_token: &str, body: &Value) -> Result<Value> {
        let resp = self
            .http
            .put(url)
            .bearer_auth(bearer_token)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Network(format!(
                "PUT {url} failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&text)
            )));
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|e| MobileError::Protocol(format!("invalid JSON from {url}: {e}")))
    }

    async fn http_post_json(&self, url: &str, bearer_token: &str, body: &Value) -> Result<Value> {
        let resp = self
            .http
            .post(url)
            .bearer_auth(bearer_token)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(MobileError::Network(format!(
                "POST {url} failed (HTTP {}): {}",
                status.as_u16(),
                extract_error_message(&text)
            )));
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|e| MobileError::Protocol(format!("invalid JSON from {url}: {e}")))
    }
}

enum WsExit {
    StopFatal,
    ReconnectImmediate,
    ReconnectBackoff(bool),
}

enum FrameAction {
    Continue,
    StopFatal,
}

fn require_agent_token(account: &AccountProfile) -> Result<&str> {
    account
        .agent_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| MobileError::Auth("active account has no agent_token".into()))
}

fn require_user_token_only<'a>(account: &'a AccountProfile, op: &str) -> Result<&'a str> {
    if account.is_invite_only {
        return Err(MobileError::Auth(format!(
            "temporary invite accounts cannot access {op}"
        )));
    }
    account
        .user_access_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            MobileError::Auth(format!(
                "{op} requires a signed-in user session (sign in first)"
            ))
        })
}

fn require_account_or_agent_token<'a>(account: &'a AccountProfile, op: &str) -> Result<&'a str> {
    if account.is_invite_only {
        return Err(MobileError::Auth(format!(
            "temporary invite accounts cannot access {op}"
        )));
    }
    account
        .agent_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .or_else(|| {
            account
                .user_access_token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
        })
        .ok_or_else(|| {
            MobileError::Auth(format!(
                "{op} requires an active signed-in device or user session"
            ))
        })
}

fn require_user_token_and_tenant<'a>(
    account: &'a AccountProfile,
    tenant_id_override: Option<&'a str>,
    op: &str,
) -> Result<(&'a str, &'a str)> {
    if account.is_invite_only {
        return Err(MobileError::Auth(format!(
            "temporary invite accounts cannot access {op}"
        )));
    }
    let user_tok = account
        .user_access_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            MobileError::Auth(format!(
                "{op} requires a signed-in user session (sign in first)"
            ))
        })?;
    let tid = tenant_id_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            account
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| MobileError::InvalidArgument(format!("missing tenant_id for {op}")))?;
    Ok((user_tok, tid))
}

fn require_non_empty_id<'a>(raw: &'a str, label: &str) -> Result<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidArgument(format!(
            "{label} cannot be empty"
        )));
    }
    Ok(trimmed)
}

fn node_has_approved_default_route(node: &Value) -> bool {
    for field in ["routes", "approved_routes"] {
        if let Some(arr) = node.get(field).and_then(Value::as_array)
            && arr
                .iter()
                .filter_map(Value::as_str)
                .any(|r| r.trim() == "0.0.0.0/0")
        {
            return true;
        }
    }
    false
}

/// Build URL-encoded query string for `GET /api/tenant/{tid}/device`.
pub(crate) fn build_device_list_query_string(filter: &DeviceListFilterParams) -> String {
    let mut pairs: Vec<String> = Vec::new();
    let per_page = filter.per_page.unwrap_or(100).clamp(1, 100);
    pairs.push(format!("per_page={per_page}"));
    if let Some(page) = filter.page.filter(|p| *p >= 1) {
        pairs.push(format!("page={page}"));
    }
    let push_opt = |pairs: &mut Vec<String>, key: &str, val: Option<&str>| {
        if let Some(s) = val.map(str::trim).filter(|s| !s.is_empty()) {
            pairs.push(format!("{key}={}", urlencoding::encode(s)));
        }
    };
    if let Some(scope) = filter.scope.as_deref().map(str::trim)
        && matches!(scope, "all" | "tenant")
    {
        push_opt(&mut pairs, "scope", Some(scope));
    }
    push_opt(&mut pairs, "presence", filter.presence.as_deref());
    push_opt(&mut pairs, "access", filter.access.as_deref());
    push_opt(&mut pairs, "os", filter.os.as_deref());
    push_opt(&mut pairs, "role", filter.role.as_deref());
    push_opt(&mut pairs, "owner_user_id", filter.owner_user_id.as_deref());
    push_opt(&mut pairs, "q", filter.q.as_deref());
    pairs.join("&")
}

/// Annotate every device row in a `fleet.devices` JSON payload with `"is_self": true|false`
/// by comparing against the local enrolled mobile `agent_id`, `machine_id`, `overlay_ip`,
/// and `wg_public_key`.
pub(crate) fn annotate_self_device(
    payload: &mut Value,
    account: &AccountProfile,
    self_overlay_ip: Option<&str>,
    self_wg_pubkey: Option<&str>,
) {
    let local_agent_id = account
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let local_machine_id = {
        let s = account.machine_id.trim();
        if s.is_empty() { None } else { Some(s) }
    };
    let local_ip = self_overlay_ip.map(str::trim).filter(|s| !s.is_empty());
    let local_wg = self_wg_pubkey.map(str::trim).filter(|s| !s.is_empty());

    let annotate_slice = |items: &mut [Value]| {
        for item in items {
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            let already_self = obj.get("is_self").and_then(Value::as_bool).unwrap_or(false);
            let id_matches = local_agent_id.is_some_and(|aid| {
                ["id", "agent_id", "overlay_node_id", "node_id"]
                    .iter()
                    .filter_map(|k| obj.get(*k).and_then(Value::as_str))
                    .any(|v| v.trim().eq_ignore_ascii_case(aid))
            });
            let machine_matches = local_machine_id.is_some_and(|mid| {
                obj.get("machine_id")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case(mid))
            });
            let wg_matches = local_wg.is_some_and(|wg| {
                obj.get("overlay_public_key")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.trim() == wg)
            });
            let ip_matches = local_ip.is_some_and(|ip| {
                ["overlay_ip", "ip"]
                    .iter()
                    .filter_map(|k| obj.get(*k).and_then(Value::as_str))
                    .any(|v| v.trim() == ip)
            });

            let is_self = already_self || id_matches || machine_matches || wg_matches || ip_matches;
            obj.insert("is_self".to_string(), Value::Bool(is_self));
        }
    };

    if let Some(arr) = payload.as_array_mut() {
        annotate_slice(arr);
        return;
    }
    if let Some(obj) = payload.as_object_mut() {
        for key in ["items", "devices", "agents"] {
            if let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut) {
                annotate_slice(arr);
            }
        }
    }
}

/// Build the `rc:agent.hello` JSON payload for VPN-only mobile nodes.
pub fn build_agent_hello_json(device_name: &str, os: MobileOs) -> Value {
    let arch = match std::env::consts::ARCH {
        "arm64" => "aarch64",
        "" => "aarch64",
        other => other,
    };
    json!({
        "t": "rc:agent.hello",
        "machine_name": device_name,
        "os": os.as_str(),
        "arch": arch,
        "agent_version": MOBILE_AGENT_VERSION,
        "displays": [],
        "caps": {
            "hw_encoders": [],
            "codecs": [],
            "has_input_permission": false,
            "supports_clipboard": false,
            "supports_file_transfer": false,
            "max_simultaneous_sessions": 0,
            "supports_service_gateway": false,
            "vpn": {
                "protocol_version": 1,
                "client": true,
                "entry": false,
                "exit": false,
                "gateway": false,
                "transports": ["wireguard", "vless_reality", "hysteria2", "ss2022", "mhvf1"],
                "udp": true,
                "ipv6": true
            }
        },
        "advertised_routes": [],
        "supports_relay_regions": false
    })
}

/// Build the `rc:overlay.join` JSON payload with all required mobile overlay capabilities.
pub fn build_overlay_join_json(wg_public_key_b64: &str, instance_id: &str) -> Value {
    json!({
        "t": "rc:overlay.join",
        "supports_invite_deadlines": true,
        "wg_public_key": wg_public_key_b64,
        "key_epoch": 0,
        "instance": instance_id,
        "supported": ["wireguard-v1"],
        "mtu": 1280,
        "endpoints": [],
        "supports_quic": false,
        "supports_relay_single": false,
        "supports_derp": true,
        "supports_forced_derp": true,
        "supports_server_relay_strategy": false,
        "supports_derp_floor": true,
        "supports_overlay_echo": false,
        "supports_p2pctl": false,
        "supports_org_relay": true,
        "supports_join_refusal": true,
        "org_primary": true,
        "advertised_routes": []
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::private::{Ed25519Keypair, PrivateKey};

    fn sample_host_pubkey() -> String {
        let seed: [u8; 32] = rand::random();
        let pk = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        pk.public_key().to_openssh().unwrap()
    }

    #[test]
    fn hello_and_join_payloads_carry_required_mobile_capabilities() {
        let hello = build_agent_hello_json("iPhone 16", MobileOs::Ios);
        assert_eq!(hello["t"], "rc:agent.hello");
        assert_eq!(hello["os"], "ios");
        assert_eq!(hello["caps"]["has_input_permission"], false);

        let join =
            build_overlay_join_json("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "inst-1");
        assert_eq!(join["t"], "rc:overlay.join");
        assert_eq!(join["supported"], json!(["wireguard-v1"]));
        assert_eq!(join["supports_derp"], true);
        assert_eq!(join["supports_derp_floor"], true);
        assert_eq!(join["supports_org_relay"], true);
        assert_eq!(join["supports_invite_deadlines"], true);
    }

    #[test]
    fn ssh_grant_validation_enforces_codex_p1_fail_closed_invariants() {
        let host_pub = sample_host_pubkey();
        let now_ms = 1_700_000_000_000_u64;

        // 1. Valid grant succeeds and preserves `resume: true`.
        let valid = RawSshGrantResponse {
            address: Some("100.64.0.5".into()),
            port: Some(22),
            name: Some("devbox".into()),
            grant_id: Some("grant-1".into()),
            host_pubkey: Some(host_pub.clone()),
            expires_at_ms: Some(now_ms + 60_000),
            error: None,
            two_factor: None,
            resume: true,
        };
        let ok = validate_ssh_grant_response(valid, now_ms).unwrap();
        assert_eq!(ok.address, "100.64.0.5");
        assert_eq!(ok.port, 22);
        assert!(ok.resume);

        // 2. HTTP 200 with JSON `error` MUST be rejected!
        let with_err = RawSshGrantResponse {
            address: Some("100.64.0.5".into()),
            port: Some(22),
            name: None,
            grant_id: None,
            host_pubkey: Some(host_pub.clone()),
            expires_at_ms: Some(now_ms + 60_000),
            error: Some("device ssh is disabled".into()),
            two_factor: None,
            resume: false,
        };
        assert!(matches!(
            validate_ssh_grant_response(with_err, now_ms),
            Err(MobileError::Ssh(_))
        ));

        // 3. Missing `host_pubkey` MUST be rejected (no TOFU!).
        let no_key = RawSshGrantResponse {
            address: Some("100.64.0.5".into()),
            port: Some(22),
            name: None,
            grant_id: None,
            host_pubkey: None,
            expires_at_ms: Some(now_ms + 60_000),
            error: None,
            two_factor: None,
            resume: false,
        };
        assert!(matches!(
            validate_ssh_grant_response(no_key, now_ms),
            Err(MobileError::Ssh(_))
        ));

        // 4. `two_factor` challenge surfaces structured TwoFactorRequired error.
        let tf = RawSshGrantResponse {
            address: None,
            port: None,
            name: None,
            grant_id: None,
            host_pubkey: None,
            expires_at_ms: None,
            error: Some("enter 6-digit code".into()),
            two_factor: Some("two_factor_required".into()),
            resume: false,
        };
        assert!(matches!(
            validate_ssh_grant_response(tf, now_ms),
            Err(MobileError::TwoFactorRequired { code, .. }) if code == "two_factor_required"
        ));

        // 5. Expired grant MUST be rejected.
        let expired = RawSshGrantResponse {
            address: Some("100.64.0.5".into()),
            port: Some(22),
            name: None,
            grant_id: None,
            host_pubkey: Some(host_pub),
            expires_at_ms: Some(now_ms - 1),
            error: None,
            two_factor: None,
            resume: false,
        };
        assert!(matches!(
            validate_ssh_grant_response(expired, now_ms),
            Err(MobileError::Ssh(_))
        ));
    }

    #[test]
    fn exit_node_filter_requires_exact_default_route() {
        let approved = json!({ "name": "exit1", "routes": ["10.0.0.0/8", "0.0.0.0/0"] });
        let unapproved = json!({ "name": "box1", "is_exit_node": true, "routes": ["10.0.0.0/8"] });
        assert!(node_has_approved_default_route(&approved));
        assert!(!node_has_approved_default_route(&unapproved));
    }

    #[test]
    fn hello_payload_advertises_vpn_client_caps_and_rejects_invite_vpn_api() {
        let hello = build_agent_hello_json("Pixel 9", MobileOs::Android);
        assert_eq!(hello["caps"]["vpn"]["protocol_version"], 1);
        assert_eq!(hello["caps"]["vpn"]["client"], true);
        assert_eq!(hello["caps"]["vpn"]["gateway"], false);

        let invite_acc = AccountProfile {
            id: "inv-1".into(),
            label: "Guest".into(),
            server_url: "https://example.com".into(),
            tenant_id: Some("t1".into()),
            user_access_token: Some("tok".into()),
            is_invite_only: true,
            ..Default::default()
        };
        assert!(matches!(
            require_user_token_and_tenant(&invite_acc, None, "test"),
            Err(MobileError::Auth(_))
        ));
    }

    #[test]
    fn annotate_self_device_marks_matching_local_node_and_excludes_peers() {
        let acc = AccountProfile {
            agent_id: Some("6b1feba2ba0c57afd2041dde".into()),
            machine_id: "android-s23-machine-id".into(),
            ..Default::default()
        };
        let mut payload = json!({
            "items": [
                {
                    "id": "6b1feba2ba0c57afd2041dde",
                    "name": "s23-ultra-e2e",
                    "overlay_ip": "100.65.0.6",
                    "is_online": true
                },
                {
                    "id": "6b1feb00ba0c57afd2041d05",
                    "name": "surface-e2e",
                    "overlay_ip": "100.65.0.5",
                    "is_online": true
                },
                {
                    "id": "6b1feb00ba0c57afd2041d09",
                    "name": "by-machine-match",
                    "machine_id": "android-s23-machine-id",
                    "overlay_ip": "100.65.0.9"
                }
            ],
            "total": 3
        });

        annotate_self_device(&mut payload, &acc, Some("100.65.0.6"), None);
        let items = payload["items"].as_array().unwrap();
        assert_eq!(items[0]["is_self"], json!(true));
        assert_eq!(items[1]["is_self"], json!(false));
        assert_eq!(items[2]["is_self"], json!(true));
    }

    #[test]
    fn device_list_query_string_encodes_two_tier_filters() {
        let filter = DeviceListFilterParams {
            scope: Some("all".into()),
            presence: Some("online".into()),
            access: Some("owned".into()),
            os: Some("linux".into()),
            role: Some("vpn".into()),
            owner_user_id: Some("6b1fe7d3b3fbc8ea70d03e2f".into()),
            q: Some("surface e2e".into()),
            page: Some(2),
            per_page: Some(50),
        };
        let qs = build_device_list_query_string(&filter);
        assert!(qs.contains("per_page=50"));
        assert!(qs.contains("page=2"));
        assert!(qs.contains("scope=all"));
        assert!(qs.contains("presence=online"));
        assert!(qs.contains("access=owned"));
        assert!(qs.contains("os=linux"));
        assert!(qs.contains("role=vpn"));
        assert!(qs.contains("owner_user_id=6b1fe7d3b3fbc8ea70d03e2f"));
        assert!(qs.contains("q=surface%20e2e"));
    }

    #[tokio::test]
    async fn r3_p1_15_clipboard_history_http_fetch_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let huge_body = format!(
                    r#"{{"items":[{{"id":"x","content_b64":"{}"}}]}}"#,
                    "A".repeat(8192)
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    huge_body.len(),
                    huge_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let protector: SharedSocketProtector = Arc::new(crate::types::NoopProtector);
        let overlay = OverlayEngine::new(Arc::clone(&protector));
        let cp = ControlPlane::new(
            crate::auth::build_http_client().unwrap(),
            MobileOs::Ios,
            overlay,
            protector,
            Arc::new(|_| {}),
        );
        let acc = AccountProfile {
            id: "acc-clip".into(),
            server_url: format!("http://127.0.0.1:{port}"),
            user_access_token: Some("tok".into()),
            ..Default::default()
        };

        // 1. Tight 1 KiB ceiling rejects 8 KiB body fail-closed!
        let err = cp
            .get_clipboard_history_bounded(&acc, 1024)
            .await
            .expect_err("oversized clipboard history response must fail closed");
        assert!(err.to_string().contains("exceeds 1024 byte limit"));

        // 2. Generous 32 KiB ceiling succeeds cleanly.
        let ok = cp.get_clipboard_history_bounded(&acc, 32 * 1024).await.unwrap();
        assert_eq!(ok["items"].as_array().unwrap().len(), 1);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn r3_p1_21_stale_netmap_frame_ignored_after_disconnect_agent() {
        let events = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let ev_c = Arc::clone(&events);
        let protector: SharedSocketProtector = Arc::new(crate::types::NoopProtector);
        let overlay = OverlayEngine::new(Arc::clone(&protector));
        let cp = ControlPlane::new(
            crate::auth::build_http_client().unwrap(),
            MobileOs::Ios,
            Arc::clone(&overlay),
            protector,
            Arc::new(move |s| {
                if let Ok(v) = serde_json::from_str::<Value>(&s) {
                    ev_c.lock().push(v);
                }
            }),
        );

        let gen1 = cp.set_test_ws_session(Some("acc-a"));
        let ctrl_gen_before = cp.control_generation();

        // Explicit disconnect clears credentials & advances control_gen.
        cp.disconnect_agent();
        assert!(cp.control_generation() > ctrl_gen_before);
        assert!(overlay.self_overlay_ip().is_none());

        // An in-flight netmap frame from before disconnect MUST NOT apply!
        let netmap_frame = json!({
            "t": "rc:overlay.netmap",
            "self_ip": "100.64.0.9",
            "epoch": 42,
            "network": {
                "cidr": "100.64.0.0/16",
                "cidrs": ["100.64.0.0/16"],
                "mtu": 1280,
                "auth_revision": 1
            },
            "peers": []
        })
        .to_string();
        cp.handle_test_server_text(&netmap_frame, "acc-a", gen1, false)
            .await;

        assert!(
            overlay.self_overlay_ip().is_none(),
            "stale rc:overlay.netmap must NEVER populate overlay after disconnect"
        );
        assert!(
            !events.lock().iter().any(|e| e["type"] == "overlay.netmap"),
            "stale rc:overlay.netmap must NEVER emit overlay.netmap event after disconnect"
        );

        // Active current session still applies netmap cleanly.
        let gen2 = cp.set_test_ws_session(Some("acc-b"));
        cp.handle_test_server_text(&netmap_frame, "acc-b", gen2, false)
            .await;
        assert_eq!(
            overlay.self_overlay_ip().map(|ip| ip.to_string()).as_deref(),
            Some("100.64.0.9")
        );
    }
}
