//! Passwordless MeshHarbor SSH client (`russh` + `ring`), strict `host_pubkey` pinning
//! (never TOFU), interactive PTY, and FR-141 `meshharbor-pty@v1` resumable framing.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ssh_key::PublicKey;
use ssh_key::private::{Ed25519Keypair, PrivateKey};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::control::{ControlPlane, EventCallback, SshGrantRequest, ValidatedSshGrant};
use crate::error::{MobileError, Result};
use crate::overlay::{OverlayEngine, connect_protected_tcp};
use crate::overlay_netstack::OverlayTcpStream;
use crate::types::{AccountProfile, MobileOs, OverlayBridge, SharedSocketProtector};

/// Default SSH login username authenticated by MeshHarbor target agents.
pub const MESHHARBOR_SSH_USER: &str = "meshharbor";

/// FR-141 resumable PTY SSH subsystem name.
pub const PTY_RESUME_SUBSYSTEM: &str = "meshharbor-pty@v1";

/// Terminal stdout/stderr data callback invoked by active SSH sessions.
pub type SshDataCallback = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

/// Parameters for `ssh.connect` JSON-RPC calls.
#[derive(Debug, Clone, Deserialize)]
pub struct SshConnectParams {
    pub agent_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default = "default_term")]
    pub term: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub two_factor_code: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub session_secs: u64,
}

fn default_cols() -> u16 {
    80
}
fn default_rows() -> u16 {
    24
}
fn default_term() -> String {
    "xterm-256color".to_string()
}

/// Summary returned to Kotlin/Swift when an SSH session is established.
#[derive(Debug, Clone, Serialize)]
pub struct SshConnectInfo {
    pub session_id: String,
    pub target_name: Option<String>,
    pub address: String,
    pub port: u16,
    pub resumable: bool,
    pub pty_session_id: Option<String>,
    pub grant_id: Option<String>,
    pub expires_at_ms: Option<u64>,
}

/// Mint a fresh ephemeral Ed25519 session keypair (seed zeroized immediately).
pub fn mint_ephemeral_ed25519_key() -> Result<(PrivateKey, String)> {
    let mut seed: [u8; 32] = rand::random();
    let kp = Ed25519Keypair::from_seed(&seed);
    seed.zeroize();
    let mut key = PrivateKey::from(kp);
    key.set_comment("meshharbor-mobile-session");
    let pub_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| MobileError::Crypto(format!("failed encoding ephemeral SSH pubkey: {e}")))?;
    Ok((key, pub_openssh))
}

/// Strict `russh` client handler enforcing exact pinned `host_pubkey` equality (NEVER TOFU).
pub struct PinnedHostKeyHandler {
    expected: PublicKey,
    mismatch: Arc<AtomicBool>,
}

impl PinnedHostKeyHandler {
    pub fn new(expected: PublicKey) -> (Self, Arc<AtomicBool>) {
        let mismatch = Arc::new(AtomicBool::new(false));
        (
            Self {
                expected,
                mismatch: Arc::clone(&mismatch),
            },
            mismatch,
        )
    }
}

impl russh::client::Handler for PinnedHostKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        let ok = server_public_key.key_data() == self.expected.key_data();
        if !ok {
            self.mismatch.store(true, Ordering::SeqCst);
        }
        Ok(ok)
    }
}

/// Authenticated `russh` handle + validated server grant shared by `ssh` and `sftp`.
pub struct AuthenticatedSsh {
    pub handle: russh::client::Handle<PinnedHostKeyHandler>,
    pub grant: ValidatedSshGrant,
}

/// Transport stream for `russh`: either an OS `TcpStream` (loopback / direct
/// non-overlay / iOS active PacketTunnel) or an in-process `smoltcp` userspace
/// TCP stream riding directly over `OverlayEngine`'s BoringTun WireGuard + DERP
/// transport (works on Android with VPN OFF *and* VPN ON despite
/// `addDisallowedApplication(packageName)`, and on iOS when VPN is OFF).
pub enum SshStream {
    Os(TcpStream),
    Overlay(OverlayTcpStream),
}

impl AsyncRead for SshStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Os(s) => Pin::new(s).poll_read(cx, buf),
            Self::Overlay(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Os(s) => Pin::new(s).poll_write(cx, buf),
            Self::Overlay(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Os(s) => Pin::new(s).poll_flush(cx),
            Self::Overlay(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Os(s) => Pin::new(s).poll_shutdown(cx),
            Self::Overlay(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Dial `<address>:<port>` appropriately:
/// - Loopback dials OS `TcpStream::connect` directly (tests / local proxies).
/// - Overlay / service / mesh CGNAT IPs (`100.64.0.0/10`, `fd72:6f6f:6d6c::/96`,
///   `fd7a:115c:a1e0::/48`, or netmap overlay/service routes) dial directly
///   through `overlay`'s in-process `smoltcp` userspace TCP stack over
///   WireGuard + DERP (auto-starting `control.connect_agent(account)` on demand
///   when netmap isn't synced yet). On iOS when the separate `PacketTunnel`
///   extension is already active (so `control` WS is not running in Main App),
///   an initial short OS `TcpStream` attempt avoids evicting the extension's
///   `role=agent` WS, falling back to in-process userspace overlay if VPN is OFF.
/// - Non-overlay public/LAN IPs dial through `connect_protected_tcp` (fail-closed `protect_fd`).
pub async fn dial_ssh_stream(
    address: &str,
    port: u16,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
) -> Result<SshStream> {
    dial_ssh_stream_with_context(address, port, overlay, protector, None, None).await
}

pub async fn dial_ssh_stream_with_context(
    address: &str,
    port: u16,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    control: Option<&Arc<ControlPlane>>,
    account: Option<&AccountProfile>,
) -> Result<SshStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((address, port))
        .await
        .map_err(|e| MobileError::Network(format!("resolving SSH target {address}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(MobileError::Network(format!(
            "no addresses resolved for SSH target {address}:{port}"
        )));
    }

    let mut last_err: Option<MobileError> = None;
    for sa in addrs {
        if sa.ip().is_loopback() {
            match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(sa)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(SshStream::Os(stream));
                }
                Ok(Err(e)) => last_err = Some(MobileError::Io(e)),
                Err(_) => {
                    last_err = Some(MobileError::Timeout(format!(
                        "SSH loopback dial timed out to {sa}"
                    )));
                }
            }
            continue;
        }

        let is_overlay = overlay.is_overlay_or_service_ip(sa.ip())
            || OverlayEngine::is_likely_mesh_overlay_ip(sa.ip());

        if is_overlay {
            // On iOS Main App, when PacketTunnel owns the `role=agent` WS in its separate
            // extension process, try OS TCP briefly first so we don't evict the tunnel's WS.
            let is_ios_without_local_ws = control
                .is_some_and(|c| matches!(c.os(), MobileOs::Ios) && !c.is_ws_connected())
                && !overlay.has_route_to(sa.ip());
            if is_ios_without_local_ws {
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(sa)).await
                {
                    let _ = stream.set_nodelay(true);
                    return Ok(SshStream::Os(stream));
                }
            }

            // Ensure in-process overlay runtime + netmap has a route to `sa.ip()`.
            if !overlay.has_route_to(sa.ip())
                && let (Some(ctrl), Some(acc)) = (control, account)
                && acc
                    .agent_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty())
            {
                if !ctrl.is_ws_connected() {
                    info!(target = %sa, "ssh: starting in-process overlay on demand for userspace TCP dial");
                    if let Err(e) = ctrl.connect_agent(acc) {
                        warn!(%e, "ssh: failed starting on-demand overlay");
                        last_err = Some(e);
                        continue;
                    }
                }
                let ready = overlay
                    .wait_until_ready_for(sa.ip(), Duration::from_secs(10))
                    .await;
                if !ready {
                    last_err = Some(MobileError::Timeout(format!(
                        "overlay route to {sa} did not become ready within 10s"
                    )));
                    continue;
                }
            }

            if !overlay.has_route_to(sa.ip()) {
                last_err = Some(MobileError::Network(format!(
                    "no overlay route available for {sa} (sign in / connect overlay first)"
                )));
                continue;
            }

            // Wait briefly for DERP or proven direct UDP transport readiness before the initial SYN.
            overlay
                .wait_transport_ready(sa.ip(), Duration::from_millis(4000))
                .await;

            match overlay.connect_tcp(sa, Duration::from_secs(15)).await {
                Ok(stream) => return Ok(SshStream::Overlay(stream)),
                Err(e) => last_err = Some(e),
            }
            continue;
        }

        let attempt = tokio::time::timeout(
            Duration::from_secs(15),
            connect_protected_tcp(sa, protector),
        )
        .await
        .map_err(|_| MobileError::Timeout(format!("protected SSH dial timed out to {sa}")))
        .and_then(|r| r);

        match attempt {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(SshStream::Os(stream));
            }
            Err(MobileError::SocketProtectRefused) => {
                return Err(MobileError::SocketProtectRefused);
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        MobileError::Network(format!("failed dialing SSH target {address}:{port}"))
    }))
}

/// Construct the `russh::client::Config` for mobile SSH/SFTP sessions.
///
/// **CRITICAL (`russh 0.62.7` pre-auth keepalive livelock)**: NEVER set
/// `keepalive_interval: Some(...)` on `russh::client::Config`! In `russh 0.62.7`,
/// when `keepalive_timer` fires before `EncryptedState::Authenticated`,
/// `sent_keepalive` stays `false` and the completed `tokio::time::Sleep` is
/// never reset, causing an immediate 100% CPU spin loop during slow handshakes
/// or overlay dials. Keepalives are instead sent strictly **post-auth** via
/// `WIRE_PING` (`meshharbor-pty@v1`) or `Handle::send_ping()` (classic SSH).
pub(crate) fn build_mobile_ssh_client_config() -> russh::client::Config {
    russh::client::Config {
        keepalive_interval: None,
        keepalive_max: 3,
        inactivity_timeout: Some(Duration::from_secs(180)),
        ..Default::default()
    }
}

/// Mint ephemeral Ed25519 key, obtain & strictly validate SSH grant (Codex P1),
/// dial target, verify pinned `host_pubkey` (never TOFU), and authenticate as `"meshharbor"`.
pub async fn connect_authenticated_ssh(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    target_agent_id: &str,
    tenant_id_override: Option<&str>,
    session_secs: u64,
    two_factor_code: Option<String>,
    requested_account: Option<String>,
) -> Result<AuthenticatedSsh> {
    let (key, pub_openssh) = mint_ephemeral_ed25519_key()?;

    let req = SshGrantRequest {
        public_key: pub_openssh,
        session_secs,
        two_factor_code,
        account: requested_account.clone(),
    };
    let grant = control
        .request_ssh_grant(account, target_agent_id, tenant_id_override, &req)
        .await?;

    let stream = dial_ssh_stream_with_context(
        &grant.address,
        grant.port,
        overlay,
        protector,
        Some(control),
        Some(account),
    )
    .await?;

    let (handler, mismatch) = PinnedHostKeyHandler::new(grant.expected_host_key.clone());
    let config = Arc::new(build_mobile_ssh_client_config());

    let mut handle = match tokio::time::timeout(
        Duration::from_secs(20),
        russh::client::connect_stream(config, stream, handler),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(_)) if mismatch.load(Ordering::SeqCst) => {
            return Err(MobileError::Ssh(
                "HOST KEY MISMATCH — refusing to connect (pinned host_pubkey verification failed)"
                    .into(),
            ));
        }
        Ok(Err(e)) => {
            return Err(MobileError::Ssh(format!("SSH handshake failed: {e}")));
        }
        Err(_) => {
            return Err(MobileError::Timeout("SSH handshake timed out".into()));
        }
    };

    let ssh_user = requested_account
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or(MESHHARBOR_SSH_USER);

    let auth_res = handle
        .authenticate_publickey(
            ssh_user,
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), None),
        )
        .await
        .map_err(|e| MobileError::Ssh(format!("SSH publickey authentication error: {e}")))?;
    if !auth_res.success() {
        return Err(MobileError::Ssh(
            "SSH authentication rejected by target device".into(),
        ));
    }

    Ok(AuthenticatedSsh { handle, grant })
}

/// Wait for SSH subsystem acceptance (`ChannelMsg::Success`) with a bounded timeout.
pub(crate) async fn wait_subsystem_accepted(
    channel: &mut russh::Channel<russh::client::Msg>,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, channel.wait()).await {
            Ok(Some(russh::ChannelMsg::Success)) => return true,
            Ok(Some(russh::ChannelMsg::Failure))
            | Ok(Some(russh::ChannelMsg::Close))
            | Ok(Some(russh::ChannelMsg::Eof))
            | Ok(None)
            | Err(_) => return false,
            _ => continue,
        }
    }
    false
}

/// Wire framing helpers for FR-141 `meshharbor-pty@v1` (`[u32 BE len][u8 type][payload]`).
pub mod pty_v1 {
    use super::*;

    pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
    pub const MAX_DATA_CHUNK: usize = 64 * 1024;

    pub const STREAM_STDIN: u8 = 0;
    pub const STREAM_STDOUT: u8 = 1;
    pub const STREAM_STDERR: u8 = 2;

    pub const WIRE_HELLO: u8 = 0x01;
    pub const WIRE_OPEN: u8 = 0x02;
    pub const WIRE_OPENED: u8 = 0x03;
    pub const WIRE_DATA: u8 = 0x10;
    pub const WIRE_ACK: u8 = 0x11;
    pub const WIRE_SNAPSHOT: u8 = 0x12;
    pub const WIRE_RESIZE: u8 = 0x13;
    pub const WIRE_PING: u8 = 0x20;
    pub const WIRE_PONG: u8 = 0x21;
    pub const WIRE_NOTICE: u8 = 0x30;
    pub const WIRE_EXITED: u8 = 0x40;
    pub const WIRE_DETACH: u8 = 0x41;
    pub const WIRE_TERMINATE: u8 = 0x42;
    pub const WIRE_EXIT_ACK: u8 = 0x43;
    pub const WIRE_REFUSED: u8 = 0x50;

    #[derive(Debug, Clone, Deserialize)]
    pub struct HelloFrame {
        pub proto_max: u16,
        #[serde(default)]
        pub caps: Vec<String>,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct OpenedFrame {
        pub session_id: String,
        #[serde(default)]
        pub deadline_ms: u64,
    }

    pub fn encode_frame(frame_type: u8, body: &[u8]) -> Result<Vec<u8>> {
        let total = 1usize
            .checked_add(body.len())
            .ok_or_else(|| MobileError::Protocol("pty_v1 frame length overflow".into()))?;
        if total > MAX_FRAME_BYTES {
            return Err(MobileError::Protocol(format!(
                "pty_v1 frame too large: {total} > {MAX_FRAME_BYTES}"
            )));
        }
        let mut out = Vec::with_capacity(4 + total);
        out.extend_from_slice(&(total as u32).to_be_bytes());
        out.push(frame_type);
        out.extend_from_slice(body);
        Ok(out)
    }

    pub fn encode_json_frame(frame_type: u8, val: &Value) -> Result<Vec<u8>> {
        let body = serde_json::to_vec(val)?;
        encode_frame(frame_type, &body)
    }

    pub fn encode_data(stream: u8, seq: u64, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > MAX_DATA_CHUNK {
            return Err(MobileError::Protocol(format!(
                "pty_v1 data chunk {} exceeds {MAX_DATA_CHUNK}",
                payload.len()
            )));
        }
        let mut body = Vec::with_capacity(9 + payload.len());
        body.push(stream);
        body.extend_from_slice(&seq.to_be_bytes());
        body.extend_from_slice(payload);
        encode_frame(WIRE_DATA, &body)
    }

    pub fn encode_ack(stream: u8, upto: u64) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(9);
        body.push(stream);
        body.extend_from_slice(&upto.to_be_bytes());
        encode_frame(WIRE_ACK, &body)
    }

    pub fn encode_resize(cols: u16, rows: u16) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(4);
        body.extend_from_slice(&cols.to_be_bytes());
        body.extend_from_slice(&rows.to_be_bytes());
        encode_frame(WIRE_RESIZE, &body)
    }

    pub fn encode_ping_or_pong(is_pong: bool, t_ms: u64) -> Result<Vec<u8>> {
        encode_frame(
            if is_pong { WIRE_PONG } else { WIRE_PING },
            &t_ms.to_be_bytes(),
        )
    }

    /// Incremental streaming decoder for `meshharbor-pty@v1` SSH channel chunks.
    #[derive(Debug, Default)]
    pub struct FrameDecoder {
        buf: Vec<u8>,
    }

    impl FrameDecoder {
        pub fn new() -> Self {
            Self { buf: Vec::new() }
        }

        pub fn push(&mut self, data: &[u8]) {
            self.buf.extend_from_slice(data);
        }

        pub fn next_raw(&mut self) -> Result<Option<(u8, Vec<u8>)>> {
            if self.buf.len() < 4 {
                return Ok(None);
            }
            let len = u32::from_be_bytes(self.buf[0..4].try_into().unwrap()) as usize;
            if len == 0 || len > MAX_FRAME_BYTES {
                self.buf.clear();
                return Err(MobileError::Protocol(format!(
                    "invalid pty_v1 frame length: {len}"
                )));
            }
            let need = 4 + len;
            if self.buf.len() < need {
                return Ok(None);
            }
            let ty = self.buf[4];
            let body = self.buf[5..need].to_vec();
            self.buf.drain(..need);
            Ok(Some((ty, body)))
        }
    }
}

enum SshCommand {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

/// Manages live interactive SSH sessions for the mobile client.
pub struct SshManager {
    control: Arc<ControlPlane>,
    overlay: Arc<OverlayEngine>,
    protector: SharedSocketProtector,
    event_cb: EventCallback,
    data_cb: RwLock<Option<SshDataCallback>>,
    sessions: Arc<RwLock<HashMap<String, mpsc::Sender<SshCommand>>>>,
}

impl SshManager {
    pub fn new(
        control: Arc<ControlPlane>,
        overlay: Arc<OverlayEngine>,
        protector: SharedSocketProtector,
        event_cb: EventCallback,
    ) -> Arc<Self> {
        Arc::new(Self {
            control,
            overlay,
            protector,
            event_cb,
            data_cb: RwLock::new(None),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn set_data_callback(&self, cb: Option<SshDataCallback>) {
        *self.data_cb.write() = cb;
    }

    fn emit_event(&self, event: Value) {
        if let Ok(s) = serde_json::to_string(&event) {
            (self.event_cb)(s);
        }
    }

    /// Connect a new passwordless MeshHarbor SSH session (using `meshharbor-pty@v1` when
    /// `grant.resume == true`, with seamless classic PTY fallback on the same handle).
    pub async fn connect(
        self: &Arc<Self>,
        account: &AccountProfile,
        params: SshConnectParams,
    ) -> Result<SshConnectInfo> {
        let cols = params.cols.clamp(10, 1000);
        let rows = params.rows.clamp(4, 500);
        let term = if params.term.trim().is_empty() {
            "xterm-256color".to_string()
        } else {
            params.term.trim().to_string()
        };

        let auth = connect_authenticated_ssh(
            &self.control,
            &self.overlay,
            &self.protector,
            account,
            &params.agent_id,
            params.tenant_id.as_deref(),
            params.session_secs,
            params.two_factor_code.clone(),
            params.account.clone(),
        )
        .await?;

        let session_id = Uuid::new_v4().to_string();
        let (cmd_tx, cmd_rx) = mpsc::channel::<SshCommand>(64);

        let mut resumable_started: Option<(
            russh::Channel<russh::client::Msg>,
            pty_v1::FrameDecoder,
            String,
        )> = None;

        if auth.grant.resume {
            let mut ch = auth
                .handle
                .channel_open_session()
                .await
                .map_err(|e| MobileError::Ssh(format!("opening SSH session channel: {e}")))?;
            let accepted = match ch.request_subsystem(true, PTY_RESUME_SUBSYSTEM).await {
                Ok(()) => wait_subsystem_accepted(&mut ch, Duration::from_secs(5)).await,
                Err(_) => false,
            };
            if accepted {
                let mut decoder = pty_v1::FrameDecoder::new();
                match handshake_pty_v1(
                    &mut ch,
                    &mut decoder,
                    &term,
                    cols,
                    rows,
                    params.command.as_deref(),
                )
                .await
                {
                    Ok(opened) => {
                        resumable_started = Some((ch, decoder, opened.session_id));
                    }
                    Err(e) => {
                        warn!(%e, "ssh: meshharbor-pty@v1 handshake declined; falling back to classic PTY on same connection");
                        let _ = ch.close().await;
                    }
                }
            }
        }

        let (resumable, pty_session_id) =
            if let Some((ch, decoder, remote_pty_sid)) = resumable_started {
                self.sessions.write().insert(session_id.clone(), cmd_tx);
                let mgr = Arc::clone(self);
                let sid = session_id.clone();
                let handle = auth.handle;
                tokio::spawn(async move {
                    mgr.run_pty_v1_session(sid, handle, ch, decoder, cmd_rx)
                        .await;
                });
                (true, Some(remote_pty_sid))
            } else {
                let ch =
                    auth.handle.channel_open_session().await.map_err(|e| {
                        MobileError::Ssh(format!("opening classic SSH channel: {e}"))
                    })?;
                ch.request_pty(true, &term, u32::from(cols), u32::from(rows), 0, 0, &[])
                    .await
                    .map_err(|e| MobileError::Ssh(format!("requesting SSH PTY: {e}")))?;
                match params.command.as_deref().filter(|c| !c.trim().is_empty()) {
                    Some(cmd) => ch
                        .exec(true, cmd)
                        .await
                        .map_err(|e| MobileError::Ssh(format!("starting SSH exec: {e}")))?,
                    None => ch
                        .request_shell(true)
                        .await
                        .map_err(|e| MobileError::Ssh(format!("starting SSH shell: {e}")))?,
                }

                self.sessions.write().insert(session_id.clone(), cmd_tx);
                let mgr = Arc::clone(self);
                let sid = session_id.clone();
                let handle = auth.handle;
                tokio::spawn(async move {
                    mgr.run_classic_session(sid, handle, ch, cmd_rx).await;
                });
                (false, None)
            };

        info!(
            session_id = %session_id,
            target = ?auth.grant.name,
            resumable,
            "ssh: interactive session established"
        );

        Ok(SshConnectInfo {
            session_id,
            target_name: auth.grant.name,
            address: auth.grant.address,
            port: auth.grant.port,
            resumable,
            pty_session_id,
            grant_id: auth.grant.grant_id,
            expires_at_ms: auth.grant.expires_at_ms,
        })
    }

    pub fn write(&self, session_id: &str, data: &[u8]) -> Result<()> {
        let tx = self
            .sessions
            .read()
            .get(session_id)
            .cloned()
            .ok_or_else(|| MobileError::Ssh(format!("SSH session '{session_id}' not found")))?;
        tx.try_send(SshCommand::Write(data.to_vec()))
            .map_err(|_| MobileError::Ssh("SSH session input queue is full or closed".into()))
    }

    pub fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        let tx = self
            .sessions
            .read()
            .get(session_id)
            .cloned()
            .ok_or_else(|| MobileError::Ssh(format!("SSH session '{session_id}' not found")))?;
        tx.try_send(SshCommand::Resize {
            cols: cols.clamp(10, 1000),
            rows: rows.clamp(4, 500),
        })
        .map_err(|_| MobileError::Ssh("SSH session command queue is full or closed".into()))
    }

    pub fn close(&self, session_id: &str) -> Result<()> {
        let tx = self.sessions.write().remove(session_id);
        if let Some(tx) = tx {
            let _ = tx.try_send(SshCommand::Close);
            Ok(())
        } else {
            Err(MobileError::Ssh(format!(
                "SSH session '{session_id}' not found"
            )))
        }
    }

    pub fn close_all(&self) {
        let drained: Vec<_> = self.sessions.write().drain().collect();
        for (_, tx) in drained {
            let _ = tx.try_send(SshCommand::Close);
        }
    }

    fn deliver_output(&self, session_id: &str, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(cb) = self.data_cb.read().clone() {
            cb(session_id, data);
        }
    }

    async fn run_classic_session(
        self: Arc<Self>,
        session_id: String,
        handle: russh::client::Handle<PinnedHostKeyHandler>,
        mut channel: russh::Channel<russh::client::Msg>,
        mut cmd_rx: mpsc::Receiver<SshCommand>,
    ) {
        let mut exit_code: Option<i32> = None;
        // Post-auth keepalive probe (safe because auth already completed, avoiding
        // russh 0.62.7's pre-auth keepalive_interval livelock).
        let mut keepalive_tick = tokio::time::interval(Duration::from_secs(10));
        keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive_tick.tick().await;
        let mut missed_keepalives: u8 = 0;

        loop {
            tokio::select! {
                _ = keepalive_tick.tick() => {
                    match tokio::time::timeout(Duration::from_secs(10), handle.send_ping()).await {
                        Ok(Ok(())) => {
                            missed_keepalives = 0;
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {
                            missed_keepalives = missed_keepalives.saturating_add(1);
                            if missed_keepalives >= 3 {
                                warn!(session_id = %session_id, "ssh classic: 3 missed post-auth keepalive pings; closing");
                                break;
                            }
                        }
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(russh::ChannelMsg::Data { data }) => {
                            missed_keepalives = 0;
                            self.deliver_output(&session_id, &data);
                        }
                        Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                            missed_keepalives = 0;
                            self.deliver_output(&session_id, &data);
                        }
                        Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                            exit_code = Some(exit_status as i32);
                        }
                        Some(russh::ChannelMsg::Close) | Some(russh::ChannelMsg::Eof) | None => {
                            break;
                        }
                        _ => {}
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(SshCommand::Write(bytes)) => {
                            if channel.data(&bytes[..]).await.is_err() {
                                break;
                            }
                        }
                        Some(SshCommand::Resize { cols, rows }) => {
                            let _ = channel.window_change(u32::from(cols), u32::from(rows), 0, 0).await;
                        }
                        Some(SshCommand::Close) | None => {
                            let _ = channel.eof().await;
                            let _ = channel.close().await;
                            break;
                        }
                    }
                }
            }
        }

        self.sessions.write().remove(&session_id);
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "closed", "en")
            .await;
        self.emit_event(json!({
            "type": "ssh.closed",
            "session_id": session_id,
            "exit_code": exit_code,
        }));
    }

    async fn run_pty_v1_session(
        self: Arc<Self>,
        session_id: String,
        handle: russh::client::Handle<PinnedHostKeyHandler>,
        mut channel: russh::Channel<russh::client::Msg>,
        mut decoder: pty_v1::FrameDecoder,
        mut cmd_rx: mpsc::Receiver<SshCommand>,
    ) {
        let mut c2s_seq: u64 = 0;
        let mut s2c_stdout_rx: u64 = 0;
        let mut exit_code: Option<i32> = None;
        let mut ping_tick = tokio::time::interval(Duration::from_secs(10));
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_tick.tick().await;

        'outer: loop {
            // Drain any buffered frames before waiting for more SSH data.
            loop {
                match decoder.next_raw() {
                    Ok(Some((ty, body))) => match ty {
                        pty_v1::WIRE_DATA if body.len() >= 9 => {
                            let stream = body[0];
                            let seq = u64::from_be_bytes(body[1..9].try_into().unwrap());
                            let payload = &body[9..];
                            if stream == pty_v1::STREAM_STDOUT || stream == pty_v1::STREAM_STDERR {
                                self.deliver_output(&session_id, payload);
                                let next_seq = seq.saturating_add(payload.len() as u64);
                                if stream == pty_v1::STREAM_STDOUT && next_seq > s2c_stdout_rx {
                                    s2c_stdout_rx = next_seq;
                                    if let Ok(ack) = pty_v1::encode_ack(stream, s2c_stdout_rx) {
                                        let _ = channel.data(&ack[..]).await;
                                    }
                                }
                            }
                        }
                        pty_v1::WIRE_SNAPSHOT if body.len() >= 13 => {
                            let at_seq = u64::from_be_bytes(body[0..8].try_into().unwrap());
                            let payload = &body[13..];
                            self.deliver_output(&session_id, payload);
                            if at_seq > s2c_stdout_rx {
                                s2c_stdout_rx = at_seq;
                                if let Ok(ack) =
                                    pty_v1::encode_ack(pty_v1::STREAM_STDOUT, s2c_stdout_rx)
                                {
                                    let _ = channel.data(&ack[..]).await;
                                }
                            }
                        }
                        pty_v1::WIRE_PING if body.len() == 8 => {
                            let t_ms = u64::from_be_bytes(body[0..8].try_into().unwrap());
                            if let Ok(pong) = pty_v1::encode_ping_or_pong(true, t_ms) {
                                let _ = channel.data(&pong[..]).await;
                            }
                        }
                        pty_v1::WIRE_EXITED => {
                            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                                exit_code = v.get("code").and_then(Value::as_i64).map(|c| c as i32);
                            }
                            if let Ok(ack) = pty_v1::encode_frame(pty_v1::WIRE_EXIT_ACK, &[]) {
                                let _ = channel.data(&ack[..]).await;
                            }
                            break 'outer;
                        }
                        pty_v1::WIRE_NOTICE | pty_v1::WIRE_PONG | pty_v1::WIRE_ACK => {}
                        other => {
                            debug!(frame_type = other, "ssh pty_v1: ignored frame");
                        }
                    },
                    Ok(None) => break,
                    Err(e) => {
                        warn!(%e, "ssh pty_v1: framing error; closing session");
                        break 'outer;
                    }
                }
            }

            tokio::select! {
                _ = ping_tick.tick() => {
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    if let Ok(ping) = pty_v1::encode_ping_or_pong(false, now_ms)
                        && channel.data(&ping[..]).await.is_err()
                    {
                        break 'outer;
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(russh::ChannelMsg::Data { data }) => {
                            decoder.push(&data);
                        }
                        Some(russh::ChannelMsg::Close) | Some(russh::ChannelMsg::Eof) | None => {
                            break 'outer;
                        }
                        _ => {}
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(SshCommand::Write(bytes)) => {
                            for chunk in bytes.chunks(pty_v1::MAX_DATA_CHUNK) {
                                let Ok(frame) = pty_v1::encode_data(pty_v1::STREAM_STDIN, c2s_seq, chunk) else {
                                    break 'outer;
                                };
                                c2s_seq = c2s_seq.saturating_add(chunk.len() as u64);
                                if channel.data(&frame[..]).await.is_err() {
                                    break 'outer;
                                }
                            }
                        }
                        Some(SshCommand::Resize { cols, rows }) => {
                            if let Ok(frame) = pty_v1::encode_resize(cols, rows) {
                                let _ = channel.data(&frame[..]).await;
                            }
                        }
                        Some(SshCommand::Close) | None => {
                            if let Ok(term_frame) = pty_v1::encode_frame(pty_v1::WIRE_TERMINATE, &[]) {
                                let _ = channel.data(&term_frame[..]).await;
                            }
                            let _ = channel.eof().await;
                            let _ = channel.close().await;
                            break 'outer;
                        }
                    }
                }
            }
        }

        self.sessions.write().remove(&session_id);
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "closed", "en")
            .await;
        self.emit_event(json!({
            "type": "ssh.closed",
            "session_id": session_id,
            "exit_code": exit_code,
        }));
    }
}

async fn read_next_pty_v1_frame(
    channel: &mut russh::Channel<russh::client::Msg>,
    decoder: &mut pty_v1::FrameDecoder,
    timeout: Duration,
) -> Result<Option<(u8, Vec<u8>)>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(frame) = decoder.next_raw()? {
            return Ok(Some(frame));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(MobileError::Timeout(
                "timed out waiting for pty_v1 frame".into(),
            ));
        }
        match tokio::time::timeout(deadline - now, channel.wait()).await {
            Ok(Some(russh::ChannelMsg::Data { data })) => decoder.push(&data),
            Ok(Some(russh::ChannelMsg::Close)) | Ok(Some(russh::ChannelMsg::Eof)) | Ok(None) => {
                return Ok(None);
            }
            Ok(_) => continue,
            Err(_) => {
                return Err(MobileError::Timeout(
                    "timed out waiting for pty_v1 frame".into(),
                ));
            }
        }
    }
}

async fn handshake_pty_v1(
    channel: &mut russh::Channel<russh::client::Msg>,
    decoder: &mut pty_v1::FrameDecoder,
    term: &str,
    cols: u16,
    rows: u16,
    command: Option<&str>,
) -> Result<pty_v1::OpenedFrame> {
    // 1. Read server Hello.
    let Some((ty, body)) =
        read_next_pty_v1_frame(channel, decoder, Duration::from_secs(10)).await?
    else {
        return Err(MobileError::Ssh(
            "channel closed before pty_v1 Hello".into(),
        ));
    };
    if ty != pty_v1::WIRE_HELLO {
        return Err(MobileError::Protocol(format!(
            "expected pty_v1 Hello (0x01), got 0x{ty:02x}"
        )));
    }
    let hello: pty_v1::HelloFrame = serde_json::from_slice(&body)?;
    if hello.proto_max < 1 {
        return Err(MobileError::Protocol(
            "unsupported pty_v1 server protocol version".into(),
        ));
    }

    // 2. Send idempotent Open with 128-bit hex open_request_id.
    let req_id_bytes: [u8; 16] = rand::random();
    let open_payload = json!({
        "mode": "pty",
        "term": term,
        "cols": cols,
        "rows": rows,
        "command": command.filter(|c| !c.trim().is_empty()),
        "env": [],
        "open_request_id": hex::encode(req_id_bytes),
        "xpixel": 0,
        "ypixel": 0,
    });
    let encoded = pty_v1::encode_json_frame(pty_v1::WIRE_OPEN, &open_payload)?;
    channel
        .data(&encoded[..])
        .await
        .map_err(|e| MobileError::Ssh(format!("sending pty_v1 Open: {e}")))?;

    // 3. Wait for Opened (allows time for operator consent prompts if enabled).
    let Some((ty, body)) =
        read_next_pty_v1_frame(channel, decoder, Duration::from_secs(35)).await?
    else {
        return Err(MobileError::Ssh(
            "channel closed before pty_v1 Opened".into(),
        ));
    };
    match ty {
        pty_v1::WIRE_OPENED => {
            let opened: pty_v1::OpenedFrame = serde_json::from_slice(&body)?;
            Ok(opened)
        }
        pty_v1::WIRE_REFUSED => {
            let detail = String::from_utf8_lossy(&body);
            Err(MobileError::Ssh(format!("pty_v1 Open refused: {detail}")))
        }
        other => Err(MobileError::Protocol(format!(
            "unexpected pty_v1 reply 0x{other:02x} to Open"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client::Handler as _;

    #[test]
    fn ephemeral_ed25519_keypair_is_unique_and_openssh_formatted() {
        let (k1, p1) = mint_ephemeral_ed25519_key().unwrap();
        let (k2, p2) = mint_ephemeral_ed25519_key().unwrap();
        assert!(p1.starts_with("ssh-ed25519 "));
        assert!(p2.starts_with("ssh-ed25519 "));
        assert_ne!(p1, p2);
        assert_ne!(k1.public_key().key_data(), k2.public_key().key_data());
    }

    #[tokio::test]
    async fn pinned_host_key_handler_accepts_exact_match_and_rejects_mismatch() {
        let (expected_priv, _) = mint_ephemeral_ed25519_key().unwrap();
        let (wrong_priv, _) = mint_ephemeral_ed25519_key().unwrap();

        let (mut handler, mismatch) = PinnedHostKeyHandler::new(expected_priv.public_key().clone());
        assert!(
            handler
                .check_server_key(expected_priv.public_key())
                .await
                .unwrap()
        );
        assert!(!mismatch.load(Ordering::SeqCst));

        assert!(
            !handler
                .check_server_key(wrong_priv.public_key())
                .await
                .unwrap()
        );
        assert!(mismatch.load(Ordering::SeqCst));
    }

    #[test]
    fn pty_v1_frame_codec_round_trips_and_rejects_oversized_frames() {
        let f_data = pty_v1::encode_data(pty_v1::STREAM_STDOUT, 42, b"hello world").unwrap();
        let f_resize = pty_v1::encode_resize(120, 40).unwrap();
        let f_ack = pty_v1::encode_ack(pty_v1::STREAM_STDOUT, 53).unwrap();

        let mut combined = Vec::new();
        combined.extend_from_slice(&f_data);
        combined.extend_from_slice(&f_resize);
        combined.extend_from_slice(&f_ack);

        // Feed byte-by-byte to verify incremental reassembly.
        let mut dec = pty_v1::FrameDecoder::new();
        let mut frames = Vec::new();
        for b in &combined {
            dec.push(&[*b]);
            while let Some(f) = dec.next_raw().unwrap() {
                frames.push(f);
            }
        }
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].0, pty_v1::WIRE_DATA);
        assert_eq!(frames[0].1[0], pty_v1::STREAM_STDOUT);
        assert_eq!(
            u64::from_be_bytes(frames[0].1[1..9].try_into().unwrap()),
            42
        );
        assert_eq!(&frames[0].1[9..], b"hello world");

        assert_eq!(frames[1].0, pty_v1::WIRE_RESIZE);
        assert_eq!(
            u16::from_be_bytes(frames[1].1[0..2].try_into().unwrap()),
            120
        );
        assert_eq!(
            u16::from_be_bytes(frames[1].1[2..4].try_into().unwrap()),
            40
        );

        assert_eq!(frames[2].0, pty_v1::WIRE_ACK);
        assert_eq!(
            u64::from_be_bytes(frames[2].1[1..9].try_into().unwrap()),
            53
        );

        // Oversized length prefix must fail closed.
        let mut bad_dec = pty_v1::FrameDecoder::new();
        bad_dec.push(&(2_000_000u32).to_be_bytes());
        assert!(bad_dec.next_raw().is_err());
    }

    #[test]
    fn mobile_ssh_client_config_disables_pre_auth_keepalive_livelock() {
        let cfg = build_mobile_ssh_client_config();
        assert!(
            cfg.keepalive_interval.is_none(),
            "russh 0.62.7 pre-auth keepalive_interval MUST be None to avoid 100% CPU livelock"
        );
        assert!(cfg.inactivity_timeout.is_some());
    }
}
