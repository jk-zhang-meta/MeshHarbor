// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — Built-in resumable `russh` + `crossterm` SSH client for `mh ssh`.
//!
//! Owns the local terminal, keeps a client-side shadow `VtScreenTracker`, paints
//! a non-corrupting top-row recovery overlay while disconnected, buffers c2s
//! keystrokes up to 64 KiB for exact-once delivery, reconnects transparently
//! across Wi-Fi/VPN drops and target daemon self-updates, and falls back to
//! classic `pty-req + shell` on the SAME authenticated connection when talking
//! to older targets (< 0.4.219) or grants that disallow resume.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use crossterm::terminal;
use meshharbor_node_core::pty_resume::{
    MAX_C2S_QUEUE_BYTES, MAX_DATA_CHUNK, NoticeKind, RefuseReason, ReplayKind, STREAM_STDIN,
    STREAM_STDOUT, SUBSYSTEM_NAME, SessionId, SessionMode,
    frame::{AttachFrame, AttachedFrame, FrameDecoder, OpenFrame, WireFrame, encode_raw},
    now_unix_ms,
    proof::{compute_client_proof, verify_server_proof},
    seq::{C2sClientQueue, VtScreenTracker},
    v2::{
        SUBSYSTEM_NAME_V2,
        terminal::suppress_osc52_in_replay,
        types::{
            AttachRequestV2, AttachRole, CarrierKind, OpenRequestV2, PersistenceClass,
            SessionMetadataV2, SessionStateV2, SessionTtl,
        },
    },
};
use rand::RngCore;
use russh::keys::ssh_key::{PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::ResumeForwardSpec;
use super::escape::{FilterAction, InputFilter};
use super::overlay::{
    OscTitleTracker, OverlayReason, prefers_zh, render_banner_ansi_with_policy,
    restore_title_ansi_preserving,
};
use super::store::{self, StoredSession};
use crate::sshcmd::ssh_sessions::{
    proto::{
        AttachedV2, MgmtRequestV2, MgmtResponseV2, OpenedV2, WIRE_V2_ATTACH, WIRE_V2_ATTACHED,
        WIRE_V2_META_UPDATE, WIRE_V2_MGMT_REQ, WIRE_V2_MGMT_RESP, WIRE_V2_OPEN, WIRE_V2_OPENED,
    },
    render::render_warnings_banner,
};

const SSH_USER: &str = "meshharbor";
const CLASSIC_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const CLASSIC_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);
const OVERLAY_SHOW_DELAY: Duration = Duration::from_secs(1);
const DIAL_ATTACH_TIMEOUT: Duration = Duration::from_secs(10);
const FAST_CADENCE_MAX_ATTEMPTS: usize = 30;
const BACKOFF_MS: &[u64] = &[0, 250, 500, 1000, 2000, 4000, 5000];
const STDOUT_ACK_BATCH_BYTES: u64 = 256 * 1024;
const STDOUT_ACK_BATCH_INTERVAL: Duration = Duration::from_millis(250);

/// RFC 6298 SRTT-scaled keepalive estimator so high-latency WAN / DERP links
/// (500–1500 ms RTT) NEVER experience spurious suspect/hard-drop disconnects.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SrttKeepaliveState {
    srtt_ms: Option<f64>,
    rttvar_ms: f64,
}

impl Default for SrttKeepaliveState {
    fn default() -> Self {
        Self::new()
    }
}

impl SrttKeepaliveState {
    pub(crate) fn new() -> Self {
        Self {
            srtt_ms: None,
            rttvar_ms: 125.0,
        }
    }

    pub(crate) fn record_rtt_ms(&mut self, rtt_ms: u64) {
        let sample = (rtt_ms.clamp(1, 30_000)) as f64;
        match self.srtt_ms {
            None => {
                self.srtt_ms = Some(sample);
                self.rttvar_ms = sample / 2.0;
            }
            Some(srtt) => {
                let err = (srtt - sample).abs();
                self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * err;
                self.srtt_ms = Some(0.875 * srtt + 0.125 * sample);
            }
        }
    }

    /// Base RTT-adjusted deadline unit `D = max(250ms, SRTT + max(4*RTTVAR, 250ms))`.
    pub(crate) fn d_ms(&self) -> u64 {
        let srtt = self.srtt_ms.unwrap_or(200.0);
        let spread = (4.0 * self.rttvar_ms).max(250.0);
        (srtt + spread).max(250.0).round() as u64
    }

    pub(crate) fn ping_interval(&self) -> Duration {
        let ms = self.d_ms().saturating_mul(2).clamp(2_000, 10_000);
        Duration::from_millis(ms)
    }

    pub(crate) fn suspect_after(&self) -> Duration {
        let ms = self.d_ms().saturating_mul(4).clamp(6_000, 30_000);
        Duration::from_millis(ms)
    }

    pub(crate) fn hard_drop_after(&self) -> Duration {
        let ms = self.d_ms().saturating_mul(10).clamp(20_000, 90_000);
        Duration::from_millis(ms)
    }
}

/// Policy invariant: transient auth rejections (e.g., race during target restart
/// or temporary policy reload) NEVER destructively delete Client A's local
/// session credentials or catalog history. Only explicit terminal `RefuseReason`
/// deletes secrets.
#[inline]
pub(crate) fn auth_reject_should_delete_local_record() -> bool {
    false
}

/// Policy invariant: refusal responses NEVER destructively delete the user's
/// local `ssh-sessions/*.json` resume credentials! Refusals mark the session
/// `unavailable` in the catalog while preserving the last legacy credential
/// until the user explicitly removes it via `forget` / `delete` / `prune`.
pub(crate) fn refuse_reason_should_delete_local_record(_reason: &RefuseReason) -> bool {
    false
}

/// Resolve the stable make-before-break `candidate_id` for this client process:
/// prefers the server-bound `candidate_id` returned in `OpenedV2` so the first
/// make-before-break reconnect matches the active owner on `ssh-pty-host`.
pub(crate) fn resolve_initial_candidate_id(bound_from_open: Option<[u8; 16]>) -> [u8; 16] {
    bound_from_open.unwrap_or_else(|| {
        let mut cid = [0u8; 16];
        rand::rng().fill_bytes(&mut cid);
        cid
    })
}

/// Escape sequence emitted on exit/detach to reset mouse tracking, bracketed
/// paste, alternate screen, cursor visibility, and SGR attributes so a TUI
/// left active on disconnect never poisons the user's local shell.
const TERMINAL_RESET_SEQ: &[u8] =
    b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1049l\x1b[?25h\x1b[0m";

/// Transport stream accepted by `russh::client::connect_stream` (OS TCP or SOCKS5).
trait OverlayStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> OverlayStream for T {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveRemoteForward {
    raw_bind_addr: String,
    canonical_bind_addr: String,
    assigned_port: u32,
    target_host: String,
    target_port: u16,
}

fn canonicalize_forward_bind_addr(addr: &str) -> String {
    let trimmed = addr
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(addr.trim());
    if trimmed.is_empty() || trimmed == "*" || trimmed == "0.0.0.0" {
        return "0.0.0.0".to_string();
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return "localhost".to_string();
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    trimmed.to_ascii_lowercase()
}

fn is_wildcard_bind(canon: &str) -> bool {
    canon == "0.0.0.0" || canon == "::"
}

fn is_loopback_bind(canon: &str) -> bool {
    matches!(canon, "localhost" | "127.0.0.1" | "::1")
}

fn match_remote_forward_target(
    active: &[ActiveRemoteForward],
    connected_address: &str,
    connected_port: u32,
) -> Option<(String, u16)> {
    let conn_canon = canonicalize_forward_bind_addr(connected_address);
    // 1. Exact canonical `(bind_addr, assigned_port)` match.
    if let Some(found) = active
        .iter()
        .find(|f| f.assigned_port == connected_port && f.canonical_bind_addr == conn_canon)
    {
        return Some((found.target_host.clone(), found.target_port));
    }
    // 2. Loopback alias match (`localhost` <-> `127.0.0.1` / `::1`).
    if is_loopback_bind(&conn_canon)
        && let Some(found) = active.iter().find(|f| {
            f.assigned_port == connected_port
                && ((f.canonical_bind_addr == "localhost"
                    && matches!(conn_canon.as_str(), "127.0.0.1" | "::1"))
                    || (conn_canon == "localhost"
                        && matches!(f.canonical_bind_addr.as_str(), "127.0.0.1" | "::1")))
        })
    {
        return Some((found.target_host.clone(), found.target_port));
    }
    // 3. Wildcard listener match (`""` / `"*"` / `"0.0.0.0"` / `"::"` bound on `assigned_port`).
    active
        .iter()
        .find(|f| f.assigned_port == connected_port && is_wildcard_bind(&f.canonical_bind_addr))
        .map(|f| (f.target_host.clone(), f.target_port))
}

struct ActiveForwardControl {
    handle: tokio::sync::RwLock<Option<Arc<russh::client::Handle<PinnedHostKey>>>>,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    remote_forwards: Arc<std::sync::RwLock<Vec<ActiveRemoteForward>>>,
    paused_notified: AtomicBool,
}

impl ActiveForwardControl {
    fn new(
        handle: Arc<russh::client::Handle<PinnedHostKey>>,
        remote_forwards: Arc<std::sync::RwLock<Vec<ActiveRemoteForward>>>,
    ) -> Arc<Self> {
        let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            handle: tokio::sync::RwLock::new(Some(handle)),
            cancel_tx,
            remote_forwards,
            paused_notified: AtomicBool::new(false),
        })
    }

    async fn pause(&self) {
        *self.handle.write().await = None;
        if let Ok(mut guard) = self.remote_forwards.write() {
            guard.clear();
        }
        let _ = self.cancel_tx.send(true);
    }
}

async fn wait_cancelled(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

struct PinnedHostKey {
    expected: PublicKey,
    mismatch: Arc<AtomicBool>,
    allow_agent_forward: bool,
    remote_forwards: Arc<std::sync::RwLock<Vec<ActiveRemoteForward>>>,
}

impl russh::client::Handler for PinnedHostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKey) -> Result<bool, Self::Error> {
        let ok = key.key_data() == self.expected.key_data();
        if !ok {
            self.mismatch.store(true, Ordering::SeqCst);
        }
        Ok(ok)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        let target = self
            .remote_forwards
            .read()
            .ok()
            .and_then(|active| match_remote_forward_target(&active, connected_address, connected_port));
        let Some((target_host, target_port)) = target else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        match tokio::net::TcpStream::connect((target_host.as_str(), target_port)).await {
            Ok(mut tcp) => {
                tunnel_core::tcp_perf::tune_tcp_stream(&tcp, false);
                reply.accept().await;
                tokio::spawn(async move {
                    let mut ssh_stream = channel.into_stream();
                    let _ = tunnel_core::tcp_perf::copy_bidirectional_adaptive(
                        &mut ssh_stream,
                        &mut tcp,
                    )
                    .await;
                });
            }
            Err(_) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        if !self.allow_agent_forward {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        #[cfg(unix)]
        {
            if let Some(sock_path) = std::env::var_os("SSH_AUTH_SOCK")
                && let Ok(mut sock) = tokio::net::UnixStream::connect(&sock_path).await
            {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut ssh_stream = channel.into_stream();
                    let _ = tunnel_core::tcp_perf::copy_bidirectional_adaptive(
                        &mut ssh_stream,
                        &mut sock,
                    )
                    .await;
                });
                return Ok(());
            }
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
        }
        #[cfg(not(unix))]
        {
            let _ = channel;
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        }
        Ok(())
    }
}

/// RAII terminal raw-mode guard restoring the local TTY on every exit path
/// while preserving any custom `OSC 2` window title.
struct RawModeGuard {
    active: bool,
    tracked_title: Arc<std::sync::Mutex<Option<String>>>,
    title_pushed: Arc<AtomicBool>,
}

impl RawModeGuard {
    fn enter(
        tracked_title: Arc<std::sync::Mutex<Option<String>>>,
        title_pushed: Arc<AtomicBool>,
    ) -> Self {
        let active = terminal::enable_raw_mode().is_ok();
        Self {
            active,
            tracked_title,
            title_pushed,
        }
    }

    fn restore_now(&mut self) {
        if self.active {
            self.active = false;
            let _ = terminal::disable_raw_mode();
            let mut out = std::io::stdout();
            let _ = out.write_all(TERMINAL_RESET_SEQ);
            let tracked = self.tracked_title.lock().ok().and_then(|g| g.clone());
            let pushed = self.title_pushed.swap(false, Ordering::SeqCst);
            let title_seq = restore_title_ansi_preserving(tracked.as_deref(), pushed);
            if !title_seq.is_empty() {
                let _ = out.write_all(&title_seq);
            }
            let _ = out.flush();
        }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

/// Parameters for opening a new durable SSH session.
pub struct OpenParams {
    pub device: String,
    pub requested_user: Option<String>,
    pub address: String,
    pub port: u16,
    pub socks_port: Option<u16>,
    pub host_pubkey: String,
    pub session_key: PrivateKey,
    pub command: Option<String>,
    pub ephemeral: bool,
    pub resume_allowed: bool,
    pub name: Option<String>,
    pub tags: Vec<String>,
    pub ttl: Option<SessionTtl>,
    pub carrier: Option<CarrierKind>,
    pub detach: bool,
    pub notify: Option<bool>,
    pub no_record: bool,
    pub cjk_width: crate::ui_kit::width::CjkWidthMode,
    pub force_legacy_compat: bool,
}

enum ConnectError {
    HostKeyMismatch(String),
    AuthRejected(String),
    Transient(String),
}

impl ConnectError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::HostKeyMismatch(s) | Self::AuthRejected(s) | Self::Transient(s) => anyhow!("{s}"),
        }
    }
}

enum AttachError {
    HostKeyMismatch(String),
    AuthRejected(String),
    Transient(String),
    Busy(RefuseReason),
    TerminalRefused(RefuseReason),
}

struct AttachSuccess {
    handle: Arc<russh::client::Handle<PinnedHostKey>>,
    channel: russh::Channel<russh::client::Msg>,
    decoder: FrameDecoder,
    attached: AttachedFrame,
    replay_base_seq_v2: Option<u64>,
    epoch_v2: Option<u64>,
    meta_v2: Option<SessionMetadataV2>,
    protocol_v2: bool,
    supports_resize_px: bool,
    resolved_address: String,
    resolved_socks_port: Option<u16>,
}

type AttachResult = std::result::Result<AttachSuccess, AttachError>;

/// Re-resolve BOTH the peer's live overlay IP and the local daemon's current
/// SOCKS5 front port on every reconnect/RPC attempt so neither overlay IP
/// rotation nor a local daemon restart breaks durable sessions.
pub(crate) async fn resolve_live_dial_endpoint(
    device: &str,
    fallback_addr: &str,
    fallback_socks: Option<u16>,
) -> (String, Option<u16>) {
    let live_addr = crate::localclient::resolve_overlay_ip(device)
        .await
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback_addr.to_string());
    let live_socks = crate::localclient::overlay_socks_port()
        .await
        .ok()
        .flatten()
        .or(fallback_socks);
    (live_addr, live_socks)
}

/// Dial the target over OS-TUN or the local daemon's SOCKS5 netstack front.
async fn dial_target(
    address: &str,
    port: u16,
    socks_port: Option<u16>,
    timeout: Duration,
) -> Result<Box<dyn OverlayStream>> {
    tokio::time::timeout(timeout, async {
        match socks_port {
            Some(socks) => {
                let mut stream =
                    tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, socks))
                        .await
                        .context("connecting to local daemon overlay SOCKS5 front")?;
                tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
                tunnel_core::socks5::client_connect(&mut stream, address, port).await?;
                Ok(Box::new(stream) as Box<dyn OverlayStream>)
            }
            None => {
                let stream = tokio::net::TcpStream::connect((address, port))
                    .await
                    .with_context(|| format!("connecting to {address}:{port}"))?;
                tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
                Ok(Box::new(stream) as Box<dyn OverlayStream>)
            }
        }
    })
    .await
    .context("connection attempt timed out")?
}

/// Build the `russh` client transport config shared by resumable and classic
/// fallback sessions.
///
/// `keepalive_interval` is intentionally left `None` here because `russh 0.62.7`
/// does not reset an elapsed `keepalive_timer` before authentication completes
/// (causing a 100% CPU spin that also suppresses `inactivity_timeout` on stalled
/// KEX/auth). Instead:
/// - `inactivity_timeout` (45 s) covers the 35 s operator-consent wait on `Open`
///   and bounds stalled handshakes;
/// - resumable `meshharbor-pty@v1` sends `WireFrame::Ping` every 2 s;
/// - classic interactive fallback drives post-auth `Handle::send_ping()` via
///   [`spawn_classic_keepalive`], resetting `inactivity_timeout` indefinitely on
///   live idle sessions while detecting dead peers within ~40 s.
const SSH_WINDOW_DEFAULT: u32 = 16 * 1024 * 1024;
const SSH_WINDOW_CONSTRAINED: u32 = 4 * 1024 * 1024;
const SSH_MAX_PACKET_DEFAULT: u32 = 65_535;
const SSH_MAX_PACKET_CONSTRAINED: u32 = 32_768;
const SSH_CHANNEL_BUF_DEFAULT: usize = 128;
const SSH_CHANNEL_BUF_CONSTRAINED: usize = 64;

const CIPHERS_HW_AES: &[russh::cipher::Name] = &[
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_192_CTR,
    russh::cipher::AES_128_CTR,
];

const CIPHERS_SW: &[russh::cipher::Name] = &[
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_192_CTR,
    russh::cipher::AES_128_CTR,
];

fn preferred_algorithms(hw_aes_gcm: bool) -> russh::Preferred {
    let mut preferred = russh::Preferred::default();
    preferred.cipher = std::borrow::Cow::Borrowed(if hw_aes_gcm {
        CIPHERS_HW_AES
    } else {
        CIPHERS_SW
    });
    preferred
}

fn ssh_client_config() -> russh::client::Config {
    let constrained = tunnel_core::tcp_perf::is_constrained();
    russh::client::Config {
        keepalive_interval: None,
        inactivity_timeout: Some(Duration::from_secs(45)),
        window_size: if constrained {
            SSH_WINDOW_CONSTRAINED
        } else {
            SSH_WINDOW_DEFAULT
        },
        maximum_packet_size: if constrained {
            SSH_MAX_PACKET_CONSTRAINED
        } else {
            SSH_MAX_PACKET_DEFAULT
        },
        channel_buffer_size: if constrained {
            SSH_CHANNEL_BUF_CONSTRAINED
        } else {
            SSH_CHANNEL_BUF_DEFAULT
        },
        preferred: preferred_algorithms(tunnel_core::tcp_perf::has_hw_aes_gcm()),
        nodelay: true,
        ..Default::default()
    }
}

/// Drive post-auth SSH keepalives (`keepalive@openssh.com` via `Handle::send_ping`)
/// for classic fallback sessions so idle shells survive past `inactivity_timeout`
/// without blocking stdin/stdout, while signaling `dead_rx` if a peer stops
/// replying within `reply_timeout` or closes the transport.
fn spawn_classic_keepalive<H: russh::client::Handler + 'static>(
    handle: Arc<russh::client::Handle<H>>,
    interval: Duration,
    reply_timeout: Duration,
) -> (tokio::task::JoinHandle<()>, tokio::sync::oneshot::Receiver<()>) {
    let (dead_tx, dead_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await; // consume immediate first tick
        loop {
            tick.tick().await;
            if handle.is_closed() {
                let _ = dead_tx.send(());
                break;
            }
            match tokio::time::timeout(reply_timeout, handle.send_ping()).await {
                Ok(Ok(())) if !handle.is_closed() => continue,
                _ => {
                    let _ = dead_tx.send(());
                    break;
                }
            }
        }
    });
    (task, dead_rx)
}

/// Establish an authenticated `russh` session with pinned host-key verification.
#[allow(clippy::too_many_arguments)]
async fn connect_and_auth(
    address: &str,
    port: u16,
    socks_port: Option<u16>,
    ssh_user: &str,
    expected_host_key: &PublicKey,
    session_key: &PrivateKey,
    allow_agent_forward: bool,
    remote_forwards: Arc<std::sync::RwLock<Vec<ActiveRemoteForward>>>,
    timeout: Duration,
) -> std::result::Result<russh::client::Handle<PinnedHostKey>, ConnectError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let stream = dial_target(address, port, socks_port, timeout)
        .await
        .map_err(|e| ConnectError::Transient(e.to_string()))?;
    let mismatch = Arc::new(AtomicBool::new(false));
    let handler = PinnedHostKey {
        expected: expected_host_key.clone(),
        mismatch: mismatch.clone(),
        allow_agent_forward,
        remote_forwards,
    };
    let config = Arc::new(ssh_client_config());
    let rem = || {
        deadline
            .checked_duration_since(tokio::time::Instant::now())
            .unwrap_or(Duration::from_millis(1))
    };
    let mut handle = match tokio::time::timeout(
        rem(),
        russh::client::connect_stream(config, stream, handler),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(_)) if mismatch.load(Ordering::SeqCst) => {
            return Err(ConnectError::HostKeyMismatch(
                "HOST KEY MISMATCH — refusing to connect (pinned key verification failed)".into(),
            ));
        }
        Ok(Err(e)) => {
            return Err(ConnectError::Transient(format!(
                "SSH handshake failed: {e}"
            )));
        }
        Err(_) => {
            return Err(ConnectError::Transient("SSH handshake timed out".into()));
        }
    };

    let hash = tokio::time::timeout(rem(), handle.best_supported_rsa_hash())
        .await
        .map_err(|_| ConnectError::Transient("SSH authentication timed out".into()))?
        .ok()
        .flatten()
        .flatten();
    let auth = tokio::time::timeout(
        rem(),
        handle.authenticate_publickey(
            ssh_user,
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(session_key.clone()), hash),
        ),
    )
    .await
    .map_err(|_| ConnectError::Transient("SSH publickey authentication timed out".into()))?
    .map_err(|e| ConnectError::Transient(format!("SSH publickey authentication: {e}")))?;
    if !auth.success() {
        return Err(ConnectError::AuthRejected(
            "authentication rejected by target".into(),
        ));
    }
    Ok(handle)
}

/// Explicit classification of an `Open` attempt over `meshharbor-pty@v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenOutcome {
    Unsupported,
    RejectedBeforeSpawn(RefuseReason),
    Started(SessionId),
    OutcomeUnknown(String),
    DeniedOrRevoked(RefuseReason),
}

/// Classify a `WireFrame::Refused` received after sending `WireFrame::Open`.
/// Never classifies `Internal` or post-spawn revocations as safe fallback.
pub(crate) fn classify_open_refusal(reason: &RefuseReason) -> OpenOutcome {
    match reason {
        RefuseReason::UnsupportedProto { .. } => OpenOutcome::Unsupported,
        RefuseReason::Internal { detail } => OpenOutcome::OutcomeUnknown(detail.clone()),
        RefuseReason::Revoked { .. }
        | RefuseReason::BadProof
        | RefuseReason::Expired
        | RefuseReason::Ended { .. }
        | RefuseReason::UnknownSession => OpenOutcome::DeniedOrRevoked(reason.clone()),
        RefuseReason::Busy { .. } => OpenOutcome::RejectedBeforeSpawn(reason.clone()),
        RefuseReason::Policy { detail } => {
            let lower = detail.to_ascii_lowercase();
            let is_consent_or_exec_deny = lower.contains("denied")
                || lower.contains("declined")
                || lower.contains("consent")
                || lower.contains("ssh_max_privilege")
                || lower.contains("ssh_account_mode")
                || lower.contains("revoked");
            let is_pre_spawn_unsupported = !is_consent_or_exec_deny
                && (lower.contains("disabled")
                    || lower.contains("not allow")
                    || lower.contains("not permit")
                    || lower.contains("not support")
                    || lower.contains("unavailable")
                    || lower.contains("interactive pty"));
            if is_pre_spawn_unsupported {
                OpenOutcome::RejectedBeforeSpawn(reason.clone())
            } else {
                OpenOutcome::DeniedOrRevoked(reason.clone())
            }
        }
    }
}

/// Only `Unsupported` and pre-spawn feature-disabled `RejectedBeforeSpawn`
/// may fall back cleanly to classic SSH on the same authenticated connection.
/// `OutcomeUnknown` (`Internal` or transport drop after `Open`) and `DeniedOrRevoked`
/// MUST NEVER fall back to classic SSH because that risks duplicate command execution.
pub(crate) fn open_outcome_allows_classic_fallback(outcome: &OpenOutcome) -> bool {
    matches!(
        outcome,
        OpenOutcome::Unsupported | OpenOutcome::RejectedBeforeSpawn(_)
    )
}

async fn setup_remote_forwards(
    handle: &russh::client::Handle<PinnedHostKey>,
    forwards: &[ResumeForwardSpec],
    remote_forwards_slot: &Arc<std::sync::RwLock<Vec<ActiveRemoteForward>>>,
) -> Result<Vec<ActiveRemoteForward>> {
    let mut established: Vec<ActiveRemoteForward> = Vec::new();
    for spec in forwards {
        if let ResumeForwardSpec::Remote {
            bind_addr,
            bind_port,
            target_host,
            target_port,
        } = spec
        {
            let req_port = u32::from(*bind_port);
            let returned_port = match handle.tcpip_forward(bind_addr, req_port).await {
                Ok(p) => p,
                Err(e) => {
                    for prev in &established {
                        let _ = handle
                            .cancel_tcpip_forward(&prev.raw_bind_addr, prev.assigned_port)
                            .await;
                    }
                    bail!(
                        "remote forward {bind_addr}:{bind_port} -> {target_host}:{target_port} failed: {e}"
                    );
                }
            };
            let assigned_port = if *bind_port == 0 {
                if returned_port == 0 {
                    for prev in &established {
                        let _ = handle
                            .cancel_tcpip_forward(&prev.raw_bind_addr, prev.assigned_port)
                            .await;
                    }
                    bail!(
                        "remote forward {bind_addr}:0 -> {target_host}:{target_port}: server returned port 0"
                    );
                }
                returned_port
            } else if returned_port != 0 {
                returned_port
            } else {
                req_port
            };
            established.push(ActiveRemoteForward {
                raw_bind_addr: bind_addr.clone(),
                canonical_bind_addr: canonicalize_forward_bind_addr(bind_addr),
                assigned_port,
                target_host: target_host.clone(),
                target_port: *target_port,
            });
        }
    }
    if let Ok(mut guard) = remote_forwards_slot.write() {
        *guard = established.clone();
    }
    Ok(established)
}

async fn start_local_forward_listeners(
    ctrl: Arc<ActiveForwardControl>,
    forwards: &[ResumeForwardSpec],
) -> Result<Vec<JoinHandle<()>>> {
    let mut tasks = Vec::new();
    for spec in forwards {
        match spec {
            ResumeForwardSpec::Local {
                bind_addr,
                bind_port,
                target_host,
                target_port,
            } => {
                let listener = tokio::net::TcpListener::bind((bind_addr.as_str(), *bind_port))
                    .await
                    .with_context(|| format!("binding local forward {bind_addr}:{bind_port}"))?;
                let ctrl_task = ctrl.clone();
                let mut cancel_rx = ctrl.cancel_tx.subscribe();
                let target_host = target_host.clone();
                let target_port = *target_port;
                tasks.push(tokio::spawn(async move {
                    loop {
                        let accepted = tokio::select! {
                            _ = wait_cancelled(&mut cancel_rx) => None,
                            res = listener.accept() => res.ok(),
                        };
                        let Some((mut tcp, peer)) = accepted else {
                            break;
                        };
                        tunnel_core::tcp_perf::tune_tcp_stream(&tcp, false);
                        let Some(h) = ctrl_task.handle.read().await.clone() else {
                            tracing::warn!(
                                %target_host,
                                target_port,
                                "local forward connection rejected: forwarding paused on resume-only reconnect"
                            );
                            let _ = tcp.shutdown().await;
                            continue;
                        };
                        let th = target_host.clone();
                        tokio::spawn(async move {
                            if let Ok(ch) = h
                                .channel_open_direct_tcpip(
                                    th,
                                    u32::from(target_port),
                                    peer.ip().to_string(),
                                    u32::from(peer.port()),
                                )
                                .await
                            {
                                let mut ssh_stream = ch.into_stream();
                                let _ = tunnel_core::tcp_perf::copy_bidirectional_adaptive(
                                    &mut tcp,
                                    &mut ssh_stream,
                                )
                                .await;
                            }
                        });
                    }
                }));
            }
            ResumeForwardSpec::Dynamic {
                bind_addr,
                bind_port,
            } => {
                let listener = tokio::net::TcpListener::bind((bind_addr.as_str(), *bind_port))
                    .await
                    .with_context(|| {
                        format!("binding SOCKS5 dynamic forward {bind_addr}:{bind_port}")
                    })?;
                let ctrl_task = ctrl.clone();
                let mut cancel_rx = ctrl.cancel_tx.subscribe();
                tasks.push(tokio::spawn(async move {
                    loop {
                        let accepted = tokio::select! {
                            _ = wait_cancelled(&mut cancel_rx) => None,
                            res = listener.accept() => res.ok(),
                        };
                        let Some((mut tcp, peer)) = accepted else {
                            break;
                        };
                        tunnel_core::tcp_perf::tune_tcp_stream(&tcp, false);
                        let Some(h) = ctrl_task.handle.read().await.clone() else {
                            tracing::warn!(
                                "SOCKS5 forward connection rejected: forwarding paused on resume-only reconnect"
                            );
                            let _ = tcp.shutdown().await;
                            continue;
                        };
                        tokio::spawn(async move {
                            let _ = handle_socks5_dynamic(tcp, peer, h).await;
                        });
                    }
                }));
            }
            ResumeForwardSpec::Remote { .. } | ResumeForwardSpec::AgentForward => {}
        }
    }
    Ok(tasks)
}

async fn handle_socks5_dynamic(
    mut tcp: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    handle: Arc<russh::client::Handle<PinnedHostKey>>,
) -> Result<()> {
    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("unsupported SOCKS version {}", hdr[0]);
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    tcp.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = tcp.write_all(&[0x05, 0xff]).await;
        bail!("SOCKS5 client does not accept no-auth");
    }
    tcp.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    tcp.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = tcp
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("unsupported SOCKS5 command {}", req[1]);
    }
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            tcp.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len).await?;
            let mut name = vec![0u8; usize::from(len[0])];
            tcp.read_exact(&mut name).await?;
            String::from_utf8(name)?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            tcp.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => {
            let _ = tcp
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported SOCKS5 address type {}", req[3]);
        }
    };
    let mut port_be = [0u8; 2];
    tcp.read_exact(&mut port_be).await?;
    let port = u16::from_be_bytes(port_be);

    match handle
        .channel_open_direct_tcpip(
            host,
            u32::from(port),
            peer.ip().to_string(),
            u32::from(peer.port()),
        )
        .await
    {
        Ok(ch) => {
            tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut ssh_stream = ch.into_stream();
            let _ =
                tunnel_core::tcp_perf::copy_bidirectional_adaptive(&mut tcp, &mut ssh_stream).await;
            Ok(())
        }
        Err(e) => {
            let _ = tcp
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(e.into())
        }
    }
}

/// Run a fresh interactive resumable session (with seamless classic fallback on
/// older targets or non-resumable grants on the exact same authenticated connection!).
pub async fn run_open(params: OpenParams) -> Result<i32> {
    run_open_with_forwards(params, Vec::new(), None, None, None).await
}

/// Run a fresh interactive resumable session alongside optional `-L`/`-R`/`-D`/`-A`
/// forwarding tunnels on the shared `russh` session handle.
pub async fn run_open_with_forwards(
    params: OpenParams,
    forwards: Vec<ResumeForwardSpec>,
    tenant_id: Option<String>,
    user_id: Option<String>,
    agent_id: Option<String>,
) -> Result<i32> {
    let expected_host_key = PublicKey::from_openssh(params.host_pubkey.trim())
        .context("parsing target SSH host public key")?;
    let host_key_fp = expected_host_key
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let client_key_fp = params
        .session_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();

    let remote_forwards = Arc::new(std::sync::RwLock::new(Vec::new()));
    let allow_agent_forward = forwards
        .iter()
        .any(|f| matches!(f, ResumeForwardSpec::AgentForward));
    let ssh_user = params.requested_user.as_deref().unwrap_or(SSH_USER);
    let handle = Arc::new(
        connect_and_auth(
            &params.address,
            params.port,
            params.socks_port,
            ssh_user,
            &expected_host_key,
            &params.session_key,
            allow_agent_forward,
            remote_forwards.clone(),
            Duration::from_secs(15),
        )
        .await
        .map_err(ConnectError::into_anyhow)?,
    );

    let forward_control = ActiveForwardControl::new(handle.clone(), remote_forwards);
    let forward_tasks =
        start_local_forward_listeners(forward_control.clone(), &forwards).await?;
    let established_remote = match setup_remote_forwards(
        &handle,
        &forwards,
        &forward_control.remote_forwards,
    )
    .await
    {
        Ok(list) => list,
        Err(e) => {
            forward_control.pause().await;
            for t in forward_tasks {
                t.abort();
            }
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            return Err(e);
        }
    };
    for rf in &established_remote {
        if forwards.iter().any(|spec| {
            matches!(
                spec,
                ResumeForwardSpec::Remote {
                    bind_port: 0,
                    target_host,
                    target_port,
                    ..
                } if target_host == &rf.target_host && *target_port == rf.target_port
            )
        }) {
            let _ = std::io::stderr().write_all(
                format!(
                    "\x1b[2mAllocated port {} on {} for remote forward to {}:{}\x1b[0m\r\n",
                    rf.assigned_port, rf.canonical_bind_addr, rf.target_host, rf.target_port
                )
                .as_bytes(),
            );
        }
    }

    let (cols, rows, xpixel, ypixel) = current_tty_size_with_pixels();
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string());
    let env_vars = collect_local_env();

    // Explicit ephemeral mode (`--ephemeral`) or explicit target policy refusal:
    // NEVER silently downgrade — always print an explicit persistence banner!
    if params.ephemeral || !params.resume_allowed {
        let zh = prefers_zh();
        let why = if params.ephemeral {
            if zh {
                "用户指定了 --ephemeral"
            } else {
                "--ephemeral requested"
            }
        } else if zh {
            "目标授权策略未启用断线恢复"
        } else {
            "target grant policy disallows durable resume"
        };
        let banner = if zh {
            format!("\x1b[2mmeshharbor: persistence = ephemeral ({why}) — 断线后会话将结束。\x1b[0m\r\n")
        } else {
            format!("\x1b[2mmeshharbor: persistence = ephemeral ({why}) — session will end on disconnect.\x1b[0m\r\n")
        };
        let _ = std::io::stderr().write_all(banner.as_bytes());
        let rc = run_classic_fallback(
            handle,
            &params.device,
            &term,
            cols,
            rows,
            xpixel,
            ypixel,
            params.command,
            &forwards,
        )
        .await;
        forward_control.pause().await;
        for t in forward_tasks {
            t.abort();
        }
        return rc;
    }

    let mut channel = handle
        .channel_open_session()
        .await
        .context("opening SSH session channel")?;
    if forwards
        .iter()
        .any(|f| matches!(f, ResumeForwardSpec::AgentForward))
    {
        let _ = channel.agent_forward(false).await;
    }

    // Negotiate `meshharbor-pty@v2` first unless target capability probe already
    // selected legacy-compatible transport (`force_legacy_compat`), falling back
    // cleanly to legacy `meshharbor-pty@v1` on older targets BEFORE any mutating
    // `Open` (Board C P1 #22).
    let mut negotiated_session_proto = if params.force_legacy_compat {
        false
    } else {
        match channel.request_subsystem(true, SUBSYSTEM_NAME_V2).await {
            Ok(()) => wait_subsystem_accepted(&mut channel).await,
            Err(_) => false,
        }
    };

    let subsystem_ok = if negotiated_session_proto {
        true
    } else {
        if !params.force_legacy_compat {
            let _ = channel.close().await;
            channel = handle
                .channel_open_session()
                .await
                .context("opening SSH session channel for legacy durable fallback")?;
            if forwards
                .iter()
                .any(|f| matches!(f, ResumeForwardSpec::AgentForward))
            {
                let _ = channel.agent_forward(false).await;
            }
        }
        match channel.request_subsystem(true, SUBSYSTEM_NAME).await {
            Ok(()) => wait_subsystem_accepted(&mut channel).await,
            Err(_) => false,
        }
    };

    if !subsystem_ok {
        if params.detach || params.no_record {
            forward_control.pause().await;
            for t in forward_tasks {
                t.abort();
            }
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            bail!(
                "requested durable session options ({}) require durable PTY support on target `{}` (target only supports classic ephemeral SSH)",
                if params.detach && params.no_record {
                    "--detach, --no-record"
                } else if params.detach {
                    "--detach"
                } else {
                    "--no-record"
                },
                params.device
            );
        }
        // Explicit visible warning banner when target lacks BOTH v2 and v1!
        let zh = prefers_zh();
        let notice = if zh {
            "meshharbor: persistence = ephemeral — 目标设备不支持持久化 SSH 会话，已回退为经典交互会话。\r\n"
        } else {
            "meshharbor: persistence = ephemeral — target does not support durable SSH sessions; falling back to classic interactive shell.\r\n"
        };
        let _ = std::io::stderr().write_all(format!("\x1b[33m{notice}\x1b[0m").as_bytes());
        let rc = run_classic_fallback(
            handle,
            &params.device,
            &term,
            cols,
            rows,
            xpixel,
            ypixel,
            params.command,
            &forwards,
        )
        .await;
        forward_control.pause().await;
        for t in forward_tasks {
            t.abort();
        }
        return rc;
    }

    // Read server `Hello`.
    let mut decoder = FrameDecoder::new();
    let hello =
        match read_wire_from_channel(&mut channel, &mut decoder, Duration::from_secs(10)).await? {
            Some(WireFrame::Hello(h)) => h,
            other => bail!("unexpected initial frame from target: {other:?}"),
        };
    let server_supports_resize_px = hello.caps.iter().any(|c| c == "resize_px");
    if negotiated_session_proto && hello.proto_max < 2 {
        negotiated_session_proto = false;
    }

    // Board C P1 #21: fail closed before mutating `Open` when `--no-record`
    // is requested against a legacy target that cannot honor recording opt-out.
    if params.no_record && !negotiated_session_proto {
        forward_control.pause().await;
        for t in forward_tasks {
            t.abort();
        }
        let _ = channel.close().await;
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        bail!(
            "--no-record requires target support for recording opt-out; refusing to start an unconfigured session on `{}`",
            params.device
        );
    }

    // Send idempotent `Open` (`WIRE_V2_OPEN` on v2, `WireFrame::Open` on v1).
    let open_request_id = SessionId::generate();
    let (
        opened_sid,
        opened_secret,
        opened_persist,
        opened_deadline_ms,
        opened_epoch,
        opened_meta_v2,
        opened_candidate_id,
    ) = if negotiated_session_proto {
        let mut client_nonce = [0u8; 32];
        rand::rng().fill_bytes(&mut client_nonce);
        let open_v2 = OpenRequestV2 {
            session_id: None,
            open_request_id: Some(open_request_id),
            mode: SessionMode::Pty,
            term: term.clone(),
            cols,
            rows,
            xpixel,
            ypixel,
            command: params.command.clone(),
            env: env_vars,
            name: params.name.clone(),
            tags: params.tags.clone(),
            ttl: params.ttl,
            desired_carrier: params.carrier,
            client_nonce,
            record_opt_out: params.no_record,
            notify_enabled: params.notify,
        };
        if let Err(e) = send_raw_json_to_channel(&channel, WIRE_V2_OPEN, &open_v2).await {
            forward_control.pause().await;
            for t in forward_tasks {
                t.abort();
            }
            bail!(
                "failed sending durable SSH open request (open outcome unknown — refusing duplicate classic fallback): {e}"
            );
        }
        match read_raw_from_channel(&mut channel, &mut decoder, Duration::from_secs(35)).await {
            Ok(Some((WIRE_V2_OPENED, body))) => {
                let opened: OpenedV2 =
                    serde_json::from_slice(&body).context("decoding durable SSH open response")?;
                if opened.detached_count_on_host > 0 {
                    let hint = format!(
                        "\x1b[2mStarted {}#{} · {} detached on {} · mh ssh resume --host {}\x1b[0m\r\n",
                        params.device,
                        opened.session_id.short_hex(),
                        opened.detached_count_on_host,
                        params.device,
                        params.device,
                    );
                    let _ = std::io::stderr().write_all(hint.as_bytes());
                }
                if !opened.warnings.is_empty() {
                    let wb = render_warnings_banner(&opened.warnings);
                    let _ = std::io::stderr()
                        .write_all(format!("\x1b[33m{wb}\x1b[0m").as_bytes());
                }
                let dl = opened.meta.expires_at_ms.unwrap_or(u64::MAX);
                (
                    opened.session_id,
                    opened.resume_secret,
                    opened.persist,
                    dl,
                    opened.epoch.max(1),
                    Some(opened.meta),
                    opened.candidate_id,
                )
            }
            Ok(Some((ty, body))) => {
                if let Ok(WireFrame::Refused(reason)) = WireFrame::decode_parts(ty, &body) {
                    let outcome = classify_open_refusal(&reason);
                    if open_outcome_allows_classic_fallback(&outcome) {
                        let zh = prefers_zh();
                        let why = format_refuse(&reason, zh);
                        let msg = if zh {
                            format!(
                                "\x1b[33mmeshharbor: persistence = ephemeral（{why}），已回退为经典交互会话。\x1b[0m\r\n"
                            )
                        } else {
                            format!(
                                "\x1b[33mmeshharbor: persistence = ephemeral ({why}); falling back to classic shell.\x1b[0m\r\n"
                            )
                        };
                        let _ = std::io::stderr().write_all(msg.as_bytes());
                        let _ = channel.close().await;
                        let rc = run_classic_fallback(
                            handle,
                            &params.device,
                            &term,
                            cols,
                            rows,
                            xpixel,
                            ypixel,
                            params.command,
                            &forwards,
                        )
                        .await;
                        forward_control.pause().await;
                        for t in forward_tasks {
                            t.abort();
                        }
                        return rc;
                    }
                    forward_control.pause().await;
                    for t in forward_tasks {
                        t.abort();
                    }
                    bail!(
                        "target refused durable SSH session: {}",
                        format_refuse(&reason, prefers_zh())
                    );
                }
                forward_control.pause().await;
                for t in forward_tasks {
                    t.abort();
                }
                bail!(
                    "unexpected durable SSH open reply frame type 0x{ty:02x}; outcome unknown — refusing duplicate classic fallback"
                );
            }
            Ok(None) => {
                forward_control.pause().await;
                for t in forward_tasks {
                    t.abort();
                }
                bail!(
                    "connection closed after durable SSH open request; outcome unknown — refusing duplicate classic fallback"
                );
            }
            Err(e) => {
                forward_control.pause().await;
                for t in forward_tasks {
                    t.abort();
                }
                bail!(
                    "durable SSH open outcome unknown after transport drop ({e}); refusing duplicate classic fallback"
                );
            }
        }
    } else {
        if let Err(e) = send_wire_to_channel(
            &channel,
            &WireFrame::Open(OpenFrame {
                mode: SessionMode::Pty,
                term: term.clone(),
                cols,
                rows,
                command: params.command.clone(),
                env: env_vars,
                open_request_id: Some(open_request_id),
                xpixel,
                ypixel,
            }),
        )
        .await
        {
            forward_control.pause().await;
            for t in forward_tasks {
                t.abort();
            }
            bail!(
                "failed sending Open request (open outcome unknown — refusing duplicate classic fallback): {e}"
            );
        }

        // Wait for `Opened` (allows up to 35 s if target prompts operator consent).
        let opened = match read_wire_from_channel(&mut channel, &mut decoder, Duration::from_secs(35))
            .await
        {
            Ok(Some(WireFrame::Opened(o))) => o,
            Ok(Some(WireFrame::Refused(reason))) => {
                let outcome = classify_open_refusal(&reason);
                if open_outcome_allows_classic_fallback(&outcome) {
                    let zh = prefers_zh();
                    let why = format_refuse(&reason, zh);
                    let msg = if zh {
                        format!(
                            "\x1b[33mmeshharbor: persistence = ephemeral（{why}），已回退为经典交互会话。\x1b[0m\r\n"
                        )
                    } else {
                        format!(
                            "\x1b[33mmeshharbor: persistence = ephemeral ({why}); falling back to classic shell.\x1b[0m\r\n"
                        )
                    };
                    let _ = std::io::stderr().write_all(msg.as_bytes());
                    let _ = channel.close().await;
                    let rc = run_classic_fallback(
                        handle,
                        &params.device,
                        &term,
                        cols,
                        rows,
                        xpixel,
                        ypixel,
                        params.command,
                        &forwards,
                    )
                    .await;
                    forward_control.pause().await;
                    for t in forward_tasks {
                        t.abort();
                    }
                    return rc;
                }
                forward_control.pause().await;
                for t in forward_tasks {
                    t.abort();
                }
                match outcome {
                    OpenOutcome::OutcomeUnknown(detail) => {
                        bail!(
                            "target returned non-deterministic Open failure ({detail}); refusing classic SSH fallback to prevent duplicate command execution"
                        );
                    }
                    _ => {
                        bail!(
                            "target refused resumable session: {}",
                            format_refuse(&reason, prefers_zh())
                        );
                    }
                }
            }
            Ok(other) => {
                forward_control.pause().await;
                for t in forward_tasks {
                    t.abort();
                }
                bail!(
                    "connection closed or unexpected reply after Open ({other:?}); outcome unknown — refusing classic SSH fallback to prevent duplicate command execution"
                );
            }
            Err(e) => {
                forward_control.pause().await;
                for t in forward_tasks {
                    t.abort();
                }
                bail!(
                    "Open outcome unknown after transport drop ({e}); refusing classic SSH fallback to prevent duplicate command execution"
                );
            }
        };
        (
            opened.session_id,
            opened.resume_secret,
            opened.persist,
            opened.deadline_ms,
            1u64,
            None,
            None,
        )
    };

    if !opened_persist.survives_restart {
        let zh = prefers_zh();
        let why = opened_persist.reason.as_deref().unwrap_or("unknown");
        let msg = if zh {
            format!(
                "\x1b[2mmeshharbor: 当前会话支持断网恢复，但受环境限制({why})无法跨目标服务重启保留。\x1b[0m\r\n"
            )
        } else {
            format!(
                "\x1b[2mmeshharbor: network resume active; target cannot survive daemon restart ({why}).\x1b[0m\r\n"
            )
        };
        let _ = std::io::stderr().write_all(msg.as_bytes());
    }

    let privkey_openssh = params
        .session_key
        .to_openssh(ssh_key::LineEnding::LF)
        .context("encoding session key")?
        .to_string();

    let now_ms = now_unix_ms();
    let stored = StoredSession {
        sid: opened_sid,
        device: params.device.clone(),
        address: params.address,
        port: params.port,
        socks_port: params.socks_port,
        host_pubkey: params.host_pubkey,
        session_privkey_openssh: privkey_openssh,
        resume_secret_hex: hex::encode(opened_secret),
        created_ms: now_ms,
        deadline_ms: opened_deadline_ms,
        last_rx: 0,
        c2s_next: 0,
        tenant_id: tenant_id.clone(),
        user_id: user_id.clone(),
        agent_id: agent_id.clone(),
        requested_user: params.requested_user.clone(),
        name: params.name.clone(),
        tags: params.tags.clone(),
        ttl: params.ttl.or(Some(SessionTtl::default())),
        protocol_v2: negotiated_session_proto,
        attach_epoch: opened_epoch,
    };
    if !params.ephemeral {
        let _ = store::save(&stored);
        let mut catalog_meta = opened_meta_v2.unwrap_or_else(|| SessionMetadataV2 {
            session_id: opened_sid,
            name: params.name.clone(),
            tags: params.tags.clone(),
            host_agent_id: agent_id.clone().unwrap_or_else(|| params.device.clone()),
            host_name: params.device.clone(),
            org_id: tenant_id.clone().unwrap_or_default(),
            principal: user_id.clone().unwrap_or_default(),
            run_as_user: params
                .requested_user
                .clone()
                .unwrap_or_else(|| SSH_USER.to_string()),
            cwd: None,
            fg_process: None,
            fg_cmdline: None,
            shell_or_cmd: params.command.clone(),
            title: None,
            state: SessionStateV2::Active,
            persistence: if opened_persist.survives_restart {
                PersistenceClass::SurvivesDaemonRestart
            } else {
                PersistenceClass::SurvivesNetworkOnly {
                    reason: opened_persist
                        .reason
                        .clone()
                        .unwrap_or_else(|| "host_restart_unsupported".into()),
                }
            },
            carrier: params.carrier,
            created_ms: now_ms,
            last_attached_ms: now_ms,
            last_detached_ms: None,
            last_output_ms: now_ms,
            ttl: params.ttl.unwrap_or_default(),
            expires_at_ms: (opened_deadline_ms != u64::MAX).then_some(opened_deadline_ms),
            attached_clients: 1,
            watcher_clients: 0,
            s2c_head: 0,
            c2s_acked: 0,
            ring_bytes: meshharbor_node_core::pty_resume::DEFAULT_RING_BYTES as u32,
            exit_status: None,
            revision: 1,
            host_key_fp: host_key_fp.clone(),
            open_request_id: Some(open_request_id),
        });
        // Preserve the human-readable host selector Client A dialed (`params.device`).
        if !params.device.is_empty() {
            catalog_meta.host_name = params.device.clone();
        }
        store::upsert_catalog_meta(catalog_meta);
    }

    // Board C P1 #21: honor `--detach` by detaching immediately after the
    // durable remote session is created and saved locally.
    if params.detach {
        let _ = store::save(&stored);
        detach_and_reconcile_catalog(&handle, &mut channel, &stored).await;
        forward_control.pause().await;
        for t in forward_tasks {
            t.abort();
        }
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        println!(
            "Started detached session {}#{} ({})",
            stored.device,
            stored.sid.short_hex(),
            stored.sid
        );
        eprintln!("{}", format_detach_hint(&stored, prefers_zh()));
        return Ok(0);
    }

    let rc = run_interactive_loop(
        stored,
        AttachRole::Controller,
        expected_host_key,
        host_key_fp,
        client_key_fp,
        params.session_key,
        opened_secret,
        params.ephemeral,
        server_supports_resize_px,
        forwards,
        Some(forward_control.clone()),
        opened_candidate_id,
        params.notify.unwrap_or(true),
        params.cjk_width,
        Some((handle, channel, decoder)),
    )
    .await;
    forward_control.pause().await;
    for t in forward_tasks {
        t.abort();
    }
    rc
}

/// Resume a previously detached / crashed-client session from the local store.
pub async fn run_resume(device: &str, prefix: Option<&str>) -> Result<i32> {
    let stored = store::find_by_prefix(device, prefix)?;
    run_resume_session_with_role(stored, AttachRole::Controller).await
}

/// Resume, attach, watch (read-only), or take over a specific `StoredSession`.
pub async fn run_resume_session_with_role(
    stored: StoredSession,
    role: AttachRole,
) -> Result<i32> {
    let expected_host_key = PublicKey::from_openssh(stored.host_pubkey.trim())
        .context("parsing stored host public key")?;
    let session_key = PrivateKey::from_openssh(&stored.session_privkey_openssh)
        .context("parsing stored session private key")?;
    let resume_secret = stored.resume_secret()?;
    let host_key_fp = expected_host_key
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let client_key_fp = session_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();

    if role == AttachRole::Watch {
        let _ = std::io::stderr().write_all(
            format!(
                "\x1b[2m[meshharbor: watching {}#{} (read-only) · ~d to exit watch]\x1b[0m\r\n",
                stored.device,
                stored.sid.short_hex()
            )
            .as_bytes(),
        );
    }

    run_interactive_loop(
        stored,
        role,
        expected_host_key,
        host_key_fp,
        client_key_fp,
        session_key,
        resume_secret,
        false,
        false,
        Vec::new(),
        None,
        None,
        true,
        crate::ui_kit::width::CjkWidthMode::Auto,
        None,
    )
    .await
}

/// Non-attaching SSH v2 management RPC using an existing `StoredSession` resume key.
pub(crate) async fn send_v2_mgmt_on_stored(
    stored: &StoredSession,
    req: &MgmtRequestV2,
) -> Result<MgmtResponseV2> {
    let expected_host_key = PublicKey::from_openssh(stored.host_pubkey.trim())
        .context("parsing stored host public key")?;
    let session_key = PrivateKey::from_openssh(&stored.session_privkey_openssh)
        .context("parsing stored session private key")?;
    let (live_addr, live_socks) =
        resolve_live_dial_endpoint(&stored.device, &stored.address, stored.socks_port).await;
    let handle = connect_and_auth(
        &live_addr,
        stored.port,
        live_socks,
        stored.ssh_username(),
        &expected_host_key,
        &session_key,
        false,
        Arc::new(std::sync::RwLock::new(Vec::new())),
        Duration::from_secs(6),
    )
    .await
    .map_err(ConnectError::into_anyhow)?;
    send_v2_mgmt_on_handle(handle, req).await
}

/// Non-attaching SSH v2 management RPC against `host` using a fresh short SSH grant.
pub(crate) async fn send_v2_mgmt_on_host(
    host: &str,
    req: &MgmtRequestV2,
) -> Result<MgmtResponseV2> {
    let parsed = crate::sshcmd::parse_ssh_target(host)?;
    let target = crate::localclient::ssh_target(parsed.device).await?;
    let key = crate::sshcmd::mint_session_key().context("minting mgmt session key")?;
    let public_openssh = key
        .public_key()
        .to_openssh()
        .context("encoding mgmt public key")?;
    let grant = crate::localclient::ssh_session(&target.node, &public_openssh, 60).await?;
    if let Some(err) = grant.error {
        bail!("{err}");
    }
    let Some(host_pubkey) = grant.host_pubkey else {
        bail!("{} has not published an SSH host key", parsed.device);
    };
    let (address, port) = match (grant.address, grant.port) {
        (Some(a), Some(p)) => (a, p),
        _ => bail!("target `{}` did not supply a dial address", parsed.device),
    };
    let socks_port = target.require_overlay_socks()?;
    let expected_host_key =
        PublicKey::from_openssh(host_pubkey.trim()).context("parsing target host public key")?;
    let handle = connect_and_auth(
        &address,
        port,
        socks_port,
        parsed.requested_user.unwrap_or(SSH_USER),
        &expected_host_key,
        &key,
        false,
        Arc::new(std::sync::RwLock::new(Vec::new())),
        Duration::from_secs(6),
    )
    .await
    .map_err(ConnectError::into_anyhow)?;
    send_v2_mgmt_on_handle(handle, req).await
}

const MGMT_RPC_UNSUPPORTED_MSG: &str =
    "target does not support remote durable SSH session management";

async fn send_v2_mgmt_on_handle_ref(
    handle: &russh::client::Handle<PinnedHostKey>,
    req: &MgmtRequestV2,
) -> Result<MgmtResponseV2> {
    let mut channel = handle
        .channel_open_session()
        .await
        .context("opening SSH channel for durable session management")?;
    channel
        .request_subsystem(true, SUBSYSTEM_NAME_V2)
        .await
        .context("requesting durable SSH session management subsystem")?;
    if !wait_subsystem_accepted(&mut channel).await {
        let _ = channel.close().await;
        bail!("{MGMT_RPC_UNSUPPORTED_MSG}");
    }
    let mut dec = FrameDecoder::new();
    match read_wire_from_channel(&mut channel, &mut dec, Duration::from_secs(5)).await? {
        Some(WireFrame::Hello(_)) => {}
        other => {
            let _ = channel.close().await;
            bail!("expected Hello on durable session management channel, got {other:?}");
        }
    }
    send_raw_json_to_channel(&channel, WIRE_V2_MGMT_REQ, req).await?;
    let resp = match read_raw_from_channel(&mut channel, &mut dec, Duration::from_secs(8)).await? {
        Some((WIRE_V2_MGMT_RESP, body)) => serde_json::from_slice::<MgmtResponseV2>(&body)
            .context("decoding durable session management response")?,
        other => {
            let _ = channel.close().await;
            bail!("unexpected durable session management reply: {other:?}");
        }
    };
    let _ = channel.close().await;
    Ok(resp)
}

async fn send_v2_mgmt_on_handle(
    handle: russh::client::Handle<PinnedHostKey>,
    req: &MgmtRequestV2,
) -> Result<MgmtResponseV2> {
    let res = send_v2_mgmt_on_handle_ref(&handle, req).await;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    res
}

/// Send `WireFrame::Detach` on the active controller stream, wait briefly for
/// the host to complete `mark_detached` and close the channel, then reconcile
/// the host's authoritative `Inspect` metadata monotonically into Client A's
/// local catalog (never speculating client-side state).
async fn detach_and_reconcile_catalog(
    handle: &russh::client::Handle<PinnedHostKey>,
    channel: &mut russh::Channel<russh::client::Msg>,
    stored: &StoredSession,
) {
    if send_wire_to_channel(channel, &WireFrame::Detach).await.is_err() {
        return;
    }
    if !stored.protocol_v2 {
        return;
    }
    let close_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let mut closed = false;
    while tokio::time::Instant::now() < close_deadline {
        let rem = close_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, channel.wait()).await {
            Ok(None) | Ok(Some(russh::ChannelMsg::Close)) => {
                closed = true;
                break;
            }
            Ok(Some(_)) => continue,
            Err(_) => break,
        }
    }
    if !closed {
        return;
    }
    if let Ok(Ok(resp)) = tokio::time::timeout(
        Duration::from_millis(1200),
        send_v2_mgmt_on_handle_ref(
            handle,
            &MgmtRequestV2::Inspect {
                session_id: stored.sid,
            },
        ),
    )
    .await
        && resp.ok
        && let Some(mut meta) = resp.session
    {
        if !stored.device.is_empty() {
            meta.host_name = stored.device.clone();
        }
        store::reconcile_catalog_meta(meta);
    }
}

/// Terminate a stored remote persistent session (`mh ssh <dev> --kill <id>`).
///
/// Uses the non-attaching `meshharbor-pty@v2` management `Kill` RPC first so
/// killing a session NEVER attaches to or steals an active controller, and
/// verifies actual process termination before clearing local credentials.
/// Falls back to legacy v1 `Attach`+`Terminate` ONLY if the target explicitly
/// lacks `meshharbor-pty@v2`.
pub async fn run_kill(device: &str, prefix: &str) -> Result<i32> {
    let stored = store::find_by_prefix(device, Some(prefix))?;

    // 1. Preferred SSH v2 non-attaching Kill RPC with verified reap.
    match send_v2_mgmt_on_stored(
        &stored,
        &MgmtRequestV2::Kill {
            session_id: stored.sid,
            force: true,
        },
    )
    .await
    {
        Ok(resp) if resp.ok && resp.killed_verified == Some(true) => {
            if let Some(updated) = resp.session {
                store::upsert_catalog_meta(updated);
            } else {
                store::mark_catalog_ended(&stored.sid, None);
            }
            store::delete(&stored.sid);
            println!(
                "terminated remote SSH session {} on {} (verified)",
                stored.sid.short_hex(),
                stored.device
            );
            return Ok(0);
        }
        Ok(resp) if !resp.ok => {
            bail!(
                "target {} refused kill for {}: {}",
                stored.device,
                stored.sid.short_hex(),
                resp.error.unwrap_or_else(|| "unknown error".into())
            );
        }
        Ok(_) => {
            bail!(
                "sent Kill to {} ({}), but target could not verify process termination — local record kept",
                stored.device,
                stored.sid.short_hex()
            );
        }
        Err(e) if e.to_string().contains(MGMT_RPC_UNSUPPORTED_MSG) => {
            // Fall through cleanly to legacy durable attach+terminate path below.
        }
        Err(e) => {
            bail!(
                "could not reach {} to terminate session {}: {e}",
                stored.device,
                stored.sid.short_hex()
            );
        }
    }

    // 2. Legacy `meshharbor-pty@v1` fallback (pre-v2 targets only).
    let expected_host_key = PublicKey::from_openssh(stored.host_pubkey.trim())?;
    let session_key = PrivateKey::from_openssh(&stored.session_privkey_openssh)?;
    let resume_secret = stored.resume_secret()?;
    let host_key_fp = expected_host_key
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let client_key_fp = session_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let mut candidate_id = [0u8; 16];
    rand::rng().fill_bytes(&mut candidate_id);

    match dial_and_attach(
        &stored,
        AttachRole::Takeover,
        stored.attach_epoch.saturating_add(1),
        candidate_id,
        &expected_host_key,
        &session_key,
        &resume_secret,
        &host_key_fp,
        &client_key_fp,
        &[],
        80,
        24,
        0,
        0,
        Some(stored.last_rx),
    )
    .await
    {
        Ok(mut ok) => {
            send_wire_to_channel(&ok.channel, &WireFrame::Terminate)
                .await
                .context("sending Terminate to remote session")?;

            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            let mut confirmed = false;
            while tokio::time::Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                match read_wire_from_channel(&mut ok.channel, &mut ok.decoder, rem).await {
                    Ok(Some(WireFrame::Exited(_))) => {
                        confirmed = true;
                        break;
                    }
                    Ok(Some(WireFrame::Refused(r))) if r.is_terminal() => {
                        confirmed = true;
                        break;
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
            let _ = ok
                .handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            if !confirmed {
                bail!(
                    "sent Terminate to {} ({}), but connection closed before exit confirmation — \
                     local record kept so you can retry `mh ssh kill {}`",
                    stored.device,
                    stored.sid.short_hex(),
                    stored.sid.short_hex()
                );
            }
            store::mark_catalog_ended(&stored.sid, None);
            store::delete(&stored.sid);
            println!(
                "terminated remote SSH session {} on {}",
                stored.sid.short_hex(),
                stored.device
            );
            Ok(0)
        }
        Err(AttachError::HostKeyMismatch(e)) => bail!("{e}"),
        Err(AttachError::AuthRejected(e)) => {
            bail!(
                "target {} rejected session key for {}: {e}",
                stored.device,
                stored.sid.short_hex()
            )
        }
        Err(AttachError::TerminalRefused(RefuseReason::Ended { status })) => {
            store::mark_catalog_ended(&stored.sid, Some(status.ssh_exit_code()));
            store::delete(&stored.sid);
            println!(
                "session {} already exited (code {})",
                stored.sid.short_hex(),
                status.ssh_exit_code()
            );
            Ok(0)
        }
        Err(AttachError::Busy(reason)) => {
            bail!(
                "session {} on {} is busy ({}) — local record preserved",
                stored.sid.short_hex(),
                stored.device,
                format_refuse(&reason, prefers_zh())
            )
        }
        Err(AttachError::TerminalRefused(reason)) => {
            if refuse_reason_should_delete_local_record(&reason) {
                store::mark_catalog_ended(&stored.sid, None);
                store::delete(&stored.sid);
            } else {
                store::mark_catalog_unavailable(&stored.sid, &format_refuse(&reason, false));
            }
            println!(
                "session {} unavailable ({}) — local credential preserved",
                stored.sid.short_hex(),
                format_refuse(&reason, prefers_zh())
            );
            Ok(0)
        }
        Err(AttachError::Transient(e)) => {
            bail!(
                "could not reach {} to terminate session {}: {e}",
                stored.device,
                stored.sid.short_hex()
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_and_attach(
    stored: &StoredSession,
    role: AttachRole,
    attach_epoch: u64,
    candidate_id: [u8; 16],
    expected_host_key: &PublicKey,
    session_key: &PrivateKey,
    resume_secret: &[u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
    forwards: &[ResumeForwardSpec],
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    last_rx_override: Option<u64>,
) -> AttachResult {
    match tokio::time::timeout(
        DIAL_ATTACH_TIMEOUT,
        dial_and_attach_inner(
            stored,
            role,
            attach_epoch,
            candidate_id,
            expected_host_key,
            session_key,
            resume_secret,
            host_key_fp,
            client_key_fp,
            forwards,
            cols,
            rows,
            xpixel,
            ypixel,
            last_rx_override,
        ),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => Err(AttachError::Transient("reconnect attach timed out".into())),
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_and_attach_inner(
    stored: &StoredSession,
    role: AttachRole,
    attach_epoch: u64,
    candidate_id: [u8; 16],
    expected_host_key: &PublicKey,
    session_key: &PrivateKey,
    resume_secret: &[u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
    forwards: &[ResumeForwardSpec],
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    last_rx_override: Option<u64>,
) -> AttachResult {
    // Re-resolve BOTH live peer overlay IP and local daemon SOCKS5 port on
    // EVERY reconnect attempt so neither IP changes nor local daemon restarts
    // leave durable sessions stranded on stale addresses!
    let (live_address, live_socks_port) =
        resolve_live_dial_endpoint(&stored.device, &stored.address, stored.socks_port).await;
    let handle = Arc::new(
        connect_and_auth(
            &live_address,
            stored.port,
            live_socks_port,
            stored.ssh_username(),
            expected_host_key,
            session_key,
            false,
            Arc::new(std::sync::RwLock::new(Vec::new())),
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| match e {
            ConnectError::HostKeyMismatch(m) => AttachError::HostKeyMismatch(m),
            ConnectError::AuthRejected(m) => AttachError::AuthRejected(m),
            ConnectError::Transient(m) => AttachError::Transient(m),
        })?,
    );

    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| AttachError::Transient(e.to_string()))?;
    let _ = forwards;

    // Prefer `meshharbor-pty@v2` (make-before-break candidate_id, monotonic
    // epoch, AttachRole, exact absolute replay_base_seq); fall back to legacy
    // `meshharbor-pty@v1` on older targets when `role != Watch`.
    let try_v2 = stored.protocol_v2 || role != AttachRole::Controller;
    let mut use_v2 = if try_v2 {
        match channel.request_subsystem(true, SUBSYSTEM_NAME_V2).await {
            Ok(()) => wait_subsystem_accepted(&mut channel).await,
            Err(_) => false,
        }
    } else {
        false
    };

    if !use_v2 {
        if role == AttachRole::Watch {
            return Err(AttachError::TerminalRefused(RefuseReason::Policy {
                detail: "target does not support read-only `--watch` for durable SSH sessions".into(),
            }));
        }
        if try_v2 {
            let _ = channel.close().await;
            channel = handle
                .channel_open_session()
                .await
                .map_err(|e| AttachError::Transient(e.to_string()))?;
        }
        channel
            .request_subsystem(true, SUBSYSTEM_NAME)
            .await
            .map_err(|e| AttachError::Transient(e.to_string()))?;
        if !wait_subsystem_accepted(&mut channel).await {
            return Err(AttachError::Transient(
                "durable SSH subsystem refused during reconnect".into(),
            ));
        }
    }

    let mut decoder = FrameDecoder::new();
    let hello = match read_wire_from_channel(&mut channel, &mut decoder, Duration::from_secs(5))
        .await
        .map_err(|e| AttachError::Transient(e.to_string()))?
    {
        Some(WireFrame::Hello(h)) => h,
        other => {
            return Err(AttachError::Transient(format!(
                "expected Hello on reconnect, got {other:?}"
            )));
        }
    };
    let supports_resize_px = hello.caps.iter().any(|c| c == "resize_px");
    if use_v2 && hello.proto_max < 2 {
        use_v2 = false;
    }

    let mut client_nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut client_nonce);
    let proof = compute_client_proof(
        resume_secret,
        &stored.sid,
        &hello.server_nonce,
        &client_nonce,
        host_key_fp,
        client_key_fp,
    );
    let req_last_rx = last_rx_override.unwrap_or(stored.last_rx);

    if use_v2 {
        let req_v2 = AttachRequestV2 {
            session_id: stored.sid,
            client_nonce,
            proof,
            role,
            epoch: attach_epoch,
            candidate_id,
            last_rx: req_last_rx,
            last_rx_stderr: 0,
            c2s_next: stored.c2s_next,
            cols,
            rows,
            xpixel,
            ypixel,
        };
        send_raw_json_to_channel(&channel, WIRE_V2_ATTACH, &req_v2)
            .await
            .map_err(|e| AttachError::Transient(e.to_string()))?;

        match read_raw_from_channel(&mut channel, &mut decoder, Duration::from_secs(5))
            .await
            .map_err(|e| AttachError::Transient(e.to_string()))?
        {
            Some((WIRE_V2_ATTACHED, body)) => {
                let a2: AttachedV2 = serde_json::from_slice(&body)
                    .map_err(|e| AttachError::Transient(format!("bad durable attach reply: {e}")))?;
                if !verify_server_proof(
                    resume_secret,
                    &stored.sid,
                    &client_nonce,
                    &hello.server_nonce,
                    &a2.server_proof,
                ) {
                    return Err(AttachError::Transient(
                        "target failed mutual resume proof verification".into(),
                    ));
                }
                let attached = AttachedFrame {
                    server_proof: a2.server_proof,
                    replay: a2.replay,
                    gap_bytes: a2.gap_bytes,
                    c2s_acked: a2.c2s_acked,
                };
                Ok(AttachSuccess {
                    handle,
                    channel,
                    decoder,
                    attached,
                    replay_base_seq_v2: Some(a2.replay_base_seq),
                    epoch_v2: Some(a2.epoch),
                    meta_v2: Some(a2.meta),
                    protocol_v2: true,
                    supports_resize_px,
                    resolved_address: live_address,
                    resolved_socks_port: live_socks_port,
                })
            }
            Some((ty, body)) => {
                if let Ok(WireFrame::Refused(reason)) = WireFrame::decode_parts(ty, &body) {
                    if matches!(reason, RefuseReason::Busy { .. }) {
                        return Err(AttachError::Busy(reason));
                    }
                    if reason.is_terminal() {
                        return Err(AttachError::TerminalRefused(reason));
                    }
                    return Err(AttachError::Transient(format!("{reason:?}")));
                }
                Err(AttachError::Transient(format!(
                    "unexpected durable attach reply tag 0x{ty:02x}"
                )))
            }
            None => Err(AttachError::Transient(
                "EOF waiting for durable attach reply".into(),
            )),
        }
    } else {
        send_wire_to_channel(
            &channel,
            &WireFrame::Attach(AttachFrame {
                session_id: stored.sid,
                client_nonce,
                proof,
                last_rx: req_last_rx,
                last_rx_stderr: 0,
                c2s_next: stored.c2s_next,
                cols,
                rows,
                xpixel,
                ypixel,
            }),
        )
        .await
        .map_err(|e| AttachError::Transient(e.to_string()))?;

        match read_wire_from_channel(&mut channel, &mut decoder, Duration::from_secs(5))
            .await
            .map_err(|e| AttachError::Transient(e.to_string()))?
        {
            Some(WireFrame::Attached(a)) => {
                if !verify_server_proof(
                    resume_secret,
                    &stored.sid,
                    &client_nonce,
                    &hello.server_nonce,
                    &a.server_proof,
                ) {
                    return Err(AttachError::Transient(
                        "target failed mutual resume proof verification".into(),
                    ));
                }
                Ok(AttachSuccess {
                    handle,
                    channel,
                    decoder,
                    attached: a,
                    replay_base_seq_v2: None,
                    epoch_v2: None,
                    meta_v2: None,
                    protocol_v2: false,
                    supports_resize_px,
                    resolved_address: live_address,
                    resolved_socks_port: live_socks_port,
                })
            }
            Some(WireFrame::Refused(reason)) if matches!(reason, RefuseReason::Busy { .. }) => {
                Err(AttachError::Busy(reason))
            }
            Some(WireFrame::Refused(reason)) if reason.is_terminal() => {
                Err(AttachError::TerminalRefused(reason))
            }
            Some(WireFrame::Refused(reason)) => Err(AttachError::Transient(format!("{reason:?}"))),
            other => Err(AttachError::Transient(format!(
                "unexpected attach reply: {other:?}"
            ))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_dial_task(
    stored: &StoredSession,
    role: AttachRole,
    attach_epoch: u64,
    candidate_id: [u8; 16],
    expected_host_key: &PublicKey,
    session_key: &PrivateKey,
    resume_secret: [u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
    forwards: &[ResumeForwardSpec],
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    last_rx_override: Option<u64>,
) -> JoinHandle<AttachResult> {
    let stored = stored.clone();
    let expected_host_key = expected_host_key.clone();
    let session_key = session_key.clone();
    let host_key_fp = host_key_fp.to_string();
    let client_key_fp = client_key_fp.to_string();
    let forwards = forwards.to_vec();
    tokio::spawn(async move {
        dial_and_attach(
            &stored,
            role,
            attach_epoch,
            candidate_id,
            &expected_host_key,
            &session_key,
            &resume_secret,
            &host_key_fp,
            &client_key_fp,
            &forwards,
            cols,
            rows,
            xpixel,
            ypixel,
            last_rx_override,
        )
        .await
    })
}

async fn poll_opt_join(opt: &mut Option<JoinHandle<AttachResult>>) -> AttachResult {
    match opt {
        Some(jh) => {
            let res = jh.await;
            *opt = None;
            match res {
                Ok(r) => r,
                Err(e) => Err(AttachError::Transient(format!("dial task failed: {e}"))),
            }
        }
        None => std::future::pending().await,
    }
}

enum ConnState {
    Attached {
        handle: Arc<russh::client::Handle<PinnedHostKey>>,
        channel: russh::Channel<russh::client::Msg>,
        decoder: FrameDecoder,
        last_rx_at: Instant,
        last_ping_at: Instant,
        suspect_dial: Option<JoinHandle<AttachResult>>,
        suspect_busy_until: Option<Instant>,
    },
    Reconnecting {
        reason: OverlayReason,
        disconnected_at: Instant,
        attempt: usize,
        next_try_at: Instant,
        fast_cadence: bool,
        in_flight: Option<JoinHandle<AttachResult>>,
    },
}

fn clear_overlay_if_visible(
    overlay_visible: &mut bool,
    shadow_vt: &mut VtScreenTracker,
    tracked_title: &Arc<std::sync::Mutex<Option<String>>>,
    title_pushed: &Arc<AtomicBool>,
) -> Result<()> {
    if *overlay_visible {
        if let Some(restore) = shadow_vt.render_top_row_restore() {
            write_stdout_all(&restore)?;
        }
        let tracked = tracked_title.lock().ok().and_then(|g| g.clone());
        let pushed = title_pushed.swap(false, Ordering::SeqCst);
        let title_seq = restore_title_ansi_preserving(tracked.as_deref(), pushed);
        if !title_seq.is_empty() {
            write_stdout_all(&title_seq)?;
        }
        *overlay_visible = false;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn show_overlay_banner(
    overlay_visible: &mut bool,
    shadow_vt: &VtScreenTracker,
    title_pushed: &Arc<AtomicBool>,
    device: &str,
    reason: &OverlayReason,
    disconnected_secs: u64,
    queued_bytes: usize,
    ctrl_c_armed: bool,
    input_full: bool,
    cols: u16,
    zh: bool,
) -> Result<()> {
    let allow_osc_title = std::env::var("MESHHARBOR_SSH_TITLE_STATUS")
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"));
    let push_first = allow_osc_title && !title_pushed.swap(true, Ordering::SeqCst);
    let cursor_restore = shadow_vt.cursor_restore_seq();
    let bar = render_banner_ansi_with_policy(
        device,
        reason,
        disconnected_secs,
        queued_bytes,
        ctrl_c_armed,
        input_full,
        cols,
        zh,
        cursor_restore.as_deref(),
        push_first,
        allow_osc_title,
    );
    write_stdout_all(&bar)?;
    *overlay_visible = true;
    Ok(())
}

/// Legacy test wrapper delegating to [`reconcile_attached_offsets_v2`].
#[cfg(test)]
fn reconcile_attached_offsets(
    stored: &mut StoredSession,
    c2s_queue: &mut C2sClientQueue,
    cold_resume: &mut bool,
    last_acked_rx: &mut u64,
    attached_info: &AttachedFrame,
    zh: bool,
) -> Option<String> {
    reconcile_attached_offsets_v2(
        stored,
        c2s_queue,
        cold_resume,
        last_acked_rx,
        attached_info,
        None,
        zh,
    )
}

fn reconcile_attached_offsets_v2(
    stored: &mut StoredSession,
    c2s_queue: &mut C2sClientQueue,
    cold_resume: &mut bool,
    last_acked_rx: &mut u64,
    attached_info: &AttachedFrame,
    replay_base_seq_v2: Option<u64>,
    zh: bool,
) -> Option<String> {
    let mut wrap_notice = None;
    if *cold_resume {
        *cold_resume = false;
        stored.last_rx = if let Some(abs_seq) = replay_base_seq_v2 {
            abs_seq
        } else if attached_info.replay == ReplayKind::Bytes {
            attached_info.gap_bytes
        } else {
            0
        };
        *last_acked_rx = stored.last_rx;
        c2s_queue.rebase(attached_info.c2s_acked);
    } else {
        c2s_queue.ack(attached_info.c2s_acked);
        if let Some(abs_seq) = replay_base_seq_v2 {
            let skipped = abs_seq.saturating_sub(stored.last_rx);
            stored.last_rx = abs_seq;
            *last_acked_rx = abs_seq;
            if attached_info.replay == ReplayKind::Bytes && skipped > 0 {
                wrap_notice = Some(if zh {
                    format!(
                        "\r\n\x1b[2m[meshharbor: 断线期间输出缓冲已回绕，跳过 {skipped} 字节历史输出]\x1b[0m\r\n"
                    )
                } else {
                    format!(
                        "\r\n\x1b[2m[meshharbor: output ring wrapped while offline, skipped {skipped} bytes]\x1b[0m\r\n"
                    )
                });
            }
        } else if attached_info.replay == ReplayKind::Bytes && attached_info.gap_bytes > 0 {
            stored.last_rx = stored.last_rx.saturating_add(attached_info.gap_bytes);
            *last_acked_rx = stored.last_rx;
            wrap_notice = Some(if zh {
                format!(
                    "\r\n\x1b[2m[meshharbor: 断线期间输出缓冲已回绕，跳过 {} 字节历史输出]\x1b[0m\r\n",
                    attached_info.gap_bytes
                )
            } else {
                format!(
                    "\r\n\x1b[2m[meshharbor: output ring wrapped while offline, skipped {} bytes]\x1b[0m\r\n",
                    attached_info.gap_bytes
                )
            });
        }
    }
    stored.c2s_next = c2s_queue.next_seq();
    wrap_notice
}

async fn flush_pending_tail_to_queue(
    pending_stdin_tail: &mut Vec<u8>,
    c2s_queue: &mut C2sClientQueue,
    stored: &mut StoredSession,
    channel: Option<&russh::Channel<russh::client::Msg>>,
) {
    while !pending_stdin_tail.is_empty() && !c2s_queue.is_full() {
        let (chunk_opt, tail) = c2s_queue.push_preserving_tail(pending_stdin_tail);
        let consumed = pending_stdin_tail.len().saturating_sub(tail.len());
        if consumed == 0 {
            break;
        }
        pending_stdin_tail.drain(..consumed);
        stored.c2s_next = c2s_queue.next_seq();
        if let (Some((seq, chunk)), Some(ch)) = (chunk_opt, channel) {
            let _ = send_wire_to_channel(
                ch,
                &WireFrame::Data {
                    stream: STREAM_STDIN,
                    seq,
                    bytes: chunk,
                },
            )
            .await;
        }
    }
}

async fn send_resize_wire(
    channel: &russh::Channel<russh::client::Msg>,
    supports_resize_px: bool,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
) {
    let frame = if supports_resize_px && (xpixel > 0 || ypixel > 0) {
        WireFrame::ResizePx {
            cols,
            rows,
            xpixel,
            ypixel,
        }
    } else {
        WireFrame::Resize { cols, rows }
    };
    let _ = send_wire_to_channel(channel, &frame).await;
}

fn forwarding_paused_notice(zh: bool) -> &'static str {
    if zh {
        "meshharbor: 恢复连接处于仅恢复模式，端口转发已暂停（forwarding paused/unavailable on resume-only reconnect）；请重新打开会话以恢复 -L/-R/-D。"
    } else {
        "meshharbor: forwarding paused/unavailable on resume-only reconnect; re-open session for -L/-R/-D."
    }
}

fn show_forwarding_paused_banner(
    overlay_visible: &mut bool,
    shadow_vt: &VtScreenTracker,
    title_pushed: &Arc<AtomicBool>,
    device: &str,
    cols: u16,
    zh: bool,
) -> Result<()> {
    let text = if zh {
        format!(
            " ! MeshHarbor SSH ({device}): 恢复连接已暂停端口转发 (-L/-R/-D)，请重开会话以恢复转发"
        )
    } else {
        format!(
            " ! MeshHarbor SSH ({device}): forwarding paused/unavailable on resume-only reconnect — re-open session for -L/-R/-D"
        )
    };
    let max_cols = usize::from(cols.max(20));
    let mut fitted = String::with_capacity(text.len());
    let mut width = 0usize;
    for ch in text.chars() {
        let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if width + w > max_cols {
            break;
        }
        fitted.push(ch);
        width += w;
    }
    while width < max_cols {
        fitted.push(' ');
        width += 1;
    }
    let push_first = !title_pushed.swap(true, Ordering::SeqCst);
    let cursor_restore = shadow_vt.cursor_restore_seq();
    let mut out = Vec::with_capacity(fitted.len() + 64);
    if push_first {
        out.extend_from_slice(b"\x1b[22;2t");
    }
    out.extend_from_slice(b"\x1b[?25l\x1b[1;1H\x1b[0;1;30;43m");
    out.extend_from_slice(fitted.as_bytes());
    out.extend_from_slice(b"\x1b[0m");
    if let Some(restore) = cursor_restore.as_deref() {
        out.extend_from_slice(restore);
    }
    write_stdout_all(&out)?;
    *overlay_visible = true;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn pause_forwards_on_resume_only(
    ctrl: &ActiveForwardControl,
    device: &str,
    forwarding_paused_until: &mut Option<Instant>,
    overlay_visible: &mut bool,
    shadow_vt: &VtScreenTracker,
    title_pushed: &Arc<AtomicBool>,
    cols: u16,
    zh: bool,
) -> Option<&'static str> {
    ctrl.pause().await;
    if !ctrl.paused_notified.swap(true, Ordering::SeqCst) {
        let notice = forwarding_paused_notice(zh);
        tracing::warn!(%device, "{notice}");
        let _ = std::io::stderr()
            .write_all(format!("\r\n\x1b[33m{notice}\x1b[0m\r\n").as_bytes());
        let _ = std::io::stderr().flush();
        *forwarding_paused_until = Some(Instant::now() + Duration::from_secs(6));
        let _ = show_forwarding_paused_banner(
            overlay_visible,
            shadow_vt,
            title_pushed,
            device,
            cols,
            zh,
        );
        return Some(notice);
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn apply_attached(
    attach_ok: AttachSuccess,
    role: AttachRole,
    old_handle_to_disconnect: Option<Arc<russh::client::Handle<PinnedHostKey>>>,
    stored: &mut StoredSession,
    c2s_queue: &mut C2sClientQueue,
    pending_stdin_tail: &mut Vec<u8>,
    cold_resume: &mut bool,
    last_acked_rx: &mut u64,
    last_stdout_ack_at: &mut Instant,
    server_supports_resize_px: &mut bool,
    input_full_banner_shown: &mut bool,
    forwarding_paused_until: &mut Option<Instant>,
    filter: &mut InputFilter,
    overlay_visible: &mut bool,
    shadow_vt: &mut VtScreenTracker,
    tracked_title: &Arc<std::sync::Mutex<Option<String>>>,
    title_pushed: &Arc<AtomicBool>,
    forwards: &[ResumeForwardSpec],
    forward_control: Option<&Arc<ActiveForwardControl>>,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    zh: bool,
) -> Result<ConnState> {
    let AttachSuccess {
        handle: new_h,
        channel: new_ch,
        decoder: new_dec,
        attached: attached_info,
        replay_base_seq_v2,
        epoch_v2,
        meta_v2,
        protocol_v2,
        supports_resize_px,
        resolved_address,
        resolved_socks_port,
    } = attach_ok;

    *server_supports_resize_px = supports_resize_px;
    stored.address = resolved_address;
    stored.socks_port = resolved_socks_port;
    stored.protocol_v2 = stored.protocol_v2 || protocol_v2;
    if let Some(ep) = epoch_v2 {
        stored.attach_epoch = stored.attach_epoch.max(ep);
    }
    if let Some(mut m) = meta_v2 {
        if !stored.device.is_empty() {
            m.host_name = stored.device.clone();
        }
        store::upsert_catalog_meta(m);
    }
    filter.clear_ctrl_c_arm();

    if let Some(notice) = reconcile_attached_offsets_v2(
        stored,
        c2s_queue,
        cold_resume,
        last_acked_rx,
        &attached_info,
        replay_base_seq_v2,
        zh,
    ) {
        write_stdout_all(notice.as_bytes())?;
    }

    if role != AttachRole::Watch {
        flush_pending_tail_to_queue(pending_stdin_tail, c2s_queue, stored, None).await;
        for (seq, chunk) in c2s_queue.unacked_chunks(MAX_DATA_CHUNK) {
            let _ = send_wire_to_channel(
                &new_ch,
                &WireFrame::Data {
                    stream: STREAM_STDIN,
                    seq,
                    bytes: chunk,
                },
            )
            .await;
        }
        send_resize_wire(&new_ch, *server_supports_resize_px, cols, rows, xpixel, ypixel).await;
    }

    clear_overlay_if_visible(overlay_visible, shadow_vt, tracked_title, title_pushed)?;
    *input_full_banner_shown = false;
    *last_stdout_ack_at = Instant::now();

    if !forwards.is_empty()
        && let Some(ctrl) = forward_control
    {
        pause_forwards_on_resume_only(
            ctrl,
            &stored.device,
            forwarding_paused_until,
            overlay_visible,
            shadow_vt,
            title_pushed,
            cols,
            zh,
        )
        .await;
    }

    if let Some(old_h) = old_handle_to_disconnect {
        let _ = old_h
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
    }

    let now = Instant::now();
    Ok(ConnState::Attached {
        handle: new_h,
        channel: new_ch,
        decoder: new_dec,
        last_rx_at: now,
        last_ping_at: now,
        suspect_dial: None,
        suspect_busy_until: None,
    })
}

/// Decode a single key byte pressed while the user-invoked `~?` command palette is open.
pub(crate) fn decode_palette_key(bytes: &[u8]) -> crate::ssh_session::palette::PaletteChoice {
    use crate::ssh_session::palette::PaletteChoice;
    match bytes.first().copied() {
        Some(b'd' | b'D') => PaletteChoice::Detach,
        Some(b'n' | b'N') => PaletteChoice::ToggleNotify,
        Some(b'i' | b'I') => PaletteChoice::Inspect,
        Some(b'.') => PaletteChoice::Terminate,
        _ => PaletteChoice::Dismiss,
    }
}

/// Temporarily present the user-invoked `~?` command palette on the alternate
/// screen, read one user choice, and deterministically restore the terminal from
/// `SnapshotFrame` via [`crate::ssh_session::palette::build_palette_restore_plan`].
#[allow(clippy::too_many_arguments)]
async fn present_interactive_palette(
    stored: &StoredSession,
    role: AttachRole,
    notify_enabled: bool,
    srtt_ms: Option<f64>,
    cols: u16,
    cjk_width: crate::ui_kit::width::CjkWidthMode,
    profile_engine: &meshharbor_node_core::session::TerminalProfileEngine,
    stdin_rx: &mut mpsc::Receiver<Vec<u8>>,
) -> (
    crate::ssh_session::palette::PaletteChoice,
    crate::ssh_session::palette::PaletteRestorePlan,
) {
    use crate::ssh_session::palette::{
        PaletteChoice, build_palette_restore_plan, render_palette_frame,
    };

    let theme = crate::ui_kit::theme::Theme::detect_fast();
    let label = stored.sid.short_hex();
    let frame = render_palette_frame(&label, &stored.device, notify_enabled, cols, &theme, cjk_width);

    let mut enter = Vec::with_capacity(frame.len() + 64);
    enter.extend_from_slice(b"\x1b[?1049h\x1b[H\x1b[2J\x1b[?25l");
    for line in frame.lines() {
        enter.extend_from_slice(line.as_bytes());
        enter.extend_from_slice(b"\r\n");
    }
    let _ = write_stdout_all(&enter);

    let choice = match tokio::time::timeout(Duration::from_secs(60), stdin_rx.recv()).await {
        Ok(Some(raw)) => decode_palette_key(&raw),
        _ => PaletteChoice::Dismiss,
    };

    if choice == PaletteChoice::Inspect {
        let rtt_str = srtt_ms
            .map(|ms| format!("{:.0} ms", ms))
            .unwrap_or_else(|| "measuring".to_string());
        let info = format!(
            "\r\nSession {} · Host {} · Role {:?} · SRTT {} · Alerts {}\r\nPress any key to return...",
            stored.sid,
            stored.device,
            role,
            rtt_str,
            if notify_enabled { "on" } else { "off" }
        );
        let _ = write_stdout_all(info.as_bytes());
        let _ = tokio::time::timeout(Duration::from_secs(15), stdin_rx.recv()).await;
    }

    let snapshot = profile_engine.capture_snapshot();
    let plan = build_palette_restore_plan(&snapshot);
    let mut leave = Vec::with_capacity(plan.restore_bytes.len() + 32);
    leave.extend_from_slice(b"\x1b[?1049l\x1b[?25h");
    leave.extend_from_slice(&plan.restore_bytes);
    let _ = write_stdout_all(&leave);

    (choice, plan)
}

/// Authoritatively persist a notification-policy toggle (`~n` / palette) via
/// `POST /api/tenant/{tid}/ssh-directory/sessions/{sid}/control` (`action: "notify_policy"`).
///
/// Returns `Ok(target_enabled)` ONLY after the host confirms persistence (`ok == true`);
/// caller MUST keep local `notify_enabled` unchanged on any error (Board C P2 #4).
async fn persist_notify_policy_toggle(
    cp: &crate::ssh_session::api::ControlPlaneClient,
    session_uuid: uuid::Uuid,
    current_enabled: bool,
) -> Result<bool> {
    let target_enabled = !current_enabled;
    let path = cp.tenant_path(&format!("ssh-directory/sessions/{session_uuid}/control"));
    let body = serde_json::json!({
        "action": "notify_policy",
        "notify_disabled": !target_enabled,
        "notify_min_secs": 60u32,
        "notify_on_nonzero": target_enabled,
        "device_label": "mh-cli",
    });
    let resp: serde_json::Value = cp.post_json(&path, &body).await?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let detail = resp
            .get("message")
            .or_else(|| resp.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("host rejected notify_policy update");
        bail!("{detail}");
    }
    Ok(target_enabled)
}

async fn apply_authoritative_notify_toggle(
    stored: &StoredSession,
    notify_enabled: &mut bool,
    zh: bool,
) {
    let session_uuid = uuid::Uuid::from_bytes(stored.sid.0);
    let persisted = match crate::ssh_session::api::ControlPlaneClient::discover().await {
        Ok(cp) => persist_notify_policy_toggle(&cp, session_uuid, *notify_enabled).await,
        Err(err) => Err(err),
    };
    match persisted {
        Ok(next_enabled) => {
            *notify_enabled = next_enabled;
            let notice = if zh {
                format!(
                    "\r\n\x1b[2m[meshharbor: 命令完成提醒已{}]\x1b[0m\r\n",
                    if *notify_enabled { "开启" } else { "关闭" }
                )
            } else {
                format!(
                    "\r\n\x1b[2m[meshharbor: completion alerts {}]\x1b[0m\r\n",
                    if *notify_enabled { "enabled" } else { "disabled" }
                )
            };
            let _ = std::io::stderr().write_all(notice.as_bytes());
        }
        Err(err) => {
            let notice = if zh {
                format!(
                    "\r\n\x1b[2m[meshharbor: 命令完成提醒策略同步失败（{err}）；保持为{}]\x1b[0m\r\n",
                    if *notify_enabled { "开启" } else { "关闭" }
                )
            } else {
                format!(
                    "\r\n\x1b[2m[meshharbor: failed to persist completion alert policy ({err}); remains {}]\x1b[0m\r\n",
                    if *notify_enabled { "enabled" } else { "disabled" }
                )
            };
            let _ = std::io::stderr().write_all(notice.as_bytes());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_interactive_loop(
    mut stored: StoredSession,
    role: AttachRole,
    expected_host_key: PublicKey,
    host_key_fp: String,
    client_key_fp: String,
    session_key: PrivateKey,
    resume_secret: [u8; 32],
    ephemeral: bool,
    initial_supports_resize_px: bool,
    forwards: Vec<ResumeForwardSpec>,
    forward_control: Option<Arc<ActiveForwardControl>>,
    initial_candidate_id: Option<[u8; 16]>,
    initial_notify_enabled: bool,
    cjk_width: crate::ui_kit::width::CjkWidthMode,
    initial: Option<(
        Arc<russh::client::Handle<PinnedHostKey>>,
        russh::Channel<russh::client::Msg>,
        FrameDecoder,
    )>,
) -> Result<i32> {
    let zh = prefers_zh();
    let is_watch = role == AttachRole::Watch;
    let mut notify_enabled = initial_notify_enabled;
    let (mut cols, mut rows, mut xpixel, mut ypixel) = current_tty_size_with_pixels();
    let mut shadow_vt = VtScreenTracker::new(cols, rows, 0);
    let mut profile_engine = meshharbor_node_core::session::TerminalProfileEngine::new(cols, rows);
    let mut profile_resize_seq: u64 = 0;
    let mut title_tracker = OscTitleTracker::new();
    let tracked_title: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));
    let title_pushed = Arc::new(AtomicBool::new(false));
    let mut c2s_queue = C2sClientQueue::new(MAX_C2S_QUEUE_BYTES);
    let mut pending_stdin_tail: Vec<u8> = Vec::new();
    let mut filter = InputFilter::new();
    let mut raw_guard = RawModeGuard::enter(tracked_title.clone(), title_pushed.clone());

    // Stable per-process make-before-break candidate ID + monotonic attach epoch.
    let candidate_id = resolve_initial_candidate_id(initial_candidate_id);
    let mut attach_epoch: u64 = stored.attach_epoch.max(1);
    let mut srtt_keepalive = SrttKeepaliveState::new();

    // Cold `--resume` starts in a fresh CLI process whose terminal screen is
    // blank and whose local `c2s_queue` starts at seq 0: on the very first
    // attach we request `last_rx = 0` (full screen replay/snapshot) and rebase
    // `c2s_queue` to the host's reported `c2s_acked` so zero keystrokes are
    // ever dropped by host deduplication!
    let mut cold_resume = initial.is_none();
    let mut server_supports_resize_px = initial_supports_resize_px;

    // Bounded channel size 4 ensures pausing `stdin_rx.recv()` quickly triggers
    // real OS pipe backpressure when the 64 KiB c2s queue fills.
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(4);
    spawn_stdin_reader(stdin_tx);

    // Resize watcher (SIGWINCH on Unix; 250 ms console-size poll on Windows).
    let (resize_tx, mut resize_rx) = mpsc::channel::<(u16, u16, u16, u16)>(16);
    spawn_resize_watcher(resize_tx, cols, rows, xpixel, ypixel);

    let now = Instant::now();
    let mut last_acked_rx = stored.last_rx;
    let mut last_stdout_ack_at = now;
    let mut input_full_banner_shown = false;
    let mut deadline_soon_until: Option<(Instant, u64)> = None;
    let mut forwarding_paused_until: Option<Instant> = None;

    let mut state = match initial {
        Some((handle, channel, decoder)) => ConnState::Attached {
            handle,
            channel,
            decoder,
            last_rx_at: now,
            last_ping_at: now,
            suspect_dial: None,
            suspect_busy_until: None,
        },
        None => ConnState::Reconnecting {
            reason: OverlayReason::NetworkReconnecting,
            disconnected_at: now,
            attempt: 0,
            next_try_at: now,
            fast_cadence: false,
            in_flight: None,
        },
    };

    let mut overlay_visible = false;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut exit_code: i32 = 0;
    let mut post_exit_msg: Option<String> = None;

    loop {
        match &mut state {
            ConnState::Attached {
                handle,
                channel,
                decoder,
                last_rx_at,
                last_ping_at,
                suspect_dial,
                suspect_busy_until,
            } => {
                // Drain any already-buffered frames in `decoder` first.
                let mut drop_to_reconnect: Option<OverlayReason> = None;
                let mut exit_now: Option<i32> = None;
                let mut stdout_io_err: Option<anyhow::Error> = None;

                while let Ok(Some((ty, body))) = decoder.next_raw() {
                    *last_rx_at = Instant::now();
                    if ty == WIRE_V2_META_UPDATE {
                        if let Ok(mut meta) = serde_json::from_slice::<SessionMetadataV2>(&body) {
                            if !stored.device.is_empty() {
                                meta.host_name = stored.device.clone();
                            }
                            store::upsert_catalog_meta(meta);
                        }
                        continue;
                    }
                    let Ok(frame) = WireFrame::decode_parts(ty, &body) else {
                        continue;
                    };
                    match frame {
                        WireFrame::Data { stream, seq, bytes } if stream == STREAM_STDOUT => {
                            if seq > stored.last_rx {
                                // Never skip a stdout sequence gap — trigger
                                // clean lossless replay from `stored.last_rx`!
                                drop_to_reconnect = Some(OverlayReason::NetworkReconnecting);
                                break;
                            }
                            if seq.saturating_add(bytes.len() as u64) > stored.last_rx {
                                let skip = stored.last_rx.saturating_sub(seq) as usize;
                                if skip < bytes.len() {
                                    if let Err(e) = clear_overlay_if_visible(
                                        &mut overlay_visible,
                                        &mut shadow_vt,
                                        &tracked_title,
                                        &title_pushed,
                                    ) {
                                        stdout_io_err = Some(e);
                                        break;
                                    }
                                    deadline_soon_until = None;
                                    forwarding_paused_until = None;
                                    let fresh = &bytes[skip..];
                                    shadow_vt.process(fresh);
                                    profile_engine.process(fresh);
                                    title_tracker.process(fresh);
                                    if let Some(t) = title_tracker.latest_title()
                                        && let Ok(mut g) = tracked_title.lock()
                                    {
                                        *g = Some(t.to_string());
                                    }
                                    if let Err(e) = write_stdout_all(fresh) {
                                        stdout_io_err = Some(e);
                                        break;
                                    }
                                    stored.last_rx = seq.saturating_add(bytes.len() as u64);
                                    if stored.last_rx.saturating_sub(last_acked_rx)
                                        >= STDOUT_ACK_BATCH_BYTES
                                        || last_stdout_ack_at.elapsed() >= STDOUT_ACK_BATCH_INTERVAL
                                    {
                                        last_acked_rx = stored.last_rx;
                                        last_stdout_ack_at = Instant::now();
                                        let _ = send_wire_to_channel(
                                            channel,
                                            &WireFrame::Ack {
                                                stream: STREAM_STDOUT,
                                                upto: stored.last_rx,
                                            },
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                        WireFrame::Snapshot { at_seq, bytes, .. } => {
                            if let Err(e) = clear_overlay_if_visible(
                                &mut overlay_visible,
                                &mut shadow_vt,
                                &tracked_title,
                                &title_pushed,
                            ) {
                                stdout_io_err = Some(e);
                                break;
                            }
                            // Strip OSC 52 clipboard writes from replay snapshots so
                            // reconnecting never clobbers the user's local clipboard.
                            let safe_bytes = suppress_osc52_in_replay(&bytes);
                            shadow_vt.process(&safe_bytes);
                            profile_engine.process(&safe_bytes);
                            title_tracker.process(&safe_bytes);
                            if let Some(t) = title_tracker.latest_title()
                                && let Ok(mut g) = tracked_title.lock()
                            {
                                *g = Some(t.to_string());
                            }
                            if let Err(e) = write_stdout_all(&safe_bytes) {
                                stdout_io_err = Some(e);
                                break;
                            }
                            stored.last_rx = at_seq;
                            last_acked_rx = at_seq;
                            last_stdout_ack_at = Instant::now();
                            let _ = send_wire_to_channel(
                                channel,
                                &WireFrame::Ack {
                                    stream: STREAM_STDOUT,
                                    upto: stored.last_rx,
                                },
                            )
                            .await;
                        }
                        WireFrame::Ack { stream, upto } if stream == STREAM_STDIN => {
                            c2s_queue.ack(upto);
                            flush_pending_tail_to_queue(
                                &mut pending_stdin_tail,
                                &mut c2s_queue,
                                &mut stored,
                                Some(channel),
                            )
                            .await;
                            stored.c2s_next = c2s_queue.next_seq();
                            if !c2s_queue.is_full()
                                && pending_stdin_tail.is_empty()
                                && input_full_banner_shown
                            {
                                input_full_banner_shown = false;
                                let _ = clear_overlay_if_visible(
                                    &mut overlay_visible,
                                    &mut shadow_vt,
                                    &tracked_title,
                                    &title_pushed,
                                );
                            }
                        }
                        WireFrame::Ping { t_ms } => {
                            let _ = send_wire_to_channel(channel, &WireFrame::Pong { t_ms }).await;
                        }
                        WireFrame::Pong { t_ms } => {
                            let rtt = now_unix_ms().saturating_sub(t_ms);
                            if rtt > 0 && rtt < 30_000 {
                                srtt_keepalive.record_rtt_ms(rtt);
                            }
                            if deadline_soon_until.is_none()
                                && forwarding_paused_until.is_none()
                                && !input_full_banner_shown
                            {
                                let _ = clear_overlay_if_visible(
                                    &mut overlay_visible,
                                    &mut shadow_vt,
                                    &tracked_title,
                                    &title_pushed,
                                );
                            }
                        }
                        WireFrame::Notice(NoticeKind::TargetRestarting {
                            reason,
                            to_version,
                            ..
                        }) => {
                            let ov = if reason == "update" || to_version.is_some() {
                                OverlayReason::TargetUpdating { to_version }
                            } else {
                                OverlayReason::TargetRestarting
                            };
                            drop_to_reconnect = Some(ov);
                            break;
                        }
                        WireFrame::Notice(NoticeKind::Superseded) => {
                            if suspect_dial.is_some() {
                                // Our own make-before-break redial won on the
                                // host; transition cleanly without exiting 0!
                                drop_to_reconnect = Some(OverlayReason::NetworkReconnecting);
                                break;
                            }
                            post_exit_msg = Some(if zh {
                                "meshharbor: 该会话已被新的连接接管。".into()
                            } else {
                                "meshharbor: session superseded by a newer attachment.".into()
                            });
                            exit_now = Some(0);
                            break;
                        }
                        WireFrame::Notice(NoticeKind::DeadlineSoon { in_ms }) => {
                            let rem_secs = (in_ms / 1000).max(1);
                            deadline_soon_until =
                                Some((Instant::now() + Duration::from_secs(6), rem_secs));
                            let _ = show_overlay_banner(
                                &mut overlay_visible,
                                &shadow_vt,
                                &title_pushed,
                                &stored.device,
                                &OverlayReason::DeadlineSoon {
                                    remaining_secs: rem_secs,
                                },
                                0,
                                c2s_queue.buffered_len(),
                                false,
                                input_full_banner_shown,
                                cols,
                                zh,
                            );
                        }
                        WireFrame::Exited(status) => {
                            if let Err(e) = write_stdout_all(&[]) {
                                stdout_io_err = Some(e);
                                break;
                            }
                            if stored.last_rx > last_acked_rx {
                                last_acked_rx = stored.last_rx;
                                let _ = send_wire_to_channel(
                                    channel,
                                    &WireFrame::Ack {
                                        stream: STREAM_STDOUT,
                                        upto: stored.last_rx,
                                    },
                                )
                                .await;
                            }
                            let _ = send_wire_to_channel(channel, &WireFrame::ExitAck).await;
                            if !ephemeral {
                                store::mark_catalog_ended(
                                    &stored.sid,
                                    Some(status.ssh_exit_code()),
                                );
                                store::delete(&stored.sid);
                            }
                            exit_now = Some(status.ssh_exit_code());
                            break;
                        }
                        WireFrame::Refused(reason) => {
                            if !ephemeral {
                                if refuse_reason_should_delete_local_record(&reason) {
                                    let code = match &reason {
                                        RefuseReason::Ended { status } => Some(status.ssh_exit_code()),
                                        _ => None,
                                    };
                                    store::mark_catalog_ended(&stored.sid, code);
                                    store::delete(&stored.sid);
                                } else {
                                    store::mark_catalog_unavailable(
                                        &stored.sid,
                                        &format_refuse(&reason, false),
                                    );
                                }
                            }
                            post_exit_msg =
                                Some(format!("meshharbor: {}", format_refuse(&reason, zh)));
                            exit_now = Some(match reason {
                                RefuseReason::Ended { status } => status.ssh_exit_code(),
                                _ => 255,
                            });
                            break;
                        }
                        _ => {}
                    }
                }

                if let Some(err) = stdout_io_err {
                    if let Some(jh) = suspect_dial.take() {
                        jh.abort();
                    }
                    if !ephemeral {
                        let _ = store::save(&stored);
                    }
                    let _ = handle
                        .disconnect(russh::Disconnect::ByApplication, "", "")
                        .await;
                    raw_guard.restore_now();
                    return Err(err);
                }

                if let Some(code) = exit_now {
                    if let Some(jh) = suspect_dial.take() {
                        jh.abort();
                    }
                    exit_code = code;
                    let _ = handle
                        .disconnect(russh::Disconnect::ByApplication, "", "")
                        .await;
                    break;
                }
                if let Some(reason) = drop_to_reconnect {
                    if let Some(jh) = suspect_dial.take() {
                        jh.abort();
                    }
                    let fast = matches!(
                        reason,
                        OverlayReason::TargetUpdating { .. } | OverlayReason::TargetRestarting
                    );
                    if !ephemeral {
                        let _ = store::save(&stored);
                    }
                    let _ = handle
                        .disconnect(russh::Disconnect::ByApplication, "", "")
                        .await;
                    state = ConnState::Reconnecting {
                        reason,
                        disconnected_at: Instant::now(),
                        attempt: 0,
                        next_try_at: Instant::now()
                            + Duration::from_millis(if fast { 800 } else { 0 }),
                        fast_cadence: fast,
                        in_flight: None,
                    };
                    continue;
                }

                let has_suspect_dial = suspect_dial.is_some();
                let stdin_accepts_input = !c2s_queue.is_full() && pending_stdin_tail.is_empty();
                let marker_deadline = filter
                    .next_marker_deadline()
                    .map(tokio::time::Instant::from_std);

                tokio::select! {
                    _ = async {
                        if let Some(dl) = marker_deadline {
                            tokio::time::sleep_until(dl).await;
                        }
                    }, if marker_deadline.is_some() => {
                        let flushed = filter.flush_pending_marker_if_expired(true, Instant::now());
                        for act in flushed {
                            if let FilterAction::Forward(bytes) = act
                                && !is_watch
                            {
                                let (chunk_opt, tail) = c2s_queue.push_preserving_tail(&bytes);
                                if !tail.is_empty() {
                                    pending_stdin_tail.extend_from_slice(tail);
                                }
                                stored.c2s_next = c2s_queue.next_seq();
                                if let Some((seq, chunk)) = chunk_opt {
                                    let _ = send_wire_to_channel(
                                        channel,
                                        &WireFrame::Data {
                                            stream: STREAM_STDIN,
                                            seq,
                                            bytes: chunk,
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    res = poll_opt_join(suspect_dial), if has_suspect_dial => {
                        match res {
                            Ok(attach_ok) => {
                                let old_h = handle.clone();
                                state = apply_attached(
                                    attach_ok,
                                    role,
                                    Some(old_h),
                                    &mut stored,
                                    &mut c2s_queue,
                                    &mut pending_stdin_tail,
                                    &mut cold_resume,
                                    &mut last_acked_rx,
                                    &mut last_stdout_ack_at,
                                    &mut server_supports_resize_px,
                                    &mut input_full_banner_shown,
                                    &mut forwarding_paused_until,
                                    &mut filter,
                                    &mut overlay_visible,
                                    &mut shadow_vt,
                                    &tracked_title,
                                    &title_pushed,
                                    &forwards,
                                    forward_control.as_ref(),
                                    cols,
                                    rows,
                                    xpixel,
                                    ypixel,
                                    zh,
                                )
                                .await?;
                                attach_epoch = attach_epoch.max(stored.attach_epoch);
                            }
                            Err(AttachError::HostKeyMismatch(msg)) => {
                                post_exit_msg = Some(format!("meshharbor: {msg}"));
                                exit_code = 255;
                                let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "").await;
                                break;
                            }
                            Err(AttachError::Busy(ref_reason)) => {
                                // Speculative make-before-break probe got Busy (e.g. talking
                                // to a legacy host whose Open bound a different owner):
                                // PRESERVE the incumbent controller and local credentials cleanly!
                                tracing::debug!(
                                    device = %stored.device,
                                    sid = %stored.sid.short_hex(),
                                    reason = ?ref_reason,
                                    "ssh-resume: speculative make-before-break dial returned Busy; preserving incumbent controller and credentials"
                                );
                                *suspect_busy_until = Some(Instant::now() + Duration::from_secs(3));
                            }
                            Err(AttachError::TerminalRefused(ref_reason)) => {
                                if !ephemeral {
                                    if refuse_reason_should_delete_local_record(&ref_reason) {
                                        let code = match &ref_reason {
                                            RefuseReason::Ended { status } => Some(status.ssh_exit_code()),
                                            _ => None,
                                        };
                                        store::mark_catalog_ended(&stored.sid, code);
                                        store::delete(&stored.sid);
                                    } else {
                                        store::mark_catalog_unavailable(
                                            &stored.sid,
                                            &format_refuse(&ref_reason, false),
                                        );
                                    }
                                }
                                exit_code = match &ref_reason {
                                    RefuseReason::Ended { status } => status.ssh_exit_code(),
                                    _ => 255,
                                };
                                post_exit_msg = Some(format!("meshharbor: {}", format_refuse(&ref_reason, zh)));
                                let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "").await;
                                break;
                            }
                            Err(AttachError::AuthRejected(_) | AttachError::Transient(_)) => {}
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(russh::ChannelMsg::Data { data }) => {
                                *last_rx_at = Instant::now();
                                decoder.push(&data);
                            }
                            Some(russh::ChannelMsg::ExtendedData { .. }) => {
                                *last_rx_at = Instant::now();
                            }
                            None | Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) => {
                                if let Some(jh) = suspect_dial.take() {
                                    jh.abort();
                                }
                                if !ephemeral {
                                    let _ = store::save(&stored);
                                }
                                state = ConnState::Reconnecting {
                                    reason: OverlayReason::NetworkReconnecting,
                                    disconnected_at: Instant::now(),
                                    attempt: 0,
                                    next_try_at: Instant::now(),
                                    fast_cadence: false,
                                    in_flight: None,
                                };
                            }
                            _ => {}
                        }
                    }
                    Some(raw) = stdin_rx.recv(), if stdin_accepts_input => {
                        let actions = filter.feed(&raw, true, Instant::now());
                        let mut should_break = false;
                        for act in actions {
                            match act {
                                FilterAction::Forward(bytes) => {
                                    if is_watch {
                                        // Watchers are strictly read-only — never transmit stdin to PTY.
                                        continue;
                                    }
                                    let (chunk_opt, tail) = c2s_queue.push_preserving_tail(&bytes);
                                    if !tail.is_empty() {
                                        pending_stdin_tail.extend_from_slice(tail);
                                    }
                                    stored.c2s_next = c2s_queue.next_seq();
                                    if let Some((seq, chunk)) = chunk_opt {
                                        let _ = send_wire_to_channel(
                                            channel,
                                            &WireFrame::Data {
                                                stream: STREAM_STDIN,
                                                seq,
                                                bytes: chunk,
                                            },
                                        )
                                        .await;
                                    }
                                    if (c2s_queue.is_full() || !pending_stdin_tail.is_empty())
                                        && !input_full_banner_shown
                                    {
                                        input_full_banner_shown = true;
                                        let _ = write_stdout_all(b"\x07");
                                        let _ = show_overlay_banner(
                                            &mut overlay_visible,
                                            &shadow_vt,
                                            &title_pushed,
                                            &stored.device,
                                            &OverlayReason::InputQueueFull,
                                            0,
                                            c2s_queue.buffered_len(),
                                            false,
                                            true,
                                            cols,
                                            zh,
                                        );
                                    }
                                }
                                FilterAction::Detach => {
                                    if is_watch {
                                        post_exit_msg = Some(format!(
                                            "meshharbor: stopped watching {}#{} (session untouched).",
                                            stored.device,
                                            stored.sid.short_hex()
                                        ));
                                        exit_code = 0;
                                        should_break = true;
                                        break;
                                    }
                                    if stored.last_rx > last_acked_rx {
                                        last_acked_rx = stored.last_rx;
                                        let _ = send_wire_to_channel(
                                            channel,
                                            &WireFrame::Ack {
                                                stream: STREAM_STDOUT,
                                                upto: stored.last_rx,
                                            },
                                        )
                                        .await;
                                    }
                                    if ephemeral {
                                        // Ephemeral sessions have no saved resume record:
                                        // terminate cleanly instead of orphaning on target.
                                        let _ = send_wire_to_channel(channel, &WireFrame::Terminate).await;
                                        let _ = read_wire_from_channel(
                                            channel,
                                            decoder,
                                            Duration::from_millis(1500),
                                        )
                                        .await;
                                        post_exit_msg = Some(if zh {
                                            "meshharbor: 已结束临时（--ephemeral）SSH 会话。".into()
                                        } else {
                                            "meshharbor: terminated ephemeral SSH session.".into()
                                        });
                                    } else {
                                        let _ = store::save(&stored);
                                        detach_and_reconcile_catalog(handle, channel, &stored)
                                            .await;
                                        post_exit_msg = Some(format_detach_hint(&stored, zh));
                                    }
                                    exit_code = 0;
                                    should_break = true;
                                    break;
                                }
                                FilterAction::Terminate => {
                                    if is_watch {
                                        post_exit_msg = Some(format!(
                                            "meshharbor: stopped watching {}#{} (read-only watcher cannot terminate session).",
                                            stored.device,
                                            stored.sid.short_hex()
                                        ));
                                        exit_code = 0;
                                        should_break = true;
                                        break;
                                    }
                                    let _ = send_wire_to_channel(channel, &WireFrame::Terminate).await;
                                    let mut confirmed = false;
                                    let dl = tokio::time::Instant::now() + Duration::from_secs(2);
                                    while tokio::time::Instant::now() < dl {
                                        let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                                        match read_wire_from_channel(channel, decoder, rem).await {
                                            Ok(Some(WireFrame::Exited(_))) => {
                                                let _ = send_wire_to_channel(channel, &WireFrame::ExitAck).await;
                                                confirmed = true;
                                                break;
                                            }
                                            Ok(Some(_)) => continue,
                                            Ok(None) | Err(_) => break,
                                        }
                                    }
                                    if confirmed && !ephemeral {
                                        store::mark_catalog_ended(&stored.sid, None);
                                        store::delete(&stored.sid);
                                    }
                                    post_exit_msg = Some(if confirmed {
                                        if zh {
                                            "meshharbor: 已结束远端 SSH 会话。".into()
                                        } else {
                                            "meshharbor: remote SSH session terminated.".into()
                                        }
                                    } else if zh {
                                        format!(
                                            "meshharbor: 已发送结束指令但未收到退出确认，可运行 `mh ssh kill {}` 确认。",
                                            stored.sid.short_hex()
                                        )
                                    } else {
                                        format!(
                                            "meshharbor: terminate sent without exit confirmation; run `mh ssh kill {}` to verify.",
                                            stored.sid.short_hex()
                                        )
                                    });
                                    exit_code = 0;
                                    should_break = true;
                                    break;
                                }
                                FilterAction::Palette => {
                                    use crate::ssh_session::palette::PaletteChoice;
                                    let (choice, restore_plan) = present_interactive_palette(
                                        &stored,
                                        role,
                                        notify_enabled,
                                        srtt_keepalive.srtt_ms,
                                        cols,
                                        cjk_width,
                                        &profile_engine,
                                        &mut stdin_rx,
                                    )
                                    .await;
                                    if restore_plan.emit_sigwinch_redraw && !is_watch {
                                        send_resize_wire(
                                            channel,
                                            server_supports_resize_px,
                                            cols,
                                            rows,
                                            xpixel,
                                            ypixel,
                                        )
                                        .await;
                                    }
                                    if let Some(note) = restore_plan.degraded_notice {
                                        let _ = std::io::stderr()
                                            .write_all(format!("\r\n\x1b[2m[meshharbor: {note}]\x1b[0m\r\n").as_bytes());
                                    }
                                    match choice {
                                        PaletteChoice::Detach => {
                                            if is_watch {
                                                post_exit_msg = Some(format!(
                                                    "meshharbor: stopped watching {}#{} (session untouched).",
                                                    stored.device,
                                                    stored.sid.short_hex()
                                                ));
                                            } else if ephemeral {
                                                let _ = send_wire_to_channel(channel, &WireFrame::Terminate).await;
                                                post_exit_msg = Some(if zh {
                                                    "meshharbor: 已结束临时（--ephemeral）SSH 会话。".into()
                                                } else {
                                                    "meshharbor: terminated ephemeral SSH session.".into()
                                                });
                                            } else {
                                                let _ = store::save(&stored);
                                                detach_and_reconcile_catalog(
                                                    handle, channel, &stored,
                                                )
                                                .await;
                                                post_exit_msg = Some(format_detach_hint(&stored, zh));
                                            }
                                            exit_code = 0;
                                            should_break = true;
                                            break;
                                        }
                                        PaletteChoice::ToggleNotify => {
                                            apply_authoritative_notify_toggle(
                                                &stored,
                                                &mut notify_enabled,
                                                zh,
                                            )
                                            .await;
                                        }
                                        PaletteChoice::Terminate => {
                                            if is_watch {
                                                post_exit_msg = Some(format!(
                                                    "meshharbor: stopped watching {}#{} (read-only watcher cannot terminate session).",
                                                    stored.device,
                                                    stored.sid.short_hex()
                                                ));
                                            } else {
                                                let _ = send_wire_to_channel(channel, &WireFrame::Terminate).await;
                                                post_exit_msg = Some(if zh {
                                                    "meshharbor: 已发送结束远端 SSH 会话指令。".into()
                                                } else {
                                                    "meshharbor: terminate signal sent to remote SSH session.".into()
                                                });
                                            }
                                            exit_code = 0;
                                            should_break = true;
                                            break;
                                        }
                                        PaletteChoice::Inspect | PaletteChoice::Dismiss => {}
                                    }
                                }
                                FilterAction::ToggleNotify => {
                                    apply_authoritative_notify_toggle(
                                        &stored,
                                        &mut notify_enabled,
                                        zh,
                                    )
                                    .await;
                                }
                                FilterAction::CtrlCFirstQueued | FilterAction::CtrlCDoubleDetach => {}
                            }
                        }
                        if should_break {
                            if let Some(jh) = suspect_dial.take() {
                                jh.abort();
                            }
                            let _ = handle
                                .disconnect(russh::Disconnect::ByApplication, "", "")
                                .await;
                            break;
                        }
                    }
                    Some((new_c, new_r, new_xp, new_yp)) = resize_rx.recv() => {
                        cols = new_c;
                        rows = new_r;
                        xpixel = new_xp;
                        ypixel = new_yp;
                        shadow_vt.resize(cols, rows);
                        profile_resize_seq = profile_resize_seq.saturating_add(1);
                        profile_engine.resize(cols, rows, profile_resize_seq);
                        if !is_watch {
                            send_resize_wire(
                                channel,
                                server_supports_resize_px,
                                cols,
                                rows,
                                xpixel,
                                ypixel,
                            )
                            .await;
                        }
                    }
                    _ = tick.tick() => {
                        let now = Instant::now();
                        if stored.last_rx > last_acked_rx
                            && last_stdout_ack_at.elapsed() >= STDOUT_ACK_BATCH_INTERVAL
                        {
                            last_acked_rx = stored.last_rx;
                            last_stdout_ack_at = now;
                            let _ = send_wire_to_channel(
                                channel,
                                &WireFrame::Ack {
                                    stream: STREAM_STDOUT,
                                    upto: stored.last_rx,
                                },
                            )
                            .await;
                        }
                        if let Some((exp, _)) = deadline_soon_until
                            && now >= exp
                        {
                            deadline_soon_until = None;
                            if forwarding_paused_until.is_none() && !input_full_banner_shown {
                                let _ = clear_overlay_if_visible(
                                    &mut overlay_visible,
                                    &mut shadow_vt,
                                    &tracked_title,
                                    &title_pushed,
                                );
                            }
                        }
                        if let Some(exp) = forwarding_paused_until
                            && now >= exp
                        {
                            forwarding_paused_until = None;
                            if deadline_soon_until.is_none() && !input_full_banner_shown {
                                let _ = clear_overlay_if_visible(
                                    &mut overlay_visible,
                                    &mut shadow_vt,
                                    &tracked_title,
                                    &title_pushed,
                                );
                            }
                        }
                        let silent = now.saturating_duration_since(*last_rx_at);
                        if silent >= srtt_keepalive.hard_drop_after() {
                            if let Some(jh) = suspect_dial.take() {
                                jh.abort();
                            }
                            if !ephemeral {
                                let _ = store::save(&stored);
                            }
                            let _ = handle
                                .disconnect(russh::Disconnect::ByApplication, "", "")
                                .await;
                            state = ConnState::Reconnecting {
                                reason: OverlayReason::NetworkReconnecting,
                                disconnected_at: now,
                                attempt: 0,
                                next_try_at: now,
                                fast_cadence: false,
                                in_flight: None,
                            };
                            continue;
                        }
                        if silent >= srtt_keepalive.suspect_after() {
                            let _ = show_overlay_banner(
                                &mut overlay_visible,
                                &shadow_vt,
                                &title_pushed,
                                &stored.device,
                                &OverlayReason::LinkSuspect,
                                silent.as_secs(),
                                c2s_queue.buffered_len(),
                                false,
                                input_full_banner_shown,
                                cols,
                                zh,
                            );

                            // Non-blocking make-before-break candidate redial
                            // with matching `candidate_id` (prevents self-supersession!).
                            if suspect_dial.is_none()
                                && suspect_busy_until.is_none_or(|until| now >= until)
                            {
                                *suspect_busy_until = None;
                                attach_epoch = attach_epoch.saturating_add(1);
                                stored.attach_epoch = attach_epoch;
                                *suspect_dial = Some(spawn_dial_task(
                                    &stored,
                                    role,
                                    attach_epoch,
                                    candidate_id,
                                    &expected_host_key,
                                    &session_key,
                                    resume_secret,
                                    &host_key_fp,
                                    &client_key_fp,
                                    &forwards,
                                    cols,
                                    rows,
                                    xpixel,
                                    ypixel,
                                    None,
                                ));
                            }
                        } else if now.saturating_duration_since(*last_ping_at)
                            >= srtt_keepalive.ping_interval()
                        {
                            *last_ping_at = now;
                            let _ = send_wire_to_channel(
                                channel,
                                &WireFrame::Ping { t_ms: now_unix_ms() },
                            )
                            .await;
                        }
                    }
                }
            }

            ConnState::Reconnecting {
                reason,
                disconnected_at,
                attempt,
                next_try_at,
                fast_cadence,
                in_flight,
            } => {
                if !matches!(stored.ttl, Some(SessionTtl::Forever))
                    && stored.deadline_ms != u64::MAX
                    && now_unix_ms() >= stored.deadline_ms
                {
                    if let Some(jh) = in_flight.take() {
                        jh.abort();
                    }
                    if !ephemeral {
                        store::mark_catalog_ended(&stored.sid, None);
                        store::delete(&stored.sid);
                    }
                    post_exit_msg = Some(if zh {
                        "meshharbor: 远端 SSH 会话已到达最大有效期，停止恢复。".into()
                    } else {
                        "meshharbor: remote SSH session reached its granted deadline.".into()
                    });
                    exit_code = 255;
                    break;
                }

                let now = Instant::now();
                let elapsed = now.saturating_duration_since(*disconnected_at);
                let input_full = c2s_queue.is_full() || !pending_stdin_tail.is_empty();
                let show_now = elapsed >= OVERLAY_SHOW_DELAY
                    || matches!(
                        reason,
                        OverlayReason::TargetUpdating { .. } | OverlayReason::TargetRestarting
                    )
                    || filter.is_ctrl_c_armed(now)
                    || input_full;

                if show_now {
                    let _ = show_overlay_banner(
                        &mut overlay_visible,
                        &shadow_vt,
                        &title_pushed,
                        &stored.device,
                        reason,
                        elapsed.as_secs(),
                        c2s_queue.buffered_len(),
                        filter.is_ctrl_c_armed(now),
                        input_full,
                        cols,
                        zh,
                    );
                }

                let wait_until = tokio::time::Instant::from_std(*next_try_at);
                let dialing = in_flight.is_some();
                let stdin_accepts_input = !c2s_queue.is_full() && pending_stdin_tail.is_empty();
                let marker_deadline = filter
                    .next_marker_deadline()
                    .map(tokio::time::Instant::from_std);

                tokio::select! {
                    _ = async {
                        if let Some(dl) = marker_deadline {
                            tokio::time::sleep_until(dl).await;
                        }
                    }, if marker_deadline.is_some() => {
                        let flushed = filter.flush_pending_marker_if_expired(false, Instant::now());
                        for act in flushed {
                            if let FilterAction::Forward(bytes) = act {
                                let (_, tail) = c2s_queue.push_preserving_tail(&bytes);
                                if !tail.is_empty() {
                                    pending_stdin_tail.extend_from_slice(tail);
                                }
                                stored.c2s_next = c2s_queue.next_seq();
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(wait_until), if !dialing => {
                        let rx_override = if cold_resume { Some(0) } else { None };
                        attach_epoch = attach_epoch.saturating_add(1);
                        stored.attach_epoch = attach_epoch;
                        *in_flight = Some(spawn_dial_task(
                            &stored,
                            role,
                            attach_epoch,
                            candidate_id,
                            &expected_host_key,
                            &session_key,
                            resume_secret,
                            &host_key_fp,
                            &client_key_fp,
                            &forwards,
                            cols,
                            rows,
                            xpixel,
                            ypixel,
                            rx_override,
                        ));
                    }
                    res = poll_opt_join(in_flight), if dialing => {
                        match res {
                            Ok(attach_ok) => {
                                state = apply_attached(
                                    attach_ok,
                                    role,
                                    None,
                                    &mut stored,
                                    &mut c2s_queue,
                                    &mut pending_stdin_tail,
                                    &mut cold_resume,
                                    &mut last_acked_rx,
                                    &mut last_stdout_ack_at,
                                    &mut server_supports_resize_px,
                                    &mut input_full_banner_shown,
                                    &mut forwarding_paused_until,
                                    &mut filter,
                                    &mut overlay_visible,
                                    &mut shadow_vt,
                                    &tracked_title,
                                    &title_pushed,
                                    &forwards,
                                    forward_control.as_ref(),
                                    cols,
                                    rows,
                                    xpixel,
                                    ypixel,
                                    zh,
                                )
                                .await?;
                                attach_epoch = attach_epoch.max(stored.attach_epoch);
                            }
                            Err(AttachError::HostKeyMismatch(msg)) => {
                                post_exit_msg = Some(format!("meshharbor: {msg}"));
                                exit_code = 255;
                                break;
                            }
                            Err(AttachError::Busy(ref_reason)) => {
                                // Session is alive with another active controller: NEVER delete
                                // local resume credentials or mark catalog ended!
                                debug_assert!(!refuse_reason_should_delete_local_record(&ref_reason));
                                exit_code = 255;
                                post_exit_msg = Some(format!(
                                    "meshharbor: {}",
                                    format_refuse(&ref_reason, zh)
                                ));
                                break;
                            }
                            Err(AttachError::AuthRejected(msg)) => {
                                // NEVER destructively delete local credentials or Client A's
                                // catalog entry on transient auth rejections! Keep retrying
                                // with bounded backoff so target restarts/policy reloads
                                // cannot wipe a surviving session.
                                debug_assert!(!auth_reject_should_delete_local_record());
                                tracing::debug!(
                                    device = %stored.device,
                                    sid = %stored.sid.short_hex(),
                                    error = %msg,
                                    "ssh-resume: auth rejected on reconnect — preserving local catalog and retrying"
                                );
                                *attempt = attempt.saturating_add(1);
                                let base_ms = BACKOFF_MS[(*attempt).min(BACKOFF_MS.len() - 1)];
                                let jitter = now_unix_ms() % 150;
                                *next_try_at = Instant::now() + Duration::from_millis(base_ms + jitter);
                            }
                            Err(AttachError::TerminalRefused(ref_reason)) => {
                                if !ephemeral {
                                    if refuse_reason_should_delete_local_record(&ref_reason) {
                                        let code = match &ref_reason {
                                            RefuseReason::Ended { status } => Some(status.ssh_exit_code()),
                                            _ => None,
                                        };
                                        store::mark_catalog_ended(&stored.sid, code);
                                        store::delete(&stored.sid);
                                    } else {
                                        store::mark_catalog_unavailable(
                                            &stored.sid,
                                            &format_refuse(&ref_reason, false),
                                        );
                                    }
                                }
                                exit_code = match &ref_reason {
                                    RefuseReason::Ended { status } => status.ssh_exit_code(),
                                    _ => 255,
                                };
                                post_exit_msg = Some(format!(
                                    "meshharbor: {}",
                                    format_refuse(&ref_reason, zh)
                                ));
                                break;
                            }
                            Err(AttachError::Transient(_)) => {
                                *attempt = attempt.saturating_add(1);
                                let base_ms = if *fast_cadence && *attempt <= FAST_CADENCE_MAX_ATTEMPTS {
                                    1000
                                } else {
                                    BACKOFF_MS[(*attempt).min(BACKOFF_MS.len() - 1)]
                                };
                                let jitter = now_unix_ms() % 150;
                                *next_try_at = Instant::now() + Duration::from_millis(base_ms + jitter);
                            }
                        }
                    }
                    Some(raw) = stdin_rx.recv(), if stdin_accepts_input => {
                        let actions = filter.feed(&raw, false, Instant::now());
                        let mut should_break = false;
                        for act in actions {
                            match act {
                                FilterAction::Forward(bytes) => {
                                    let (_, tail) = c2s_queue.push_preserving_tail(&bytes);
                                    if !tail.is_empty() {
                                        pending_stdin_tail.extend_from_slice(tail);
                                    }
                                    stored.c2s_next = c2s_queue.next_seq();
                                    if (c2s_queue.is_full() || !pending_stdin_tail.is_empty())
                                        && !input_full_banner_shown
                                    {
                                        input_full_banner_shown = true;
                                        let _ = write_stdout_all(b"\x07");
                                        let _ = show_overlay_banner(
                                            &mut overlay_visible,
                                            &shadow_vt,
                                            &title_pushed,
                                            &stored.device,
                                            reason,
                                            elapsed.as_secs(),
                                            c2s_queue.buffered_len(),
                                            filter.is_ctrl_c_armed(Instant::now()),
                                            true,
                                            cols,
                                            zh,
                                        );
                                    }
                                }
                                FilterAction::CtrlCFirstQueued => {
                                    let _ = show_overlay_banner(
                                        &mut overlay_visible,
                                        &shadow_vt,
                                        &title_pushed,
                                        &stored.device,
                                        reason,
                                        elapsed.as_secs(),
                                        c2s_queue.buffered_len(),
                                        true,
                                        input_full_banner_shown,
                                        cols,
                                        zh,
                                    );
                                }
                                FilterAction::CtrlCDoubleDetach => {
                                    c2s_queue.drop_trailing_ctrl_c();
                                    pending_stdin_tail.clear();
                                    if is_watch {
                                        post_exit_msg = Some(format!(
                                            "meshharbor: stopped watching {}#{} (session untouched).",
                                            stored.device,
                                            stored.sid.short_hex()
                                        ));
                                    } else if !ephemeral {
                                        let _ = store::save(&stored);
                                        post_exit_msg = Some(format_detach_hint(&stored, zh));
                                    } else {
                                        post_exit_msg = Some(if zh {
                                            "meshharbor: 已退出本地临时（--ephemeral）会话。".into()
                                        } else {
                                            "meshharbor: exited local ephemeral session.".into()
                                        });
                                    }
                                    exit_code = 0;
                                    should_break = true;
                                    break;
                                }
                                FilterAction::Detach => {
                                    if is_watch {
                                        post_exit_msg = Some(format!(
                                            "meshharbor: stopped watching {}#{} (session untouched).",
                                            stored.device,
                                            stored.sid.short_hex()
                                        ));
                                    } else if !ephemeral {
                                        let _ = store::save(&stored);
                                        post_exit_msg = Some(format_detach_hint(&stored, zh));
                                    } else {
                                        post_exit_msg = Some(if zh {
                                            "meshharbor: 已退出本地临时（--ephemeral）会话。".into()
                                        } else {
                                            "meshharbor: exited local ephemeral session.".into()
                                        });
                                    }
                                    exit_code = 0;
                                    should_break = true;
                                    break;
                                }
                                FilterAction::Terminate => {
                                    if !ephemeral {
                                        let _ = store::save(&stored);
                                    }
                                    post_exit_msg = Some(if zh {
                                        format!(
                                            "meshharbor: 当前无法联系远端设备，远端进程仍在后台运行。\n  恢复: mh ssh {} --resume {}\n  结束: mh ssh {} --kill {}",
                                            stored.device,
                                            stored.sid.short_hex(),
                                            stored.device,
                                            stored.sid.short_hex()
                                        )
                                    } else {
                                        format!(
                                            "meshharbor: remote unreachable — process is still running.\n  Resume: mh ssh {} --resume {}\n  Kill:   mh ssh {} --kill {}",
                                            stored.device,
                                            stored.sid.short_hex(),
                                            stored.device,
                                            stored.sid.short_hex()
                                        )
                                    });
                                    exit_code = 0;
                                    should_break = true;
                                    break;
                                }
                                FilterAction::Palette => {
                                    use crate::ssh_session::palette::PaletteChoice;
                                    let (choice, _) = present_interactive_palette(
                                        &stored,
                                        role,
                                        notify_enabled,
                                        srtt_keepalive.srtt_ms,
                                        cols,
                                        cjk_width,
                                        &profile_engine,
                                        &mut stdin_rx,
                                    )
                                    .await;
                                    match choice {
                                        PaletteChoice::Detach => {
                                            if is_watch {
                                                post_exit_msg = Some(format!(
                                                    "meshharbor: stopped watching {}#{} (session untouched).",
                                                    stored.device,
                                                    stored.sid.short_hex()
                                                ));
                                            } else if !ephemeral {
                                                let _ = store::save(&stored);
                                                post_exit_msg = Some(format_detach_hint(&stored, zh));
                                            } else {
                                                post_exit_msg = Some(if zh {
                                                    "meshharbor: 已退出本地临时（--ephemeral）会话。".into()
                                                } else {
                                                    "meshharbor: exited local ephemeral session.".into()
                                                });
                                            }
                                            exit_code = 0;
                                            should_break = true;
                                            break;
                                        }
                                        PaletteChoice::ToggleNotify => {
                                            apply_authoritative_notify_toggle(
                                                &stored,
                                                &mut notify_enabled,
                                                zh,
                                            )
                                            .await;
                                        }
                                        PaletteChoice::Terminate => {
                                            if !ephemeral {
                                                let _ = store::save(&stored);
                                            }
                                            post_exit_msg = Some(format!(
                                                "meshharbor: remote unreachable — process may still be running.\n  Resume: mh ssh {} --resume {}\n  Kill:   mh ssh {} --kill {}",
                                                stored.device,
                                                stored.sid.short_hex(),
                                                stored.device,
                                                stored.sid.short_hex()
                                            ));
                                            exit_code = 0;
                                            should_break = true;
                                            break;
                                        }
                                        PaletteChoice::Inspect | PaletteChoice::Dismiss => {}
                                    }
                                }
                                FilterAction::ToggleNotify => {
                                    apply_authoritative_notify_toggle(
                                        &stored,
                                        &mut notify_enabled,
                                        zh,
                                    )
                                    .await;
                                }
                            }
                        }
                        if should_break {
                            if let Some(jh) = in_flight.take() {
                                jh.abort();
                            }
                            break;
                        }
                    }
                    Some((new_c, new_r, new_xp, new_yp)) = resize_rx.recv() => {
                        cols = new_c;
                        rows = new_r;
                        xpixel = new_xp;
                        ypixel = new_yp;
                        shadow_vt.resize(cols, rows);
                        profile_resize_seq = profile_resize_seq.saturating_add(1);
                        profile_engine.resize(cols, rows, profile_resize_seq);
                    }
                    _ = tick.tick() => {}
                }
            }
        }
    }

    let _ = clear_overlay_if_visible(
        &mut overlay_visible,
        &mut shadow_vt,
        &tracked_title,
        &title_pushed,
    );
    raw_guard.restore_now();
    if let Some(msg) = post_exit_msg {
        eprintln!("\n{msg}");
    }
    Ok(exit_code)
}

/// Classic `pty-req + shell` fallback on an ALREADY-authenticated `russh` handle
/// (used when a target daemon < 0.4.219 or policy refuses `meshharbor-pty@v1`).
#[allow(clippy::too_many_arguments)]
async fn run_classic_fallback(
    handle: Arc<russh::client::Handle<PinnedHostKey>>,
    _device: &str,
    term: &str,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    command: Option<String>,
    forwards: &[ResumeForwardSpec],
) -> Result<i32> {
    let mut channel = handle
        .channel_open_session()
        .await
        .context("opening fallback classic SSH channel")?;
    if forwards
        .iter()
        .any(|f| matches!(f, ResumeForwardSpec::AgentForward))
    {
        let _ = channel.agent_forward(false).await;
    }
    channel
        .request_pty(
            true,
            term,
            u32::from(cols),
            u32::from(rows),
            u32::from(xpixel),
            u32::from(ypixel),
            &[],
        )
        .await
        .context("requesting classic PTY")?;
    match command {
        Some(cmd) => channel
            .exec(true, cmd)
            .await
            .context("starting classic exec")?,
        None => channel
            .request_shell(true)
            .await
            .context("starting classic shell")?,
    }

    let (keepalive_task, mut keepalive_dead_rx) = spawn_classic_keepalive(
        handle.clone(),
        CLASSIC_KEEPALIVE_INTERVAL,
        CLASSIC_KEEPALIVE_TIMEOUT,
    );

    let tracked_title: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));
    let title_pushed = Arc::new(AtomicBool::new(false));
    let mut raw_guard = RawModeGuard::enter(tracked_title, title_pushed);
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(64);
    spawn_stdin_reader(stdin_tx);
    let (resize_tx, mut resize_rx) = mpsc::channel::<(u16, u16, u16, u16)>(16);
    spawn_resize_watcher(resize_tx, cols, rows, xpixel, ypixel);

    let mut exit_code: Option<i32> = None;
    loop {
        tokio::select! {
            msg = channel.wait() => {
                match msg {
                    Some(russh::ChannelMsg::Data { data }) => {
                        write_stdout_all(&data)?;
                    }
                    Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                        let _ = std::io::stderr().write_all(&data);
                        let _ = std::io::stderr().flush();
                    }
                    Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status as i32);
                    }
                    Some(russh::ChannelMsg::ExitSignal { signal_name, .. }) => {
                        exit_code = Some(128 + ssh_sig_to_num(&signal_name));
                    }
                    None | Some(russh::ChannelMsg::Close) => break,
                    _ => {}
                }
            }
            Some(bytes) = stdin_rx.recv() => {
                if channel.data(&bytes[..]).await.is_err() {
                    break;
                }
            }
            Some((c, r, xp, yp)) = resize_rx.recv() => {
                let _ = channel
                    .window_change(u32::from(c), u32::from(r), u32::from(xp), u32::from(yp))
                    .await;
            }
            _ = &mut keepalive_dead_rx => {
                break;
            }
        }
    }

    keepalive_task.abort();
    raw_guard.restore_now();
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    // Match OpenSSH: abnormal EOF without exit-status/exit-signal returns 255.
    Ok(exit_code.unwrap_or(255))
}

fn ssh_sig_to_num(sig: &russh::Sig) -> i32 {
    match sig {
        russh::Sig::HUP => 1,
        russh::Sig::INT => 2,
        russh::Sig::QUIT => 3,
        russh::Sig::ILL => 4,
        russh::Sig::ABRT => 6,
        russh::Sig::FPE => 8,
        russh::Sig::KILL => 9,
        russh::Sig::USR1 => 10,
        russh::Sig::SEGV => 11,
        russh::Sig::PIPE => 13,
        russh::Sig::ALRM => 14,
        russh::Sig::TERM => 15,
        russh::Sig::Custom(name) if name == "USR2" => 12,
        russh::Sig::Custom(_) => 15,
    }
}

async fn wait_subsystem_accepted(channel: &mut russh::Channel<russh::client::Msg>) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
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

async fn send_raw_json_to_channel<T: serde::Serialize>(
    channel: &russh::Channel<russh::client::Msg>,
    frame_type: u8,
    val: &T,
) -> Result<()> {
    let body = serde_json::to_vec(val).context("encoding durable SSH JSON payload")?;
    let raw = encode_raw(frame_type, &body).context("encoding raw wire frame")?;
    tokio::time::timeout(Duration::from_secs(3), channel.data(&raw[..]))
        .await
        .map_err(|_| anyhow!("sending durable SSH frame over channel timed out"))?
        .map_err(|e| anyhow!("sending durable SSH frame over channel: {e}"))
}

async fn read_raw_from_channel(
    channel: &mut russh::Channel<russh::client::Msg>,
    decoder: &mut FrameDecoder,
    timeout: Duration,
) -> Result<Option<(u8, Vec<u8>)>> {
    tokio::time::timeout(timeout, async {
        loop {
            if let Some(raw) = decoder.next_raw()? {
                return Ok(Some(raw));
            }
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => decoder.push(&data),
                Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                    return Ok(None);
                }
                _ => {}
            }
        }
    })
    .await
    .context("timed out waiting for raw wire frame")?
}

async fn send_wire_to_channel(
    channel: &russh::Channel<russh::client::Msg>,
    frame: &WireFrame,
) -> Result<()> {
    let raw = frame.encode().context("encoding wire frame")?;
    // Bound channel writes so a stalled SSH flow-control window cannot freeze
    // the interactive loop's reconnect watchdog or local `~.` escape key.
    tokio::time::timeout(Duration::from_secs(3), channel.data(&raw[..]))
        .await
        .map_err(|_| anyhow!("sending wire frame over SSH channel timed out"))?
        .map_err(|e| anyhow!("sending wire frame over SSH channel: {e}"))
}

async fn read_wire_from_channel(
    channel: &mut russh::Channel<russh::client::Msg>,
    decoder: &mut FrameDecoder,
    timeout: Duration,
) -> Result<Option<WireFrame>> {
    tokio::time::timeout(timeout, async {
        loop {
            if let Some(f) = decoder.next_wire()? {
                return Ok(Some(f));
            }
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => decoder.push(&data),
                Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                    return Ok(None);
                }
                _ => {}
            }
        }
    })
    .await
    .context("timed out waiting for wire frame")?
}

fn current_tty_size_with_pixels() -> (u16, u16, u16, u16) {
    if let Ok(ws) = terminal::window_size() {
        return (ws.columns.max(1), ws.rows.max(1), ws.width, ws.height);
    }
    let (cols, rows) = terminal::size().unwrap_or((80, 24));
    (cols, rows, 0, 0)
}

fn collect_local_env() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in std::env::vars() {
        if k == "LANG" || k == "TZ" || k == "COLORTERM" || k.starts_with("LC_") {
            out.push((k, v));
        }
    }
    meshharbor_node_core::pty_resume::filter_open_env(&out)
}

fn write_stdout_all(bytes: &[u8]) -> Result<()> {
    let mut out = std::io::stdout().lock();
    if !bytes.is_empty() {
        out.write_all(bytes).context("writing terminal stdout")?;
    }
    out.flush().context("flushing terminal stdout")?;
    Ok(())
}

fn spawn_stdin_reader(tx: mpsc::Sender<Vec<u8>>) {
    std::thread::spawn(move || {
        use std::io::Read;
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
}

fn spawn_resize_watcher(
    tx: mpsc::Sender<(u16, u16, u16, u16)>,
    initial_cols: u16,
    initial_rows: u16,
    initial_xpixel: u16,
    initial_ypixel: u16,
) {
    tokio::spawn(async move {
        let mut last = (initial_cols, initial_rows, initial_xpixel, initial_ypixel);
        #[cfg(unix)]
        {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            {
                while sig.recv().await.is_some() {
                    let cur = current_tty_size_with_pixels();
                    if cur != last {
                        last = cur;
                        if tx.send(cur).await.is_err() {
                            break;
                        }
                    }
                }
                return;
            }
        }
        // Fallback polling (Windows console + non-signal Unix).
        let mut iv = tokio::time::interval(Duration::from_millis(250));
        loop {
            iv.tick().await;
            let cur = current_tty_size_with_pixels();
            if cur != last {
                last = cur;
                if tx.send(cur).await.is_err() {
                    break;
                }
            }
        }
    });
}

fn format_detach_hint(stored: &StoredSession, zh: bool) -> String {
    if zh {
        format!(
            "meshharbor: 已在后台保留远端 SSH 会话 {}（进程继续运行）。\n  重新接回: mh ssh {} --resume {}\n  手动结束: mh ssh {} --kill {}",
            stored.sid.short_hex(),
            stored.device,
            stored.sid.short_hex(),
            stored.device,
            stored.sid.short_hex(),
        )
    } else {
        format!(
            "meshharbor: detached from remote SSH session {} (remote process keeps running).\n  Resume: mh ssh {} --resume {}\n  Kill:   mh ssh {} --kill {}",
            stored.sid.short_hex(),
            stored.device,
            stored.sid.short_hex(),
            stored.device,
            stored.sid.short_hex(),
        )
    }
}

fn format_refuse(reason: &RefuseReason, zh: bool) -> String {
    match reason {
        RefuseReason::UnknownSession => {
            if zh {
                "远端会话已不存在（可能已重启前结束或超时回收）。".into()
            } else {
                "remote session no longer exists.".into()
            }
        }
        RefuseReason::BadProof => {
            if zh {
                "会话恢复凭证校验失败。".into()
            } else {
                "resume proof verification failed.".into()
            }
        }
        RefuseReason::Expired => {
            if zh {
                "会话已超过授权有效期。".into()
            } else {
                "session has expired.".into()
            }
        }
        RefuseReason::Revoked { detail } => {
            if zh {
                format!("会话已被撤销（{detail}）。")
            } else {
                format!("session revoked ({detail}).")
            }
        }
        RefuseReason::Ended { status } => {
            if zh {
                format!("远端会话已正常结束（退出码 {}）。", status.ssh_exit_code())
            } else {
                format!(
                    "remote session ended (exit code {}).",
                    status.ssh_exit_code()
                )
            }
        }
        RefuseReason::Policy { detail } => detail.clone(),
        RefuseReason::Busy { detail } => detail.clone(),
        RefuseReason::UnsupportedProto { server_max } => {
            format!("unsupported protocol version (target max v{server_max})")
        }
        RefuseReason::Internal { detail } => detail.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_client_config_avoids_pre_auth_keepalive_livelock_and_covers_consent_wait() {
        let cfg = ssh_client_config();
        assert!(
            cfg.keepalive_interval.is_none(),
            "Config::keepalive_interval must stay None in russh 0.62 to avoid pre-auth livelock"
        );
        let inactivity = cfg
            .inactivity_timeout
            .expect("inactivity_timeout must bound stalled transports");
        assert!(
            inactivity > Duration::from_secs(35),
            "inactivity_timeout ({inactivity:?}) must exceed the 35s consent wait"
        );
        assert!(
            CLASSIC_KEEPALIVE_INTERVAL < inactivity,
            "classic keepalive interval must fire before inactivity_timeout"
        );
        assert!(CLASSIC_KEEPALIVE_TIMEOUT >= CLASSIC_KEEPALIVE_INTERVAL * 2);
        assert!(
            cfg.maximum_packet_size <= 65_535,
            "maximum_packet_size must stay <= 65535 for RFC 4254 / OpenSSH interop"
        );
        assert!(cfg.maximum_packet_size >= SSH_MAX_PACKET_CONSTRAINED);
        assert!(cfg.window_size >= SSH_WINDOW_CONSTRAINED);
        assert!(cfg.channel_buffer_size >= SSH_CHANNEL_BUF_CONSTRAINED);
        assert!(cfg.nodelay);

        let hw = preferred_algorithms(true);
        assert_eq!(
            &hw.cipher[..3],
            &[
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_128_GCM,
                russh::cipher::CHACHA20_POLY1305,
            ]
        );
        let sw = preferred_algorithms(false);
        assert_eq!(
            &sw.cipher[..3],
            &[
                russh::cipher::CHACHA20_POLY1305,
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_128_GCM,
            ]
        );
    }

    #[tokio::test]
    async fn classic_keepalive_keeps_idle_session_alive_and_detects_silent_peer_stall() {
        struct NoopServer;
        impl russh::server::Handler for NoopServer {
            type Error = russh::Error;

            async fn auth_none(
                &mut self,
                _user: &str,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                Ok(russh::server::Auth::Accept)
            }

            async fn channel_open_session(
                &mut self,
                _channel: russh::Channel<russh::server::Msg>,
                reply: russh::server::ChannelOpenHandle,
                _session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                reply.accept().await;
                Ok(())
            }
        }

        struct AcceptAnyHost;
        impl russh::client::Handler for AcceptAnyHost {
            type Error = russh::Error;

            async fn check_server_key(
                &mut self,
                _key: &PublicKey,
            ) -> std::result::Result<bool, Self::Error> {
                Ok(true)
            }
        }

        let host_key = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]));
        let server_cfg = Arc::new(russh::server::Config {
            inactivity_timeout: Some(Duration::from_secs(5)),
            keys: vec![host_key],
            ..Default::default()
        });

        // 1. With post-auth `spawn_classic_keepalive` (80ms ping, 250ms timeout) and
        //    `inactivity_timeout = 260ms`, a completely idle classic session stays open
        //    well past 2x `inactivity_timeout` (600ms > 260ms).
        {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(russh::server::run_stream(
                server_cfg.clone(),
                server_io,
                NoopServer,
            ));
            let client_cfg = Arc::new(russh::client::Config {
                keepalive_interval: None,
                inactivity_timeout: Some(Duration::from_millis(260)),
                ..Default::default()
            });
            let mut handle = russh::client::connect_stream(client_cfg, client_io, AcceptAnyHost)
                .await
                .expect("connect");
            assert!(
                handle.authenticate_none(SSH_USER).await.expect("auth").success(),
                "auth_none accepted"
            );
            let mut ch = handle.channel_open_session().await.expect("channel");
            let handle = Arc::new(handle);
            let (ka_task, mut ka_dead) = spawn_classic_keepalive(
                handle.clone(),
                Duration::from_millis(80),
                Duration::from_millis(250),
            );
            let idle = tokio::time::timeout(Duration::from_millis(600), async {
                tokio::select! {
                    m = ch.wait() => format!("channel closed unexpectedly: {m:?}"),
                    _ = &mut ka_dead => "keepalive falsely declared live peer dead".to_string(),
                }
            })
            .await;
            assert!(
                idle.is_err(),
                "idle session must stay alive past inactivity_timeout when classic keepalive runs: {idle:?}"
            );
            assert!(!handle.is_closed(), "handle must remain open while idle");
            ka_task.abort();
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            srv.abort();
        }

        // 2. Regression proof: without `spawn_classic_keepalive`, `inactivity_timeout`
        //    kills an idle session right after 260 ms.
        {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(russh::server::run_stream(
                server_cfg.clone(),
                server_io,
                NoopServer,
            ));
            let client_cfg = Arc::new(russh::client::Config {
                keepalive_interval: None,
                inactivity_timeout: Some(Duration::from_millis(260)),
                ..Default::default()
            });
            let mut handle = russh::client::connect_stream(client_cfg, client_io, AcceptAnyHost)
                .await
                .expect("connect");
            assert!(handle.authenticate_none(SSH_USER).await.expect("auth").success());
            let mut ch = handle.channel_open_session().await.expect("channel");
            let idle = tokio::time::timeout(Duration::from_millis(700), ch.wait()).await;
            assert!(
                matches!(idle, Ok(None) | Ok(Some(russh::ChannelMsg::Close))),
                "without classic keepalive, inactivity_timeout kills idle session; got {idle:?}"
            );
            srv.abort();
        }

        // 3. Dead/stalled peer detection: when the carrier silently blackholes all
        //    packets after auth (socket stays open, no FIN/RST), `ka_dead` fires
        //    within `interval + reply_timeout`.
        {
            struct FreezeIo<T> {
                inner: T,
                frozen: Arc<AtomicBool>,
            }
            impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FreezeIo<T> {
                fn poll_read(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                    buf: &mut tokio::io::ReadBuf<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    if self.frozen.load(Ordering::SeqCst) {
                        return std::task::Poll::Pending;
                    }
                    std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
                }
            }
            impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for FreezeIo<T> {
                fn poll_write(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                    buf: &[u8],
                ) -> std::task::Poll<std::io::Result<usize>> {
                    if self.frozen.load(Ordering::SeqCst) {
                        return std::task::Poll::Ready(Ok(buf.len()));
                    }
                    std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
                }
                fn poll_flush(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    if self.frozen.load(Ordering::SeqCst) {
                        return std::task::Poll::Ready(Ok(()));
                    }
                    std::pin::Pin::new(&mut self.inner).poll_flush(cx)
                }
                fn poll_shutdown(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
                }
            }

            let frozen = Arc::new(AtomicBool::new(false));
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let client_io = FreezeIo {
                inner: client_io,
                frozen: frozen.clone(),
            };
            let _srv = tokio::spawn(russh::server::run_stream(
                server_cfg,
                server_io,
                NoopServer,
            ));
            let client_cfg = Arc::new(russh::client::Config {
                keepalive_interval: None,
                inactivity_timeout: Some(Duration::from_secs(5)),
                ..Default::default()
            });
            let mut handle = russh::client::connect_stream(client_cfg, client_io, AcceptAnyHost)
                .await
                .expect("connect");
            assert!(handle.authenticate_none(SSH_USER).await.expect("auth").success());
            let _ch = handle.channel_open_session().await.expect("channel");
            let handle = Arc::new(handle);
            let (ka_task, ka_dead) = spawn_classic_keepalive(
                handle.clone(),
                Duration::from_millis(60),
                Duration::from_millis(180),
            );
            frozen.store(true, Ordering::SeqCst);
            assert!(
                tokio::time::timeout(Duration::from_secs(1), ka_dead)
                    .await
                    .is_ok(),
                "classic keepalive must signal dead peer promptly once carrier blackholes"
            );
            ka_task.abort();
        }
    }

    #[test]
    fn fr141_open_outcome_never_falls_back_after_unknown_or_denied() {
        let unsupported = OpenOutcome::Unsupported;
        assert!(open_outcome_allows_classic_fallback(&unsupported));

        let proto = classify_open_refusal(&RefuseReason::UnsupportedProto { server_max: 0 });
        assert_eq!(proto, OpenOutcome::Unsupported);
        assert!(open_outcome_allows_classic_fallback(&proto));

        let disabled = classify_open_refusal(&RefuseReason::Policy {
            detail: "resumable SSH is disabled by policy on this device".into(),
        });
        assert!(matches!(disabled, OpenOutcome::RejectedBeforeSpawn(_)));
        assert!(open_outcome_allows_classic_fallback(&disabled));

        // Internal (e.g. spawn may have happened before failure) MUST NEVER fall back!
        let internal = classify_open_refusal(&RefuseReason::Internal {
            detail: "spawn host failed after fork".into(),
        });
        assert!(matches!(internal, OpenOutcome::OutcomeUnknown(_)));
        assert!(!open_outcome_allows_classic_fallback(&internal));

        // Consent denied / Revoked MUST NEVER fall back!
        let consent = classify_open_refusal(&RefuseReason::Policy {
            detail: "operator consent denied".into(),
        });
        assert!(matches!(consent, OpenOutcome::DeniedOrRevoked(_)));
        assert!(!open_outcome_allows_classic_fallback(&consent));

        let revoked = classify_open_refusal(&RefuseReason::Revoked {
            detail: "session revoked by administrator".into(),
        });
        assert!(matches!(revoked, OpenOutcome::DeniedOrRevoked(_)));
        assert!(!open_outcome_allows_classic_fallback(&revoked));
    }

    #[test]
    fn fr141_reconcile_attached_advances_gap_bytes_for_suspect_dial_and_reconnect() {
        let sid = SessionId::generate();
        let mut stored = StoredSession {
            sid,
            device: "dev-a".into(),
            address: "100.64.0.1".into(),
            port: 2222,
            socks_port: None,
            host_pubkey: "k".into(),
            session_privkey_openssh: "s".into(),
            resume_secret_hex: "00".repeat(32),
            created_ms: 1,
            deadline_ms: 100_000,
            last_rx: 1000,
            c2s_next: 50,
            tenant_id: None,
            user_id: None,
            agent_id: None,
            requested_user: None,
            name: None,
            tags: Vec::new(),
            ttl: None,
            protocol_v2: false,
            attach_epoch: 0,
        };
        let mut c2s = C2sClientQueue::new(65536);
        assert!(c2s.push(b"abc").is_some());
        let mut cold_resume = false;
        let mut last_acked_rx = 1000u64;
        let attached = AttachedFrame {
            server_proof: [0u8; 32],
            replay: ReplayKind::Bytes,
            gap_bytes: 500,
            c2s_acked: 3,
        };
        let notice = reconcile_attached_offsets(
            &mut stored,
            &mut c2s,
            &mut cold_resume,
            &mut last_acked_rx,
            &attached,
            false,
        );
        assert!(notice.is_some());
        // Must advance BOTH stored.last_rx and last_acked_rx past gap_bytes so the
        // first replayed Data chunk never loops back to Reconnecting!
        assert_eq!(stored.last_rx, 1500);
        assert_eq!(last_acked_rx, 1500);
        assert_eq!(c2s.buffered_len(), 0);
    }

    #[test]
    fn v2_srtt_keepalive_scales_cleanly_for_high_rtt_links_without_false_drops() {
        let mut low = SrttKeepaliveState::new();
        for _ in 0..8 {
            low.record_rtt_ms(20);
        }
        assert_eq!(low.ping_interval(), Duration::from_secs(2));
        assert_eq!(low.suspect_after(), Duration::from_secs(6));
        assert_eq!(low.hard_drop_after(), Duration::from_secs(20));

        // 600ms RTT link (e.g. transoceanic DERP): suspect & hard-drop scale cleanly above RTT!
        let mut med = SrttKeepaliveState::new();
        for _ in 0..8 {
            med.record_rtt_ms(600);
        }
        assert!(med.suspect_after() >= Duration::from_secs(6));
        assert!(med.hard_drop_after() >= Duration::from_secs(20));

        // 1500ms RTT link with jitter: never falsely drops!
        let mut high = SrttKeepaliveState::new();
        for rtt in [1200, 1500, 1400, 1600, 1500, 1550] {
            high.record_rtt_ms(rtt);
        }
        assert!(high.suspect_after() >= Duration::from_secs(8));
        assert!(high.hard_drop_after() >= Duration::from_secs(20));
        assert!(high.hard_drop_after() > high.suspect_after());
        assert!(!auth_reject_should_delete_local_record());
    }

    #[test]
    fn v2_reconcile_attached_uses_exact_absolute_replay_base_seq() {
        let mut stored = StoredSession {
            sid: SessionId::generate(),
            device: "dev-v2".into(),
            address: "100.64.0.9".into(),
            port: 2222,
            socks_port: None,
            host_pubkey: "k".into(),
            session_privkey_openssh: "s".into(),
            resume_secret_hex: "11".repeat(32),
            created_ms: 1,
            deadline_ms: u64::MAX,
            last_rx: 2_000,
            c2s_next: 10,
            tenant_id: None,
            user_id: None,
            agent_id: None,
            requested_user: Some("alice".into()),
            name: Some("gpu-train".into()),
            tags: vec!["ml".into()],
            ttl: Some(SessionTtl::Forever),
            protocol_v2: true,
            attach_epoch: 2,
        };
        assert!(!stored.is_expired());
        assert_eq!(stored.ssh_username(), "alice");

        let mut c2s = C2sClientQueue::new(65536);
        let mut cold_resume = false;
        let mut last_acked_rx = 2_000u64;
        let attached = AttachedFrame {
            server_proof: [0u8; 32],
            replay: ReplayKind::Bytes,
            gap_bytes: 999_999, // ignored when absolute replay_base_seq_v2 is present!
            c2s_acked: 0,
        };
        let notice = reconcile_attached_offsets_v2(
            &mut stored,
            &mut c2s,
            &mut cold_resume,
            &mut last_acked_rx,
            &attached,
            Some(2_750),
            false,
        );
        assert!(notice.is_some());
        assert!(notice.unwrap().contains("750"));
        assert_eq!(stored.last_rx, 2_750);
        assert_eq!(last_acked_rx, 2_750);
    }

    #[tokio::test]
    async fn fr141_reverse_forward_routes_distinct_dynamic_ports_to_exact_targets() {
        use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_tagged_target(tag: &'static [u8]) -> (u16, JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let task = tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let _ = s.write_all(tag).await;
                    let _ = s.shutdown().await;
                }
            });
            (port, task)
        }

        struct ReverseMockServer {
            next_port: Arc<AtomicU32>,
            deny_forwards: bool,
            handle_tx: tokio::sync::mpsc::UnboundedSender<russh::server::Handle>,
        }
        impl russh::server::Handler for ReverseMockServer {
            type Error = russh::Error;

            async fn auth_none(
                &mut self,
                _user: &str,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                Ok(russh::server::Auth::Accept)
            }

            async fn tcpip_forward(
                &mut self,
                _address: &str,
                port: &mut u32,
                session: &mut russh::server::Session,
            ) -> std::result::Result<bool, Self::Error> {
                if self.deny_forwards {
                    return Ok(false);
                }
                if *port == 0 {
                    *port = self.next_port.fetch_add(1, AtomicOrdering::SeqCst);
                }
                let _ = self.handle_tx.send(session.handle());
                Ok(true)
            }
        }

        let (target1_port, t1_task) = spawn_tagged_target(b"TARGET_ONE").await;
        let (target2_port, t2_task) = spawn_tagged_target(b"TARGET_TWO").await;

        let host_key = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[11u8; 32]));
        let server_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (handle_tx, mut handle_rx) = tokio::sync::mpsc::unbounded_channel();
        let srv = tokio::spawn(russh::server::run_stream(
            server_cfg.clone(),
            server_io,
            ReverseMockServer {
                next_port: Arc::new(AtomicU32::new(41001)),
                deny_forwards: false,
                handle_tx,
            },
        ));

        let remote_forwards = Arc::new(std::sync::RwLock::new(Vec::new()));
        let client_cfg = Arc::new(ssh_client_config());
        let mut handle = russh::client::connect_stream(
            client_cfg,
            client_io,
            PinnedHostKey {
                expected: PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[11u8; 32]))
                    .public_key()
                    .clone(),
                mismatch: Arc::new(AtomicBool::new(false)),
                allow_agent_forward: false,
                remote_forwards: remote_forwards.clone(),
            },
        )
        .await
        .expect("connect");
        assert!(handle.authenticate_none(SSH_USER).await.unwrap().success());

        let specs = vec![
            ResumeForwardSpec::Remote {
                bind_addr: "127.0.0.1".into(),
                bind_port: 0,
                target_host: "127.0.0.1".into(),
                target_port: target1_port,
            },
            ResumeForwardSpec::Remote {
                bind_addr: "127.0.0.1".into(),
                bind_port: 0,
                target_host: "127.0.0.1".into(),
                target_port: target2_port,
            },
        ];
        let active = setup_remote_forwards(&handle, &specs, &remote_forwards)
            .await
            .expect("setup two -R 0 forwards");
        assert_eq!(active.len(), 2);
        assert_eq!(active[0].assigned_port, 41001);
        assert_eq!(active[1].assigned_port, 41002);

        let srv_handle = handle_rx.recv().await.expect("server handle");

        // Port 41001 -> strictly target 1
        let ch1 = srv_handle
            .channel_open_forwarded_tcpip("127.0.0.1", 41001, "127.0.0.1", 55001)
            .await
            .expect("open forwarded_tcpip for 41001");
        let mut buf1 = Vec::new();
        ch1.into_stream().read_to_end(&mut buf1).await.unwrap();
        assert_eq!(buf1, b"TARGET_ONE");

        // Port 41002 -> strictly target 2
        let ch2 = srv_handle
            .channel_open_forwarded_tcpip("127.0.0.1", 41002, "127.0.0.1", 55002)
            .await
            .expect("open forwarded_tcpip for 41002");
        let mut buf2 = Vec::new();
        ch2.into_stream().read_to_end(&mut buf2).await.unwrap();
        assert_eq!(buf2, b"TARGET_TWO");

        // Unassigned port or mismatched bind address must be rejected!
        assert!(
            srv_handle
                .channel_open_forwarded_tcpip("127.0.0.1", 49999, "127.0.0.1", 55003)
                .await
                .is_err(),
            "unknown port must be rejected even when requested_port was 0"
        );
        assert!(
            srv_handle
                .channel_open_forwarded_tcpip("10.0.0.99", 41001, "127.0.0.1", 55004)
                .await
                .is_err(),
            "mismatched bind address must be rejected"
        );

        // Verify wildcard / localhost matching logic explicitly.
        let wildcard_forwards = vec![ActiveRemoteForward {
            raw_bind_addr: "0.0.0.0".into(),
            canonical_bind_addr: canonicalize_forward_bind_addr(""),
            assigned_port: 42000,
            target_host: "127.0.0.1".into(),
            target_port: 9001,
        }];
        assert_eq!(
            match_remote_forward_target(&wildcard_forwards, "", 42000),
            Some(("127.0.0.1".into(), 9001))
        );
        assert_eq!(
            match_remote_forward_target(&wildcard_forwards, "0.0.0.0", 42000),
            Some(("127.0.0.1".into(), 9001))
        );
        assert_eq!(
            match_remote_forward_target(&wildcard_forwards, "localhost", 42000),
            Some(("127.0.0.1".into(), 9001))
        );

        // Verify setup_remote_forwards propagates server refusal errors instead of discarding them.
        let (c_io2, s_io2) = tokio::io::duplex(64 * 1024);
        let (htx2, _) = tokio::sync::mpsc::unbounded_channel();
        let srv2 = tokio::spawn(russh::server::run_stream(
            server_cfg,
            s_io2,
            ReverseMockServer {
                next_port: Arc::new(AtomicU32::new(41001)),
                deny_forwards: true,
                handle_tx: htx2,
            },
        ));
        let rf2 = Arc::new(std::sync::RwLock::new(Vec::new()));
        let mut h2 = russh::client::connect_stream(
            Arc::new(ssh_client_config()),
            c_io2,
            PinnedHostKey {
                expected: PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[11u8; 32]))
                    .public_key()
                    .clone(),
                mismatch: Arc::new(AtomicBool::new(false)),
                allow_agent_forward: false,
                remote_forwards: rf2.clone(),
            },
        )
        .await
        .unwrap();
        assert!(h2.authenticate_none(SSH_USER).await.unwrap().success());
        assert!(
            setup_remote_forwards(&h2, &specs, &rf2).await.is_err(),
            "denied tcpip_forward must propagate setup error"
        );

        let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "").await;
        let _ = h2.disconnect(russh::Disconnect::ByApplication, "", "").await;
        srv.abort();
        srv2.abort();
        t1_task.abort();
        t2_task.abort();
    }

    #[tokio::test]
    async fn fr141_resume_only_reconnect_closes_local_listeners_and_surfaces_warning() {
        struct NoopServer;
        impl russh::server::Handler for NoopServer {
            type Error = russh::Error;
            async fn auth_none(
                &mut self,
                _user: &str,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                Ok(russh::server::Auth::Accept)
            }
        }
        let host_key = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[13u8; 32]));
        let server_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(russh::server::run_stream(server_cfg, s_io, NoopServer));
        let rf = Arc::new(std::sync::RwLock::new(vec![ActiveRemoteForward {
            raw_bind_addr: "127.0.0.1".into(),
            canonical_bind_addr: "127.0.0.1".into(),
            assigned_port: 41005,
            target_host: "127.0.0.1".into(),
            target_port: 8005,
        }]));
        let mut h = russh::client::connect_stream(
            Arc::new(ssh_client_config()),
            c_io,
            PinnedHostKey {
                expected: PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[13u8; 32]))
                    .public_key()
                    .clone(),
                mismatch: Arc::new(AtomicBool::new(false)),
                allow_agent_forward: false,
                remote_forwards: rf.clone(),
            },
        )
        .await
        .unwrap();
        assert!(h.authenticate_none(SSH_USER).await.unwrap().success());
        let h = Arc::new(h);

        // Pick an ephemeral free port, drop listener, then bind via start_local_forward_listeners.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let ctrl = ActiveForwardControl::new(h.clone(), rf.clone());
        let tasks = start_local_forward_listeners(
            ctrl.clone(),
            &[ResumeForwardSpec::Local {
                bind_addr: "127.0.0.1".into(),
                bind_port: port,
                target_host: "127.0.0.1".into(),
                target_port: 9999,
            }],
        )
        .await
        .expect("bind local forward");
        assert_eq!(tasks.len(), 1);
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok());

        let mut overlay_visible = false;
        let mut forwarding_paused_until = None;
        let shadow_vt = VtScreenTracker::new(80, 24, 0);
        let title_pushed = Arc::new(AtomicBool::new(false));
        let notice = pause_forwards_on_resume_only(
            &ctrl,
            "dev-a",
            &mut forwarding_paused_until,
            &mut overlay_visible,
            &shadow_vt,
            &title_pushed,
            80,
            false,
        )
        .await
        .expect("must emit visible forwarding-paused warning on first resume-only reconnect");
        assert!(notice.contains("forwarding paused/unavailable on resume-only reconnect"));
        assert!(forwarding_paused_until.is_some());
        assert!(ctrl.handle.read().await.is_none());
        assert!(rf.read().unwrap().is_empty());

        // Listener task exits immediately and closes the listening socket.
        tokio::time::timeout(Duration::from_secs(2), &mut tasks.into_iter().next().unwrap())
            .await
            .expect("local listener task must stop cleanly")
            .unwrap();
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err(),
            "paused local forward port must be closed rather than accepting and hanging"
        );

        let _ = h.disconnect(russh::Disconnect::ByApplication, "", "").await;
        srv.abort();
    }

    #[tokio::test]
    async fn v2_non_attaching_mgmt_kill_rpc_verifies_termination_without_attaching() {
        use meshharbor_node_core::pty_resume::frame::HelloFrame;
        use meshharbor_node_core::pty_resume::v2::types::PROTO_VERSION_V2;
        use std::sync::atomic::AtomicBool;

        struct MockV2MgmtServer {
            attach_seen: Arc<AtomicBool>,
            kill_seen: Arc<AtomicBool>,
            expected_sid: SessionId,
            decoders: std::collections::HashMap<russh::ChannelId, FrameDecoder>,
        }

        impl russh::server::Handler for MockV2MgmtServer {
            type Error = russh::Error;

            async fn auth_none(
                &mut self,
                _user: &str,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                Ok(russh::server::Auth::Accept)
            }

            async fn channel_open_session(
                &mut self,
                _channel: russh::Channel<russh::server::Msg>,
                reply: russh::server::ChannelOpenHandle,
                _session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                reply.accept().await;
                Ok(())
            }

            async fn subsystem_request(
                &mut self,
                channel: russh::ChannelId,
                name: &str,
                session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                if name != SUBSYSTEM_NAME_V2 {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                session.channel_success(channel)?;
                self.decoders.insert(channel, FrameDecoder::new());
                let hello = WireFrame::Hello(HelloFrame {
                    proto_max: PROTO_VERSION_V2,
                    server_nonce: [0x55; 32],
                    caps: vec!["v2".into(), "mgmt".into()],
                })
                .encode()
                .unwrap();
                session.data(channel, hello)?;
                Ok(())
            }

            async fn data(
                &mut self,
                channel: russh::ChannelId,
                data: &[u8],
                session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                let dec = self.decoders.entry(channel).or_default();
                dec.push(data);
                while let Ok(Some((ty, body))) = dec.next_raw() {
                    if ty == WIRE_V2_ATTACH {
                        self.attach_seen.store(true, Ordering::SeqCst);
                    }
                    if ty == WIRE_V2_MGMT_REQ {
                        let req: MgmtRequestV2 = serde_json::from_slice(&body).unwrap();
                        if let MgmtRequestV2::Kill { session_id, force } = req {
                            assert_eq!(session_id, self.expected_sid);
                            assert!(force);
                            self.kill_seen.store(true, Ordering::SeqCst);
                            let resp = MgmtResponseV2 {
                                ok: true,
                                error: None,
                                sessions: Vec::new(),
                                session: None,
                                output: None,
                                killed_verified: Some(true),
                                warnings: Vec::new(),
                                doctor: None,
                            };
                            let raw =
                                encode_raw(WIRE_V2_MGMT_RESP, &serde_json::to_vec(&resp).unwrap())
                                    .unwrap();
                            session.data(channel, raw)?;
                        }
                    }
                }
                Ok(())
            }
        }

        let sid = SessionId::generate();
        let attach_seen = Arc::new(AtomicBool::new(false));
        let kill_seen = Arc::new(AtomicBool::new(false));
        let host_key = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[21u8; 32]));
        let expected_pub = host_key.public_key().clone();
        let server_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(russh::server::run_stream(
            server_cfg,
            s_io,
            MockV2MgmtServer {
                attach_seen: attach_seen.clone(),
                kill_seen: kill_seen.clone(),
                expected_sid: sid,
                decoders: std::collections::HashMap::new(),
            },
        ));
        let mut handle = russh::client::connect_stream(
            Arc::new(ssh_client_config()),
            c_io,
            PinnedHostKey {
                expected: expected_pub,
                mismatch: Arc::new(AtomicBool::new(false)),
                allow_agent_forward: false,
                remote_forwards: Arc::new(std::sync::RwLock::new(Vec::new())),
            },
        )
        .await
        .unwrap();
        assert!(handle.authenticate_none("alice").await.unwrap().success());

        let resp = send_v2_mgmt_on_handle(
            handle,
            &MgmtRequestV2::Kill {
                session_id: sid,
                force: true,
            },
        )
        .await
        .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.killed_verified, Some(true));
        assert!(kill_seen.load(Ordering::SeqCst));
        assert!(
            !attach_seen.load(Ordering::SeqCst),
            "v2 Kill RPC MUST NOT send Attach or steal active controller"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn v2_open_candidate_id_enables_clean_first_mbb_reconnect_and_busy_preserves_creds() {
        use meshharbor_node_core::pty_resume::{
            ExitStatusInfo, PersistStatus,
            frame::HelloFrame,
            proof::compute_server_proof,
            v2::types::{PROTO_VERSION_V2, PersistenceClass, SessionMetadataV2, SessionStateV2},
        };
        use meshharbor_remote_control::stream_v2::{
            AttachmentEpoch, AttachmentFence, CandidateAction, StreamRole,
        };

        // 1. Policy invariants: refusal responses NEVER erase the user's last
        //    local legacy credential (records are marked unavailable instead).
        assert!(!refuse_reason_should_delete_local_record(&RefuseReason::Busy {
            detail: "active controller".into()
        }));
        assert!(!refuse_reason_should_delete_local_record(&RefuseReason::Internal {
            detail: "transient".into()
        }));
        assert!(!refuse_reason_should_delete_local_record(
            &RefuseReason::UnknownSession
        ));
        assert!(!refuse_reason_should_delete_local_record(
            &RefuseReason::Ended {
                status: ExitStatusInfo::from_code(0)
            }
        ));
        assert!(!refuse_reason_should_delete_local_record(&RefuseReason::Revoked {
            detail: "admin".into()
        }));

        // 2. Real russh v2 Open -> OpenedV2(candidate_id) -> first MBB AttachRequestV2 while
        //    incumbent Open channel is still active!
        let sid = SessionId::generate();
        let resume_secret = [0x44u8; 32];
        let server_bound_cand = [0x7Au8; 16];
        let server_nonce = [0x51u8; 32];
        let fence = Arc::new(std::sync::Mutex::new(AttachmentFence::new()));
        let busy_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let sample_meta = SessionMetadataV2 {
            session_id: sid,
            name: Some("mbb-test".into()),
            tags: Vec::new(),
            host_agent_id: "agent-1".into(),
            host_name: "box-1".into(),
            org_id: "org-1".into(),
            principal: "alice".into(),
            run_as_user: "alice".into(),
            cwd: None,
            fg_process: None,
            fg_cmdline: None,
            shell_or_cmd: None,
            title: None,
            state: SessionStateV2::Active,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: Some(CarrierKind::StreamV2Ssh),
            created_ms: 1,
            last_attached_ms: 1,
            last_detached_ms: None,
            last_output_ms: 1,
            ttl: SessionTtl::default(),
            expires_at_ms: None,
            attached_clients: 1,
            watcher_clients: 0,
            s2c_head: 0,
            c2s_acked: 0,
            ring_bytes: 1024 * 1024,
            exit_status: None,
            revision: 1,
            host_key_fp: "fp".into(),
            open_request_id: None,
        };

        struct MockMbbV2Server {
            sid: SessionId,
            resume_secret: [u8; 32],
            server_bound_cand: [u8; 16],
            server_nonce: [u8; 32],
            meta: SessionMetadataV2,
            fence: Arc<std::sync::Mutex<AttachmentFence>>,
            busy_count: Arc<std::sync::atomic::AtomicUsize>,
            decoders: std::collections::HashMap<russh::ChannelId, FrameDecoder>,
        }

        impl russh::server::Handler for MockMbbV2Server {
            type Error = russh::Error;

            async fn auth_none(
                &mut self,
                _user: &str,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                Ok(russh::server::Auth::Accept)
            }

            async fn channel_open_session(
                &mut self,
                _channel: russh::Channel<russh::server::Msg>,
                reply: russh::server::ChannelOpenHandle,
                _session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                reply.accept().await;
                Ok(())
            }

            async fn subsystem_request(
                &mut self,
                channel: russh::ChannelId,
                name: &str,
                session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                if name != SUBSYSTEM_NAME_V2 {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                session.channel_success(channel)?;
                self.decoders.insert(channel, FrameDecoder::new());
                let hello = WireFrame::Hello(HelloFrame {
                    proto_max: PROTO_VERSION_V2,
                    server_nonce: self.server_nonce,
                    caps: vec!["v2".into()],
                })
                .encode()
                .unwrap();
                session.data(channel, hello)?;
                Ok(())
            }

            async fn data(
                &mut self,
                channel: russh::ChannelId,
                data: &[u8],
                session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                let dec = self.decoders.entry(channel).or_default();
                dec.push(data);
                while let Ok(Some((ty, body))) = dec.next_raw() {
                    if ty == WIRE_V2_OPEN {
                        let _req: OpenRequestV2 = serde_json::from_slice(&body).unwrap();
                        let mut f = self.fence.lock().unwrap();
                        let act = f
                            .stage_candidate(
                                self.server_bound_cand,
                                AttachmentEpoch::new(1),
                                StreamRole::Active,
                            )
                            .unwrap();
                        assert!(matches!(act, CandidateAction::FreshStaged { .. }));
                        let ep = f.promote_candidate(self.server_bound_cand).unwrap();
                        let opened = OpenedV2 {
                            session_id: self.sid,
                            resume_secret: self.resume_secret,
                            persist: PersistStatus::survives(),
                            meta: self.meta.clone(),
                            epoch: ep.value(),
                            ring_bytes: 1024 * 1024,
                            detached_count_on_host: 0,
                            warnings: Vec::new(),
                            candidate_id: Some(self.server_bound_cand),
                        };
                        let raw =
                            encode_raw(WIRE_V2_OPENED, &serde_json::to_vec(&opened).unwrap())
                                .unwrap();
                        session.data(channel, raw)?;
                    } else if ty == WIRE_V2_ATTACH {
                        let req: AttachRequestV2 = serde_json::from_slice(&body).unwrap();
                        let mut f = self.fence.lock().unwrap();
                        match f.stage_candidate(
                            req.candidate_id,
                            AttachmentEpoch::new(req.epoch),
                            StreamRole::Active,
                        ) {
                            Ok(CandidateAction::SameOwnerStaged { .. }) => {
                                let ep = f.promote_candidate(req.candidate_id).unwrap();
                                let proof = compute_server_proof(
                                    &self.resume_secret,
                                    &self.sid,
                                    &req.client_nonce,
                                    &self.server_nonce,
                                );
                                let attached = AttachedV2 {
                                    server_proof: proof,
                                    replay: ReplayKind::Bytes,
                                    replay_base_seq: 0,
                                    gap_bytes: 0,
                                    c2s_acked: 0,
                                    epoch: ep.value(),
                                    meta: self.meta.clone(),
                                    warnings: Vec::new(),
                                };
                                let raw = encode_raw(
                                    WIRE_V2_ATTACHED,
                                    &serde_json::to_vec(&attached).unwrap(),
                                )
                                .unwrap();
                                session.data(channel, raw)?;
                            }
                            Err(_) => {
                                self.busy_count.fetch_add(1, Ordering::SeqCst);
                                let raw = WireFrame::Refused(RefuseReason::Busy {
                                    detail: "active controller".into(),
                                })
                                .encode()
                                .unwrap();
                                session.data(channel, raw)?;
                            }
                            Ok(other) => panic!("unexpected fence action: {other:?}"),
                        }
                    }
                }
                Ok(())
            }
        }

        let host_key = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[29u8; 32]));
        let expected_pub = host_key.public_key().clone();
        let server_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(russh::server::run_stream(
            server_cfg,
            s_io,
            MockMbbV2Server {
                sid,
                resume_secret,
                server_bound_cand,
                server_nonce,
                meta: sample_meta,
                fence: fence.clone(),
                busy_count: busy_count.clone(),
                decoders: std::collections::HashMap::new(),
            },
        ));
        let mut handle = russh::client::connect_stream(
            Arc::new(ssh_client_config()),
            c_io,
            PinnedHostKey {
                expected: expected_pub,
                mismatch: Arc::new(AtomicBool::new(false)),
                allow_agent_forward: false,
                remote_forwards: Arc::new(std::sync::RwLock::new(Vec::new())),
            },
        )
        .await
        .unwrap();
        assert!(handle.authenticate_none("alice").await.unwrap().success());

        // Channel 1: fresh v2 Open.
        let mut ch1 = handle.channel_open_session().await.unwrap();
        ch1.request_subsystem(true, SUBSYSTEM_NAME_V2).await.unwrap();
        assert!(wait_subsystem_accepted(&mut ch1).await);
        let mut dec1 = FrameDecoder::new();
        assert!(matches!(
            read_wire_from_channel(&mut ch1, &mut dec1, Duration::from_secs(2))
                .await
                .unwrap(),
            Some(WireFrame::Hello(_))
        ));
        let open_req = OpenRequestV2 {
            session_id: None,
            open_request_id: Some(SessionId::generate()),
            mode: SessionMode::Pty,
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            xpixel: 0,
            ypixel: 0,
            command: None,
            env: Vec::new(),
            name: Some("mbb-test".into()),
            tags: Vec::new(),
            ttl: None,
            desired_carrier: None,
            client_nonce: [0x12u8; 32],
            record_opt_out: false,
            notify_enabled: None,
        };
        send_raw_json_to_channel(&ch1, WIRE_V2_OPEN, &open_req)
            .await
            .unwrap();
        let (ty, body) = read_raw_from_channel(&mut ch1, &mut dec1, Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ty, WIRE_V2_OPENED);
        let opened: OpenedV2 = serde_json::from_slice(&body).unwrap();
        let stable_cand = resolve_initial_candidate_id(opened.candidate_id);
        assert_eq!(stable_cand, server_bound_cand);

        // Channel 2 (while Channel 1 is STILL open!): first MBB reconnect with `stable_cand`.
        let mut ch2 = handle.channel_open_session().await.unwrap();
        ch2.request_subsystem(true, SUBSYSTEM_NAME_V2).await.unwrap();
        assert!(wait_subsystem_accepted(&mut ch2).await);
        let mut dec2 = FrameDecoder::new();
        assert!(matches!(
            read_wire_from_channel(&mut ch2, &mut dec2, Duration::from_secs(2))
                .await
                .unwrap(),
            Some(WireFrame::Hello(_))
        ));
        let attach_req = AttachRequestV2 {
            session_id: opened.session_id,
            client_nonce: [0x23u8; 32],
            proof: [0u8; 32],
            role: AttachRole::Controller,
            epoch: opened.epoch + 1,
            candidate_id: stable_cand,
            last_rx: 0,
            last_rx_stderr: 0,
            c2s_next: 0,
            cols: 80,
            rows: 24,
            xpixel: 0,
            ypixel: 0,
        };
        send_raw_json_to_channel(&ch2, WIRE_V2_ATTACH, &attach_req)
            .await
            .unwrap();
        let (ty2, body2) = read_raw_from_channel(&mut ch2, &mut dec2, Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ty2, WIRE_V2_ATTACHED,
            "first make-before-break reconnect must succeed cleanly without Busy"
        );
        let a2: AttachedV2 = serde_json::from_slice(&body2).unwrap();
        assert_eq!(a2.epoch, 2);
        assert_eq!(busy_count.load(Ordering::SeqCst), 0);

        // Channel 3: a foreign candidate_id DOES receive Refused(Busy), which must NOT delete creds!
        let mut ch3 = handle.channel_open_session().await.unwrap();
        ch3.request_subsystem(true, SUBSYSTEM_NAME_V2).await.unwrap();
        assert!(wait_subsystem_accepted(&mut ch3).await);
        let mut dec3 = FrameDecoder::new();
        let _ = read_wire_from_channel(&mut ch3, &mut dec3, Duration::from_secs(2)).await;
        let foreign_req = AttachRequestV2 {
            candidate_id: [0xFEu8; 16],
            epoch: 3,
            ..attach_req
        };
        send_raw_json_to_channel(&ch3, WIRE_V2_ATTACH, &foreign_req)
            .await
            .unwrap();
        let (ty3, body3) = read_raw_from_channel(&mut ch3, &mut dec3, Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        let refused = WireFrame::decode_parts(ty3, &body3).unwrap();
        match refused {
            WireFrame::Refused(reason @ RefuseReason::Busy { .. }) => {
                assert!(!refuse_reason_should_delete_local_record(&reason));
            }
            other => panic!("expected Refused(Busy), got {other:?}"),
        }
        assert_eq!(busy_count.load(Ordering::SeqCst), 1);

        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        srv.abort();
    }

    #[tokio::test]
    async fn notify_policy_toggle_persists_authoritatively_and_preserves_state_on_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sid = uuid::Uuid::new_v4();
        let seen_bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_srv = std::sync::Arc::clone(&seen_bodies);

        let srv = tokio::spawn(async move {
            for idx in 0..3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = raw.split_once("\r\n\r\n")
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(body_str)
                {
                    seen_srv.lock().unwrap().push(val);
                }
                let (status, body) = match idx {
                    0 => ("200 OK", r#"{"ok":true,"status":"ok"}"#.to_string()),
                    1 => (
                        "200 OK",
                        r#"{"ok":false,"status":"failed","message":"target host offline"}"#
                            .to_string(),
                    ),
                    _ => ("200 OK", r#"{"ok":true,"status":"ok"}"#.to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let cp = crate::ssh_session::api::ControlPlaneClient::new(
            format!("http://127.0.0.1:{port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();

        let mut notify_enabled = true;
        // 1. Disabling sends explicit `notify_disabled: true` (NEVER `notify_min_secs: 0`).
        let next = persist_notify_policy_toggle(&cp, sid, notify_enabled)
            .await
            .unwrap();
        notify_enabled = next;
        assert!(!notify_enabled);

        // 2. Rejected persistence returns Err and leaves local notify_enabled unchanged!
        let err = persist_notify_policy_toggle(&cp, sid, notify_enabled)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("target host offline"));
        assert!(!notify_enabled, "local notify_enabled MUST remain unchanged on persistence error");

        // 3. Re-enabling sends explicit `notify_disabled: false`, `notify_min_secs: 60`, `notify_on_nonzero: true`.
        let re_enabled = persist_notify_policy_toggle(&cp, sid, notify_enabled)
            .await
            .unwrap();
        notify_enabled = re_enabled;
        assert!(notify_enabled);

        srv.await.unwrap();
        let bodies = seen_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 3);
        assert_eq!(bodies[0]["action"], "notify_policy");
        assert_eq!(bodies[0]["notify_disabled"], true);
        assert_eq!(bodies[0]["notify_min_secs"], 60);
        assert_eq!(bodies[0]["notify_on_nonzero"], false);
        assert_eq!(bodies[1]["action"], "notify_policy");
        assert_eq!(bodies[1]["notify_disabled"], false);
        assert_eq!(bodies[1]["notify_min_secs"], 60);
        assert_eq!(bodies[1]["notify_on_nonzero"], true);
        assert_eq!(bodies[2]["action"], "notify_policy");
        assert_eq!(bodies[2]["notify_disabled"], false);
        assert_eq!(bodies[2]["notify_min_secs"], 60);
        assert_eq!(bodies[2]["notify_on_nonzero"], true);
    }
}
