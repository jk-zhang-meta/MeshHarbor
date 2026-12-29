// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Local Quick Drop Manager (`GET/PUT /api/local/quick-drop/config`,
//! `GET /api/local/quick-drop/status/{transfer_id}`, `POST /api/local/quick-drop/{send,respond,cancel}`).
//!
//! Security & reliability invariants:
//! - Receiver safety via `meshharbor_node_core::quick_drop::DropReceiveSession`:
//!   strict filename sanitization, symlink-escape confinement, atomic no-replace collision-safe
//!   promotion (never overwrites), `<= 512 MiB` file / `<= 512 KiB` text hard caps, exact
//!   declared-vs-actual byte equality, mandatory 64-hex SHA-256 verification, and startup
//!   reclamation of abandoned `.part` files.
//! - Bounds encoded Base64 length BEFORE decoding; keeps `inline_bytes` ownership until disk
//!   commit succeeds; enforces explicit state transitions; uses UTF-8-safe transfer ID prefixes.
//! - **P1-R4-04**: Consent-required `> 4 MiB` outgoing transfers retain `PendingChunkedSend`
//!   metadata (including an atomic `started: AtomicBool`) and launch the chunked sender worker
//!   **exactly once** via `compare_exchange(false, true)` upon receiver acceptance.
//! - **P1-R4-05**: Relay delivery/transport failures NEVER return false `Ok(Queued)`; they
//!   transition the outgoing transfer to `Failed` with an error message and return `Err(Relay)`.
//! - **P1-R4-06**: When `incoming` reaches the 64-entry cap, ONLY oldest terminal entries
//!   (`Completed | Failed | Rejected | Cancelled`) are evicted; if all 64 are active, new offers
//!   are rejected cleanly with `CapacityExceeded` (`capacity_exceeded`) before touching disk.
//! - **Audit A R4-P1-02**: Exposes `transfer_status(id)` for `GET /api/local/quick-drop/status/{id}`
//!   and publishes authoritative receiver transitions (`sending | completed | failed | rejected |
//!   cancelled`) back to `POST /api/account/quick-drop/relay`.
//! - **SOTA #1 (`MHQD1` Direct Overlay Binary Stream Fast-Path)**: Streams raw binary bytes
//!   directly over an authenticated overlay/loopback TCP stream (`100.64.x.x:<port>` / loopback)
//!   into `.part` with ZERO Base64 overhead, automatically falling back to the 2 MiB chunked JSON
//!   central relay when the direct peer endpoint is absent or unreachable.
//! - Outbound relay calls strictly use `meshharbor_node_core::http_client::builder()` (FR-135!).

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use meshharbor_node_core::quick_drop::{
    CrossAccountDropPolicy, DropReceiveSession, PendingDropRequest, QUICK_DROP_MAX_FILE_BYTES,
    QUICK_DROP_MAX_TEXT_BYTES, QuickDropCancelRequest, QuickDropConfig, QuickDropError,
    QuickDropKind, QuickDropRespondRequest, QuickDropSendRequest, QuickDropSendResponse,
    QuickDropStatus, reclaim_abandoned_part_files, requires_receiver_consent,
    requires_receiver_consent_for_transfer, sanitize_drop_filename,
    validate_download_dir_confinement, validate_sha256_hex,
};
use rand::RngCore;
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const CONFIG_FILE: &str = "quick-drop-config.json";
const MAX_PENDING_REQUESTS: usize = 64;
const INLINE_RELAY_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Raw chunk size for `> 4 MiB` chunked file transfers (2 MiB raw -> ~2.67 MiB Base64).
pub const CHUNKED_TRANSFER_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Minimum age before reclaiming abandoned `.mhdrop-*.part` files on startup.
const STARTUP_RECLAIM_MIN_AGE: Duration = Duration::from_secs(300);

/// Wire magic prefix for SOTA #1 HarborFabric Direct Binary Quick Drop streams (`0%` Base64).
pub const DIRECT_STREAM_MAGIC: &[u8; 5] = b"MHQD1";
/// Wire magic prefix for MeshHarbor 9.1.0 Universal Clipboard P2P Overlay direct binary pull streams
/// multiplexed onto the exact same `:19092` direct overlay listener (zero extra ports!).
pub const CLIPBOARD_PULL_MAGIC: &[u8; 5] = b"MHCB1";
/// Default TCP port for HarborFabric overlay Direct Binary Quick Drop streams.
pub const DEFAULT_DIRECT_PORT: u16 = 19092;
const DIRECT_HEADER_MAX_BYTES: usize = 16 * 1024;
const DIRECT_ACK_MAX_BYTES: usize = 8 * 1024;
const DIRECT_IO_CHUNK_BYTES: usize = 64 * 1024;
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);
const DIRECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Typed domain errors for accurate HTTP status mapping in `local_http_api.rs`.
#[derive(Debug, thiserror::Error)]
pub enum QuickDropMgrError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    PayloadTooLarge(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    CapacityExceeded(String),
    #[error("{0}")]
    Persistence(String),
    #[error("{0}")]
    Relay(String),
}

impl From<QuickDropError> for QuickDropMgrError {
    fn from(err: QuickDropError) -> Self {
        match err {
            QuickDropError::SizeExceedsLimit { .. } => Self::PayloadTooLarge(err.to_string()),
            QuickDropError::InvalidFilename(_)
            | QuickDropError::InvalidDirectory(_)
            | QuickDropError::SymlinkEscape(_)
            | QuickDropError::SizeMismatch { .. }
            | QuickDropError::MissingOrInvalidDigest
            | QuickDropError::DigestMismatch { .. } => Self::Validation(err.to_string()),
            QuickDropError::CollisionSpaceExhausted => Self::Conflict(err.to_string()),
            QuickDropError::AtomicPromotionUnsupported(_) | QuickDropError::Io(_) => {
                Self::Persistence(err.to_string())
            }
        }
    }
}

/// Live status view returned by `GET /api/local/quick-drop/status/{transfer_id}` (Audit A R4-P1-02).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropTransferStatusView {
    pub ok: bool,
    pub transfer_id: String,
    pub status: String,
    pub bytes_sent: u64,
    pub bytes_total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Peer endpoint descriptor for SOTA #1 HarborFabric Direct Binary Quick Drop streams.
#[derive(Debug, Clone)]
pub struct QuickDropDirectPeerEndpoint {
    pub addr: SocketAddr,
    pub auth_secret: String,
}

/// Lifecycle handle for a running `MHQD1` direct binary listener.
pub struct QuickDropDirectListenerHandle {
    local_addr: SocketAddr,
    cancel_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl QuickDropDirectListenerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&self) {
        let _ = self.cancel_tx.send(true);
    }

    pub async fn stop(mut self) {
        let _ = self.cancel_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}

impl Drop for QuickDropDirectListenerHandle {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DirectStreamOfferHeader {
    transfer_id: String,
    source_device_id: String,
    source_device_name: String,
    #[serde(default)]
    is_own_device: bool,
    file_name: String,
    bytes_total: u64,
    sha256: String,
    auth_token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DirectStreamAck {
    ok: bool,
    transfer_id: String,
    status: String,
    bytes_received: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Compute authenticated HMAC-SHA256 token binding `MHQD1` direct stream header fields.
pub fn compute_direct_auth_token(
    secret: &str,
    transfer_id: &str,
    sha256: &str,
    bytes_total: u64,
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let msg = format!(
        "MHQD1:{}:{}:{}",
        transfer_id.trim(),
        sha256.trim().to_ascii_lowercase(),
        bytes_total
    );
    hex::encode(hmac::sign(&key, msg.as_bytes()).as_ref())
}

/// Constant-time verification for `MHQD1` direct stream authentication tokens.
pub fn verify_direct_auth_token(
    secret: &str,
    transfer_id: &str,
    sha256: &str,
    bytes_total: u64,
    presented_hex: &str,
) -> bool {
    if secret.is_empty() {
        return false;
    }
    let expected = compute_direct_auth_token(secret, transfer_id, sha256, bytes_total);
    let presented = presented_hex.trim().to_ascii_lowercase();
    expected.len() == presented.len()
        && bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
}

/// Allow direct binary Quick Drop streams ONLY from loopback or HarborFabric overlay
/// addresses (`100.64.0.0/10` CGNAT overlay IPv4 or `fd72:6f6f:6d6c::/48` overlay IPv6).
pub fn is_allowed_direct_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return true;
            }
            let oct = v4.octets();
            oct[0] == 100 && (64..=127).contains(&oct[1])
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_allowed_direct_peer_ip(IpAddr::V4(v4));
            }
            if v6.is_loopback() {
                return true;
            }
            let seg = v6.segments();
            seg[0] == 0xfd72 && seg[1] == 0x6f6f && seg[2] == 0x6d6c
        }
    }
}

struct StoredIncomingPayload {
    /// Monotonic generation assigned on insertion so an older operation's disk-I/O error rollback
    /// can NEVER remove a newer reservation bearing the same `transfer_id` (`P1-R6-05`).
    reservation_gen: u64,
    request: PendingDropRequest,
    inline_bytes: Option<Vec<u8>>,
    receive_session: Option<DropReceiveSession>,
    next_chunk_index: u64,
    bytes_received: u64,
    saved_path: Option<PathBuf>,
    rejected: bool,
    error: Option<String>,
    /// Per-transfer signaling-authenticated direct `MHQD1` token (from signed offer or accept).
    authorized_direct_token: Option<String>,
}

impl StoredIncomingPayload {
    fn is_terminal(&self) -> bool {
        self.rejected
            || matches!(
                self.request.status,
                QuickDropStatus::Completed | QuickDropStatus::Failed | QuickDropStatus::Cancelled
            )
    }

    fn wire_status(&self) -> &'static str {
        if self.rejected {
            "rejected"
        } else {
            status_to_wire_str(self.request.status)
        }
    }
}

/// Retained source metadata for `> 4 MiB` consent-required file offers awaiting receiver accept (P1-R4-04).
#[derive(Clone)]
struct PendingChunkedSend {
    source_path: PathBuf,
    file_name: String,
    total_chunks: u64,
    declared_size: u64,
    sha256: String,
    target_device_id: String,
    started: Arc<AtomicBool>,
}

struct OutgoingTransferEntry {
    response: QuickDropSendResponse,
    bytes_sent: u64,
    rejected: bool,
    error: Option<String>,
    cancel_flag: Arc<AtomicBool>,
    pending_chunked: Option<PendingChunkedSend>,
    /// P1-R5-03: Receiver acceptance arrived over WS while the initial HTTP `offer` POST was in flight.
    early_accepted: bool,
    /// Optional direct endpoint + per-transfer token advertised by the receiver in its accept/sending signal.
    direct_override: Option<(SocketAddr, String)>,
}

impl OutgoingTransferEntry {
    fn is_terminal(&self) -> bool {
        self.rejected
            || matches!(
                self.response.status,
                QuickDropStatus::Completed | QuickDropStatus::Failed | QuickDropStatus::Cancelled
            )
    }

    fn wire_status(&self) -> &'static str {
        if self.rejected {
            "rejected"
        } else {
            status_to_wire_str(self.response.status)
        }
    }
}

struct QuickDropState {
    config: QuickDropConfig,
    incoming: HashMap<String, StoredIncomingPayload>,
    outgoing: HashMap<String, OutgoingTransferEntry>,
    direct_peers: HashMap<String, QuickDropDirectPeerEndpoint>,
    overlay_view: Option<watch::Receiver<tunnel_core::localapi::OverlayView>>,
    default_direct_secret: Option<String>,
    /// Live production `MHQD1` direct binary listener handle (kept alive with manager).
    direct_listener: Option<QuickDropDirectListenerHandle>,
    /// Secret bound to the live production `MHQD1` direct listener.
    direct_listener_secret: Option<String>,
    /// Optional Universal Clipboard P2P pull handler multiplexed onto `:19092` (`MHCB1`).
    clipboard_pull_handler: Option<Arc<crate::clipboard_sync_mgr::ClipboardSyncManager>>,
}

pub struct QuickDropManager {
    data_dir: PathBuf,
    device_id: String,
    device_name: String,
    server_url: String,
    agent_token: String,
    state: Mutex<QuickDropState>,
    /// Monotonic generation counter for newly inserted incoming transfer reservations (`P1-R6-05`).
    next_incoming_gen: AtomicU64,
    /// Telemetry counter of transfers completed via SOTA #1 `MHQD1` direct binary stream (0% Base64).
    direct_binary_completed: AtomicU64,
    /// Telemetry counter of chunked sender worker launches (proves P1-R4-04 single-launch guarantee).
    chunked_worker_launches: AtomicU64,
}

impl QuickDropManager {
    pub fn new(
        data_dir: PathBuf,
        device_id: String,
        device_name: String,
        server_url: String,
        agent_token: String,
    ) -> Arc<Self> {
        let config = load_config(&data_dir);
        // Conservative startup reclamation of abandoned `.mhdrop-*.part` staging files.
        match reclaim_abandoned_part_files(Path::new(&config.download_dir), STARTUP_RECLAIM_MIN_AGE) {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                count = n,
                dir = %config.download_dir,
                "quick-drop: reclaimed abandoned .part staging file(s) on startup"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                dir = %config.download_dir,
                "quick-drop: startup .part reclamation skipped/failed"
            ),
        }
        Arc::new(Self {
            data_dir,
            device_id,
            device_name,
            server_url: server_url.trim().trim_end_matches('/').to_string(),
            agent_token: agent_token.trim().to_string(),
            state: Mutex::new(QuickDropState {
                config,
                incoming: HashMap::new(),
                outgoing: HashMap::new(),
                direct_peers: HashMap::new(),
                overlay_view: None,
                default_direct_secret: None,
                direct_listener: None,
                direct_listener_secret: None,
                clipboard_pull_handler: None,
            }),
            next_incoming_gen: AtomicU64::new(0),
            direct_binary_completed: AtomicU64::new(0),
            chunked_worker_launches: AtomicU64::new(0),
        })
    }

    /// P1-R5-07: Derive the authenticated HarborFabric overlay direct-transfer secret for
    /// production daemon startup (`MESHHARBORD_QUICK_DROP_DIRECT_SECRET` override if set,
    /// otherwise domain-separated HMAC-SHA256 scoped to `(tenant_id, server_url)`, or a fresh
    /// 256-bit random key when unenrolled).
    pub fn derive_overlay_direct_secret(tenant_id: &str, server_url: &str) -> String {
        if let Ok(env_secret) = std::env::var("MESHHARBORD_QUICK_DROP_DIRECT_SECRET") {
            let trimmed = env_secret.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let tid = tenant_id.trim().to_ascii_lowercase();
        let origin = server_url
            .trim()
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if tid.is_empty() {
            let mut raw = [0u8; 32];
            rand::rng().fill_bytes(&mut raw);
            return hex::encode(raw);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"meshharbor-mhqd1-overlay-v1");
        let msg = format!("{tid}|{origin}");
        hex::encode(hmac::sign(&key, msg.as_bytes()).as_ref())
    }

    /// P1-R5-07: Start and retain the production `MHQD1` direct binary TCP listener during
    /// daemon startup (respecting `MESHHARBORD_QUICK_DROP_DIRECT_BIND` if set, otherwise
    /// binding `0.0.0.0:19092` with graceful ephemeral fallback to `0.0.0.0:0` / `127.0.0.1:0`).
    pub async fn start_production_direct_listener(
        self: &Arc<Self>,
        auth_secret: String,
    ) -> anyhow::Result<SocketAddr> {
        if auth_secret.trim().is_empty() {
            anyhow::bail!("production direct quick-drop listener requires non-empty auth_secret");
        }
        let candidates: Vec<SocketAddr> = match std::env::var("MESHHARBORD_QUICK_DROP_DIRECT_BIND")
            .ok()
            .and_then(|s| s.trim().parse::<SocketAddr>().ok())
        {
            Some(explicit) => vec![explicit],
            None => vec![
                SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, DEFAULT_DIRECT_PORT)),
                SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            ],
        };
        let mut last_err = None;
        for bind_addr in candidates {
            match self
                .start_direct_listener(bind_addr, auth_secret.clone())
                .await
            {
                Ok(handle) => {
                    let bound = handle.local_addr();
                    let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    g.direct_listener = Some(handle);
                    g.direct_listener_secret = Some(auth_secret);
                    return Ok(bound);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to bind MHQD1 direct listener")))
    }

    /// Bound socket address of the active production `MHQD1` direct listener, if running.
    pub fn direct_listener_addr(&self) -> Option<SocketAddr> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.direct_listener.as_ref().map(|h| h.local_addr())
    }

    /// Attach the Universal Clipboard sync manager so `MHCB1` pull streams arriving on the
    /// shared `:19092` direct overlay TCP listener dispatch directly to it without opening a
    /// second port.
    pub fn set_clipboard_pull_handler(
        &self,
        clipboard: Arc<crate::clipboard_sync_mgr::ClipboardSyncManager>,
    ) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.clipboard_pull_handler = Some(clipboard);
    }

    /// Resolve this node's advertised direct `MHQD1` address (`overlay_ip:port` or explicit
    /// bound address) for inclusion in Quick Drop offers and accept signals.
    fn advertised_direct_addr(&self) -> Option<SocketAddr> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let bound = g.direct_listener.as_ref()?.local_addr();
        if !bound.ip().is_unspecified() {
            return is_allowed_direct_peer_ip(bound.ip()).then_some(bound);
        }
        let rx = g.overlay_view.as_ref()?;
        let view = rx.borrow();
        let ip: IpAddr = view
            .self_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or_else(|| {
                view.self_ip6
                    .as_deref()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
            })?;
        is_allowed_direct_peer_ip(ip).then(|| SocketAddr::new(ip, bound.port()))
    }

    fn current_direct_secret(&self) -> Option<String> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.direct_listener_secret
            .clone()
            .or_else(|| g.default_direct_secret.clone())
    }

    /// Attach live HarborFabric overlay peer view for automatic `100.64.x.x` direct peer resolution.
    pub fn set_overlay_view(
        &self,
        rx: watch::Receiver<tunnel_core::localapi::OverlayView>,
        shared_direct_secret: Option<String>,
    ) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.overlay_view = Some(rx);
        if let Some(sec) = shared_direct_secret.filter(|s| !s.trim().is_empty()) {
            g.default_direct_secret = Some(sec);
        }
    }

    /// Register an explicit direct overlay/loopback endpoint for `target_device_id` (SOTA #1).
    pub fn set_direct_peer_endpoint(
        &self,
        target_device_id: &str,
        endpoint: QuickDropDirectPeerEndpoint,
    ) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.direct_peers
            .insert(target_device_id.trim().to_ascii_lowercase(), endpoint);
    }

    pub fn remove_direct_peer_endpoint(&self, target_device_id: &str) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.direct_peers
            .remove(&target_device_id.trim().to_ascii_lowercase());
    }

    pub fn direct_binary_transfers_completed(&self) -> u64 {
        self.direct_binary_completed.load(Ordering::Acquire)
    }

    pub fn chunked_worker_launches(&self) -> u64 {
        self.chunked_worker_launches.load(Ordering::Acquire)
    }

    fn resolve_direct_peer_endpoint(
        &self,
        target_device_id: &str,
    ) -> Option<QuickDropDirectPeerEndpoint> {
        let key = target_device_id.trim().to_ascii_lowercase();
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ep) = g.direct_peers.get(&key) {
            return Some(ep.clone());
        }
        let secret = g.default_direct_secret.clone()?;
        let rx = g.overlay_view.as_ref()?;
        let view = rx.borrow();
        let peer = view.peers.iter().find(|p| {
            p.agent_id
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(&key))
        })?;
        let ip: IpAddr = peer
            .overlay_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or_else(|| {
                peer.overlay_ip6
                    .as_deref()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
            })?;
        if is_allowed_direct_peer_ip(ip) {
            Some(QuickDropDirectPeerEndpoint {
                addr: SocketAddr::new(ip, DEFAULT_DIRECT_PORT),
                auth_secret: secret,
            })
        } else {
            None
        }
    }

    /// Start the SOTA #1 HarborFabric Direct Binary Quick Drop TCP listener (`MHQD1`).
    /// Accepts authenticated binary streams only from loopback or HarborFabric overlay peers
    /// (`100.64.0.0/10` / `fd72:6f6f:6d6c::/48`) and streams raw bytes directly into `.part`
    /// with ZERO Base64 encoding overhead.
    pub async fn start_direct_listener(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
        auth_secret: String,
    ) -> anyhow::Result<QuickDropDirectListenerHandle> {
        if auth_secret.trim().is_empty() {
            anyhow::bail!("direct quick-drop listener requires non-empty auth_secret");
        }
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let mgr = Arc::clone(self);
        let secret = Arc::new(auth_secret);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else {
                            break;
                        };
                        if !is_allowed_direct_peer_ip(peer_addr.ip()) {
                            tracing::warn!(%peer_addr, "quick-drop direct: rejected non-overlay peer");
                            continue;
                        }
                        let mgr_c = Arc::clone(&mgr);
                        let sec_c = Arc::clone(&secret);
                        tokio::spawn(async move {
                            if let Err(e) = mgr_c.handle_direct_stream(stream, &sec_c).await {
                                tracing::debug!(%peer_addr, error = %e, "quick-drop direct: stream closed with error");
                            }
                        });
                    }
                }
            }
        });

        Ok(QuickDropDirectListenerHandle {
            local_addr,
            cancel_tx,
            task: Some(task),
        })
    }

    async fn handle_direct_stream(
        self: &Arc<Self>,
        mut stream: TcpStream,
        auth_secret: &str,
    ) -> Result<(), QuickDropMgrError> {
        let _ = stream.set_nodelay(true);
        let mut magic = [0u8; 5];
        tokio::time::timeout(DIRECT_HANDSHAKE_TIMEOUT, stream.read_exact(&mut magic))
            .await
            .map_err(|_| QuickDropMgrError::Relay("direct stream header timeout".into()))?
            .map_err(|e| QuickDropMgrError::Relay(format!("direct stream magic read: {e}")))?;
        if &magic == CLIPBOARD_PULL_MAGIC {
            let cb_handler = {
                let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                g.clipboard_pull_handler.clone()
            };
            if let Some(cb) = cb_handler {
                return cb
                    .handle_direct_pull_stream(stream, auth_secret)
                    .await
                    .map_err(|e| QuickDropMgrError::Relay(e.to_string()));
            }
            return Err(QuickDropMgrError::Relay(
                "MHCB1 clipboard pull handler not registered".into(),
            ));
        }
        if &magic != DIRECT_STREAM_MAGIC {
            let _ = write_direct_ack(
                &mut stream,
                &DirectStreamAck {
                    ok: false,
                    transfer_id: String::new(),
                    status: "failed".into(),
                    bytes_received: 0,
                    sha256: None,
                    error: Some("invalid MHQD1 direct stream magic".into()),
                },
            )
            .await;
            return Err(QuickDropMgrError::Validation(
                "invalid MHQD1 direct stream magic".into(),
            ));
        }

        let mut hdr_len_buf = [0u8; 4];
        tokio::time::timeout(DIRECT_HANDSHAKE_TIMEOUT, stream.read_exact(&mut hdr_len_buf))
            .await
            .map_err(|_| QuickDropMgrError::Relay("direct stream header len timeout".into()))?
            .map_err(|e| QuickDropMgrError::Relay(format!("direct stream header len: {e}")))?;
        let hdr_len = u32::from_be_bytes(hdr_len_buf) as usize;
        if hdr_len == 0 || hdr_len > DIRECT_HEADER_MAX_BYTES {
            let _ = write_direct_ack(
                &mut stream,
                &DirectStreamAck {
                    ok: false,
                    transfer_id: String::new(),
                    status: "failed".into(),
                    bytes_received: 0,
                    sha256: None,
                    error: Some(format!("direct header length {hdr_len} out of bounds")),
                },
            )
            .await;
            return Err(QuickDropMgrError::Validation(format!(
                "direct header length {hdr_len} out of bounds"
            )));
        }

        let mut hdr_bytes = vec![0u8; hdr_len];
        tokio::time::timeout(DIRECT_HANDSHAKE_TIMEOUT, stream.read_exact(&mut hdr_bytes))
            .await
            .map_err(|_| QuickDropMgrError::Relay("direct stream header body timeout".into()))?
            .map_err(|e| QuickDropMgrError::Relay(format!("direct stream header body: {e}")))?;
        let hdr: DirectStreamOfferHeader = serde_json::from_slice(&hdr_bytes).map_err(|e| {
            QuickDropMgrError::Validation(format!("invalid direct stream header JSON: {e}"))
        })?;

        let tid = hdr.transfer_id.trim().to_string();
        if tid.is_empty() || tid.len() > 128 {
            return Err(QuickDropMgrError::Validation(
                "missing or invalid transfer_id in direct stream".into(),
            ));
        }
        let Some(sha256) = validate_sha256_hex(&hdr.sha256) else {
            let _ = write_direct_ack(
                &mut stream,
                &DirectStreamAck {
                    ok: false,
                    transfer_id: tid,
                    status: "failed".into(),
                    bytes_received: 0,
                    sha256: None,
                    error: Some("missing or invalid 64-hex sha256".into()),
                },
            )
            .await;
            return Err(QuickDropMgrError::Validation(
                "missing or invalid 64-hex sha256 in direct stream".into(),
            ));
        };
        let token_matches_signaling = {
            let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.incoming
                .get(&tid)
                .and_then(|e| e.authorized_direct_token.as_deref())
                .is_some_and(|expected| {
                    let a = expected.trim().to_ascii_lowercase();
                    let b = hdr.auth_token.trim().to_ascii_lowercase();
                    !a.is_empty() && a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
                })
        };
        if !token_matches_signaling
            && !verify_direct_auth_token(auth_secret, &tid, &sha256, hdr.bytes_total, &hdr.auth_token)
        {
            let _ = write_direct_ack(
                &mut stream,
                &DirectStreamAck {
                    ok: false,
                    transfer_id: tid,
                    status: "failed".into(),
                    bytes_received: 0,
                    sha256: None,
                    error: Some("unauthorized direct stream token".into()),
                },
            )
            .await;
            return Err(QuickDropMgrError::Validation(
                "unauthorized direct stream token".into(),
            ));
        }
        let safe_name = match sanitize_drop_filename(&hdr.file_name) {
            Ok(n) => n,
            Err(e) => {
                let _ = write_direct_ack(
                    &mut stream,
                    &DirectStreamAck {
                        ok: false,
                        transfer_id: tid,
                        status: "failed".into(),
                        bytes_received: 0,
                        sha256: None,
                        error: Some(e.to_string()),
                    },
                )
                .await;
                return Err(e.into());
            }
        };

        let (download_dir, auto_accept, max_bytes) = {
            let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                PathBuf::from(&g.config.download_dir),
                g.config.auto_accept_own_devices,
                g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES),
            )
        };
        if hdr.bytes_total > max_bytes {
            let err_msg = format!(
                "direct stream file size {} exceeds limit {max_bytes}",
                hdr.bytes_total
            );
            let _ = write_direct_ack(
                &mut stream,
                &DirectStreamAck {
                    ok: false,
                    transfer_id: tid,
                    status: "failed".into(),
                    bytes_received: 0,
                    sha256: None,
                    error: Some(err_msg.clone()),
                },
            )
            .await;
            return Err(QuickDropMgrError::PayloadTooLarge(err_msg));
        }

        // P1-R5-06 & P1-R5-08: Atomically validate consent + admit/reserve incoming slot UNDER
        // the mutex BEFORE any disk I/O (creating `.part`). Never hold the mutex across disk open
        // or `.await`! Track whether the transfer already existed from signaling so an interrupted
        // direct stream resets cleanly back to `Sending` for relay fallback instead of bricking it.
        enum DirectSlotSetup {
            UseExistingSession {
                session: DropReceiveSession,
                existed_before_direct: bool,
                expected_gen: u64,
            },
            OpenFreshSession {
                existed_before_direct: bool,
                expected_gen: u64,
            },
        }
        let slot_setup: Result<DirectSlotSetup, (QuickDropMgrError, &'static str)> = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = g.incoming.get_mut(&tid) {
                if existing.request.status != QuickDropStatus::Sending {
                    let err_msg = format!(
                        "direct transfer `{tid}` not in Sending state ({:?})",
                        existing.request.status
                    );
                    Err((QuickDropMgrError::Conflict(err_msg), "failed"))
                } else {
                    let existing_gen = existing.reservation_gen;
                    if let Some(s) = existing.receive_session.take() {
                        Ok(DirectSlotSetup::UseExistingSession {
                            session: s,
                            existed_before_direct: true,
                            expected_gen: existing_gen,
                        })
                    } else {
                        Ok(DirectSlotSetup::OpenFreshSession {
                            existed_before_direct: true,
                            expected_gen: existing_gen,
                        })
                    }
                }
            } else if requires_receiver_consent(hdr.is_own_device, auto_accept) {
                Err((
                    QuickDropMgrError::Conflict("consent_required".into()),
                    "awaiting_accept",
                ))
            } else if let Err(cap_err) = evict_terminal_or_reject_capacity(&mut g.incoming) {
                Err((cap_err, "failed"))
            } else {
                // Atomically reserve the slot BEFORE touching disk!
                let my_gen = self.next_incoming_gen.fetch_add(1, Ordering::AcqRel) + 1;
                let req = PendingDropRequest {
                    transfer_id: tid.clone(),
                    sender_device_id: hdr.source_device_id.clone(),
                    sender_device_name: if hdr.source_device_name.trim().is_empty() {
                        "Unknown device".into()
                    } else {
                        hdr.source_device_name.clone()
                    },
                    sender_user_id: String::new(),
                    sender_label: None,
                    cross_account: !hdr.is_own_device,
                    is_own_device: hdr.is_own_device,
                    kind: QuickDropKind::File,
                    file_name: Some(safe_name.clone()),
                    text_preview: None,
                    bytes_total: hdr.bytes_total,
                    sha256: Some(sha256.clone()),
                    status: QuickDropStatus::Sending,
                    created_at_ms: now_unix_ms(),
                };
                g.incoming.insert(
                    tid.clone(),
                    StoredIncomingPayload {
                        reservation_gen: my_gen,
                        request: req,
                        inline_bytes: None,
                        receive_session: None,
                        next_chunk_index: 0,
                        bytes_received: 0,
                        saved_path: None,
                        rejected: false,
                        error: None,
                        authorized_direct_token: None,
                    },
                );
                Ok(DirectSlotSetup::OpenFreshSession {
                    existed_before_direct: false,
                    expected_gen: my_gen,
                })
            }
        };

        let (mut session, existed_before_direct, expected_gen) = match slot_setup {
            Ok(DirectSlotSetup::UseExistingSession {
                session,
                existed_before_direct,
                expected_gen,
            }) => (session, existed_before_direct, expected_gen),
            Ok(DirectSlotSetup::OpenFreshSession {
                existed_before_direct,
                expected_gen,
            }) => match DropReceiveSession::start(
                &download_dir,
                &safe_name,
                &tid,
                hdr.bytes_total,
                max_bytes,
            ) {
                Ok(s) => (s, existed_before_direct, expected_gen),
                Err(e) => {
                    let err: QuickDropMgrError = e.into();
                    if existed_before_direct {
                        self.mark_incoming_failed_if_gen(
                            &tid,
                            expected_gen,
                            0,
                            hdr.bytes_total,
                            &err.to_string(),
                        );
                    } else {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if g.incoming.get(&tid).is_some_and(|e| {
                            e.reservation_gen == expected_gen && !e.is_terminal()
                        }) {
                            g.incoming.remove(&tid);
                        }
                    }
                    let _ = write_direct_ack(
                        &mut stream,
                        &DirectStreamAck {
                            ok: false,
                            transfer_id: tid,
                            status: "failed".into(),
                            bytes_received: 0,
                            sha256: None,
                            error: Some(err.to_string()),
                        },
                    )
                    .await;
                    return Err(err);
                }
            },
            Err((err, wire_status)) => {
                let _ = write_direct_ack(
                    &mut stream,
                    &DirectStreamAck {
                        ok: false,
                        transfer_id: tid,
                        status: wire_status.into(),
                        bytes_received: 0,
                        sha256: None,
                        error: Some(err.to_string()),
                    },
                )
                .await;
                return Err(err);
            }
        };

        // Stream raw binary payload directly into `.part` with ZERO Base64 encoding!
        let mut remaining = hdr.bytes_total;
        let mut buf = vec![0u8; DIRECT_IO_CHUNK_BYTES];
        let mut received: u64 = 0;

        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = match tokio::time::timeout(
                Duration::from_secs(30),
                stream.read(&mut buf[..to_read]),
            )
            .await
            {
                Ok(Ok(0)) => {
                    // P1-R5-08: Interrupted direct stream -> delete partial `.part` and reset
                    // transfer for clean relay fallback from chunk 0 (DO NOT permanently fail
                    // or publish `"failed"` to the relay!).
                    let _ = session.cancel();
                    let err_msg = format!(
                        "direct stream truncated at {received}/{} bytes (relay fallback eligible)",
                        hdr.bytes_total
                    );
                    self.reset_incoming_after_interrupted_direct(
                        &tid,
                        existed_before_direct,
                        expected_gen,
                    );
                    let _ = write_direct_ack(
                        &mut stream,
                        &DirectStreamAck {
                            ok: false,
                            transfer_id: tid,
                            status: "sending".into(),
                            bytes_received: 0,
                            sha256: None,
                            error: Some(err_msg.clone()),
                        },
                    )
                    .await;
                    return Err(QuickDropMgrError::Relay(err_msg));
                }
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    let _ = session.cancel();
                    let err_msg = format!("direct stream read failed: {e}");
                    self.reset_incoming_after_interrupted_direct(
                        &tid,
                        existed_before_direct,
                        expected_gen,
                    );
                    return Err(QuickDropMgrError::Relay(err_msg));
                }
                Err(_) => {
                    let _ = session.cancel();
                    let err_msg = "direct stream read timed out".to_string();
                    self.reset_incoming_after_interrupted_direct(
                        &tid,
                        existed_before_direct,
                        expected_gen,
                    );
                    return Err(QuickDropMgrError::Relay(err_msg));
                }
            };
            if let Err(e) = session.write_chunk(&buf[..n]) {
                let _ = session.cancel();
                let err_msg = e.to_string();
                self.mark_incoming_failed_if_gen(
                    &tid,
                    expected_gen,
                    received,
                    hdr.bytes_total,
                    &err_msg,
                );
                let _ = write_direct_ack(
                    &mut stream,
                    &DirectStreamAck {
                        ok: false,
                        transfer_id: tid,
                        status: "failed".into(),
                        bytes_received: received,
                        sha256: None,
                        error: Some(err_msg.clone()),
                    },
                )
                .await;
                return Err(e.into());
            }
            received = received.saturating_add(n as u64);
            remaining = remaining.saturating_sub(n as u64);
            let still_active = {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = g.incoming.get_mut(&tid)
                    && entry.reservation_gen == expected_gen
                    && !entry.is_terminal()
                {
                    entry.bytes_received = received;
                    true
                } else {
                    false
                }
            };
            if !still_active {
                let _ = session.cancel();
                let err_msg = format!(
                    "direct transfer `{tid}` cancelled or superseded while receiving"
                );
                let _ = write_direct_ack(
                    &mut stream,
                    &DirectStreamAck {
                        ok: false,
                        transfer_id: tid,
                        status: "cancelled".into(),
                        bytes_received: received,
                        sha256: None,
                        error: Some(err_msg.clone()),
                    },
                )
                .await;
                return Err(QuickDropMgrError::Conflict(err_msg));
            }
        }

        match session.finalize(Some(&sha256)) {
            Ok((final_path, final_sha, final_bytes)) => {
                let committed = {
                    let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = g.incoming.get_mut(&tid)
                        && entry.reservation_gen == expected_gen
                        && !entry.is_terminal()
                    {
                        entry.saved_path = Some(final_path.clone());
                        entry.bytes_received = final_bytes;
                        entry.request.status = QuickDropStatus::Completed;
                        entry.error = None;
                        true
                    } else {
                        false
                    }
                };
                if !committed {
                    let _ = std::fs::remove_file(&final_path);
                    let err_msg = format!(
                        "direct transfer `{tid}` cancelled or superseded before final commit"
                    );
                    let _ = write_direct_ack(
                        &mut stream,
                        &DirectStreamAck {
                            ok: false,
                            transfer_id: tid,
                            status: "cancelled".into(),
                            bytes_received: received,
                            sha256: None,
                            error: Some(err_msg.clone()),
                        },
                    )
                    .await;
                    return Err(QuickDropMgrError::Conflict(err_msg));
                }
                self.publish_relay_status(&tid, "completed", final_bytes, hdr.bytes_total, None);
                let _ = write_direct_ack(
                    &mut stream,
                    &DirectStreamAck {
                        ok: true,
                        transfer_id: tid,
                        status: "completed".into(),
                        bytes_received: final_bytes,
                        sha256: Some(final_sha),
                        error: None,
                    },
                )
                .await;
                Ok(())
            }
            Err(e) => {
                let err_msg = e.to_string();
                self.mark_incoming_failed_if_gen(
                    &tid,
                    expected_gen,
                    received,
                    hdr.bytes_total,
                    &err_msg,
                );
                let _ = write_direct_ack(
                    &mut stream,
                    &DirectStreamAck {
                        ok: false,
                        transfer_id: tid,
                        status: "failed".into(),
                        bytes_received: received,
                        sha256: None,
                        error: Some(err_msg),
                    },
                )
                .await;
                Err(e.into())
            }
        }
    }

    /// P1-R5-08 / P1-R6-05: Reset receiver state after an interrupted direct `MHQD1` stream
    /// strictly guarded by `expected_gen` and `!is_terminal()` so a stale interrupted stream can
    /// NEVER clobber a newer reservation or already-terminal state bearing the same transfer ID.
    fn reset_incoming_after_interrupted_direct(
        &self,
        transfer_id: &str,
        existed_before_direct: bool,
        expected_gen: u64,
    ) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if existed_before_direct {
            if let Some(entry) = g.incoming.get_mut(transfer_id)
                && entry.reservation_gen == expected_gen
                && !entry.is_terminal()
            {
                if let Some(s) = entry.receive_session.take() {
                    let _ = s.cancel();
                }
                entry.next_chunk_index = 0;
                entry.bytes_received = 0;
                entry.request.status = QuickDropStatus::Sending;
                entry.error = None;
            }
        } else if g
            .incoming
            .get(transfer_id)
            .is_some_and(|e| e.reservation_gen == expected_gen && !e.is_terminal())
            && let Some(mut removed) = g.incoming.remove(transfer_id)
        {
            if let Some(s) = removed.receive_session.take() {
                let _ = s.cancel();
            }
        }
    }

    fn mark_incoming_failed_if_gen(
        &self,
        transfer_id: &str,
        expected_gen: u64,
        bytes_received: u64,
        bytes_total: u64,
        error: &str,
    ) {
        let transitioned = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = g.incoming.get_mut(transfer_id)
                && entry.reservation_gen == expected_gen
                && !entry.is_terminal()
            {
                if let Some(s) = entry.receive_session.take() {
                    let _ = s.cancel();
                }
                entry.request.status = QuickDropStatus::Failed;
                entry.bytes_received = bytes_received;
                entry.error = Some(error.to_string());
                true
            } else {
                false
            }
        };
        if transitioned {
            self.publish_relay_status(
                transfer_id,
                "failed",
                bytes_received,
                bytes_total,
                Some(error.to_string()),
            );
        }
    }

    /// Attempt to stream a file directly to `endpoint` via SOTA #1 `MHQD1` raw binary TCP framing.
    /// Returns `Ok(true)` on byte-exact verified delivery, `Ok(false)` when peer is unreachable,
    /// requires consent, or disconnects mid-stream (caller falls back to central relay cleanly),
    /// or `Err` on local file error.
    #[allow(clippy::too_many_arguments)]
    async fn try_send_direct_binary_stream(
        &self,
        endpoint: &QuickDropDirectPeerEndpoint,
        direct_token_override: Option<&str>,
        transfer_id: &str,
        file_name: &str,
        source_path: &Path,
        bytes_total: u64,
        expected_sha256: &str,
        cancel_flag: &AtomicBool,
    ) -> Result<DirectSendOutcome, QuickDropMgrError> {
        if cancel_flag.load(Ordering::Acquire) {
            return Ok(DirectSendOutcome::Cancelled);
        }
        let mut stream = match tokio::time::timeout(
            DIRECT_CONNECT_TIMEOUT,
            TcpStream::connect(endpoint.addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                if cancel_flag.load(Ordering::Acquire) {
                    return Ok(DirectSendOutcome::Cancelled);
                }
                tracing::debug!(
                    transfer_id = %transfer_id,
                    addr = %endpoint.addr,
                    error = %e,
                    "quick-drop direct: peer unreachable; falling back to central relay"
                );
                return Ok(DirectSendOutcome::FallbackToRelay);
            }
            Err(_) => {
                if cancel_flag.load(Ordering::Acquire) {
                    return Ok(DirectSendOutcome::Cancelled);
                }
                tracing::debug!(
                    transfer_id = %transfer_id,
                    addr = %endpoint.addr,
                    "quick-drop direct: connect timed out; falling back to central relay"
                );
                return Ok(DirectSendOutcome::FallbackToRelay);
            }
        };
        let _ = stream.set_nodelay(true);

        let auth_token = match direct_token_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tok) => tok.to_string(),
            None => compute_direct_auth_token(
                &endpoint.auth_secret,
                transfer_id,
                expected_sha256,
                bytes_total,
            ),
        };
        let hdr = DirectStreamOfferHeader {
            transfer_id: transfer_id.to_string(),
            source_device_id: self.device_id.clone(),
            source_device_name: self.device_name.clone(),
            is_own_device: true,
            file_name: file_name.to_string(),
            bytes_total,
            sha256: expected_sha256.to_string(),
            auth_token,
        };
        let hdr_bytes = serde_json::to_vec(&hdr).map_err(|e| {
            QuickDropMgrError::Validation(format!("serialize direct stream header: {e}"))
        })?;
        if hdr_bytes.len() > DIRECT_HEADER_MAX_BYTES {
            return Ok(DirectSendOutcome::FallbackToRelay);
        }
        if cancel_flag.load(Ordering::Acquire) {
            return Ok(DirectSendOutcome::Cancelled);
        }

        if stream.write_all(DIRECT_STREAM_MAGIC).await.is_err()
            || stream
                .write_all(&(hdr_bytes.len() as u32).to_be_bytes())
                .await
                .is_err()
            || stream.write_all(&hdr_bytes).await.is_err()
        {
            return if cancel_flag.load(Ordering::Acquire) {
                Ok(DirectSendOutcome::Cancelled)
            } else {
                Ok(DirectSendOutcome::FallbackToRelay)
            };
        }

        let mut file = tokio::fs::File::open(source_path).await.map_err(|e| {
            QuickDropMgrError::Persistence(format!("open {}: {e}", source_path.display()))
        })?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; DIRECT_IO_CHUNK_BYTES];
        let mut sent: u64 = 0;

        loop {
            if cancel_flag.load(Ordering::Acquire) {
                return Ok(DirectSendOutcome::Cancelled);
            }
            let n = file.read(&mut buf).await.map_err(|e| {
                QuickDropMgrError::Persistence(format!("read {}: {e}", source_path.display()))
            })?;
            if n == 0 {
                break;
            }
            sent = sent.saturating_add(n as u64);
            if sent > bytes_total {
                return Err(QuickDropMgrError::Conflict(
                    "source file grew beyond declared size during direct stream".into(),
                ));
            }
            hasher.update(&buf[..n]);
            if stream.write_all(&buf[..n]).await.is_err() {
                if cancel_flag.load(Ordering::Acquire) {
                    return Ok(DirectSendOutcome::Cancelled);
                }
                self.reset_outgoing_bytes_for_fallback(transfer_id);
                return Ok(DirectSendOutcome::FallbackToRelay);
            }
            {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = g.outgoing.get_mut(transfer_id)
                    && !entry.is_terminal()
                {
                    entry.bytes_sent = sent;
                }
            }
        }
        if sent != bytes_total {
            return Err(QuickDropMgrError::Conflict(format!(
                "direct stream size mismatch: sent {sent} != declared {bytes_total}"
            )));
        }
        let actual_sha = hex::encode(hasher.finalize());
        if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
            return Err(QuickDropMgrError::Conflict(
                "source file digest changed during direct stream".into(),
            ));
        }
        if stream.flush().await.is_err() {
            if cancel_flag.load(Ordering::Acquire) {
                return Ok(DirectSendOutcome::Cancelled);
            }
            self.reset_outgoing_bytes_for_fallback(transfer_id);
            return Ok(DirectSendOutcome::FallbackToRelay);
        }

        let ack = match read_direct_ack(&mut stream).await {
            Ok(a) => a,
            Err(_) => {
                if cancel_flag.load(Ordering::Acquire) {
                    return Ok(DirectSendOutcome::Cancelled);
                }
                self.reset_outgoing_bytes_for_fallback(transfer_id);
                return Ok(DirectSendOutcome::FallbackToRelay);
            }
        };
        if ack.ok
            && ack.bytes_received == bytes_total
            && ack
                .sha256
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(expected_sha256))
        {
            self.direct_binary_completed.fetch_add(1, Ordering::AcqRel);
            return Ok(DirectSendOutcome::Completed);
        }
        if cancel_flag.load(Ordering::Acquire) {
            return Ok(DirectSendOutcome::Cancelled);
        }
        self.reset_outgoing_bytes_for_fallback(transfer_id);
        Ok(DirectSendOutcome::FallbackToRelay)
    }

    fn reset_outgoing_bytes_for_fallback(&self, transfer_id: &str) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.outgoing.get_mut(transfer_id)
            && !entry.is_terminal()
        {
            entry.bytes_sent = 0;
        }
    }

    pub fn get_config(&self) -> QuickDropConfig {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = g.config.clone();
        cfg.pending_requests = g
            .incoming
            .values()
            .filter(|p| p.request.status == QuickDropStatus::AwaitingAccept)
            .map(|p| p.request.clone())
            .collect();
        cfg.pending_requests
            .sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        cfg
    }

    pub fn update_config(
        &self,
        mut incoming: QuickDropConfig,
    ) -> Result<QuickDropConfig, QuickDropMgrError> {
        incoming.pending_requests.clear();
        incoming.validate()?;
        let _ = validate_download_dir_confinement(Path::new(&incoming.download_dir))?;
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidate = g.config.clone();
        candidate.download_dir = incoming.download_dir;
        candidate.auto_accept_own_devices = incoming.auto_accept_own_devices;
        candidate.accept_cross_account_from = incoming.accept_cross_account_from;
        candidate.max_file_bytes = incoming.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
        // Serialize disk persistence and in-memory publication under the same mutex;
        // never expose uncommitted changes in memory if persistence fails.
        save_config_atomic(&self.data_dir, &candidate)
            .map_err(|e| QuickDropMgrError::Persistence(format!("{e:#}")))?;
        g.config = candidate;
        let mut out = g.config.clone();
        out.pending_requests = g
            .incoming
            .values()
            .filter(|p| p.request.status == QuickDropStatus::AwaitingAccept)
            .map(|p| p.request.clone())
            .collect();
        out.pending_requests
            .sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        Ok(out)
    }

    pub fn outgoing_status(&self, transfer_id: &str) -> Option<QuickDropSendResponse> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.outgoing.get(transfer_id.trim()).map(|e| e.response.clone())
    }

    pub fn incoming_status(&self, transfer_id: &str) -> Option<PendingDropRequest> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.incoming.get(transfer_id.trim()).map(|e| e.request.clone())
    }

    /// Authoritative live status snapshot for `GET /api/local/quick-drop/status/{transfer_id}`
    /// checking both outgoing and incoming transfers (Audit A R4-P1-02).
    pub fn transfer_status(&self, transfer_id: &str) -> Option<QuickDropTransferStatusView> {
        let tid = transfer_id.trim();
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(out) = g.outgoing.get(tid) {
            return Some(QuickDropTransferStatusView {
                ok: true,
                transfer_id: out.response.transfer_id.clone(),
                status: out.wire_status().to_string(),
                bytes_sent: out.bytes_sent,
                bytes_total: out.response.bytes_total,
                saved_path: None,
                error: out.error.clone(),
            });
        }
        if let Some(inc) = g.incoming.get(tid) {
            return Some(QuickDropTransferStatusView {
                ok: true,
                transfer_id: inc.request.transfer_id.clone(),
                status: inc.wire_status().to_string(),
                bytes_sent: inc.bytes_received,
                bytes_total: inc.request.bytes_total,
                saved_path: inc
                    .saved_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                error: inc.error.clone(),
            });
        }
        None
    }

    /// Publish authoritative receiver status back to `POST /api/account/quick-drop/relay`
    /// so senders polling `GET /api/account/quick-drop/relay/{id}` reach terminal status
    /// immediately (Audit A R4-P1-02). When `status == "sending"` and our production `MHQD1`
    /// direct listener is running, also advertises `direct_addr` + authenticated `direct_token`
    /// (P1-R5-07). Strictly uses `meshharbor_node_core::http_client::builder()`.
    fn publish_relay_status(
        &self,
        transfer_id: &str,
        status: &'static str,
        bytes_sent: u64,
        bytes_total: u64,
        error: Option<String>,
    ) {
        self.publish_relay_status_with_direct(
            transfer_id,
            status,
            bytes_sent,
            bytes_total,
            error,
            None,
        );
    }

    /// Publish strictly ordered, acknowledged `sending` -> `completed` transitions for an
    /// accepted inline (`<= 4 MiB`) transfer in a single async task so `awaiting_accept`
    /// advances through `sending` before `completed` without any HTTP race.
    fn publish_inline_accept_and_complete(
        &self,
        transfer_id: &str,
        bytes_sent: u64,
        bytes_total: u64,
    ) {
        if self.server_url.is_empty() || self.agent_token.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let url = format!("{}/api/account/quick-drop/relay", self.server_url);
        let token = self.agent_token.clone();
        let device_id = self.device_id.clone();
        let tid = transfer_id.to_string();
        handle.spawn(async move {
            let Ok(client) = meshharbor_node_core::http_client::builder()
                .timeout(Duration::from_secs(8))
                .build()
            else {
                return;
            };
            for step_status in ["sending", "completed"] {
                let mut body = serde_json::json!({
                    "action": "status",
                    "transfer_id": tid,
                    "status": step_status,
                    "bytes_sent": bytes_sent.min(bytes_total.max(bytes_sent)),
                    "bytes_total": bytes_total,
                });
                if !device_id.is_empty() {
                    body["target_device_id"] = serde_json::json!(device_id);
                }
                let ok = match client
                    .post(&url)
                    .bearer_auth(&token)
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(resp) => resp.status().is_success(),
                    Err(_) => false,
                };
                if !ok {
                    break;
                }
            }
        });
    }

    fn publish_relay_status_with_direct(
        &self,
        transfer_id: &str,
        status: &'static str,
        bytes_sent: u64,
        bytes_total: u64,
        error: Option<String>,
        direct_meta: Option<(SocketAddr, String)>,
    ) {
        if self.server_url.is_empty() || self.agent_token.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let url = format!("{}/api/account/quick-drop/relay", self.server_url);
        let token = self.agent_token.clone();
        let device_id = self.device_id.clone();
        let tid = transfer_id.to_string();
        handle.spawn(async move {
            let Ok(client) = meshharbor_node_core::http_client::builder()
                .timeout(Duration::from_secs(8))
                .build()
            else {
                return;
            };
            let mut body = serde_json::json!({
                "action": "status",
                "transfer_id": tid,
                "status": status,
                "bytes_sent": bytes_sent.min(bytes_total.max(bytes_sent)),
                "bytes_total": bytes_total,
            });
            if !device_id.is_empty() {
                body["target_device_id"] = serde_json::json!(device_id);
            }
            if let Some(err) = error {
                body["error"] = serde_json::json!(err);
            }
            if let Some((addr, direct_token)) = direct_meta {
                body["direct_addr"] = serde_json::json!(addr.to_string());
                body["direct_token"] = serde_json::json!(direct_token);
            }
            match client
                .post(&url)
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => {
                    tracing::debug!(
                        transfer_id = %tid,
                        status = status,
                        http = resp.status().as_u16(),
                        "quick-drop: relay status publish returned non-2xx"
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        transfer_id = %tid,
                        status = status,
                        error = %e,
                        "quick-drop: relay status publish failed"
                    );
                }
            }
        });
    }

    /// Initiate a local Quick Drop send (validates target, measures exact file bytes while
    /// reading the opened file handle, computes SHA-256, tries SOTA #1 direct overlay binary
    /// stream when peer endpoint is known, falls back to `/api/account/quick-drop/relay`,
    /// retains `PendingChunkedSend` on `> 4 MiB` consent-required offers, and fails loudly
    /// on relay transport failure instead of returning false `Ok(Queued)`).
    pub async fn send(
        self: &Arc<Self>,
        req: QuickDropSendRequest,
    ) -> Result<QuickDropSendResponse, QuickDropMgrError> {
        let target = req.target_device_id.trim().to_ascii_lowercase();
        if target.len() != 24 || !target.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(QuickDropMgrError::Validation(
                "target_device_id must be a 24-hex device ID".into(),
            ));
        }
        let max_bytes = {
            let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES)
        };

        let (file_name, source_path_opt, bytes_total, sha256, text_preview, inline_b64, chunked_file) =
            match req.kind {
                QuickDropKind::Text => {
                    let txt = req.text.as_deref().ok_or_else(|| {
                        QuickDropMgrError::Validation("text payload required for kind=text".into())
                    })?;
                    if txt.is_empty() {
                        return Err(QuickDropMgrError::Validation(
                            "text payload must not be empty".into(),
                        ));
                    }
                    if txt.len() > QUICK_DROP_MAX_TEXT_BYTES {
                        return Err(QuickDropMgrError::PayloadTooLarge(format!(
                            "text length {} exceeds limit of {QUICK_DROP_MAX_TEXT_BYTES} bytes",
                            txt.len()
                        )));
                    }
                    let raw = txt.as_bytes();
                    let sha = hex::encode(Sha256::digest(raw));
                    let preview: String = txt.chars().take(160).collect();
                    (
                        None,
                        None,
                        raw.len() as u64,
                        sha,
                        Some(preview),
                        Some(B64.encode(raw)),
                        None,
                    )
                }
                QuickDropKind::File => {
                    let path_str = req
                        .file_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            QuickDropMgrError::Validation(
                                "file_path required for kind=file".into(),
                            )
                        })?;
                    let path = PathBuf::from(path_str);
                    let raw_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| {
                            QuickDropMgrError::Validation("invalid filename".into())
                        })?;
                    let safe_name = sanitize_drop_filename(raw_name)?;

                    // Open the file ONCE and measure bytes while streaming to hash, rejecting
                    // concurrent file modification or limit overflow fail-closed!
                    let path_for_hash = path.clone();
                    let (measured_size, sha, maybe_inline, opened_file) =
                        tokio::task::spawn_blocking(
                            move || -> Result<(u64, String, Option<String>, Option<std::fs::File>), QuickDropMgrError> {
                                let mut f = std::fs::File::open(&path_for_hash).map_err(|e| {
                                    if e.kind() == std::io::ErrorKind::NotFound {
                                        QuickDropMgrError::NotFound(format!(
                                            "file not found: {}",
                                            path_for_hash.display()
                                        ))
                                    } else {
                                        QuickDropMgrError::Persistence(format!(
                                            "open {}: {e}",
                                            path_for_hash.display()
                                        ))
                                    }
                                })?;
                                let meta = f.metadata().map_err(|e| {
                                    QuickDropMgrError::Persistence(format!(
                                        "fstat {}: {e}",
                                        path_for_hash.display()
                                    ))
                                })?;
                                if !meta.is_file() {
                                    return Err(QuickDropMgrError::Validation(
                                        "file_path must point to a regular file".into(),
                                    ));
                                }
                                let initial_len = meta.len();
                                if initial_len > max_bytes {
                                    return Err(QuickDropMgrError::PayloadTooLarge(format!(
                                        "file size {initial_len} exceeds Quick Drop limit of {max_bytes} bytes"
                                    )));
                                }
                                let mut hasher = Sha256::new();
                                let mut buf = [0u8; 64 * 1024];
                                let mut actual_bytes: u64 = 0;
                                let mut inline_buf = if initial_len <= INLINE_RELAY_MAX_BYTES {
                                    Some(Vec::with_capacity(initial_len as usize))
                                } else {
                                    None
                                };
                                loop {
                                    let n = f.read(&mut buf).map_err(|e| {
                                        QuickDropMgrError::Persistence(format!(
                                            "read {}: {e}",
                                            path_for_hash.display()
                                        ))
                                    })?;
                                    if n == 0 {
                                        break;
                                    }
                                    actual_bytes = actual_bytes.saturating_add(n as u64);
                                    if actual_bytes > max_bytes {
                                        return Err(QuickDropMgrError::PayloadTooLarge(format!(
                                            "file grew beyond Quick Drop limit of {max_bytes} bytes while reading"
                                        )));
                                    }
                                    hasher.update(&buf[..n]);
                                    if let Some(ib) = inline_buf.as_mut() {
                                        if actual_bytes > INLINE_RELAY_MAX_BYTES {
                                            inline_buf = None;
                                        } else {
                                            ib.extend_from_slice(&buf[..n]);
                                        }
                                    }
                                }
                                if actual_bytes != initial_len {
                                    return Err(QuickDropMgrError::Conflict(format!(
                                        "source file changed while reading (initial {initial_len} bytes, read {actual_bytes} bytes)"
                                    )));
                                }
                                let sha = hex::encode(hasher.finalize());
                                if actual_bytes <= INLINE_RELAY_MAX_BYTES {
                                    let b64 = inline_buf.map(|b| B64.encode(&b));
                                    Ok((actual_bytes, sha, b64, None))
                                } else {
                                    // Rewind the exact opened file descriptor for the chunked worker!
                                    use std::io::{Seek, SeekFrom};
                                    f.seek(SeekFrom::Start(0)).map_err(|e| {
                                        QuickDropMgrError::Persistence(format!("rewind file: {e}"))
                                    })?;
                                    Ok((actual_bytes, sha, None, Some(f)))
                                }
                            },
                        )
                        .await
                        .map_err(|e| QuickDropMgrError::Persistence(format!("hash task join: {e}")))??;

                    (
                        Some(safe_name),
                        Some(path),
                        measured_size,
                        sha,
                        None,
                        maybe_inline,
                        opened_file,
                    )
                }
            };

        let is_chunked = chunked_file.is_some();
        let total_chunks = if is_chunked {
            bytes_total.div_ceil(CHUNKED_TRANSFER_CHUNK_BYTES as u64)
        } else {
            0
        };
        let transfer_id = new_uuid_v4();
        let cancel_flag = Arc::new(AtomicBool::new(false));

        let recipient_account = req
            .recipient_account
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // SOTA #1: Attempt authenticated HarborFabric Direct Binary Stream (`MHQD1`) FIRST
        // for same-account file transfers when a direct overlay/loopback peer endpoint is known
        // (0% Base64!). Cross-account sends (`recipient_account.is_some()`) always traverse the
        // central relay so recipient policy and mandatory confirmation are enforced server-side.
        if recipient_account.is_none()
            && let (Some(src_path), Some(fname)) = (source_path_opt.as_ref(), file_name.as_deref())
        {
            if let Some(direct_ep) = self.resolve_direct_peer_endpoint(&target) {
                {
                    let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    g.outgoing.insert(
                        transfer_id.clone(),
                        OutgoingTransferEntry {
                            response: QuickDropSendResponse {
                                transfer_id: transfer_id.clone(),
                                status: QuickDropStatus::Sending,
                                bytes_total,
                            },
                            bytes_sent: 0,
                            rejected: false,
                            error: None,
                            cancel_flag: Arc::clone(&cancel_flag),
                            pending_chunked: None,
                            early_accepted: false,
                            direct_override: None,
                        },
                    );
                }
                match self
                    .try_send_direct_binary_stream(
                        &direct_ep,
                        None,
                        &transfer_id,
                        fname,
                        src_path,
                        bytes_total,
                        &sha256,
                        &cancel_flag,
                    )
                    .await
                {
                    Ok(DirectSendOutcome::Completed) => {
                        let resp = {
                            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(entry) = g.outgoing.get_mut(&transfer_id) {
                                if !entry.is_terminal() {
                                    entry.response.status = QuickDropStatus::Completed;
                                    entry.bytes_sent = bytes_total;
                                    entry.error = None;
                                }
                                entry.response.clone()
                            } else {
                                QuickDropSendResponse {
                                    transfer_id: transfer_id.clone(),
                                    status: QuickDropStatus::Completed,
                                    bytes_total,
                                }
                            }
                        };
                        return Ok(resp);
                    }
                    Ok(DirectSendOutcome::Cancelled) => {
                        // P1-R6-04: Direct transfer was cancelled — preserve terminal Cancelled
                        // state verbatim, NEVER enter relay fallback or recreate as Queued!
                        let resp = {
                            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(entry) = g.outgoing.get_mut(&transfer_id) {
                                if !entry.is_terminal() {
                                    entry.response.status = QuickDropStatus::Cancelled;
                                    entry.pending_chunked = None;
                                }
                                entry.response.clone()
                            } else {
                                QuickDropSendResponse {
                                    transfer_id: transfer_id.clone(),
                                    status: QuickDropStatus::Cancelled,
                                    bytes_total,
                                }
                            }
                        };
                        return Ok(resp);
                    }
                    Ok(DirectSendOutcome::FallbackToRelay) => {
                        // P1-R6-04: Check terminal state / cancellation BEFORE entering relay
                        // fallback! Preserve terminal states verbatim; otherwise keep the entry
                        // in place for seamless atomic transition below.
                        let terminal_resp = {
                            let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(entry) = g.outgoing.get(&transfer_id) {
                                if entry.is_terminal() || cancel_flag.load(Ordering::Acquire) {
                                    Some(entry.response.clone())
                                } else {
                                    None
                                }
                            } else if cancel_flag.load(Ordering::Acquire) {
                                Some(QuickDropSendResponse {
                                    transfer_id: transfer_id.clone(),
                                    status: QuickDropStatus::Cancelled,
                                    bytes_total,
                                })
                            } else {
                                None
                            }
                        };
                        if let Some(resp) = terminal_resp {
                            return Ok(resp);
                        }
                    }
                    Err(e) => {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = g.outgoing.get_mut(&transfer_id)
                            && !entry.is_terminal()
                        {
                            entry.response.status = QuickDropStatus::Failed;
                            entry.error = Some(e.to_string());
                        }
                        return Err(e);
                    }
                }
            }
        }

        // P1-R5-03 / P1-R6-04: Register (or update in place after direct fallback) the outgoing
        // transfer AND `PendingChunkedSend` in `g.outgoing` BEFORE awaiting the relay HTTP `offer`
        // POST — NEVER overwriting or reviving any terminal/cancelled entry!
        let pre_pending_chunked = if is_chunked {
            match (source_path_opt.as_ref(), file_name.as_deref()) {
                (Some(src), Some(fname)) => Some(PendingChunkedSend {
                    source_path: src.clone(),
                    file_name: fname.to_string(),
                    total_chunks,
                    declared_size: bytes_total,
                    sha256: sha256.clone(),
                    target_device_id: target.clone(),
                    started: Arc::new(AtomicBool::new(false)),
                }),
                _ => None,
            }
        } else {
            None
        };
        {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = g.outgoing.get_mut(&transfer_id) {
                if existing.is_terminal() || cancel_flag.load(Ordering::Acquire) {
                    if !existing.is_terminal() {
                        existing.response.status = QuickDropStatus::Cancelled;
                        existing.pending_chunked = None;
                    }
                    return Ok(existing.response.clone());
                }
                existing.response.status = QuickDropStatus::Queued;
                existing.bytes_sent = 0;
                existing.pending_chunked = pre_pending_chunked.clone();
                existing.early_accepted = false;
            } else if cancel_flag.load(Ordering::Acquire) {
                return Ok(QuickDropSendResponse {
                    transfer_id: transfer_id.clone(),
                    status: QuickDropStatus::Cancelled,
                    bytes_total,
                });
            } else {
                g.outgoing.insert(
                    transfer_id.clone(),
                    OutgoingTransferEntry {
                        response: QuickDropSendResponse {
                            transfer_id: transfer_id.clone(),
                            status: QuickDropStatus::Queued,
                            bytes_total,
                        },
                        bytes_sent: 0,
                        rejected: false,
                        error: None,
                        cancel_flag: Arc::clone(&cancel_flag),
                        pending_chunked: pre_pending_chunked.clone(),
                        early_accepted: false,
                        direct_override: None,
                    },
                );
            }
        }

        // Notify central server relay endpoint when server_url + token are configured.
        if !self.server_url.is_empty() && !self.agent_token.is_empty() {
            let url = format!("{}/api/account/quick-drop/relay", self.server_url);
            let client = meshharbor_node_core::http_client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| QuickDropMgrError::Relay(format!("build http client: {e}")))?;
            let direct_addr_opt = self.advertised_direct_addr().map(|a| a.to_string());
            let direct_token_opt = self
                .current_direct_secret()
                .map(|sec| compute_direct_auth_token(&sec, &transfer_id, &sha256, bytes_total));
            let mut body = serde_json::json!({
                "signal_type": "offer",
                "transfer_id": transfer_id,
                "source_device_id": self.device_id,
                "source_device_name": self.device_name,
                "target_device_id": target,
                "kind": req.kind,
                "file_name": file_name,
                "text_preview": text_preview,
                "bytes_total": bytes_total,
                "sha256": sha256,
                "inline_content_b64": inline_b64,
                "chunked": is_chunked,
                "chunk_size": if is_chunked { Some(CHUNKED_TRANSFER_CHUNK_BYTES) } else { None },
                "total_chunks": if is_chunked { Some(total_chunks) } else { None },
            });
            if let Some(da) = direct_addr_opt {
                body["direct_addr"] = serde_json::json!(da);
            }
            if let Some(dt) = direct_token_opt {
                body["direct_token"] = serde_json::json!(dt);
            }
            if let Some(ref acct) = recipient_account {
                body["recipient_account"] = serde_json::json!(acct);
            }

            let verdict = match client
                .post(&url)
                .bearer_auth(&self.agent_token)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    let raw_body = resp.bytes().await.unwrap_or_default();
                    evaluate_offer_relay_response(&raw_body)
                }
                Ok(resp) => {
                    let code = resp.status();
                    let err_txt = resp.text().await.unwrap_or_default();
                    OfferRelayVerdict::Failed(format!(
                        "Quick Drop relay refused (HTTP {}): {}",
                        code.as_u16(),
                        err_txt
                    ))
                }
                Err(e) => OfferRelayVerdict::Failed(format!("Quick Drop relay unreachable: {e}")),
            };

            match verdict {
                OfferRelayVerdict::Failed(err_msg) => {
                    // P1-R5-04: Explicit negative delivery or malformed/unrecognized 2xx ->
                    // fail closed, mark Failed (unless already terminal), cancel any early worker,
                    // and return Err!
                    self.record_outgoing_failure(
                        &transfer_id,
                        bytes_total,
                        &cancel_flag,
                        err_msg.clone(),
                    );
                    return Err(QuickDropMgrError::Relay(err_msg));
                }
                OfferRelayVerdict::AwaitingConsent => {
                    let (resp, maybe_early_launch) = {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = g.outgoing.get_mut(&transfer_id) {
                            if entry.is_terminal() {
                                (entry.response.clone(), None)
                            } else if entry.early_accepted {
                                // Receiver ALREADY accepted while HTTP offer POST was in flight!
                                entry.response.status = QuickDropStatus::Sending;
                                let launch = entry.pending_chunked.clone().map(|p| {
                                    (
                                        p,
                                        Arc::clone(&entry.cancel_flag),
                                        entry.direct_override.clone(),
                                    )
                                });
                                (entry.response.clone(), launch)
                            } else {
                                entry.response.status = QuickDropStatus::AwaitingAccept;
                                (entry.response.clone(), None)
                            }
                        } else {
                            (
                                QuickDropSendResponse {
                                    transfer_id: transfer_id.clone(),
                                    status: QuickDropStatus::AwaitingAccept,
                                    bytes_total,
                                },
                                None,
                            )
                        }
                    };
                    if let Some((pending, cf, direct_ov)) = maybe_early_launch {
                        let _ =
                            self.trigger_pending_chunked_send(&transfer_id, pending, cf, direct_ov);
                    }
                    return Ok(resp);
                }
                OfferRelayVerdict::Delivered => {
                    let (resp, should_spawn_chunked) = {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = g.outgoing.get_mut(&transfer_id) {
                            if entry.is_terminal() {
                                (entry.response.clone(), false)
                            } else if is_chunked {
                                entry.response.status = QuickDropStatus::Sending;
                                let claim = entry.pending_chunked.as_ref().is_none_or(|p| {
                                    p.started
                                        .compare_exchange(
                                            false,
                                            true,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        )
                                        .is_ok()
                                });
                                (entry.response.clone(), claim)
                            } else {
                                entry.response.status = QuickDropStatus::Completed;
                                entry.bytes_sent = bytes_total;
                                entry.pending_chunked = None;
                                (entry.response.clone(), false)
                            }
                        } else {
                            (
                                QuickDropSendResponse {
                                    transfer_id: transfer_id.clone(),
                                    status: if is_chunked {
                                        QuickDropStatus::Sending
                                    } else {
                                        QuickDropStatus::Completed
                                    },
                                    bytes_total,
                                },
                                is_chunked,
                            )
                        }
                    };
                    if should_spawn_chunked && let Some(opened_file) = chunked_file {
                        self.spawn_chunked_sender_worker(
                            transfer_id,
                            target,
                            opened_file,
                            bytes_total,
                            sha256,
                            total_chunks,
                            cancel_flag,
                        );
                    }
                    return Ok(resp);
                }
            }
        }

        // Offline/local mode (no central relay configured):
        if chunked_file.is_some() {
            self.set_outgoing_status(
                &transfer_id,
                QuickDropStatus::Failed,
                Some("central relay not configured for chunked transfer".into()),
            );
        }
        let resp = {
            let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.outgoing
                .get(&transfer_id)
                .map(|e| e.response.clone())
                .unwrap_or(QuickDropSendResponse {
                    transfer_id,
                    status: QuickDropStatus::Queued,
                    bytes_total,
                })
        };
        Ok(resp)
    }

    fn record_outgoing_failure(
        &self,
        transfer_id: &str,
        bytes_total: u64,
        cancel_flag: &Arc<AtomicBool>,
        err_msg: String,
    ) {
        cancel_flag.store(true, Ordering::Release);
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.outgoing.get_mut(transfer_id) {
            if existing.is_terminal() {
                return;
            }
            existing.cancel_flag.store(true, Ordering::Release);
            existing.response.status = QuickDropStatus::Failed;
            existing.error = Some(err_msg);
            existing.pending_chunked = None;
            return;
        }
        g.outgoing.insert(
            transfer_id.to_string(),
            OutgoingTransferEntry {
                response: QuickDropSendResponse {
                    transfer_id: transfer_id.to_string(),
                    status: QuickDropStatus::Failed,
                    bytes_total,
                },
                bytes_sent: 0,
                rejected: false,
                error: Some(err_msg),
                cancel_flag: Arc::clone(cancel_flag),
                pending_chunked: None,
                early_accepted: false,
                direct_override: None,
            },
        );
    }

    /// Launch a deferred `> 4 MiB` consent-accepted chunked transfer worker **exactly once**
    /// (guarded by `pending.started.compare_exchange(false, true)` — P1-R4-04 / P1-R5-03).
    fn trigger_pending_chunked_send(
        self: &Arc<Self>,
        transfer_id: &str,
        pending: PendingChunkedSend,
        cancel_flag: Arc<AtomicBool>,
        direct_override: Option<(SocketAddr, String)>,
    ) -> bool {
        if pending
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.chunked_worker_launches.fetch_add(1, Ordering::AcqRel);
        self.set_outgoing_status(transfer_id, QuickDropStatus::Sending, None);

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(
                transfer_id = %transfer_id,
                "quick-drop: no tokio runtime available to spawn accepted chunked sender"
            );
            return true;
        };

        let mgr = Arc::clone(self);
        let tid = transfer_id.to_string();
        handle.spawn(async move {
            // Try SOTA #1 direct binary stream first if peer endpoint is known (either from
            // receiver's signaling direct_addr+direct_token OR overlay peer endpoint)!
            let direct_target: Option<(QuickDropDirectPeerEndpoint, Option<String>)> =
                if let Some((addr, tok)) = direct_override {
                    Some((
                        QuickDropDirectPeerEndpoint {
                            addr,
                            auth_secret: String::new(),
                        },
                        Some(tok),
                    ))
                } else {
                    mgr.resolve_direct_peer_endpoint(&pending.target_device_id)
                        .map(|ep| (ep, None))
                };

            if let Some((direct_ep, direct_tok)) = direct_target {
                match mgr
                    .try_send_direct_binary_stream(
                        &direct_ep,
                        direct_tok.as_deref(),
                        &tid,
                        &pending.file_name,
                        &pending.source_path,
                        pending.declared_size,
                        &pending.sha256,
                        &cancel_flag,
                    )
                    .await
                {
                    Ok(DirectSendOutcome::Completed) => {
                        {
                            let mut g = mgr.state.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(entry) = g.outgoing.get_mut(&tid)
                                && !entry.is_terminal()
                            {
                                entry.response.status = QuickDropStatus::Completed;
                                entry.bytes_sent = pending.declared_size;
                                entry.error = None;
                                entry.pending_chunked = None;
                            }
                        }
                        return;
                    }
                    Ok(DirectSendOutcome::Cancelled) => {
                        // P1-R6-04: Cancelled during direct stream — stop immediately without
                        // falling back to relay chunks!
                        return;
                    }
                    Ok(DirectSendOutcome::FallbackToRelay) => {
                        if cancel_flag.load(Ordering::Acquire) {
                            return;
                        }
                        // Direct stream unreachable or interrupted mid-file -> fall back to
                        // relay chunks cleanly from chunk 0 (P1-R5-08)!
                    }
                    Err(e) => {
                        mgr.set_outgoing_status(&tid, QuickDropStatus::Failed, Some(e.to_string()));
                        return;
                    }
                }
            }

            let src_path = pending.source_path.clone();
            let declared_size = pending.declared_size;
            let open_res =
                tokio::task::spawn_blocking(move || -> Result<std::fs::File, QuickDropMgrError> {
                    let f = std::fs::File::open(&src_path).map_err(|e| {
                        QuickDropMgrError::Persistence(format!(
                            "reopen accepted source {}: {e}",
                            src_path.display()
                        ))
                    })?;
                    let meta = f.metadata().map_err(|e| {
                        QuickDropMgrError::Persistence(format!("fstat {}: {e}", src_path.display()))
                    })?;
                    if !meta.is_file() {
                        return Err(QuickDropMgrError::Validation(
                            "accepted source path is no longer a regular file".into(),
                        ));
                    }
                    if meta.len() != declared_size {
                        return Err(QuickDropMgrError::Conflict(format!(
                            "source file size changed before accept ({} != {declared_size})",
                            meta.len()
                        )));
                    }
                    Ok(f)
                })
                .await;

            let opened_file = match open_res {
                Ok(Ok(f)) => f,
                Ok(Err(e)) => {
                    mgr.set_outgoing_status(&tid, QuickDropStatus::Failed, Some(e.to_string()));
                    return;
                }
                Err(e) => {
                    mgr.set_outgoing_status(
                        &tid,
                        QuickDropStatus::Failed,
                        Some(format!("reopen task join: {e}")),
                    );
                    return;
                }
            };

            let outcome = mgr
                .run_chunked_sender_loop(
                    &tid,
                    &pending.target_device_id,
                    opened_file,
                    pending.declared_size,
                    &pending.sha256,
                    pending.total_chunks,
                    &cancel_flag,
                )
                .await;
            // P1-R5-05: NEVER mark `Completed` solely because the local sending loop finished
            // transmitting chunks! Stay in `Sending` until the receiver's authoritative
            // `status: "completed"` signal arrives (while preserving ALL terminal states!).
            if cancel_flag.load(Ordering::Acquire) {
                mgr.set_outgoing_status(&tid, QuickDropStatus::Cancelled, None);
            } else if let Err(e) = outcome {
                tracing::warn!(
                    transfer_id = %tid,
                    error = %e,
                    "quick-drop: accepted chunked sender worker failed"
                );
                mgr.set_outgoing_status(&tid, QuickDropStatus::Failed, Some(e.to_string()));
            }
        });
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_chunked_sender_worker(
        self: &Arc<Self>,
        transfer_id: String,
        target_device_id: String,
        opened_file: std::fs::File,
        bytes_total: u64,
        expected_sha256: String,
        total_chunks: u64,
        cancel_flag: Arc<AtomicBool>,
    ) {
        self.chunked_worker_launches.fetch_add(1, Ordering::AcqRel);
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let outcome = mgr
                .run_chunked_sender_loop(
                    &transfer_id,
                    &target_device_id,
                    opened_file,
                    bytes_total,
                    &expected_sha256,
                    total_chunks,
                    &cancel_flag,
                )
                .await;
            // P1-R5-05: Stay in `Sending` on local send completion awaiting receiver's
            // authoritative `status: "completed"`, and never overwrite terminal states!
            if cancel_flag.load(Ordering::Acquire) {
                mgr.set_outgoing_status(&transfer_id, QuickDropStatus::Cancelled, None);
            } else if let Err(e) = outcome {
                tracing::warn!(
                    transfer_id = %transfer_id,
                    error = %e,
                    "quick-drop: chunked sender worker failed"
                );
                mgr.set_outgoing_status(
                    &transfer_id,
                    QuickDropStatus::Failed,
                    Some(e.to_string()),
                );
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_chunked_sender_loop(
        &self,
        transfer_id: &str,
        target_device_id: &str,
        opened_file: std::fs::File,
        bytes_total: u64,
        expected_sha256: &str,
        total_chunks: u64,
        cancel_flag: &AtomicBool,
    ) -> Result<(), QuickDropMgrError> {
        let url = format!("{}/api/account/quick-drop/relay", self.server_url);
        let client = meshharbor_node_core::http_client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| QuickDropMgrError::Relay(format!("build chunk http client: {e}")))?;

        let file_arc = Arc::new(Mutex::new(opened_file));
        let mut overall_hasher = Sha256::new();
        let mut sent_bytes: u64 = 0;

        for chunk_index in 0..total_chunks {
            if cancel_flag.load(Ordering::Acquire) {
                return Ok(());
            }
            let f_clone = Arc::clone(&file_arc);
            let chunk = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, std::io::Error> {
                let mut f = f_clone.lock().unwrap_or_else(|e| e.into_inner());
                let mut buf = vec![0u8; CHUNKED_TRANSFER_CHUNK_BYTES];
                let mut filled = 0usize;
                while filled < buf.len() {
                    let n = f.read(&mut buf[filled..])?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                buf.truncate(filled);
                Ok(buf)
            })
            .await
            .map_err(|e| QuickDropMgrError::Persistence(format!("chunk read join: {e}")))?
            .map_err(|e| QuickDropMgrError::Persistence(format!("chunk read: {e}")))?;

            if chunk.is_empty() {
                return Err(QuickDropMgrError::Persistence(
                    "unexpected EOF while streaming chunked Quick Drop file".into(),
                ));
            }
            let offset = sent_bytes;
            sent_bytes = sent_bytes.saturating_add(chunk.len() as u64);
            if sent_bytes > bytes_total {
                return Err(QuickDropMgrError::Conflict(
                    "file grew beyond declared size during chunked transfer".into(),
                ));
            }
            overall_hasher.update(&chunk);
            let chunk_sha256 = hex::encode(Sha256::digest(&chunk));
            let chunk_b64 = B64.encode(&chunk);

            let frame = serde_json::json!({
                "signal_type": "chunk",
                "transfer_id": transfer_id,
                "source_device_id": self.device_id,
                "target_device_id": target_device_id,
                "chunk_index": chunk_index,
                "total_chunks": total_chunks,
                "offset": offset,
                "chunk_bytes": chunk.len(),
                "chunk_sha256": chunk_sha256,
                "chunk_b64": chunk_b64,
            });

            let mut delivered = false;
            let mut last_err = String::new();
            for attempt in 0..3u32 {
                if cancel_flag.load(Ordering::Acquire) {
                    return Ok(());
                }
                match client
                    .post(&url)
                    .bearer_auth(&self.agent_token)
                    .json(&frame)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        // P1-R5-05: Parse every chunk HTTP 2xx JSON body and reject
                        // application-level delivery failure (`ok == false` / `delivered == false`
                        // / `delivery_status == offline|publish_failed` / malformed JSON)!
                        let body_bytes = resp.bytes().await.unwrap_or_default();
                        match evaluate_chunk_relay_response(&body_bytes) {
                            Ok(()) => {
                                delivered = true;
                                break;
                            }
                            Err(app_err) => {
                                last_err = app_err;
                            }
                        }
                    }
                    Ok(resp) => {
                        let status = resp.status();
                        let txt = resp.text().await.unwrap_or_default();
                        last_err = format!("HTTP {}: {txt}", status.as_u16());
                        if status.is_client_error() {
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = e.to_string();
                    }
                }
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt + 1))).await;
                }
            }
            if !delivered {
                return Err(QuickDropMgrError::Relay(format!(
                    "chunk {chunk_index}/{total_chunks} failed: {last_err}"
                )));
            }
            {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = g.outgoing.get_mut(transfer_id) {
                    entry.bytes_sent = sent_bytes;
                }
            }
        }

        if sent_bytes != bytes_total {
            return Err(QuickDropMgrError::Conflict(format!(
                "chunked transfer size mismatch: sent {sent_bytes} != declared {bytes_total}"
            )));
        }
        let final_sha = hex::encode(overall_hasher.finalize());
        if !final_sha.eq_ignore_ascii_case(expected_sha256) {
            return Err(QuickDropMgrError::Conflict(
                "source file digest changed during chunked transfer".into(),
            ));
        }
        Ok(())
    }

    fn set_outgoing_status(
        &self,
        transfer_id: &str,
        status: QuickDropStatus,
        error: Option<String>,
    ) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.outgoing.get_mut(transfer_id) {
            // P1-R5-05: Protect ALL terminal states (`Completed | Failed | Rejected | Cancelled`)
            // against being overwritten by subsequent worker exits or late status messages!
            if entry.is_terminal() {
                return;
            }
            entry.response.status = status;
            if status == QuickDropStatus::Completed {
                entry.bytes_sent = entry.response.bytes_total;
                entry.pending_chunked = None;
            } else if matches!(status, QuickDropStatus::Failed | QuickDropStatus::Cancelled) {
                entry.pending_chunked = None;
            }
            if let Some(err) = error {
                entry.error = Some(err);
            }
        }
    }

    /// Handle an incoming Quick Drop signal delivered over the authenticated agent WS.
    /// Supports initial offers, chunked data frames (`signal_type: "chunk"`), receiver
    /// accept/reject/status transitions for outgoing transfers (P1-R4-04), and cancellation.
    pub fn handle_incoming_signal(
        self: &Arc<Self>,
        payload: serde_json::Value,
    ) -> Result<PendingDropRequest, QuickDropMgrError> {
        let transfer_id = payload
            .get("transfer_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
        if transfer_id.is_empty() || transfer_id.len() > 128 {
            return Err(QuickDropMgrError::Validation(
                "missing or invalid transfer_id in QuickDropSignal".into(),
            ));
        }

        let action = payload
            .get("action")
            .and_then(|v| v.as_str())
            .or_else(|| payload.get("signal_type").and_then(|v| v.as_str()))
            .unwrap_or("offer")
            .trim()
            .to_ascii_lowercase();
        let status_field = payload
            .get("status")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase());

        if action == "cancel" {
            return self.handle_incoming_cancel(&transfer_id);
        }
        if action == "chunk" {
            return self.handle_incoming_chunk(&transfer_id, &payload);
        }
        if action == "complete" {
            let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = g.incoming.get(&transfer_id) {
                return Ok(entry.request.clone());
            }
            return Err(QuickDropMgrError::NotFound(format!(
                "quick drop transfer `{transfer_id}` not found"
            )));
        }
        if matches!(action.as_str(), "accept" | "reject" | "respond" | "status") {
            return self.handle_outgoing_signal_transition(
                &transfer_id,
                &action,
                status_field.as_deref(),
                &payload,
            );
        }

        let kind: QuickDropKind = payload
            .get("kind")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or(QuickDropKind::File);
        let cross_account = payload
            .get("cross_account")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let raw_is_own_device = payload
            .get("is_own_device")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // HARD INVARIANT: A cross-account transfer is NEVER treated as an own-device transfer.
        let is_own_device = raw_is_own_device && !cross_account;
        let sender_label = payload
            .get("sender_label")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let bytes_total = payload
            .get("bytes_total")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                QuickDropMgrError::Validation("missing bytes_total in QuickDropSignal".into())
            })?;
        let file_name = payload
            .get("file_name")
            .and_then(|v| v.as_str())
            .map(sanitize_drop_filename)
            .transpose()?;

        // Require non-empty valid 64-hex SHA-256 up front!
        let sha256 = payload
            .get("sha256")
            .and_then(|v| v.as_str())
            .and_then(validate_sha256_hex)
            .ok_or_else(|| {
                QuickDropMgrError::Validation(
                    "missing or invalid 64-hex sha256 digest in QuickDropSignal".into(),
                )
            })?;

        let (download_dir, auto_accept, cross_account_policy, configured_max_bytes) = {
            let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                g.config.download_dir.clone(),
                g.config.auto_accept_own_devices,
                g.config.accept_cross_account_from,
                g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES),
            )
        };

        // Enforce kind-specific ceiling BEFORE decoding any payload!
        let kind_cap: u64 = match kind {
            QuickDropKind::Text => configured_max_bytes.min(QUICK_DROP_MAX_TEXT_BYTES as u64),
            QuickDropKind::File => configured_max_bytes.min(QUICK_DROP_MAX_FILE_BYTES),
        };
        if kind == QuickDropKind::Text && bytes_total == 0 {
            return Err(QuickDropMgrError::Validation(
                "incoming text drop must not be empty".into(),
            ));
        }
        if bytes_total > kind_cap {
            return Err(QuickDropMgrError::PayloadTooLarge(format!(
                "incoming {:?} drop size {bytes_total} exceeds limit {kind_cap} bytes",
                kind
            )));
        }

        // Bound encoded Base64 length BEFORE decoding, validate decoded vs declared length,
        // and verify SHA-256 before storing/persisting.
        let inline_bytes = match payload.get("inline_content_b64").and_then(|v| v.as_str()) {
            Some(b64_raw) => {
                let b64 = b64_raw.trim();
                let max_inline_raw = kind_cap.min(INLINE_RELAY_MAX_BYTES) as usize;
                let max_b64_len = (max_inline_raw / 3 + 2) * 4 + 16;
                if b64.len() > max_b64_len {
                    return Err(QuickDropMgrError::PayloadTooLarge(format!(
                        "encoded inline base64 length {} exceeds bound {}",
                        b64.len(),
                        max_b64_len
                    )));
                }
                let decoded = B64.decode(b64).map_err(|e| {
                    QuickDropMgrError::Validation(format!("invalid inline_content_b64: {e}"))
                })?;
                if decoded.len() as u64 != bytes_total {
                    return Err(QuickDropMgrError::Validation(format!(
                        "declared bytes_total ({bytes_total}) does not match decoded length ({})",
                        decoded.len()
                    )));
                }
                if kind == QuickDropKind::Text && std::str::from_utf8(&decoded).is_err() {
                    return Err(QuickDropMgrError::Validation(
                        "incoming text drop is not valid UTF-8".into(),
                    ));
                }
                let actual_sha = hex::encode(Sha256::digest(&decoded));
                if !actual_sha.eq_ignore_ascii_case(&sha256) {
                    return Err(QuickDropMgrError::Validation(format!(
                        "incoming inline payload sha256 mismatch (expected {sha256}, actual {actual_sha})"
                    )));
                }
                Some(decoded)
            }
            None => {
                if kind == QuickDropKind::Text {
                    return Err(QuickDropMgrError::Validation(
                        "incoming text drop requires inline_content_b64".into(),
                    ));
                }
                None
            }
        };

        // Server-verified Platform Superadmin authority bypasses recipient policy & manual
        // confirmation (`superadmin_auto_accept: true` stamped exclusively by central server).
        // Ordinary cross-account transfers ALWAYS require explicit manual receiver confirmation
        // even when `auto_accept_own_devices == true`!
        let auth_is_superadmin = payload
            .get("auth_basis")
            .and_then(|v| v.as_str())
            .is_some_and(|b| b.eq_ignore_ascii_case("superadmin"));
        let superadmin_auto_accept = payload
            .get("superadmin_auto_accept")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || (auth_is_superadmin
                && payload
                    .get("auto_accept")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false));
        if cross_account
            && !superadmin_auto_accept
            && cross_account_policy == CrossAccountDropPolicy::None
        {
            return Err(QuickDropMgrError::Validation(
                "cross-account Quick Drop is disabled on this device".into(),
            ));
        }
        let needs_consent = requires_receiver_consent_for_transfer(
            is_own_device,
            cross_account,
            auto_accept,
            superadmin_auto_accept,
        );
        let mut req = PendingDropRequest {
            transfer_id: transfer_id.clone(),
            sender_device_id: payload
                .get("source_device_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            sender_device_name: payload
                .get("source_device_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown device")
                .to_string(),
            sender_user_id: payload
                .get("sender_user_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            sender_label,
            cross_account,
            is_own_device,
            kind,
            file_name,
            text_preview: payload
                .get("text_preview")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            bytes_total,
            sha256: Some(sha256),
            status: if needs_consent {
                QuickDropStatus::AwaitingAccept
            } else {
                QuickDropStatus::Sending
            },
            created_at_ms: now_unix_ms(),
        };

        let offer_direct_token = payload
            .get("direct_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(str::to_string);

        // P1-R5-06 / P1-R6-05: Atomically check for an already-tracked `transfer_id` (returning
        // idempotent existing state without overwriting or discarding receive_session/progress!),
        // run `evict_terminal_or_reject_capacity()`, and insert a uniquely generation-tagged
        // active reservation UNDER THE MUTEX BEFORE ANY DISK I/O!
        let my_gen = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = g.incoming.get(&transfer_id) {
                return Ok(existing.request.clone());
            }
            evict_terminal_or_reject_capacity(&mut g.incoming)?;
            let gen_id = self.next_incoming_gen.fetch_add(1, Ordering::AcqRel) + 1;
            g.incoming.insert(
                transfer_id.clone(),
                StoredIncomingPayload {
                    reservation_gen: gen_id,
                    request: req.clone(),
                    inline_bytes: if needs_consent {
                        inline_bytes.clone()
                    } else {
                        None
                    },
                    receive_session: None,
                    next_chunk_index: 0,
                    bytes_received: 0,
                    saved_path: None,
                    rejected: false,
                    error: None,
                    authorized_direct_token: offer_direct_token,
                },
            );
            gen_id
        };

        if needs_consent {
            return Ok(req);
        }

        // Now perform disk I/O ONLY AFTER the incoming slot is atomically reserved.
        // If disk open/write fails, clean up ONLY our own `my_gen` reservation (`P1-R6-05`)!
        let mut publish_direct_meta: Option<(SocketAddr, String)> = None;
        if let Some(raw) = inline_bytes.as_deref() {
            match persist_drop_bytes(Path::new(&download_dir), &req, raw, kind_cap) {
                Ok(path) => {
                    let mut remove_written_file = false;
                    {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = g.incoming.get_mut(&transfer_id)
                            && entry.reservation_gen == my_gen
                        {
                            if entry.is_terminal() {
                                remove_written_file = true;
                            } else {
                                entry.saved_path = Some(path.clone());
                                entry.bytes_received = bytes_total;
                                entry.request.status = QuickDropStatus::Completed;
                                entry.error = None;
                                req.status = QuickDropStatus::Completed;
                            }
                        } else {
                            remove_written_file = true;
                        }
                    }
                    if remove_written_file {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                Err(e) => {
                    {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if g.incoming
                            .get(&transfer_id)
                            .is_some_and(|cur| cur.reservation_gen == my_gen)
                        {
                            g.incoming.remove(&transfer_id);
                        }
                    }
                    self.publish_relay_status(
                        &transfer_id,
                        "failed",
                        0,
                        bytes_total,
                        Some(e.to_string()),
                    );
                    return Err(e);
                }
            }
        } else {
            // Chunked auto-accepted file transfer: open `.part` receive session now.
            let fname = resolve_drop_filename(&req);
            match DropReceiveSession::start(
                Path::new(&download_dir),
                &fname,
                &req.transfer_id,
                req.bytes_total,
                kind_cap,
            ) {
                Ok(session) => {
                    let direct_addr_opt = self.advertised_direct_addr();
                    let direct_sec_opt = self.current_direct_secret();
                    let mut cancel_new_session = false;
                    let mut session_opt = Some(session);
                    {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = g.incoming.get_mut(&transfer_id)
                            && entry.reservation_gen == my_gen
                        {
                            if entry.is_terminal() {
                                cancel_new_session = true;
                            } else {
                                entry.receive_session = session_opt.take();
                                entry.request.status = QuickDropStatus::Sending;
                                req.status = QuickDropStatus::Sending;
                                if let (Some(addr), Some(sec), Some(sha)) = (
                                    direct_addr_opt,
                                    direct_sec_opt.as_deref(),
                                    entry.request.sha256.as_deref(),
                                ) {
                                    let tok = compute_direct_auth_token(
                                        sec,
                                        &transfer_id,
                                        sha,
                                        entry.request.bytes_total,
                                    );
                                    entry.authorized_direct_token = Some(tok.clone());
                                    publish_direct_meta = Some((addr, tok));
                                }
                            }
                        } else {
                            cancel_new_session = true;
                        }
                    }
                    if cancel_new_session && let Some(s) = session_opt.take() {
                        let _ = s.cancel();
                    }
                }
                Err(e) => {
                    let err: QuickDropMgrError = e.into();
                    {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if g.incoming
                            .get(&transfer_id)
                            .is_some_and(|cur| cur.reservation_gen == my_gen)
                        {
                            g.incoming.remove(&transfer_id);
                        }
                    }
                    self.publish_relay_status(
                        &transfer_id,
                        "failed",
                        0,
                        bytes_total,
                        Some(err.to_string()),
                    );
                    return Err(err);
                }
            }
        }

        // Audit A R4-P1-02: publish authoritative status back to central relay when auto-accepted.
        if req.status == QuickDropStatus::Completed {
            self.publish_relay_status(&transfer_id, "completed", bytes_total, bytes_total, None);
        } else if req.status == QuickDropStatus::Sending {
            self.publish_relay_status_with_direct(
                &transfer_id,
                "sending",
                0,
                bytes_total,
                None,
                publish_direct_meta,
            );
        }
        Ok(req)
    }

    /// Handle receiver accept/reject/status transitions for an outgoing transfer (P1-R4-04 /
    /// P1-R5-03 / P1-R5-05).
    fn handle_outgoing_signal_transition(
        self: &Arc<Self>,
        transfer_id: &str,
        action: &str,
        status_field: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<PendingDropRequest, QuickDropMgrError> {
        let is_accept = action == "accept"
            || (action == "respond" && payload.get("accept").and_then(|v| v.as_bool()) == Some(true))
            || (action == "status" && status_field == Some("sending"));
        let is_reject = action == "reject"
            || (action == "respond"
                && payload.get("accept").and_then(|v| v.as_bool()) == Some(false))
            || (action == "status" && status_field == Some("rejected"));
        let err_msg = payload
            .get("error")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let direct_override_from_signal: Option<(SocketAddr, String)> = payload
            .get("direct_addr")
            .and_then(|v| v.as_str())
            .and_then(|s| s.trim().parse::<SocketAddr>().ok())
            .filter(|addr| is_allowed_direct_peer_ip(addr.ip()))
            .and_then(|addr| {
                payload
                    .get("direct_token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && t.len() <= 128)
                    .map(|tok| (addr, tok.to_string()))
            });

        let mut to_launch: Option<(
            PendingChunkedSend,
            Arc<AtomicBool>,
            Option<(SocketAddr, String)>,
        )> = None;
        let summary_req: PendingDropRequest;
        {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entry = g.outgoing.get_mut(transfer_id).ok_or_else(|| {
                QuickDropMgrError::NotFound(format!(
                    "quick drop outgoing transfer `{transfer_id}` not found"
                ))
            })?;

            // P1-R5-05: Never overwrite any terminal state (`Completed | Failed | Rejected | Cancelled`).
            if !entry.is_terminal() {
                if is_accept {
                    entry.early_accepted = true;
                    if let Some(ov) = direct_override_from_signal {
                        entry.direct_override = Some(ov);
                    }
                    if matches!(
                        entry.response.status,
                        QuickDropStatus::AwaitingAccept | QuickDropStatus::Queued
                    ) {
                        entry.response.status = QuickDropStatus::Sending;
                    }
                    if let Some(pending) = entry.pending_chunked.clone() {
                        to_launch = Some((
                            pending,
                            Arc::clone(&entry.cancel_flag),
                            entry.direct_override.clone(),
                        ));
                    }
                } else if is_reject {
                    entry.cancel_flag.store(true, Ordering::Release);
                    entry.rejected = true;
                    entry.response.status = QuickDropStatus::Cancelled;
                    entry.error = err_msg.or_else(|| Some("rejected by receiver".into()));
                    entry.pending_chunked = None;
                } else if action == "status" {
                    match status_field {
                        Some("completed") => {
                            entry.response.status = QuickDropStatus::Completed;
                            entry.bytes_sent = entry.response.bytes_total;
                            entry.error = None;
                            entry.pending_chunked = None;
                        }
                        Some("failed") => {
                            entry.cancel_flag.store(true, Ordering::Release);
                            entry.response.status = QuickDropStatus::Failed;
                            entry.error = err_msg;
                            entry.pending_chunked = None;
                        }
                        Some("cancelled") | Some("canceled") => {
                            entry.cancel_flag.store(true, Ordering::Release);
                            entry.response.status = QuickDropStatus::Cancelled;
                            entry.error = err_msg;
                            entry.pending_chunked = None;
                        }
                        _ => {}
                    }
                }
            }

            summary_req = PendingDropRequest {
                transfer_id: entry.response.transfer_id.clone(),
                sender_device_id: self.device_id.clone(),
                sender_device_name: self.device_name.clone(),
                sender_user_id: String::new(),
                sender_label: None,
                cross_account: false,
                is_own_device: true,
                kind: QuickDropKind::File,
                file_name: entry
                    .pending_chunked
                    .as_ref()
                    .map(|p| p.file_name.clone()),
                text_preview: None,
                bytes_total: entry.response.bytes_total,
                sha256: entry.pending_chunked.as_ref().map(|p| p.sha256.clone()),
                status: entry.response.status,
                created_at_ms: now_unix_ms(),
            };
        }

        if let Some((pending, cancel_flag, direct_ov)) = to_launch {
            let _ = self.trigger_pending_chunked_send(transfer_id, pending, cancel_flag, direct_ov);
        }
        Ok(summary_req)
    }

    fn handle_incoming_cancel(
        &self,
        transfer_id: &str,
    ) -> Result<PendingDropRequest, QuickDropMgrError> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cancelled_out = g.outgoing.get_mut(transfer_id).map(|out| {
            if !out.is_terminal() {
                out.cancel_flag.store(true, Ordering::Release);
                out.response.status = QuickDropStatus::Cancelled;
                out.pending_chunked = None;
            }
            (
                out.response.transfer_id.clone(),
                out.response.bytes_total,
                out.response.status,
            )
        });
        if let Some((out_tid, out_total, out_status)) = cancelled_out
            && !g.incoming.contains_key(transfer_id)
        {
            return Ok(PendingDropRequest {
                transfer_id: out_tid,
                sender_device_id: self.device_id.clone(),
                sender_device_name: self.device_name.clone(),
                sender_user_id: String::new(),
                sender_label: None,
                cross_account: false,
                is_own_device: true,
                kind: QuickDropKind::File,
                file_name: None,
                text_preview: None,
                bytes_total: out_total,
                sha256: None,
                status: out_status,
                created_at_ms: now_unix_ms(),
            });
        }
        let entry = g.incoming.get_mut(transfer_id).ok_or_else(|| {
            QuickDropMgrError::NotFound(format!("quick drop transfer `{transfer_id}` not found"))
        })?;
        if !entry.is_terminal() {
            if let Some(session) = entry.receive_session.take() {
                let _ = session.cancel();
            }
            entry.inline_bytes = None;
            entry.request.status = QuickDropStatus::Cancelled;
        }
        let bytes_recv = entry.bytes_received;
        let bytes_total = entry.request.bytes_total;
        let out_req = entry.request.clone();
        drop(g);
        if out_req.status == QuickDropStatus::Cancelled {
            self.publish_relay_status(transfer_id, "cancelled", bytes_recv, bytes_total, None);
        }
        Ok(out_req)
    }

    fn handle_incoming_chunk(
        &self,
        transfer_id: &str,
        payload: &serde_json::Value,
    ) -> Result<PendingDropRequest, QuickDropMgrError> {
        let chunk_index = payload
            .get("chunk_index")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| QuickDropMgrError::Validation("missing chunk_index".into()))?;
        let offset = payload
            .get("offset")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| QuickDropMgrError::Validation("missing offset".into()))?;
        let chunk_sha = payload
            .get("chunk_sha256")
            .and_then(|v| v.as_str())
            .and_then(validate_sha256_hex)
            .ok_or_else(|| {
                QuickDropMgrError::Validation("missing or invalid 64-hex chunk_sha256".into())
            })?;
        let b64 = payload
            .get("chunk_b64")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .ok_or_else(|| QuickDropMgrError::Validation("missing chunk_b64".into()))?;

        // Bound Base64 length BEFORE decoding!
        let max_b64_len = (CHUNKED_TRANSFER_CHUNK_BYTES / 3 + 2) * 4 + 16;
        if b64.len() > max_b64_len {
            return Err(QuickDropMgrError::PayloadTooLarge(format!(
                "chunk_b64 length {} exceeds bound {max_b64_len}",
                b64.len()
            )));
        }
        let raw_chunk = B64
            .decode(b64)
            .map_err(|e| QuickDropMgrError::Validation(format!("invalid chunk_b64: {e}")))?;
        if raw_chunk.len() > CHUNKED_TRANSFER_CHUNK_BYTES {
            return Err(QuickDropMgrError::PayloadTooLarge(format!(
                "decoded chunk {} exceeds max chunk size {CHUNKED_TRANSFER_CHUNK_BYTES}",
                raw_chunk.len()
            )));
        }
        let actual_chunk_sha = hex::encode(Sha256::digest(&raw_chunk));
        if !actual_chunk_sha.eq_ignore_ascii_case(&chunk_sha) {
            return Err(QuickDropMgrError::Validation(format!(
                "chunk {chunk_index} sha256 mismatch"
            )));
        }

        let mut publish_transition: Option<(&'static str, u64, u64, Option<String>)> = None;
        let result = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let download_dir = PathBuf::from(&g.config.download_dir);
            let max_bytes = g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
            let entry = g.incoming.get_mut(transfer_id).ok_or_else(|| {
                QuickDropMgrError::NotFound(format!("quick drop transfer `{transfer_id}` not found"))
            })?;
            if entry.request.status != QuickDropStatus::Sending {
                return Err(QuickDropMgrError::Conflict(format!(
                    "transfer `{transfer_id}` is not accepting chunks (status={:?})",
                    entry.request.status
                )));
            }
            if chunk_index != entry.next_chunk_index {
                return Err(QuickDropMgrError::Validation(format!(
                    "out-of-order chunk_index {chunk_index} (expected {})",
                    entry.next_chunk_index
                )));
            }
            // P1-R5-08: If a prior direct `MHQD1` stream was interrupted mid-transfer and
            // cleaned its partial `.part`, open a fresh `DropReceiveSession` cleanly on
            // incoming relay `chunk 0` so sender relay fallback succeeds end-to-end!
            if entry.receive_session.is_none() && chunk_index == 0 && offset == 0 {
                let kind_cap = match entry.request.kind {
                    QuickDropKind::Text => max_bytes.min(QUICK_DROP_MAX_TEXT_BYTES as u64),
                    QuickDropKind::File => max_bytes.min(QUICK_DROP_MAX_FILE_BYTES),
                };
                let fname = resolve_drop_filename(&entry.request);
                match DropReceiveSession::start(
                    &download_dir,
                    &fname,
                    &entry.request.transfer_id,
                    entry.request.bytes_total,
                    kind_cap,
                ) {
                    Ok(fresh) => {
                        entry.receive_session = Some(fresh);
                        entry.bytes_received = 0;
                        entry.error = None;
                    }
                    Err(e) => {
                        let err: QuickDropMgrError = e.into();
                        entry.request.status = QuickDropStatus::Failed;
                        entry.error = Some(err.to_string());
                        let bytes_total = entry.request.bytes_total;
                        let bytes_recv = entry.bytes_received;
                        drop(g);
                        self.publish_relay_status(
                            transfer_id,
                            "failed",
                            bytes_recv,
                            bytes_total,
                            Some(err.to_string()),
                        );
                        return Err(err);
                    }
                }
            }
            let Some(session) = entry.receive_session.as_mut() else {
                entry.request.status = QuickDropStatus::Failed;
                let msg = "missing active receive session for chunked transfer".to_string();
                entry.error = Some(msg.clone());
                let bytes_total = entry.request.bytes_total;
                let bytes_recv = entry.bytes_received;
                drop(g);
                self.publish_relay_status(
                    transfer_id,
                    "failed",
                    bytes_recv,
                    bytes_total,
                    Some(msg.clone()),
                );
                return Err(QuickDropMgrError::Conflict(msg));
            };
            if offset != session.written_bytes() {
                return Err(QuickDropMgrError::Validation(format!(
                    "chunk offset mismatch: got {offset}, expected {}",
                    session.written_bytes()
                )));
            }
            let written = match session.write_chunk(&raw_chunk) {
                Ok(w) => w,
                Err(e) => {
                    if let Some(s) = entry.receive_session.take() {
                        let _ = s.cancel();
                    }
                    let err: QuickDropMgrError = e.into();
                    entry.request.status = QuickDropStatus::Failed;
                    entry.error = Some(err.to_string());
                    let bytes_total = entry.request.bytes_total;
                    let bytes_recv = entry.bytes_received;
                    drop(g);
                    self.publish_relay_status(
                        transfer_id,
                        "failed",
                        bytes_recv,
                        bytes_total,
                        Some(err.to_string()),
                    );
                    return Err(err);
                }
            };
            entry.next_chunk_index = entry.next_chunk_index.saturating_add(1);
            entry.bytes_received = written;

            if written == entry.request.bytes_total {
                let session = entry.receive_session.take().unwrap();
                match session.finalize(entry.request.sha256.as_deref()) {
                    Ok((final_path, _, _)) => {
                        entry.saved_path = Some(final_path);
                        entry.request.status = QuickDropStatus::Completed;
                        entry.error = None;
                        publish_transition =
                            Some(("completed", written, entry.request.bytes_total, None));
                    }
                    Err(e) => {
                        let err: QuickDropMgrError = e.into();
                        entry.request.status = QuickDropStatus::Failed;
                        entry.error = Some(err.to_string());
                        let bytes_total = entry.request.bytes_total;
                        drop(g);
                        self.publish_relay_status(
                            transfer_id,
                            "failed",
                            written,
                            bytes_total,
                            Some(err.to_string()),
                        );
                        return Err(err);
                    }
                }
            }
            Ok(entry.request.clone())
        };

        if let Some((status, bytes_sent, bytes_total, err)) = publish_transition {
            self.publish_relay_status(transfer_id, status, bytes_sent, bytes_total, err);
        }
        result
    }

    pub fn respond(
        &self,
        req: QuickDropRespondRequest,
    ) -> Result<PendingDropRequest, QuickDropMgrError> {
        let tid = req.transfer_id.trim().to_string();
        let direct_addr_opt = self.advertised_direct_addr();
        let direct_sec_opt = self.current_direct_secret();
        let (out_req, publish_status, bytes_sent, bytes_total, direct_meta) = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let download_dir = PathBuf::from(&g.config.download_dir);
            let max_bytes = g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
            let entry = g.incoming.get_mut(&tid).ok_or_else(|| {
                QuickDropMgrError::NotFound(format!(
                    "quick drop transfer `{}` not found",
                    req.transfer_id
                ))
            })?;

            // Enforce explicit state transitions: only AwaitingAccept can be responded to!
            if entry.request.status != QuickDropStatus::AwaitingAccept {
                return Err(QuickDropMgrError::Conflict(format!(
                    "quick drop transfer `{}` cannot transition from {:?}",
                    entry.request.transfer_id, entry.request.status
                )));
            }

            if !req.accept {
                entry.rejected = true;
                entry.request.status = QuickDropStatus::Cancelled;
                entry.inline_bytes = None;
                entry.error = Some("rejected by receiver".into());
                if let Some(s) = entry.receive_session.take() {
                    let _ = s.cancel();
                }
                (
                    entry.request.clone(),
                    "rejected",
                    0u64,
                    entry.request.bytes_total,
                    None,
                )
            } else {
                let kind_cap = match entry.request.kind {
                    QuickDropKind::Text => max_bytes.min(QUICK_DROP_MAX_TEXT_BYTES as u64),
                    QuickDropKind::File => max_bytes.min(QUICK_DROP_MAX_FILE_BYTES),
                };

                // Retain `inline_bytes` ownership until disk commit succeeds!
                if let Some(raw) = entry.inline_bytes.as_deref() {
                    let saved = persist_drop_bytes(&download_dir, &entry.request, raw, kind_cap)?;
                    // Commit succeeded -> now release inline buffer and mark Completed!
                    entry.inline_bytes = None;
                    entry.saved_path = Some(saved);
                    entry.bytes_received = entry.request.bytes_total;
                    entry.request.status = QuickDropStatus::Completed;
                    entry.error = None;
                    (
                        entry.request.clone(),
                        "completed",
                        entry.request.bytes_total,
                        entry.request.bytes_total,
                        None,
                    )
                } else {
                    // Chunked > 4 MiB transfer accepted: open `.part` receive session and enter Sending.
                    let fname = resolve_drop_filename(&entry.request);
                    let session = DropReceiveSession::start(
                        &download_dir,
                        &fname,
                        &entry.request.transfer_id,
                        entry.request.bytes_total,
                        kind_cap,
                    )?;
                    entry.receive_session = Some(session);
                    entry.next_chunk_index = 0;
                    entry.bytes_received = 0;
                    entry.request.status = QuickDropStatus::Sending;
                    entry.error = None;
                    let direct_meta = if let (Some(addr), Some(sec), Some(sha)) = (
                        direct_addr_opt,
                        direct_sec_opt.as_deref(),
                        entry.request.sha256.as_deref(),
                    ) {
                        let tok = compute_direct_auth_token(
                            sec,
                            &tid,
                            sha,
                            entry.request.bytes_total,
                        );
                        entry.authorized_direct_token = Some(tok.clone());
                        Some((addr, tok))
                    } else {
                        None
                    };
                    (
                        entry.request.clone(),
                        "sending",
                        0u64,
                        entry.request.bytes_total,
                        direct_meta,
                    )
                }
            }
        };

        // Audit A R4-P1-02 / P1-R5-07: publish authoritative accept/reject/complete status
        // (plus `direct_addr` + authenticated `direct_token` when entering `sending`)!
        // For accepted inline transfers (`publish_status == "completed"`), emit strictly
        // ordered `sending` -> `completed` so central state transitions cleanly out of
        // `awaiting_accept` before marking `completed`!
        if publish_status == "completed" {
            self.publish_inline_accept_and_complete(&tid, bytes_sent, bytes_total);
        } else {
            let err = if publish_status == "rejected" {
                Some("rejected by receiver".into())
            } else {
                None
            };
            self.publish_relay_status_with_direct(
                &tid,
                publish_status,
                bytes_sent,
                bytes_total,
                err,
                direct_meta,
            );
        }
        Ok(out_req)
    }

    pub fn cancel(
        &self,
        req: QuickDropCancelRequest,
    ) -> Result<serde_json::Value, QuickDropMgrError> {
        let tid = req.transfer_id.trim().to_string();
        let mut publish_cancel: Option<(u64, u64)> = None;
        {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut found = false;
            if let Some(inc) = g.incoming.get_mut(&tid) {
                if !inc.is_terminal() {
                    if let Some(s) = inc.receive_session.take() {
                        let _ = s.cancel();
                    }
                    inc.request.status = QuickDropStatus::Cancelled;
                    inc.inline_bytes = None;
                    publish_cancel = Some((inc.bytes_received, inc.request.bytes_total));
                }
                found = true;
            }
            if let Some(out) = g.outgoing.get_mut(&tid) {
                if !out.is_terminal() {
                    out.cancel_flag.store(true, Ordering::Release);
                    out.response.status = QuickDropStatus::Cancelled;
                    out.pending_chunked = None;
                }
                found = true;
            }
            if !found {
                return Err(QuickDropMgrError::NotFound(format!(
                    "transfer `{tid}` not found"
                )));
            }
        }
        if let Some((bytes_recv, bytes_total)) = publish_cancel {
            self.publish_relay_status(&tid, "cancelled", bytes_recv, bytes_total, None);
        }
        Ok(serde_json::json!({
            "transfer_id": tid,
            "status": QuickDropStatus::Cancelled,
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectSendOutcome {
    Completed,
    Cancelled,
    FallbackToRelay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OfferRelayVerdict {
    AwaitingConsent,
    Delivered,
    Failed(String),
}

/// P1-R6-03: Strict typed JSON boolean parser — if `field` is present and NOT a JSON boolean
/// (e.g. `"false"`, `0`, `null`, object/array), fail closed immediately instead of treating it
/// as absent!
fn parse_strict_optional_bool(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<bool>, String> {
    match obj.get(field) {
        None => Ok(None),
        Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!(
            "Quick Drop relay returned malformed non-boolean `{field}` field"
        )),
    }
}

/// P1-R6-03: Strict typed JSON string parser — if `field` is present and NOT a JSON string,
/// fail closed immediately instead of treating it as absent!
fn parse_strict_optional_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<&'a str>, String> {
    match obj.get(field) {
        None => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!(
            "Quick Drop relay returned malformed non-string `{field}` field"
        )),
    }
}

/// P1-R5-04 / P1-R6-03: Strictly validate field types AND check explicit negative delivery
/// indicators FIRST (`ok == false`, `delivered == false`, `delivery_status == offline|...`,
/// `target_online == false`) BEFORE positive branches (`requires_receiver_consent`,
/// `target_online`, `delivered`), failing closed on ANY wrong-typed, malformed, or unrecognized
/// HTTP 2xx body!
fn evaluate_offer_relay_response(raw_body: &[u8]) -> OfferRelayVerdict {
    let v: serde_json::Value = match serde_json::from_slice::<serde_json::Value>(raw_body) {
        Ok(val) if val.is_object() => val,
        Ok(_) => {
            return OfferRelayVerdict::Failed(
                "Quick Drop relay returned non-object JSON response".into(),
            );
        }
        Err(e) => {
            return OfferRelayVerdict::Failed(format!(
                "Quick Drop relay returned malformed JSON response: {e}"
            ));
        }
    };
    let obj = v.as_object().expect("checked is_object");

    let err_detail = |default: &str| -> String {
        obj.get("error")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string()
    };

    let ok_val = match parse_strict_optional_bool(obj, "ok") {
        Ok(val) => val,
        Err(msg) => return OfferRelayVerdict::Failed(msg),
    };
    let delivered_val = match parse_strict_optional_bool(obj, "delivered") {
        Ok(val) => val,
        Err(msg) => return OfferRelayVerdict::Failed(msg),
    };
    let target_online_val = match parse_strict_optional_bool(obj, "target_online") {
        Ok(val) => val,
        Err(msg) => return OfferRelayVerdict::Failed(msg),
    };
    let consent_val = match parse_strict_optional_bool(obj, "requires_receiver_consent") {
        Ok(val) => val,
        Err(msg) => return OfferRelayVerdict::Failed(msg),
    };
    let delivery_status_val = match parse_strict_optional_str(obj, "delivery_status") {
        Ok(val) => val,
        Err(msg) => return OfferRelayVerdict::Failed(msg),
    };

    if ok_val == Some(false) {
        return OfferRelayVerdict::Failed(err_detail("Quick Drop relay rejected offer (ok=false)"));
    }
    if delivered_val == Some(false) {
        return OfferRelayVerdict::Failed(err_detail(
            "Quick Drop offer was not delivered to target (delivered=false)",
        ));
    }
    if let Some(ds) = delivery_status_val {
        let norm = ds.trim().to_ascii_lowercase();
        if matches!(
            norm.as_str(),
            "offline" | "publish_failed" | "failed" | "rejected" | "error" | "undelivered"
        ) {
            return OfferRelayVerdict::Failed(err_detail(&format!(
                "Quick Drop offer delivery failed (delivery_status={norm})"
            )));
        }
    }
    if target_online_val == Some(false) {
        return OfferRelayVerdict::Failed(err_detail(
            "Quick Drop target device is offline (target_online=false)",
        ));
    }

    if consent_val == Some(true) {
        return OfferRelayVerdict::AwaitingConsent;
    }
    let delivery_status_ok = delivery_status_val.is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "delivered" | "sent" | "online"
        )
    });
    if delivered_val == Some(true) || target_online_val == Some(true) || delivery_status_ok {
        return OfferRelayVerdict::Delivered;
    }

    OfferRelayVerdict::Failed(err_detail(
        "Quick Drop relay returned unrecognized response without delivery confirmation",
    ))
}

/// P1-R5-05 / P1-R6-03: Parse every chunk relay HTTP 2xx JSON body, reject wrong-typed delivery
/// fields, reject explicit application-level delivery failures (`ok == false`, `delivered == false`,
/// `target_online == false`, `delivery_status == offline|publish_failed|...`), and fail closed on
/// malformed/unacknowledged bodies!
fn evaluate_chunk_relay_response(raw_body: &[u8]) -> Result<(), String> {
    let v: serde_json::Value = match serde_json::from_slice::<serde_json::Value>(raw_body) {
        Ok(val) if val.is_object() => val,
        Ok(_) => return Err("chunk relay returned non-object JSON response".into()),
        Err(e) => return Err(format!("chunk relay returned malformed JSON: {e}")),
    };
    let obj = v.as_object().expect("checked is_object");
    let err_detail = |default: &str| -> String {
        obj.get("error")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string()
    };

    let ok_val = parse_strict_optional_bool(obj, "ok")?;
    let delivered_val = parse_strict_optional_bool(obj, "delivered")?;
    let target_online_val = parse_strict_optional_bool(obj, "target_online")?;
    let delivery_status_val = parse_strict_optional_str(obj, "delivery_status")?;

    if ok_val == Some(false) {
        return Err(err_detail("chunk rejected by relay (ok=false)"));
    }
    if delivered_val == Some(false) {
        return Err(err_detail("chunk undelivered by relay (delivered=false)"));
    }
    if target_online_val == Some(false) {
        return Err(err_detail("chunk target offline (target_online=false)"));
    }
    if let Some(ds) = delivery_status_val {
        let norm = ds.trim().to_ascii_lowercase();
        if matches!(
            norm.as_str(),
            "offline" | "publish_failed" | "failed" | "rejected" | "error" | "undelivered"
        ) {
            return Err(err_detail(&format!(
                "chunk delivery failed (delivery_status={norm})"
            )));
        }
    }
    let delivery_status_ok = delivery_status_val.is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "delivered" | "sent" | "online"
        )
    });
    if ok_val == Some(true) || delivered_val == Some(true) || delivery_status_ok {
        Ok(())
    } else {
        Err(err_detail(
            "chunk relay response missing positive delivery acknowledgement",
        ))
    }
}

/// P1-R4-06: When `incoming` reaches 64 entries, evict ONLY the oldest terminal entry
/// (`Completed | Failed | Rejected | Cancelled`). If all 64 are still active
/// (`AwaitingAccept | Sending | Queued`), fail closed with `CapacityExceeded`.
fn evict_terminal_or_reject_capacity(
    incoming: &mut HashMap<String, StoredIncomingPayload>,
) -> Result<(), QuickDropMgrError> {
    if incoming.len() < MAX_PENDING_REQUESTS {
        return Ok(());
    }
    let oldest_terminal = incoming
        .iter()
        .filter(|(_, v)| v.is_terminal())
        .min_by_key(|(_, v)| v.request.created_at_ms)
        .map(|(k, _)| k.clone());
    if let Some(key) = oldest_terminal {
        incoming.remove(&key);
        Ok(())
    } else {
        Err(QuickDropMgrError::CapacityExceeded(
            "capacity_exceeded: maximum 64 active incoming Quick Drop transfers reached".into(),
        ))
    }
}

fn status_to_wire_str(status: QuickDropStatus) -> &'static str {
    match status {
        QuickDropStatus::Queued => "queued",
        QuickDropStatus::Sending => "sending",
        QuickDropStatus::AwaitingAccept => "awaiting_accept",
        QuickDropStatus::Completed => "completed",
        QuickDropStatus::Failed => "failed",
        QuickDropStatus::Cancelled => "cancelled",
    }
}

async fn write_direct_ack(stream: &mut TcpStream, ack: &DirectStreamAck) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(ack).unwrap_or_else(|_| b"{}".to_vec());
    stream.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

async fn read_direct_ack(stream: &mut TcpStream) -> Result<DirectStreamAck, QuickDropMgrError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(DIRECT_HANDSHAKE_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| QuickDropMgrError::Relay("direct ack timeout".into()))?
        .map_err(|e| QuickDropMgrError::Relay(format!("direct ack len: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > DIRECT_ACK_MAX_BYTES {
        return Err(QuickDropMgrError::Relay(format!(
            "direct ack length {len} out of bounds"
        )));
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(DIRECT_HANDSHAKE_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| QuickDropMgrError::Relay("direct ack body timeout".into()))?
        .map_err(|e| QuickDropMgrError::Relay(format!("direct ack body: {e}")))?;
    serde_json::from_slice(&buf)
        .map_err(|e| QuickDropMgrError::Relay(format!("direct ack decode: {e}")))
}

/// Character-boundary-safe filename resolution (never byte-slices UTF-8 transfer IDs!).
fn resolve_drop_filename(req: &PendingDropRequest) -> String {
    let safe_prefix: String = req
        .transfer_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(8)
        .collect();
    let prefix = if safe_prefix.is_empty() {
        "drop"
    } else {
        safe_prefix.as_str()
    };
    match req.kind {
        QuickDropKind::File => req
            .file_name
            .clone()
            .unwrap_or_else(|| format!("drop-{prefix}.bin")),
        QuickDropKind::Text => format!("quick-drop-{prefix}.txt"),
    }
}

fn persist_drop_bytes(
    download_dir: &Path,
    req: &PendingDropRequest,
    raw: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, QuickDropMgrError> {
    if raw.len() as u64 != req.bytes_total {
        return Err(QuickDropMgrError::Validation(format!(
            "payload length {} does not match declared bytes_total {}",
            raw.len(),
            req.bytes_total
        )));
    }
    let fname = resolve_drop_filename(req);
    let mut session = DropReceiveSession::start(
        download_dir,
        &fname,
        &req.transfer_id,
        req.bytes_total,
        max_bytes,
    )?;
    session.write_chunk(raw)?;
    let (final_path, _, _) = session.finalize(req.sha256.as_deref())?;
    Ok(final_path)
}

fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE)
}

/// Resolve a user-accessible default Quick Drop download directory even when
/// `meshharbord` runs as a Windows `SYSTEM` service or Unix `root` LaunchDaemon
/// (preventing dropped files from vanishing into `systemprofile\Downloads` or
/// `/var/root/Downloads`).
fn resolve_default_quick_drop_dir() -> PathBuf {
    #[cfg(all(feature = "system-context", target_os = "windows"))]
    {
        use crate::system_context::{user_profile, worker_role};
        if matches!(
            worker_role::probe_self(),
            Ok(worker_role::WorkerRole::SystemContext)
        ) && let Some(dl) = user_profile::active_user_downloads_path()
        {
            return dl.join("MeshHarbor");
        }
    }
    #[cfg(all(target_os = "linux", not(feature = "router")))]
    {
        if unsafe { libc::geteuid() } == 0
            && let Ok(user) = crate::companion::seat0_user()
            && !user.is_empty()
            && user != "root"
            && let Ok(home) = crate::exec::account_home(&user)
        {
            return home.join("Downloads").join("MeshHarbor");
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        if unsafe { libc::geteuid() } == 0
            && let Ok(meta) = std::fs::metadata("/dev/console")
        {
            let uid = meta.uid();
            if uid != 0 {
                let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
                let mut buf = vec![0u8; 4096];
                let mut res: *mut libc::passwd = std::ptr::null_mut();
                let rc = unsafe {
                    libc::getpwuid_r(
                        uid,
                        pwd.as_mut_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_char,
                        buf.len(),
                        &mut res,
                    )
                };
                if rc == 0 && !res.is_null() {
                    let pw_dir = unsafe { (*res).pw_dir };
                    if !pw_dir.is_null()
                        && let Ok(dir_str) = unsafe { std::ffi::CStr::from_ptr(pw_dir) }.to_str()
                        && !dir_str.is_empty()
                        && dir_str != "/var/root"
                    {
                        return PathBuf::from(dir_str).join("Downloads").join("MeshHarbor");
                    }
                }
            }
        }
    }
    meshharbor_node_core::quick_drop::default_quick_drop_dir()
}

fn is_system_service_profile_download_dir(raw: &str) -> bool {
    let norm = raw.trim().replace('/', "\\").to_ascii_lowercase();
    norm.contains("\\windows\\system32\\config\\systemprofile\\")
        || norm.starts_with("\\var\\root\\")
        || raw.trim().starts_with("/var/root/")
}

fn load_config(data_dir: &Path) -> QuickDropConfig {
    let default_dir = resolve_default_quick_drop_dir();
    let mut cfg = match std::fs::read_to_string(config_path(data_dir)) {
        Ok(raw) => serde_json::from_str::<QuickDropConfig>(&raw).unwrap_or_else(|_| QuickDropConfig {
            download_dir: default_dir.to_string_lossy().to_string(),
            ..QuickDropConfig::default()
        }),
        Err(_) => QuickDropConfig {
            download_dir: default_dir.to_string_lossy().to_string(),
            ..QuickDropConfig::default()
        },
    };
    if is_system_service_profile_download_dir(&cfg.download_dir)
        && !is_system_service_profile_download_dir(&default_dir.to_string_lossy())
    {
        cfg.download_dir = default_dir.to_string_lossy().to_string();
    }
    cfg
}

fn save_config_atomic(data_dir: &Path, cfg: &QuickDropConfig) -> anyhow::Result<()> {
    let path = config_path(data_dir);
    let bytes = serde_json::to_vec_pretty(cfg)?;
    write_atomic_0600_serialized(&path, &bytes)
}

fn new_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::net::Ipv4Addr;

    fn test_mgr(dir: &Path) -> Arc<QuickDropManager> {
        test_mgr_with_server(dir, String::new(), String::new())
    }

    fn test_mgr_with_server(
        dir: &Path,
        server_url: String,
        agent_token: String,
    ) -> Arc<QuickDropManager> {
        let dl = dir.join("downloads");
        std::fs::create_dir_all(&dl).unwrap();
        let mgr = QuickDropManager::new(
            dir.to_path_buf(),
            "507f1f77bcf86cd799439011".into(),
            "test-host".into(),
            server_url,
            agent_token,
        );
        let mut cfg = mgr.get_config();
        cfg.download_dir = dl.to_string_lossy().to_string();
        cfg.auto_accept_own_devices = true;
        mgr.update_config(cfg).unwrap();
        mgr
    }

    async fn spawn_mock_relay(
        handler: impl Fn(serde_json::Value) -> (StatusCode, serde_json::Value) + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_c = Arc::clone(&recorded);
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let rec = Arc::clone(&rec_c);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let rec = Arc::clone(&rec);
                        let h = Arc::clone(&h);
                        async move {
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let v: serde_json::Value =
                                serde_json::from_slice(&body_bytes).unwrap_or_default();
                            rec.lock().unwrap().push(v.clone());
                            let (code, resp_json) = h(v);
                            let out = serde_json::to_vec(&resp_json).unwrap();
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(code)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(out)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        (format!("http://{}", addr), recorded)
    }

    #[test]
    fn enforces_pre_decode_b64_bound_text_cap_declared_length_and_utf8_transfer_id() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_mgr(dir.path());

        // 1. Oversized text drop (> 512 KiB) MUST be rejected with PayloadTooLarge!
        let big_text_len = (QUICK_DROP_MAX_TEXT_BYTES + 1) as u64;
        let err = mgr
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": "t-big-text",
                "kind": "text",
                "is_own_device": true,
                "bytes_total": big_text_len,
                "sha256": "a".repeat(64),
                "inline_content_b64": "AAAA",
            }))
            .unwrap_err();
        assert!(matches!(err, QuickDropMgrError::PayloadTooLarge(_)));

        // 2. Oversized Base64 string MUST be rejected BEFORE decoding!
        let huge_b64 = "A".repeat((QUICK_DROP_MAX_TEXT_BYTES / 3 + 50) * 4);
        let err = mgr
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": "t-huge-b64",
                "kind": "text",
                "is_own_device": true,
                "bytes_total": 10,
                "sha256": "a".repeat(64),
                "inline_content_b64": huge_b64,
            }))
            .unwrap_err();
        assert!(matches!(err, QuickDropMgrError::PayloadTooLarge(_)));

        // 3. Declared vs decoded length mismatch MUST be rejected!
        let payload = b"hello";
        let sha = hex::encode(Sha256::digest(payload));
        let err = mgr
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": "t-len-mismatch",
                "kind": "text",
                "is_own_device": true,
                "bytes_total": 999,
                "sha256": sha,
                "inline_content_b64": B64.encode(payload),
            }))
            .unwrap_err();
        assert!(matches!(err, QuickDropMgrError::Validation(_)));

        // 4. Multibyte UTF-8 transfer_id where byte 8 falls inside a char MUST NEVER panic!
        let multibyte_tid = "你好世界测试传输ID";
        let ok = mgr
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": multibyte_tid,
                "kind": "text",
                "is_own_device": true,
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": B64.encode(payload),
            }))
            .unwrap();
        assert_eq!(ok.status, QuickDropStatus::Completed);
    }

    #[test]
    fn retains_inline_bytes_on_disk_failure_and_supports_chunked_large_file_receive_and_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_mgr(dir.path());
        let payload = b"retain me on disk failure";
        let sha = hex::encode(Sha256::digest(payload));

        // Shared-device drop waits in AwaitingAccept.
        let pending = mgr
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": "tx-retain",
                "kind": "file",
                "file_name": "keep.txt",
                "is_own_device": false,
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": B64.encode(payload),
            }))
            .unwrap();
        assert_eq!(pending.status, QuickDropStatus::AwaitingAccept);

        // Corrupt download_dir to a regular file so persistence fails!
        let bad_dl = dir.path().join("blocked-file");
        std::fs::write(&bad_dl, b"x").unwrap();
        {
            let mut g = mgr.state.lock().unwrap();
            g.config.download_dir = bad_dl.to_string_lossy().to_string();
        }
        let err = mgr
            .respond(QuickDropRespondRequest {
                transfer_id: "tx-retain".into(),
                accept: true,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            QuickDropMgrError::Validation(_) | QuickDropMgrError::Persistence(_)
        ));
        assert_eq!(
            mgr.incoming_status("tx-retain").unwrap().status,
            QuickDropStatus::AwaitingAccept
        );

        // Restore valid download_dir -> retry succeeds and completes!
        let good_dl = dir.path().join("downloads");
        {
            let mut g = mgr.state.lock().unwrap();
            g.config.download_dir = good_dl.to_string_lossy().to_string();
        }
        let done = mgr
            .respond(QuickDropRespondRequest {
                transfer_id: "tx-retain".into(),
                accept: true,
            })
            .unwrap();
        assert_eq!(done.status, QuickDropStatus::Completed);
        assert_eq!(std::fs::read(good_dl.join("keep.txt")).unwrap(), payload);

        // Second respond on Completed transfer -> Conflict!
        let dup_err = mgr
            .respond(QuickDropRespondRequest {
                transfer_id: "tx-retain".into(),
                accept: true,
            })
            .unwrap_err();
        assert!(matches!(dup_err, QuickDropMgrError::Conflict(_)));

        // Chunked > 4 MiB file transfer end-to-end (offer -> accept -> 3 chunks -> Completed)!
        let c0 = vec![0x11u8; CHUNKED_TRANSFER_CHUNK_BYTES];
        let c1 = vec![0x22u8; CHUNKED_TRANSFER_CHUNK_BYTES];
        let c2 = vec![0x33u8; 256 * 1024];
        let total = (c0.len() + c1.len() + c2.len()) as u64;
        let mut h = Sha256::new();
        h.update(&c0);
        h.update(&c1);
        h.update(&c2);
        let full_sha = hex::encode(h.finalize());

        let offer = mgr
            .handle_incoming_signal(serde_json::json!({
                "signal_type": "offer",
                "transfer_id": "tx-chunked-big",
                "kind": "file",
                "file_name": "big.bin",
                "is_own_device": false,
                "bytes_total": total,
                "sha256": full_sha,
                "chunked": true,
            }))
            .unwrap();
        assert_eq!(offer.status, QuickDropStatus::AwaitingAccept);

        let accepted = mgr
            .respond(QuickDropRespondRequest {
                transfer_id: "tx-chunked-big".into(),
                accept: true,
            })
            .unwrap();
        assert_eq!(accepted.status, QuickDropStatus::Sending);

        let mut offset = 0u64;
        for (idx, chunk) in [c0, c1, c2].iter().enumerate() {
            let csha = hex::encode(Sha256::digest(chunk));
            let st = mgr
                .handle_incoming_signal(serde_json::json!({
                    "signal_type": "chunk",
                    "transfer_id": "tx-chunked-big",
                    "chunk_index": idx as u64,
                    "offset": offset,
                    "chunk_sha256": csha,
                    "chunk_b64": B64.encode(chunk),
                }))
                .unwrap();
            offset += chunk.len() as u64;
            if idx < 2 {
                assert_eq!(st.status, QuickDropStatus::Sending);
            } else {
                assert_eq!(st.status, QuickDropStatus::Completed);
            }
        }
        assert_eq!(
            std::fs::metadata(good_dl.join("big.bin")).unwrap().len(),
            total
        );
    }

    /// P1-R4-04: A `> 4 MiB` consent-required file offer retains `PendingChunkedSend`
    /// metadata and launches the chunked sender worker EXACTLY ONCE even when duplicate
    /// acceptance (`action == "accept"` AND `status == "sending"`) signals arrive.
    #[tokio::test]
    async fn p1_r4_04_consent_chunked_file_launches_sender_worker_exactly_once_on_accept() {
        let dir = tempfile::tempdir().unwrap();
        let (relay_url, recorded) = spawn_mock_relay(|body| {
            let stype = body
                .get("signal_type")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if stype == "offer" {
                (
                    StatusCode::OK,
                    serde_json::json!({
                        "ok": true,
                        "requires_receiver_consent": true,
                        "target_online": true,
                    }),
                )
            } else {
                (StatusCode::OK, serde_json::json!({ "ok": true }))
            }
        })
        .await;

        let mgr = test_mgr_with_server(dir.path(), relay_url, "tok-test".into());
        let big_file = dir.path().join("consent-5mb.bin");
        let payload = vec![0x5Au8; (INLINE_RELAY_MAX_BYTES as usize) + 512 * 1024];
        std::fs::write(&big_file, &payload).unwrap();

        let resp = mgr
            .send(QuickDropSendRequest {
                target_device_id: "507f1f77bcf86cd799439022".into(),
                recipient_account: None,
                kind: QuickDropKind::File,
                file_path: Some(big_file.to_string_lossy().to_string()),
                text: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.status, QuickDropStatus::AwaitingAccept);
        assert_eq!(mgr.chunked_worker_launches(), 0);

        // Deliver duplicate acceptance signals concurrently/sequentially.
        mgr.handle_incoming_signal(serde_json::json!({
            "action": "accept",
            "transfer_id": resp.transfer_id,
        }))
        .unwrap();
        mgr.handle_incoming_signal(serde_json::json!({
            "action": "status",
            "status": "sending",
            "transfer_id": resp.transfer_id,
        }))
        .unwrap();

        assert_eq!(
            mgr.chunked_worker_launches(),
            1,
            "atomic compare_exchange must launch chunked worker EXACTLY ONCE"
        );

        // Wait until all 3 chunks are uploaded. Per P1-R5-05, sender MUST remain in `sending`
        // (NOT prematurely mark itself `completed`!) until the receiver's authoritative
        // `status: "completed"` signal arrives!
        let mut all_sent = false;
        for _ in 0..80 {
            if let Some(st) = mgr.transfer_status(&resp.transfer_id)
                && st.bytes_sent == payload.len() as u64
            {
                assert_eq!(
                    st.status, "sending",
                    "sender must remain in sending until receiver sends authoritative completed status"
                );
                all_sent = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(all_sent, "accepted >4 MiB file must transmit all 3 chunks");

        // Now deliver receiver's authoritative `status: "completed"` -> transitions to completed!
        mgr.handle_incoming_signal(serde_json::json!({
            "action": "status",
            "status": "completed",
            "transfer_id": resp.transfer_id,
        }))
        .unwrap();
        let final_st = mgr.transfer_status(&resp.transfer_id).unwrap();
        assert_eq!(final_st.status, "completed");
        assert_eq!(final_st.bytes_sent, payload.len() as u64);
        assert_eq!(final_st.bytes_total, payload.len() as u64);

        let chunk_frames = recorded
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v.get("signal_type").and_then(|s| s.as_str()) == Some("chunk"))
            .count();
        assert_eq!(chunk_frames, 3, "4.5 MiB file streams exactly 3 x 2 MiB chunks");
    }

    /// P1-R4-05: On inline Quick Drop relay transport failure, NEVER return false `Ok(Queued)`!
    #[tokio::test]
    async fn p1_r4_05_inline_relay_transport_failure_returns_err_and_marks_failed() {
        let dir = tempfile::tempdir().unwrap();
        // Bind and immediately drop a port so TCP connect fails deterministically.
        let dead_port = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            l.local_addr().unwrap().port()
        };
        let mgr = test_mgr_with_server(
            dir.path(),
            format!("http://127.0.0.1:{dead_port}"),
            "tok-test".into(),
        );
        let err = mgr
            .send(QuickDropSendRequest {
                target_device_id: "507f1f77bcf86cd799439022".into(),
                recipient_account: None,
                kind: QuickDropKind::Text,
                file_path: None,
                text: Some("must fail honestly when relay is down".into()),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, QuickDropMgrError::Relay(_)),
            "expected Relay error on unreachable server, got {err:?}"
        );
        let g = mgr.state.lock().unwrap();
        assert_eq!(g.outgoing.len(), 1);
        let entry = g.outgoing.values().next().unwrap();
        assert_eq!(entry.response.status, QuickDropStatus::Failed);
        assert!(entry.error.is_some());
    }

    /// P1-R4-06: When `incoming` holds 64 active entries, a 65th offer is rejected with
    /// `capacity_exceeded` without destroying any active transfer; once one becomes terminal,
    /// ONLY the terminal entry is evicted to admit the new offer.
    #[test]
    fn p1_r4_06_incoming_cap_protects_active_transfers_and_evicts_only_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_mgr(dir.path());
        let payload = b"hello";
        let sha = hex::encode(Sha256::digest(payload));
        let b64 = B64.encode(payload);

        // Fill all 64 incoming slots with active AwaitingAccept offers.
        for i in 0..MAX_PENDING_REQUESTS {
            let res = mgr
                .handle_incoming_signal(serde_json::json!({
                    "transfer_id": format!("active-{i:02}"),
                    "kind": "file",
                    "file_name": format!("f-{i:02}.txt"),
                    "is_own_device": false,
                    "bytes_total": payload.len(),
                    "sha256": sha,
                    "inline_content_b64": b64,
                }))
                .unwrap();
            assert_eq!(res.status, QuickDropStatus::AwaitingAccept);
        }

        // 65th offer MUST fail with CapacityExceeded (`capacity_exceeded`) and keep all 64 active!
        let err = mgr
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": "active-64-overflow",
                "kind": "file",
                "file_name": "overflow.txt",
                "is_own_device": false,
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": b64,
            }))
            .unwrap_err();
        assert!(matches!(err, QuickDropMgrError::CapacityExceeded(_)));
        assert!(err.to_string().contains("capacity_exceeded"));
        assert!(mgr.incoming_status("active-00").is_some());
        assert!(mgr.incoming_status("active-64-overflow").is_none());

        // Reject active-05 (making it terminal) -> now 65th offer succeeds and evicts ONLY active-05!
        mgr.respond(QuickDropRespondRequest {
            transfer_id: "active-05".into(),
            accept: false,
        })
        .unwrap();
        let admitted = mgr
            .handle_incoming_signal(serde_json::json!({
                "transfer_id": "active-65-admitted",
                "kind": "file",
                "file_name": "admitted.txt",
                "is_own_device": false,
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": b64,
            }))
            .unwrap();
        assert_eq!(admitted.status, QuickDropStatus::AwaitingAccept);
        assert!(
            mgr.incoming_status("active-05").is_none(),
            "terminal entry active-05 must be evicted"
        );
        assert!(
            mgr.incoming_status("active-00").is_some(),
            "active entry active-00 must remain untouched"
        );
    }

    /// Audit A R4-P1-02: Receiver publishes authoritative `action: "status"` back to
    /// `/api/account/quick-drop/relay` on accept/reject/complete and exposes `transfer_status`.
    #[tokio::test]
    async fn r4_p1_02_receiver_publishes_authoritative_status_transitions_to_relay() {
        let dir = tempfile::tempdir().unwrap();
        let (relay_url, recorded) =
            spawn_mock_relay(|_| (StatusCode::OK, serde_json::json!({ "ok": true }))).await;
        let mgr = test_mgr_with_server(dir.path(), relay_url, "tok-recv".into());

        let payload = b"authoritative status test";
        let sha = hex::encode(Sha256::digest(payload));
        mgr.handle_incoming_signal(serde_json::json!({
            "transfer_id": "tx-status-pub",
            "kind": "file",
            "file_name": "note.txt",
            "is_own_device": false,
            "bytes_total": payload.len(),
            "sha256": sha,
            "inline_content_b64": B64.encode(payload),
        }))
        .unwrap();

        let done = mgr
            .respond(QuickDropRespondRequest {
                transfer_id: "tx-status-pub".into(),
                accept: true,
            })
            .unwrap();
        assert_eq!(done.status, QuickDropStatus::Completed);

        let view = mgr.transfer_status("tx-status-pub").unwrap();
        assert!(view.ok);
        assert_eq!(view.status, "completed");
        assert_eq!(view.bytes_sent, payload.len() as u64);
        assert_eq!(view.bytes_total, payload.len() as u64);
        assert!(view.saved_path.is_some());

        // Also reject another offer and verify `"status": "rejected"` is published.
        mgr.handle_incoming_signal(serde_json::json!({
            "transfer_id": "tx-status-rej",
            "kind": "file",
            "file_name": "nope.txt",
            "is_own_device": false,
            "bytes_total": payload.len(),
            "sha256": sha,
            "inline_content_b64": B64.encode(payload),
        }))
        .unwrap();
        mgr.respond(QuickDropRespondRequest {
            transfer_id: "tx-status-rej".into(),
            accept: false,
        })
        .unwrap();
        assert_eq!(
            mgr.transfer_status("tx-status-rej").unwrap().status,
            "rejected"
        );

        let mut saw_completed = false;
        let mut saw_rejected = false;
        for _ in 0..40 {
            let frames = recorded.lock().unwrap().clone();
            saw_completed = frames.iter().any(|f| {
                f.get("action").and_then(|v| v.as_str()) == Some("status")
                    && f.get("transfer_id").and_then(|v| v.as_str()) == Some("tx-status-pub")
                    && f.get("status").and_then(|v| v.as_str()) == Some("completed")
            });
            saw_rejected = frames.iter().any(|f| {
                f.get("action").and_then(|v| v.as_str()) == Some("status")
                    && f.get("transfer_id").and_then(|v| v.as_str()) == Some("tx-status-rej")
                    && f.get("status").and_then(|v| v.as_str()) == Some("rejected")
            });
            if saw_completed && saw_rejected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(saw_completed, "receiver must publish completed status to relay");
        assert!(saw_rejected, "receiver must publish rejected status to relay");
    }

    /// SOTA #1: Authenticated HarborFabric Direct Binary Stream (`MHQD1`) loopback integration
    /// test proving byte-exact SHA-256 fidelity over raw TCP with ZERO Base64 encoding, AND
    /// automatic fallback to central relay when direct peer endpoint is unreachable.
    #[tokio::test]
    async fn sota1_direct_binary_stream_fast_path_zero_base64_and_relay_fallback() {
        let recv_dir = tempfile::tempdir().unwrap();
        let send_dir = tempfile::tempdir().unwrap();

        let receiver = test_mgr(recv_dir.path());
        let shared_secret = "harborfabric-direct-secret-256bit";
        let listener = receiver
            .start_direct_listener(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                shared_secret.into(),
            )
            .await
            .unwrap();

        // Sender has NO central relay configured -> MUST complete exclusively via direct MHQD1 binary stream!
        let sender = test_mgr(send_dir.path());
        let target_id = "507f1f77bcf86cd799439099";
        sender.set_direct_peer_endpoint(
            target_id,
            QuickDropDirectPeerEndpoint {
                addr: listener.local_addr(),
                auth_secret: shared_secret.into(),
            },
        );

        // 5.25 MiB deterministic binary payload (> 4 MiB chunked threshold!)
        let src_path = send_dir.path().join("direct-fastpath.bin");
        let mut payload = vec![0u8; 5 * 1024 * 1024 + 256 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8;
        }
        let expected_sha = hex::encode(Sha256::digest(&payload));
        std::fs::write(&src_path, &payload).unwrap();

        let resp = sender
            .send(QuickDropSendRequest {
                target_device_id: target_id.into(),
                recipient_account: None,
                kind: QuickDropKind::File,
                file_path: Some(src_path.to_string_lossy().to_string()),
                text: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.status, QuickDropStatus::Completed);
        assert_eq!(resp.bytes_total, payload.len() as u64);
        assert_eq!(sender.direct_binary_transfers_completed(), 1);
        assert_eq!(
            sender.chunked_worker_launches(),
            0,
            "direct MHQD1 fast-path must bypass Base64 chunked relay completely"
        );

        let recv_status = receiver.transfer_status(&resp.transfer_id).unwrap();
        assert_eq!(recv_status.status, "completed");
        assert_eq!(recv_status.bytes_sent, payload.len() as u64);
        let saved_path = PathBuf::from(recv_status.saved_path.unwrap());
        let received_bytes = std::fs::read(&saved_path).unwrap();
        assert_eq!(received_bytes.len(), payload.len());
        assert_eq!(hex::encode(Sha256::digest(&received_bytes)), expected_sha);

        listener.stop().await;

        // Now point direct peer at a dead port + attach mock central relay -> MUST fall back cleanly!
        let dead_port = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            l.local_addr().unwrap().port()
        };
        let (relay_url, recorded) = spawn_mock_relay(|_| {
            (
                StatusCode::OK,
                serde_json::json!({ "ok": true, "target_online": true }),
            )
        })
        .await;
        let fallback_sender = test_mgr_with_server(send_dir.path(), relay_url, "tok-fb".into());
        fallback_sender.set_direct_peer_endpoint(
            target_id,
            QuickDropDirectPeerEndpoint {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, dead_port)),
                auth_secret: shared_secret.into(),
            },
        );
        let small_src = send_dir.path().join("fallback.bin");
        std::fs::write(&small_src, b"fallback via central relay").unwrap();
        let fb_resp = fallback_sender
            .send(QuickDropSendRequest {
                target_device_id: target_id.into(),
                recipient_account: None,
                kind: QuickDropKind::File,
                file_path: Some(small_src.to_string_lossy().to_string()),
                text: None,
            })
            .await
            .unwrap();
        assert_eq!(fb_resp.status, QuickDropStatus::Completed);
        assert_eq!(fallback_sender.direct_binary_transfers_completed(), 0);
        assert!(
            recorded
                .lock()
                .unwrap()
                .iter()
                .any(|v| v.get("signal_type").and_then(|s| s.as_str()) == Some("offer")),
            "unreachable direct endpoint must fall back to central relay seamlessly"
        );
    }

    /// P1-R5-03: Early receiver `accept` arriving over WS while the initial HTTP `offer` POST is
    /// still in flight MUST find the pre-registered transfer entry and launch the chunked sender
    /// worker cleanly (NEVER returning `NotFound` or stalling in `AwaitingAccept`!).
    #[tokio::test]
    async fn p1_r5_03_early_receiver_accept_during_in_flight_offer_launches_chunked_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (offer_seen_tx, offer_seen_rx) = tokio::sync::oneshot::channel::<String>();
        let (release_offer_tx, release_offer_rx) = tokio::sync::oneshot::channel::<()>();
        let offer_seen_tx = Arc::new(Mutex::new(Some(offer_seen_tx)));
        let release_offer_rx = Arc::new(tokio::sync::Mutex::new(Some(release_offer_rx)));
        let chunk_count = Arc::new(AtomicU64::new(0));
        let chunk_count_c = Arc::clone(&chunk_count);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_tx = Arc::clone(&offer_seen_tx);
                let rel_rx = Arc::clone(&release_offer_rx);
                let chunks = Arc::clone(&chunk_count_c);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seen_tx = Arc::clone(&seen_tx);
                        let rel_rx = Arc::clone(&rel_rx);
                        let chunks = Arc::clone(&chunks);
                        async move {
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let v: serde_json::Value =
                                serde_json::from_slice(&body_bytes).unwrap_or_default();
                            let stype = v.get("signal_type").and_then(|s| s.as_str()).unwrap_or("");
                            let out = if stype == "offer" {
                                let tid = v["transfer_id"].as_str().unwrap_or("").to_string();
                                if let Some(tx) = seen_tx.lock().unwrap().take() {
                                    let _ = tx.send(tid);
                                }
                                if let Some(rx) = rel_rx.lock().await.take() {
                                    let _ = rx.await;
                                }
                                serde_json::json!({
                                    "ok": true,
                                    "requires_receiver_consent": true,
                                    "target_online": true,
                                })
                            } else {
                                if stype == "chunk" {
                                    chunks.fetch_add(1, Ordering::AcqRel);
                                }
                                serde_json::json!({ "ok": true, "delivered": true })
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(serde_json::to_vec(&out).unwrap())))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let mgr = test_mgr_with_server(dir.path(), format!("http://{addr}"), "tok-early".into());
        let big_file = dir.path().join("early-accept-5mb.bin");
        let payload = vec![0x3Cu8; (INLINE_RELAY_MAX_BYTES as usize) + 128 * 1024];
        std::fs::write(&big_file, &payload).unwrap();

        let mgr_send = Arc::clone(&mgr);
        let send_task = tokio::spawn(async move {
            mgr_send
                .send(QuickDropSendRequest {
                    target_device_id: "507f1f77bcf86cd799439022".into(),
                    recipient_account: None,
                    kind: QuickDropKind::File,
                    file_path: Some(big_file.to_string_lossy().to_string()),
                    text: None,
                })
                .await
        });

        // Wait until relay receives the offer HTTP request (BEFORE HTTP response is returned!).
        let tid = tokio::time::timeout(Duration::from_secs(3), offer_seen_rx)
            .await
            .unwrap()
            .unwrap();

        // Deliver early receiver `accept` while HTTP offer POST is STILL IN FLIGHT!
        let accepted = mgr
            .handle_incoming_signal(serde_json::json!({
                "action": "accept",
                "transfer_id": tid,
            }))
            .expect("early accept during in-flight offer must find pre-registered entry");
        assert_eq!(accepted.status, QuickDropStatus::Sending);

        // Now let the HTTP offer POST return `requires_receiver_consent: true`!
        let _ = release_offer_tx.send(());
        let send_resp = send_task.await.unwrap().unwrap();
        assert_eq!(
            send_resp.status,
            QuickDropStatus::Sending,
            "send() must preserve Sending status instead of regressing to AwaitingAccept"
        );
        assert_eq!(mgr.chunked_worker_launches(), 1);

        // Wait for all 3 chunks to be streamed cleanly!
        let mut all_chunks_sent = false;
        for _ in 0..80 {
            if chunk_count.load(Ordering::Acquire) == 3 {
                all_chunks_sent = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(all_chunks_sent, "early-accepted chunked file must stream all 3 chunks");
    }

    /// P1-R5-04: Explicit negative delivery indicators ALWAYS take precedence over positive
    /// fields (`target_online: true` + `delivered: false`, `requires_receiver_consent: true` +
    /// `delivery_status: "publish_failed"`), AND malformed / unrecognized HTTP 2xx bodies fail closed!
    #[tokio::test]
    async fn p1_r5_04_negative_delivery_precedence_and_malformed_2xx_fail_closed() {
        for (name, raw_body) in [
            (
                "target_online_true_but_delivered_false",
                br#"{"ok":true,"target_online":true,"delivered":false,"error":"ws drop"}"#.as_slice(),
            ),
            (
                "consent_true_but_publish_failed",
                br#"{"ok":true,"requires_receiver_consent":true,"delivery_status":"publish_failed"}"#
                    .as_slice(),
            ),
            (
                "consent_true_but_offline",
                br#"{"ok":true,"requires_receiver_consent":true,"delivery_status":"offline"}"#
                    .as_slice(),
            ),
            (
                "ok_false_with_target_online_true",
                br#"{"ok":false,"target_online":true,"delivered":true}"#.as_slice(),
            ),
            ("malformed_non_json_2xx", b"<html>200 OK proxy page</html>".as_slice()),
            ("unrecognized_empty_object_2xx", b"{}".as_slice()),
            ("ok_true_without_delivery_confirmation", br#"{"ok":true}"#.as_slice()),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let raw_vec = raw_body.to_vec();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((stream, _)) = listener.accept().await {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let body = raw_vec.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                }
            });

            let mgr = test_mgr_with_server(dir.path(), format!("http://{addr}"), "tok-r504".into());
            let err = mgr
                .send(QuickDropSendRequest {
                    target_device_id: "507f1f77bcf86cd799439022".into(),
                    recipient_account: None,
                    kind: QuickDropKind::Text,
                    file_path: None,
                    text: Some("must fail closed".into()),
                })
                .await
                .unwrap_err();
            assert!(
                matches!(err, QuickDropMgrError::Relay(_)),
                "case {name} must return Relay error, got {err:?}"
            );
            let g = mgr.state.lock().unwrap();
            let entry = g.outgoing.values().next().unwrap();
            assert_eq!(
                entry.response.status,
                QuickDropStatus::Failed,
                "case {name} must mark outgoing entry Failed (never Queued/Completed)"
            );
        }
    }

    /// P1-R5-05:
    /// 1. Chunk relay HTTP 2xx returning `delivered: false` / `ok: false` MUST fail the transfer!
    /// 2. Receiver-reported `status: "failed"` (and ALL terminal states) MUST NEVER be
    ///    overwritten by subsequent worker exit or late status messages!
    #[tokio::test]
    async fn p1_r5_05_chunk_delivery_body_checked_and_terminal_states_protected() {
        // 1. Chunk returns HTTP 200 with `{"ok": true, "delivered": false}` -> transfer fails!
        let dir1 = tempfile::tempdir().unwrap();
        let (relay_url, _) = spawn_mock_relay(|body| {
            let stype = body.get("signal_type").and_then(|v| v.as_str()).unwrap_or("");
            if stype == "offer" {
                (
                    StatusCode::OK,
                    serde_json::json!({ "ok": true, "target_online": true, "delivered": true }),
                )
            } else {
                (
                    StatusCode::OK,
                    serde_json::json!({ "ok": true, "delivered": false, "error": "peer went offline" }),
                )
            }
        })
        .await;
        let mgr1 = test_mgr_with_server(dir1.path(), relay_url, "tok-r505".into());
        let big = dir1.path().join("fail-chunk.bin");
        std::fs::write(&big, vec![0x77u8; (INLINE_RELAY_MAX_BYTES as usize) + 64 * 1024]).unwrap();
        let resp1 = mgr1
            .send(QuickDropSendRequest {
                target_device_id: "507f1f77bcf86cd799439022".into(),
                recipient_account: None,
                kind: QuickDropKind::File,
                file_path: Some(big.to_string_lossy().to_string()),
                text: None,
            })
            .await
            .unwrap();
        assert_eq!(resp1.status, QuickDropStatus::Sending);

        let mut saw_failed = false;
        for _ in 0..100 {
            if let Some(st) = mgr1.transfer_status(&resp1.transfer_id)
                && st.status == "failed"
            {
                assert!(
                    st.error.as_deref().unwrap_or("").contains("peer went offline"),
                    "unexpected error: {:?}",
                    st.error
                );
                saw_failed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(
            saw_failed,
            "chunk HTTP 200 with delivered=false must mark transfer Failed"
        );

        // 2. Receiver-reported `Failed` MUST NOT be overwritten by late `completed` or worker exit!
        mgr1.handle_incoming_signal(serde_json::json!({
            "action": "status",
            "status": "completed",
            "transfer_id": resp1.transfer_id,
        }))
        .unwrap();
        assert_eq!(
            mgr1.transfer_status(&resp1.transfer_id).unwrap().status,
            "failed",
            "terminal Failed state must be protected against late completed status"
        );
        mgr1.set_outgoing_status(&resp1.transfer_id, QuickDropStatus::Completed, None);
        mgr1.set_outgoing_status(&resp1.transfer_id, QuickDropStatus::Cancelled, None);
        assert_eq!(
            mgr1.transfer_status(&resp1.transfer_id).unwrap().status,
            "failed",
            "terminal Failed state must be protected against worker exit overwrite"
        );
    }

    /// P1-R5-06: Concurrent incoming offers racing for the 64th slot MUST enforce capacity
    /// admission atomically under the mutex BEFORE any disk I/O so ONLY 1 offer touches disk!
    #[test]
    fn p1_r5_06_concurrent_incoming_capacity_admission_is_atomic_before_disk_io() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_mgr(dir.path());
        let dl_dir = dir.path().join("downloads");
        let payload = b"atomic cap test";
        let sha = hex::encode(Sha256::digest(payload));
        let b64 = B64.encode(payload);

        // Occupy 63 active AwaitingAccept slots (leaving EXACTLY 1 slot free!).
        for i in 0..(MAX_PENDING_REQUESTS - 1) {
            mgr.handle_incoming_signal(serde_json::json!({
                "transfer_id": format!("pre-active-{i:02}"),
                "kind": "file",
                "file_name": format!("pre-{i:02}.txt"),
                "is_own_device": false,
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": b64,
            }))
            .unwrap();
        }

        // Launch 16 concurrent threads submitting auto-accepted CHUNKED offers (which create `.part`
        // files on disk ONLY if admitted!). Exactly 1 MUST succeed and 15 MUST fail with
        // CapacityExceeded without ever touching disk!
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let ok_count = Arc::new(AtomicU64::new(0));
        let cap_err_count = Arc::new(AtomicU64::new(0));

        std::thread::scope(|s| {
            for t in 0..16usize {
                let mgr_c = Arc::clone(&mgr);
                let bar = Arc::clone(&barrier);
                let oks = Arc::clone(&ok_count);
                let errs = Arc::clone(&cap_err_count);
                let sha_c = sha.clone();
                s.spawn(move || {
                    bar.wait();
                    let res = mgr_c.handle_incoming_signal(serde_json::json!({
                        "signal_type": "offer",
                        "transfer_id": format!("race-slot-{t:02}"),
                        "kind": "file",
                        "file_name": format!("race-{t:02}.bin"),
                        "is_own_device": true,
                        "bytes_total": 5 * 1024 * 1024,
                        "sha256": sha_c,
                        "chunked": true,
                    }));
                    match res {
                        Ok(_) => {
                            oks.fetch_add(1, Ordering::AcqRel);
                        }
                        Err(QuickDropMgrError::CapacityExceeded(_)) => {
                            errs.fetch_add(1, Ordering::AcqRel);
                        }
                        Err(other) => panic!("unexpected error in capacity race: {other:?}"),
                    }
                });
            }
        });

        assert_eq!(ok_count.load(Ordering::Acquire), 1, "exactly 1 offer must win the 64th slot");
        assert_eq!(
            cap_err_count.load(Ordering::Acquire),
            15,
            "all 15 overflow offers must fail with CapacityExceeded"
        );
        let part_files: Vec<_> = std::fs::read_dir(&dl_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            part_files.len(),
            1,
            "ONLY the 1 atomically admitted offer may create a .part file on disk, found: {part_files:?}"
        );
    }

    /// P1-R5-07 & P1-R5-08:
    /// 1. Production direct listener startup (`start_production_direct_listener`) + derived
    ///    overlay direct secret + `set_overlay_view` resolves and authenticates cleanly without
    ///    manual per-peer registration.
    /// 2. Mid-file interrupted direct `MHQD1` transfer on an accepted receiver MUST NOT lock the
    ///    receiver into `Failed`; automatic relay fallback from chunk 0 completes end-to-end with
    ///    byte-exact verified SHA-256!
    #[tokio::test]
    async fn p1_r5_07_08_production_direct_startup_and_interrupted_direct_relay_fallback() {
        let recv_dir = tempfile::tempdir().unwrap();
        let send_dir = tempfile::tempdir().unwrap();

        let shared_secret = QuickDropManager::derive_overlay_direct_secret(
            "507f1f77bcf86cd799439001",
            "https://www.itachi.fans",
        );
        assert_eq!(shared_secret.len(), 64);

        // 1. Verify production overlay resolution with derived secret (no manual direct_peers!).
        let recv_mgr = test_mgr(recv_dir.path());
        let peer_info: tunnel_core::localapi::PeerInfo =
            serde_json::from_value(serde_json::json!({
                "node_id": "node-99",
                "name": "peer-99",
                "agent_id": "507f1f77bcf86cd799439099",
                "overlay_ip": "100.64.0.99",
                "online": true,
                "connection": "direct",
            }))
            .unwrap();
        let (_ov_tx, ov_rx) = watch::channel(tunnel_core::localapi::OverlayView {
            self_ip: Some("100.64.0.10".into()),
            peers: vec![peer_info],
            ..Default::default()
        });
        recv_mgr.set_overlay_view(ov_rx, Some(shared_secret.clone()));
        let resolved_peer = recv_mgr
            .resolve_direct_peer_endpoint("507f1f77bcf86cd799439099")
            .expect("production overlay view + derived secret must resolve direct peer endpoint");
        assert_eq!(
            resolved_peer.addr,
            SocketAddr::from((Ipv4Addr::new(100, 64, 0, 99), DEFAULT_DIRECT_PORT))
        );

        // 2. End-to-end interrupted MHQD1 direct stream -> automatic relay fallback from chunk 0!
        //    Create a mock relay that forwards `chunk` frames straight to `recv_mgr` AND forwards
        //    receiver `status` frames back to `send_mgr`!
        let recv_for_relay = Arc::clone(&recv_mgr);
        let send_slot: Arc<Mutex<Option<Arc<QuickDropManager>>>> = Arc::new(Mutex::new(None));
        let send_slot_c = Arc::clone(&send_slot);
        let (relay_url, _) = spawn_mock_relay(move |body| {
            let stype = body.get("signal_type").and_then(|v| v.as_str()).unwrap_or("");
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
            if stype == "offer" {
                let mut offer = body.clone();
                offer["is_own_device"] = serde_json::json!(false);
                recv_for_relay.handle_incoming_signal(offer).unwrap();
                (
                    StatusCode::OK,
                    serde_json::json!({
                        "ok": true,
                        "requires_receiver_consent": true,
                        "target_online": true,
                        "delivered": true,
                    }),
                )
            } else if stype == "chunk" {
                match recv_for_relay.handle_incoming_signal(body) {
                    Ok(_) => (
                        StatusCode::OK,
                        serde_json::json!({ "ok": true, "delivered": true }),
                    ),
                    Err(e) => (
                        StatusCode::OK,
                        serde_json::json!({ "ok": false, "delivered": false, "error": e.to_string() }),
                    ),
                }
            } else if action == "status" {
                if let Some(sender) = send_slot_c.lock().unwrap().clone() {
                    let _ = sender.handle_incoming_signal(body);
                }
                (StatusCode::OK, serde_json::json!({ "ok": true }))
            } else {
                (StatusCode::OK, serde_json::json!({ "ok": true }))
            }
        })
        .await;

        let recv_mgr_with_relay =
            test_mgr_with_server(recv_dir.path(), relay_url.clone(), "tok-recv".into());
        // Actually use `recv_mgr_with_relay` cleanly by re-wiring relay or starting direct listener on `recv_mgr`:
        drop(recv_mgr_with_relay);

        // Bind a sabotage TCP proxy in front of `recv_mgr`'s REAL MHQD1 listener that forwards
        // the first 256 KiB of the direct transfer and then abruptly resets/drops the TCP socket!
        let direct_listener = recv_mgr
            .start_direct_listener(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                shared_secret.clone(),
            )
            .await
            .unwrap();
        let real_direct_addr = direct_listener.local_addr();
        let sabotage_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sabotage_addr = sabotage_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut client_sock, _)) = sabotage_listener.accept().await
                && let Ok(mut server_sock) = TcpStream::connect(real_direct_addr).await
            {
                let mut forwarded = 0usize;
                let mut buf = [0u8; 32 * 1024];
                while forwarded < 256 * 1024 {
                    match client_sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = server_sock.write_all(&buf[..n]).await;
                            forwarded += n;
                        }
                    }
                }
                // Abruptly close BOTH sockets mid-file!
                drop(server_sock);
                drop(client_sock);
            }
        });

        let send_mgr = test_mgr_with_server(send_dir.path(), relay_url, "tok-send".into());
        *send_slot.lock().unwrap() = Some(Arc::clone(&send_mgr));
        let target_id = "507f1f77bcf86cd799439099";
        send_mgr.set_direct_peer_endpoint(
            target_id,
            QuickDropDirectPeerEndpoint {
                addr: sabotage_addr,
                auth_secret: shared_secret,
            },
        );

        let src_file = send_dir.path().join("interrupted-direct-fallback.bin");
        let mut payload = vec![0u8; 4 * 1024 * 1024 + 384 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(29) ^ (i >> 5)) & 0xFF) as u8;
        }
        let expected_sha = hex::encode(Sha256::digest(&payload));
        std::fs::write(&src_file, &payload).unwrap();

        // Offer awaits receiver consent (sabotage direct endpoint is NOT tried yet because direct-first
        // gets interrupted mid-file on `send()`, falls back to relay offer which enters AwaitingAccept!).
        let offer_resp = send_mgr
            .send(QuickDropSendRequest {
                target_device_id: target_id.into(),
                recipient_account: None,
                kind: QuickDropKind::File,
                file_path: Some(src_file.to_string_lossy().to_string()),
                text: None,
            })
            .await
            .unwrap();
        assert_eq!(offer_resp.status, QuickDropStatus::AwaitingAccept);

        // Now set up a SECOND sabotage direct listener for the post-accept direct attempt so the
        // accepted transfer's direct stream ALSO gets cut mid-file after receiver opened `.part`!
        let sabotage2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sabotage2_addr = sabotage2.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut client_sock, _)) = sabotage2.accept().await
                && let Ok(mut server_sock) = TcpStream::connect(real_direct_addr).await
            {
                let mut forwarded = 0usize;
                let mut buf = [0u8; 32 * 1024];
                while forwarded < 256 * 1024 {
                    match client_sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = server_sock.write_all(&buf[..n]).await;
                            forwarded += n;
                        }
                    }
                }
                drop(server_sock);
                drop(client_sock);
            }
        });
        send_mgr.set_direct_peer_endpoint(
            target_id,
            QuickDropDirectPeerEndpoint {
                addr: sabotage2_addr,
                auth_secret: QuickDropManager::derive_overlay_direct_secret(
                    "507f1f77bcf86cd799439001",
                    "https://www.itachi.fans",
                ),
            },
        );

        // Receiver accepts -> opens `.part` -> enters Sending.
        let accepted = recv_mgr
            .respond(QuickDropRespondRequest {
                transfer_id: offer_resp.transfer_id.clone(),
                accept: true,
            })
            .unwrap();
        assert_eq!(accepted.status, QuickDropStatus::Sending);

        // Deliver accept to sender -> sender tries direct MHQD1 (interrupted at 256 KiB!) ->
        // receiver resets back to Sending & deletes partial `.part` -> sender automatically falls
        // back to relay chunks 0..N -> receiver opens fresh session on chunk 0 & verifies SHA-256!
        send_mgr
            .handle_incoming_signal(serde_json::json!({
                "action": "accept",
                "transfer_id": offer_resp.transfer_id,
            }))
            .unwrap();

        let mut recv_completed = false;
        for _ in 0..160 {
            if let Some(st) = recv_mgr.transfer_status(&offer_resp.transfer_id)
                && st.status == "completed"
            {
                let saved = PathBuf::from(st.saved_path.unwrap());
                let bytes = std::fs::read(&saved).unwrap();
                assert_eq!(bytes.len(), payload.len());
                assert_eq!(hex::encode(Sha256::digest(&bytes)), expected_sha);
                recv_completed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            recv_completed,
            "receiver must recover from interrupted direct MHQD1 and complete via relay fallback with verified SHA-256"
        );

        direct_listener.stop().await;
    }

    /// P1-R6-03: Malformed wrong-typed JSON fields in offer or chunk relay responses MUST fail
    /// closed immediately — NEVER treated as absent to fall through to positive branches!
    #[test]
    fn p1_r6_03_malformed_typed_delivery_fields_fail_closed() {
        for raw in [
            br#"{"ok":"false","delivered":true}"#.as_slice(),
            br#"{"ok":0,"delivered":true}"#.as_slice(),
            br#"{"ok":null,"delivered":true}"#.as_slice(),
            br#"{"ok":true,"delivered":"false","target_online":true}"#.as_slice(),
            br#"{"ok":true,"target_online":"false","delivered":true}"#.as_slice(),
            br#"{"ok":true,"delivery_status":false,"delivered":true}"#.as_slice(),
            br#"{"ok":true,"delivery_status":42,"delivered":true}"#.as_slice(),
            br#"{"ok":true,"requires_receiver_consent":"true","delivered":true}"#.as_slice(),
        ] {
            let verdict = evaluate_offer_relay_response(raw);
            assert!(
                matches!(verdict, OfferRelayVerdict::Failed(_)),
                "offer response {} must fail closed, got {verdict:?}",
                String::from_utf8_lossy(raw)
            );
        }

        for raw in [
            br#"{"ok":"false","delivered":true}"#.as_slice(),
            br#"{"ok":true,"delivered":"false"}"#.as_slice(),
            br#"{"ok":true,"target_online":0,"delivered":true}"#.as_slice(),
            br#"{"ok":true,"delivery_status":false,"delivered":true}"#.as_slice(),
            br#"{"ok":null,"delivered":true}"#.as_slice(),
        ] {
            let res = evaluate_chunk_relay_response(raw);
            assert!(
                res.is_err(),
                "chunk response {} must fail closed, got {res:?}",
                String::from_utf8_lossy(raw)
            );
        }

        // Neighboring passing cases remain valid!
        assert_eq!(
            evaluate_offer_relay_response(br#"{"ok":true,"delivered":true}"#),
            OfferRelayVerdict::Delivered
        );
        assert_eq!(
            evaluate_offer_relay_response(
                br#"{"ok":true,"requires_receiver_consent":true,"delivery_status":"delivered"}"#
            ),
            OfferRelayVerdict::AwaitingConsent
        );
        assert!(evaluate_chunk_relay_response(br#"{"ok":true,"delivered":true}"#).is_ok());
    }

    /// P1-R6-04: Cancelling an in-flight direct `MHQD1` transfer MUST return terminal `Cancelled`
    /// verbatim and MUST NEVER enter relay fallback, remove the cancelled entry, or recreate it
    /// as `Queued`!
    #[tokio::test]
    async fn p1_r6_04_direct_cancel_preserves_terminal_state_and_never_falls_back_to_relay() {
        let dir = tempfile::tempdir().unwrap();
        let (relay_url, recorded) = spawn_mock_relay(|_| {
            (
                StatusCode::OK,
                serde_json::json!({ "ok": true, "delivered": true }),
            )
        })
        .await;
        let mgr = test_mgr_with_server(dir.path(), relay_url, "tok-r604".into());

        // Bind a stalling direct TCP listener that accepts the connection and pauses so `cancel()`
        // fires deterministically while `try_send_direct_binary_stream` is active!
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let stall_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((sock, _)) = stall_listener.accept().await {
                let _ = accepted_tx.send(());
                let _ = release_rx.await;
                drop(sock);
            }
        });

        let target_id = "507f1f77bcf86cd799439044";
        mgr.set_direct_peer_endpoint(
            target_id,
            QuickDropDirectPeerEndpoint {
                addr: stall_addr,
                auth_secret: "cancel-secret".into(),
            },
        );

        let src_file = dir.path().join("cancel-direct.bin");
        std::fs::write(&src_file, vec![0x99u8; 8 * 1024 * 1024]).unwrap();

        let mgr_send = Arc::clone(&mgr);
        let send_task = tokio::spawn(async move {
            mgr_send
                .send(QuickDropSendRequest {
                    target_device_id: target_id.into(),
                    recipient_account: None,
                    kind: QuickDropKind::File,
                    file_path: Some(src_file.to_string_lossy().to_string()),
                    text: None,
                })
                .await
        });

        tokio::time::timeout(Duration::from_secs(3), accepted_rx)
            .await
            .unwrap()
            .unwrap();
        let tid = {
            let g = mgr.state.lock().unwrap();
            g.outgoing
                .keys()
                .next()
                .cloned()
                .expect("outgoing entry registered")
        };
        mgr.cancel(QuickDropCancelRequest {
            transfer_id: tid.clone(),
        })
        .unwrap();
        let _ = release_tx.send(());

        let resp = tokio::time::timeout(Duration::from_secs(5), send_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            resp.status,
            QuickDropStatus::Cancelled,
            "cancelled direct send must return Cancelled verbatim (never Queued/Completed)"
        );
        assert_eq!(
            mgr.transfer_status(&tid).unwrap().status,
            "cancelled",
            "outgoing map entry must preserve terminal Cancelled state"
        );
        assert!(
            recorded.lock().unwrap().is_empty(),
            "cancelled direct send MUST NEVER fall back to central relay! recorded={:?}",
            recorded.lock().unwrap()
        );
    }

    /// P1-R6-05:
    /// (a) Duplicate incoming offers for an already-tracked `transfer_id` MUST NOT overwrite the
    ///     existing reservation or discard its active `receive_session` / chunk progress.
    /// (b) Every incoming reservation gets a unique monotonic `reservation_gen` so an older
    ///     operation's rollback can NEVER remove a newer reservation with the same `transfer_id`!
    #[test]
    fn p1_r6_05_duplicate_incoming_offer_preserves_progress_and_gen_guarded_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_mgr(dir.path());

        let c0 = vec![0x41u8; 64 * 1024];
        let c1 = vec![0x42u8; 64 * 1024];
        let mut full = Vec::new();
        full.extend_from_slice(&c0);
        full.extend_from_slice(&c1);
        let full_sha = hex::encode(Sha256::digest(&full));

        // 1. Admit auto-accepted chunked incoming transfer and deliver chunk 0.
        let offer = serde_json::json!({
            "signal_type": "offer",
            "transfer_id": "tx-dup-progress",
            "kind": "file",
            "file_name": "progress.bin",
            "is_own_device": true,
            "bytes_total": full.len(),
            "sha256": full_sha,
            "chunked": true,
        });
        let first = mgr.handle_incoming_signal(offer.clone()).unwrap();
        assert_eq!(first.status, QuickDropStatus::Sending);

        let st0 = mgr
            .handle_incoming_signal(serde_json::json!({
                "signal_type": "chunk",
                "transfer_id": "tx-dup-progress",
                "chunk_index": 0,
                "offset": 0,
                "chunk_sha256": hex::encode(Sha256::digest(&c0)),
                "chunk_b64": B64.encode(&c0),
            }))
            .unwrap();
        assert_eq!(st0.status, QuickDropStatus::Sending);

        let orig_gen = {
            let g = mgr.state.lock().unwrap();
            let entry = g.incoming.get("tx-dup-progress").unwrap();
            assert!(entry.receive_session.is_some());
            assert_eq!(entry.next_chunk_index, 1);
            entry.reservation_gen
        };

        // 2. Duplicate offer with same transfer_id MUST NOT overwrite reservation or drop chunk 0!
        let dup = mgr.handle_incoming_signal(offer.clone()).unwrap();
        assert_eq!(dup.status, QuickDropStatus::Sending);
        {
            let g = mgr.state.lock().unwrap();
            let entry = g.incoming.get("tx-dup-progress").unwrap();
            assert_eq!(entry.reservation_gen, orig_gen);
            assert!(
                entry.receive_session.is_some(),
                "duplicate offer must NEVER discard active receive_session"
            );
            assert_eq!(
                entry.next_chunk_index, 1,
                "duplicate offer must NEVER reset chunk progress"
            );
        }

        // 3. Deliver chunk 1 -> completes cleanly with verified SHA-256!
        let done = mgr
            .handle_incoming_signal(serde_json::json!({
                "signal_type": "chunk",
                "transfer_id": "tx-dup-progress",
                "chunk_index": 1,
                "offset": c0.len(),
                "chunk_sha256": hex::encode(Sha256::digest(&c1)),
                "chunk_b64": B64.encode(&c1),
            }))
            .unwrap();
        assert_eq!(done.status, QuickDropStatus::Completed);

        // 4. Duplicate offer after terminal Completed MUST NOT overwrite Completed back to Sending!
        let dup_after_done = mgr.handle_incoming_signal(offer).unwrap();
        assert_eq!(dup_after_done.status, QuickDropStatus::Completed);
        assert_eq!(
            mgr.transfer_status("tx-dup-progress").unwrap().status,
            "completed"
        );

        // 5. Generation-guarded rollback & failure: stale generation (`orig_gen - 1`) MUST NOT
        //    remove or reset the newer reservation (whether `existed_before_direct` is true or
        //    false), and `mark_incoming_failed_if_gen` MUST NOT overwrite terminal `Completed`!
        mgr.reset_incoming_after_interrupted_direct(
            "tx-dup-progress",
            false,
            orig_gen.saturating_sub(1),
        );
        mgr.reset_incoming_after_interrupted_direct(
            "tx-dup-progress",
            true,
            orig_gen.saturating_sub(1),
        );
        mgr.mark_incoming_failed_if_gen("tx-dup-progress", orig_gen, 0, 1024, "stale failure");
        assert!(
            mgr.incoming_status("tx-dup-progress").is_some(),
            "stale generation rollback must NEVER remove a newer reservation with same transfer_id"
        );
        assert_eq!(
            mgr.transfer_status("tx-dup-progress").unwrap().status,
            "completed"
        );
    }

    #[test]
    fn cross_account_forces_manual_confirm_while_superadmin_auto_accepts_with_full_safety() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_mgr(dir.path());
        // Even with auto_accept_own_devices == true, cross-account MUST force manual confirmation!
        let mut cfg = mgr.get_config();
        cfg.auto_accept_own_devices = true;
        cfg.accept_cross_account_from = CrossAccountDropPolicy::AnyoneWithConfirm;
        mgr.update_config(cfg).unwrap();

        let payload = b"hello from alice cross account";
        let sha = hex::encode(Sha256::digest(payload));

        // 1. Ordinary cross-account offer (even if is_own_device were mistakenly true!)
        //    MUST stay AwaitingAccept and write ZERO files to disk!
        let pending = mgr
            .handle_incoming_signal(serde_json::json!({
                "signal_type": "offer",
                "transfer_id": "tx-cross-ordinary-1",
                "source_device_id": "dev-alice",
                "source_device_name": "Alice Mac",
                "sender_user_id": "507f1f77bcf86cd799439011",
                "sender_label": "Alice (@alice)",
                "cross_account": true,
                "is_own_device": true,
                "auto_accept": true,
                "kind": "file",
                "file_name": "proposal.txt",
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": B64.encode(payload),
            }))
            .unwrap();
        assert_eq!(pending.status, QuickDropStatus::AwaitingAccept);
        assert!(pending.cross_account);
        assert!(!pending.is_own_device);
        assert_eq!(pending.sender_label.as_deref(), Some("Alice (@alice)"));
        assert!(
            !dir.path().join("downloads").join("proposal.txt").exists(),
            "ordinary cross-account drop MUST NEVER silently write to disk before confirmation"
        );

        // Explicit manual Accept writes cleanly to disk.
        let accepted = mgr
            .respond(QuickDropRespondRequest {
                transfer_id: "tx-cross-ordinary-1".into(),
                accept: true,
            })
            .unwrap();
        assert_eq!(accepted.status, QuickDropStatus::Completed);
        assert_eq!(
            std::fs::read(dir.path().join("downloads").join("proposal.txt")).unwrap(),
            payload
        );

        // `action: "complete"` signal is handled cleanly without erroring or creating a bogus offer.
        let complete_ack = mgr
            .handle_incoming_signal(serde_json::json!({
                "action": "complete",
                "transfer_id": "tx-cross-ordinary-1",
            }))
            .unwrap();
        assert_eq!(complete_ack.status, QuickDropStatus::Completed);

        // 2. When receiver sets `accept_cross_account_from = "none"`, ordinary cross-account is rejected.
        let mut cfg_none = mgr.get_config();
        cfg_none.accept_cross_account_from = CrossAccountDropPolicy::None;
        mgr.update_config(cfg_none).unwrap();
        let denied = mgr.handle_incoming_signal(serde_json::json!({
            "signal_type": "offer",
            "transfer_id": "tx-cross-denied-1",
            "source_device_id": "dev-alice",
            "source_device_name": "Alice Mac",
            "sender_user_id": "507f1f77bcf86cd799439011",
            "sender_label": "Alice (@alice)",
            "cross_account": true,
            "is_own_device": false,
            "kind": "file",
            "file_name": "blocked.txt",
            "bytes_total": payload.len(),
            "sha256": sha,
            "inline_content_b64": B64.encode(payload),
        }));
        assert!(matches!(denied, Err(QuickDropMgrError::Validation(_))));
        assert!(!dir.path().join("downloads").join("blocked.txt").exists());

        // 3. Server-verified Platform Superadmin (`superadmin_auto_accept: true`) bypasses
        //    both `accept_cross_account_from = "none"` AND manual confirmation, saving immediately!
        let sa_done = mgr
            .handle_incoming_signal(serde_json::json!({
                "signal_type": "offer",
                "transfer_id": "tx-cross-superadmin-1",
                "source_device_id": "dev-admin",
                "source_device_name": "SuperAdmin Console",
                "sender_user_id": "507f1f77bcf86cd799439099",
                "sender_label": "Admin (@admin)",
                "auth_basis": "superadmin",
                "cross_account": true,
                "is_own_device": false,
                "superadmin_auto_accept": true,
                "auto_accept": true,
                "kind": "file",
                "file_name": "admin_patch.txt",
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": B64.encode(payload),
            }))
            .unwrap();
        assert_eq!(sa_done.status, QuickDropStatus::Completed);
        assert_eq!(
            std::fs::read(dir.path().join("downloads").join("admin_patch.txt")).unwrap(),
            payload
        );

        // 4. Even with `superadmin_auto_accept: true`, ALL path-traversal, Windows reserved name,
        //    and SHA-256 integrity checks remain strictly enforced!
        for bad_name in ["../escape.txt", "CON.txt", "bad:stream.txt"] {
            let err = mgr.handle_incoming_signal(serde_json::json!({
                "signal_type": "offer",
                "transfer_id": format!("tx-sa-bad-{bad_name}"),
                "source_device_id": "dev-admin",
                "source_device_name": "SuperAdmin Console",
                "auth_basis": "superadmin",
                "cross_account": true,
                "superadmin_auto_accept": true,
                "kind": "file",
                "file_name": bad_name,
                "bytes_total": payload.len(),
                "sha256": sha,
                "inline_content_b64": B64.encode(payload),
            }));
            assert!(
                matches!(err, Err(QuickDropMgrError::Validation(_))),
                "superadmin drop with unsafe filename {bad_name:?} MUST still be rejected"
            );
        }
        let bad_sha = mgr.handle_incoming_signal(serde_json::json!({
            "signal_type": "offer",
            "transfer_id": "tx-sa-bad-sha",
            "source_device_id": "dev-admin",
            "source_device_name": "SuperAdmin Console",
            "auth_basis": "superadmin",
            "cross_account": true,
            "superadmin_auto_accept": true,
            "kind": "file",
            "file_name": "tampered.txt",
            "bytes_total": payload.len(),
            "sha256": "0".repeat(64),
            "inline_content_b64": B64.encode(payload),
        }));
        assert!(matches!(bad_sha, Err(QuickDropMgrError::Validation(_))));
        assert!(!dir.path().join("downloads").join("tampered.txt").exists());
    }
}
