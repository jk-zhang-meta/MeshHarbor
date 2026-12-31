// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Independent `role=user` WebSocket signaling client and SDP/ICE ordering primitives.
//!
//! Key invariants:
//! - Viewers ALWAYS connect with `role=user` so viewing a device never evicts the
//!   local device's `role=agent` overlay WebSocket.
//! - Outgoing local trickled `rc:ice` candidates are held inside [`LocalIceGate`]
//!   until `rc:sdp.offer` is enqueued on the signaling WebSocket, then flushed in
//!   strict FIFO order.
//! - Outgoing SDP offers always advertise session-level `a=ice-options:trickle`
//!   (RFC 8838 §5.1), and outgoing ICE candidates always carry a non-empty `sdpMid`
//!   and `sdpMLineIndex`.
//! - Server-narrowed effective permissions on `rc:session.created` are ALWAYS
//!   honored (intersected with requested permissions; never widened).

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::IceServer;
use parking_lot::Mutex as SyncMutex;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{COOKIE, HeaderValue};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Host;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_server::RTCIceServer;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::datachannels::{HostInputCaps, normalize_resolution_dims};
use crate::decode::GpuDecodeContext;
use crate::error::{Result, ViewerError};

pub const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const SESSION_CREATED_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded deadline for individual signaling WebSocket writes, pongs, rejoin sends,
/// and inbound event channel admission so no await can ever hang shutdown (R4-P1-06).
pub const SIGNALING_OP_TIMEOUT: Duration = Duration::from_secs(3);
/// Bounded deadline for graceful WebSocket terminate/close frames during cancellation.
pub const SIGNALING_CLOSE_TIMEOUT: Duration = Duration::from_millis(60);
pub const MAX_PENDING_ICE: usize = 64;
pub const WS_OUT_CHANNEL_CAPACITY: usize = 128;

/// Secret bearer token wrapper that never leaks in `Debug` or `Display` output
/// and wipes its heap memory on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RedactedToken(String);

impl RedactedToken {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedToken([REDACTED])")
    }
}

impl fmt::Display for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for RedactedToken {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for RedactedToken {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Optional initial resolution preference sent on `rc:session.request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialResolutionPref {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_w: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_h: Option<u32>,
}

impl InitialResolutionPref {
    /// Normalize dimensions to even numbers >= 160x90 so hardware encoders never stall.
    pub fn normalized(&self) -> Self {
        let (max_w, max_h) = match (self.max_w, self.max_h) {
            (Some(w), Some(h)) => {
                let (ew, eh) = normalize_resolution_dims(w, h);
                (Some(ew), Some(eh))
            }
            (Some(w), None) => (Some(w.max(160) & !1), None),
            (None, Some(h)) => (None, Some(h.max(90) & !1)),
            (None, None) => (None, None),
        };
        Self {
            mode: self.mode.trim().to_ascii_lowercase(),
            max_w,
            max_h,
        }
    }
}

/// Complete viewer signaling session parameters.
#[derive(Debug, Clone)]
pub struct ViewerSessionConfig {
    pub server_url: String,
    pub ws_token: RedactedToken,
    pub tenant_id: String,
    pub agent_id: String,
    pub share_grant_id: Option<String>,
    pub permissions: Permissions,
    pub audio_enabled: bool,
    pub browser_caps: Vec<String>,
    pub preferred_transport: Option<String>,
    /// Optional HarborFabric direct QUIC media socket address (`ip:port`).
    pub quic_endpoint: Option<String>,
    /// Optional pinned 64-hex SHA-256 fingerprint of the peer's QUIC TLS certificate.
    pub quic_cert_sha256: Option<String>,
    pub chroma_pref: Option<String>,
    pub chunk_framing: Option<bool>,
    pub initial_resolution: Option<InitialResolutionPref>,
}

impl ViewerSessionConfig {
    /// Compute the effective requested permissions ensuring `AUDIO` matches `audio_enabled`.
    pub fn normalized_requested_permissions(&self) -> Permissions {
        let mut perms = self.permissions | Permissions::VIEW;
        if self.audio_enabled {
            perms |= Permissions::AUDIO;
        } else {
            perms.remove(Permissions::AUDIO);
        }
        perms
    }
}

/// Build the MeshHarbor signaling WebSocket URL:
/// `wss://<host>[/prefix]/ws?token=<enc>&role=user&tid=<enc>`.
///
/// Remote plaintext `http://` URLs are promoted to `wss://` via
/// `meshharbor_remote_control::server_url::secure`, while loopback `http://127.0.0.1`
/// stays `ws://` for local integration tests.
pub fn build_ws_url(
    server_url: &str,
    token: &str,
    role: &str,
    tenant_id: &str,
) -> Result<String> {
    let trimmed = server_url.trim();
    if trimmed.is_empty() {
        return Err(ViewerError::InvalidConfig(
            "server_url must not be empty".to_string(),
        ));
    }
    if token.trim().is_empty() {
        return Err(ViewerError::InvalidConfig(
            "ws_token must not be empty".to_string(),
        ));
    }
    if role.trim().is_empty() {
        return Err(ViewerError::InvalidConfig(
            "role must not be empty".to_string(),
        ));
    }

    let secured = meshharbor_remote_control::server_url::secure(trimmed, false).url;
    let base = secured.trim_end_matches('/');
    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if base.starts_with("wss://") || base.starts_with("ws://") {
        base.to_string()
    } else {
        format!("wss://{base}")
    };

    let endpoint = if ws_base.ends_with("/ws") {
        ws_base
    } else {
        format!("{ws_base}/ws")
    };

    Ok(format!(
        "{endpoint}?token={}&role={}&tid={}",
        urlencoding::encode(token.trim()),
        urlencoding::encode(role.trim()),
        urlencoding::encode(tenant_id.trim()),
    ))
}

/// Additive MeshHarbor 9.6.0 viewer session options (cross-account superadmin handoff,
/// QUIC auth token, and presenter GPU decode context) kept separate from [`ViewerSessionConfig`]
/// so existing 14-field [`ViewerSessionConfig`] struct literals compile without breakage.
#[derive(Debug, Clone, Default)]
pub struct ViewerSessionOptions {
    /// Optional `Cookie:` header attached ONLY on `wss://` or loopback `ws://` WS upgrades
    /// (zeroized on drop, never logged, fails closed on non-loopback `ws://`).
    pub ws_cookie_header: Option<RedactedToken>,
    /// Optional HarborFabric QUIC authentication token sent as the FIRST frame on
    /// `QuicChannelId::Control` (`{"t":"quic:auth",...}`) BEFORE `rc:keyframe`.
    pub quic_auth_token: Option<RedactedToken>,
    /// Defense-in-depth cross-account superadmin flag: unconditionally strips
    /// `Permissions::CLIPBOARD` inside `rc-viewer-core` across request, created, and updates.
    pub is_cross_account: bool,
    /// Presenter-owned GPU device context enabling zero-copy `DecoderTier::VramHw`.
    pub gpu_context: GpuDecodeContext,
    /// Initial host input capability hints (`sas`, `mouse_rel`) from the launch grant,
    /// dynamically refreshed whenever signaling or `rc:video-info` announces live host caps.
    pub host_input_caps: HostInputCaps,
}

/// Returns `true` ONLY for TLS-encrypted `wss://` URLs or strict loopback `ws://` URLs
/// (`localhost`, `127.0.0.0/8`, `::1`) where attaching a `Cookie:` header is safe.
pub fn is_cookie_eligible_ws_url(ws_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(ws_url) else {
        return false;
    };
    match parsed.scheme() {
        "wss" => true,
        "ws" => match parsed.host() {
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(v4)) => v4.is_loopback(),
            Some(Host::Ipv6(v6)) => v6.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

/// Build the WebSocket upgrade HTTP request, attaching `Cookie:` ONLY when `ws_cookie_header`
/// is provided AND `ws_url` passes [`is_cookie_eligible_ws_url`] (zero CR/LF injection).
pub fn build_ws_connect_request(
    ws_url: &str,
    ws_cookie_header: Option<&RedactedToken>,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut req = ws_url
        .into_client_request()
        .map_err(|e| ViewerError::InvalidConfig(format!("invalid signaling WS URL: {e}")))?;

    if let Some(cookie) = ws_cookie_header.filter(|c| !c.is_empty()) {
        if !is_cookie_eligible_ws_url(ws_url) {
            return Err(ViewerError::InvalidConfig(
                "refusing to attach ws_cookie_header over non-TLS non-loopback ws:// URL".into(),
            ));
        }
        let raw = cookie.as_str().trim();
        if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
            return Err(ViewerError::InvalidConfig(
                "ws_cookie_header contains forbidden control characters".into(),
            ));
        }
        let val = HeaderValue::from_str(raw).map_err(|_| {
            ViewerError::InvalidConfig("ws_cookie_header is not a valid HTTP header value".into())
        })?;
        req.headers_mut().insert(COOKIE, val);
    }
    Ok(req)
}

/// Build the canonical `rc:session.request` JSON envelope.
pub fn build_session_request(cfg: &ViewerSessionConfig) -> Result<serde_json::Value> {
    build_session_request_with_options(cfg, &ViewerSessionOptions::default())
}

/// Build `rc:session.request` enforcing defense-in-depth `Permissions::CLIPBOARD` stripping
/// whenever `opts.is_cross_account` is true.
pub fn build_session_request_with_options(
    cfg: &ViewerSessionConfig,
    opts: &ViewerSessionOptions,
) -> Result<serde_json::Value> {
    let agent_oid = ObjectId::parse_str(cfg.agent_id.trim()).map_err(|e| {
        ViewerError::InvalidConfig(format!("invalid agent_id {:?}: {e}", cfg.agent_id))
    })?;

    let share_grant_hex = match cfg
        .share_grant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let oid = ObjectId::parse_str(raw).map_err(|e| {
                ViewerError::InvalidConfig(format!("invalid share_grant_id {raw:?}: {e}"))
            })?;
            Some(oid.to_hex())
        }
        None => None,
    };

    let mut perms = cfg.normalized_requested_permissions();
    if opts.is_cross_account {
        perms.remove(Permissions::CLIPBOARD);
    }
    let caps = if cfg.browser_caps.is_empty() {
        vec!["h264".to_string()]
    } else {
        cfg.browser_caps.clone()
    };

    let mut obj = serde_json::Map::new();
    obj.insert("t".to_string(), serde_json::json!("rc:session.request"));
    obj.insert("agent_id".to_string(), serde_json::json!(agent_oid.to_hex()));
    if let Some(grant) = share_grant_hex {
        obj.insert("share_grant_id".to_string(), serde_json::json!(grant));
    }
    obj.insert(
        "permissions".to_string(),
        serde_json::json!(perms.wire_names()),
    );
    obj.insert("browser_caps".to_string(), serde_json::json!(caps));
    obj.insert(
        "audio_enabled".to_string(),
        serde_json::json!(cfg.audio_enabled),
    );
    if let Some(pref) = cfg
        .preferred_transport
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        obj.insert("preferred_transport".to_string(), serde_json::json!(pref));
    }
    if let Some(chroma) = cfg
        .chroma_pref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        obj.insert("chroma_pref".to_string(), serde_json::json!(chroma));
    }
    if let Some(chunk_framing) = cfg.chunk_framing {
        obj.insert(
            "chunk_framing".to_string(),
            serde_json::json!(chunk_framing),
        );
    }
    if let Some(res) = &cfg.initial_resolution {
        let norm = res.normalized();
        obj.insert(
            "initial_resolution".to_string(),
            serde_json::to_value(norm)?,
        );
    }

    Ok(serde_json::Value::Object(obj))
}

/// Build `rc:sdp.offer` JSON string tagged with monotonic `offer_gen` (R4-P1-07).
pub fn build_sdp_offer_msg(session_id: &str, sdp: &str, offer_gen: u64) -> Result<String> {
    let val = serde_json::json!({
        "t": "rc:sdp.offer",
        "session_id": session_id,
        "offer_gen": offer_gen,
        "sdp": ensure_trickle_ice_sdp(sdp),
    });
    Ok(serde_json::to_string(&val)?)
}

/// Build normalized `rc:ice` JSON string tagged with monotonic `offer_gen` (R4-P1-07).
pub fn build_ice_msg(
    session_id: &str,
    candidate: RTCIceCandidateInit,
    default_mid: &str,
    offer_gen: u64,
) -> Result<String> {
    let normalized = normalize_ice_candidate_init(candidate, default_mid);
    let val = serde_json::json!({
        "t": "rc:ice",
        "session_id": session_id,
        "offer_gen": offer_gen,
        "candidate": normalized,
    });
    Ok(serde_json::to_string(&val)?)
}

/// Build `rc:terminate` JSON string.
pub fn build_terminate_msg(session_id: &str, reason: &str) -> Result<String> {
    let val = serde_json::json!({
        "t": "rc:terminate",
        "session_id": session_id,
        "reason": reason,
    });
    Ok(serde_json::to_string(&val)?)
}

/// Build `rc:session.rejoin` JSON string for resuming a held session.
pub fn build_session_rejoin_msg(session_id: &str) -> Result<String> {
    let val = serde_json::json!({
        "t": "rc:session.rejoin",
        "session_id": session_id,
    });
    Ok(serde_json::to_string(&val)?)
}

/// Build `rc:ping` JSON string.
pub fn build_ping_msg(id: u64) -> Result<String> {
    let val = serde_json::json!({
        "t": "rc:ping",
        "id": id,
    });
    Ok(serde_json::to_string(&val)?)
}

/// Convert MeshHarbor signaling [`IceServer`] descriptors to `webrtc-rs` [`RTCIceServer`].
pub fn map_ice_servers(servers: &[IceServer]) -> Vec<RTCIceServer> {
    servers
        .iter()
        .map(|s| RTCIceServer {
            urls: s.urls.clone(),
            username: s.username.clone().unwrap_or_default(),
            credential: s.credential.clone().unwrap_or_default(),
        })
        .collect()
}

/// Extract the first non-empty media `a=mid:<id>` from an SDP payload.
pub fn first_sdp_mid(sdp: &str) -> Option<String> {
    sdp.lines()
        .find_map(|line| line.trim().strip_prefix("a=mid:"))
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
}

/// Guarantee session-level `a=ice-options:trickle` is present in an SDP offer/answer
/// (RFC 8838 §5.1) so peers wait for trickled candidates instead of failing early when
/// the initial SDP contains zero candidates.
pub fn ensure_trickle_ice_sdp(sdp: &str) -> String {
    let eol = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_eol = sdp.ends_with('\n');
    let mut lines: Vec<String> = sdp
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();

    let first_media_idx = lines
        .iter()
        .position(|l| l.starts_with("m="))
        .unwrap_or(lines.len());

    for line in &mut lines[..first_media_idx] {
        if let Some(opts) = line.strip_prefix("a=ice-options:") {
            let has_trickle = opts.split_whitespace().any(|t| t == "trickle");
            if !has_trickle {
                if opts.trim().is_empty() {
                    *line = "a=ice-options:trickle".to_string();
                } else {
                    *line = format!("{} trickle", line.trim_end());
                }
            }
            let mut out = lines.join(eol);
            if trailing_eol {
                out.push_str(eol);
            }
            return out;
        }
    }

    lines.insert(first_media_idx, "a=ice-options:trickle".to_string());
    let mut out = lines.join(eol);
    if trailing_eol {
        out.push_str(eol);
    }
    out
}

/// Normalize a `webrtc-rs` trickled [`RTCIceCandidateInit`] so it NEVER emits an
/// empty `sdpMid: ""` or missing `sdpMLineIndex`.
pub fn normalize_ice_candidate_init(
    mut init: RTCIceCandidateInit,
    default_mid: &str,
) -> RTCIceCandidateInit {
    let fallback_mid = default_mid.trim();
    let fallback_mid = if fallback_mid.is_empty() {
        "0"
    } else {
        fallback_mid
    };
    if init
        .sdp_mid
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        init.sdp_mid = Some(fallback_mid.to_string());
    }
    if init.sdp_mline_index.is_none() {
        init.sdp_mline_index = Some(0);
    }
    init
}

/// Buffers local trickled `rc:ice` messages until `rc:sdp.offer` AND all buffered
/// candidates have actually been enqueued on the signaling WebSocket, preventing
/// the remote host from dropping early ICE candidates or losing unsent candidates
/// when the channel is full/closed.
#[derive(Debug)]
pub enum LocalIceGate {
    Buffering(VecDeque<String>),
    /// `rc:sdp.offer` has already been enqueued, while remaining buffered ICE
    /// candidates are still flushing in FIFO order before releasing the gate.
    Flushing(VecDeque<String>),
    Released,
}

impl Default for LocalIceGate {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalIceGate {
    pub fn new() -> Self {
        Self::Buffering(VecDeque::new())
    }

    pub fn is_released(&self) -> bool {
        matches!(self, Self::Released)
    }

    pub fn buffered_len(&self) -> usize {
        match self {
            Self::Buffering(q) | Self::Flushing(q) => q.len(),
            Self::Released => 0,
        }
    }
}

pub type SharedLocalIceGate = Arc<SyncMutex<LocalIceGate>>;

/// Explicit outcome of submitting a local trickled `rc:ice` message through [`LocalIceGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IceGateEnqueueOutcome {
    /// Buffered FIFO (pre-offer/flushing) or immediately accepted by `ws_out_tx`.
    Accepted,
    /// Gate is already released, but `ws_out_tx` is currently full; caller must await `send()`.
    ChannelFull(String),
    /// Signaling outbound channel is already closed.
    ChannelClosed,
    /// Pre-offer/flushing ICE buffer reached [`MAX_PENDING_ICE`] capacity.
    BufferOverflow,
}

/// Enqueue `ice_msg` immediately if the offer + buffered candidates have already been
/// emitted, or buffer it FIFO (up to [`MAX_PENDING_ICE`]) while still buffering/flushing.
///
/// Surfaces [`IceGateEnqueueOutcome::BufferOverflow`] explicitly rather than silently
/// dropping candidates when [`MAX_PENDING_ICE`] is reached.
pub fn enqueue_or_buffer_ice(
    gate: &SyncMutex<LocalIceGate>,
    ice_msg: String,
    ws_out_tx: &mpsc::Sender<String>,
) -> IceGateEnqueueOutcome {
    let mut guard = gate.lock();
    match &mut *guard {
        LocalIceGate::Buffering(queue) | LocalIceGate::Flushing(queue) => {
            if queue.len() < MAX_PENDING_ICE {
                queue.push_back(ice_msg);
                IceGateEnqueueOutcome::Accepted
            } else {
                IceGateEnqueueOutcome::BufferOverflow
            }
        }
        LocalIceGate::Released => match ws_out_tx.try_send(ice_msg) {
            Ok(()) => IceGateEnqueueOutcome::Accepted,
            Err(mpsc::error::TrySendError::Full(unsent)) => {
                IceGateEnqueueOutcome::ChannelFull(unsent)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => IceGateEnqueueOutcome::ChannelClosed,
        },
    }
}

/// Atomically enqueue `rc:sdp.offer` FIRST and then flush all buffered local
/// `rc:ice` candidates in strict FIFO order, releasing [`LocalIceGate`] ONLY
/// after offer AND every buffered candidate have been accepted by `ws_out_tx`.
///
/// On any enqueue error (full or closed channel), preserves all unsent candidates
/// in FIFO order and leaves the gate unreleased.
pub fn emit_offer_and_flush_ice(
    gate: &SyncMutex<LocalIceGate>,
    offer_msg: String,
    ws_out_tx: &mpsc::Sender<String>,
) -> Result<()> {
    let mut guard = gate.lock();
    match &mut *guard {
        LocalIceGate::Buffering(queue) => {
            ws_out_tx.try_send(offer_msg).map_err(|e| {
                ViewerError::Signaling(format!("failed to enqueue rc:sdp.offer: {e}"))
            })?;
            let q = std::mem::take(queue);
            *guard = LocalIceGate::Flushing(q);
        }
        LocalIceGate::Flushing(_) => {}
        LocalIceGate::Released => return Ok(()),
    }

    if let LocalIceGate::Flushing(queue) = &mut *guard {
        while let Some(cand_msg) = queue.pop_front() {
            if let Err(err) = ws_out_tx.try_send(cand_msg) {
                let (unsent, reason) = match err {
                    mpsc::error::TrySendError::Full(m) => (m, "signaling outbound queue full"),
                    mpsc::error::TrySendError::Closed(m) => (m, "signaling outbound channel closed"),
                };
                queue.push_front(unsent);
                return Err(ViewerError::Signaling(format!(
                    "failed to flush buffered rc:ice ({reason})"
                )));
            }
        }
    }

    *guard = LocalIceGate::Released;
    Ok(())
}

/// Async counterpart to [`emit_offer_and_flush_ice`] using `reserve().await` (no lock
/// held across `.await`) so backpressure on `ws_out_tx` waits cleanly and releases
/// [`LocalIceGate`] ONLY after `rc:sdp.offer` and all buffered candidates are submitted.
///
/// Checks for an empty flushing queue under the mutex BEFORE reserving another slot so
/// an already-drained queue releases immediately without awaiting an unnecessary permit.
pub async fn emit_offer_and_flush_ice_async(
    gate: &SyncMutex<LocalIceGate>,
    offer_msg: String,
    ws_out_tx: &mpsc::Sender<String>,
) -> Result<()> {
    let need_offer = matches!(*gate.lock(), LocalIceGate::Buffering(_));
    if need_offer {
        let permit = ws_out_tx
            .reserve()
            .await
            .map_err(|_| ViewerError::Signaling("signaling outbound channel closed".into()))?;
        let mut guard = gate.lock();
        if let LocalIceGate::Buffering(queue) = &mut *guard {
            permit.send(offer_msg);
            let q = std::mem::take(queue);
            if q.is_empty() {
                *guard = LocalIceGate::Released;
                return Ok(());
            }
            *guard = LocalIceGate::Flushing(q);
        }
    }

    loop {
        {
            let mut guard = gate.lock();
            match &*guard {
                LocalIceGate::Flushing(queue) if queue.is_empty() => {
                    *guard = LocalIceGate::Released;
                    return Ok(());
                }
                LocalIceGate::Released => return Ok(()),
                LocalIceGate::Buffering(_) => {
                    return Err(ViewerError::Signaling(
                        "LocalIceGate reverted to Buffering unexpectedly".into(),
                    ));
                }
                LocalIceGate::Flushing(_) => {}
            }
        }

        let permit = ws_out_tx
            .reserve()
            .await
            .map_err(|_| ViewerError::Signaling("signaling outbound channel closed".into()))?;
        let mut guard = gate.lock();
        match &mut *guard {
            LocalIceGate::Flushing(queue) => {
                if let Some(cand) = queue.pop_front() {
                    permit.send(cand);
                    if queue.is_empty() {
                        *guard = LocalIceGate::Released;
                        return Ok(());
                    }
                } else {
                    *guard = LocalIceGate::Released;
                    return Ok(());
                }
            }
            LocalIceGate::Released => return Ok(()),
            LocalIceGate::Buffering(_) => {
                return Err(ViewerError::Signaling(
                    "LocalIceGate reverted to Buffering unexpectedly".into(),
                ));
            }
        }
    }
}

/// Metadata returned when the server accepts `rc:session.request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCreatedInfo {
    pub session_id: String,
    pub agent_id: String,
    /// Server-narrowed effective permissions (always `<= requested_permissions`).
    pub effective_permissions: Permissions,
    pub record_refused: Option<String>,
    pub privacy_refused: Option<String>,
    pub features_refused: Vec<String>,
    pub idle_secs: Option<u64>,
    pub resume_secs: Option<u64>,
    /// Optional host input capabilities advertised on `rc:session.created` (`"input_caps"` / `"host_caps"`).
    pub host_input_caps: Option<HostInputCaps>,
}

/// Typed server-to-controller signaling events received over `role=user` WS.
#[derive(Debug, Clone)]
pub enum ServerSignalingEvent {
    SessionCreated(SessionCreatedInfo),
    ConsentPending {
        session_id: String,
        host_locked: bool,
    },
    Ready {
        session_id: String,
        ice_servers: Vec<IceServer>,
        zone_route: Option<String>,
        quic_endpoint: Option<String>,
        quic_cert_sha256: Option<String>,
        /// Optional redacted HarborFabric QUIC direct auth token minted by server/host.
        quic_auth_token: Option<RedactedToken>,
        /// Optional host input capabilities advertised on `rc:ready` (`"input_caps"` / `"host_caps"`).
        host_input_caps: Option<HostInputCaps>,
    },
    SdpAnswer {
        session_id: String,
        sdp: String,
        ice_servers: Vec<IceServer>,
        offer_gen: Option<u64>,
    },
    Ice {
        session_id: String,
        candidate: RTCIceCandidateInit,
        offer_gen: Option<u64>,
    },
    Terminate {
        session_id: String,
        reason: String,
        limit: Option<String>,
    },
    PermissionsUpdated {
        session_id: String,
        effective_permissions: Permissions,
    },
    SessionDetached {
        session_id: String,
        resume_by: u64,
    },
    SessionResumed {
        session_id: String,
    },
    Error {
        code: String,
        message: String,
    },
    Pong {
        id: Option<u64>,
    },
}

/// Narrow requested permissions by what the server granted on `rc:session.created`.
/// Never allows the server string to grant MORE than requested, and falls back to
/// `Permissions::VIEW` if the server string is invalid.
pub fn narrow_permissions(requested: Permissions, server_wire: Option<&str>) -> Permissions {
    match server_wire {
        Some(raw) => match Permissions::from_wire_names(raw) {
            Some(granted) => requested & granted,
            None => requested & Permissions::VIEW,
        },
        None => requested,
    }
}

/// Parse an inbound signaling WebSocket JSON text frame into a typed [`ServerSignalingEvent`].
pub fn parse_server_signaling_msg(
    raw: &str,
    requested_permissions: Permissions,
) -> Option<ServerSignalingEvent> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let tag = val.get("t")?.as_str()?;

    match tag {
        "rc:session.created" => {
            let session_id = val.get("session_id")?.as_str()?.to_string();
            let agent_id = val
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let server_perms = val.get("permissions").and_then(|v| v.as_str());
            let effective_permissions = narrow_permissions(requested_permissions, server_perms);
            let record_refused = val
                .get("record_refused")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let privacy_refused = val
                .get("privacy_refused")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let features_refused = val
                .get("features_refused")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let idle_secs = val.get("idle_secs").and_then(|v| v.as_u64());
            let resume_secs = val.get("resume_secs").and_then(|v| v.as_u64());
            let host_input_caps = val
                .get("input_caps")
                .or_else(|| val.get("host_caps"))
                .and_then(HostInputCaps::from_json_value);

            Some(ServerSignalingEvent::SessionCreated(SessionCreatedInfo {
                session_id,
                agent_id,
                effective_permissions,
                record_refused,
                privacy_refused,
                features_refused,
                idle_secs,
                resume_secs,
                host_input_caps,
            }))
        }
        "rc:consent.pending" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let host_locked = val
                .get("host_locked")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Some(ServerSignalingEvent::ConsentPending {
                session_id,
                host_locked,
            })
        }
        "rc:ready" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let ice_servers: Vec<IceServer> = val
                .get("ice_servers")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let zone_route = val
                .get("zone_route")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let quic_endpoint = val
                .get("quic_endpoint")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let quic_cert_sha256 = val
                .get("quic_cert_sha256")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let quic_auth_token = val
                .get("quic_auth_token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(RedactedToken::new);
            let host_input_caps = val
                .get("input_caps")
                .or_else(|| val.get("host_caps"))
                .and_then(HostInputCaps::from_json_value);
            Some(ServerSignalingEvent::Ready {
                session_id,
                ice_servers,
                zone_route,
                quic_endpoint,
                quic_cert_sha256,
                quic_auth_token,
                host_input_caps,
            })
        }
        "rc:sdp.answer" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let sdp = val.get("sdp")?.as_str()?.to_string();
            let ice_servers: Vec<IceServer> = val
                .get("ice_servers")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let offer_gen = val
                .get("offer_gen")
                .or_else(|| val.get("transport_gen"))
                .and_then(|v| v.as_u64());
            Some(ServerSignalingEvent::SdpAnswer {
                session_id,
                sdp,
                ice_servers,
                offer_gen,
            })
        }
        "rc:ice" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let cand_val = val.get("candidate")?.clone();
            let candidate: RTCIceCandidateInit = serde_json::from_value(cand_val).ok()?;
            if candidate.candidate.is_empty() {
                return None;
            }
            let offer_gen = val
                .get("offer_gen")
                .or_else(|| val.get("transport_gen"))
                .and_then(|v| v.as_u64());
            Some(ServerSignalingEvent::Ice {
                session_id,
                candidate,
                offer_gen,
            })
        }
        "rc:terminate" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("terminated")
                .to_string();
            let limit = val
                .get("limit")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            Some(ServerSignalingEvent::Terminate {
                session_id,
                reason,
                limit,
            })
        }
        "rc:permissions" | "rc:session.permissions" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let server_perms = val.get("permissions").and_then(|v| v.as_str());
            let effective_permissions = narrow_permissions(requested_permissions, server_perms);
            Some(ServerSignalingEvent::PermissionsUpdated {
                session_id,
                effective_permissions,
            })
        }
        "rc:session.detached" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let resume_by = val.get("resume_by").and_then(|v| v.as_u64()).unwrap_or(0);
            Some(ServerSignalingEvent::SessionDetached {
                session_id,
                resume_by,
            })
        }
        "rc:session.resumed" => {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            Some(ServerSignalingEvent::SessionResumed { session_id })
        }
        "rc:error" => {
            let code = val
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("error")
                .to_string();
            let message = val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            Some(ServerSignalingEvent::Error { code, message })
        }
        "rc:pong" => Some(ServerSignalingEvent::Pong {
            id: val.get("id").and_then(|v| v.as_u64()),
        }),
        _ => None,
    }
}

/// Active `role=user` signaling WebSocket session handle.
pub struct SignalingConnection {
    pub created: SessionCreatedInfo,
    pub ws_out_tx: mpsc::Sender<String>,
    pub inbound_rx: mpsc::Receiver<ServerSignalingEvent>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl SignalingConnection {
    /// Open an independent `role=user` WS, submit `rc:session.request`, wait for
    /// `rc:session.created`, and spawn the bidirectional signaling pump bounded by
    /// `cancel`.
    pub async fn connect(cfg: &ViewerSessionConfig, cancel: CancellationToken) -> Result<Self> {
        Self::connect_with_options(cfg, &ViewerSessionOptions::default(), cancel).await
    }

    /// Open an independent `role=user` WS with additive [`ViewerSessionOptions`] (secure
    /// `Cookie:` header on `wss://` or loopback WS upgrade, cross-account `CLIPBOARD` strip).
    pub async fn connect_with_options(
        cfg: &ViewerSessionConfig,
        opts: &ViewerSessionOptions,
        cancel: CancellationToken,
    ) -> Result<Self> {
        let req_json = build_session_request_with_options(cfg, opts)?;
        let req_text = serde_json::to_string(&req_json)?;
        let mut requested_perms = cfg.normalized_requested_permissions();
        if opts.is_cross_account {
            requested_perms.remove(Permissions::CLIPBOARD);
        }

        let ws_url = build_ws_url(&cfg.server_url, cfg.ws_token.as_str(), "user", &cfg.tenant_id)?;
        let ws_req = build_ws_connect_request(&ws_url, opts.ws_cookie_header.as_ref())?;
        info!(
            agent_id = %cfg.agent_id,
            audio_enabled = cfg.audio_enabled,
            share_grant = cfg.share_grant_id.is_some(),
            has_cookie = opts.ws_cookie_header.as_ref().is_some_and(|c| !c.is_empty()),
            cross_account = opts.is_cross_account,
            "rc-viewer-core: connecting independent signaling WS (role=user)"
        );

        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }

        let (ws_stream, _resp) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
            res = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect_async(ws_req)) => {
                res.map_err(|_| ViewerError::Timeout("signaling WS connect timed out".to_string()))?
                    .map_err(|e| ViewerError::Signaling(format!("WS connect failed: {e}")))?
            }
        };

        let (mut ws_write, mut ws_read) = ws_stream.split();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let _ = tokio::time::timeout(SIGNALING_CLOSE_TIMEOUT, ws_write.close()).await;
                return Err(ViewerError::Cancelled);
            }
            res = tokio::time::timeout(SIGNALING_OP_TIMEOUT, ws_write.send(Message::text(req_text))) => {
                res.map_err(|_| ViewerError::Timeout("sending rc:session.request timed out".to_string()))?
                    .map_err(|e| ViewerError::Signaling(format!("failed sending rc:session.request: {e}")))?;
            }
        }

        let created = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let _ = tokio::time::timeout(SIGNALING_CLOSE_TIMEOUT, ws_write.close()).await;
                return Err(ViewerError::Cancelled);
            }
            res = tokio::time::timeout(SESSION_CREATED_TIMEOUT, async {
                while let Some(frame) = ws_read.next().await {
                    match frame {
                        Ok(Message::Text(text)) => {
                            if let Some(ev) =
                                parse_server_signaling_msg(text.as_str(), requested_perms)
                            {
                                match ev {
                                    ServerSignalingEvent::SessionCreated(info) => return Ok(info),
                                    ServerSignalingEvent::Error { code, message } => {
                                        return Err(ViewerError::Signaling(format!(
                                            "rc:error ({code}): {message}"
                                        )));
                                    }
                                    ServerSignalingEvent::Terminate { reason, .. } => {
                                        return Err(ViewerError::Signaling(format!(
                                            "rc:terminate ({reason})"
                                        )));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Ok(Message::Ping(payload)) => {
                            let _ = tokio::time::timeout(
                                SIGNALING_OP_TIMEOUT,
                                ws_write.send(Message::Pong(payload)),
                            )
                            .await;
                        }
                        Ok(Message::Close(_)) => {
                            return Err(ViewerError::Signaling(
                                "WS closed before rc:session.created".to_string(),
                            ));
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return Err(ViewerError::Signaling(format!("WS read error: {e}")));
                        }
                    }
                }
                Err(ViewerError::Signaling(
                    "WS ended before rc:session.created".to_string(),
                ))
            }) => {
                res.map_err(|_| ViewerError::Timeout("timed out waiting for rc:session.created".to_string()))??
            }
        };

        let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<String>(WS_OUT_CHANNEL_CAPACITY);
        let (inbound_tx, inbound_rx) = mpsc::channel::<ServerSignalingEvent>(128);
        let sid = created.session_id.clone();
        let sig_cancel = cancel.child_token();
        let task_cancel = sig_cancel.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => {
                        if let Ok(term) = build_terminate_msg(&sid, "controller_hangup") {
                            let _ = tokio::time::timeout(
                                SIGNALING_CLOSE_TIMEOUT,
                                ws_write.send(Message::text(term)),
                            )
                            .await;
                        }
                        let _ = tokio::time::timeout(
                            SIGNALING_CLOSE_TIMEOUT,
                            ws_write.close(),
                        )
                        .await;
                        break;
                    }
                    Some(out_json) = ws_out_rx.recv() => {
                        let send_res = tokio::select! {
                            biased;
                            _ = task_cancel.cancelled() => break,
                            res = tokio::time::timeout(
                                SIGNALING_OP_TIMEOUT,
                                ws_write.send(Message::text(out_json)),
                            ) => res,
                        };
                        match send_res {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => {
                                warn!(%e, "signaling WS write failed");
                                break;
                            }
                            Err(_) => {
                                warn!("signaling WS write timed out");
                                break;
                            }
                        }
                    }
                    inbound = ws_read.next() => {
                        let Some(frame) = inbound else {
                            debug!(session_id = %sid, "signaling WS ended");
                            break;
                        };
                        match frame {
                            Ok(Message::Text(text)) => {
                                if let Some(ev) = parse_server_signaling_msg(text.as_str(), requested_perms) {
                                    let is_terminal = matches!(
                                        ev,
                                        ServerSignalingEvent::Terminate { .. }
                                            | ServerSignalingEvent::Error { .. }
                                    );
                                    let delivered = tokio::select! {
                                        biased;
                                        _ = task_cancel.cancelled() => false,
                                        res = tokio::time::timeout(
                                            SIGNALING_OP_TIMEOUT,
                                            inbound_tx.send(ev),
                                        ) => matches!(res, Ok(Ok(()))),
                                    };
                                    if !delivered || is_terminal {
                                        break;
                                    }
                                }
                            }
                            Ok(Message::Ping(payload)) => {
                                let pong_ok = tokio::select! {
                                    biased;
                                    _ = task_cancel.cancelled() => false,
                                    res = tokio::time::timeout(
                                        SIGNALING_OP_TIMEOUT,
                                        ws_write.send(Message::Pong(payload)),
                                    ) => matches!(res, Ok(Ok(()))),
                                };
                                if !pong_ok {
                                    break;
                                }
                            }
                            Ok(Message::Close(_)) => break,
                            Ok(_) => {}
                            Err(e) => {
                                warn!(%e, "signaling WS read error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            created,
            ws_out_tx,
            inbound_rx,
            cancel: sig_cancel,
            task: Some(task),
        })
    }

    pub async fn rejoin(&self) -> Result<()> {
        let msg = build_session_rejoin_msg(&self.created.session_id)?;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(ViewerError::Cancelled),
            res = tokio::time::timeout(SIGNALING_OP_TIMEOUT, self.ws_out_tx.send(msg)) => match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(ViewerError::Signaling("signaling WS outbound closed".to_string())),
                Err(_) => Err(ViewerError::Timeout("signaling rejoin enqueue timed out".to_string())),
            }
        }
    }

    /// Cancel and join the signaling pump task strictly within `deadline`, aborting
    /// and awaiting it on expiry so shutdown NEVER leaves a detached signaling task (R4-P1-06).
    pub async fn shutdown_bounded(&mut self, deadline: tokio::time::Instant) -> Result<()> {
        self.cancel.cancel();
        let Some(mut task) = self.task.take() else {
            return Ok(());
        };
        match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ViewerError::Signaling(format!(
                "signaling task exited abnormally during shutdown: {e}"
            ))),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err(ViewerError::Timeout(
                    "signaling task aborted at shutdown deadline".to_string(),
                ))
            }
        }
    }

    pub fn abort(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for SignalingConnection {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_remote_control::signaling::ClientMsg;

    #[test]
    fn redacted_token_never_leaks_secret_in_debug_or_display() {
        let tok = RedactedToken::new("super-secret-jwt-token");
        assert!(!format!("{tok:?}").contains("super-secret"));
        assert!(!format!("{tok}").contains("super-secret"));
        assert_eq!(tok.as_str(), "super-secret-jwt-token");
    }

    #[test]
    fn build_ws_url_promotes_remote_http_and_uses_user_role() {
        let url = build_ws_url(
            "https://www.itachi.fans/meshharbor/",
            "tok+123",
            "user",
            "tid-1",
        )
        .unwrap();
        assert_eq!(
            url,
            "wss://www.itachi.fans/meshharbor/ws?token=tok%2B123&role=user&tid=tid-1"
        );

        let promoted = build_ws_url("http://mesh.example.com", "tok", "user", "tid-2").unwrap();
        assert_eq!(
            promoted,
            "wss://mesh.example.com/ws?token=tok&role=user&tid=tid-2"
        );

        let local = build_ws_url("http://127.0.0.1:41003", "tok", "user", "tid-3").unwrap();
        assert_eq!(local, "ws://127.0.0.1:41003/ws?token=tok&role=user&tid=tid-3");
    }

    #[test]
    fn session_request_includes_share_grant_and_roundtrips_canonical_client_msg() {
        let agent_id = ObjectId::new().to_hex();
        let share_id = ObjectId::new().to_hex();
        let cfg = ViewerSessionConfig {
            server_url: "https://www.itachi.fans/meshharbor".into(),
            ws_token: RedactedToken::new("tok"),
            tenant_id: ObjectId::new().to_hex(),
            agent_id: agent_id.clone(),
            share_grant_id: Some(share_id.clone()),
            permissions: Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD,
            audio_enabled: false,
            browser_caps: vec!["h264".into(), "h265".into()],
            preferred_transport: None,
            quic_endpoint: None,
            quic_cert_sha256: None,
            chroma_pref: None,
            chunk_framing: Some(true),
            initial_resolution: Some(InitialResolutionPref {
                mode: "fit".into(),
                max_w: Some(1921),
                max_h: Some(1081),
            }),
        };

        let val = build_session_request(&cfg).unwrap();
        assert_eq!(val["t"], "rc:session.request");
        assert_eq!(val["agent_id"], agent_id);
        assert_eq!(val["share_grant_id"], share_id);
        assert_eq!(val["initial_resolution"]["max_w"], 1920);
        assert_eq!(val["initial_resolution"]["max_h"], 1080);

        let parsed: ClientMsg =
            serde_json::from_value(val).expect("round-trips into ClientMsg::SessionRequest");
        match parsed {
            ClientMsg::SessionRequest {
                permissions,
                share_grant_id,
                audio_enabled,
                ..
            } => {
                assert_eq!(
                    permissions,
                    Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD
                );
                assert_eq!(share_grant_id.unwrap().to_hex(), share_id);
                assert!(!audio_enabled);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn narrow_permissions_never_widens_and_honors_server_stripping() {
        let requested = Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD;
        assert_eq!(
            narrow_permissions(requested, Some("VIEW")),
            Permissions::VIEW
        );
        // Server claiming FILES/AUDIO must NOT grant capabilities viewer never requested.
        assert_eq!(
            narrow_permissions(Permissions::VIEW, Some("VIEW | INPUT | FILES")),
            Permissions::VIEW
        );
        // Malformed wire string fails safe to VIEW.
        assert_eq!(
            narrow_permissions(requested, Some("BOGUS_CAP")),
            Permissions::VIEW
        );
    }

    #[test]
    fn ensure_trickle_ice_and_normalize_candidate_enforce_invariants() {
        let sdp = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\nm=video 9 UDP/TLS/RTP/SAVPF 125\r\na=mid:0\r\n";
        let fixed = ensure_trickle_ice_sdp(sdp);
        assert!(fixed.contains("a=ice-options:trickle\r\nm=video"));
        assert_eq!(first_sdp_mid(&fixed).as_deref(), Some("0"));

        // Existing ice-options without trickle appends trickle cleanly.
        let sdp2 = "v=0\na=ice-options:renomination\nm=video 9\n";
        let fixed2 = ensure_trickle_ice_sdp(sdp2);
        assert!(fixed2.contains("a=ice-options:renomination trickle\nm=video"));

        // Normalization fixes empty sdpMid and missing sdpMLineIndex.
        let norm = normalize_ice_candidate_init(
            RTCIceCandidateInit {
                candidate: "candidate:1 1 udp 1 127.0.0.1 9 typ host".into(),
                sdp_mid: Some("".into()),
                sdp_mline_index: None,
                username_fragment: None,
            },
            "video0",
        );
        assert_eq!(norm.sdp_mid.as_deref(), Some("video0"));
        assert_eq!(norm.sdp_mline_index, Some(0));
    }

    #[tokio::test]
    async fn local_ice_gate_buffers_until_offer_emitted_and_flushes_fifo() {
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(WS_OUT_CHANNEL_CAPACITY);
        let gate = Arc::new(SyncMutex::new(LocalIceGate::new()));

        let c1 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"c1"}}"#.to_string();
        let c2 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"c2"}}"#.to_string();
        assert_eq!(
            enqueue_or_buffer_ice(&gate, c1.clone(), &ws_tx),
            IceGateEnqueueOutcome::Accepted
        );
        assert_eq!(
            enqueue_or_buffer_ice(&gate, c2.clone(), &ws_tx),
            IceGateEnqueueOutcome::Accepted
        );
        assert_eq!(gate.lock().buffered_len(), 2);
        assert!(
            ws_rx.try_recv().is_err(),
            "local ICE must stay buffered before rc:sdp.offer"
        );

        let offer = r#"{"t":"rc:sdp.offer","session_id":"s1","sdp":"v=0"}"#.to_string();
        emit_offer_and_flush_ice(&gate, offer.clone(), &ws_tx).unwrap();
        assert!(gate.lock().is_released());

        let c3 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"c3"}}"#.to_string();
        assert_eq!(
            enqueue_or_buffer_ice(&gate, c3.clone(), &ws_tx),
            IceGateEnqueueOutcome::Accepted
        );

        assert_eq!(ws_rx.recv().await.as_deref(), Some(offer.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c1.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c2.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c3.as_str()));
    }

    #[tokio::test]
    async fn local_ice_gate_stays_unreleased_and_preserves_unsent_candidates_on_enqueue_failure() {
        // Capacity 2: enough for offer + c1, NOT enough for c2!
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(2);
        let gate = Arc::new(SyncMutex::new(LocalIceGate::new()));

        let c1 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"c1"}}"#.to_string();
        let c2 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"c2"}}"#.to_string();
        let c3 = r#"{"t":"rc:ice","session_id":"s1","candidate":{"candidate":"c3"}}"#.to_string();
        assert_eq!(
            enqueue_or_buffer_ice(&gate, c1.clone(), &ws_tx),
            IceGateEnqueueOutcome::Accepted
        );
        assert_eq!(
            enqueue_or_buffer_ice(&gate, c2.clone(), &ws_tx),
            IceGateEnqueueOutcome::Accepted
        );

        let offer = r#"{"t":"rc:sdp.offer","session_id":"s1","sdp":"v=0"}"#.to_string();
        assert!(
            emit_offer_and_flush_ice(&gate, offer.clone(), &ws_tx).is_err(),
            "full channel must fail flush"
        );
        // Gate MUST remain unreleased and preserve unsent c2!
        assert!(!gate.lock().is_released());
        assert_eq!(gate.lock().buffered_len(), 1);
        // Concurrent c3 must queue behind preserved c2!
        assert_eq!(
            enqueue_or_buffer_ice(&gate, c3.clone(), &ws_tx),
            IceGateEnqueueOutcome::Accepted
        );
        assert_eq!(gate.lock().buffered_len(), 2);

        // Drain offer and c1, then complete flush -> c2, c3 arrive in strict FIFO order and gate releases!
        assert_eq!(ws_rx.recv().await.as_deref(), Some(offer.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c1.as_str()));
        emit_offer_and_flush_ice(&gate, offer, &ws_tx).unwrap();
        assert!(gate.lock().is_released());
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c2.as_str()));
        assert_eq!(ws_rx.recv().await.as_deref(), Some(c3.as_str()));

        // Closed channel BEFORE offer must preserve all candidates and never release!
        let (closed_tx, closed_rx) = mpsc::channel::<String>(4);
        drop(closed_rx);
        let gate2 = Arc::new(SyncMutex::new(LocalIceGate::new()));
        assert_eq!(
            enqueue_or_buffer_ice(&gate2, c1.clone(), &closed_tx),
            IceGateEnqueueOutcome::Accepted
        );
        assert!(emit_offer_and_flush_ice(&gate2, "offer".into(), &closed_tx).is_err());
        assert!(!gate2.lock().is_released());
        assert_eq!(gate2.lock().buffered_len(), 1);
    }

    #[tokio::test]
    async fn async_ice_flush_does_not_reserve_extra_slot_and_overflow_is_explicit() {
        // Exact capacity 2 for 1 offer + 1 candidate: MUST complete without deadlocking on a 3rd permit!
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(2);
        let gate = Arc::new(SyncMutex::new(LocalIceGate::new()));
        assert_eq!(
            enqueue_or_buffer_ice(&gate, "cand-1".into(), &ws_tx),
            IceGateEnqueueOutcome::Accepted
        );
        tokio::time::timeout(
            Duration::from_millis(200),
            emit_offer_and_flush_ice_async(&gate, "offer-1".into(), &ws_tx),
        )
        .await
        .expect("must not wait for unnecessary extra slot")
        .expect("flush succeeds");
        assert!(gate.lock().is_released());
        assert_eq!(ws_rx.recv().await.as_deref(), Some("offer-1"));
        assert_eq!(ws_rx.recv().await.as_deref(), Some("cand-1"));

        // Exact capacity 1 with 0 buffered candidates: MUST also complete immediately!
        let (ws_tx1, mut ws_rx1) = mpsc::channel::<String>(1);
        let gate_empty = Arc::new(SyncMutex::new(LocalIceGate::new()));
        tokio::time::timeout(
            Duration::from_millis(200),
            emit_offer_and_flush_ice_async(&gate_empty, "offer-only".into(), &ws_tx1),
        )
        .await
        .expect("offer-only must not wait for extra slot")
        .expect("offer-only succeeds");
        assert!(gate_empty.lock().is_released());
        assert_eq!(ws_rx1.recv().await.as_deref(), Some("offer-only"));

        // Exceeding MAX_PENDING_ICE returns explicit BufferOverflow!
        let gate_full = Arc::new(SyncMutex::new(LocalIceGate::new()));
        for i in 0..MAX_PENDING_ICE {
            assert_eq!(
                enqueue_or_buffer_ice(&gate_full, format!("c-{i}"), &ws_tx),
                IceGateEnqueueOutcome::Accepted
            );
        }
        assert_eq!(
            enqueue_or_buffer_ice(&gate_full, "overflow".into(), &ws_tx),
            IceGateEnqueueOutcome::BufferOverflow
        );
    }

    #[tokio::test]
    async fn signaling_connect_aborts_immediately_on_cancel_against_stalled_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _accept_task = tokio::spawn(async move {
            // Accept TCP connection and stall indefinitely without completing WS upgrade.
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let cfg = ViewerSessionConfig {
            server_url: format!("http://{addr}"),
            ws_token: RedactedToken::new("tok"),
            tenant_id: ObjectId::new().to_hex(),
            agent_id: ObjectId::new().to_hex(),
            share_grant_id: None,
            permissions: Permissions::VIEW,
            audio_enabled: false,
            browser_caps: vec!["h264".into()],
            preferred_transport: None,
            quic_endpoint: None,
            quic_cert_sha256: None,
            chroma_pref: None,
            chunk_framing: Some(true),
            initial_resolution: None,
        };

        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_trigger.cancel();
        });

        let start = std::time::Instant::now();
        let res = SignalingConnection::connect(&cfg, cancel).await;
        assert!(matches!(res, Err(ViewerError::Cancelled)));
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "startup cancel took {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn signaling_emits_offer_gen_and_cancels_promptly_under_full_inbound_and_rejoin() {
        // R4-P1-06 + R4-P1-07 regression test!
        let offer = build_sdp_offer_msg("s1", "v=0\r\nm=video 9\r\n", 7).unwrap();
        let ov: serde_json::Value = serde_json::from_str(&offer).unwrap();
        assert_eq!(ov["offer_gen"], 7);

        let ice = build_ice_msg(
            "s1",
            RTCIceCandidateInit {
                candidate: "candidate:1 1 udp 1 127.0.0.1 9 typ host".into(),
                sdp_mid: Some("0".into()),
                sdp_mline_index: Some(0),
                username_fragment: None,
            },
            "0",
            7,
        )
        .unwrap();
        let iv: serde_json::Value = serde_json::from_str(&ice).unwrap();
        assert_eq!(iv["offer_gen"], 7);

        // Verify signaling pump cancels promptly even when inbound_rx is completely saturated
        // (128+ unread server messages!) AND `shutdown_bounded` joins cleanly.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
            let _ = ws.next().await; // rc:session.request
            let created = serde_json::json!({
                "t": "rc:session.created",
                "session_id": "sess-sig-cancel",
                "agent_id": "65f100000000000000000002",
                "permissions": "VIEW"
            });
            ws.send(Message::text(created.to_string())).await.unwrap();
            // Flood >128 Pong frames to fill inbound_tx so signaling task blocks in inbound_tx.send()!
            for i in 0..200u64 {
                let pong = serde_json::json!({"t": "rc:pong", "id": i});
                if ws.send(Message::text(pong.to_string())).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let cfg = ViewerSessionConfig {
            server_url: format!("http://{addr}"),
            ws_token: RedactedToken::new("tok"),
            tenant_id: ObjectId::new().to_hex(),
            agent_id: ObjectId::new().to_hex(),
            share_grant_id: None,
            permissions: Permissions::VIEW,
            audio_enabled: false,
            browser_caps: vec!["h264".into()],
            preferred_transport: None,
            quic_endpoint: None,
            quic_cert_sha256: None,
            chroma_pref: None,
            chunk_framing: Some(true),
            initial_resolution: None,
        };
        let cancel = CancellationToken::new();
        let mut sig = SignalingConnection::connect(&cfg, cancel.clone())
            .await
            .expect("connect");

        // Let server fill inbound_rx to capacity (128) so signaling task blocks in inbound_tx.send().
        tokio::time::sleep(Duration::from_millis(50)).await;

        let t0 = std::time::Instant::now();
        sig.shutdown_bounded(tokio::time::Instant::now() + Duration::from_millis(250))
            .await
            .expect("signaling task blocked on full inbound channel must cancel and join cleanly");
        assert!(t0.elapsed() < Duration::from_millis(200));
        // Calling rejoin() after cancel returns Cancelled immediately instead of hanging!
        assert!(matches!(sig.rejoin().await, Err(ViewerError::Cancelled)));
        srv.abort();
    }

    #[test]
    fn ws_cookie_guard_allows_only_wss_or_loopback_and_rejects_crlf_injection() {
        assert!(is_cookie_eligible_ws_url("wss://mesh.example.com/ws?token=a"));
        assert!(is_cookie_eligible_ws_url("ws://127.0.0.1:41003/ws?token=a"));
        assert!(is_cookie_eligible_ws_url("ws://localhost:41003/ws?token=a"));
        assert!(is_cookie_eligible_ws_url("ws://[::1]:41003/ws?token=a"));
        assert!(!is_cookie_eligible_ws_url("ws://mesh.example.com/ws?token=a"));
        assert!(!is_cookie_eligible_ws_url("ws://192.168.1.50:41003/ws?token=a"));

        let cookie = RedactedToken::new("mh_session=secret-cookie-123");
        let ok_req =
            build_ws_connect_request("wss://mesh.example.com/ws?token=a", Some(&cookie)).unwrap();
        assert_eq!(
            ok_req.headers().get(COOKIE).unwrap().to_str().unwrap(),
            "mh_session=secret-cookie-123"
        );
        // Non-loopback plaintext ws:// MUST fail closed!
        assert!(
            build_ws_connect_request("ws://mesh.example.com/ws?token=a", Some(&cookie)).is_err()
        );
        // Header injection CR/LF MUST fail closed without echoing the secret!
        let bad = RedactedToken::new("mh_session=abc\r\nX-Evil: 1");
        let err = build_ws_connect_request("wss://mesh.example.com/ws?token=a", Some(&bad))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("abc"));
    }

    #[test]
    fn cross_account_option_strips_clipboard_and_ready_parses_quic_auth_token() {
        let cfg = ViewerSessionConfig {
            server_url: "https://mesh.example.com".into(),
            ws_token: RedactedToken::new("tok"),
            tenant_id: ObjectId::new().to_hex(),
            agent_id: ObjectId::new().to_hex(),
            share_grant_id: None,
            permissions: Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD,
            audio_enabled: false,
            browser_caps: vec!["h264".into()],
            preferred_transport: None,
            quic_endpoint: None,
            quic_cert_sha256: None,
            chroma_pref: None,
            chunk_framing: Some(true),
            initial_resolution: None,
        };
        let opts = ViewerSessionOptions {
            is_cross_account: true,
            ..Default::default()
        };
        let req = build_session_request_with_options(&cfg, &opts).unwrap();
        let perms_str = req["permissions"].as_str().unwrap();
        assert!(!perms_str.contains("CLIPBOARD"));
        assert!(perms_str.contains("VIEW"));
        assert!(perms_str.contains("INPUT"));

        let ev = parse_server_signaling_msg(
            r#"{"t":"rc:ready","session_id":"s-1","quic_endpoint":"127.0.0.1:4443","quic_cert_sha256":"aa","quic_auth_token":"super-secret-quic-tok"}"#,
            Permissions::VIEW,
        )
        .unwrap();
        match ev {
            ServerSignalingEvent::Ready {
                quic_auth_token, ..
            } => {
                let tok = quic_auth_token.expect("quic_auth_token parsed");
                assert_eq!(tok.as_str(), "super-secret-quic-tok");
                assert!(!format!("{tok:?}").contains("super-secret"));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}
