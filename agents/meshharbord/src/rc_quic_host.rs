// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! SOTA #5 (`G-11`) — Host-Side HarborFabric QUIC Direct Media Listener (`meshharbor-rc-media/1`).
//!
//! Wire-compatible with `crates/rc-viewer-core/src/quic_transport.rs` and
//! `crates/rc-viewer-core/src/datachannels.rs` while adding ZERO new crates (reuses
//! `tunnel_core::stream_v2_transport::QuicV2EndpointBuilder` which builds on `quinn 0.11`,
//! `rcgen 0.13`, `rustls 0.23` ring, and `sha2`):
//! - Generates an ephemeral self-signed TLS 1.3 certificate and publishes its exact 64-hex
//!   SHA-256 fingerprint (`quic_cert_sha256`) for strict pinned verification.
//! - Runs QUIC unreliable datagrams (`>= 512 KiB` buffers; `quinn` default 1280 KiB rx /
//!   1024 KiB tx) with the 20-byte `QM` media datagram header + 13-byte `video-bytes`
//!   envelope + 12-byte `MHT1` trailer carrying real host `capture_ts_us` / `capture_ms`
//!   (`host_encode_us`) telemetry.
//! - Routes reliable bidirectional channel streams (`Control=1`, `Input=2`, `Clipboard=3`,
//!   `Cursor=4`, `Files=5`) framed with `[frame_type: u8][len: u32 LE][payload]`.
//! - Supports constant-time per-session authentication token verification (`quic:auth`)
//!   failing closed with QUIC application error `401` on missing/invalid tokens.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::EndReason;
use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::ClientMsg;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tunnel_core::stream_v2_transport::{QuicV2CarrierConfig, QuicV2EndpointBuilder};
use tunnel_core::transport::quic::{QuicConnection, RecvStream, SendStream};

/// ALPN negotiated by HarborFabric QUIC direct remote-control media streams.
pub const HARBOR_MEDIA_ALPN: &[u8] = b"meshharbor-rc-media/1";
/// Default TLS SNI used when connecting to an IP-addressed HarborFabric peer.
pub const DEFAULT_QUIC_SERVER_NAME: &str = "meshharbor.quic";

/// 2-byte magic prefix on framed QUIC media datagrams (`"QM"`).
pub const QUIC_MEDIA_DGRAM_MAGIC: [u8; 2] = *b"QM";
/// Fixed 20-byte header on every QUIC media datagram.
pub const QUIC_MEDIA_DGRAM_HEADER_BYTES: usize = 20;
/// Maximum datagram chunks for a single video/audio frame.
pub const MAX_QUIC_MEDIA_CHUNKS: u16 = 256;
/// Hard ceiling on a single media frame (4 MiB).
pub const MAX_QUIC_MEDIA_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Safe fallback QUIC datagram size if path MTU discovery has not updated yet.
pub const DEFAULT_QUIC_MAX_DATAGRAM_BYTES: usize = 1180;

/// 13-byte `video-bytes` inner envelope header (`[len: u32 LE][flags: u8][ts_us: u64 LE]`).
pub const VIDEO_FRAME_HEADER_BYTES: usize = 13;
pub const FLAG_KEYFRAME: u8 = 0x01;
pub const FLAG_LOSSLESS_TILES: u8 = 0x02;
pub const FLAG_TELEMETRY_TRAILER: u8 = 0x04;
/// 12-byte `MHT1` trailer: `[host_encode_us: u32 LE][last_input_seq: u32 LE][0x4D48_5431u32 LE]`.
pub const TELEMETRY_TRAILER_BYTES: usize = 12;
pub const TELEMETRY_TRAILER_MAGIC: u32 = 0x4D48_5431;

/// Stream frame type byte: UTF-8 JSON text payload.
pub const STREAM_FRAME_TEXT: u8 = 0;
/// Stream frame type byte: raw binary payload.
pub const STREAM_FRAME_BINARY: u8 = 1;

pub const MAX_QUIC_CONTROL_MSG_BYTES: usize = 64 * 1024;
pub const MAX_QUIC_CLIPBOARD_MSG_BYTES: usize = 14 * 1024;
pub const MAX_QUIC_BULK_MSG_BYTES: usize = 1024 * 1024 + 64 * 1024;

const AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const QUIC_APP_ERR_UNAUTHORIZED: u32 = 401;

/// Reliable bidirectional QUIC stream channel identifiers (wire-identical to
/// `crates/rc-viewer-core/src/quic_transport.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum QuicChannelId {
    Control = 1,
    Input = 2,
    Clipboard = 3,
    Cursor = 4,
    Files = 5,
    Privacy = 6,
}

impl QuicChannelId {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Control),
            2 => Some(Self::Input),
            3 => Some(Self::Clipboard),
            4 => Some(Self::Cursor),
            5 => Some(Self::Files),
            6 => Some(Self::Privacy),
            _ => None,
        }
    }

    pub const fn max_frame_bytes(self) -> usize {
        match self {
            Self::Control | Self::Input | Self::Cursor | Self::Privacy => MAX_QUIC_CONTROL_MSG_BYTES,
            Self::Clipboard => MAX_QUIC_CLIPBOARD_MSG_BYTES,
            Self::Files => MAX_QUIC_BULK_MSG_BYTES,
        }
    }
}

/// Media payload kind carried inside unreliable QUIC datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuicMediaKind {
    VideoBytes = 1,
    H264AccessUnit = 2,
    OpusAudio = 3,
}

impl QuicMediaKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::VideoBytes),
            2 => Some(Self::H264AccessUnit),
            3 => Some(Self::OpusAudio),
            _ => None,
        }
    }
}

/// Decoded 20-byte header on a QUIC media datagram chunk (`QM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicMediaDatagramHeader {
    pub kind: QuicMediaKind,
    pub flags: u8,
    pub frame_seq: u32,
    pub chunk_idx: u16,
    pub chunk_count: u16,
    pub pts_us: u64,
}

impl QuicMediaDatagramHeader {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&QUIC_MEDIA_DGRAM_MAGIC);
        out.push(self.kind as u8);
        out.push(self.flags);
        out.extend_from_slice(&self.frame_seq.to_le_bytes());
        out.extend_from_slice(&self.chunk_idx.to_le_bytes());
        out.extend_from_slice(&self.chunk_count.to_le_bytes());
        out.extend_from_slice(&self.pts_us.to_le_bytes());
    }

    pub fn decode(raw: &[u8]) -> Result<(Self, &[u8])> {
        if raw.len() < QUIC_MEDIA_DGRAM_HEADER_BYTES {
            bail!(
                "QUIC media datagram truncated: {} < {QUIC_MEDIA_DGRAM_HEADER_BYTES}",
                raw.len()
            );
        }
        if raw[0..2] != QUIC_MEDIA_DGRAM_MAGIC {
            bail!("invalid QUIC media datagram magic");
        }
        let kind = QuicMediaKind::from_byte(raw[2])
            .ok_or_else(|| anyhow::anyhow!("unknown QUIC media datagram kind {}", raw[2]))?;
        let flags = raw[3];
        let frame_seq = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let chunk_idx = u16::from_le_bytes(raw[8..10].try_into().unwrap());
        let chunk_count = u16::from_le_bytes(raw[10..12].try_into().unwrap());
        let pts_us = u64::from_le_bytes(raw[12..20].try_into().unwrap());
        if chunk_count == 0 || chunk_count > MAX_QUIC_MEDIA_CHUNKS || chunk_idx >= chunk_count {
            bail!("invalid QUIC media chunk bounds: idx={chunk_idx} count={chunk_count}");
        }
        Ok((
            Self {
                kind,
                flags,
                frame_seq,
                chunk_idx,
                chunk_count,
                pts_us,
            },
            &raw[QUIC_MEDIA_DGRAM_HEADER_BYTES..],
        ))
    }
}

/// Real host-side capture/encode latency telemetry carried in `video-bytes` + `MHT1` trailer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostCaptureTelemetry {
    /// Capture timestamp in microseconds (Unix epoch or session clock).
    pub capture_ts_us: u64,
    /// Real measured host capture + encode duration in milliseconds.
    pub capture_ms: f64,
    /// Microseconds written into the 12-byte `MHT1` trailer (`host_encode_us`).
    pub host_encode_us: u32,
    /// Latest input sequence number processed before capturing this frame.
    pub last_input_seq: u32,
}

impl HostCaptureTelemetry {
    /// Construct real telemetry from an actual measured capture+encode [`Duration`].
    pub fn from_measured(
        capture_ts_us: u64,
        capture_and_encode_elapsed: Duration,
        last_input_seq: u32,
    ) -> Self {
        let encode_us = capture_and_encode_elapsed
            .as_micros()
            .min(u32::MAX as u128) as u32;
        Self {
            capture_ts_us,
            capture_ms: encode_us as f64 / 1000.0,
            host_encode_us: encode_us,
            last_input_seq,
        }
    }

    pub fn now_unix_us() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }
}

/// Encode a 13-byte `video-bytes` envelope + 12-byte `MHT1` telemetry trailer matching
/// `crates/rc-viewer-core/src/datachannels.rs::parse_video_bytes_frame` byte-for-byte.
pub fn encode_video_bytes_with_mht1(
    flags: u8,
    payload: &[u8],
    telemetry: HostCaptureTelemetry,
) -> Vec<u8> {
    let wire_flags = flags | FLAG_TELEMETRY_TRAILER;
    let total_size = payload.len() + TELEMETRY_TRAILER_BYTES;
    let mut out = Vec::with_capacity(VIDEO_FRAME_HEADER_BYTES + total_size);
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.push(wire_flags);
    out.extend_from_slice(&telemetry.capture_ts_us.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&telemetry.host_encode_us.to_le_bytes());
    out.extend_from_slice(&telemetry.last_input_seq.to_le_bytes());
    out.extend_from_slice(&TELEMETRY_TRAILER_MAGIC.to_le_bytes());
    out
}

/// Decoded `video-bytes` frame + real `MHT1` capture telemetry.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedVideoBytesFrame {
    pub flags: u8,
    pub payload: Vec<u8>,
    pub telemetry: Option<HostCaptureTelemetry>,
    pub capture_ts_us: u64,
}

/// Parse a 13-byte `video-bytes` envelope and optional 12-byte `MHT1` trailer.
pub fn parse_video_bytes_with_mht1(raw: &[u8]) -> Result<DecodedVideoBytesFrame> {
    if raw.len() < VIDEO_FRAME_HEADER_BYTES {
        bail!(
            "video-bytes frame truncated: {} < {VIDEO_FRAME_HEADER_BYTES}",
            raw.len()
        );
    }
    let declared_size = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let flags = raw[4];
    let capture_ts_us = u64::from_le_bytes(raw[5..13].try_into().unwrap());
    let body = &raw[VIDEO_FRAME_HEADER_BYTES..];
    if body.len() < declared_size {
        bail!(
            "video-bytes payload shorter than declared size: {} < {declared_size}",
            body.len()
        );
    }
    let slice = &body[..declared_size];
    if (flags & FLAG_TELEMETRY_TRAILER) != 0 {
        if slice.len() < TELEMETRY_TRAILER_BYTES {
            bail!("FLAG_TELEMETRY_TRAILER set but payload < 12 bytes");
        }
        let split = slice.len() - TELEMETRY_TRAILER_BYTES;
        let tr = &slice[split..];
        let host_encode_us = u32::from_le_bytes(tr[0..4].try_into().unwrap());
        let last_input_seq = u32::from_le_bytes(tr[4..8].try_into().unwrap());
        let magic = u32::from_le_bytes(tr[8..12].try_into().unwrap());
        if magic != TELEMETRY_TRAILER_MAGIC {
            bail!("invalid MHT1 trailer magic: 0x{magic:08x}");
        }
        Ok(DecodedVideoBytesFrame {
            flags,
            payload: slice[..split].to_vec(),
            telemetry: Some(HostCaptureTelemetry {
                capture_ts_us,
                capture_ms: host_encode_us as f64 / 1000.0,
                host_encode_us,
                last_input_seq,
            }),
            capture_ts_us,
        })
    } else {
        Ok(DecodedVideoBytesFrame {
            flags,
            payload: slice.to_vec(),
            telemetry: None,
            capture_ts_us,
        })
    }
}

/// Split a video or audio frame into QUIC datagrams respecting `max_datagram_size`.
pub fn fragment_media_datagrams(
    kind: QuicMediaKind,
    flags: u8,
    frame_seq: u32,
    pts_us: u64,
    payload: &[u8],
    max_datagram_size: usize,
) -> Result<Vec<Bytes>> {
    if max_datagram_size <= QUIC_MEDIA_DGRAM_HEADER_BYTES {
        bail!(
            "QUIC max_datagram_size {max_datagram_size} <= header {QUIC_MEDIA_DGRAM_HEADER_BYTES}"
        );
    }
    if payload.len() > MAX_QUIC_MEDIA_FRAME_BYTES {
        bail!(
            "media frame {} exceeds max {MAX_QUIC_MEDIA_FRAME_BYTES} bytes",
            payload.len()
        );
    }
    let chunk_cap = max_datagram_size - QUIC_MEDIA_DGRAM_HEADER_BYTES;
    let chunk_count_usize = payload.len().div_ceil(chunk_cap).max(1);
    if chunk_count_usize > MAX_QUIC_MEDIA_CHUNKS as usize {
        bail!("media frame requires {chunk_count_usize} datagrams (max {MAX_QUIC_MEDIA_CHUNKS})");
    }
    let chunk_count = chunk_count_usize as u16;
    let mut out = Vec::with_capacity(chunk_count_usize);
    for idx in 0..chunk_count {
        let start = (idx as usize) * chunk_cap;
        let end = ((idx as usize + 1) * chunk_cap).min(payload.len());
        let slice = if start < payload.len() {
            &payload[start..end]
        } else {
            &[]
        };
        let hdr = QuicMediaDatagramHeader {
            kind,
            flags,
            frame_seq,
            chunk_idx: idx,
            chunk_count,
            pts_us,
        };
        let mut buf = Vec::with_capacity(QUIC_MEDIA_DGRAM_HEADER_BYTES + slice.len());
        hdr.encode(&mut buf);
        buf.extend_from_slice(slice);
        out.push(Bytes::from(buf));
    }
    Ok(out)
}

/// Write the 1-byte [`QuicChannelId`] tag at the start of a bidirectional QUIC stream.
pub async fn write_channel_header(send: &mut SendStream, channel: QuicChannelId) -> Result<()> {
    send.write_all(&[channel as u8])
        .await
        .context("write QUIC channel header")
}

/// Write one length-prefixed frame `[frame_type: u8][len: u32 LE][payload]`.
pub async fn write_stream_frame(
    send: &mut SendStream,
    frame_type: u8,
    payload: &[u8],
    max_len: usize,
) -> Result<()> {
    if payload.len() > max_len {
        bail!(
            "QUIC stream frame {} exceeds channel limit {max_len}",
            payload.len()
        );
    }
    let mut hdr = [0u8; 5];
    hdr[0] = frame_type;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    send.write_all(&hdr)
        .await
        .context("write QUIC stream frame header")?;
    if !payload.is_empty() {
        send.write_all(payload)
            .await
            .context("write QUIC stream frame payload")?;
    }
    Ok(())
}

/// Read exact bytes from a QUIC [`RecvStream`], returning `Ok(false)` on clean EOF at offset 0.
async fn read_exact_or_clean_eof(recv: &mut RecvStream, buf: &mut [u8]) -> Result<bool> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match recv.read(&mut buf[filled..]).await {
            Ok(Some(0)) | Ok(None) => {
                if filled == 0 {
                    return Ok(false);
                }
                bail!("QUIC stream truncated at {filled}/{} bytes", buf.len());
            }
            Ok(Some(n)) => filled += n,
            Err(e) => bail!("QUIC stream read error: {e}"),
        }
    }
    Ok(true)
}

/// Read one length-prefixed frame `[frame_type: u8][len: u32 LE][payload]`.
/// Returns `Ok(None)` cleanly on graceful stream EOF.
pub async fn read_stream_frame(
    recv: &mut RecvStream,
    max_len: usize,
) -> Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    if !read_exact_or_clean_eof(recv, &mut hdr).await? {
        return Ok(None);
    }
    let frame_type = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > max_len {
        bail!("QUIC stream frame length {len} exceeds channel limit {max_len}");
    }
    let mut body = vec![0u8; len];
    if len > 0 && !read_exact_or_clean_eof(recv, &mut body).await? {
        bail!("QUIC stream EOF while reading {len}-byte frame payload");
    }
    Ok(Some((frame_type, body)))
}

/// Constant-time comparison for session authentication tokens.
pub fn verify_session_auth_token(expected: &str, presented: &str) -> bool {
    let a = expected.trim().as_bytes();
    let b = presented.trim().as_bytes();
    !a.is_empty() && a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[derive(Debug, Serialize, Deserialize)]
struct QuicAuthHello {
    t: String,
    session_id: String,
    auth_token: String,
}

/// Live RC session authorization & signaling context registered when consent is granted
/// (`P1-R6-06`), enabling the production QUIC media bridge to enforce session permissions,
/// drive real screen capture + video encode, inject input via `InputArbiter`, bridge host
/// clipboard & file transfers, and propagate `rc:terminate` back to signaling.
#[derive(Clone)]
pub struct RcQuicSessionBridgeContext {
    pub session_id: ObjectId,
    pub permissions: Permissions,
    pub controller_name: String,
    pub input_mode: Option<crate::input::arbiter::Mode>,
    pub silent_monitor: bool,
    pub tenant_id: String,
    pub encoder_preference: crate::encode::EncoderPreference,
    pub signaling_outbound: Option<mpsc::Sender<ClientMsg>>,
}

impl RcQuicSessionBridgeContext {
    fn fallback_for_session_id(session_id: &str) -> Self {
        let oid = ObjectId::parse_str(session_id.trim()).unwrap_or_else(|_| ObjectId::new());
        Self {
            session_id: oid,
            permissions: Permissions::VIEW
                | Permissions::INPUT
                | Permissions::CLIPBOARD
                | Permissions::FILES,
            controller_name: "Controller".to_string(),
            input_mode: None,
            silent_monitor: false,
            tenant_id: String::new(),
            encoder_preference: crate::encode::EncoderPreference::Auto,
            signaling_outbound: None,
        }
    }
}

#[derive(Clone)]
struct RegisteredQuicSession {
    auth_token: Option<String>,
    /// Permits real `rc-viewer-core::quic_transport::QuicMediaTransport` startup (`{"t":"rc:keyframe"}`
    /// as the first Control frame after pinned SHA-256 TLS 1.3 verification) when this session was
    /// explicitly registered via signaling!
    allow_pinned_cert_attach: bool,
    allowed_peer_ip: Option<IpAddr>,
    claimed: bool,
    bridge_ctx: Option<RcQuicSessionBridgeContext>,
}

/// Signaling-ready QUIC media grant returned when registering a live RC session on
/// [`RcQuicHostControl`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcQuicSessionGrant {
    pub session_id: String,
    pub quic_endpoint: String,
    pub quic_cert_sha256: String,
    pub quic_auth_token: String,
}

/// Process-wide handle to the running production [`RcQuicHostListener`] control plane.
static PRIMARY_RC_QUIC_HOST: OnceLock<RcQuicHostControl> = OnceLock::new();
/// Optional process-wide privacy curtain host (set by the desktop/overlay runtime on
/// platforms that support `WDA_EXCLUDEFROMCAPTURE`) so QUIC sessions enforce the exact
/// same 4-gate privacy curtain contract as WebRTC (`crate::privacy`).
static PRIMARY_PRIVACY_CURTAIN_HOST: OnceLock<Arc<dyn crate::privacy::CurtainHost>> =
    OnceLock::new();

pub fn set_primary_rc_quic_host(ctrl: RcQuicHostControl) {
    let _ = PRIMARY_RC_QUIC_HOST.set(ctrl);
}

pub fn primary_rc_quic_host() -> Option<RcQuicHostControl> {
    PRIMARY_RC_QUIC_HOST.get().cloned()
}

pub fn set_primary_privacy_curtain_host(host: Arc<dyn crate::privacy::CurtainHost>) {
    let _ = PRIMARY_PRIVACY_CURTAIN_HOST.set(host);
}

fn primary_privacy_curtain_host() -> Option<Arc<dyn crate::privacy::CurtainHost>> {
    PRIMARY_PRIVACY_CURTAIN_HOST.get().cloned()
}

/// Cancel-safe RAII write guard around a persistent QUIC [`SendStream`] so a cancelled
/// or errored write resets and retires the broken stream instead of leaving partial framing.
struct HostStreamWriteGuard(Option<SendStream>);

impl HostStreamWriteGuard {
    fn stream_mut(&mut self) -> &mut SendStream {
        self.0.as_mut().expect("send stream active")
    }

    fn commit(mut self) -> SendStream {
        self.0.take().expect("send stream active on commit")
    }
}

impl Drop for HostStreamWriteGuard {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(1u32.into());
        }
    }
}

/// Persistent per-channel outbound [`SendStream`] table (`Control=1`, `Input=2`,
/// `Clipboard=3`, `Cursor=4`, `Files=5`, `Privacy=6`) preserving strict FIFO ordered reliable
/// delivery across EVERY channel (P1-R5-12).
#[derive(Clone, Default)]
struct PersistentChannelSenders {
    control: Arc<tokio::sync::Mutex<Option<SendStream>>>,
    input: Arc<tokio::sync::Mutex<Option<SendStream>>>,
    clipboard: Arc<tokio::sync::Mutex<Option<SendStream>>>,
    cursor: Arc<tokio::sync::Mutex<Option<SendStream>>>,
    files: Arc<tokio::sync::Mutex<Option<SendStream>>>,
    privacy: Arc<tokio::sync::Mutex<Option<SendStream>>>,
}

impl PersistentChannelSenders {
    fn slot(&self, channel: QuicChannelId) -> &Arc<tokio::sync::Mutex<Option<SendStream>>> {
        match channel {
            QuicChannelId::Control => &self.control,
            QuicChannelId::Input => &self.input,
            QuicChannelId::Clipboard => &self.clipboard,
            QuicChannelId::Cursor => &self.cursor,
            QuicChannelId::Files => &self.files,
            QuicChannelId::Privacy => &self.privacy,
        }
    }
}

/// Inbound application event emitted by an authenticated [`RcQuicMediaSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcQuicInboundFrame {
    pub channel: QuicChannelId,
    pub frame_type: u8,
    pub payload: Vec<u8>,
}

/// Clonable outbound sender handle for an authenticated [`RcQuicMediaSession`], allowing the
/// video pump, cursor pump, clipboard watcher, and control/files responders to transmit
/// concurrently without holding a strong `mpsc::Sender` that would pin `inbound_rx` open
/// (`P1-R6-06` / `P1-R6-07`).
#[derive(Clone)]
pub struct RcQuicSessionSender {
    conn: QuicConnection,
    inbound_weak_tx: mpsc::WeakSender<RcQuicInboundFrame>,
    channels: PersistentChannelSenders,
    outbound_streams_opened: Arc<AtomicU64>,
}

impl RcQuicSessionSender {
    pub fn max_datagram_size(&self) -> usize {
        self.conn
            .max_datagram_size()
            .unwrap_or(DEFAULT_QUIC_MAX_DATAGRAM_BYTES)
    }

    pub fn outbound_streams_opened(&self) -> u64 {
        self.outbound_streams_opened.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    pub async fn closed(&self) {
        let _ = self.conn.closed().await;
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.conn.close(code.into(), reason);
    }

    /// Encode a video frame with its 13-byte `video-bytes` envelope and real 12-byte `MHT1`
    /// host capture telemetry (`capture_ts_us` / `capture_ms`), fragment across QUIC
    /// datagrams, and transmit immediately on the unreliable datagram lane.
    pub fn send_video_frame(
        &self,
        frame_seq: u32,
        flags: u8,
        video_payload: &[u8],
        telemetry: HostCaptureTelemetry,
    ) -> Result<usize> {
        let envelope = encode_video_bytes_with_mht1(flags, video_payload, telemetry);
        let max_dgram = self.max_datagram_size();
        let datagrams = fragment_media_datagrams(
            QuicMediaKind::VideoBytes,
            flags | FLAG_TELEMETRY_TRAILER,
            frame_seq,
            telemetry.capture_ts_us,
            &envelope,
            max_dgram,
        )?;
        let count = datagrams.len();
        for dgram in datagrams {
            self.conn
                .send_datagram(dgram)
                .map_err(|e| anyhow::anyhow!("QUIC send_datagram video failed: {e}"))?;
        }
        Ok(count)
    }

    /// Send a low-latency Opus audio packet over unreliable QUIC datagrams.
    pub fn send_audio_packet(&self, frame_seq: u32, pts_us: u64, opus_packet: &[u8]) -> Result<()> {
        let max_dgram = self.max_datagram_size();
        let datagrams = fragment_media_datagrams(
            QuicMediaKind::OpusAudio,
            0,
            frame_seq,
            pts_us,
            opus_packet,
            max_dgram,
        )?;
        for dgram in datagrams {
            self.conn
                .send_datagram(dgram)
                .map_err(|e| anyhow::anyhow!("QUIC send_datagram audio failed: {e}"))?;
        }
        Ok(())
    }

    /// Send a reliable, strictly FIFO ordered frame on `channel` (`Control`, `Input`,
    /// `Clipboard`, `Cursor`, `Files`) reusing the channel's ONE persistent bidirectional
    /// QUIC stream (P1-R5-12). Opens and retains a single persistent tagged stream on first
    /// host-initiated write (or after a peer stream reset) without finishing per frame!
    pub async fn send_channel_frame(
        &self,
        channel: QuicChannelId,
        frame_type: u8,
        payload: &[u8],
    ) -> Result<()> {
        let max_len = channel.max_frame_bytes();
        if payload.len() > max_len {
            bail!(
                "QUIC stream frame {} exceeds channel limit {max_len}",
                payload.len()
            );
        }
        let slot = self.channels.slot(channel);
        let mut guard = slot.lock().await;

        // Try writing on the existing persistent stream first (either viewer-opened or
        // previously host-opened). If that stream was reset by peer, reopen cleanly ONCE.
        if let Some(existing) = guard.take() {
            let mut wg = HostStreamWriteGuard(Some(existing));
            match write_stream_frame(wg.stream_mut(), frame_type, payload, max_len).await {
                Ok(()) => {
                    *guard = Some(wg.commit());
                    return Ok(());
                }
                Err(_) => {
                    // `wg` drops and resets the broken stream; fall through to reopen ONCE.
                }
            }
        }

        let (send, recv) = self
            .conn
            .open_bi()
            .await
            .context("open persistent QUIC bidirectional channel stream")?;
        self.outbound_streams_opened.fetch_add(1, Ordering::AcqRel);
        let mut wg = HostStreamWriteGuard(Some(send));
        write_channel_header(wg.stream_mut(), channel).await?;
        if let Some(rx_tx) = self.inbound_weak_tx.upgrade() {
            let conn_c = self.conn.clone();
            tokio::spawn(async move {
                pump_channel_recv(channel, recv, rx_tx, conn_c).await;
            });
        }
        write_stream_frame(wg.stream_mut(), frame_type, payload, max_len).await?;
        *guard = Some(wg.commit());
        Ok(())
    }
}

/// Live authenticated viewer connection accepted by [`RcQuicHostListener`].
///
/// P1-R6-07: Does NOT retain a strong `inbound_tx` clone; only connection reader tasks hold
/// strong `mpsc::Sender` handles and drop them immediately when `conn.closed()` fires, so peer
/// disconnection always terminates `recv_frame()` and session loops cleanly.
pub struct RcQuicMediaSession {
    pub session_id: String,
    pub peer_addr: SocketAddr,
    sender: RcQuicSessionSender,
    inbound_rx: mpsc::Receiver<RcQuicInboundFrame>,
    bridge_ctx: Option<RcQuicSessionBridgeContext>,
    sessions_registry: Arc<Mutex<HashMap<String, RegisteredQuicSession>>>,
    active_connections: Arc<Mutex<HashMap<String, QuicConnection>>>,
}

impl Drop for RcQuicMediaSession {
    fn drop(&mut self) {
        {
            let mut g = self
                .sessions_registry
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = g.get_mut(&self.session_id) {
                entry.claimed = false;
            }
        }
        {
            let mut active = self
                .active_connections
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if active
                .get(&self.session_id)
                .is_some_and(|c| c.stable_id() == self.sender.conn.stable_id())
            {
                active.remove(&self.session_id);
            }
        }
    }
}

impl RcQuicMediaSession {
    /// Obtain a clonable outbound sender handle for concurrent video/cursor/channel writers.
    pub fn sender(&self) -> RcQuicSessionSender {
        self.sender.clone()
    }

    /// Signaling-provided RC bridge context (permissions, controller metadata, signaling outbound).
    pub fn bridge_context(&self) -> RcQuicSessionBridgeContext {
        self.bridge_ctx
            .clone()
            .unwrap_or_else(|| RcQuicSessionBridgeContext::fallback_for_session_id(&self.session_id))
    }

    /// Maximum UDP datagram payload supported on this QUIC connection.
    pub fn max_datagram_size(&self) -> usize {
        self.sender.max_datagram_size()
    }

    /// Number of host-initiated persistent outbound channel streams opened on this session.
    pub fn outbound_streams_opened(&self) -> u64 {
        self.sender.outbound_streams_opened()
    }

    /// Resolves as soon as the underlying QUIC peer connection closes (`P1-R6-07`).
    pub async fn closed(&self) {
        self.sender.closed().await;
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub fn send_video_frame(
        &self,
        frame_seq: u32,
        flags: u8,
        video_payload: &[u8],
        telemetry: HostCaptureTelemetry,
    ) -> Result<usize> {
        self.sender
            .send_video_frame(frame_seq, flags, video_payload, telemetry)
    }

    pub fn send_audio_packet(&self, frame_seq: u32, pts_us: u64, opus_packet: &[u8]) -> Result<()> {
        self.sender
            .send_audio_packet(frame_seq, pts_us, opus_packet)
    }

    pub async fn send_channel_frame(
        &self,
        channel: QuicChannelId,
        frame_type: u8,
        payload: &[u8],
    ) -> Result<()> {
        self.sender
            .send_channel_frame(channel, frame_type, payload)
            .await
    }

    /// Receive the next reliable channel message (`Control`, `Input`, `Clipboard`, `Cursor`, `Files`).
    /// P1-R6-07: Observes `conn.closed()` directly alongside `inbound_rx.recv()` so peer
    /// disconnect always yields `None` promptly after draining any buffered frames.
    pub async fn recv_frame(&mut self) -> Option<RcQuicInboundFrame> {
        tokio::select! {
            biased;
            frame = self.inbound_rx.recv() => frame,
            _ = self.sender.conn.closed() => self.inbound_rx.try_recv().ok(),
        }
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.sender.close(code, reason);
    }
}

/// Clonable control plane for a running [`RcQuicHostListener`] shared between `main.rs`
/// and `signaling.rs` to register/revoke live RC sessions and resolve real `quic_endpoint`
/// + `quic_cert_sha256` (P1-R5-10 / P1-R6-06).
#[derive(Clone)]
pub struct RcQuicHostControl {
    local_addr: SocketAddr,
    cert_sha256: String,
    sessions: Arc<Mutex<HashMap<String, RegisteredQuicSession>>>,
    active_connections: Arc<Mutex<HashMap<String, QuicConnection>>>,
    overlay_view: Option<watch::Receiver<tunnel_core::localapi::OverlayView>>,
    cancel_tx: watch::Sender<bool>,
}

impl RcQuicHostControl {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn cert_sha256(&self) -> &str {
        &self.cert_sha256
    }

    /// Resolve the advertised `ip:port` endpoint string for `rc:ready` / `rc:consent`,
    /// preferring this host's live HarborFabric overlay IP (`100.64.x.x` / `fd72:...`) when
    /// bound on `0.0.0.0` / `::`.
    pub fn advertised_endpoint(&self) -> String {
        let port = self.local_addr.port();
        if !self.local_addr.ip().is_unspecified() {
            return self.local_addr.to_string();
        }
        if let Some(rx) = &self.overlay_view {
            let view = rx.borrow();
            if let Some(ip) = view
                .self_ip
                .as_deref()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
                .or_else(|| {
                    view.self_ip6
                        .as_deref()
                        .and_then(|s| s.trim().parse::<IpAddr>().ok())
                })
            {
                return SocketAddr::new(ip, port).to_string();
            }
        }
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port).to_string()
    }

    /// Register a live signaling-authorized RC session with full permissions/signaling context
    /// for BOTH native `rc-viewer-core` (`QuicMediaTransport` pinned-cert `rc:keyframe` startup)
    /// AND explicit `quic:auth` token authentication (`P1-R6-06`).
    pub fn register_live_rc_session_with_context(
        &self,
        bridge_ctx: RcQuicSessionBridgeContext,
    ) -> RcQuicSessionGrant {
        let sid = bridge_ctx.session_id.to_hex();
        let mut raw = [0u8; 32];
        rand::rng().fill_bytes(&mut raw);
        let token = hex::encode(raw);
        {
            let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            g.insert(
                sid.clone(),
                RegisteredQuicSession {
                    auth_token: Some(token.clone()),
                    allow_pinned_cert_attach: true,
                    allowed_peer_ip: None,
                    claimed: false,
                    bridge_ctx: Some(bridge_ctx),
                },
            );
        }
        RcQuicSessionGrant {
            session_id: sid,
            quic_endpoint: self.advertised_endpoint(),
            quic_cert_sha256: self.cert_sha256.clone(),
            quic_auth_token: token,
        }
    }

    /// Register a live signaling-authorized RC session (using default bridge context when
    /// called outside full `signaling.rs` consent metadata).
    pub fn register_live_rc_session(&self, session_id: &str) -> RcQuicSessionGrant {
        let mut raw = [0u8; 32];
        rand::rng().fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let sid = session_id.trim().to_string();
        {
            let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            g.insert(
                sid.clone(),
                RegisteredQuicSession {
                    auth_token: Some(token.clone()),
                    allow_pinned_cert_attach: true,
                    allowed_peer_ip: None,
                    claimed: false,
                    bridge_ctx: Some(RcQuicSessionBridgeContext::fallback_for_session_id(&sid)),
                },
            );
        }
        RcQuicSessionGrant {
            session_id: sid,
            quic_endpoint: self.advertised_endpoint(),
            quic_cert_sha256: self.cert_sha256.clone(),
            quic_auth_token: token,
        }
    }

    /// Register a strict token-only session requiring explicit `quic:auth` on the first frame.
    pub fn register_session_token(&self, session_id: impl Into<String>, token: impl Into<String>) {
        let sid = session_id.into();
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(
            sid.clone(),
            RegisteredQuicSession {
                auth_token: Some(token.into()),
                allow_pinned_cert_attach: false,
                allowed_peer_ip: None,
                claimed: false,
                bridge_ctx: Some(RcQuicSessionBridgeContext::fallback_for_session_id(&sid)),
            },
        );
    }

    /// Register a signaling-bound viewer session allowing `rc-viewer-core` pinned-cert
    /// `rc:keyframe` startup (with optional `auth_token` and optional `allowed_peer_ip`).
    pub fn register_viewer_session(
        &self,
        session_id: impl Into<String>,
        auth_token: Option<String>,
        allowed_peer_ip: Option<IpAddr>,
    ) {
        let sid = session_id.into();
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(
            sid.clone(),
            RegisteredQuicSession {
                auth_token,
                allow_pinned_cert_attach: true,
                allowed_peer_ip,
                claimed: false,
                bridge_ctx: Some(RcQuicSessionBridgeContext::fallback_for_session_id(&sid)),
            },
        );
    }

    /// Revoke session authorization AND actively close any live attached QUIC connection for
    /// `session_id` so denied/terminated sessions stop streaming media and accepting input immediately.
    pub fn revoke_session(&self, session_id: &str) {
        let key = session_id.trim();
        {
            let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            g.remove(key);
        }
        let live_conn = {
            let mut active = self
                .active_connections
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.remove(key)
        };
        if let Some(conn) = live_conn {
            conn.close(0u32.into(), b"session-revoked");
        }
    }

    pub fn is_session_registered(&self, session_id: &str) -> bool {
        let g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        g.contains_key(session_id.trim())
    }

    pub fn active_session_count(&self) -> usize {
        self.active_connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn shutdown(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

/// Handle returned by [`RcQuicHostListener::start`] for registering sessions,
/// accepting authenticated [`RcQuicMediaSession`]s, and shutting down the listener cleanly.
pub struct RcQuicHostHandle {
    control: RcQuicHostControl,
    session_rx: mpsc::Receiver<RcQuicMediaSession>,
    acceptor_task: Option<tokio::task::JoinHandle<()>>,
}

impl RcQuicHostHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.control.local_addr()
    }

    pub fn cert_sha256(&self) -> &str {
        self.control.cert_sha256()
    }

    pub fn control(&self) -> RcQuicHostControl {
        self.control.clone()
    }

    /// Register a single-session authentication token that incoming QUIC viewers must
    /// present on their initial `Control` stream `quic:auth` frame.
    pub fn register_session_token(&self, session_id: impl Into<String>, token: impl Into<String>) {
        self.control.register_session_token(session_id, token);
    }

    /// Register a signaling-bound viewer session compatible with `rc-viewer-core`'s native
    /// pinned-TLS `{"t":"rc:keyframe"}` startup handshake (P1-R5-11).
    pub fn register_viewer_session(
        &self,
        session_id: impl Into<String>,
        auth_token: Option<String>,
        allowed_peer_ip: Option<IpAddr>,
    ) {
        self.control
            .register_viewer_session(session_id, auth_token, allowed_peer_ip);
    }

    pub fn revoke_session_token(&self, session_id: &str) {
        self.control.revoke_session(session_id);
    }

    /// Accept the next authenticated QUIC media session.
    pub async fn accept_session(&mut self) -> Option<RcQuicMediaSession> {
        self.session_rx.recv().await
    }

    pub fn shutdown(&self) {
        self.control.shutdown();
    }

    pub async fn stop(mut self) {
        self.control.shutdown();
        if let Some(task) = self.acceptor_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}

impl Drop for RcQuicHostHandle {
    fn drop(&mut self) {
        self.control.shutdown();
    }
}

/// Build the HarborFabric RC media carrier config (`alpn = meshharbor-rc-media/1`, BBR,
/// low-latency keepalive, strict 1-RTT TLS 1.3 handshake, `>= 512 KiB` datagram buffers).
pub fn build_rc_media_quic_config() -> QuicV2CarrierConfig {
    QuicV2CarrierConfig {
        alpn_protocols: vec![HARBOR_MEDIA_ALPN.to_vec()],
        initial_rtt: Duration::from_millis(25),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: Duration::from_secs(5),
        stream_receive_window: 2 * 1024 * 1024,
        connection_receive_window: 4 * 1024 * 1024,
        send_window: 4 * 1024 * 1024,
        initial_mtu: 1200,
        disable_pmtud: false,
        use_bbr: true,
        enable_0rtt: false,
        virtual_udp_queue_cap: 512,
    }
}

/// Host-side HarborFabric QUIC direct media listener (`G-11`).
pub struct RcQuicHostListener;

impl RcQuicHostListener {
    /// Generate an ephemeral self-signed TLS 1.3 certificate, bind a QUIC UDP endpoint on
    /// `bind_addr`, and return `(quic_endpoint, quic_cert_sha256, handle)`.
    pub fn start(bind_addr: SocketAddr) -> Result<(SocketAddr, String, RcQuicHostHandle)> {
        Self::start_with_overlay_view(bind_addr, None)
    }

    fn start_with_overlay_view(
        bind_addr: SocketAddr,
        overlay_view: Option<watch::Receiver<tunnel_core::localapi::OverlayView>>,
    ) -> Result<(SocketAddr, String, RcQuicHostHandle)> {
        let carrier_cfg = build_rc_media_quic_config();
        let (endpoint, cert_sha256) = QuicV2EndpointBuilder::server_over_udp(bind_addr, &carrier_cfg)
            .context("start RcQuicHostListener UDP QUIC endpoint")?;
        let local_addr = endpoint
            .local_addr()
            .context("query RcQuicHostListener bound address")?;

        let sessions: Arc<Mutex<HashMap<String, RegisteredQuicSession>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let active_connections: Arc<Mutex<HashMap<String, QuicConnection>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (session_tx, session_rx) = mpsc::channel::<RcQuicMediaSession>(32);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);

        let sessions_c = Arc::clone(&sessions);
        let active_c = Arc::clone(&active_connections);
        let cert_fp_clone = cert_sha256.clone();
        let acceptor_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            break;
                        }
                    }
                    incoming = endpoint.accept() => {
                        let Some(connecting) = incoming else {
                            break;
                        };
                        let reg = Arc::clone(&sessions_c);
                        let active = Arc::clone(&active_c);
                        let tx = session_tx.clone();
                        tokio::spawn(async move {
                            let Ok(conn) = connecting.await else {
                                return;
                            };
                            if let Err(e) =
                                authenticate_and_attach_connection(conn, reg, active, tx).await
                            {
                                tracing::debug!(error = %e, "rc-quic-host: rejected/ended viewer connection");
                            }
                        });
                    }
                }
            }
            endpoint.close(0u32.into(), b"listener shutdown");
        });

        let control = RcQuicHostControl {
            local_addr,
            cert_sha256: cert_fp_clone,
            sessions,
            active_connections,
            overlay_view,
            cancel_tx,
        };
        let handle = RcQuicHostHandle {
            control,
            session_rx,
            acceptor_task: Some(acceptor_task),
        };
        Ok((local_addr, cert_sha256, handle))
    }

    /// Production daemon startup entrypoint (P1-R5-10 / P1-R6-06 / P1-R6-07): starts the
    /// HarborFabric QUIC direct media listener on `bind_addr`, wires every accepted viewer
    /// session into the live RC media + control/input/clipboard/files/cursor host bridge
    /// (`run_live_rc_quic_session`), tears down cleanly on peer disconnect or `shutdown`, and
    /// returns a clonable [`RcQuicHostControl`] handle.
    pub fn start_production(
        bind_addr: SocketAddr,
        overlay_view: watch::Receiver<tunnel_core::localapi::OverlayView>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<RcQuicHostControl> {
        let (_addr, _cert, mut handle) =
            Self::start_with_overlay_view(bind_addr, Some(overlay_view))?;
        let control = handle.control();
        let control_for_loop = control.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_sess = handle.accept_session() => {
                        let Some(sess) = maybe_sess else {
                            break;
                        };
                        tracing::info!(
                            session_id = %sess.session_id,
                            peer = %sess.peer_addr,
                            max_dgram = sess.max_datagram_size(),
                            "rc-quic-host: authenticated viewer media session attached — launching live RC bridge"
                        );
                        let sess_sd = shutdown.clone();
                        let ctrl_clone = control_for_loop.clone();
                        tokio::spawn(async move {
                            run_live_rc_quic_session(sess, ctrl_clone, sess_sd).await;
                        });
                    }
                }
            }
            control_for_loop.shutdown();
            handle.stop().await;
        });
        Ok(control)
    }
}

/// Shared live video/control knobs mutated by inbound QUIC `Control` and `Input` frames and
/// consumed by the outbound QUIC capture + encode media pump (`P1-R6-06`).
struct RcQuicLiveControls {
    keyframe_requested: AtomicBool,
    keyframe_notify: Notify,
    /// 0 = Auto, 1 = Low, 2 = High.
    quality_mode: AtomicU8,
    target_fps: AtomicU32,
    active_monitor: AtomicU8,
    stream_gen: AtomicU64,
    last_input_seq: AtomicU32,
    target_resolution: Mutex<Option<(u32, u32)>>,
    requested_codec: Mutex<(String, Option<String>)>,
    codec_revision: AtomicU64,
    audio_enabled: AtomicBool,
    audio_notify: Notify,
}

impl RcQuicLiveControls {
    fn new(initial_fps: u32, audio_enabled: bool) -> Self {
        Self {
            keyframe_requested: AtomicBool::new(true),
            keyframe_notify: Notify::new(),
            quality_mode: AtomicU8::new(0),
            target_fps: AtomicU32::new(initial_fps.clamp(1, 240)),
            active_monitor: AtomicU8::new(0),
            stream_gen: AtomicU64::new(1),
            last_input_seq: AtomicU32::new(0),
            target_resolution: Mutex::new(None),
            requested_codec: Mutex::new(("h264".to_string(), None)),
            codec_revision: AtomicU64::new(0),
            audio_enabled: AtomicBool::new(audio_enabled),
            audio_notify: Notify::new(),
        }
    }

    fn request_keyframe(&self) {
        self.keyframe_requested.store(true, Ordering::Release);
        self.keyframe_notify.notify_one();
    }

    fn request_codec(&self, codec: String, chroma: Option<String>) {
        *self
            .requested_codec
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = (codec, chroma);
        self.codec_revision.fetch_add(1, Ordering::AcqRel);
        self.request_keyframe();
    }

    fn set_audio_enabled(&self, enabled: bool) {
        self.audio_enabled.store(enabled, Ordering::Release);
        self.audio_notify.notify_one();
    }

    fn bitrate_for(&self, w: u32, h: u32, fps: u32) -> u32 {
        let base = ((w as u64)
            .saturating_mul(h as u64)
            .saturating_mul(fps as u64)
            / 12)
            .clamp(500_000, 25_000_000) as u32;
        match self.quality_mode.load(Ordering::Acquire) {
            1 => (base / 2).max(500_000),
            2 => (base.saturating_mul(3) / 2).min(50_000_000),
            _ => base,
        }
    }
}

const MONITOR_SWITCH_PENDING: u8 = 0;
const MONITOR_SWITCH_COMMITTED: u8 = 1;
const MONITOR_SWITCH_ABORTED: u8 = 2;

struct MonitorSwitchReq {
    target: u8,
    deadline: Instant,
    /// Single-point linearizable CAS gate (`PENDING -> COMMITTED` by pump vs
    /// `PENDING -> ABORTED` by caller on timeout) so host commit and viewer reply
    /// can NEVER disagree.
    state: Arc<AtomicU8>,
    reply: tokio::sync::oneshot::Sender<Result<(u8, u64), String>>,
}

type QuicEncoderOpener = Box<
    dyn FnMut(
            &str,
            Option<&str>,
            u32,
            u32,
            u32,
        ) -> (Box<dyn crate::encode::VideoEncoder>, &'static str, &'static str)
        + Send,
>;

type QuicMediaFactory = Box<
    dyn FnOnce(
            u32,
            crate::encode::EncoderPreference,
        ) -> (Box<dyn crate::capture::ScreenCapture>, QuicEncoderOpener)
        + Send,
>;

type MonitorOpener = Arc<
    dyn Fn(
            u8,
            u32,
            crate::capture::DownscalePolicy,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Box<dyn crate::capture::ScreenCapture>>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

type DisplayLister = Arc<dyn Fn() -> Vec<crate::capture::DisplayInfo> + Send + Sync>;

#[async_trait::async_trait]
trait QuicOpusAudioSource: Send {
    async fn next_opus_packet(&mut self) -> Result<Option<(u64, Vec<u8>)>>;
}

type QuicAudioSourceFactory =
    Box<dyn FnOnce() -> Result<Box<dyn QuicOpusAudioSource>, (String, String)> + Send>;

struct QuicSessionHooks {
    media_factory: QuicMediaFactory,
    monitor_opener: MonitorOpener,
    display_lister: DisplayLister,
    audio_source_factory: Option<QuicAudioSourceFactory>,
    privacy_ctx_override: Option<crate::privacy::PrivacyCtx>,
}

type MediaPipelineFactory = Box<
    dyn FnOnce(
            u32,
            crate::encode::EncoderPreference,
        ) -> (
            Box<dyn crate::capture::ScreenCapture>,
            Box<dyn FnMut(u32, u32) -> Box<dyn crate::encode::VideoEncoder> + Send>,
        ) + Send,
>;

fn open_quic_encoder(
    codec: &str,
    chroma: Option<&str>,
    width: u32,
    height: u32,
    fps: u32,
    pref: crate::encode::EncoderPreference,
) -> (Box<dyn crate::encode::VideoEncoder>, &'static str, &'static str) {
    let norm = codec.trim().to_ascii_lowercase();
    match norm.as_str() {
        "vp9" => {
            #[cfg(feature = "vp9-444")]
            {
                let ch = match chroma
                    .map(|c| c.trim().to_ascii_lowercase())
                    .as_deref()
                {
                    Some("yuv420") => crate::encode::libvpx::Vp9Chroma::Yuv420,
                    _ => crate::encode::libvpx::Vp9Chroma::Yuv444,
                };
                match crate::encode::libvpx::Vp9Encoder::new_with_fps_chroma(
                    width & !1,
                    height & !1,
                    fps,
                    ch,
                ) {
                    Ok(enc) => return (Box::new(enc), "vp9", ch.as_str()),
                    Err(e) => {
                        tracing::warn!(%e, "rc-quic-host: VP9 encoder init failed; falling back to H.264");
                    }
                }
            }
            #[cfg(not(feature = "vp9-444"))]
            let _ = (chroma, fps);
            (crate::encode::open_default(width, height, pref), "h264", "yuv420")
        }
        "h265" | "hevc" => {
            let (enc, actual_codec) = crate::encode::open_for_codec("h265", width, height, pref);
            if enc.name() != "noop" {
                (enc, actual_codec, "yuv420")
            } else {
                (crate::encode::open_default(width, height, pref), "h264", "yuv420")
            }
        }
        "av1" => {
            let (enc, actual_codec) = crate::encode::open_for_codec("av1", width, height, pref);
            if enc.name() != "noop" {
                (enc, actual_codec, "yuv420")
            } else {
                (crate::encode::open_default(width, height, pref), "h264", "yuv420")
            }
        }
        _ => (crate::encode::open_default(width, height, pref), "h264", "yuv420"),
    }
}

fn default_production_hooks() -> QuicSessionHooks {
    let media_factory: QuicMediaFactory = Box::new(|fps, pref| {
        let downscale = match pref {
            crate::encode::EncoderPreference::Hardware => crate::capture::DownscalePolicy::Never,
            _ => crate::capture::DownscalePolicy::Auto,
        };
        let capturer = crate::capture::open_default(fps, downscale);
        let enc_opener: QuicEncoderOpener = Box::new(move |codec, chroma, w, h, cur_fps| {
            open_quic_encoder(codec, chroma, w, h, cur_fps, pref)
        });
        (capturer, enc_opener)
    });
    let monitor_opener: MonitorOpener = Arc::new(|monitor, fps, downscale| {
        Box::pin(async move { crate::capture::open_monitor_async(monitor, fps, downscale).await })
    });
    let display_lister: DisplayLister = Arc::new(crate::capture::list_displays);
    QuicSessionHooks {
        media_factory,
        monitor_opener,
        display_lister,
        audio_source_factory: None,
        privacy_ctx_override: None,
    }
}

/// Real production RC host media + control/input/clipboard/files/cursor/audio/privacy bridge
/// (`P1-R6-06`) with clean immediate disconnect teardown (`P1-R6-07`).
pub async fn run_live_rc_quic_session(
    sess: RcQuicMediaSession,
    control: RcQuicHostControl,
    shutdown: watch::Receiver<bool>,
) {
    run_live_rc_quic_session_with_hooks(sess, control, shutdown, default_production_hooks()).await;
}

#[cfg(test)]
async fn run_live_rc_quic_session_with_media(
    sess: RcQuicMediaSession,
    control: RcQuicHostControl,
    shutdown: watch::Receiver<bool>,
    media_factory: MediaPipelineFactory,
) {
    let adapted_factory: QuicMediaFactory = Box::new(move |fps, pref| {
        let (cap, mut enc_fn) = media_factory(fps, pref);
        let opener: QuicEncoderOpener =
            Box::new(move |_codec, _chroma, w, h, _fps| (enc_fn(w, h), "h264", "yuv420"));
        (cap, opener)
    });
    let unsupported_monitor_opener: MonitorOpener = Arc::new(|_mon, _fps, _downscale| {
        Box::pin(async { Err(anyhow::anyhow!("monitor_switch_unsupported")) })
    });
    let hooks = QuicSessionHooks {
        media_factory: adapted_factory,
        monitor_opener: unsupported_monitor_opener,
        display_lister: Arc::new(crate::capture::list_displays),
        audio_source_factory: None,
        privacy_ctx_override: None,
    };
    run_live_rc_quic_session_with_hooks(sess, control, shutdown, hooks).await;
}

async fn run_live_rc_quic_session_with_hooks(
    mut sess: RcQuicMediaSession,
    control: RcQuicHostControl,
    mut shutdown: watch::Receiver<bool>,
    hooks: QuicSessionHooks,
) {
    let ctx = sess.bridge_context();
    let sid = ctx.session_id;
    let sid_str = sess.session_id.clone();
    let sender = sess.sender();
    let session_cancel = CancellationToken::new();

    // Register with the host InputArbiter when INPUT is permitted so held keys/buttons are
    // tracked, modifier-fenced, and guaranteed released on disconnect/teardown.
    let can_input = ctx.permissions.contains(Permissions::INPUT);
    let can_audio = ctx.permissions.contains(Permissions::AUDIO);
    let can_privacy = !ctx.silent_monitor && ctx.permissions.contains(Permissions::PRIVACY);
    let arbiter_registered = can_input || !ctx.silent_monitor;
    if arbiter_registered {
        crate::input::arbiter::global().session_open_with_silent_in_tenant(
            sid,
            ctx.controller_name.clone(),
            can_input,
            ctx.silent_monitor,
            ctx.tenant_id.clone(),
            ctx.input_mode,
            Arc::new(tokio::sync::Mutex::new(None)),
            Arc::new(tokio::sync::Mutex::new(None)),
        );
    }

    let initial_fps = match ctx.encoder_preference {
        crate::encode::EncoderPreference::Hardware => 60,
        _ => 30,
    };
    let live_ctrl = Arc::new(RcQuicLiveControls::new(initial_fps, can_audio));
    let (monitor_tx, monitor_rx) = mpsc::channel::<MonitorSwitchReq>(4);
    let display_lister = hooks.display_lister;

    // 1. Outbound screen capture + multi-codec video encode -> QUIC unreliable datagrams (`video-bytes` + `MHT1`).
    let video_task = {
        let sender_v = sender.clone();
        let ctrl_v = Arc::clone(&live_ctrl);
        let cancel_v = session_cancel.child_token();
        let pref = ctx.encoder_preference;
        let media_factory = hooks.media_factory;
        let monitor_opener = hooks.monitor_opener;
        tokio::spawn(async move {
            run_quic_video_pump(
                sender_v,
                ctrl_v,
                cancel_v,
                pref,
                media_factory,
                monitor_opener,
                monitor_rx,
            )
            .await;
        })
    };

    // 2. Outbound host cursor tracker -> reliable `QuicChannelId::Cursor` stream.
    let cursor_task = {
        let sender_c = sender.clone();
        let cancel_c = session_cancel.child_token();
        tokio::spawn(async move {
            run_quic_cursor_pump(sender_c, cancel_c).await;
        })
    };

    // 2b. Outbound low-latency Opus audio -> QUIC unreliable `QuicMediaKind::OpusAudio` datagrams
    //     when `Permissions::AUDIO` is granted.
    let audio_task = if can_audio {
        let sender_a = sender.clone();
        let ctrl_a = Arc::clone(&live_ctrl);
        let cancel_a = session_cancel.child_token();
        let audio_factory = hooks.audio_source_factory;
        Some(tokio::spawn(async move {
            run_quic_audio_pump(sender_a, ctrl_a, cancel_a, audio_factory).await;
        }))
    } else {
        None
    };

    // 2c. Per-session privacy curtain state (`QuicChannelId::Privacy`), mirroring `crate::privacy`.
    let privacy_session: Option<(Arc<crate::privacy::Session>, fn() -> bool)> = if can_privacy {
        let pctx = hooks.privacy_ctx_override.or_else(|| {
            let host = primary_privacy_curtain_host()?;
            let outbound = ctx.signaling_outbound.clone()?;
            Some(crate::privacy::PrivacyCtx {
                session_id: sid,
                controller_name: ctx.controller_name.clone(),
                host,
                possible: crate::privacy::curtain_possible,
                report: crate::privacy::Reporter {
                    outbound,
                    tenant_id: ctx.tenant_id.clone(),
                    ledger: crate::privacy::ledger(),
                },
                mute: crate::host_mute::host_mute(),
            })
        });
        pctx.map(|pc| {
            let possible_fn = pc.possible;
            (Arc::new(crate::privacy::Session::new(pc)), possible_fn)
        })
    } else {
        None
    };
    let privacy_watcher_task = privacy_session.as_ref().map(|(ps, _)| {
        let ps = Arc::clone(ps);
        let sender_p = sender.clone();
        let cancel_p = session_cancel.child_token();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = cancel_p.cancelled() => break,
                    _ = sender_p.closed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                if ps.is_on() && !crate::privacy::device_allowed() {
                    let s = Arc::clone(&ps);
                    if let Ok(Some(msg)) =
                        tokio::task::spawn_blocking(move || s.owner_switched_off()).await
                    {
                        send_quic_privacy_state(&sender_p, &msg).await;
                    }
                }
            }
        })
    });

    // 3. Per-session file-transfer handler (gated strictly on `Permissions::FILES`).
    let files_handler = if ctx.permissions.contains(Permissions::FILES) {
        Some(Arc::new(crate::files::FilesHandler::for_org_session(sid)))
    } else {
        None
    };

    // 4. Per-session bounded clipboard chunk reassembler + optional host clipboard watcher.
    const MAX_CLIPBOARD_REASSEMBLY_BYTES: usize = 1024 * 1024;
    const MAX_CLIPBOARD_PENDING: usize = 16;
    let mut clipboard_chunks: HashMap<String, String> = HashMap::new();
    #[cfg(feature = "clipboard")]
    let mut clipboard_watch: Option<(crate::clipboard::Clipboard, u64, tokio::task::JoinHandle<()>)> =
        None;

    // 5. Main session consumer loop (`P1-R6-07`: select directly on `sess.closed()`,
    //    `shutdown.changed()`, AND `sess.recv_frame()` so peer disconnect exits immediately!).
    loop {
        let frame = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    sess.close(0, b"daemon-shutdown");
                    break;
                }
                continue;
            }
            _ = sender.closed() => {
                tracing::debug!(session_id = %sid_str, "rc-quic-host: peer disconnected; terminating session bridge");
                break;
            }
            maybe_frame = sess.recv_frame() => {
                let Some(f) = maybe_frame else {
                    break;
                };
                f
            }
        };

        match frame.channel {
            QuicChannelId::Control => {
                if frame.frame_type != STREAM_FRAME_TEXT {
                    continue;
                }
                let Ok(val) = serde_json::from_slice::<serde_json::Value>(&frame.payload) else {
                    continue;
                };
                let msg_t = val.get("t").and_then(|v| v.as_str()).unwrap_or("").trim();
                if ctx.silent_monitor
                    && !matches!(
                        msg_t,
                        "rc:clock" | "rc:keyframe" | "video:request-keyframe" | "rc:decodestat" | "rc:terminate"
                    )
                {
                    continue;
                }
                match msg_t {
                    "rc:admin.takeover" => {
                        // Forbidden on media channel — server control WS only!
                        tracing::warn!(session_id = %sid_str, "rc-quic-host: dropped forbidden rc:admin.takeover on QUIC Control");
                    }
                    "rc:keyframe" | "video:request-keyframe" => {
                        live_ctrl.request_keyframe();
                        #[cfg(feature = "rc-latency-bench")]
                        crate::latency_bench::note_rc_keyframe(sid, true);
                    }
                    "rc:quality" => {
                        let q = val
                            .get("quality")
                            .and_then(|v| v.as_str())
                            .unwrap_or("auto")
                            .trim()
                            .to_ascii_lowercase();
                        let code = match q.as_str() {
                            "low" => 1,
                            "high" => 2,
                            _ => 0,
                        };
                        live_ctrl.quality_mode.store(code, Ordering::Release);
                    }
                    "rc:fps" => {
                        if let Some(fps) = val.get("fps").and_then(|v| v.as_u64()) {
                            live_ctrl
                                .target_fps
                                .store((fps as u32).clamp(1, 240), Ordering::Release);
                        }
                    }
                    "rc:codec" => {
                        if let Some(raw_codec) = val.get("codec").and_then(|v| v.as_str()) {
                            let norm = match raw_codec.trim().to_ascii_lowercase().as_str() {
                                "h264" => Some("h264"),
                                "h265" | "hevc" => Some("h265"),
                                "vp9" => Some("vp9"),
                                "av1" => Some("av1"),
                                _ => None,
                            };
                            if let Some(codec) = norm {
                                let chroma = val
                                    .get("chroma")
                                    .and_then(|v| v.as_str())
                                    .and_then(|c| match c.trim().to_ascii_lowercase().as_str() {
                                        "420" | "yuv420" => Some("yuv420".to_string()),
                                        "444" | "yuv444" => Some("yuv444".to_string()),
                                        _ => None,
                                    });
                                live_ctrl.request_codec(codec.to_string(), chroma);
                            }
                        }
                    }
                    "rc:audio.set" => {
                        let enabled = val
                            .get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        if !can_audio {
                            if enabled {
                                send_quic_audio_unavailable(
                                    &sender,
                                    "not_granted",
                                    "session does not hold AUDIO permission",
                                )
                                .await;
                            }
                        } else {
                            live_ctrl.set_audio_enabled(enabled);
                        }
                    }
                    "rc:displays.list" => {
                        let lister = Arc::clone(&display_lister);
                        let displays = tokio::task::spawn_blocking(move || (lister)())
                            .await
                            .unwrap_or_default();
                        let active = live_ctrl.active_monitor.load(Ordering::Acquire);
                        let reply = serde_json::json!({
                            "t": "rc:displays",
                            "active": active,
                            "displays": displays,
                        });
                        if let Ok(bytes) = serde_json::to_vec(&reply) {
                            let _ = sender
                                .send_channel_frame(
                                    QuicChannelId::Control,
                                    STREAM_FRAME_TEXT,
                                    &bytes,
                                )
                                .await;
                        }
                    }
                    "rc:monitor" => {
                        if let Some(mon) = val
                            .get("monitor")
                            .or_else(|| val.get("index"))
                            .and_then(|v| v.as_u64())
                        {
                            let requested = mon.min(u8::MAX as u64) as u8;
                            let deadline = Instant::now() + Duration::from_secs(5);
                            let state = Arc::new(AtomicU8::new(MONITOR_SWITCH_PENDING));
                            let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
                            let reply = if monitor_tx
                                .try_send(MonitorSwitchReq {
                                    target: requested,
                                    deadline,
                                    state: Arc::clone(&state),
                                    reply: reply_tx,
                                })
                                .is_ok()
                            {
                                let outcome = tokio::select! {
                                    biased;
                                    res = &mut reply_rx => match res {
                                        Ok(r) => r,
                                        Err(_) => Err("monitor_switch_aborted".into()),
                                    },
                                    _ = tokio::time::sleep_until(deadline.into()) => {
                                        // Linearize timeout vs pump commit via atomic CAS:
                                        // - If we win (`PENDING -> ABORTED`), pump will drop new_cap
                                        //   and NEVER commit.
                                        // - If pump already won (`COMMITTED`), await `reply_rx`
                                        //   (sent immediately before old capturer/encoder drop) so
                                        //   viewer receives the exact committed `(active, new_gen)`.
                                        if state
                                            .compare_exchange(
                                                MONITOR_SWITCH_PENDING,
                                                MONITOR_SWITCH_ABORTED,
                                                Ordering::AcqRel,
                                                Ordering::Acquire,
                                            )
                                            .is_ok()
                                        {
                                            Err("monitor_switch_timeout".into())
                                        } else {
                                            match reply_rx.await {
                                                Ok(r) => r,
                                                Err(_) => Err("monitor_switch_aborted".into()),
                                            }
                                        }
                                    }
                                };
                                match outcome {
                                    Ok((active, stream_gen)) => serde_json::json!({
                                        "t": "rc:monitor.state",
                                        "ok": true,
                                        "supported": true,
                                        "monitor": active,
                                        "requested_monitor": requested,
                                        "stream_gen": stream_gen,
                                    }),
                                    Err(err) => serde_json::json!({
                                        "t": "rc:monitor.state",
                                        "ok": false,
                                        "supported": false,
                                        "monitor": live_ctrl.active_monitor.load(Ordering::Acquire),
                                        "requested_monitor": requested,
                                        "stream_gen": live_ctrl.stream_gen.load(Ordering::Acquire),
                                        "error": err,
                                    }),
                                }
                            } else {
                                serde_json::json!({
                                    "t": "rc:monitor.state",
                                    "ok": false,
                                    "supported": false,
                                    "monitor": live_ctrl.active_monitor.load(Ordering::Acquire),
                                    "requested_monitor": requested,
                                    "stream_gen": live_ctrl.stream_gen.load(Ordering::Acquire),
                                    "error": "monitor_switch_busy",
                                })
                            };
                            if let Ok(bytes) = serde_json::to_vec(&reply) {
                                let _ = sender
                                    .send_channel_frame(
                                        QuicChannelId::Control,
                                        STREAM_FRAME_TEXT,
                                        &bytes,
                                    )
                                    .await;
                            }
                        }
                    }
                    "rc:resolution" => {
                        let mode = val
                            .get("mode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("original")
                            .trim();
                        let next_res = match mode {
                            "fit" | "custom" => {
                                let w = val.get("width").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                                let h = val.get("height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                                if w >= 160 && h >= 90 {
                                    Some(((w & !1).max(160), (h & !1).max(90)))
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        *live_ctrl
                            .target_resolution
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = next_res;
                        live_ctrl.request_keyframe();
                    }
                    "rc:clock" => {
                        let now_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        let reply = serde_json::json!({
                            "t": "rc:clock",
                            "t0": val.get("t0").cloned().unwrap_or(serde_json::Value::Null),
                            "t1": now_ms,
                            "t2": now_ms,
                        });
                        if let Ok(bytes) = serde_json::to_vec(&reply) {
                            let _ = sender
                                .send_channel_frame(QuicChannelId::Control, STREAM_FRAME_TEXT, &bytes)
                                .await;
                        }
                    }
                    "rc:decodestat" => {
                        if val
                            .get("struggling")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                        {
                            live_ctrl.quality_mode.store(1, Ordering::Release);
                        }
                    }
                    "rc:control.request" => {
                        crate::input::arbiter::global().request_floor(sid);
                    }
                    "rc:control.grant" => {
                        if let Some(target_hex) = val.get("session").and_then(|v| v.as_str())
                            && let Ok(target_oid) = ObjectId::parse_str(target_hex)
                        {
                            crate::input::arbiter::global().grant_floor(sid, target_oid);
                        }
                    }
                    "rc:control.dismiss" => {
                        crate::input::arbiter::global().clear_floor_request(sid);
                    }
                    "rc:control.mode" => {
                        if let Some(m) = val
                            .get("mode")
                            .and_then(|v| v.as_str())
                            .and_then(crate::input::arbiter::Mode::parse)
                        {
                            crate::input::arbiter::global().set_mode(sid, m);
                        }
                    }
                    "rc:terminate" => {
                        if let Some(ref sig_tx) = ctx.signaling_outbound {
                            let _ = sig_tx.try_send(ClientMsg::Terminate {
                                session_id: sid,
                                reason: EndReason::ControllerHangup,
                                limit: None,
                            });
                        }
                        control.revoke_session(&sid_str);
                        sess.close(0, b"rc-terminate");
                        break;
                    }
                    _ => {}
                }
            }
            QuicChannelId::Input => {
                if !can_input
                    || frame.frame_type != STREAM_FRAME_TEXT
                    || frame.payload.len() > 4096
                {
                    continue;
                }
                if let Ok(raw_val) = serde_json::from_slice::<serde_json::Value>(&frame.payload)
                    && let Some(seq) = raw_val.get("seq").and_then(|v| v.as_u64())
                {
                    live_ctrl
                        .last_input_seq
                        .store(seq.min(u32::MAX as u64) as u32, Ordering::Release);
                }
                if let Ok(input_msg) = serde_json::from_slice::<crate::input::InputMsg>(&frame.payload)
                {
                    crate::input::arbiter::global().event(sid, input_msg);
                }
            }
            QuicChannelId::Clipboard => {
                if !ctx.permissions.contains(Permissions::CLIPBOARD) {
                    continue;
                }
                if frame.frame_type != STREAM_FRAME_TEXT {
                    continue;
                }
                let Ok(val) = serde_json::from_slice::<serde_json::Value>(&frame.payload) else {
                    continue;
                };
                let msg_t = val.get("t").and_then(|v| v.as_str()).unwrap_or("").trim();
                match msg_t {
                    "clipboard:write" => {
                        let text = val.get("text").and_then(|v| v.as_str()).unwrap_or("");
                        let id = val.get("id").and_then(|v| v.as_str()).map(str::to_string);
                        if text.len() > MAX_CLIPBOARD_REASSEMBLY_BYTES {
                            send_quic_clipboard_error(
                                &sender,
                                "clipboard payload exceeds 1 MiB limit",
                                None,
                                id.as_deref(),
                            )
                            .await;
                            continue;
                        }
                        handle_quic_clipboard_write(&sender, text.to_string(), id).await;
                    }
                    "clipboard:write-chunk" => {
                        let Some(id) = val.get("id").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let chunk = val.get("text").and_then(|v| v.as_str()).unwrap_or("");
                        let last = val.get("last").and_then(|v| v.as_bool()).unwrap_or(false);
                        if !clipboard_chunks.contains_key(id)
                            && clipboard_chunks.len() >= MAX_CLIPBOARD_PENDING
                        {
                            send_quic_clipboard_error(
                                &sender,
                                "too many concurrent clipboard reassemblies",
                                None,
                                Some(id),
                            )
                            .await;
                            continue;
                        }
                        let entry = clipboard_chunks.entry(id.to_string()).or_default();
                        if entry.len().saturating_add(chunk.len()) > MAX_CLIPBOARD_REASSEMBLY_BYTES
                        {
                            clipboard_chunks.remove(id);
                            send_quic_clipboard_error(
                                &sender,
                                "chunked clipboard payload exceeds 1 MiB limit",
                                None,
                                Some(id),
                            )
                            .await;
                            continue;
                        }
                        entry.push_str(chunk);
                        if last {
                            let full = clipboard_chunks.remove(id).unwrap_or_default();
                            handle_quic_clipboard_write(&sender, full, Some(id.to_string())).await;
                        }
                    }
                    "clipboard:read" => {
                        let req_id = val.get("req_id").and_then(|v| v.as_u64());
                        handle_quic_clipboard_read(&sender, req_id).await;
                    }
                    "clipboard:subscribe" => {
                        #[cfg(feature = "clipboard")]
                        {
                            if let Some((cb, old_id, old_task)) = clipboard_watch.take() {
                                cb.unwatch(old_id);
                                old_task.abort();
                            }
                            if let Some(cb) = crate::clipboard::Clipboard::shared() {
                                let (ev_tx, mut ev_rx) =
                                    mpsc::channel::<crate::clipboard::ClipboardChange>(16);
                                let events = crate::clipboard::WatchEvents {
                                    text: true,
                                    image: false,
                                    html: false,
                                    native: false,
                                };
                                if let Ok(watch_id) = cb.watch(events, ev_tx) {
                                    let sender_cb = sender.clone();
                                    let cancel_cb = session_cancel.child_token();
                                    let task = tokio::spawn(async move {
                                        loop {
                                            let change = tokio::select! {
                                                biased;
                                                _ = cancel_cb.cancelled() => break,
                                                c = ev_rx.recv() => match c {
                                                    Some(c) => c,
                                                    None => break,
                                                }
                                            };
                                            if let crate::clipboard::ClipboardChange::Text(text) =
                                                change
                                            {
                                                let msg = serde_json::json!({
                                                    "t": "clipboard:event",
                                                    "kind": "text",
                                                    "text": text,
                                                });
                                                if let Ok(bytes) = serde_json::to_vec(&msg)
                                                    && bytes.len() <= MAX_QUIC_CLIPBOARD_MSG_BYTES
                                                {
                                                    let _ = sender_cb
                                                        .send_channel_frame(
                                                            QuicChannelId::Clipboard,
                                                            STREAM_FRAME_TEXT,
                                                            &bytes,
                                                        )
                                                        .await;
                                                }
                                            }
                                        }
                                    });
                                    clipboard_watch = Some((cb, watch_id, task));
                                }
                            }
                        }
                    }
                    "clipboard:unsubscribe" => {
                        #[cfg(feature = "clipboard")]
                        if let Some((cb, old_id, old_task)) = clipboard_watch.take() {
                            cb.unwatch(old_id);
                            old_task.abort();
                        }
                    }
                    _ => {}
                }
            }
            QuicChannelId::Files => {
                let Some(ref fh) = files_handler else {
                    continue;
                };
                if frame.frame_type == STREAM_FRAME_BINARY {
                    match fh.chunk(&frame.payload).await {
                        Ok(Some(progress)) => {
                            let msg = serde_json::json!({
                                "t": "files:progress",
                                "id": progress.id,
                                "bytes": progress.bytes,
                            });
                            if let Ok(bytes) = serde_json::to_vec(&msg) {
                                let _ = sender
                                    .send_channel_frame(
                                        QuicChannelId::Files,
                                        STREAM_FRAME_TEXT,
                                        &bytes,
                                    )
                                    .await;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let id = fh.current_id().await.unwrap_or_default();
                            send_quic_files_error(&sender, &id, &format!("{e:#}")).await;
                        }
                    }
                    continue;
                }
                let Ok(val) = serde_json::from_slice::<serde_json::Value>(&frame.payload) else {
                    continue;
                };
                let msg_t = val.get("t").and_then(|v| v.as_str()).unwrap_or("").trim();
                match msg_t {
                    "files:dir" => {
                        let req_id = val
                            .get("req_id")
                            .or_else(|| val.get("id"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if !crate::files::is_remote_browse_enabled() {
                            send_quic_files_error(
                                &sender,
                                req_id,
                                crate::files::BROWSE_DISABLED,
                            )
                            .await;
                            continue;
                        }
                        let path = val.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        match fh.list(path).await {
                            Ok(listing) => {
                                let reply = serde_json::json!({
                                    "t": "files:dir-result",
                                    "req_id": req_id,
                                    "path": listing.path,
                                    "entries": listing.entries,
                                });
                                if let Ok(bytes) = serde_json::to_vec(&reply) {
                                    let _ = sender
                                        .send_channel_frame(
                                            QuicChannelId::Files,
                                            STREAM_FRAME_TEXT,
                                            &bytes,
                                        )
                                        .await;
                                }
                            }
                            Err(e) => {
                                send_quic_files_error(&sender, req_id, &format!("{e:#}")).await;
                            }
                        }
                    }
                    "files:begin" => {
                        let id = val
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let name = val
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("upload.bin")
                            .to_string();
                        let size = val.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                        let rel_path = val.get("rel_path").and_then(|v| v.as_str());
                        let dest_path = val.get("dest_path").and_then(|v| v.as_str());
                        match fh.begin(id.clone(), name, size, rel_path, dest_path).await {
                            Ok(path) => {
                                let reply = serde_json::json!({
                                    "t": "files:accepted",
                                    "id": id,
                                    "path": path.to_string_lossy(),
                                });
                                if let Ok(bytes) = serde_json::to_vec(&reply) {
                                    let _ = sender
                                        .send_channel_frame(
                                            QuicChannelId::Files,
                                            STREAM_FRAME_TEXT,
                                            &bytes,
                                        )
                                        .await;
                                }
                            }
                            Err(e) => {
                                send_quic_files_error(&sender, &id, &format!("{e:#}")).await;
                            }
                        }
                    }
                    "files:end" => {
                        let id = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        let expected_sha = val.get("sha256").and_then(|v| v.as_str());
                        match fh.end_verified(id, expected_sha).await {
                            Ok((path, bytes, sha)) => {
                                let reply = serde_json::json!({
                                    "t": "files:complete",
                                    "id": id,
                                    "path": path.to_string_lossy(),
                                    "bytes": bytes,
                                    "sha256": sha,
                                });
                                if let Ok(out) = serde_json::to_vec(&reply) {
                                    let _ = sender
                                        .send_channel_frame(
                                            QuicChannelId::Files,
                                            STREAM_FRAME_TEXT,
                                            &out,
                                        )
                                        .await;
                                }
                            }
                            Err(e) => {
                                send_quic_files_error(&sender, id, &format!("{e:#}")).await;
                            }
                        }
                    }
                    "files:cancel" => {
                        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                            let _ = fh.cancel_incoming(id).await;
                        }
                    }
                    _ => {}
                }
            }
            QuicChannelId::Cursor => {}
            QuicChannelId::Privacy => {
                if frame.frame_type != STREAM_FRAME_TEXT {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&frame.payload) else {
                    continue;
                };
                if !can_privacy {
                    let id = serde_json::from_str::<serde_json::Value>(text)
                        .ok()
                        .and_then(|v| v.get("id").and_then(|i| i.as_str()).map(str::to_string))
                        .unwrap_or_default();
                    let state = crate::privacy::StateMsg {
                        t: "rc:privacy.state",
                        id,
                        on: false,
                        reason: Some("not_granted"),
                        host_muted: None,
                    };
                    send_quic_privacy_state(&sender, &state).await;
                    continue;
                }
                match serde_json::from_str::<crate::privacy::Incoming>(text) {
                    Ok(crate::privacy::Incoming::Set { id, on }) => {
                        if let Some((ref ps, possible_fn)) = privacy_session {
                            let s = Arc::clone(ps);
                            let allowed = crate::privacy::device_allowed();
                            let possible = (possible_fn)();
                            if let Ok(state) = tokio::task::spawn_blocking(move || {
                                s.set(&id, on, allowed, possible)
                            })
                            .await
                            {
                                send_quic_privacy_state(&sender, &state).await;
                            }
                        } else {
                            let reason = if !on {
                                None
                            } else if !crate::privacy::device_allowed() {
                                Some("disabled_on_device")
                            } else {
                                Some("unavailable")
                            };
                            if let (Some(r), Some(sig_tx)) = (reason, ctx.signaling_outbound.as_ref()) {
                                let _ = sig_tx.try_send(ClientMsg::PrivacyActivity {
                                    session_id: sid,
                                    kind: meshharbor_remote_control::models::PrivacyActivityKind::Refused,
                                    reason: Some(r.to_string()),
                                });
                            }
                            let state = crate::privacy::StateMsg {
                                t: "rc:privacy.state",
                                id,
                                on: false,
                                reason,
                                host_muted: None,
                            };
                            send_quic_privacy_state(&sender, &state).await;
                        }
                    }
                    Ok(crate::privacy::Incoming::Status { id }) => {
                        let (is_on, host_muted) = privacy_session
                            .as_ref()
                            .map(|(ps, _)| (ps.is_on(), ps.host_muted()))
                            .unwrap_or((false, None));
                        let state = crate::privacy::StateMsg {
                            t: "rc:privacy.state",
                            id,
                            on: is_on,
                            reason: None,
                            host_muted,
                        };
                        send_quic_privacy_state(&sender, &state).await;
                    }
                    Err(e) => {
                        tracing::debug!(session_id = %sid_str, %e, "rc-quic-host: malformed privacy frame");
                    }
                }
            }
        }
    }

    // Teardown: cancel background pumps, take down any active privacy curtain, release input
    // arbiter held keys, unwatch clipboard, and finalize/abort active file transfers cleanly!
    session_cancel.cancel();
    video_task.abort();
    cursor_task.abort();
    if let Some(t) = audio_task {
        t.abort();
    }
    if let Some(t) = privacy_watcher_task {
        t.abort();
    }
    if let Some((ps, _)) = privacy_session {
        let _ = tokio::task::spawn_blocking(move || ps.end()).await;
    }
    #[cfg(feature = "clipboard")]
    if let Some((cb, old_id, old_task)) = clipboard_watch.take() {
        cb.unwatch(old_id);
        old_task.abort();
    }
    if let Some(fh) = files_handler {
        fh.end_session().await;
    }
    if arbiter_registered {
        crate::input::arbiter::global().session_closed(sid);
    }
}

async fn send_quic_privacy_state(
    sender: &RcQuicSessionSender,
    state: &crate::privacy::StateMsg,
) {
    if let Ok(bytes) = serde_json::to_vec(state) {
        let _ = sender
            .send_channel_frame(QuicChannelId::Privacy, STREAM_FRAME_TEXT, &bytes)
            .await;
    }
}

async fn send_quic_audio_unavailable(
    sender: &RcQuicSessionSender,
    code: &str,
    detail: &str,
) {
    let msg = serde_json::json!({
        "t": "rc:audio-unavailable",
        "code": code,
        "detail": detail,
    });
    if let Ok(bytes) = serde_json::to_vec(&msg) {
        let _ = sender
            .send_channel_frame(QuicChannelId::Control, STREAM_FRAME_TEXT, &bytes)
            .await;
    }
}

#[cfg(feature = "audio")]
struct ProductionQuicOpusSource {
    cap: Box<dyn crate::audio::AudioCapture>,
    enc: crate::audio::opus_encode::OpusEncoder,
    pending: std::collections::VecDeque<Vec<u8>>,
}

#[cfg(feature = "audio")]
#[async_trait::async_trait]
impl QuicOpusAudioSource for ProductionQuicOpusSource {
    async fn next_opus_packet(&mut self) -> Result<Option<(u64, Vec<u8>)>> {
        loop {
            if let Some(pkt) = self.pending.pop_front() {
                return Ok(Some((HostCaptureTelemetry::now_unix_us(), pkt)));
            }
            let Some(frame) = self.cap.next_frame().await? else {
                return Ok(None);
            };
            let pkts = self
                .enc
                .push(&frame.samples, frame.channels, frame.sample_rate)?;
            self.pending.extend(pkts);
        }
    }
}

async fn run_quic_audio_pump(
    sender: RcQuicSessionSender,
    ctrl: Arc<RcQuicLiveControls>,
    cancel: CancellationToken,
    source_factory: Option<QuicAudioSourceFactory>,
) {
    let source_res: Result<Box<dyn QuicOpusAudioSource>, (String, String)> = match source_factory {
        Some(f) => (f)(),
        None => {
            #[cfg(feature = "audio")]
            {
                match tokio::task::spawn_blocking(crate::audio::open_default).await {
                    Ok(Ok(cap)) => match crate::audio::opus_encode::OpusEncoder::new() {
                        Ok(enc) => Ok(Box::new(ProductionQuicOpusSource {
                            cap,
                            enc,
                            pending: std::collections::VecDeque::new(),
                        })),
                        Err(e) => Err(("encoder_error".into(), format!("{e:#}"))),
                    },
                    Ok(Err(unavail)) => Err((
                        format!("{:?}", unavail.code),
                        unavail.detail.clone(),
                    )),
                    Err(e) => Err(("spawn_error".into(), format!("{e:#}"))),
                }
            }
            #[cfg(not(feature = "audio"))]
            {
                Err((
                    "not_supported".into(),
                    "audio feature disabled in this daemon build".into(),
                ))
            }
        }
    };

    let mut source = match source_res {
        Ok(s) => s,
        Err((code, detail)) => {
            if ctrl.audio_enabled.load(Ordering::Acquire) {
                send_quic_audio_unavailable(&sender, &code, &detail).await;
            }
            return;
        }
    };

    let mut audio_seq: u32 = 0;
    loop {
        if cancel.is_cancelled() || sender.is_closed() {
            break;
        }
        if !ctrl.audio_enabled.load(Ordering::Acquire) {
            let notified = ctrl.audio_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if ctrl.audio_enabled.load(Ordering::Acquire) {
                continue;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = sender.closed() => break,
                _ = notified => continue,
            }
        }
        let next = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = sender.closed() => break,
            _ = ctrl.audio_notify.notified() => continue,
            res = source.next_opus_packet() => res,
        };
        match next {
            Ok(Some((pts_us, opus_pkt))) => {
                if opus_pkt.is_empty() || !ctrl.audio_enabled.load(Ordering::Acquire) {
                    continue;
                }
                audio_seq = audio_seq.wrapping_add(1);
                if sender.send_audio_packet(audio_seq, pts_us, &opus_pkt).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(error = %e, "rc-quic-host: audio capture/encode error");
                send_quic_audio_unavailable(&sender, "capture_error", &format!("{e:#}")).await;
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_quic_monitor_switch_req(
    req: MonitorSwitchReq,
    ctrl: &RcQuicLiveControls,
    monitor_opener: &MonitorOpener,
    capturer: &mut Box<dyn crate::capture::ScreenCapture>,
    encoder: &mut Option<(u32, u32, Box<dyn crate::encode::VideoEncoder>)>,
    last_monitor: &mut u8,
    target_fps: u32,
    downscale: crate::capture::DownscalePolicy,
    last_res: Option<(u32, u32)>,
) {
    let current = ctrl.active_monitor.load(Ordering::Acquire);
    if req.state.load(Ordering::Acquire) != MONITOR_SWITCH_PENDING
        || req.reply.is_closed()
        || Instant::now() >= req.deadline
    {
        let _ = req.reply.send(Err("monitor_switch_timeout".into()));
        return;
    }
    if req.target == current {
        ctrl.request_keyframe();
        let cur_gen = ctrl.stream_gen.load(Ordering::Acquire);
        let _ = req.reply.send(Ok((current, cur_gen)));
        return;
    }
    // Transactional switch with hard deadline cancellation AND atomic CAS commit:
    // 1. Open and configure `new_cap` FIRST (off-commit, bounded by `req.deadline`).
    // 2. Atomically claim `PENDING -> COMMITTED` via CAS. If the caller already timed out
    //    and flipped `PENDING -> ABORTED`, drop `new_cap` and leave active capture untouched!
    // 3. Swap pointers + store `active_monitor` + bump `stream_gen` + send `req.reply`
    //    BEFORE dropping `old_cap` / `old_enc` so resource destruction NEVER delays ACK!
    let open_res = tokio::time::timeout_at(
        req.deadline.into(),
        (monitor_opener)(req.target, target_fps, downscale),
    )
    .await;
    match open_res {
        Ok(Ok(mut new_cap)) => {
            new_cap.set_target_fps(target_fps);
            new_cap.set_output_cap(last_res);
            if req.reply.is_closed()
                || req
                    .state
                    .compare_exchange(
                        MONITOR_SWITCH_PENDING,
                        MONITOR_SWITCH_COMMITTED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
            {
                drop(new_cap);
                return;
            }
            let old_cap = std::mem::replace(capturer, new_cap);
            let old_enc = encoder.take();
            let new_gen = ctrl.stream_gen.fetch_add(1, Ordering::AcqRel) + 1;
            ctrl.active_monitor.store(req.target, Ordering::Release);
            *last_monitor = req.target;
            ctrl.request_keyframe();
            let _ = req.reply.send(Ok((req.target, new_gen)));
            // Destroy previous capturer/encoder ONLY after ACK is queued.
            drop(old_enc);
            drop(old_cap);
        }
        Ok(Err(err)) => {
            let _ = req.reply.send(Err(format!("{err:#}")));
        }
        Err(_) => {
            let _ = req.reply.send(Err("monitor_switch_timeout".into()));
        }
    }
}

fn advertised_quic_input_caps() -> Vec<&'static str> {
    let mut caps = Vec::new();
    if crate::input::advertises_mouse_rel() {
        caps.push("mouse-rel");
    }
    #[cfg(target_os = "windows")]
    if crate::input::sas::availability().is_ok() {
        caps.push("sas");
    }
    caps
}

async fn run_quic_video_pump(
    sender: RcQuicSessionSender,
    ctrl: Arc<RcQuicLiveControls>,
    cancel: CancellationToken,
    pref: crate::encode::EncoderPreference,
    media_factory: QuicMediaFactory,
    monitor_opener: MonitorOpener,
    mut monitor_rx: mpsc::Receiver<MonitorSwitchReq>,
) {
    let initial_fps = ctrl.target_fps.load(Ordering::Acquire).clamp(1, 240);
    let downscale = match pref {
        crate::encode::EncoderPreference::Hardware => crate::capture::DownscalePolicy::Never,
        _ => crate::capture::DownscalePolicy::Auto,
    };
    let (mut capturer, mut open_encoder) = media_factory(initial_fps, pref);
    let mut encoder: Option<(u32, u32, Box<dyn crate::encode::VideoEncoder>)> = None;
    let mut active_codec: &'static str = "h264";
    let mut active_chroma: &'static str = "yuv420";
    let mut applied_codec_rev: u64 = 0;
    let mut frame_seq: u32 = 0;
    let mut last_fps = initial_fps;
    let mut last_quality = ctrl.quality_mode.load(Ordering::Acquire);
    let mut last_res: Option<(u32, u32)> = None;
    let mut last_monitor = ctrl.active_monitor.load(Ordering::Acquire);
    let mut last_emitted_gen: u64 = 0;

    loop {
        if cancel.is_cancelled() || sender.is_closed() {
            break;
        }
        let target_fps = ctrl.target_fps.load(Ordering::Acquire).clamp(1, 240);
        if target_fps != last_fps {
            capturer.set_target_fps(target_fps);
            if let Some((w, h, ref mut enc)) = encoder {
                enc.set_frame_rate(target_fps);
                enc.set_bitrate(ctrl.bitrate_for(w, h, target_fps));
            }
            last_fps = target_fps;
        }
        let cur_res = *ctrl
            .target_resolution
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cur_res != last_res {
            capturer.set_output_cap(cur_res);
            last_res = cur_res;
        }
        let req_codec_rev = ctrl.codec_revision.load(Ordering::Acquire);
        if req_codec_rev != applied_codec_rev {
            applied_codec_rev = req_codec_rev;
            ctrl.stream_gen.fetch_add(1, Ordering::AcqRel);
            encoder = None;
            ctrl.request_keyframe();
        }

        let t0 = Instant::now();
        let next_frame = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = sender.closed() => break,
            maybe_mon = monitor_rx.recv() => {
                if let Some(req) = maybe_mon {
                    handle_quic_monitor_switch_req(
                        req,
                        &ctrl,
                        &monitor_opener,
                        &mut capturer,
                        &mut encoder,
                        &mut last_monitor,
                        target_fps,
                        downscale,
                        last_res,
                    )
                    .await;
                }
                continue;
            }
            res = capturer.next_frame() => res,
        };
        let frame = match next_frame {
            Ok(Some(f)) => f,
            Ok(None) => {
                let sleep_ms = (1000 / u64::from(target_fps)).clamp(8, 100);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = sender.closed() => break,
                    maybe_mon = monitor_rx.recv() => {
                        if let Some(req) = maybe_mon {
                            handle_quic_monitor_switch_req(
                                req,
                                &ctrl,
                                &monitor_opener,
                                &mut capturer,
                                &mut encoder,
                                &mut last_monitor,
                                target_fps,
                                downscale,
                                last_res,
                            )
                            .await;
                        }
                    }
                    _ = ctrl.keyframe_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {}
                }
                continue;
            }
            Err(e) => {
                tracing::debug!(error = %e, "rc-quic-host: capture next_frame error");
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = sender.closed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };

        let (fw, fh) = (frame.width, frame.height);
        // Always advertise the REAL monitor index delivered by `capturer` (`frame.monitor`),
        // never an unapplied viewer-requested monitor index (P1-R6-06).
        let cur_mon = frame.monitor;
        ctrl.active_monitor.store(cur_mon, Ordering::Release);
        let cur_gen = ctrl.stream_gen.load(Ordering::Acquire);
        let need_rebuild = encoder
            .as_ref()
            .is_none_or(|(ew, eh, _)| *ew != fw || *eh != fh);
        if need_rebuild || cur_mon != last_monitor || cur_gen != last_emitted_gen {
            if need_rebuild {
                let (req_codec, req_chroma) = ctrl
                    .requested_codec
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let (mut enc, actual_codec, actual_chroma) =
                    open_encoder(&req_codec, req_chroma.as_deref(), fw, fh, target_fps);
                active_codec = actual_codec;
                active_chroma = actual_chroma;
                enc.set_frame_rate(target_fps);
                enc.set_bitrate(ctrl.bitrate_for(fw, fh, target_fps));
                enc.request_keyframe();
                let enc_name = enc.name();
                encoder = Some((fw, fh, enc));
                let input_caps = advertised_quic_input_caps();
                let info_msg = serde_json::json!({
                    "t": "rc:video-info",
                    "codec": active_codec,
                    "chroma": active_chroma,
                    "width": fw,
                    "height": fh,
                    "fps": target_fps,
                    "encoder": enc_name,
                    "monitor": cur_mon,
                    "stream_gen": cur_gen,
                    "transport": "quic",
                    "input_caps": input_caps,
                });
                if let Ok(bytes) = serde_json::to_vec(&info_msg) {
                    let _ = sender
                        .send_channel_frame(QuicChannelId::Control, STREAM_FRAME_TEXT, &bytes)
                        .await;
                }
            } else {
                let enc_name = encoder
                    .as_ref()
                    .map(|(_, _, e)| e.name())
                    .unwrap_or("unknown");
                let input_caps = advertised_quic_input_caps();
                let info_msg = serde_json::json!({
                    "t": "rc:video-info",
                    "codec": active_codec,
                    "chroma": active_chroma,
                    "width": fw,
                    "height": fh,
                    "fps": target_fps,
                    "encoder": enc_name,
                    "monitor": cur_mon,
                    "stream_gen": cur_gen,
                    "transport": "quic",
                    "input_caps": input_caps,
                });
                if let Ok(bytes) = serde_json::to_vec(&info_msg) {
                    let _ = sender
                        .send_channel_frame(QuicChannelId::Control, STREAM_FRAME_TEXT, &bytes)
                        .await;
                }
            }
            last_monitor = cur_mon;
            last_emitted_gen = cur_gen;
        }

        let Some((ew, eh, ref mut enc)) = encoder else {
            continue;
        };
        let cur_quality = ctrl.quality_mode.load(Ordering::Acquire);
        if cur_quality != last_quality {
            enc.set_bitrate(ctrl.bitrate_for(ew, eh, target_fps));
            last_quality = cur_quality;
        }
        if ctrl.keyframe_requested.swap(false, Ordering::AcqRel) {
            enc.request_keyframe();
        }

        let pkts = match enc.encode(Arc::new(frame)).await {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(error = %e, "rc-quic-host: video encode error");
                continue;
            }
        };
        let elapsed = t0.elapsed();
        let last_in_seq = ctrl.last_input_seq.load(Ordering::Acquire);
        for pkt in pkts {
            if pkt.data.is_empty() {
                continue;
            }
            frame_seq = frame_seq.wrapping_add(1);
            let flags = if pkt.is_keyframe { FLAG_KEYFRAME } else { 0 };
            let telem = HostCaptureTelemetry::from_measured(
                HostCaptureTelemetry::now_unix_us(),
                elapsed,
                last_in_seq,
            );
            if sender
                .send_video_frame(frame_seq, flags, &pkt.data, telem)
                .is_err()
            {
                return;
            }
        }
    }
}

async fn run_quic_cursor_pump(sender: RcQuicSessionSender, cancel: CancellationToken) {
    let mut tracker = crate::capture::cursor::CursorTracker::new();
    let poll_period = crate::capture::cursor::DEFAULT_POLL;
    let mut was_visible = false;
    let mut last_pos: Option<(i32, i32, u64)> = None;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = sender.closed() => break,
            _ = tokio::time::sleep(poll_period) => {}
        }
        if let Some(tick) = tracker.poll() {
            if let Some(shape) = tick.shape {
                let shape_msg = serde_json::json!({
                    "t": "cursor:shape",
                    "id": tick.shape_id,
                    "w": shape.width,
                    "h": shape.height,
                    "hx": shape.hotspot_x,
                    "hy": shape.hotspot_y,
                    "bgra": B64.encode(&shape.bgra),
                    "css": shape.css,
                });
                if let Ok(bytes) = serde_json::to_vec(&shape_msg)
                    && sender
                        .send_channel_frame(QuicChannelId::Cursor, STREAM_FRAME_TEXT, &bytes)
                        .await
                        .is_err()
                {
                    break;
                }
            }
            let pos = (tick.x, tick.y, tick.shape_id);
            if last_pos != Some(pos) {
                let pos_msg = serde_json::json!({
                    "t": "cursor:pos",
                    "id": tick.shape_id,
                    "x": tick.x,
                    "y": tick.y,
                });
                if let Ok(bytes) = serde_json::to_vec(&pos_msg)
                    && sender
                        .send_channel_frame(QuicChannelId::Cursor, STREAM_FRAME_TEXT, &bytes)
                        .await
                        .is_err()
                {
                    break;
                }
                last_pos = Some(pos);
            }
            was_visible = true;
        } else if was_visible {
            let hide_msg = br#"{"t":"cursor:hide"}"#;
            if sender
                .send_channel_frame(QuicChannelId::Cursor, STREAM_FRAME_TEXT, hide_msg)
                .await
                .is_err()
            {
                break;
            }
            was_visible = false;
            last_pos = None;
        }
    }
}

async fn send_quic_clipboard_error(
    sender: &RcQuicSessionSender,
    message: &str,
    req_id: Option<u64>,
    id: Option<&str>,
) {
    let mut obj = serde_json::json!({
        "t": "clipboard:error",
        "message": message,
    });
    if let Some(r) = req_id {
        obj["req_id"] = serde_json::json!(r);
    }
    if let Some(i) = id {
        obj["id"] = serde_json::json!(i);
    }
    if let Ok(bytes) = serde_json::to_vec(&obj) {
        let _ = sender
            .send_channel_frame(QuicChannelId::Clipboard, STREAM_FRAME_TEXT, &bytes)
            .await;
    }
}

async fn handle_quic_clipboard_write(
    sender: &RcQuicSessionSender,
    text: String,
    id: Option<String>,
) {
    let byte_len = text.len();
    #[cfg(feature = "clipboard")]
    {
        let Some(cb) = crate::clipboard::Clipboard::shared() else {
            send_quic_clipboard_error(sender, "host clipboard unavailable", None, id.as_deref())
                .await;
            return;
        };
        match cb.write(text).await {
            Ok(()) => {
                if let Some(cid) = id {
                    let ack = serde_json::json!({
                        "t": "clipboard:write-ack",
                        "id": cid,
                        "bytes": byte_len,
                    });
                    if let Ok(bytes) = serde_json::to_vec(&ack) {
                        let _ = sender
                            .send_channel_frame(
                                QuicChannelId::Clipboard,
                                STREAM_FRAME_TEXT,
                                &bytes,
                            )
                            .await;
                    }
                }
            }
            Err(e) => {
                send_quic_clipboard_error(sender, &format!("{e:#}"), None, id.as_deref()).await;
            }
        }
    }
    #[cfg(not(feature = "clipboard"))]
    {
        let _ = (text, byte_len);
        send_quic_clipboard_error(
            sender,
            "clipboard feature disabled in this daemon build",
            None,
            id.as_deref(),
        )
        .await;
    }
}

async fn handle_quic_clipboard_read(sender: &RcQuicSessionSender, req_id: Option<u64>) {
    #[cfg(feature = "clipboard")]
    {
        let Some(cb) = crate::clipboard::Clipboard::shared() else {
            send_quic_clipboard_error(sender, "host clipboard unavailable", req_id, None).await;
            return;
        };
        match cb.read().await {
            Ok(text) => {
                let mut reply = serde_json::json!({
                    "t": "clipboard:content",
                    "text": text,
                });
                if let Some(r) = req_id {
                    reply["req_id"] = serde_json::json!(r);
                }
                if let Ok(bytes) = serde_json::to_vec(&reply) {
                    if bytes.len() <= MAX_QUIC_CLIPBOARD_MSG_BYTES {
                        let _ = sender
                            .send_channel_frame(
                                QuicChannelId::Clipboard,
                                STREAM_FRAME_TEXT,
                                &bytes,
                            )
                            .await;
                    } else {
                        // Chunk safely under 14 KiB per frame.
                        let mut seq = 0u32;
                        let mut rem = text.as_str();
                        while !rem.is_empty() {
                            let mut split = rem.len().min(10 * 1024);
                            while split > 0 && !rem.is_char_boundary(split) {
                                split -= 1;
                            }
                            let (part, tail) = rem.split_at(split);
                            let last = tail.is_empty();
                            let chunk_msg = serde_json::json!({
                                "t": "clipboard:content-chunk",
                                "req_id": req_id.unwrap_or(0),
                                "seq": seq,
                                "text": part,
                                "last": last,
                            });
                            if let Ok(cb_bytes) = serde_json::to_vec(&chunk_msg)
                                && sender
                                    .send_channel_frame(
                                        QuicChannelId::Clipboard,
                                        STREAM_FRAME_TEXT,
                                        &cb_bytes,
                                    )
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                            seq += 1;
                            rem = tail;
                        }
                    }
                }
            }
            Err(e) => {
                send_quic_clipboard_error(sender, &format!("{e:#}"), req_id, None).await;
            }
        }
    }
    #[cfg(not(feature = "clipboard"))]
    {
        send_quic_clipboard_error(
            sender,
            "clipboard feature disabled in this daemon build",
            req_id,
            None,
        )
        .await;
    }
}

async fn send_quic_files_error(sender: &RcQuicSessionSender, id: &str, message: &str) {
    let msg = serde_json::json!({
        "t": "files:error",
        "id": id,
        "message": message,
    });
    if let Ok(bytes) = serde_json::to_vec(&msg) {
        let _ = sender
            .send_channel_frame(QuicChannelId::Files, STREAM_FRAME_TEXT, &bytes)
            .await;
    }
}

async fn authenticate_and_attach_connection(
    conn: QuicConnection,
    sessions: Arc<Mutex<HashMap<String, RegisteredQuicSession>>>,
    active_connections: Arc<Mutex<HashMap<String, QuicConnection>>>,
    session_tx: mpsc::Sender<RcQuicMediaSession>,
) -> Result<()> {
    let peer_addr = conn.remote_address();

    // First bidirectional stream MUST be `QuicChannelId::Control` (tag = 1).
    let (mut ctrl_send, mut ctrl_recv) =
        tokio::time::timeout(AUTH_HANDSHAKE_TIMEOUT, conn.accept_bi())
            .await
            .map_err(|_| anyhow::anyhow!("QUIC auth control stream timed out"))?
            .context("accept QUIC auth control stream")?;

    let mut tag_buf = [0u8; 1];
    if !tokio::time::timeout(
        AUTH_HANDSHAKE_TIMEOUT,
        read_exact_or_clean_eof(&mut ctrl_recv, &mut tag_buf),
    )
    .await
    .map_err(|_| anyhow::anyhow!("QUIC channel tag timeout"))??
    {
        conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"missing channel tag");
        bail!("missing channel tag on first QUIC stream");
    }
    if QuicChannelId::from_byte(tag_buf[0]) != Some(QuicChannelId::Control) {
        conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"expected control stream");
        bail!("first QUIC stream must be Control (1), got {}", tag_buf[0]);
    }

    let Some((frame_type, first_raw)) = tokio::time::timeout(
        AUTH_HANDSHAKE_TIMEOUT,
        read_stream_frame(&mut ctrl_recv, MAX_QUIC_CONTROL_MSG_BYTES),
    )
    .await
    .map_err(|_| anyhow::anyhow!("QUIC control startup frame timeout"))??
    else {
        conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"missing startup frame");
        bail!("EOF before initial Control frame");
    };
    if frame_type != STREAM_FRAME_TEXT {
        conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"startup must be text");
        bail!("initial Control frame must be STREAM_FRAME_TEXT");
    }

    let first_val: serde_json::Value = match serde_json::from_slice(&first_raw) {
        Ok(v) => v,
        Err(e) => {
            conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"invalid startup json");
            bail!("parse initial Control JSON: {e}");
        }
    };
    let msg_type = first_val
        .get("t")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    let (attached_session_id, initial_forward_frame): (String, Option<RcQuicInboundFrame>) =
        if msg_type == "quic:auth" {
            let auth: QuicAuthHello = match serde_json::from_value(first_val) {
                Ok(a) => a,
                Err(e) => {
                    conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"invalid quic:auth");
                    bail!("parse quic:auth JSON: {e}");
                }
            };
            let sid = auth.session_id.trim().to_string();
            let authorized = {
                let mut g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = g.get_mut(&sid) {
                    let ok = entry
                        .auth_token
                        .as_deref()
                        .is_some_and(|exp| verify_session_auth_token(exp, &auth.auth_token));
                    if ok {
                        entry.claimed = true;
                    }
                    ok
                } else {
                    false
                }
            };
            if !authorized {
                let deny = serde_json::json!({
                    "t": "quic:auth-error",
                    "error": "unauthorized",
                });
                let _ = write_stream_frame(
                    &mut ctrl_send,
                    STREAM_FRAME_TEXT,
                    &serde_json::to_vec(&deny).unwrap_or_default(),
                    MAX_QUIC_CONTROL_MSG_BYTES,
                )
                .await;
                let _ = ctrl_send.finish();
                conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"unauthorized");
                bail!("invalid QUIC session auth token for {:?}", auth.session_id);
            }

            let ok_msg = serde_json::json!({
                "t": "quic:auth-ok",
                "session_id": sid,
            });
            write_stream_frame(
                &mut ctrl_send,
                STREAM_FRAME_TEXT,
                &serde_json::to_vec(&ok_msg)?,
                MAX_QUIC_CONTROL_MSG_BYTES,
            )
            .await?;
            (sid, None)
        } else if msg_type == "rc:keyframe" || msg_type.starts_with("rc:") {
            // P1-R5-11: Native `rc-viewer-core::quic_transport::QuicMediaTransport` startup!
            // The viewer authenticated via pinned TLS 1.3 SHA-256 (`quic_cert_sha256` issued over
            // signaling) and immediately sends `{"t":"rc:keyframe"}` as its first Control frame.
            // Authorize fail-closed against live signaling-registered sessions (`allow_pinned_cert_attach`)
            // and forward the initial Control frame so the media pump receives the keyframe request!
            let hinted_sid = first_val
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let matched_sid: Option<String> = {
                let mut g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                let candidate_key = if let Some(sid) = hinted_sid {
                    g.get(sid)
                        .filter(|entry| {
                            entry.allow_pinned_cert_attach
                                && !entry.claimed
                                && entry
                                    .allowed_peer_ip
                                    .is_none_or(|ip| ip == peer_addr.ip())
                        })
                        .map(|_| sid.to_string())
                } else {
                    g.iter()
                        .find(|(_, entry)| {
                            entry.allow_pinned_cert_attach
                                && !entry.claimed
                                && entry
                                    .allowed_peer_ip
                                    .is_none_or(|ip| ip == peer_addr.ip())
                        })
                        .map(|(k, _)| k.clone())
                };
                if let Some(ref key) = candidate_key
                    && let Some(entry) = g.get_mut(key)
                {
                    entry.claimed = true;
                }
                candidate_key
            };
            let Some(sid) = matched_sid else {
                conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"no registered rc session");
                bail!("rejected unauthenticated QUIC viewer startup ({msg_type}) from {peer_addr}");
            };
            (
                sid,
                Some(RcQuicInboundFrame {
                    channel: QuicChannelId::Control,
                    frame_type,
                    payload: first_raw,
                }),
            )
        } else {
            conn.close(QUIC_APP_ERR_UNAUTHORIZED.into(), b"invalid startup type");
            bail!("unexpected QUIC startup control frame type {msg_type:?}");
        };

    let bridge_ctx = {
        let g = sessions.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&attached_session_id)
            .and_then(|e| e.bridge_ctx.clone())
    };
    {
        let mut active = active_connections
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active.insert(attached_session_id.clone(), conn.clone());
    }

    let (inbound_tx, inbound_rx) = mpsc::channel::<RcQuicInboundFrame>(256);
    if let Some(first_frame) = initial_forward_frame {
        let _ = inbound_tx.send(first_frame).await;
    }

    let channels = PersistentChannelSenders::default();
    *channels.control.lock().await = Some(ctrl_send);

    // P1-R6-07: Strong `inbound_tx` handles live ONLY inside connection reader tasks and are
    // dropped immediately when `conn.closed()` fires! Downgrade before dropping the local handle
    // so `RcQuicMediaSession` NEVER keeps `inbound_rx` artificially open after peer disconnect!
    let inbound_weak_tx = inbound_tx.downgrade();

    // Pump remaining frames arriving on the Control stream.
    let ctrl_in_tx = inbound_tx.clone();
    let ctrl_conn = conn.clone();
    tokio::spawn(async move {
        pump_channel_recv(QuicChannelId::Control, ctrl_recv, ctrl_in_tx, ctrl_conn).await;
    });

    // Accept subsequent reliable bidirectional channel streams (`Input`, `Clipboard`, `Cursor`,
    // `Files`, or reopened `Control`) AND retain their `SendStream` in `channels` so host-to-viewer
    // frames flow in strict FIFO order on ONE persistent stream per channel (P1-R5-12)!
    let conn_accept = conn.clone();
    let bi_in_tx = inbound_tx;
    let channels_for_accept = channels.clone();
    tokio::spawn(async move {
        loop {
            let pair = tokio::select! {
                biased;
                _ = conn_accept.closed() => break,
                res = conn_accept.accept_bi() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            let (send, mut recv) = pair;
            let tx = bi_in_tx.clone();
            let ch_senders = channels_for_accept.clone();
            let stream_conn = conn_accept.clone();
            tokio::spawn(async move {
                let mut tag = [0u8; 1];
                let tag_res = tokio::select! {
                    biased;
                    _ = stream_conn.closed() => return,
                    r = tokio::time::timeout(
                        Duration::from_secs(2),
                        read_exact_or_clean_eof(&mut recv, &mut tag),
                    ) => r,
                };
                let Ok(Ok(true)) = tag_res else {
                    return;
                };
                let Some(channel) = QuicChannelId::from_byte(tag[0]) else {
                    return;
                };
                // Retain the persistent bidirectional `SendStream` for this channel!
                {
                    let mut slot = ch_senders.slot(channel).lock().await;
                    *slot = Some(send);
                }
                pump_channel_recv(channel, recv, tx, stream_conn).await;
            });
        }
    });

    let sender = RcQuicSessionSender {
        conn,
        inbound_weak_tx,
        channels,
        outbound_streams_opened: Arc::new(AtomicU64::new(0)),
    };
    let session = RcQuicMediaSession {
        session_id: attached_session_id,
        peer_addr,
        sender,
        inbound_rx,
        bridge_ctx,
        sessions_registry: sessions,
        active_connections,
    };
    session_tx
        .send(session)
        .await
        .map_err(|_| anyhow::anyhow!("RcQuicHostHandle dropped before session accepted"))?;
    Ok(())
}

async fn pump_channel_recv(
    channel: QuicChannelId,
    mut recv: RecvStream,
    tx: mpsc::Sender<RcQuicInboundFrame>,
    conn: QuicConnection,
) {
    let max_len = channel.max_frame_bytes();
    loop {
        let next = tokio::select! {
            biased;
            _ = conn.closed() => break,
            res = read_stream_frame(&mut recv, max_len) => res,
        };
        let Ok(Some((frame_type, payload))) = next else {
            break;
        };
        let sent = tokio::select! {
            biased;
            _ = conn.closed() => break,
            res = tx.send(RcQuicInboundFrame {
                channel,
                frame_type,
                payload,
            }) => res,
        };
        if sent.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn mht1_video_bytes_roundtrip_preserves_real_capture_ts_and_capture_ms() {
        let capture_ts_us = 1_766_000_123_456u64;
        let measured = Duration::from_micros(4_250); // 4.25 ms
        let telem = HostCaptureTelemetry::from_measured(capture_ts_us, measured, 42);
        assert!((telem.capture_ms - 4.25).abs() < 0.001);
        assert_eq!(telem.host_encode_us, 4_250);

        let annex_b = b"\x00\x00\x00\x01\x65keyframe-payload";
        let encoded = encode_video_bytes_with_mht1(FLAG_KEYFRAME, annex_b, telem);
        let decoded = parse_video_bytes_with_mht1(&encoded).unwrap();
        assert_eq!(decoded.payload, annex_b);
        assert_eq!(decoded.capture_ts_us, capture_ts_us);
        assert_ne!(decoded.flags & FLAG_KEYFRAME, 0);
        assert_ne!(decoded.flags & FLAG_TELEMETRY_TRAILER, 0);
        let tr = decoded.telemetry.unwrap();
        assert_eq!(tr.host_encode_us, 4_250);
        assert_eq!(tr.last_input_seq, 42);
        assert!((tr.capture_ms - 4.25).abs() < 0.001);
    }

    #[tokio::test]
    async fn sota5_quic_host_listener_loopback_roundtrip_auth_datagram_video_and_bidi_input() {
        let (endpoint_addr, cert_sha256, mut handle) =
            RcQuicHostListener::start(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        assert_eq!(cert_sha256.len(), 64);

        let session_id = "sess-g11-loopback";
        let secret_token = "g11-ephemeral-session-token-256bit";
        handle.register_session_token(session_id, secret_token);

        let carrier_cfg = build_rc_media_quic_config();

        // 1. Wrong cert SHA-256 fingerprint MUST fail TLS handshake fail-closed!
        let bad_fp = "0".repeat(64);
        let bad_client = QuicV2EndpointBuilder::client_over_udp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &carrier_cfg,
            &bad_fp,
        )
        .unwrap();
        let bad_conn_res = tokio::time::timeout(
            Duration::from_secs(3),
            bad_client
                .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
                .unwrap(),
        )
        .await
        .unwrap();
        assert!(
            bad_conn_res.is_err(),
            "pinned TLS 1.3 client must reject wrong cert SHA-256 fingerprint"
        );
        bad_client.close(0u32.into(), b"done");

        // 2. Valid cert fingerprint + WRONG session auth token MUST be rejected with 401!
        let client_ep = QuicV2EndpointBuilder::client_over_udp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &carrier_cfg,
            &cert_sha256,
        )
        .unwrap();
        {
            let conn = client_ep
                .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
                .unwrap()
                .await
                .unwrap();
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            write_channel_header(&mut s, QuicChannelId::Control)
                .await
                .unwrap();
            let bad_auth = serde_json::json!({
                "t": "quic:auth",
                "session_id": session_id,
                "auth_token": "wrong-token",
            });
            write_stream_frame(
                &mut s,
                STREAM_FRAME_TEXT,
                &serde_json::to_vec(&bad_auth).unwrap(),
                MAX_QUIC_CONTROL_MSG_BYTES,
            )
            .await
            .unwrap();
            let reply = read_stream_frame(&mut r, MAX_QUIC_CONTROL_MSG_BYTES).await;
            if let Ok(Some((_, bytes))) = reply {
                let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(v["t"], "quic:auth-error");
            }
        }

        // 3. Valid cert fingerprint + VALID session auth token -> full video datagram + bidi Input/Control!
        let client_conn = client_ep
            .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        assert!(
            client_conn.max_datagram_size().unwrap_or(0) >= 1000,
            "QUIC unreliable datagrams must be negotiated"
        );

        let (mut ctrl_send, mut ctrl_recv) = client_conn.open_bi().await.unwrap();
        write_channel_header(&mut ctrl_send, QuicChannelId::Control)
            .await
            .unwrap();
        let auth_hello = serde_json::json!({
            "t": "quic:auth",
            "session_id": session_id,
            "auth_token": secret_token,
        });
        write_stream_frame(
            &mut ctrl_send,
            STREAM_FRAME_TEXT,
            &serde_json::to_vec(&auth_hello).unwrap(),
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();

        let (ft, auth_ok_raw) = read_stream_frame(&mut ctrl_recv, MAX_QUIC_CONTROL_MSG_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ft, STREAM_FRAME_TEXT);
        let auth_ok: serde_json::Value = serde_json::from_slice(&auth_ok_raw).unwrap();
        assert_eq!(auth_ok["t"], "quic:auth-ok");
        assert_eq!(auth_ok["session_id"], session_id);

        let mut host_session = tokio::time::timeout(Duration::from_secs(3), handle.accept_session())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host_session.session_id, session_id);

        // Client sends Input message on Input(2) bidi stream AND Control message on Control(1) stream.
        let (mut input_send, _input_recv) = client_conn.open_bi().await.unwrap();
        write_channel_header(&mut input_send, QuicChannelId::Input)
            .await
            .unwrap();
        let input_payload = br#"{"t":"mouse:move","x":640,"y":360,"seq":77}"#;
        write_stream_frame(
            &mut input_send,
            STREAM_FRAME_TEXT,
            input_payload,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let ctrl_payload = br#"{"t":"video:request-keyframe"}"#;
        write_stream_frame(
            &mut ctrl_send,
            STREAM_FRAME_TEXT,
            ctrl_payload,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();

        let mut saw_input = false;
        let mut saw_control = false;
        for _ in 0..2 {
            let ev = tokio::time::timeout(Duration::from_secs(2), host_session.recv_frame())
                .await
                .unwrap()
                .unwrap();
            match ev.channel {
                QuicChannelId::Input => {
                    assert_eq!(ev.payload, input_payload);
                    saw_input = true;
                }
                QuicChannelId::Control => {
                    assert_eq!(ev.payload, ctrl_payload);
                    saw_control = true;
                }
                other => panic!("unexpected channel {other:?}"),
            }
        }
        assert!(saw_input && saw_control);

        // Host sends a multi-datagram video frame carrying real capture_ts_us & capture_ms (`MHT1`)!
        let video_bytes = vec![0xABu8; 3200]; // Spans 3+ QUIC datagrams!
        let telem = HostCaptureTelemetry::from_measured(
            HostCaptureTelemetry::now_unix_us(),
            Duration::from_micros(2_750),
            77,
        );
        let sent_chunks = host_session
            .send_video_frame(9, FLAG_KEYFRAME, &video_bytes, telem)
            .unwrap();
        assert!(sent_chunks >= 3, "3200 B frame must fragment across >=3 datagrams");

        // Viewer reassembles all datagrams and verifies exact payload + MHT1 telemetry!
        let mut chunks: Vec<Option<Vec<u8>>> = vec![None; sent_chunks];
        for _ in 0..sent_chunks {
            let dgram = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let (hdr, body) = QuicMediaDatagramHeader::decode(&dgram).unwrap();
            assert_eq!(hdr.kind, QuicMediaKind::VideoBytes);
            assert_eq!(hdr.frame_seq, 9);
            assert_eq!(hdr.chunk_count as usize, sent_chunks);
            chunks[hdr.chunk_idx as usize] = Some(body.to_vec());
        }
        let reassembled: Vec<u8> = chunks.into_iter().flatten().flatten().collect();
        let decoded = parse_video_bytes_with_mht1(&reassembled).unwrap();
        assert_eq!(decoded.payload, video_bytes);
        let decoded_telem = decoded.telemetry.unwrap();
        assert_eq!(decoded_telem.host_encode_us, 2_750);
        assert_eq!(decoded_telem.last_input_seq, 77);
        assert!((decoded_telem.capture_ms - 2.75).abs() < 0.001);

        client_ep.close(0u32.into(), b"test complete");
        handle.stop().await;
    }

    /// P1-R5-10 / P1-R5-11 / P1-R5-12:
    /// 1. Native `rc-viewer-core` startup (`open_bi(Control)` -> `{"t":"rc:keyframe"}` WITHOUT
    ///    prior `quic:auth`) MUST fail closed when unregistered and succeed cleanly when the
    ///    session is registered via signaling (`register_live_rc_session`), forwarding the initial
    ///    `{"t":"rc:keyframe"}` frame to the host!
    /// 2. Persistent bidirectional streams per channel (`Control`, `Input`, `Clipboard`, `Cursor`,
    ///    `Files`) deliver 32+ rapid frames in strict FIFO order over ONE persistent stream per
    ///    channel (NEVER opening a new stream per frame!).
    #[tokio::test]
    async fn p1_r5_10_11_12_viewer_native_keyframe_startup_and_persistent_ordered_bidi_channels() {
        let (endpoint_addr, cert_sha256, mut handle) =
            RcQuicHostListener::start(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let ctrl = handle.control();
        let carrier_cfg = build_rc_media_quic_config();
        let client_ep = QuicV2EndpointBuilder::client_over_udp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &carrier_cfg,
            &cert_sha256,
        )
        .unwrap();

        // 1. Unregistered viewer sending `{"t":"rc:keyframe"}` MUST be rejected fail-closed!
        {
            let conn = client_ep
                .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
                .unwrap()
                .await
                .unwrap();
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            write_channel_header(&mut s, QuicChannelId::Control)
                .await
                .unwrap();
            write_stream_frame(
                &mut s,
                STREAM_FRAME_TEXT,
                br#"{"t":"rc:keyframe"}"#,
                MAX_QUIC_CONTROL_MSG_BYTES,
            )
            .await
            .unwrap();
            let closed = tokio::time::timeout(Duration::from_secs(2), async {
                let _ = read_stream_frame(&mut r, MAX_QUIC_CONTROL_MSG_BYTES).await;
                conn.closed().await
            })
            .await;
            assert!(
                closed.is_ok(),
                "unregistered viewer sending rc:keyframe must be closed fail-closed"
            );
        }

        // 2. Register live RC session (production signaling path) -> returns real endpoint + sha256!
        let grant = ctrl.register_live_rc_session("65f0a1b2c3d4e5f60718293a");
        assert_eq!(grant.quic_cert_sha256, cert_sha256);
        assert_eq!(grant.quic_endpoint, endpoint_addr.to_string());
        assert_eq!(grant.quic_auth_token.len(), 64);

        // Connect using EXACT `crates/rc-viewer-core/src/quic_transport.rs:975-1015` startup sequence!
        let viewer_conn = client_ep
            .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        let (mut ctrl_s, mut ctrl_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut ctrl_s, QuicChannelId::Control)
            .await
            .unwrap();
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:keyframe"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();

        let (mut cur_s, mut cur_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut cur_s, QuicChannelId::Cursor)
            .await
            .unwrap();
        let (mut inp_s, mut _inp_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut inp_s, QuicChannelId::Input)
            .await
            .unwrap();
        let (mut clip_s, mut clip_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut clip_s, QuicChannelId::Clipboard)
            .await
            .unwrap();
        let (mut files_s, mut files_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut files_s, QuicChannelId::Files)
            .await
            .unwrap();

        let mut host_session = tokio::time::timeout(Duration::from_secs(3), handle.accept_session())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host_session.session_id, "65f0a1b2c3d4e5f60718293a");

        // Initial `{"t":"rc:keyframe"}` MUST be forwarded verbatim to the host!
        let first_ev = tokio::time::timeout(Duration::from_secs(2), host_session.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first_ev.channel, QuicChannelId::Control);
        assert_eq!(first_ev.payload, br#"{"t":"rc:keyframe"}"#);

        // Give the background stream acceptor a brief moment to register viewer-opened streams.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3. Send 24 rapid frames on EACH of Control, Cursor, Clipboard, and Files and verify:
        //    - Exact FIFO order 0..24 on the viewer's persistent streams
        //    - ZERO extra streams opened when viewer already opened the persistent streams!
        for seq in 0..24u32 {
            let c_msg = format!(r#"{{"t":"ctrl","seq":{seq}}}"#);
            host_session
                .send_channel_frame(QuicChannelId::Control, STREAM_FRAME_TEXT, c_msg.as_bytes())
                .await
                .unwrap();
            let cur_msg = format!(r#"{{"t":"cursor","seq":{seq}}}"#);
            host_session
                .send_channel_frame(QuicChannelId::Cursor, STREAM_FRAME_TEXT, cur_msg.as_bytes())
                .await
                .unwrap();
            let clip_msg = format!(r#"{{"t":"clipboard:event","seq":{seq}}}"#);
            host_session
                .send_channel_frame(
                    QuicChannelId::Clipboard,
                    STREAM_FRAME_TEXT,
                    clip_msg.as_bytes(),
                )
                .await
                .unwrap();
            let file_bin = seq.to_le_bytes();
            host_session
                .send_channel_frame(QuicChannelId::Files, STREAM_FRAME_BINARY, &file_bin)
                .await
                .unwrap();
        }
        assert_eq!(
            host_session.outbound_streams_opened(),
            0,
            "host must reuse viewer-opened persistent bidi streams instead of opening one stream per frame"
        );

        for seq in 0..24u32 {
            let (_, cb) = read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(cb, format!(r#"{{"t":"ctrl","seq":{seq}}}"#).as_bytes());

            let (_, curb) = read_stream_frame(&mut cur_r, MAX_QUIC_CONTROL_MSG_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(curb, format!(r#"{{"t":"cursor","seq":{seq}}}"#).as_bytes());

            let (_, clb) = read_stream_frame(&mut clip_r, MAX_QUIC_CLIPBOARD_MSG_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                clb,
                format!(r#"{{"t":"clipboard:event","seq":{seq}}}"#).as_bytes()
            );

            let (ft, fb) = read_stream_frame(&mut files_r, MAX_QUIC_BULK_MSG_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ft, STREAM_FRAME_BINARY);
            assert_eq!(fb, seq.to_le_bytes());
        }

        // 4. Also verify host-initiated persistent stream (on a channel viewer did NOT pre-open):
        //    sending 24 frames on a fresh session opens EXACTLY ONE persistent stream!
        drop(host_session);
        viewer_conn.close(0u32.into(), b"done-1");

        let viewer2 = client_ep
            .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        let (mut c2_s, _c2_r) = viewer2.open_bi().await.unwrap();
        write_channel_header(&mut c2_s, QuicChannelId::Control)
            .await
            .unwrap();
        write_stream_frame(
            &mut c2_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:keyframe"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let host2 = tokio::time::timeout(Duration::from_secs(3), handle.accept_session())
            .await
            .unwrap()
            .unwrap();

        let accept_task = tokio::spawn(async move {
            let (_s, mut r) = viewer2.accept_bi().await.unwrap();
            let mut tag = [0u8; 1];
            read_exact_or_clean_eof(&mut r, &mut tag).await.unwrap();
            assert_eq!(QuicChannelId::from_byte(tag[0]), Some(QuicChannelId::Files));
            for seq in 0..24u32 {
                let (ft, fb) = read_stream_frame(&mut r, MAX_QUIC_BULK_MSG_BYTES)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(ft, STREAM_FRAME_BINARY);
                assert_eq!(fb, seq.to_le_bytes());
            }
            viewer2.close(0u32.into(), b"done-2");
        });

        for seq in 0..24u32 {
            host2
                .send_channel_frame(QuicChannelId::Files, STREAM_FRAME_BINARY, &seq.to_le_bytes())
                .await
                .unwrap();
        }
        assert_eq!(
            host2.outbound_streams_opened(),
            1,
            "24 frames on a host-initiated Files channel must reuse ONE single persistent stream"
        );
        tokio::time::timeout(Duration::from_secs(3), accept_task)
            .await
            .unwrap()
            .unwrap();

        // 5. Verify production startup helper (`start_production`) resolves overlay IP cleanly.
        let (ov_tx, ov_rx) = watch::channel(tunnel_core::localapi::OverlayView {
            self_ip: Some("100.64.0.42".into()),
            ..Default::default()
        });
        let (sd_tx, sd_rx) = watch::channel(false);
        let prod_ctrl = RcQuicHostListener::start_production(
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ov_rx,
            sd_rx,
        )
        .unwrap();
        let prod_grant = prod_ctrl.register_live_rc_session("sess-prod-1");
        assert!(prod_grant.quic_endpoint.starts_with("100.64.0.42:"));
        assert_eq!(prod_grant.quic_cert_sha256.len(), 64);
        assert!(prod_ctrl.is_session_registered("sess-prod-1"));
        prod_ctrl.revoke_session("sess-prod-1");
        assert!(!prod_ctrl.is_session_registered("sess-prod-1"));
        drop(ov_tx);
        let _ = sd_tx.send(true);

        client_ep.close(0u32.into(), b"test complete");
        handle.stop().await;
    }

    /// P1-R6-06 & P1-R6-07:
    /// 1. Real production `run_live_rc_quic_session_with_media` transmits encoded video datagrams
    ///    (`video-bytes` + `MHT1` telemetry with live `last_input_seq`) + `rc:video-info`, AND
    ///    actually dispatches inbound `Control` (`rc:keyframe`, `rc:quality`, `rc:monitor`,
    ///    `rc:clock`, `rc:terminate`), `Input`, `Clipboard`, and `Files` frames (NOT a log stub!).
    /// 2. Peer disconnect immediately terminates `recv_frame()` AND the live session bridge task
    ///    with ZERO hang (proving `P1-R6-07` WeakSender + `conn.closed()` teardown!).
    #[tokio::test]
    async fn p1_r6_06_07_live_rc_quic_media_bridge_dispatch_and_clean_peer_disconnect_teardown() {
        struct SyntheticCapture {
            emitted: u64,
        }
        #[async_trait::async_trait]
        impl crate::capture::ScreenCapture for SyntheticCapture {
            async fn next_frame(&mut self) -> Result<Option<crate::capture::Frame>> {
                tokio::time::sleep(Duration::from_millis(15)).await;
                self.emitted += 1;
                Ok(Some(crate::capture::Frame {
                    width: 320,
                    height: 180,
                    stride: 320 * 4,
                    pixel_format: crate::capture::PixelFormat::Bgra,
                    data: vec![0x22; 320 * 180 * 4],
                    monotonic_us: self.emitted * 16_000,
                    monitor: 0,
                    damage: crate::capture::Damage::Unknown,
                    source: None,
                    move_rects: Vec::new(),
                    gpu_surface: None,
                }))
            }
            fn monitor_count(&self) -> u8 {
                2
            }
        }

        struct RecordingEncoder {
            force_kf: bool,
            kf_count: Arc<AtomicU64>,
            last_bitrate: Arc<AtomicU32>,
        }
        #[async_trait::async_trait]
        impl crate::encode::VideoEncoder for RecordingEncoder {
            async fn encode(
                &mut self,
                _frame: Arc<crate::capture::Frame>,
            ) -> Result<Vec<crate::encode::EncodedPacket>> {
                let is_kf = self.force_kf;
                self.force_kf = false;
                let mut payload = b"\x00\x00\x00\x01".to_vec();
                payload.push(if is_kf { 0x65 } else { 0x41 });
                payload.extend_from_slice(b"synthetic-h264-nalu-payload");
                Ok(vec![crate::encode::EncodedPacket {
                    data: payload,
                    is_keyframe: is_kf,
                    duration_us: 16_000,
                    qp: None,
                }])
            }
            fn request_keyframe(&mut self) {
                self.force_kf = true;
                self.kf_count.fetch_add(1, Ordering::AcqRel);
            }
            fn set_bitrate(&mut self, bps: u32) {
                self.last_bitrate.store(bps, Ordering::Release);
            }
            fn name(&self) -> &'static str {
                "synthetic-h264"
            }
        }

        let (endpoint_addr, cert_sha256, mut handle) =
            RcQuicHostListener::start(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let ctrl = handle.control();
        let (sig_tx, mut sig_rx) = mpsc::channel::<ClientMsg>(8);
        let sid = ObjectId::new();
        let _grant = ctrl.register_live_rc_session_with_context(RcQuicSessionBridgeContext {
            session_id: sid,
            permissions: Permissions::VIEW
                | Permissions::INPUT
                | Permissions::CLIPBOARD
                | Permissions::FILES,
            controller_name: "TestViewer".into(),
            input_mode: Some(crate::input::arbiter::Mode::Free),
            silent_monitor: false,
            tenant_id: "tenant-test".into(),
            encoder_preference: crate::encode::EncoderPreference::Auto,
            signaling_outbound: Some(sig_tx),
        });

        let carrier_cfg = build_rc_media_quic_config();
        let client_ep = QuicV2EndpointBuilder::client_over_udp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &carrier_cfg,
            &cert_sha256,
        )
        .unwrap();

        let kf_count = Arc::new(AtomicU64::new(0));
        let last_bitrate = Arc::new(AtomicU32::new(0));
        let kf_c = Arc::clone(&kf_count);
        let br_c = Arc::clone(&last_bitrate);

        let (_sd_tx, sd_rx) = watch::channel(false);

        // Connect viewer using native `rc-viewer-core` startup (`rc:keyframe` first Control frame).
        let viewer_conn = client_ep
            .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        let (mut ctrl_s, mut ctrl_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut ctrl_s, QuicChannelId::Control)
            .await
            .unwrap();
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:keyframe"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let (mut inp_s, _inp_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut inp_s, QuicChannelId::Input)
            .await
            .unwrap();
        let (mut clip_s, mut clip_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut clip_s, QuicChannelId::Clipboard)
            .await
            .unwrap();
        let (mut files_s, mut files_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut files_s, QuicChannelId::Files)
            .await
            .unwrap();

        let host_sess = tokio::time::timeout(Duration::from_secs(3), handle.accept_session())
            .await
            .unwrap()
            .unwrap();

        let ctrl_for_bridge = ctrl.clone();
        let bridge_task = tokio::spawn(async move {
            run_live_rc_quic_session_with_media(
                host_sess,
                ctrl_for_bridge,
                sd_rx,
                Box::new(move |_fps, _pref| {
                    let cap: Box<dyn crate::capture::ScreenCapture> =
                        Box::new(SyntheticCapture { emitted: 0 });
                    let enc_fn = Box::new(move |_w: u32, _h: u32| -> Box<dyn crate::encode::VideoEncoder> {
                        Box::new(RecordingEncoder {
                            force_kf: false,
                            kf_count: Arc::clone(&kf_c),
                            last_bitrate: Arc::clone(&br_c),
                        })
                    });
                    (cap, enc_fn)
                }),
            )
            .await;
        });

        // 1. Viewer receives REAL `rc:video-info` AND encoded H.264 video datagrams with MHT1!
        let dgram = tokio::time::timeout(Duration::from_secs(3), viewer_conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let (hdr, body) = QuicMediaDatagramHeader::decode(&dgram).unwrap();
        assert_eq!(hdr.kind, QuicMediaKind::VideoBytes);
        let decoded = parse_video_bytes_with_mht1(body).unwrap();
        assert!(decoded.payload.starts_with(b"\x00\x00\x00\x01"));
        assert!(decoded.telemetry.is_some());

        // 2. Send `rc:clock`, `rc:quality` ("low"), `rc:monitor` (1), and `Input` (seq=99)!
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:clock","t0":777}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:quality","quality":"low"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:monitor","monitor":1}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        write_stream_frame(
            &mut inp_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"mouse_move","x":0.5,"y":0.5,"mon":0,"seq":99}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();

        // Read Control replies until we see `rc:video-info` (truthful monitor=0), `rc:clock` echo,
        // AND truthful `rc:monitor.state` (`supported: false, monitor: 0`) for unsupported monitor 1!
        let mut saw_video_info = false;
        let mut saw_clock_echo = false;
        let mut saw_monitor_state = false;
        for _ in 0..8 {
            let Ok(Ok(Some((_, raw)))) = tokio::time::timeout(
                Duration::from_secs(2),
                read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES),
            )
            .await
            else {
                break;
            };
            let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if v["t"] == "rc:video-info" {
                assert_eq!(v["transport"], "quic");
                assert_eq!(v["encoder"], "synthetic-h264");
                assert_eq!(
                    v["monitor"], 0,
                    "rc:video-info MUST report real captured frame.monitor (0), never unapplied monitor 1"
                );
                saw_video_info = true;
            } else if v["t"] == "rc:clock" && v["t0"] == 777 {
                saw_clock_echo = true;
            } else if v["t"] == "rc:monitor.state" {
                assert_eq!(v["monitor"], 0);
                assert_eq!(v["requested_monitor"], 1);
                assert_eq!(v["supported"], false);
                saw_monitor_state = true;
            }
            if saw_video_info && saw_clock_echo && saw_monitor_state {
                break;
            }
        }
        assert!(saw_monitor_state, "must receive truthful rc:monitor.state reply");
        assert!(saw_video_info, "bridge must emit real rc:video-info on Control");
        assert!(saw_clock_echo, "bridge must dispatch and reply to rc:clock on Control");

        // Verify next video datagrams carry `last_input_seq == 99` in MHT1 AND encoder received
        // keyframe + bitrate adjustments!
        let mut saw_input_seq_99 = false;
        for _ in 0..25 {
            let d = tokio::time::timeout(Duration::from_secs(2), viewer_conn.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let (_, body) = QuicMediaDatagramHeader::decode(&d).unwrap();
            let dec = parse_video_bytes_with_mht1(body).unwrap();
            if dec.telemetry.is_some_and(|t| t.last_input_seq == 99) {
                saw_input_seq_99 = true;
                break;
            }
        }
        assert!(
            saw_input_seq_99,
            "dispatched Input frame seq=99 must propagate into live MHT1 video datagram telemetry"
        );
        assert!(
            kf_count.load(Ordering::Acquire) >= 2,
            "rc:keyframe + rc:monitor must invoke encoder.request_keyframe()"
        );
        assert!(
            last_bitrate.load(Ordering::Acquire) > 0,
            "rc:quality must invoke encoder.set_bitrate()"
        );

        // 3. Clipboard dispatch: send `clipboard:read` and verify host actually responds on
        //    Clipboard channel (either `clipboard:content` or `clipboard:error`, never dropped!).
        write_stream_frame(
            &mut clip_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"clipboard:read","req_id":55}"#,
            MAX_QUIC_CLIPBOARD_MSG_BYTES,
        )
        .await
        .unwrap();
        let (_, clip_reply_raw) = tokio::time::timeout(
            Duration::from_secs(2),
            read_stream_frame(&mut clip_r, MAX_QUIC_CLIPBOARD_MSG_BYTES),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let clip_reply: serde_json::Value = serde_json::from_slice(&clip_reply_raw).unwrap();
        assert!(
            matches!(
                clip_reply["t"].as_str(),
                Some("clipboard:content" | "clipboard:error")
            ),
            "Clipboard frame must be dispatched and replied to, got {clip_reply}"
        );

        // 4. Files dispatch: send `files:dir` and verify host actually responds on Files channel!
        write_stream_frame(
            &mut files_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"files:dir","req_id":"f-1","path":""}"#,
            MAX_QUIC_BULK_MSG_BYTES,
        )
        .await
        .unwrap();
        let (_, files_reply_raw) = tokio::time::timeout(
            Duration::from_secs(2),
            read_stream_frame(&mut files_r, MAX_QUIC_BULK_MSG_BYTES),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let files_reply: serde_json::Value = serde_json::from_slice(&files_reply_raw).unwrap();
        assert!(
            matches!(
                files_reply["t"].as_str(),
                Some("files:dir-result" | "files:error")
            ),
            "Files frame must be dispatched via FilesHandler, got {files_reply}"
        );

        // 5. Send `rc:terminate` -> bridge emits `ClientMsg::Terminate` to signaling AND exits cleanly!
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:terminate"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let term = tokio::time::timeout(Duration::from_secs(2), sig_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            term,
            ClientMsg::Terminate { session_id, .. } if session_id == sid
        ));
        tokio::time::timeout(Duration::from_secs(2), bridge_task)
            .await
            .expect("bridge task must terminate promptly on rc:terminate")
            .unwrap();
        assert_eq!(ctrl.active_session_count(), 0);

        // 6. P1-R6-07: Pure peer disconnect MUST terminate `recv_frame()` AND `run_live_rc_quic_session`
        //    immediately (zero leaked `inbound_tx` hanging `recv_frame()` forever!).
        let sid2 = ObjectId::new();
        let _g2 = ctrl.register_live_rc_session(&sid2.to_hex());
        let viewer2 = client_ep
            .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        let (mut c2_s, _c2_r) = viewer2.open_bi().await.unwrap();
        write_channel_header(&mut c2_s, QuicChannelId::Control)
            .await
            .unwrap();
        write_stream_frame(
            &mut c2_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:keyframe"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let mut host_sess2 = tokio::time::timeout(Duration::from_secs(3), handle.accept_session())
            .await
            .unwrap()
            .unwrap();
        // Drain initial keyframe frame.
        let _ = host_sess2.recv_frame().await.unwrap();
        // Peer disconnects abruptly without sending `rc:terminate`!
        viewer2.close(0u32.into(), b"peer-disconnect");
        let after_disconnect = tokio::time::timeout(Duration::from_secs(2), host_sess2.recv_frame())
            .await
            .expect("P1-R6-07: recv_frame() MUST NOT hang after peer disconnect");
        assert!(
            after_disconnect.is_none(),
            "recv_frame() must return None cleanly on peer disconnect"
        );
        drop(host_sess2);
        assert_eq!(ctrl.active_session_count(), 0);

        client_ep.close(0u32.into(), b"test complete");
        handle.stop().await;
    }

    #[tokio::test]
    async fn track_v1_quic_transactional_monitor_switch_codec_audio_and_privacy_channel() {
        struct MonitorCapture {
            monitor: u8,
            width: u32,
            height: u32,
            emitted: u64,
        }
        #[async_trait::async_trait]
        impl crate::capture::ScreenCapture for MonitorCapture {
            async fn next_frame(&mut self) -> Result<Option<crate::capture::Frame>> {
                tokio::time::sleep(Duration::from_millis(12)).await;
                self.emitted += 1;
                Ok(Some(crate::capture::Frame {
                    width: self.width,
                    height: self.height,
                    stride: self.width * 4,
                    pixel_format: crate::capture::PixelFormat::Bgra,
                    data: vec![0x33u8.wrapping_add(self.monitor); (self.width * self.height * 4) as usize],
                    monotonic_us: self.emitted * 16_000,
                    monitor: self.monitor,
                    damage: crate::capture::Damage::Unknown,
                    source: None,
                    move_rects: Vec::new(),
                    gpu_surface: None,
                }))
            }
            fn monitor_count(&self) -> u8 {
                2
            }
        }

        struct MultiCodecStubEncoder {
            name: &'static str,
            tag: u8,
            force_kf: bool,
        }
        #[async_trait::async_trait]
        impl crate::encode::VideoEncoder for MultiCodecStubEncoder {
            async fn encode(
                &mut self,
                frame: Arc<crate::capture::Frame>,
            ) -> Result<Vec<crate::encode::EncodedPacket>> {
                let is_kf = self.force_kf;
                self.force_kf = false;
                Ok(vec![crate::encode::EncodedPacket {
                    data: vec![0, 0, 0, 1, self.tag, frame.monitor],
                    is_keyframe: is_kf,
                    duration_us: 16_000,
                    qp: None,
                }])
            }
            fn request_keyframe(&mut self) {
                self.force_kf = true;
            }
            fn set_bitrate(&mut self, _bps: u32) {}
            fn name(&self) -> &'static str {
                self.name
            }
        }

        struct SyntheticOpusSource {
            seq: u64,
        }
        #[async_trait::async_trait]
        impl QuicOpusAudioSource for SyntheticOpusSource {
            async fn next_opus_packet(&mut self) -> Result<Option<(u64, Vec<u8>)>> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                self.seq += 1;
                Ok(Some((self.seq * 10_000, vec![0xFC, 0xAA, (self.seq & 0xFF) as u8])))
            }
        }

        struct RecordingCurtain {
            calls: Arc<Mutex<Vec<bool>>>,
        }
        impl crate::privacy::CurtainHost for RecordingCurtain {
            fn set_curtain(&self, _session: ObjectId, on: bool, _controller: &str) -> bool {
                self.calls.lock().unwrap().push(on);
                on
            }
        }

        struct FakeSpeakers(Mutex<Option<bool>>);
        impl crate::host_mute::Speakers for FakeSpeakers {
            fn muted(&self) -> Option<bool> {
                *self.0.lock().unwrap()
            }
            fn set_muted(&self, mute: bool) -> bool {
                let mut g = self.0.lock().unwrap();
                if g.is_some() {
                    *g = Some(mute);
                }
                true
            }
        }

        let (endpoint_addr, cert_sha256, mut handle) =
            RcQuicHostListener::start(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let ctrl = handle.control();
        let (sig_tx, _sig_rx) = mpsc::channel::<ClientMsg>(16);
        let sid = ObjectId::new();
        let grant = ctrl.register_live_rc_session_with_context(RcQuicSessionBridgeContext {
            session_id: sid,
            permissions: Permissions::VIEW
                | Permissions::INPUT
                | Permissions::AUDIO
                | Permissions::PRIVACY,
            controller_name: "TrackV1Viewer".into(),
            input_mode: Some(crate::input::arbiter::Mode::Free),
            silent_monitor: false,
            tenant_id: "tenant-v1".into(),
            encoder_preference: crate::encode::EncoderPreference::Auto,
            signaling_outbound: Some(sig_tx.clone()),
        });

        let curtain_calls = Arc::new(Mutex::new(Vec::new()));
        let speakers = Arc::new(FakeSpeakers(Mutex::new(Some(false))));
        let privacy_ctx = crate::privacy::PrivacyCtx {
            session_id: sid,
            controller_name: "TrackV1Viewer".into(),
            host: Arc::new(RecordingCurtain {
                calls: Arc::clone(&curtain_calls),
            }),
            possible: || true,
            report: crate::privacy::Reporter {
                outbound: sig_tx,
                tenant_id: "tenant-v1".into(),
                ledger: Arc::new(crate::privacy::Ledger::at(
                    std::env::temp_dir().join(format!("mh-quic-privacy-{}.json", sid.to_hex())),
                )),
            },
            mute: Arc::new(crate::host_mute::HostMute::new(speakers, None)),
        };

        let carrier_cfg = build_rc_media_quic_config();
        let client_ep = QuicV2EndpointBuilder::client_over_udp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &carrier_cfg,
            &cert_sha256,
        )
        .unwrap();

        let viewer_conn = client_ep
            .connect(endpoint_addr, DEFAULT_QUIC_SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        let (mut ctrl_s, mut ctrl_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut ctrl_s, QuicChannelId::Control)
            .await
            .unwrap();
        let auth_msg = serde_json::json!({
            "t": "quic:auth",
            "session_id": sid.to_hex(),
            "auth_token": grant.quic_auth_token,
        });
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            &serde_json::to_vec(&auth_msg).unwrap(),
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let (_, auth_ok_raw) = read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES)
            .await
            .unwrap()
            .unwrap();
        let auth_ok: serde_json::Value = serde_json::from_slice(&auth_ok_raw).unwrap();
        assert_eq!(auth_ok["t"], "quic:auth-ok");

        let (mut priv_s, mut priv_r) = viewer_conn.open_bi().await.unwrap();
        write_channel_header(&mut priv_s, QuicChannelId::Privacy)
            .await
            .unwrap();

        let host_sess = tokio::time::timeout(Duration::from_secs(3), handle.accept_session())
            .await
            .unwrap()
            .unwrap();

        let hooks = QuicSessionHooks {
            media_factory: Box::new(|_fps, _pref| {
                let cap: Box<dyn crate::capture::ScreenCapture> = Box::new(MonitorCapture {
                    monitor: 0,
                    width: 320,
                    height: 180,
                    emitted: 0,
                });
                let opener: QuicEncoderOpener = Box::new(|codec, chroma, _w, _h, _fps| match codec {
                    "vp9" => (
                        Box::new(MultiCodecStubEncoder {
                            name: "stub-vp9",
                            tag: 0x99,
                            force_kf: true,
                        }),
                        "vp9",
                        if chroma == Some("yuv420") { "yuv420" } else { "yuv444" },
                    ),
                    "h265" | "hevc" => (
                        Box::new(MultiCodecStubEncoder {
                            name: "stub-hevc",
                            tag: 0x55,
                            force_kf: true,
                        }),
                        "h265",
                        "yuv420",
                    ),
                    _ => (
                        Box::new(MultiCodecStubEncoder {
                            name: "stub-h264",
                            tag: 0x65,
                            force_kf: true,
                        }),
                        "h264",
                        "yuv420",
                    ),
                });
                (cap, opener)
            }),
            monitor_opener: Arc::new(|mon, _fps, _downscale| {
                Box::pin(async move {
                    match mon {
                        0 => Ok(Box::new(MonitorCapture {
                            monitor: 0,
                            width: 320,
                            height: 180,
                            emitted: 0,
                        }) as Box<dyn crate::capture::ScreenCapture>),
                        1 => Ok(Box::new(MonitorCapture {
                            monitor: 1,
                            width: 640,
                            height: 360,
                            emitted: 0,
                        }) as Box<dyn crate::capture::ScreenCapture>),
                        other => bail!("monitor {other} out of range (2 available)"),
                    }
                })
            }),
            display_lister: Arc::new(|| {
                vec![
                    crate::capture::DisplayInfo {
                        index: 0,
                        name: "Primary".into(),
                        width: 320,
                        height: 180,
                        primary: true,
                    },
                    crate::capture::DisplayInfo {
                        index: 1,
                        name: "Secondary".into(),
                        width: 640,
                        height: 360,
                        primary: false,
                    },
                ]
            }),
            audio_source_factory: Some(Box::new(|| {
                Ok(Box::new(SyntheticOpusSource { seq: 0 }) as Box<dyn QuicOpusAudioSource>)
            })),
            privacy_ctx_override: Some(privacy_ctx),
        };

        let (_sd_tx, sd_rx) = watch::channel(false);
        let bridge_task = tokio::spawn(run_live_rc_quic_session_with_hooks(
            host_sess,
            ctrl.clone(),
            sd_rx,
            hooks,
        ));

        // 1. Verify BOTH VideoBytes and OpusAudio datagrams flow concurrently.
        let mut saw_video_m0 = false;
        let mut saw_audio = false;
        for _ in 0..40 {
            let d = tokio::time::timeout(Duration::from_secs(2), viewer_conn.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let (hdr, body) = QuicMediaDatagramHeader::decode(&d).unwrap();
            match hdr.kind {
                QuicMediaKind::VideoBytes => {
                    let dec = parse_video_bytes_with_mht1(body).unwrap();
                    if dec.payload.get(5) == Some(&0) {
                        saw_video_m0 = true;
                    }
                }
                QuicMediaKind::OpusAudio => {
                    assert_eq!(body.first(), Some(&0xFC));
                    saw_audio = true;
                }
                _ => {}
            }
            if saw_video_m0 && saw_audio {
                break;
            }
        }
        assert!(saw_video_m0 && saw_audio, "must stream video and Opus audio over QUIC");

        // 2. Request `rc:displays.list` and verify exact descriptors.
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:displays.list"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let mut saw_displays = false;
        for _ in 0..6 {
            let (_, raw) = tokio::time::timeout(
                Duration::from_secs(2),
                read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if v["t"] == "rc:displays" {
                assert_eq!(v["active"], 0);
                assert_eq!(v["displays"].as_array().unwrap().len(), 2);
                saw_displays = true;
                break;
            }
        }
        assert!(saw_displays);

        // 3. Failed transactional `rc:monitor` (index 9): MUST fail cleanly and keep monitor 0 alive!
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:monitor","monitor":9}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let mut saw_fail_mon = false;
        for _ in 0..6 {
            let (_, raw) = tokio::time::timeout(
                Duration::from_secs(2),
                read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if v["t"] == "rc:monitor.state" && v["requested_monitor"] == 9 {
                assert_eq!(v["ok"], false);
                assert_eq!(v["monitor"], 0);
                assert_eq!(v["stream_gen"], 1);
                saw_fail_mon = true;
                break;
            }
        }
        assert!(saw_fail_mon);

        // 4. Successful transactional `rc:monitor` (index 1): MUST bump stream_gen=2 & emit rc:video-info!
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:monitor","monitor":1}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let mut saw_ok_mon = false;
        let mut saw_mon1_info = false;
        for _ in 0..10 {
            let (_, raw) = tokio::time::timeout(
                Duration::from_secs(2),
                read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if v["t"] == "rc:monitor.state" && v["requested_monitor"] == 1 {
                assert_eq!(v["ok"], true);
                assert_eq!(v["monitor"], 1);
                assert_eq!(v["stream_gen"], 2);
                saw_ok_mon = true;
            } else if v["t"] == "rc:video-info" && v["monitor"] == 1 {
                assert_eq!(v["width"], 640);
                assert_eq!(v["height"], 360);
                assert_eq!(v["stream_gen"], 2);
                saw_mon1_info = true;
            }
            if saw_ok_mon && saw_mon1_info {
                break;
            }
        }
        assert!(saw_ok_mon && saw_mon1_info);

        // 5. Multi-codec switch (`rc:codec` -> vp9 yuv444, then short spelling `"420"` -> yuv420):
        //    MUST bump stream_gen and normalize both `"420"` and `"yuv444"`!
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:codec","codec":"vp9","chroma":"yuv444"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let mut saw_vp9_info = false;
        for _ in 0..10 {
            let (_, raw) = tokio::time::timeout(
                Duration::from_secs(2),
                read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if v["t"] == "rc:video-info" && v["codec"] == "vp9" && v["chroma"] == "yuv444" {
                assert_eq!(v["stream_gen"], 3);
                saw_vp9_info = true;
                break;
            }
        }
        assert!(saw_vp9_info);

        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:codec","codec":"vp9","chroma":"420"}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let mut saw_vp9_420_info = false;
        for _ in 0..10 {
            let (_, raw) = tokio::time::timeout(
                Duration::from_secs(2),
                read_stream_frame(&mut ctrl_r, MAX_QUIC_CONTROL_MSG_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if v["t"] == "rc:video-info" && v["codec"] == "vp9" && v["chroma"] == "yuv420" {
                assert_eq!(v["stream_gen"], 4);
                saw_vp9_420_info = true;
                break;
            }
        }
        assert!(saw_vp9_420_info, "short chroma spelling \"420\" must normalize to \"yuv420\"");

        // 6. Toggle audio off (`rc:audio.set { enabled: false }`) cleanly.
        write_stream_frame(
            &mut ctrl_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:audio.set","enabled":false}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();

        // 7. Privacy channel (`QuicChannelId::Privacy = 6`): enforce device_allowed gate & teardown.
        crate::privacy::set_device_allowed(false);
        write_stream_frame(
            &mut priv_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:privacy.set","id":"p1","on":true}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let (_, p1_raw) = tokio::time::timeout(
            Duration::from_secs(2),
            read_stream_frame(&mut priv_r, MAX_QUIC_CONTROL_MSG_BYTES),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let p1: serde_json::Value = serde_json::from_slice(&p1_raw).unwrap();
        assert_eq!(p1["t"], "rc:privacy.state");
        assert_eq!(p1["id"], "p1");
        assert_eq!(p1["on"], false);
        assert_eq!(p1["reason"], "disabled_on_device");

        crate::privacy::set_device_allowed(true);
        write_stream_frame(
            &mut priv_s,
            STREAM_FRAME_TEXT,
            br#"{"t":"rc:privacy.set","id":"p2","on":true}"#,
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
        .unwrap();
        let (_, p2_raw) = tokio::time::timeout(
            Duration::from_secs(2),
            read_stream_frame(&mut priv_r, MAX_QUIC_CONTROL_MSG_BYTES),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let p2: serde_json::Value = serde_json::from_slice(&p2_raw).unwrap();
        assert_eq!(p2["on"], true);
        assert_eq!(p2["host_muted"], true);

        // Close viewer -> bridge exits and MUST take down the active privacy curtain (`false`)!
        viewer_conn.close(0u32.into(), b"done");
        tokio::time::timeout(Duration::from_secs(2), bridge_task)
            .await
            .unwrap()
            .unwrap();
        crate::privacy::set_device_allowed(false);
        assert_eq!(*curtain_calls.lock().unwrap(), vec![true, false]);

        client_ep.close(0u32.into(), b"test complete");
        handle.stop().await;
    }
}
