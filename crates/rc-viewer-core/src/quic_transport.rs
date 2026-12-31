// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! HarborFabric QUIC Direct Media Transport (`QuicMediaTransport`) and seamless
//! WebRTC fallback orchestrator (`AutoMediaTransport`).
//!
//! ## Wire Architecture (`meshharbor-rc-media/1`)
//! - **TLS 1.3 + Pinned SHA-256 Certificate Verification**: Zero CA ambiguity and
//!   zero skip-verify modes; connections fail closed unless the server certificate
//!   DER digest matches the exact 32-byte SHA-256 fingerprint supplied in the grant.
//! - **Unreliable QUIC Datagrams (`QM` header, 20 bytes)** for ultra-low-latency
//!   video & audio frames respecting `conn.max_datagram_size()`, with bounded
//!   fragmentation and out-of-order reassembly.
//! - **Reliable Bidirectional QUIC Streams** (`control`, `input`, `clipboard`,
//!   `cursor`, `files`) strictly scoped by `effective_permissions` and framed with
//!   `[frame_type: u8][len: u32 LE][payload]`.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use meshharbor_remote_control::permissions::Permissions;
use meshharbor_remote_control::signaling::IceServer;
use parking_lot::Mutex as SyncMutex;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, OtherError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

use crate::audio::{AudioPacketSeq, OpusAudioPacket};
use crate::datachannels::{
    CLIPBOARD_CHUNK_BYTES, ClipboardWireFrame, ControlOutMsg, FLAG_KEYFRAME, FLAG_LOSSLESS_TILES,
    FilesWireFrame, HostInputCaps, InputMsg, MAX_CLIPBOARD_BYTES, MouseButton, PrivacyOutMsg,
    encode_clipboard_write, parse_control_in_msg, parse_cursor_msg, parse_privacy_state_msg,
    parse_video_bytes_frame, serialize_input_msg, validate_clipboard_wire_frame,
    validate_files_control_json,
};
use crate::error::{Result, ViewerError};
use crate::signaling::RedactedToken;
use crate::transport::{
    MediaTransport, NonRtpVideoRecovery, TransportEvent, TransportEventTx, TransportKind,
    WebRtcMediaTransport, WebRtcTransportConfig, parse_inbound_clipboard_wire,
};

/// ALPN negotiated by HarborFabric QUIC direct remote-control media streams.
pub const HARBOR_MEDIA_ALPN: &[u8] = b"meshharbor-rc-media/1";
/// Default QUIC handshake deadline before `AutoMediaTransport` falls back to WebRTC.
pub const DEFAULT_QUIC_CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);
/// Default bounded timeout for creating & emitting a WebRTC offer during fallback/init.
pub const DEFAULT_WEBRTC_OFFER_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded timeout for transparently reopening a retired QUIC bidirectional stream.
/// Strictly `< INPUT_SEND_TIMEOUT` (150 ms) so reopen failure deterministically emits
/// `PeerDisconnected` BEFORE the outer input timeout cancels the future (R4-P1-04).
pub const QUIC_STREAM_REOPEN_TIMEOUT: Duration = Duration::from_millis(90);
/// Bounded timeout for finishing and confirming peer drain of the active QUIC input
/// stream BEFORE `connection.close(...)` so queued shutdown releases are never silently
/// discarded (R5-P1-03).
pub const QUIC_INPUT_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(60);
/// Bounded timeout for reading the 1-byte channel tag on a peer-initiated QUIC stream.
pub const QUIC_PEER_STREAM_TAG_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_PENDING_PEER_STREAM_TAGS: usize = 16;
/// Bounded timeout for closing a superseded transport during fallback/reconnect.
pub const FALLBACK_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
/// Bounded timeout for async QUIC keyframe recovery writes.
const QUIC_RECOVERY_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
/// Max age of an incomplete QUIC video frame before eviction triggers IDR recovery.
pub const QUIC_INCOMPLETE_FRAME_TTL: Duration = Duration::from_millis(80);
/// Default TLS SNI used when connecting to an IP-addressed HarborFabric peer.
pub const DEFAULT_QUIC_SERVER_NAME: &str = "meshharbor.quic";

/// 2-byte magic prefix on framed QUIC media datagrams (`"QM"`).
pub const QUIC_MEDIA_DGRAM_MAGIC: [u8; 2] = *b"QM";
/// Fixed header size on every QUIC media datagram (20 bytes).
pub const QUIC_MEDIA_DGRAM_HEADER_BYTES: usize = 20;
/// Maximum number of datagram chunks allowed for a single video/audio frame.
pub const MAX_QUIC_MEDIA_CHUNKS: u16 = 256;
/// Maximum number of in-flight frames held in [`QuicMediaDatagramReassembler`].
pub const MAX_IN_FLIGHT_QUIC_FRAMES: usize = 64;
/// Hard ceiling on a single reassembled video/audio frame (4 MiB).
pub const MAX_QUIC_MEDIA_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Safe fallback QUIC datagram size if path MTU discovery hasn't updated yet.
pub const DEFAULT_QUIC_MAX_DATAGRAM_BYTES: usize = 1180;

/// Maximum reliable message size on `control`, `input`, and `cursor` streams.
pub const MAX_QUIC_CONTROL_MSG_BYTES: usize = 64 * 1024;
/// Maximum reliable message size on `clipboard` and `files` streams.
pub const MAX_QUIC_BULK_MSG_BYTES: usize = MAX_CLIPBOARD_BYTES + 64 * 1024;

/// Stream frame type byte: UTF-8 JSON text payload.
pub const STREAM_FRAME_TEXT: u8 = 0;
/// Stream frame type byte: raw binary payload.
pub const STREAM_FRAME_BINARY: u8 = 1;

/// Transport preference supplied in launch grants and session configs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PreferredMediaTransport {
    /// Try HarborFabric QUIC Direct first (when endpoint + pinned fingerprint are present)
    /// and automatically fall back to WebRTC on timeout or failure.
    #[default]
    Auto,
    /// Require HarborFabric QUIC Direct without silent downgrade.
    QuicDirect,
    /// Use WebRTC directly without attempting QUIC Direct.
    WebRtc,
}

impl PreferredMediaTransport {
    /// Strict parser accepting `"auto"`, `"quic_direct"`, or `"webrtc"`.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "quic_direct" => Ok(Self::QuicDirect),
            "webrtc" => Ok(Self::WebRtc),
            other => Err(ViewerError::InvalidConfig(format!(
                "invalid preferred_transport {other:?} (expected \"auto\", \"quic_direct\", or \"webrtc\")"
            ))),
        }
    }

    /// Lenient parser for [`crate::signaling::ViewerSessionConfig::preferred_transport`],
    /// preserving compatibility with legacy WebRTC DataChannel hints (`"data-channel-*"`).
    pub fn from_opt_lenient(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Self::Auto,
            Some(v) if v.eq_ignore_ascii_case("auto") => Self::Auto,
            Some(v) if v.eq_ignore_ascii_case("quic_direct") => Self::QuicDirect,
            Some(v) if v.eq_ignore_ascii_case("webrtc") => Self::WebRtc,
            Some(v) if v.to_ascii_lowercase().starts_with("data-channel") => Self::WebRtc,
            Some(_) => Self::Auto,
        }
    }

    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::QuicDirect => "quic_direct",
            Self::WebRtc => "webrtc",
        }
    }
}

/// Reliable bidirectional QUIC stream channel identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
            // Enforce uniform <= 14 KiB SCTP/wire ceiling on inbound clipboard frames too.
            Self::Clipboard => CLIPBOARD_CHUNK_BYTES,
            Self::Files => MAX_QUIC_BULK_MSG_BYTES,
        }
    }
}

/// Media payload kind carried inside unreliable QUIC datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuicMediaKind {
    /// Standard 13-byte `video-bytes` envelope (including lossless tiles & `MHT1` trailer).
    VideoBytes = 1,
    /// Raw Annex-B H.264 access unit.
    H264AccessUnit = 2,
    /// Low-delay Opus audio packet.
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

/// Decoded 20-byte header on a QUIC media datagram chunk.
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
            return Err(ViewerError::Transport(format!(
                "QUIC media datagram truncated: {} < {QUIC_MEDIA_DGRAM_HEADER_BYTES}",
                raw.len()
            )));
        }
        if raw[0..2] != QUIC_MEDIA_DGRAM_MAGIC {
            return Err(ViewerError::Transport(
                "invalid QUIC media datagram magic".into(),
            ));
        }
        let kind = QuicMediaKind::from_byte(raw[2]).ok_or_else(|| {
            ViewerError::Transport(format!("unknown QUIC media datagram kind {}", raw[2]))
        })?;
        let flags = raw[3];
        let frame_seq = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let chunk_idx = u16::from_le_bytes(raw[8..10].try_into().unwrap());
        let chunk_count = u16::from_le_bytes(raw[10..12].try_into().unwrap());
        let pts_us = u64::from_le_bytes(raw[12..20].try_into().unwrap());

        if chunk_count == 0 || chunk_count > MAX_QUIC_MEDIA_CHUNKS || chunk_idx >= chunk_count {
            return Err(ViewerError::Transport(format!(
                "invalid QUIC media chunk bounds: idx={chunk_idx} count={chunk_count}"
            )));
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
        return Err(ViewerError::Transport(format!(
            "QUIC max_datagram_size {max_datagram_size} <= header {QUIC_MEDIA_DGRAM_HEADER_BYTES}"
        )));
    }
    if payload.len() > MAX_QUIC_MEDIA_FRAME_BYTES {
        return Err(ViewerError::Transport(format!(
            "media frame {} exceeds max {} bytes",
            payload.len(),
            MAX_QUIC_MEDIA_FRAME_BYTES
        )));
    }
    let chunk_cap = max_datagram_size - QUIC_MEDIA_DGRAM_HEADER_BYTES;
    let chunk_count_usize = payload.len().div_ceil(chunk_cap).max(1);
    if chunk_count_usize > MAX_QUIC_MEDIA_CHUNKS as usize {
        return Err(ViewerError::Transport(format!(
            "media frame requires {chunk_count_usize} datagrams (max {MAX_QUIC_MEDIA_CHUNKS})"
        )));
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

/// Reassembled video or audio frame emitted by [`QuicMediaDatagramReassembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledMediaFrame {
    pub kind: QuicMediaKind,
    pub flags: u8,
    pub frame_seq: u32,
    pub pts_us: u64,
    pub payload: Vec<u8>,
}

/// Outcome of pushing one QUIC media datagram into [`QuicMediaDatagramReassembler`],
/// explicitly surfacing incomplete video frame eviction / corruption so callers can
/// immediately arm IDR gating before dependent P-frames reach the decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicDatagramPushOutcome {
    pub frame: Option<ReassembledMediaFrame>,
    pub video_discontinuity: bool,
}

struct InFlightQuicFrame {
    frame_seq: u32,
    kind: QuicMediaKind,
    flags: u8,
    pts_us: u64,
    chunk_count: u16,
    received: u16,
    total_bytes: usize,
    created_at: Instant,
    chunks: Vec<Option<Vec<u8>>>,
}

impl InFlightQuicFrame {
    fn is_compressed_video(&self) -> bool {
        match self.kind {
            QuicMediaKind::H264AccessUnit => true,
            QuicMediaKind::VideoBytes => (self.flags & FLAG_LOSSLESS_TILES) == 0,
            QuicMediaKind::OpusAudio => false,
        }
    }
}

/// Bounded out-of-order reassembler for framed QUIC media datagrams with
/// `(kind, frame_seq)` isolation (so video and audio sequences NEVER collide),
/// `stream_gen` video-slot reset, and incomplete-frame eviction / TTL discontinuity signaling.
#[derive(Default)]
pub struct QuicMediaDatagramReassembler {
    slots: VecDeque<InFlightQuicFrame>,
    video_stream_gen: u64,
}

impl QuicMediaDatagramReassembler {
    pub fn new() -> Self {
        Self {
            slots: VecDeque::with_capacity(MAX_IN_FLIGHT_QUIC_FRAMES),
            video_stream_gen: 0,
        }
    }

    /// Discard stale in-flight video fragments when the host advances `stream_gen`
    /// (e.g. transactional monitor switch or codec change), leaving in-flight audio intact.
    pub fn reset_video_for_stream_gen(&mut self, stream_gen: u64) {
        if stream_gen > self.video_stream_gen {
            self.video_stream_gen = stream_gen;
            self.slots.retain(|s| s.kind == QuicMediaKind::OpusAudio);
        }
    }

    pub fn push_datagram(&mut self, raw: &[u8]) -> Result<Option<ReassembledMediaFrame>> {
        self.push_datagram_checked_at(raw, Instant::now())
            .map(|o| o.frame)
    }

    pub fn push_datagram_checked(&mut self, raw: &[u8]) -> Result<QuicDatagramPushOutcome> {
        self.push_datagram_checked_at(raw, Instant::now())
    }

    pub fn push_datagram_checked_at(
        &mut self,
        raw: &[u8],
        now: Instant,
    ) -> Result<QuicDatagramPushOutcome> {
        let mut video_discontinuity = false;

        // Evict stale incomplete frames exceeding TTL so lost trailing datagrams trigger
        // deterministic IDR recovery instead of lingering silently.
        while let Some(front) = self.slots.front() {
            if now.saturating_duration_since(front.created_at) >= QUIC_INCOMPLETE_FRAME_TTL {
                let evicted = self.slots.pop_front().expect("front present");
                if evicted.is_compressed_video() {
                    video_discontinuity = true;
                }
            } else {
                break;
            }
        }

        let (hdr, body) = QuicMediaDatagramHeader::decode(raw)?;
        if hdr.chunk_count == 1 {
            if body.len() > MAX_QUIC_MEDIA_FRAME_BYTES {
                return Err(ViewerError::Transport("single media datagram too large".into()));
            }
            return Ok(QuicDatagramPushOutcome {
                frame: Some(ReassembledMediaFrame {
                    kind: hdr.kind,
                    flags: hdr.flags,
                    frame_seq: hdr.frame_seq,
                    pts_us: hdr.pts_us,
                    payload: body.to_vec(),
                }),
                video_discontinuity,
            });
        }

        // CRITICAL: Key reassembly slots by `(hdr.kind, hdr.frame_seq)` so independent
        // video and Opus audio frame sequence spaces NEVER collide!
        let pos = if let Some(p) = self
            .slots
            .iter()
            .position(|s| s.kind == hdr.kind && s.frame_seq == hdr.frame_seq)
        {
            p
        } else {
            while self.slots.len() >= MAX_IN_FLIGHT_QUIC_FRAMES {
                if let Some(evicted) = self.slots.pop_front()
                    && evicted.is_compressed_video()
                {
                    video_discontinuity = true;
                }
            }
            self.slots.push_back(InFlightQuicFrame {
                frame_seq: hdr.frame_seq,
                kind: hdr.kind,
                flags: hdr.flags,
                pts_us: hdr.pts_us,
                chunk_count: hdr.chunk_count,
                received: 0,
                total_bytes: 0,
                created_at: now,
                chunks: vec![None; hdr.chunk_count as usize],
            });
            self.slots.len() - 1
        };

        let slot = &mut self.slots[pos];
        if slot.chunk_count != hdr.chunk_count || slot.kind != hdr.kind {
            let evicted = self.slots.remove(pos);
            if evicted.is_some_and(|e| e.is_compressed_video()) {
                return Ok(QuicDatagramPushOutcome {
                    frame: None,
                    video_discontinuity: true,
                });
            }
            return Err(ViewerError::Transport(
                "conflicting chunk metadata for in-flight QUIC media frame".into(),
            ));
        }

        let idx = hdr.chunk_idx as usize;
        if slot.chunks[idx].is_none() {
            let new_total = slot.total_bytes.saturating_add(body.len());
            if new_total > MAX_QUIC_MEDIA_FRAME_BYTES {
                let evicted = self.slots.remove(pos);
                if evicted.is_some_and(|e| e.is_compressed_video()) {
                    return Ok(QuicDatagramPushOutcome {
                        frame: None,
                        video_discontinuity: true,
                    });
                }
                return Err(ViewerError::Transport(
                    "reassembled QUIC media frame exceeds 4 MiB ceiling".into(),
                ));
            }
            slot.total_bytes = new_total;
            slot.chunks[idx] = Some(body.to_vec());
            slot.received += 1;
        }

        if slot.received == slot.chunk_count {
            let completed = self.slots.remove(pos).expect("valid slot index");
            let mut payload = Vec::with_capacity(completed.total_bytes);
            for c in completed.chunks.into_iter().flatten() {
                payload.extend_from_slice(&c);
            }
            return Ok(QuicDatagramPushOutcome {
                frame: Some(ReassembledMediaFrame {
                    kind: completed.kind,
                    flags: completed.flags,
                    frame_seq: completed.frame_seq,
                    pts_us: completed.pts_us,
                    payload,
                }),
                video_discontinuity,
            });
        }

        Ok(QuicDatagramPushOutcome {
            frame: None,
            video_discontinuity,
        })
    }
}

/// Write the 1-byte [`QuicChannelId`] header on a newly opened bidirectional stream.
pub async fn write_channel_header(send: &mut SendStream, channel: QuicChannelId) -> Result<()> {
    send.write_all(&[channel as u8])
        .await
        .map_err(|e| ViewerError::Transport(format!("QUIC stream channel header write failed: {e}")))
}

/// Write one length-prefixed reliable message (`[frame_type: u8][len: u32 LE][payload]`).
pub async fn write_stream_frame(
    send: &mut SendStream,
    frame_type: u8,
    payload: &[u8],
    max_len: usize,
) -> Result<()> {
    if payload.len() > max_len {
        return Err(ViewerError::DataChannel(format!(
            "QUIC stream frame {} exceeds channel limit {max_len}",
            payload.len()
        )));
    }
    let mut hdr = [0u8; 5];
    hdr[0] = frame_type;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    send.write_all(&hdr)
        .await
        .map_err(|e| ViewerError::Transport(format!("QUIC stream frame header write failed: {e}")))?;
    if !payload.is_empty() {
        send.write_all(payload)
            .await
            .map_err(|e| ViewerError::Transport(format!("QUIC stream frame body write failed: {e}")))?;
    }
    Ok(())
}

/// Read one length-prefixed reliable message from a QUIC stream.
/// Returns `Ok(None)` cleanly on graceful stream EOF.
pub async fn read_stream_frame(
    recv: &mut RecvStream,
    max_len: usize,
) -> Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    match recv.read_exact(&mut hdr).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => {
            return Err(ViewerError::Transport(format!(
                "QUIC stream frame header read failed: {e}"
            )));
        }
    }
    let frame_type = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > max_len {
        return Err(ViewerError::DataChannel(format!(
            "QUIC stream frame length {len} exceeds channel limit {max_len}"
        )));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        recv.read_exact(&mut body)
            .await
            .map_err(|e| ViewerError::Transport(format!("QUIC stream frame body read failed: {e}")))?;
    }
    Ok(Some((frame_type, body)))
}

/// Parse a 64-hex SHA-256 certificate fingerprint (accepts optional `sha256:` prefix
/// and optional `:` octet separators).
pub fn parse_cert_sha256_hex(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed)
        .trim();
    let compact: String = stripped.chars().filter(|&c| c != ':').collect();
    if compact.len() != 64 {
        return Err(ViewerError::InvalidConfig(format!(
            "quic_cert_sha256 must be 64 hex chars (32 bytes), got {} chars",
            compact.len()
        )));
    }
    let bytes = hex::decode(&compact).map_err(|e| {
        ViewerError::InvalidConfig(format!("invalid quic_cert_sha256 hex digest: {e}"))
    })?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ViewerError::InvalidConfig("quic_cert_sha256 must be 32 bytes".into()))?;
    Ok(arr)
}

/// Compute lowercase 64-hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_der_sha256_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    hex::encode(digest)
}

#[derive(Debug)]
struct CertPinMismatchError;

impl fmt::Display for CertPinMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("peer TLS certificate SHA-256 does not match pinned quic_cert_sha256")
    }
}

impl std::error::Error for CertPinMismatchError {}

#[derive(Debug)]
struct PinnedCertSha256Verifier {
    expected_sha256: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertSha256Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual = Sha256::digest(end_entity.as_ref());
        // Constant-time byte comparison.
        let diff = actual
            .iter()
            .zip(self.expected_sha256.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(CertPinMismatchError)),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Configuration for connecting directly over HarborFabric QUIC (`QuicMediaTransport`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicDirectConfig {
    pub endpoint: SocketAddr,
    pub cert_sha256: String,
    pub server_name: String,
    pub session_id: String,
    pub effective_permissions: Permissions,
    pub audio_enabled: bool,
    pub connect_timeout: Duration,
    /// Optional per-session QUIC authentication token sent as the FIRST frame on
    /// `QuicChannelId::Control` (`{"t":"quic:auth",...}`) BEFORE `rc:keyframe`.
    pub auth_token: Option<RedactedToken>,
}

impl QuicDirectConfig {
    pub fn new(
        endpoint: SocketAddr,
        cert_sha256: impl Into<String>,
        session_id: impl Into<String>,
        effective_permissions: Permissions,
    ) -> Self {
        Self {
            endpoint,
            cert_sha256: cert_sha256.into(),
            server_name: DEFAULT_QUIC_SERVER_NAME.to_string(),
            session_id: session_id.into(),
            effective_permissions,
            audio_enabled: false,
            connect_timeout: DEFAULT_QUIC_CONNECT_TIMEOUT,
            auth_token: None,
        }
    }
}

/// Cancel-safe RAII guard around a QUIC [`SendStream`] during length-prefixed frame
/// transmission: if the write fails OR the surrounding future is cancelled/timed out
/// mid-frame, [`Drop`] resets and retires the stream so subsequent callers can NEVER
/// corrupt wire framing by reusing a partially-written stream.
struct StreamWriteGuard(Option<SendStream>);

impl StreamWriteGuard {
    fn stream_mut(&mut self) -> &mut SendStream {
        self.0.as_mut().expect("stream present while guard active")
    }

    fn commit(mut self) -> SendStream {
        self.0.take().expect("stream present on commit")
    }
}

impl Drop for StreamWriteGuard {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(1u32.into());
        }
    }
}

/// Tracks keys and mouse buttons released on the current (or previously reset) QUIC
/// input stream so that whenever a stream reset discards buffered unread releases,
/// the replacement input stream immediately emits a full reconciliation of all
/// unconfirmed released keys and mouse buttons as its VERY FIRST frames (R4-P1-05).
#[derive(Default)]
struct QuicInputReconcileState {
    released_keys: BTreeSet<u32>,
    released_buttons: BTreeSet<MouseButton>,
}

impl QuicInputReconcileState {
    fn note_sent(&mut self, msg: &InputMsg) {
        match *msg {
            InputMsg::Key {
                code, down: false, ..
            } => {
                self.released_keys.insert(code);
            }
            InputMsg::Key {
                code, down: true, ..
            } => {
                self.released_keys.remove(&code);
            }
            InputMsg::MouseButton {
                btn, down: false, ..
            }
            | InputMsg::MouseRelease { btn } => {
                self.released_buttons.insert(btn);
            }
            InputMsg::MouseButton {
                btn, down: true, ..
            }
            | InputMsg::MousePress { btn, .. } => {
                self.released_buttons.remove(&btn);
            }
            _ => {}
        }
    }

    fn build_reopen_reconcile_msgs(&self, next_msg: &InputMsg) -> Vec<InputMsg> {
        let mut out = Vec::with_capacity(self.released_buttons.len() + self.released_keys.len());
        for &btn in &self.released_buttons {
            let dup = matches!(
                *next_msg,
                InputMsg::MouseRelease { btn: b }
                    | InputMsg::MouseButton {
                        btn: b,
                        down: false,
                        ..
                    } if b == btn
            );
            if !dup {
                out.push(InputMsg::MouseRelease { btn });
            }
        }
        for &code in &self.released_keys {
            let dup = matches!(
                *next_msg,
                InputMsg::Key {
                    code: c,
                    down: false,
                    ..
                } if c == code
            );
            if !dup {
                out.push(InputMsg::Key {
                    code,
                    down: false,
                    mods: 0,
                    seq: None,
                });
            }
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_guarded_stream_frame(
    conn: &Connection,
    channel: QuicChannelId,
    slot: &AsyncMutex<Option<SendStream>>,
    event_tx: &TransportEventTx,
    closed: &AtomicBool,
    reader_cancel: &CancellationToken,
    frame_type: u8,
    payload: &[u8],
    max_len: usize,
) -> Result<()> {
    if closed.load(Ordering::Acquire) {
        return Err(ViewerError::Cancelled);
    }
    let mut locked = slot.lock().await;
    if closed.load(Ordering::Acquire) {
        return Err(ViewerError::Cancelled);
    }
    let stream = match locked.take() {
        Some(s) => s,
        None => {
            // Previous stream was reset/retired after a write timeout, error, or cancellation.
            // Transparently open a fresh channel stream on the still-live QUIC connection so
            // input/control/clipboard NEVER stay permanently disabled while video continues!
            let reopened = tokio::time::timeout(
                QUIC_STREAM_REOPEN_TIMEOUT,
                open_channel_stream(conn, channel),
            )
            .await;
            match reopened {
                Ok(Ok((send, recv))) => {
                    if !reader_cancel.is_cancelled() {
                        spawn_stream_reader(
                            channel,
                            recv,
                            event_tx.clone(),
                            reader_cancel.child_token(),
                        );
                    }
                    send
                }
                Ok(Err(e)) => {
                    if !closed.load(Ordering::Acquire) && !reader_cancel.is_cancelled() {
                        let _ = event_tx
                            .send_reliable(
                                TransportEvent::PeerDisconnected {
                                    state: format!("quic_stream_reopen_failed:{channel:?}: {e}"),
                                },
                                reader_cancel,
                            )
                            .await;
                    }
                    return Err(e);
                }
                Err(_) => {
                    if !closed.load(Ordering::Acquire) && !reader_cancel.is_cancelled() {
                        let _ = event_tx
                            .send_reliable(
                                TransportEvent::PeerDisconnected {
                                    state: format!("quic_stream_reopen_timeout:{channel:?}"),
                                },
                                reader_cancel,
                            )
                            .await;
                    }
                    return Err(ViewerError::Timeout(format!(
                        "reopening QUIC {channel:?} stream timed out after {:?}",
                        QUIC_STREAM_REOPEN_TIMEOUT
                    )));
                }
            }
        }
    };
    let mut guard = StreamWriteGuard(Some(stream));
    write_stream_frame(guard.stream_mut(), frame_type, payload, max_len).await?;
    *locked = Some(guard.commit());
    Ok(())
}

/// HarborFabric QUIC Direct implementation of [`MediaTransport`].
pub struct QuicMediaTransport {
    endpoint: Endpoint,
    conn: Connection,
    event_tx: TransportEventTx,
    closed: Arc<AtomicBool>,
    control_tx: Arc<AsyncMutex<Option<SendStream>>>,
    input_tx: Option<Arc<AsyncMutex<Option<SendStream>>>>,
    /// True once at least one input frame has been committed to the active QUIC input
    /// `SendStream` so `close()` enforces `finish()` + peer `stopped()` drain (R5-P1-03).
    input_stream_dirty: AtomicBool,
    /// Sticky flag set BEFORE extracting the input `SendStream` in `close()` and cleared
    /// ONLY AFTER `send.stopped()` confirms clean peer drain so an interrupted/cancelled
    /// `close()` followed by a second `close()` NEVER falsely returns `Ok(())` (R6-P1-02).
    input_drain_unconfirmed: AtomicBool,
    input_reconcile: Arc<SyncMutex<QuicInputReconcileState>>,
    clipboard_tx: Option<Arc<AsyncMutex<Option<SendStream>>>>,
    files_tx: Option<Arc<AsyncMutex<Option<SendStream>>>>,
    privacy_tx: Option<Arc<AsyncMutex<Option<SendStream>>>>,
    stream_gen_tx: watch::Sender<u64>,
    cancel: CancellationToken,
}

impl QuicMediaTransport {
    /// Dial a HarborFabric QUIC media endpoint with pinned SHA-256 TLS verification,
    /// open permission-scoped reliable streams (`control`, `cursor`, and optionally
    /// `input`, `clipboard`, `files`), and start bounded datagram + stream readers.
    pub async fn connect(
        cfg: QuicDirectConfig,
        event_tx: impl Into<TransportEventTx>,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>> {
        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let event_tx: TransportEventTx = event_tx.into();
        let expected_sha256 = parse_cert_sha256_hex(&cfg.cert_sha256)?;
        let sni = if cfg.server_name.trim().is_empty() {
            DEFAULT_QUIC_SERVER_NAME
        } else {
            cfg.server_name.trim()
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ViewerError::Transport(format!("QUIC TLS 1.3 config failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertSha256Verifier {
                expected_sha256,
                provider,
            }))
            .with_no_client_auth();
        tls_cfg.enable_early_data = false;
        tls_cfg.alpn_protocols = vec![HARBOR_MEDIA_ALPN.to_vec()];

        let quic_crypto = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ViewerError::Transport(format!("QuicClientConfig failed: {e}")))?;
        let mut transport_cfg = TransportConfig::default();
        transport_cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport_cfg.datagram_send_buffer_size(1024 * 1024);
        transport_cfg.keep_alive_interval(Some(Duration::from_secs(5)));
        transport_cfg.max_idle_timeout(Some(
            Duration::from_secs(30)
                .try_into()
                .expect("valid idle timeout"),
        ));

        let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(transport_cfg));

        let bind_addr = match cfg.endpoint.ip() {
            IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            IpAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        let mut endpoint = Endpoint::client(bind_addr)
            .map_err(|e| ViewerError::Transport(format!("bind QUIC client socket failed: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(cfg.endpoint, sni)
            .map_err(|e| ViewerError::Transport(format!("QUIC connect init failed: {e}")))?;

        // Bound the ENTIRE QUIC initialization (TLS handshake + opening all permission-scoped
        // control/input/cursor/clipboard/files streams + initial keyframe request) under ONE
        // single startup deadline and race against cancellation!
        let startup_deadline = tokio::time::Instant::now() + cfg.connect_timeout;
        let init_fut = async {
            let conn = connecting
                .await
                .map_err(|e| ViewerError::Transport(format!("QUIC handshake failed: {e}")))?;

            let (mut control_send, mut control_recv) =
                open_channel_stream(&conn, QuicChannelId::Control).await?;
            // CRITICAL AUTH ORDER: When a per-session `auth_token` is configured, send
            // `{"t":"quic:auth","session_id":"...","auth_token":"..."}` as the VERY FIRST
            // Control frame and wait for `quic:auth-ok` BEFORE sending `rc:keyframe`!
            if let Some(tok) = cfg.auth_token.as_ref().filter(|t| !t.is_empty()) {
                let auth_json = serde_json::to_vec(&serde_json::json!({
                    "t": "quic:auth",
                    "session_id": cfg.session_id,
                    "auth_token": tok.as_str(),
                }))?;
                write_stream_frame(
                    &mut control_send,
                    STREAM_FRAME_TEXT,
                    &auth_json,
                    MAX_QUIC_CONTROL_MSG_BYTES,
                )
                .await?;
                let reply = read_stream_frame(&mut control_recv, MAX_QUIC_CONTROL_MSG_BYTES)
                    .await?
                    .ok_or_else(|| {
                        ViewerError::Transport(
                            "QUIC control stream closed before quic:auth-ok response".into(),
                        )
                    })?;
                if reply.0 != STREAM_FRAME_TEXT {
                    return Err(ViewerError::Transport(
                        "unexpected non-text response to quic:auth".into(),
                    ));
                }
                let val: serde_json::Value = serde_json::from_slice(&reply.1).map_err(|_| {
                    ViewerError::Transport("malformed JSON response to quic:auth".into())
                })?;
                match val.get("t").and_then(|v| v.as_str()) {
                    Some("quic:auth-ok") => {}
                    Some("quic:auth-error") => {
                        let reason = val
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unauthorized");
                        return Err(ViewerError::Transport(format!(
                            "QUIC session authentication rejected: {reason}"
                        )));
                    }
                    other => {
                        return Err(ViewerError::Transport(format!(
                            "unexpected QUIC auth response tag: {other:?}"
                        )));
                    }
                }
            }
            write_stream_frame(
                &mut control_send,
                STREAM_FRAME_TEXT,
                br#"{"t":"rc:keyframe"}"#,
                MAX_QUIC_CONTROL_MSG_BYTES,
            )
            .await?;

            let (_cursor_send, cursor_recv) =
                open_channel_stream(&conn, QuicChannelId::Cursor).await?;

            let input_pair = if cfg.effective_permissions.contains(Permissions::INPUT) {
                Some(open_channel_stream(&conn, QuicChannelId::Input).await?)
            } else {
                None
            };

            let clipboard_pair = if cfg.effective_permissions.contains(Permissions::CLIPBOARD) {
                Some(open_channel_stream(&conn, QuicChannelId::Clipboard).await?)
            } else {
                None
            };

            let files_pair = if cfg.effective_permissions.contains(Permissions::FILES) {
                Some(open_channel_stream(&conn, QuicChannelId::Files).await?)
            } else {
                None
            };

            let privacy_pair = if cfg.effective_permissions.contains(Permissions::PRIVACY) {
                Some(open_channel_stream(&conn, QuicChannelId::Privacy).await?)
            } else {
                None
            };

            Ok::<_, ViewerError>((
                conn,
                control_send,
                control_recv,
                cursor_recv,
                input_pair,
                clipboard_pair,
                files_pair,
                privacy_pair,
            ))
        };

        let (
            conn,
            control_send,
            control_recv,
            cursor_recv,
            input_pair,
            clipboard_pair,
            files_pair,
            privacy_pair,
        ) = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                endpoint.close(0u32.into(), b"cancelled");
                return Err(ViewerError::Cancelled);
            }
            res = tokio::time::timeout_at(startup_deadline, init_fut) => match res {
                Ok(Ok(parts)) => parts,
                Ok(Err(e)) => {
                    endpoint.close(0u32.into(), b"init-error");
                    return Err(e);
                }
                Err(_) => {
                    endpoint.close(0u32.into(), b"init-timeout");
                    return Err(ViewerError::Timeout(format!(
                        "QUIC direct startup (handshake + stream init) to {} timed out after {:?}",
                        cfg.endpoint, cfg.connect_timeout
                    )));
                }
            }
        };

        let closed = Arc::new(AtomicBool::new(false));
        let control_tx = Arc::new(AsyncMutex::new(Some(control_send)));
        spawn_stream_reader(
            QuicChannelId::Control,
            control_recv,
            event_tx.clone(),
            cancel.child_token(),
        );
        spawn_stream_reader(
            QuicChannelId::Cursor,
            cursor_recv,
            event_tx.clone(),
            cancel.child_token(),
        );

        let input_tx = input_pair.map(|(send, recv)| {
            spawn_stream_reader(
                QuicChannelId::Input,
                recv,
                event_tx.clone(),
                cancel.child_token(),
            );
            Arc::new(AsyncMutex::new(Some(send)))
        });

        let clipboard_tx = clipboard_pair.map(|(send, recv)| {
            spawn_stream_reader(
                QuicChannelId::Clipboard,
                recv,
                event_tx.clone(),
                cancel.child_token(),
            );
            Arc::new(AsyncMutex::new(Some(send)))
        });

        let files_tx = files_pair.map(|(send, recv)| {
            spawn_stream_reader(
                QuicChannelId::Files,
                recv,
                event_tx.clone(),
                cancel.child_token(),
            );
            Arc::new(AsyncMutex::new(Some(send)))
        });

        let privacy_tx = privacy_pair.map(|(send, recv)| {
            spawn_stream_reader(
                QuicChannelId::Privacy,
                recv,
                event_tx.clone(),
                cancel.child_token(),
            );
            Arc::new(AsyncMutex::new(Some(send)))
        });

        // Spawn single bounded keyframe recovery worker + unreliable media datagram reader
        // with inter-frame continuity, `(kind, frame_seq)` isolation, and `stream_gen` reset.
        let (stream_gen_tx, stream_gen_rx) = watch::channel(0u64);
        let kf_recovery_tx = spawn_quic_keyframe_recovery_writer(
            conn.clone(),
            control_tx.clone(),
            event_tx.clone(),
            closed.clone(),
            cancel.child_token(),
        );
        spawn_datagram_reader(
            conn.clone(),
            kf_recovery_tx,
            event_tx.clone(),
            stream_gen_rx,
            cancel.child_token(),
        );
        // Spawn peer-initiated bidirectional stream acceptor loop.
        spawn_peer_stream_acceptor(
            conn.clone(),
            cfg.effective_permissions,
            event_tx.clone(),
            cancel.child_token(),
        );
        // Spawn connection close watcher (reliable delivery so disconnect can NEVER be lost!).
        {
            let conn_watch = conn.clone();
            let ev_tx = event_tx.clone();
            let c = cancel.child_token();
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = c.cancelled() => {}
                    reason = conn_watch.closed() => {
                        let _ = ev_tx
                            .send_reliable(
                                TransportEvent::PeerDisconnected {
                                    state: format!("quic_closed: {reason}"),
                                },
                                &c,
                            )
                            .await;
                    }
                }
            });
        }

        let _ = event_tx
            .send_reliable(TransportEvent::PeerConnected, &cancel)
            .await;
        info!(
            session_id = %cfg.session_id,
            endpoint = %cfg.endpoint,
            max_dgram = ?conn.max_datagram_size(),
            "HarborFabric QUIC direct media transport connected"
        );

        Ok(Arc::new(Self {
            endpoint,
            conn,
            event_tx,
            closed,
            control_tx,
            input_tx,
            input_stream_dirty: AtomicBool::new(false),
            input_drain_unconfirmed: AtomicBool::new(false),
            input_reconcile: Arc::new(SyncMutex::new(QuicInputReconcileState::default())),
            clipboard_tx,
            files_tx,
            privacy_tx,
            stream_gen_tx,
            cancel,
        }))
    }

    /// Current path RTT measured natively by QUIC in milliseconds.
    pub fn quic_rtt_ms(&self) -> f64 {
        self.conn.rtt().as_secs_f64() * 1000.0
    }

    /// Current negotiated QUIC max datagram size on this path.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    /// Send a raw binary payload on the reliable `"files"` stream (if `Permissions::FILES`).
    pub async fn send_files_binary(&self, data: &[u8]) -> Result<()> {
        let Some(tx) = self.files_tx.as_ref() else {
            return Err(ViewerError::DataChannel("QUIC files stream not permitted".into()));
        };
        for chunk in data.chunks(MAX_QUIC_BULK_MSG_BYTES) {
            write_guarded_stream_frame(
                &self.conn,
                QuicChannelId::Files,
                tx,
                &self.event_tx,
                &self.closed,
                &self.cancel,
                STREAM_FRAME_BINARY,
                chunk,
                MAX_QUIC_BULK_MSG_BYTES,
            )
            .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl MediaTransport for QuicMediaTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::HarborFabricQuic
    }

    fn rtt_ms(&self) -> Option<f64> {
        Some(self.quic_rtt_ms())
    }

    async fn send_control(&self, msg: &ControlOutMsg) -> Result<()> {
        let json = msg.to_wire_json()?;
        write_guarded_stream_frame(
            &self.conn,
            QuicChannelId::Control,
            &self.control_tx,
            &self.event_tx,
            &self.closed,
            &self.cancel,
            STREAM_FRAME_TEXT,
            json.as_bytes(),
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
    }

    async fn send_privacy(&self, msg: &PrivacyOutMsg) -> Result<()> {
        let json = msg.to_wire_json()?;
        let Some(tx) = self.privacy_tx.as_ref() else {
            return Err(ViewerError::DataChannel(
                "QUIC privacy stream not permitted".into(),
            ));
        };
        write_guarded_stream_frame(
            &self.conn,
            QuicChannelId::Privacy,
            tx,
            &self.event_tx,
            &self.closed,
            &self.cancel,
            STREAM_FRAME_TEXT,
            json.as_bytes(),
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await
    }

    async fn send_files_frame(
        &self,
        frame: FilesWireFrame,
        cancel: &CancellationToken,
    ) -> Result<()> {
        if self.cancel.is_cancelled() || cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let Some(tx) = self.files_tx.as_ref() else {
            return Err(ViewerError::DataChannel(
                "QUIC files stream not permitted".into(),
            ));
        };
        match frame {
            FilesWireFrame::TextJson(txt) => {
                validate_files_control_json(&txt)?;
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                    res = write_guarded_stream_frame(
                        &self.conn,
                        QuicChannelId::Files,
                        tx,
                        &self.event_tx,
                        &self.closed,
                        &self.cancel,
                        STREAM_FRAME_TEXT,
                        txt.as_bytes(),
                        MAX_QUIC_CONTROL_MSG_BYTES,
                    ) => res,
                }
            }
            FilesWireFrame::Binary(bin) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Err(ViewerError::Cancelled),
                    res = self.send_files_binary(&bin) => res,
                }
            }
        }
    }

    fn on_stream_gen_change(&self, stream_gen: u64) {
        let _ = self.stream_gen_tx.send(stream_gen);
    }

    async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
        let json = serialize_input_msg(msg, caps)?;
        let Some(tx) = self.input_tx.as_ref() else {
            return Err(ViewerError::DataChannel("QUIC input stream not permitted".into()));
        };
        // Acquire the input stream mutex once so reconcile snapshot, stream reopen prefix,
        // frame write, and state update execute in strict linearizable order (R4-P1-05)!
        if self.closed.load(Ordering::Acquire) {
            return Err(ViewerError::Cancelled);
        }
        let mut locked = tx.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(ViewerError::Cancelled);
        }
        let mut reopened_stream = false;
        let stream = match locked.take() {
            Some(s) => s,
            None => {
                let reopened = tokio::time::timeout(
                    QUIC_STREAM_REOPEN_TIMEOUT,
                    open_channel_stream(&self.conn, QuicChannelId::Input),
                )
                .await;
                match reopened {
                    Ok(Ok((send, recv))) => {
                        if !self.cancel.is_cancelled() {
                            spawn_stream_reader(
                                QuicChannelId::Input,
                                recv,
                                self.event_tx.clone(),
                                self.cancel.child_token(),
                            );
                        }
                        reopened_stream = true;
                        send
                    }
                    Ok(Err(e)) => {
                        if !self.closed.load(Ordering::Acquire) && !self.cancel.is_cancelled() {
                            let _ = self
                                .event_tx
                                .send_reliable(
                                    TransportEvent::PeerDisconnected {
                                        state: format!("quic_stream_reopen_failed:Input: {e}"),
                                    },
                                    &self.cancel,
                                )
                                .await;
                        }
                        return Err(e);
                    }
                    Err(_) => {
                        if !self.closed.load(Ordering::Acquire) && !self.cancel.is_cancelled() {
                            let _ = self
                                .event_tx
                                .send_reliable(
                                    TransportEvent::PeerDisconnected {
                                        state: "quic_stream_reopen_timeout:Input".to_string(),
                                    },
                                    &self.cancel,
                                )
                                .await;
                        }
                        return Err(ViewerError::Timeout(format!(
                            "reopening QUIC Input stream timed out after {:?}",
                            QUIC_STREAM_REOPEN_TIMEOUT
                        )));
                    }
                }
            }
        };

        let mut guard = StreamWriteGuard(Some(stream));
        if reopened_stream {
            // Emit ALL unconfirmed released mouse buttons & keys as the VERY FIRST frames on
            // the replacement stream so a reset stream with unread buffered releases can NEVER
            // leave a remote key or mouse button stuck!
            let reconcile_msgs = self.input_reconcile.lock().build_reopen_reconcile_msgs(msg);
            for rec in reconcile_msgs {
                let rec_json = serialize_input_msg(&rec, caps)?;
                write_stream_frame(
                    guard.stream_mut(),
                    STREAM_FRAME_TEXT,
                    rec_json.as_bytes(),
                    MAX_QUIC_CONTROL_MSG_BYTES,
                )
                .await?;
            }
        }
        write_stream_frame(
            guard.stream_mut(),
            STREAM_FRAME_TEXT,
            json.as_bytes(),
            MAX_QUIC_CONTROL_MSG_BYTES,
        )
        .await?;
        *locked = Some(guard.commit());
        self.input_stream_dirty.store(true, Ordering::Release);
        self.input_reconcile.lock().note_sent(msg);
        Ok(())
    }

    async fn send_clipboard_text(&self, text: &str, id: &str) -> Result<()> {
        let frames = encode_clipboard_write(text, id)?;
        for frame in frames {
            self.send_clipboard_frame(frame).await?;
        }
        Ok(())
    }

    async fn send_clipboard_frame(&self, frame: ClipboardWireFrame) -> Result<()> {
        validate_clipboard_wire_frame(&frame)?;
        let Some(tx) = self.clipboard_tx.as_ref() else {
            return Err(ViewerError::DataChannel(
                "QUIC clipboard stream not permitted".into(),
            ));
        };
        match frame {
            ClipboardWireFrame::TextJson(txt) => {
                write_guarded_stream_frame(
                    &self.conn,
                    QuicChannelId::Clipboard,
                    tx,
                    &self.event_tx,
                    &self.closed,
                    &self.cancel,
                    STREAM_FRAME_TEXT,
                    txt.as_bytes(),
                    CLIPBOARD_CHUNK_BYTES,
                )
                .await
            }
            ClipboardWireFrame::Binary(bin) => {
                write_guarded_stream_frame(
                    &self.conn,
                    QuicChannelId::Clipboard,
                    tx,
                    &self.event_tx,
                    &self.closed,
                    &self.cancel,
                    STREAM_FRAME_BINARY,
                    &bin,
                    CLIPBOARD_CHUNK_BYTES,
                )
                .await
            }
        }
    }

    async fn request_keyframe(&self) -> Result<()> {
        self.send_control(&ControlOutMsg::Keyframe).await
    }

    async fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();

        // R5-P1-03 & R6-P1-02: Whenever input frames/releases have been committed to the
        // active QUIC input `SendStream` (or a prior close attempt was interrupted before
        // confirming drain), mark `input_drain_unconfirmed = true` BEFORE `locked.take()`
        // and clear it ONLY AFTER `send.stopped()` succeeds cleanly (`Ok(None)`). If a
        // cancelled replacement close drops the extracted `SendStream`, the subsequent
        // bounded shutdown `close()` sees `input_drain_unconfirmed == true` and returns
        // `Err(...)` instead of falsely returning `Ok(())`!
        let mut drain_err: Option<ViewerError> = None;
        let need_drain = self.input_stream_dirty.load(Ordering::Acquire)
            || self.input_drain_unconfirmed.load(Ordering::Acquire);
        if need_drain {
            self.input_drain_unconfirmed.store(true, Ordering::Release);
            if let Some(input_slot) = self.input_tx.as_ref() {
                let drain_deadline =
                    tokio::time::Instant::now() + QUIC_INPUT_CLOSE_DRAIN_TIMEOUT;
                match tokio::time::timeout_at(drain_deadline, input_slot.lock()).await {
                    Ok(mut locked) => {
                        if let Some(mut send) = locked.take() {
                            match send.finish() {
                                Ok(()) => {
                                    match tokio::time::timeout_at(drain_deadline, send.stopped())
                                        .await
                                    {
                                        Ok(Ok(None)) => {
                                            self.input_stream_dirty.store(false, Ordering::Release);
                                            self.input_drain_unconfirmed
                                                .store(false, Ordering::Release);
                                        }
                                        Ok(Ok(Some(code))) => {
                                            drain_err = Some(ViewerError::Transport(format!(
                                                "peer stopped QUIC input stream before shutdown drain completed (code={code})"
                                            )));
                                        }
                                        Ok(Err(e)) => {
                                            drain_err = Some(ViewerError::Transport(format!(
                                                "QUIC input stream lost before shutdown drain completed: {e}"
                                            )));
                                        }
                                        Err(_) => {
                                            drain_err = Some(ViewerError::Timeout(format!(
                                                "QUIC input stream did not drain to peer within {:?}",
                                                QUIC_INPUT_CLOSE_DRAIN_TIMEOUT
                                            )));
                                        }
                                    }
                                }
                                Err(e) => {
                                    drain_err = Some(ViewerError::Transport(format!(
                                        "QUIC input stream finish failed during shutdown: {e}"
                                    )));
                                }
                            }
                        } else {
                            drain_err = Some(ViewerError::Transport(
                                "QUIC input stream drain unconfirmed (stream already removed by interrupted/failed close or reset)".into(),
                            ));
                        }
                    }
                    Err(_) => {
                        drain_err = Some(ViewerError::Timeout(format!(
                            "timed out acquiring QUIC input stream lock for shutdown drain after {:?}",
                            QUIC_INPUT_CLOSE_DRAIN_TIMEOUT
                        )));
                    }
                }
            } else {
                drain_err = Some(ViewerError::Transport(
                    "QUIC input stream absent while input drain unconfirmed".into(),
                ));
            }
        }

        self.conn.close(0u32.into(), b"viewer-close");
        self.endpoint.close(0u32.into(), b"viewer-close");
        match drain_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

async fn open_channel_stream(
    conn: &Connection,
    channel: QuicChannelId,
) -> Result<(SendStream, RecvStream)> {
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| ViewerError::Transport(format!("open QUIC {channel:?} stream failed: {e}")))?;
    let mut guard = StreamWriteGuard(Some(send));
    write_channel_header(guard.stream_mut(), channel).await?;
    Ok((guard.commit(), recv))
}

fn spawn_quic_keyframe_recovery_writer(
    conn: Connection,
    control_tx: Arc<AsyncMutex<Option<SendStream>>>,
    event_tx: TransportEventTx,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> mpsc::Sender<()> {
    let (tx, mut rx) = mpsc::channel::<()>(4);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                next = rx.recv() => {
                    if next.is_none() {
                        break;
                    }
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::timeout(
                    QUIC_RECOVERY_WRITE_TIMEOUT,
                    write_guarded_stream_frame(
                        &conn,
                        QuicChannelId::Control,
                        &control_tx,
                        &event_tx,
                        &closed,
                        &cancel,
                        STREAM_FRAME_TEXT,
                        br#"{"t":"rc:keyframe"}"#,
                        MAX_QUIC_CONTROL_MSG_BYTES,
                    ),
                ) => {}
            }
        }
    });
    tx
}

fn spawn_datagram_reader(
    conn: Connection,
    kf_recovery_tx: mpsc::Sender<()>,
    event_tx: TransportEventTx,
    mut stream_gen_rx: watch::Receiver<u64>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let mut reasm = QuicMediaDatagramReassembler::new();
        let mut recovery = NonRtpVideoRecovery::new();
        let mut gen_watch_open = true;
        loop {
            let dgram = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                changed = stream_gen_rx.changed(), if gen_watch_open => {
                    match changed {
                        Ok(()) => {
                            let new_gen = *stream_gen_rx.borrow_and_update();
                            reasm.reset_video_for_stream_gen(new_gen);
                            recovery = NonRtpVideoRecovery::new();
                        }
                        Err(_) => {
                            gen_watch_open = false;
                        }
                    }
                    continue;
                }
                res = conn.read_datagram() => match res {
                    Ok(d) => d,
                    Err(e) => {
                        trace!(%e, "QUIC datagram loop ended");
                        if !cancel.is_cancelled() {
                            let _ = event_tx
                                .send_reliable(
                                    TransportEvent::VideoTrackEnded {
                                        reason: format!("quic_datagram_ended: {e}"),
                                    },
                                    &cancel,
                                )
                                .await;
                        }
                        break;
                    }
                }
            };
            let now = Instant::now();
            match reasm.push_datagram_checked_at(&dgram, now) {
                Ok(outcome) => {
                    if outcome.video_discontinuity && recovery.on_continuity_loss(now) {
                        let _ = kf_recovery_tx.try_send(());
                    }
                    if let Some(frame) = outcome.frame {
                        match frame.kind {
                            QuicMediaKind::VideoBytes => {
                                if let Ok(mut vb) = parse_video_bytes_frame(&frame.payload) {
                                    let is_tiles = vb.is_lossless_tiles();
                                    let is_kf = vb.is_keyframe();
                                    // R5-P1-06: Preserve shared datagram `frame_seq` on lossless
                                    // tiles so contiguous `IDR 10 -> tile 11 -> P12` delivers P12
                                    // cleanly while `IDR 10 -> lost P11 -> tile 12 -> P13` arms
                                    // IDR gating immediately AT tile 12!
                                    let video_seq = Some(frame.frame_seq);
                                    vb.frame_seq = video_seq;
                                    let (alive, req_kf) = recovery.dispatch_video_event(
                                        TransportEvent::VideoBytesFrame(vb),
                                        is_kf,
                                        is_tiles,
                                        video_seq,
                                        &event_tx,
                                        now,
                                    );
                                    if !alive {
                                        break;
                                    }
                                    if req_kf {
                                        let _ = kf_recovery_tx.try_send(());
                                    }
                                }
                            }
                            QuicMediaKind::H264AccessUnit => {
                                let is_kf = (frame.flags & FLAG_KEYFRAME) != 0;
                                let (alive, req_kf) = recovery.dispatch_video_event(
                                    TransportEvent::H264AccessUnit {
                                        annexb: frame.payload,
                                        pts_us: frame.pts_us,
                                        is_keyframe: is_kf,
                                        frame_seq: Some(frame.frame_seq),
                                    },
                                    is_kf,
                                    false,
                                    Some(frame.frame_seq),
                                    &event_tx,
                                    now,
                                );
                                if !alive {
                                    break;
                                }
                                if req_kf {
                                    let _ = kf_recovery_tx.try_send(());
                                }
                            }
                            QuicMediaKind::OpusAudio => {
                                let audio_pkt = OpusAudioPacket {
                                    seq: AudioPacketSeq::Quic(frame.frame_seq),
                                    pts_us: frame.pts_us,
                                    payload: frame.payload,
                                };
                                let _ = event_tx.try_send_audio(audio_pkt);
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!(%e, "dropped malformed QUIC media datagram");
                }
            }
        }
    });
}

fn spawn_stream_reader(
    channel: QuicChannelId,
    mut recv: RecvStream,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let max_len = channel.max_frame_bytes();
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = read_stream_frame(&mut recv, max_len) => res,
            };
            match next {
                Ok(Some((frame_type, body))) => {
                    if !dispatch_channel_payload(channel, frame_type, body, &event_tx, &cancel).await {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    trace!(?channel, %e, "QUIC stream reader ended");
                    break;
                }
            }
        }
    });
}

fn spawn_peer_stream_acceptor(
    conn: Connection,
    perms: Permissions,
    event_tx: TransportEventTx,
    cancel: CancellationToken,
) {
    let tag_permits = Arc::new(Semaphore::new(MAX_PENDING_PEER_STREAM_TAGS));
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = conn.accept_bi() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                }
            };
            let (_send, mut recv) = accepted;
            let Ok(permit) = tag_permits.clone().try_acquire_owned() else {
                debug!("dropping peer-initiated QUIC stream: pending tag-read limit reached");
                continue;
            };
            let ev_tx = event_tx.clone();
            let child_cancel = cancel.child_token();
            tokio::spawn(async move {
                let mut tag = [0u8; 1];
                let read_res = tokio::select! {
                    biased;
                    _ = child_cancel.cancelled() => return,
                    res = tokio::time::timeout(
                        QUIC_PEER_STREAM_TAG_TIMEOUT,
                        recv.read_exact(&mut tag),
                    ) => res,
                };
                drop(permit);
                if !matches!(read_res, Ok(Ok(()))) {
                    return;
                }
                let Some(channel) = QuicChannelId::from_byte(tag[0]) else {
                    return;
                };
                let allowed = match channel {
                    QuicChannelId::Control | QuicChannelId::Cursor => true,
                    QuicChannelId::Input => perms.contains(Permissions::INPUT),
                    QuicChannelId::Clipboard => perms.contains(Permissions::CLIPBOARD),
                    QuicChannelId::Files => perms.contains(Permissions::FILES),
                    QuicChannelId::Privacy => perms.contains(Permissions::PRIVACY),
                };
                if !allowed {
                    return;
                }
                spawn_stream_reader(channel, recv, ev_tx, child_cancel);
            });
        }
    });
}

async fn dispatch_channel_payload(
    channel: QuicChannelId,
    frame_type: u8,
    body: Vec<u8>,
    event_tx: &TransportEventTx,
    cancel: &CancellationToken,
) -> bool {
    match channel {
        QuicChannelId::Control => {
            if frame_type == STREAM_FRAME_TEXT
                && let Ok(txt) = std::str::from_utf8(&body)
                && let Ok(parsed) = parse_control_in_msg(txt)
            {
                return event_tx
                    .send_reliable(TransportEvent::Control(parsed), cancel)
                    .await;
            }
            true
        }
        QuicChannelId::Cursor => {
            if frame_type == STREAM_FRAME_TEXT
                && let Ok(txt) = std::str::from_utf8(&body)
                && let Ok(parsed) = parse_cursor_msg(txt)
            {
                return !matches!(
                    event_tx.try_send_media(TransportEvent::Cursor(parsed)),
                    Err(mpsc::error::TrySendError::Closed(_))
                );
            }
            true
        }
        QuicChannelId::Clipboard => {
            let is_string = frame_type == STREAM_FRAME_TEXT;
            match parse_inbound_clipboard_wire(is_string, &body) {
                Ok(ev) => event_tx.send_reliable(ev, cancel).await,
                Err(e) => {
                    debug!(%e, "dropped invalid or oversized inbound QUIC clipboard frame");
                    true
                }
            }
        }
        QuicChannelId::Files => {
            event_tx
                .send_reliable(TransportEvent::Files(body), cancel)
                .await
        }
        QuicChannelId::Privacy => {
            if frame_type == STREAM_FRAME_TEXT
                && let Ok(txt) = std::str::from_utf8(&body)
                && let Ok(parsed) = parse_privacy_state_msg(txt)
            {
                return event_tx
                    .send_reliable(TransportEvent::Privacy(parsed), cancel)
                    .await;
            }
            true
        }
        QuicChannelId::Input => true,
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Dual-Transport Orchestrator (`AutoMediaTransport`: QUIC Direct -> WebRTC)
// ────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
enum ActiveMediaTransport {
    Quic(Arc<QuicMediaTransport>),
    WebRtc(Arc<WebRtcMediaTransport>),
    Custom(Arc<dyn MediaTransport>),
}

/// Dual-transport orchestrator trying [`QuicMediaTransport`] first when a direct
/// HarborFabric QUIC endpoint + pinned SHA-256 fingerprint are supplied, and
/// automatically falling back to [`WebRtcMediaTransport`] both on initial startup
/// timeout/failure AND on mid-session QUIC disconnect in [`PreferredMediaTransport::Auto`]
/// mode (while preserving fail-closed error semantics for forced [`PreferredMediaTransport::QuicDirect`]).
pub struct AutoMediaTransport {
    preferred: PreferredMediaTransport,
    active: SyncMutex<ActiveMediaTransport>,
    active_gen: AtomicU64,
    fallback_reason: SyncMutex<Option<String>>,
}

impl AutoMediaTransport {
    /// Current monotonic active transport generation inside this wrapper (incremented on
    /// every runtime QUIC -> WebRTC fallback so in-flight file uploads fail closed instead
    /// of sending orphan binary chunks onto a fresh transport without `files:begin`).
    pub fn active_generation(&self) -> u64 {
        self.active_gen.load(Ordering::Acquire)
    }

    /// Send a `"files"` wire frame ONLY if this wrapper's active transport generation still
    /// matches `expected_inner_gen` (atomically verified under `self.active` lock).
    pub async fn send_files_frame_pinned(
        &self,
        expected_inner_gen: u64,
        frame: FilesWireFrame,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let active = {
            let guard = self.active.lock();
            if self.active_gen.load(Ordering::Acquire) != expected_inner_gen {
                return Err(ViewerError::Transport(
                    "media transport replaced during active file transfer".into(),
                ));
            }
            guard.clone()
        };
        match active {
            ActiveMediaTransport::Quic(q) => q.send_files_frame(frame, cancel).await,
            ActiveMediaTransport::WebRtc(w) => w.send_files_frame(frame, cancel).await,
            ActiveMediaTransport::Custom(c) => c.send_files_frame(frame, cancel).await,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_custom_for_tests(custom: Arc<dyn MediaTransport>) -> Self {
        Self {
            preferred: PreferredMediaTransport::WebRtc,
            active: SyncMutex::new(ActiveMediaTransport::Custom(custom)),
            active_gen: AtomicU64::new(1),
            fallback_reason: SyncMutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn swap_custom_for_tests(&self, custom: Arc<dyn MediaTransport>) {
        let mut guard = self.active.lock();
        *guard = ActiveMediaTransport::Custom(custom);
        self.active_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Race WebRTC offer creation against cancellation and a strict offer timeout.
    async fn create_webrtc_bounded(
        webrtc_cfg: WebRtcTransportConfig,
        ice_servers: &[IceServer],
        ws_out_tx: mpsc::Sender<String>,
        event_tx: TransportEventTx,
        cancel: CancellationToken,
    ) -> Result<Arc<WebRtcMediaTransport>> {
        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let peer_cancel = cancel.child_token();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                peer_cancel.cancel();
                Err(ViewerError::Cancelled)
            }
            res = tokio::time::timeout(
                DEFAULT_WEBRTC_OFFER_TIMEOUT,
                WebRtcMediaTransport::create_and_send_offer(
                    webrtc_cfg,
                    ice_servers,
                    ws_out_tx,
                    event_tx,
                    peer_cancel.clone(),
                ),
            ) => match res {
                Ok(Ok(wrtc)) => Ok(wrtc),
                Ok(Err(e)) => {
                    peer_cancel.cancel();
                    Err(e)
                }
                Err(_) => {
                    peer_cancel.cancel();
                    Err(ViewerError::Timeout(format!(
                        "WebRTC offer initialization timed out after {:?}",
                        DEFAULT_WEBRTC_OFFER_TIMEOUT
                    )))
                }
            }
        }
    }

    /// Production entry point coordinating [`QuicMediaTransport`] and
    /// [`WebRtcMediaTransport::create_and_send_offer`].
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_auto(
        preferred: PreferredMediaTransport,
        quic_cfg: Option<QuicDirectConfig>,
        webrtc_cfg: WebRtcTransportConfig,
        ice_servers: &[IceServer],
        ws_out_tx: mpsc::Sender<String>,
        event_tx: impl Into<TransportEventTx>,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>> {
        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let event_tx: TransportEventTx = event_tx.into();
        match preferred {
            PreferredMediaTransport::WebRtc => {
                let wrtc = Self::create_webrtc_bounded(
                    webrtc_cfg,
                    ice_servers,
                    ws_out_tx,
                    event_tx,
                    cancel,
                )
                .await?;
                Ok(Arc::new(Self {
                    preferred,
                    active: SyncMutex::new(ActiveMediaTransport::WebRtc(wrtc)),
                    active_gen: AtomicU64::new(1),
                    fallback_reason: SyncMutex::new(None),
                }))
            }
            PreferredMediaTransport::QuicDirect => {
                let Some(qcfg) = quic_cfg else {
                    return Err(ViewerError::InvalidConfig(
                        "preferred_transport=quic_direct requires quic_endpoint and quic_cert_sha256"
                            .into(),
                    ));
                };
                let quic = QuicMediaTransport::connect(qcfg, event_tx, cancel).await?;
                Ok(Arc::new(Self {
                    preferred,
                    active: SyncMutex::new(ActiveMediaTransport::Quic(quic)),
                    active_gen: AtomicU64::new(1),
                    fallback_reason: SyncMutex::new(None),
                }))
            }
            PreferredMediaTransport::Auto => {
                let mut fallback_reason = None;
                if let Some(qcfg) = quic_cfg {
                    match QuicMediaTransport::connect(qcfg, event_tx.clone(), cancel.child_token())
                        .await
                    {
                        Ok(quic) => {
                            return Ok(Arc::new(Self {
                                preferred,
                                active: SyncMutex::new(ActiveMediaTransport::Quic(quic)),
                                active_gen: AtomicU64::new(1),
                                fallback_reason: SyncMutex::new(None),
                            }));
                        }
                        Err(ViewerError::Cancelled) => return Err(ViewerError::Cancelled),
                        Err(_) if cancel.is_cancelled() => return Err(ViewerError::Cancelled),
                        Err(e) => {
                            warn!(
                                %e,
                                "HarborFabric QUIC direct failed/timed out; falling back seamlessly to WebRTC"
                            );
                            fallback_reason = Some(e.to_string());
                        }
                    }
                }
                if cancel.is_cancelled() {
                    return Err(ViewerError::Cancelled);
                }
                let wrtc = Self::create_webrtc_bounded(
                    webrtc_cfg,
                    ice_servers,
                    ws_out_tx,
                    event_tx,
                    cancel,
                )
                .await?;
                Ok(Arc::new(Self {
                    preferred,
                    active: SyncMutex::new(ActiveMediaTransport::WebRtc(wrtc)),
                    active_gen: AtomicU64::new(1),
                    fallback_reason: SyncMutex::new(fallback_reason),
                }))
            }
        }
    }

    /// Generic orchestrator accepting an async fallback transport factory (ideal for
    /// custom WebRTC wiring and deterministic fallback verification).
    pub async fn connect_with_fallback<F, Fut>(
        preferred: PreferredMediaTransport,
        quic_cfg: Option<QuicDirectConfig>,
        event_tx: impl Into<TransportEventTx>,
        cancel: CancellationToken,
        fallback_factory: F,
    ) -> Result<Arc<Self>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<dyn MediaTransport>>>,
    {
        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let event_tx: TransportEventTx = event_tx.into();
        match preferred {
            PreferredMediaTransport::WebRtc => {
                let fb = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
                    res = fallback_factory() => res?,
                };
                Ok(Arc::new(Self {
                    preferred,
                    active: SyncMutex::new(ActiveMediaTransport::Custom(fb)),
                    active_gen: AtomicU64::new(1),
                    fallback_reason: SyncMutex::new(None),
                }))
            }
            PreferredMediaTransport::QuicDirect => {
                let Some(qcfg) = quic_cfg else {
                    return Err(ViewerError::InvalidConfig(
                        "preferred_transport=quic_direct requires quic_endpoint and quic_cert_sha256"
                            .into(),
                    ));
                };
                let quic = QuicMediaTransport::connect(qcfg, event_tx, cancel).await?;
                Ok(Arc::new(Self {
                    preferred,
                    active: SyncMutex::new(ActiveMediaTransport::Quic(quic)),
                    active_gen: AtomicU64::new(1),
                    fallback_reason: SyncMutex::new(None),
                }))
            }
            PreferredMediaTransport::Auto => {
                let mut fallback_reason = None;
                if let Some(qcfg) = quic_cfg {
                    match QuicMediaTransport::connect(qcfg, event_tx, cancel.child_token()).await {
                        Ok(quic) => {
                            return Ok(Arc::new(Self {
                                preferred,
                                active: SyncMutex::new(ActiveMediaTransport::Quic(quic)),
                                active_gen: AtomicU64::new(1),
                                fallback_reason: SyncMutex::new(None),
                            }));
                        }
                        Err(ViewerError::Cancelled) => return Err(ViewerError::Cancelled),
                        Err(_) if cancel.is_cancelled() => return Err(ViewerError::Cancelled),
                        Err(e) => {
                            fallback_reason = Some(e.to_string());
                        }
                    }
                }
                if cancel.is_cancelled() {
                    return Err(ViewerError::Cancelled);
                }
                let fb = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
                    res = fallback_factory() => res?,
                };
                Ok(Arc::new(Self {
                    preferred,
                    active: SyncMutex::new(ActiveMediaTransport::Custom(fb)),
                    active_gen: AtomicU64::new(1),
                    fallback_reason: SyncMutex::new(fallback_reason),
                }))
            }
        }
    }

    /// Perform a runtime fallback transition from an established QUIC session to WebRTC
    /// when `preferred == PreferredMediaTransport::Auto`.
    ///
    /// Fails closed (without invoking WebRTC) if `preferred == PreferredMediaTransport::QuicDirect`.
    #[allow(clippy::too_many_arguments)]
    pub async fn transition_to_webrtc_fallback(
        &self,
        reason: impl Into<String>,
        webrtc_cfg: WebRtcTransportConfig,
        ice_servers: &[IceServer],
        ws_out_tx: mpsc::Sender<String>,
        event_tx: impl Into<TransportEventTx>,
        cancel: CancellationToken,
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let reason = reason.into();
        if self.preferred == PreferredMediaTransport::QuicDirect {
            return Err(ViewerError::Transport(format!(
                "QUIC direct dropped ({reason}); runtime fallback disabled in quic_direct mode"
            )));
        }
        let previous = self.active.lock().clone();
        // R6-P1-03: During runtime fallback after an unexpected disconnection, closing the
        // already-dead transport (e.g. QUIC input stream drain failure) MUST NOT abort the
        // WebRTC fallback transition! Only honor explicit cancellation; log any close error
        // and proceed cleanly into constructing & starting WebRTC.
        match Self::close_active_bounded(&previous, &cancel).await {
            Ok(()) => {}
            Err(ViewerError::Cancelled) => return Err(ViewerError::Cancelled),
            Err(_) if cancel.is_cancelled() => return Err(ViewerError::Cancelled),
            Err(e) => {
                warn!(
                    %e,
                    fallback_reason = %reason,
                    "closing disconnected/failed transport returned error during WebRTC fallback; proceeding with fallback"
                );
            }
        }

        let wrtc = Self::create_webrtc_bounded(
            webrtc_cfg,
            ice_servers,
            ws_out_tx,
            event_tx.into(),
            cancel,
        )
        .await?;
        {
            let mut active = self.active.lock();
            *active = ActiveMediaTransport::WebRtc(wrtc);
            self.active_gen.fetch_add(1, Ordering::AcqRel);
        }
        *self.fallback_reason.lock() = Some(reason);
        Ok(())
    }

    /// Generic runtime fallback transition (for custom fallback transports and tests).
    ///
    /// Fails closed without invoking `fallback_factory` when `preferred == QuicDirect`.
    pub async fn transition_to_fallback<F, Fut>(
        &self,
        reason: impl Into<String>,
        fallback_factory: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<dyn MediaTransport>>>,
    {
        self.transition_to_fallback_cancelable(reason, CancellationToken::new(), fallback_factory)
            .await
    }

    /// Cancel-aware generic runtime fallback transition bounding previous-transport
    /// `close()` strictly against `cancel` and [`FALLBACK_CLOSE_TIMEOUT`].
    pub async fn transition_to_fallback_cancelable<F, Fut>(
        &self,
        reason: impl Into<String>,
        cancel: CancellationToken,
        fallback_factory: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<dyn MediaTransport>>>,
    {
        if cancel.is_cancelled() {
            return Err(ViewerError::Cancelled);
        }
        let reason = reason.into();
        if self.preferred == PreferredMediaTransport::QuicDirect {
            return Err(ViewerError::Transport(format!(
                "QUIC direct dropped ({reason}); runtime fallback disabled in quic_direct mode"
            )));
        }
        let previous = self.active.lock().clone();
        // R6-P1-03: Log non-cancellation close errors on the dying transport and proceed
        // cleanly into constructing the fallback transport!
        match Self::close_active_bounded(&previous, &cancel).await {
            Ok(()) => {}
            Err(ViewerError::Cancelled) => return Err(ViewerError::Cancelled),
            Err(_) if cancel.is_cancelled() => return Err(ViewerError::Cancelled),
            Err(e) => {
                warn!(
                    %e,
                    fallback_reason = %reason,
                    "closing disconnected/failed transport returned error during runtime fallback; proceeding with fallback"
                );
            }
        }

        let fb = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ViewerError::Cancelled),
            res = fallback_factory() => res?,
        };
        {
            let mut active = self.active.lock();
            *active = ActiveMediaTransport::Custom(fb);
            self.active_gen.fetch_add(1, Ordering::AcqRel);
        }
        *self.fallback_reason.lock() = Some(reason);
        Ok(())
    }

    async fn close_active(active: &ActiveMediaTransport) -> Result<()> {
        match active {
            ActiveMediaTransport::Quic(q) => q.close().await,
            ActiveMediaTransport::WebRtc(w) => w.close().await,
            ActiveMediaTransport::Custom(c) => c.close().await,
        }
    }

    async fn close_active_bounded(
        active: &ActiveMediaTransport,
        cancel: &CancellationToken,
    ) -> Result<()> {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ViewerError::Cancelled),
            res = tokio::time::timeout(FALLBACK_CLOSE_TIMEOUT, Self::close_active(active)) => match res {
                Ok(inner) => inner,
                Err(_) => Err(ViewerError::Timeout(format!(
                    "closing active transport timed out after {:?}",
                    FALLBACK_CLOSE_TIMEOUT
                ))),
            },
        }
    }

    pub fn preferred(&self) -> PreferredMediaTransport {
        self.preferred
    }

    /// If `Auto` fell back from QUIC Direct to WebRTC, returns the QUIC failure/drop reason.
    pub fn fallback_reason(&self) -> Option<String> {
        self.fallback_reason.lock().clone()
    }

    /// Wire transport name emitted in `stats` telemetry (`"quic_direct"` or `"webrtc"`).
    pub fn active_transport_wire_name(&self) -> &'static str {
        self.kind().wire_name()
    }

    pub fn as_webrtc(&self) -> Option<Arc<WebRtcMediaTransport>> {
        match &*self.active.lock() {
            ActiveMediaTransport::WebRtc(w) => Some(w.clone()),
            _ => None,
        }
    }

    pub fn as_quic(&self) -> Option<Arc<QuicMediaTransport>> {
        match &*self.active.lock() {
            ActiveMediaTransport::Quic(q) => Some(q.clone()),
            _ => None,
        }
    }
}

#[async_trait]
impl MediaTransport for AutoMediaTransport {
    fn kind(&self) -> TransportKind {
        match &*self.active.lock() {
            ActiveMediaTransport::Quic(q) => q.kind(),
            ActiveMediaTransport::WebRtc(w) => w.kind(),
            ActiveMediaTransport::Custom(c) => c.kind(),
        }
    }

    fn rtt_ms(&self) -> Option<f64> {
        match &*self.active.lock() {
            ActiveMediaTransport::Quic(q) => q.rtt_ms(),
            ActiveMediaTransport::WebRtc(w) => w.rtt_ms(),
            ActiveMediaTransport::Custom(c) => c.rtt_ms(),
        }
    }

    async fn send_control(&self, msg: &ControlOutMsg) -> Result<()> {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.send_control(msg).await,
            ActiveMediaTransport::WebRtc(w) => w.send_control(msg).await,
            ActiveMediaTransport::Custom(c) => c.send_control(msg).await,
        }
    }

    async fn send_privacy(&self, msg: &PrivacyOutMsg) -> Result<()> {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.send_privacy(msg).await,
            ActiveMediaTransport::WebRtc(w) => w.send_privacy(msg).await,
            ActiveMediaTransport::Custom(c) => c.send_privacy(msg).await,
        }
    }

    async fn send_files_frame(
        &self,
        frame: FilesWireFrame,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.send_files_frame(frame, cancel).await,
            ActiveMediaTransport::WebRtc(w) => w.send_files_frame(frame, cancel).await,
            ActiveMediaTransport::Custom(c) => c.send_files_frame(frame, cancel).await,
        }
    }

    fn on_stream_gen_change(&self, stream_gen: u64) {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.on_stream_gen_change(stream_gen),
            ActiveMediaTransport::WebRtc(w) => w.on_stream_gen_change(stream_gen),
            ActiveMediaTransport::Custom(c) => c.on_stream_gen_change(stream_gen),
        }
    }

    async fn send_input(&self, msg: &InputMsg, caps: HostInputCaps) -> Result<()> {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.send_input(msg, caps).await,
            ActiveMediaTransport::WebRtc(w) => w.send_input(msg, caps).await,
            ActiveMediaTransport::Custom(c) => c.send_input(msg, caps).await,
        }
    }

    async fn send_clipboard_text(&self, text: &str, id: &str) -> Result<()> {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.send_clipboard_text(text, id).await,
            ActiveMediaTransport::WebRtc(w) => w.send_clipboard_text(text, id).await,
            ActiveMediaTransport::Custom(c) => c.send_clipboard_text(text, id).await,
        }
    }

    async fn send_clipboard_frame(&self, frame: ClipboardWireFrame) -> Result<()> {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.send_clipboard_frame(frame).await,
            ActiveMediaTransport::WebRtc(w) => w.send_clipboard_frame(frame).await,
            ActiveMediaTransport::Custom(c) => c.send_clipboard_frame(frame).await,
        }
    }

    async fn request_keyframe(&self) -> Result<()> {
        let active = self.active.lock().clone();
        match active {
            ActiveMediaTransport::Quic(q) => q.request_keyframe().await,
            ActiveMediaTransport::WebRtc(w) => w.request_keyframe().await,
            ActiveMediaTransport::Custom(c) => c.request_keyframe().await,
        }
    }

    async fn close(&self) -> Result<()> {
        let active = self.active.lock().clone();
        Self::close_active(&active).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datachannels::{
        ControlInMsg, CursorMsg, ResolutionMode, encode_video_bytes_frame,
    };
    use crate::transport::MockMediaTransport;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    /// Ephemeral loopback QUIC media server using `rcgen` self-signed cert.
    fn spawn_loopback_quic_server(
        video_frame_payload: Vec<u8>,
        expected_input_tx: mpsc::Sender<(QuicChannelId, String)>,
    ) -> (SocketAddr, String, CancellationToken) {
        let cert = rcgen::generate_simple_self_signed(vec![DEFAULT_QUIC_SERVER_NAME.to_string()])
            .expect("generate ephemeral loopback cert");
        let cert_der = cert.cert.der().to_vec();
        let cert_sha256 = cert_der_sha256_hex(&cert_der);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der)], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![HARBOR_MEDIA_ALPN.to_vec()];

        let qsc = QuicServerConfig::try_from(srv_tls).unwrap();
        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        srv_cfg.transport_config(Arc::new(transport));

        let endpoint = Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind loopback QUIC server");
        let addr = endpoint.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();

        tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    biased;
                    _ = cancel_bg.cancelled() => break,
                    inc = endpoint.accept() => match inc {
                        Some(i) => i,
                        None => break,
                    }
                };
                let payload = video_frame_payload.clone();
                let obs_tx = expected_input_tx.clone();
                let c = cancel_bg.child_token();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    // Send multi-chunk video-bytes datagram frame immediately upon connect.
                    let max_dgram = conn
                        .max_datagram_size()
                        .unwrap_or(DEFAULT_QUIC_MAX_DATAGRAM_BYTES);
                    let envelope = encode_video_bytes_frame(FLAG_KEYFRAME, 123_456, &payload, None);
                    if let Ok(chunks) = fragment_media_datagrams(
                        QuicMediaKind::VideoBytes,
                        FLAG_KEYFRAME,
                        1,
                        123_456,
                        &envelope,
                        max_dgram,
                    ) {
                        for chunk in chunks {
                            let _ = conn.send_datagram(chunk);
                        }
                    }

                    // Accept reliable channel streams from viewer.
                    loop {
                        let pair = tokio::select! {
                            biased;
                            _ = c.cancelled() => break,
                            res = conn.accept_bi() => match res {
                                Ok(p) => p,
                                Err(_) => break,
                            }
                        };
                        let (mut send, mut recv) = pair;
                        let obs = obs_tx.clone();
                        let c2 = c.child_token();
                        tokio::spawn(async move {
                            let mut tag = [0u8; 1];
                            if recv.read_exact(&mut tag).await.is_err() {
                                return;
                            }
                            let Some(ch) = QuicChannelId::from_byte(tag[0]) else {
                                return;
                            };
                            if ch == QuicChannelId::Cursor {
                                let cursor_json =
                                    r#"{"t":"cursor:pos","id":7,"x":640,"y":360}"#;
                                let _ = write_stream_frame(
                                    &mut send,
                                    STREAM_FRAME_TEXT,
                                    cursor_json.as_bytes(),
                                    MAX_QUIC_CONTROL_MSG_BYTES,
                                )
                                .await;
                            }
                            loop {
                                let next = tokio::select! {
                                    biased;
                                    _ = c2.cancelled() => break,
                                    res = read_stream_frame(&mut recv, ch.max_frame_bytes()) => res,
                                };
                                match next {
                                    Ok(Some((STREAM_FRAME_TEXT, body))) => {
                                        if let Ok(txt) = String::from_utf8(body) {
                                            let _ = obs.send((ch, txt.clone())).await;
                                            if ch == QuicChannelId::Control && txt.contains("rc:clock") {
                                                let echo = r#"{"t":"rc:clock.echo","t0":4242,"agent_us":999}"#;
                                                let _ = write_stream_frame(
                                                    &mut send,
                                                    STREAM_FRAME_TEXT,
                                                    echo.as_bytes(),
                                                    MAX_QUIC_CONTROL_MSG_BYTES,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    Ok(Some(_)) => {}
                                    Ok(None) | Err(_) => break,
                                }
                            }
                        });
                    }
                });
            }
            endpoint.close(0u32.into(), b"test-stop");
        });

        (addr, cert_sha256, cancel)
    }

    #[test]
    fn datagram_fragment_and_out_of_order_reassembly_roundtrip() {
        let payload: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        let dgrams = fragment_media_datagrams(
            QuicMediaKind::H264AccessUnit,
            FLAG_KEYFRAME,
            7,
            999_000,
            &payload,
            1100,
        )
        .expect("fragment");
        assert!(dgrams.len() >= 5);
        assert!(dgrams.iter().all(|d| d.len() <= 1100));

        let mut reasm = QuicMediaDatagramReassembler::new();
        // Feed in reverse order to test out-of-order assembly.
        let mut completed = None;
        for d in dgrams.iter().rev() {
            if let Some(frame) = reasm.push_datagram(d).expect("push") {
                completed = Some(frame);
            }
        }
        let frame = completed.expect("reassembled frame");
        assert_eq!(frame.kind, QuicMediaKind::H264AccessUnit);
        assert_eq!(frame.frame_seq, 7);
        assert_eq!(frame.pts_us, 999_000);
        assert_eq!(frame.payload, payload);
    }

    #[tokio::test]
    async fn loopback_quinn_delivers_multichunk_video_datagrams_and_reliable_control_input_streams() {
        let video_payload: Vec<u8> = (0..3800).map(|i| ((i * 13) & 0xFF) as u8).collect();
        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let (addr, cert_sha256, srv_cancel) =
            spawn_loopback_quic_server(video_payload.clone(), obs_tx);

        // 1. Wrong SHA-256 pin MUST fail closed!
        let bad_pin = "00".repeat(32);
        let (ev_tx_bad, _ev_rx_bad) = mpsc::channel(16);
        let bad_res = QuicMediaTransport::connect(
            QuicDirectConfig {
                connect_timeout: Duration::from_millis(800),
                ..QuicDirectConfig::new(addr, bad_pin, "sess-bad-pin", Permissions::VIEW)
            },
            ev_tx_bad,
            CancellationToken::new(),
        )
        .await;
        assert!(bad_res.is_err(), "mismatched cert SHA-256 pin must fail closed");

        // 2. Valid pinned SHA-256 connects and delivers datagram video + reliable streams!
        let (ev_tx, mut ev_rx) = mpsc::channel(64);
        let client_cancel = CancellationToken::new();
        let qcfg = QuicDirectConfig::new(
            addr,
            cert_sha256,
            "sess-quic-ok",
            Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD,
        );
        let transport = QuicMediaTransport::connect(qcfg, ev_tx, client_cancel.clone())
            .await
            .expect("connect pinned QUIC direct");
        assert_eq!(transport.kind(), TransportKind::HarborFabricQuic);
        assert_eq!(transport.kind().wire_name(), "quic_direct");
        assert!(transport.rtt_ms().is_some());

        // Send reliable control, input, and clipboard messages.
        transport
            .send_control(&ControlOutMsg::Resolution {
                mode: ResolutionMode::Fit,
                width: Some(1921),
                height: Some(1081),
            })
            .await
            .expect("send control resolution");
        transport
            .send_control(&ControlOutMsg::Clock {
                t0: serde_json::json!(4242),
            })
            .await
            .expect("send control clock");
        transport
            .send_input(
                &InputMsg::Key {
                    code: 4,
                    down: true,
                    mods: 0,
                    seq: Some(1),
                },
                HostInputCaps::default(),
            )
            .await
            .expect("send input key");
        transport
            .send_clipboard_text("hello-quic-clipboard", "clip-1")
            .await
            .expect("send clipboard");

        // Verify viewer receives PeerConnected + multi-chunk VideoBytesFrame + ClockEcho + CursorPos.
        let mut saw_connected = false;
        let mut saw_video = false;
        let mut saw_clock_echo = false;
        let mut saw_cursor = false;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !(saw_connected && saw_video && saw_clock_echo && saw_cursor) {
            let ev = tokio::time::timeout_at(deadline, ev_rx.recv())
                .await
                .expect("timed out waiting for QUIC transport events")
                .expect("event channel open");
            match ev {
                TransportEvent::PeerConnected => saw_connected = true,
                TransportEvent::VideoBytesFrame(vb) => {
                    assert!(vb.is_keyframe());
                    assert_eq!(vb.timestamp_us, 123_456);
                    assert_eq!(vb.payload, video_payload);
                    saw_video = true;
                }
                TransportEvent::Control(ControlInMsg::ClockEcho { t0, agent_us }) => {
                    assert_eq!(t0, serde_json::json!(4242));
                    assert_eq!(agent_us, 999);
                    saw_clock_echo = true;
                }
                TransportEvent::Cursor(CursorMsg::Pos { id, x, y }) => {
                    assert_eq!((id, x, y), (7, 640, 360));
                    saw_cursor = true;
                }
                _ => {}
            }
        }

        // Verify server received control keyframe + resolution + clock + input key + clipboard!
        let mut observed = Vec::new();
        let obs_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while observed.len() < 5 {
            let item = tokio::time::timeout_at(obs_deadline, obs_rx.recv())
                .await
                .expect("timed out waiting for server observations")
                .expect("obs channel open");
            observed.push(item);
        }
        assert!(observed.iter().any(|(ch, s)| *ch == QuicChannelId::Control && s.contains("rc:keyframe")));
        assert!(observed.iter().any(|(ch, s)| *ch == QuicChannelId::Control && s.contains("1920")));
        assert!(observed.iter().any(|(ch, s)| *ch == QuicChannelId::Input && s.contains("\"key\"")));
        assert!(observed.iter().any(|(ch, s)| *ch == QuicChannelId::Clipboard && s.contains("hello-quic-clipboard")));

        transport.close().await.unwrap();
        srv_cancel.cancel();
    }

    #[tokio::test]
    async fn auto_media_transport_falls_back_seamlessly_to_webrtc_on_quic_failure_and_blocks_downgrade_when_forced() {
        let (obs_tx, _obs_rx) = mpsc::channel(8);
        let (addr, _good_sha, srv_cancel) = spawn_loopback_quic_server(vec![1, 2, 3], obs_tx);

        // Wrong pin triggers immediate QUIC handshake rejection -> Auto must seamlessly fall back!
        let bad_qcfg = QuicDirectConfig {
            connect_timeout: Duration::from_millis(500),
            ..QuicDirectConfig::new(addr, "ff".repeat(32), "sess-fb", Permissions::VIEW | Permissions::INPUT)
        };

        let mock_webrtc = Arc::new(MockMediaTransport::default());
        let mock_clone = mock_webrtc.clone();
        let (ev_tx, _ev_rx) = mpsc::channel(16);
        let auto = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::Auto,
            Some(bad_qcfg.clone()),
            ev_tx,
            CancellationToken::new(),
            move || async move { Ok(mock_clone as Arc<dyn MediaTransport>) },
        )
        .await
        .expect("auto fallback succeeds");

        assert_eq!(auto.kind(), TransportKind::WebRtc);
        assert_eq!(auto.active_transport_wire_name(), "webrtc");
        assert!(auto.fallback_reason().is_some());

        auto.send_control(&ControlOutMsg::Keyframe)
            .await
            .expect("send over fallback");
        assert_eq!(mock_webrtc.sent_control.lock().len(), 1);
        auto.close().await.unwrap();

        // Forced `QuicDirect` MUST fail instead of silently downgrading to WebRTC!
        let (ev_tx2, _ev_rx2) = mpsc::channel(16);
        let forced = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::QuicDirect,
            Some(bad_qcfg),
            ev_tx2,
            CancellationToken::new(),
            || async { Ok(Arc::new(MockMediaTransport::default()) as Arc<dyn MediaTransport>) },
        )
        .await;
        assert!(forced.is_err(), "QuicDirect must not silently downgrade");

        srv_cancel.cancel();
    }

    #[tokio::test]
    async fn stalled_quic_stream_init_bounds_within_single_deadline_and_runtime_drop_falls_back_in_auto() {
        // 1. Server with 0 concurrent bidi streams -> handshake succeeds, stream open stalls!
        let cert = rcgen::generate_simple_self_signed(vec![DEFAULT_QUIC_SERVER_NAME.to_string()])
            .unwrap();
        let cert_der = cert.cert.der().to_vec();
        let cert_sha = cert_der_sha256_hex(&cert_der);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der)], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![HARBOR_MEDIA_ALPN.to_vec()];
        let qsc = QuicServerConfig::try_from(srv_tls).unwrap();
        let mut tr_cfg = TransportConfig::default();
        tr_cfg.max_concurrent_bidi_streams(0u32.into());
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        srv_cfg.transport_config(Arc::new(tr_cfg));
        let stall_ep = Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let stall_addr = stall_ep.local_addr().unwrap();
        let stall_task = tokio::spawn(async move {
            if let Some(inc) = stall_ep.accept().await {
                let _conn = inc.await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let start = std::time::Instant::now();
        let (ev_tx, _ev_rx) = mpsc::channel(8);
        let qcfg = QuicDirectConfig {
            connect_timeout: Duration::from_millis(250),
            ..QuicDirectConfig::new(stall_addr, cert_sha, "sess-stall", Permissions::VIEW)
        };
        let mock_fb = Arc::new(MockMediaTransport::default());
        let mock_fb_clone = mock_fb.clone();
        let auto = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::Auto,
            Some(qcfg),
            ev_tx,
            CancellationToken::new(),
            move || async move { Ok(mock_fb_clone as Arc<dyn MediaTransport>) },
        )
        .await
        .expect("stream-init timeout must fall back to WebRTC in Auto mode");
        assert_eq!(auto.kind(), TransportKind::WebRtc);
        assert!(start.elapsed() < Duration::from_millis(1200));
        assert!(auto.fallback_reason().unwrap().contains("timed out"));
        stall_task.abort();

        // 2. Established QUIC connection drops mid-session -> runtime fallback succeeds for Auto,
        //    and fails closed for forced QuicDirect!
        let (obs_tx, _obs_rx) = mpsc::channel(8);
        let (addr, good_sha, srv_cancel) = spawn_loopback_quic_server(vec![9, 9, 9], obs_tx);
        let (ev_tx2, mut ev_rx2) = mpsc::channel(32);
        let qcfg_live = QuicDirectConfig::new(
            addr,
            good_sha.clone(),
            "sess-runtime-fb",
            Permissions::VIEW | Permissions::INPUT,
        );
        let auto_live = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::Auto,
            Some(qcfg_live.clone()),
            ev_tx2,
            CancellationToken::new(),
            || async { unreachable!("initial QUIC connect must succeed") },
        )
        .await
        .expect("initial QUIC direct connect");
        assert_eq!(auto_live.kind(), TransportKind::HarborFabricQuic);

        // Kill QUIC server mid-session -> client observes PeerDisconnected!
        srv_cancel.cancel();
        let mut saw_disconnect = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Some(ev)) = tokio::time::timeout_at(dl, ev_rx2.recv()).await {
            if matches!(ev, TransportEvent::PeerDisconnected { .. }) {
                saw_disconnect = true;
                break;
            }
        }
        assert!(saw_disconnect, "expected PeerDisconnected on mid-session QUIC drop");

        let runtime_fb = Arc::new(MockMediaTransport::default());
        let runtime_fb_clone = runtime_fb.clone();
        auto_live
            .transition_to_fallback("mid_session_quic_drop", move || async move {
                Ok(runtime_fb_clone as Arc<dyn MediaTransport>)
            })
            .await
            .expect("Auto runtime fallback must succeed");
        assert_eq!(auto_live.kind(), TransportKind::WebRtc);
        assert_eq!(
            auto_live.fallback_reason().as_deref(),
            Some("mid_session_quic_drop")
        );
        auto_live
            .send_control(&ControlOutMsg::Keyframe)
            .await
            .unwrap();
        assert_eq!(runtime_fb.sent_control.lock().len(), 1);

        // Forced QuicDirect MUST reject runtime fallback without invoking factory!
        let (obs_tx3, _obs_rx3) = mpsc::channel(8);
        let (addr3, good_sha3, srv_cancel3) = spawn_loopback_quic_server(vec![1], obs_tx3);
        let (ev_tx3, _ev_rx3) = mpsc::channel(16);
        let forced_live = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::QuicDirect,
            Some(QuicDirectConfig::new(
                addr3,
                good_sha3,
                "sess-forced",
                Permissions::VIEW,
            )),
            ev_tx3,
            CancellationToken::new(),
            || async { unreachable!("fallback factory must not run for QuicDirect") },
        )
        .await
        .unwrap();
        let fb_err = forced_live
            .transition_to_fallback("quic_drop", || async {
                panic!("QuicDirect runtime fallback must NEVER invoke fallback factory")
            })
            .await;
        assert!(fb_err.is_err());
        let _ = forced_live.close().await;
        srv_cancel3.cancel();
    }

    #[tokio::test]
    async fn cancelled_quic_connect_never_triggers_fallback_and_quic_enforces_14kib_clipboard_boundary() {
        // 1. Cancellation during QUIC init MUST return ViewerError::Cancelled without invoking fallback!
        let (obs_tx, _obs_rx) = mpsc::channel(4);
        let (addr, good_sha, srv_cancel) = spawn_loopback_quic_server(vec![1], obs_tx);
        let cancel = CancellationToken::new();
        cancel.cancel();

        let (ev_tx, _ev_rx) = mpsc::channel(8);
        let qcfg = QuicDirectConfig::new(addr, good_sha.clone(), "sess-cancel", Permissions::VIEW);
        let res = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::Auto,
            Some(qcfg),
            ev_tx,
            cancel,
            || async { panic!("cancellation must NEVER invoke WebRTC fallback!") },
        )
        .await;
        assert!(matches!(res, Err(ViewerError::Cancelled)));

        // 2. QUIC transport boundary enforces <= 14 KiB on raw send_clipboard_frame!
        let (ev_tx2, _ev_rx2) = mpsc::channel(16);
        let quic = QuicMediaTransport::connect(
            QuicDirectConfig::new(
                addr,
                good_sha,
                "sess-clip-bound",
                Permissions::VIEW | Permissions::CLIPBOARD,
            ),
            ev_tx2,
            CancellationToken::new(),
        )
        .await
        .expect("connect quic");
        let huge_frame = ClipboardWireFrame::TextJson("q".repeat(CLIPBOARD_CHUNK_BYTES + 1));
        assert!(quic.send_clipboard_frame(huge_frame).await.is_err());
        let huge_bin = ClipboardWireFrame::Binary(vec![0u8; CLIPBOARD_CHUNK_BYTES + 1]);
        assert!(quic.send_clipboard_frame(huge_bin).await.is_err());
        quic.close().await.unwrap();
        srv_cancel.cancel();
    }

    #[tokio::test]
    async fn quic_reopens_retired_stream_after_cancellation_and_still_delivers_input_and_releases() {
        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let (addr, good_sha, srv_cancel) = spawn_loopback_quic_server(vec![7, 8, 9], obs_tx);
        let (ev_tx, _ev_rx) = mpsc::channel(32);
        let quic = QuicMediaTransport::connect(
            QuicDirectConfig::new(
                addr,
                good_sha,
                "sess-reopen",
                Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD,
            ),
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("connect quic");

        // Send initial input over original stream and confirm server observed it BEFORE
        // resetting the stream (since QUIC RESET_STREAM discards unread bytes on the reset stream!).
        quic.send_input(
            &InputMsg::Key {
                code: 4,
                down: true,
                mods: 0,
                seq: Some(1),
            },
            HostInputCaps::default(),
        )
        .await
        .expect("initial input");

        let dl_init = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut saw_down = false;
        while !saw_down {
            let (ch, txt) = tokio::time::timeout_at(dl_init, obs_rx.recv())
                .await
                .expect("timed out waiting for initial key-down")
                .expect("obs open");
            if ch == QuicChannelId::Input && txt.contains("\"down\":true") {
                saw_down = true;
            }
        }

        // Simulate a write cancellation / timeout that retires the input stream via StreamWriteGuard!
        {
            let mut locked = quic.input_tx.as_ref().unwrap().lock().await;
            let guard = StreamWriteGuard(locked.take());
            drop(guard); // resets & retires stream, leaving slot None!
            assert!(locked.is_none());
        }

        // Next send_input MUST transparently reopen a fresh QUIC Input stream and succeed!
        quic.send_input(
            &InputMsg::Key {
                code: 4,
                down: false,
                mods: 0,
                seq: Some(2),
            },
            HostInputCaps::default(),
        )
        .await
        .expect("reopened QUIC input stream must deliver key release cleanly");

        let dl_up = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut saw_up = false;
        while !saw_up {
            let (ch, txt) = tokio::time::timeout_at(dl_up, obs_rx.recv())
                .await
                .expect("timed out waiting for reopened key-up")
                .expect("obs open");
            if ch == QuicChannelId::Input && txt.contains("\"down\":false") {
                saw_up = true;
            }
        }

        // Even after session cancel (before transport.close()), ShutdownFlush release MUST succeed!
        quic.cancel.cancel();
        {
            let mut locked = quic.input_tx.as_ref().unwrap().lock().await;
            let guard = StreamWriteGuard(locked.take());
            drop(guard);
        }
        quic.send_input(
            &InputMsg::MouseRelease {
                btn: crate::datachannels::MouseButton::Left,
            },
            HostInputCaps::default(),
        )
        .await
        .expect("shutdown release flush before transport.close() must reopen retired stream");

        // Confirm server received the shutdown mouse_release on the freshly reopened stream!
        let mut saw_mouse_rel = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_mouse_rel {
            let (ch, txt) = tokio::time::timeout_at(dl, obs_rx.recv())
                .await
                .expect("timed out waiting for reopened mouse_release")
                .expect("obs open");
            if ch == QuicChannelId::Input && txt.contains("mouse_release") {
                saw_mouse_rel = true;
            }
        }

        quic.close().await.unwrap();
        srv_cancel.cancel();
    }

    #[test]
    fn quic_datagram_reassembler_signals_discontinuity_on_incomplete_video_eviction_and_ttl() {
        let mut reasm = QuicMediaDatagramReassembler::new();
        let t0 = Instant::now();

        // Push chunk 0/2 of video frame 1 (incomplete).
        let dgrams = fragment_media_datagrams(
            QuicMediaKind::H264AccessUnit,
            0,
            1,
            1000,
            &vec![0xAA; 2000],
            1100,
        )
        .unwrap();
        assert!(dgrams.len() >= 2);
        let o1 = reasm.push_datagram_checked_at(&dgrams[0], t0).unwrap();
        assert!(o1.frame.is_none());
        assert!(!o1.video_discontinuity);

        // After TTL (> 80 ms), pushing frame 2 evicts incomplete frame 1 and signals discontinuity!
        let f2 = fragment_media_datagrams(
            QuicMediaKind::H264AccessUnit,
            0,
            2,
            2000,
            &[0, 0, 0, 1, 0x41, 0x01],
            1100,
        )
        .unwrap();
        let o2 = reasm
            .push_datagram_checked_at(&f2[0], t0 + QUIC_INCOMPLETE_FRAME_TTL + Duration::from_millis(5))
            .unwrap();
        assert!(o2.video_discontinuity, "TTL eviction of incomplete video frame must signal discontinuity");
        assert_eq!(o2.frame.unwrap().frame_seq, 2);

        // Inbound QUIC clipboard channel strictly enforces <= 14 KiB cap!
        assert_eq!(QuicChannelId::Clipboard.max_frame_bytes(), CLIPBOARD_CHUNK_BYTES);
    }

    #[tokio::test]
    async fn fallback_transition_cancels_promptly_even_when_previous_transport_close_hangs() {
        struct HangingCloseTransport;
        #[async_trait]
        impl MediaTransport for HangingCloseTransport {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, _msg: &InputMsg, _caps: HostInputCaps) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            }
        }

        let (ev_tx, _ev_rx) = mpsc::channel(4);
        let auto = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::WebRtc,
            None,
            ev_tx,
            CancellationToken::new(),
            || async { Ok(Arc::new(HangingCloseTransport) as Arc<dyn MediaTransport>) },
        )
        .await
        .unwrap();

        let cancel = CancellationToken::new();
        let c_trig = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            c_trig.cancel();
        });
        let start = Instant::now();
        let res = auto
            .transition_to_fallback_cancelable("reconnect", cancel, || async {
                Ok(Arc::new(MockMediaTransport::default()) as Arc<dyn MediaTransport>)
            })
            .await;
        assert!(matches!(res, Err(ViewerError::Cancelled)));
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "fallback close must abort immediately on cancel (took {:?})",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn quic_stream_reopen_timeout_emits_peer_disconnected_before_150ms_input_deadline() {
        // R4-P1-04 regression test!
        // Build a loopback QUIC server with `max_concurrent_bidi_streams(3)` (exact count for
        // Control + Cursor + Input during connect, and server NEVER finishes/drains accepted
        // streams so resetting Input leaves 0 bidi stream credit!).
        assert!(
            QUIC_STREAM_REOPEN_TIMEOUT < Duration::from_millis(150),
            "QUIC_STREAM_REOPEN_TIMEOUT must be strictly < 150ms INPUT_SEND_TIMEOUT"
        );
        let cert = rcgen::generate_simple_self_signed(vec![DEFAULT_QUIC_SERVER_NAME.to_string()])
            .expect("cert");
        let cert_der = cert.cert.der().to_vec();
        let cert_sha256 = cert_der_sha256_hex(&cert_der);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der)], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![HARBOR_MEDIA_ALPN.to_vec()];
        let qsc = QuicServerConfig::try_from(srv_tls).unwrap();
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(3u32.into());
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        srv_cfg.transport_config(Arc::new(transport));

        let endpoint = Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind server");
        let addr = endpoint.local_addr().unwrap();
        let srv_cancel = CancellationToken::new();
        let srv_c = srv_cancel.clone();
        let srv_task = tokio::spawn(async move {
            let Some(inc) = endpoint.accept().await else {
                return;
            };
            let Ok(conn) = inc.await else { return };
            // Keep accepted streams alive without closing them so stream credit stays exhausted!
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    biased;
                    _ = srv_c.cancelled() => break,
                    res = conn.accept_bi() => match res {
                        Ok(pair) => held.push(pair),
                        Err(_) => break,
                    }
                }
            }
            drop(held);
        });

        let (rel_tx, mut rel_rx) = mpsc::unbounded_channel();
        let (med_tx, _med_rx) = mpsc::channel(8);
        let quic = QuicMediaTransport::connect(
            QuicDirectConfig::new(
                addr,
                cert_sha256,
                "sess-reopen-timeout",
                Permissions::VIEW | Permissions::INPUT,
            ),
            TransportEventTx::split(rel_tx, med_tx),
            CancellationToken::new(),
        )
        .await
        .expect("connect");

        // Drain initial PeerConnected.
        assert!(matches!(rel_rx.recv().await, Some(TransportEvent::PeerConnected)));

        // Retire Input stream while server holds all 3 bidi streams open (0 credit left!).
        {
            let mut locked = quic.input_tx.as_ref().unwrap().lock().await;
            let guard = StreamWriteGuard(locked.take());
            drop(guard);
        }

        // Outer 150ms deadline MUST NOT preempt the 90ms reopen timeout!
        let outer = tokio::time::timeout(
            Duration::from_millis(150),
            quic.send_input(
                &InputMsg::Key {
                    code: 4,
                    down: false,
                    mods: 0,
                    seq: None,
                },
                HostInputCaps::default(),
            ),
        )
        .await;
        let inner = outer.expect("90ms QUIC reopen timeout must fire BEFORE 150ms input deadline");
        assert!(matches!(inner, Err(ViewerError::Timeout(_))));

        // PeerDisconnected MUST have been emitted deterministically!
        let ev = tokio::time::timeout(Duration::from_millis(100), rel_rx.recv())
            .await
            .expect("PeerDisconnected event must be emitted on reopen timeout")
            .expect("channel open");
        assert!(matches!(
            ev,
            TransportEvent::PeerDisconnected { ref state } if state.contains("quic_stream_reopen_timeout")
        ));

        quic.close().await.unwrap();
        srv_cancel.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn quic_reopened_input_stream_reconciles_unconfirmed_key_and_mouse_releases_first() {
        // R4-P1-05 regression test!
        // Reset the input stream IMMEDIATELY after local writes of Key(4, down:false) and
        // MouseRelease(Left) BEFORE waiting for server observation, then send an unrelated
        // Heartbeat -> replacement stream MUST emit MouseRelease(Left) + Key(4, down:false)
        // as its very first frames BEFORE the Heartbeat!
        let (obs_tx, mut obs_rx) = mpsc::channel(64);
        let (addr, good_sha, srv_cancel) = spawn_loopback_quic_server(vec![1, 2, 3], obs_tx);
        let (ev_tx, _ev_rx) = mpsc::channel(32);
        let quic = QuicMediaTransport::connect(
            QuicDirectConfig::new(
                addr,
                good_sha,
                "sess-reconcile",
                Permissions::VIEW | Permissions::INPUT,
            ),
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("connect");

        quic.send_input(
            &InputMsg::Key {
                code: 4,
                down: true,
                mods: 0,
                seq: Some(1),
            },
            HostInputCaps::default(),
        )
        .await
        .unwrap();
        quic.send_input(
            &InputMsg::MouseButton {
                btn: MouseButton::Left,
                down: true,
                x: 0.5,
                y: 0.5,
                mon: 0,
                seq: Some(2),
            },
            HostInputCaps::default(),
        )
        .await
        .unwrap();
        // Write BOTH releases locally and IMMEDIATELY reset the stream WITHOUT waiting for server!
        quic.send_input(
            &InputMsg::Key {
                code: 4,
                down: false,
                mods: 0,
                seq: Some(3),
            },
            HostInputCaps::default(),
        )
        .await
        .unwrap();
        quic.send_input(
            &InputMsg::MouseRelease {
                btn: MouseButton::Left,
            },
            HostInputCaps::default(),
        )
        .await
        .unwrap();
        {
            let mut locked = quic.input_tx.as_ref().unwrap().lock().await;
            let guard = StreamWriteGuard(locked.take());
            drop(guard);
        }

        // Next call sends only an unrelated Heartbeat on the replacement stream!
        quic.send_input(
            &InputMsg::Heartbeat {
                seq: 99,
                ts_ms: 123456,
                held_keys: None,
            },
            HostInputCaps::default(),
        )
        .await
        .unwrap();

        // Collect all input messages observed by server until Heartbeat(99) arrives.
        let mut received_inputs = Vec::new();
        let dl = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let (ch, txt) = tokio::time::timeout_at(dl, obs_rx.recv())
                .await
                .expect("timed out waiting for heartbeat")
                .expect("obs open");
            if ch == QuicChannelId::Input {
                let is_hb = txt.contains("\"heartbeat\"") && txt.contains("99");
                received_inputs.push(txt);
                if is_hb {
                    break;
                }
            }
        }
        // The two frames immediately preceding Heartbeat(99) on the replacement stream MUST be
        // MouseRelease(Left) and Key(4, down:false)!
        let n = received_inputs.len();
        assert!(n >= 3, "expected reconciled releases + heartbeat, got {received_inputs:?}");
        let pre_hb = &received_inputs[n - 3..n - 1];
        assert!(
            pre_hb.iter().any(|s| s.contains("mouse_release") && s.contains("left")),
            "replacement stream must reconcile MouseRelease(Left) before heartbeat: {received_inputs:?}"
        );
        assert!(
            pre_hb.iter().any(|s| s.contains("\"code\":4") && s.contains("\"down\":false")),
            "replacement stream must reconcile Key(4, up) before heartbeat: {received_inputs:?}"
        );

        quic.close().await.unwrap();
        srv_cancel.cancel();
    }

    #[tokio::test]
    async fn peer_stream_acceptor_cancels_promptly_when_peer_stalls_before_channel_tag() {
        // Regression test for quic_transport.rs:1404 cancellation race!
        let cert = rcgen::generate_simple_self_signed(vec![DEFAULT_QUIC_SERVER_NAME.to_string()])
            .expect("cert");
        let cert_der = cert.cert.der().to_vec();
        let cert_sha256 = cert_der_sha256_hex(&cert_der);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der)], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![HARBOR_MEDIA_ALPN.to_vec()];
        let qsc = QuicServerConfig::try_from(srv_tls).unwrap();
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        let endpoint = Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind");
        let addr = endpoint.local_addr().unwrap();
        let srv_cancel = CancellationToken::new();
        let srv_c = srv_cancel.clone();
        let srv_task = tokio::spawn(async move {
            let Some(inc) = endpoint.accept().await else { return };
            let Ok(conn) = inc.await else { return };
            // Open a stalled peer bidi stream with ZERO tag bytes written, AND then a second
            // valid Control peer stream carrying a ClockEcho to prove the stalled stream does
            // NOT block accepting other peer streams!
            let (_stalled_send, _stalled_recv) = conn.open_bi().await.unwrap();
            let (mut good_send, _good_recv) = conn.open_bi().await.unwrap();
            write_channel_header(&mut good_send, QuicChannelId::Control)
                .await
                .unwrap();
            let echo = br#"{"t":"rc:clock.echo","t0":77,"agent_us":1}"#;
            write_stream_frame(&mut good_send, STREAM_FRAME_TEXT, echo, MAX_QUIC_CONTROL_MSG_BYTES)
                .await
                .unwrap();
            srv_c.cancelled().await;
        });

        let (rel_tx, mut rel_rx) = mpsc::unbounded_channel();
        let (med_tx, _med_rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let quic = QuicMediaTransport::connect(
            QuicDirectConfig::new(addr, cert_sha256, "sess-tag-stall", Permissions::VIEW),
            TransportEventTx::split(rel_tx, med_tx),
            cancel.clone(),
        )
        .await
        .expect("connect");

        // Second valid Control stream MUST still deliver ClockEcho despite first stalled stream!
        let mut saw_echo = false;
        let dl = tokio::time::Instant::now() + Duration::from_millis(500);
        while !saw_echo {
            if let Ok(Some(TransportEvent::Control(ControlInMsg::ClockEcho { .. }))) =
                tokio::time::timeout_at(dl, rel_rx.recv()).await
            {
                saw_echo = true;
            }
        }
        assert!(saw_echo);

        let t0 = Instant::now();
        quic.close().await.unwrap();
        assert!(t0.elapsed() < Duration::from_millis(100));
        srv_cancel.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn auto_media_transport_propagates_close_errors_and_timeouts() {
        // R4-P1-03 transport close propagation regression test!
        struct FailingCloseTransport;
        #[async_trait]
        impl MediaTransport for FailingCloseTransport {
            fn kind(&self) -> TransportKind {
                TransportKind::WebRtc
            }
            async fn send_control(&self, _msg: &ControlOutMsg) -> Result<()> {
                Ok(())
            }
            async fn send_input(&self, _msg: &InputMsg, _caps: HostInputCaps) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_text(&self, _text: &str, _id: &str) -> Result<()> {
                Ok(())
            }
            async fn send_clipboard_frame(&self, _frame: ClipboardWireFrame) -> Result<()> {
                Ok(())
            }
            async fn request_keyframe(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Err(ViewerError::Transport("injected close error".into()))
            }
        }

        let (ev_tx, _ev_rx) = mpsc::channel(4);
        let auto = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::WebRtc,
            None,
            ev_tx,
            CancellationToken::new(),
            || async { Ok(Arc::new(FailingCloseTransport) as Arc<dyn MediaTransport>) },
        )
        .await
        .unwrap();
        assert!(
            auto.close().await.is_err(),
            "AutoMediaTransport::close must propagate inner close failure"
        );
        let failing_active =
            ActiveMediaTransport::Custom(Arc::new(FailingCloseTransport) as Arc<dyn MediaTransport>);
        assert!(
            AutoMediaTransport::close_active_bounded(&failing_active, &CancellationToken::new())
                .await
                .is_err(),
            "close_active_bounded must propagate inner close failure"
        );
        // R6-P1-03: Runtime fallback MUST NOT abort when closing the already-dead transport
        // returns a non-cancellation error; it logs a warning and constructs the fallback!
        auto.transition_to_fallback("reconnect", || async {
            Ok(Arc::new(MockMediaTransport::default()) as Arc<dyn MediaTransport>)
        })
        .await
        .expect("R6-P1-03: runtime fallback must proceed even if closing dead transport fails");
    }

    #[tokio::test]
    async fn r6_p1_02_cancelled_quic_close_drain_keeps_unconfirmed_flag_and_second_close_errors() {
        // R6-P1-02 regression test:
        // When `QuicMediaTransport::close()` is cancelled/dropped AFTER removing the dirty
        // input stream (`locked.take()`) while awaiting `send.stopped()` on a blackholed path,
        // `input_drain_unconfirmed` MUST remain `true` so a second `close()` call returns
        // `Err(...)` instead of falsely returning `Ok(())`!
        let (obs_tx, _obs_rx) = mpsc::channel(16);
        let (real_addr, sha, srv_cancel) = spawn_loopback_quic_server(vec![1, 2, 3], obs_tx);
        let proxy_client_sock =
            Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_server_sock =
            Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        proxy_server_sock.connect(real_addr).await.unwrap();
        let proxy_addr = proxy_client_sock.local_addr().unwrap();
        let blackhole = Arc::new(AtomicBool::new(false));
        let proxy_cancel = CancellationToken::new();
        let client_peer: Arc<SyncMutex<Option<SocketAddr>>> = Arc::new(SyncMutex::new(None));

        let (pc1, ps1, bh1, cp1, cp_c1) = (
            proxy_client_sock.clone(),
            proxy_server_sock.clone(),
            blackhole.clone(),
            client_peer.clone(),
            proxy_cancel.clone(),
        );
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cp_c1.cancelled() => break,
                    r = pc1.recv_from(&mut buf) => r,
                };
                if let Ok((n, from)) = res {
                    *cp1.lock() = Some(from);
                    if !bh1.load(Ordering::Acquire) {
                        let _ = ps1.send(&buf[..n]).await;
                    }
                }
            }
        });
        let (pc2, ps2, bh2, cp2, cp_c2) = (
            proxy_client_sock.clone(),
            proxy_server_sock.clone(),
            blackhole.clone(),
            client_peer.clone(),
            proxy_cancel.clone(),
        );
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cp_c2.cancelled() => break,
                    r = ps2.recv(&mut buf) => r,
                };
                if let Ok(n) = res
                    && !bh2.load(Ordering::Acquire)
                {
                    let dst = *cp2.lock();
                    if let Some(dst) = dst {
                        let _ = pc2.send_to(&buf[..n], dst).await;
                    }
                }
            }
        });

        let (ev_tx, _ev_rx) = mpsc::channel(16);
        let quic = QuicMediaTransport::connect(
            QuicDirectConfig::new(
                proxy_addr,
                sha,
                "sess-r6-p1-02",
                Permissions::VIEW | Permissions::INPUT,
            ),
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("connect quic");

        blackhole.store(true, Ordering::Release);
        quic.send_input(
            &InputMsg::Key {
                code: 4,
                down: false,
                mods: 0,
                seq: Some(42),
            },
            HostInputCaps::default(),
        )
        .await
        .expect("buffered local input write");
        assert!(quic.input_stream_dirty.load(Ordering::Acquire));

        // First `close()` removes the input stream via `locked.take()` and starts awaiting
        // `send.stopped()`, then is CANCELLED after 10 ms (strictly < 60 ms drain timeout)!
        let replace_cancel = CancellationToken::new();
        let rc_trig = replace_cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            rc_trig.cancel();
        });
        let first_cancelled = tokio::select! {
            biased;
            _ = replace_cancel.cancelled() => true,
            _ = quic.close() => false,
        };
        assert!(
            first_cancelled,
            "first close() must be interrupted mid-drain before 60ms timeout"
        );
        assert!(
            quic.input_drain_unconfirmed.load(Ordering::Acquire),
            "R6-P1-02: input_drain_unconfirmed must remain true after cancelled drain"
        );
        assert!(
            quic.input_tx.as_ref().unwrap().lock().await.is_none(),
            "first close() extracted the input stream before cancellation"
        );

        // Second `close()` (as invoked by `run_bounded_shutdown`) MUST see
        // `input_drain_unconfirmed == true` and return `Err(...)` instead of false `Ok(())`!
        let second_res = quic.close().await;
        assert!(
            second_res.is_err(),
            "R6-P1-02: second close() after cancelled drain must return Err, got {second_res:?}"
        );

        proxy_cancel.cancel();
        srv_cancel.cancel();
        let _ = tokio::join!(t1, t2);
    }

    #[tokio::test]
    async fn r6_p1_03_quic_to_webrtc_runtime_fallback_succeeds_after_input_sent_and_quic_disconnect() {
        // R6-P1-03 regression test:
        // Send input over an established QUIC transport FIRST (setting `input_stream_dirty = true`),
        // then kill the QUIC server so closing the dead QUIC transport fails input stream drain,
        // and verify automatic runtime fallback to WebRTC SUCCEEDS cleanly!
        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let (addr, good_sha, srv_cancel) = spawn_loopback_quic_server(vec![9, 9, 9], obs_tx);
        let (ev_tx, mut ev_rx) = mpsc::channel(32);
        let qcfg = QuicDirectConfig::new(
            addr,
            good_sha,
            "sess-r6-p1-03",
            Permissions::VIEW | Permissions::INPUT,
        );
        let auto = AutoMediaTransport::connect_with_fallback(
            PreferredMediaTransport::Auto,
            Some(qcfg),
            ev_tx,
            CancellationToken::new(),
            || async { unreachable!("initial QUIC connect must succeed") },
        )
        .await
        .expect("initial QUIC connect");
        assert_eq!(auto.kind(), TransportKind::HarborFabricQuic);

        // 1. Transmit input over QUIC FIRST so `input_stream_dirty == true`!
        auto.send_input(
            &InputMsg::Key {
                code: 4,
                down: true,
                mods: 0,
                seq: Some(1),
            },
            HostInputCaps::default(),
        )
        .await
        .expect("send input over QUIC");
        let dl_in = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let (ch, txt) = tokio::time::timeout_at(dl_in, obs_rx.recv())
                .await
                .expect("wait for server input observation")
                .expect("obs open");
            if ch == QuicChannelId::Input && txt.contains("\"code\":4") {
                break;
            }
        }

        // 2. Kill QUIC server mid-session -> PeerDisconnected!
        srv_cancel.cancel();
        let mut saw_disconnect = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Some(ev)) = tokio::time::timeout_at(dl, ev_rx.recv()).await {
            if matches!(ev, TransportEvent::PeerDisconnected { .. }) {
                saw_disconnect = true;
                break;
            }
        }
        assert!(saw_disconnect, "expected PeerDisconnected after QUIC server drop");

        // 3. Real `transition_to_webrtc_fallback` MUST succeed despite QUIC input drain failure
        //    on the dead connection, switching active transport to WebRTC and emitting an SDP offer!
        let (ws_tx, mut ws_rx) = mpsc::channel::<String>(16);
        let (wrtc_ev_tx, _wrtc_ev_rx) = mpsc::channel(16);
        let peer_cfg = WebRtcTransportConfig {
            session_id: "sess-r6-p1-03".into(),
            effective_permissions: Permissions::VIEW | Permissions::INPUT,
            audio_enabled: false,
            chunk_framing: true,
            open_video_bytes_dc: false,
            offer_gen: 1,
        };
        auto.transition_to_webrtc_fallback(
            "quic_closed_after_input",
            peer_cfg,
            &[],
            ws_tx,
            wrtc_ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("R6-P1-03: automatic QUIC -> WebRTC fallback must succeed even after input sent + QUIC drop");

        assert_eq!(auto.kind(), TransportKind::WebRtc);
        assert!(auto.as_webrtc().is_some());
        assert_eq!(
            auto.fallback_reason().as_deref(),
            Some("quic_closed_after_input")
        );
        let offer_json = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("WebRTC fallback must emit rc:sdp.offer")
            .expect("ws_out open");
        assert!(
            offer_json.contains("rc:sdp.offer"),
            "expected rc:sdp.offer from WebRTC fallback, got {offer_json}"
        );
        let _ = auto.close().await;
    }

    #[tokio::test]
    async fn r5_p1_03_quic_close_finishes_and_drains_input_stream_or_errors_on_unconfirmed_drain() {
        // R5-P1-03 regression test:
        // (A) On a live peer, `QuicMediaTransport::close()` finishes the active input stream
        //     and waits for peer ACK/drain BEFORE `conn.close(...)` so the final queued release
        //     is delivered cleanly and `close()` returns `Ok(())`.
        // (B) When peer packets/ACKs are blackholed right before close (or peer sends
        //     `STOP_SENDING`), `QuicMediaTransport::close()` returns `Err` instead of falsely
        //     reporting clean shutdown!
        let (obs_tx, mut obs_rx) = mpsc::channel(32);
        let (addr, cert_sha256, srv_cancel) = spawn_loopback_quic_server(vec![1, 2, 3], obs_tx);

        // Part A: Live peer receives final release + FIN -> close() returns Ok(())!
        let (ev_tx, _ev_rx) = mpsc::channel(32);
        let quic = QuicMediaTransport::connect(
            QuicDirectConfig::new(
                addr,
                cert_sha256.clone(),
                "sess-drain-ok",
                Permissions::VIEW | Permissions::INPUT,
            ),
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("connect quic");
        quic.send_input(
            &InputMsg::Key {
                code: 4,
                down: false,
                mods: 0,
                seq: Some(99),
            },
            HostInputCaps::default(),
        )
        .await
        .expect("queue final key release");
        quic.close()
            .await
            .expect("R5-P1-03: live peer draining FIN must return Ok(())");

        let mut saw_release = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(1);
        while !saw_release {
            if let Ok(Some((ch, txt))) = tokio::time::timeout_at(dl, obs_rx.recv()).await {
                if ch == QuicChannelId::Input && txt.contains("\"seq\":99") {
                    saw_release = true;
                }
            } else {
                break;
            }
        }
        assert!(
            saw_release,
            "R5-P1-03: final queued release must reach peer before connection close"
        );
        srv_cancel.cancel();

        // Part B: Peer blackholes UDP traffic right before final release + close() ->
        // `send.stopped()` cannot confirm drain within QUIC_INPUT_CLOSE_DRAIN_TIMEOUT (60 ms)
        // -> `close()` MUST return Err(ViewerError::Timeout(_))!
        let (obs_tx2, _obs_rx2) = mpsc::channel(32);
        let (real_addr, sha2, srv_cancel2) = spawn_loopback_quic_server(vec![4, 5, 6], obs_tx2);
        let proxy_client_sock =
            Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_server_sock =
            Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        proxy_server_sock.connect(real_addr).await.unwrap();
        let proxy_addr = proxy_client_sock.local_addr().unwrap();
        let blackhole = Arc::new(AtomicBool::new(false));
        let proxy_cancel = CancellationToken::new();

        let client_peer: Arc<SyncMutex<Option<SocketAddr>>> = Arc::new(SyncMutex::new(None));
        let pc1 = proxy_client_sock.clone();
        let ps1 = proxy_server_sock.clone();
        let bh1 = blackhole.clone();
        let cp1 = client_peer.clone();
        let cancel_p1 = proxy_cancel.clone();
        let t_c2s = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cancel_p1.cancelled() => break,
                    r = pc1.recv_from(&mut buf) => r,
                };
                if let Ok((n, from)) = res {
                    *cp1.lock() = Some(from);
                    if !bh1.load(Ordering::Acquire) {
                        let _ = ps1.send(&buf[..n]).await;
                    }
                }
            }
        });
        let pc2 = proxy_client_sock.clone();
        let ps2 = proxy_server_sock.clone();
        let bh2 = blackhole.clone();
        let cp2 = client_peer.clone();
        let cancel_p2 = proxy_cancel.clone();
        let t_s2c = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cancel_p2.cancelled() => break,
                    r = ps2.recv(&mut buf) => r,
                };
                if let Ok(n) = res
                    && !bh2.load(Ordering::Acquire)
                {
                    let dst = *cp2.lock();
                    if let Some(dst) = dst {
                        let _ = pc2.send_to(&buf[..n], dst).await;
                    }
                }
            }
        });

        let (ev_tx2, _ev_rx2) = mpsc::channel(32);
        let quic2 = QuicMediaTransport::connect(
            QuicDirectConfig::new(
                proxy_addr,
                sha2,
                "sess-drain-timeout",
                Permissions::VIEW | Permissions::INPUT,
            ),
            ev_tx2,
            CancellationToken::new(),
        )
        .await
        .expect("connect quic via loopback udp proxy");

        // Blackhole the path right before sending final release & closing -> release is
        // accepted into local QUIC send buffer (`send_input` returns Ok), then `close()`
        // calls `finish()` + `stopped()` and MUST time out with Err instead of false Ok!
        blackhole.store(true, Ordering::Release);
        quic2
            .send_input(
                &InputMsg::Key {
                    code: 7,
                    down: false,
                    mods: 0,
                    seq: Some(100),
                },
                HostInputCaps::default(),
            )
            .await
            .expect("buffered write succeeds locally before close drain check");

        let t0 = Instant::now();
        let close_res = quic2.close().await;
        let elapsed = t0.elapsed();
        assert!(
            matches!(close_res, Err(ViewerError::Timeout(_))),
            "R5-P1-03: unacknowledged QUIC input release on blackholed path must fail close() with Timeout, got {close_res:?}"
        );
        assert!(
            elapsed >= QUIC_INPUT_CLOSE_DRAIN_TIMEOUT.saturating_sub(Duration::from_millis(5))
                && elapsed < Duration::from_millis(250),
            "drain wait should stay tightly bounded around 60ms (took {elapsed:?})"
        );

        proxy_cancel.cancel();
        srv_cancel2.cancel();
        let _ = tokio::join!(t_c2s, t_s2c);
    }

    #[test]
    fn reassembler_isolates_video_and_audio_sharing_identical_frame_seq_and_resets_video_on_stream_gen()
    {
        let video_payload = vec![0xAAu8; 2400];
        let audio_payload = vec![0x55u8; 2400];
        let v_chunks = fragment_media_datagrams(
            QuicMediaKind::VideoBytes,
            FLAG_KEYFRAME,
            42,
            10_000,
            &video_payload,
            1100,
        )
        .unwrap();
        let a_chunks = fragment_media_datagrams(
            QuicMediaKind::OpusAudio,
            0,
            42,
            20_000,
            &audio_payload,
            1100,
        )
        .unwrap();
        assert!(v_chunks.len() >= 3 && a_chunks.len() >= 3);

        let mut reasm = QuicMediaDatagramReassembler::new();
        // Interleave partial video and partial audio sharing the exact same frame_seq=42!
        assert!(reasm.push_datagram(&v_chunks[0]).unwrap().is_none());
        assert!(reasm.push_datagram(&a_chunks[0]).unwrap().is_none());
        assert!(reasm.push_datagram(&v_chunks[1]).unwrap().is_none());
        assert!(reasm.push_datagram(&a_chunks[1]).unwrap().is_none());

        // Complete both without collision!
        let mut completed_v = None;
        for c in &v_chunks[2..] {
            if let Some(f) = reasm.push_datagram(c).unwrap() {
                completed_v = Some(f);
            }
        }
        let mut completed_a = None;
        for c in &a_chunks[2..] {
            if let Some(f) = reasm.push_datagram(c).unwrap() {
                completed_a = Some(f);
            }
        }
        let vf = completed_v.expect("video frame assembled cleanly");
        let af = completed_a.expect("audio frame assembled cleanly");
        assert_eq!(vf.kind, QuicMediaKind::VideoBytes);
        assert_eq!(vf.payload, video_payload);
        assert_eq!(af.kind, QuicMediaKind::OpusAudio);
        assert_eq!(af.payload, audio_payload);

        // Verify `reset_video_for_stream_gen` drops stale video fragments while keeping audio!
        assert!(reasm.push_datagram(&v_chunks[0]).unwrap().is_none());
        assert!(reasm.push_datagram(&a_chunks[0]).unwrap().is_none());
        reasm.reset_video_for_stream_gen(1);
        // Audio still completes cleanly across video stream_gen change!
        let mut af2 = None;
        for c in &a_chunks[1..] {
            if let Some(f) = reasm.push_datagram(c).unwrap() {
                af2 = Some(f);
            }
        }
        assert!(af2.is_some(), "audio must survive video stream_gen reset");
    }

    #[tokio::test]
    async fn quic_connect_sends_auth_before_keyframe_and_fails_closed_on_rejection() {
        let cert = rcgen::generate_simple_self_signed(vec![DEFAULT_QUIC_SERVER_NAME.to_string()])
            .unwrap();
        let cert_der = cert.cert.der().to_vec();
        let cert_sha256 = cert_der_sha256_hex(&cert_der);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der)], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![HARBOR_MEDIA_ALPN.to_vec()];
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        srv_cfg.transport_config(Arc::new(TransportConfig::default()));
        let endpoint = Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = endpoint.local_addr().unwrap();

        let (obs_tx, mut obs_rx) = mpsc::channel::<Vec<String>>(8);
        let srv_cancel = CancellationToken::new();
        let srv_c = srv_cancel.clone();
        tokio::spawn(async move {
            loop {
                let inc = tokio::select! {
                    biased;
                    _ = srv_c.cancelled() => break,
                    i = endpoint.accept() => match i { Some(i) => i, None => break }
                };
                let obs = obs_tx.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else { return };
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                    let mut tag = [0u8; 1];
                    if recv.read_exact(&mut tag).await.is_err() || tag[0] != QuicChannelId::Control as u8 {
                        return;
                    }
                    let mut seen = Vec::new();
                    if let Ok(Some((STREAM_FRAME_TEXT, b1))) =
                        read_stream_frame(&mut recv, MAX_QUIC_CONTROL_MSG_BYTES).await
                    {
                        let s1 = String::from_utf8_lossy(&b1).to_string();
                        let v1: serde_json::Value = serde_json::from_str(&s1).unwrap_or_default();
                        seen.push(v1["t"].as_str().unwrap_or("").to_string());
                        if v1["t"] == "quic:auth" && v1["auth_token"] == "valid-secret-token" {
                            let _ = write_stream_frame(
                                &mut send,
                                STREAM_FRAME_TEXT,
                                br#"{"t":"quic:auth-ok","session_id":"s-auth"}"#,
                                MAX_QUIC_CONTROL_MSG_BYTES,
                            )
                            .await;
                            if let Ok(Some((STREAM_FRAME_TEXT, b2))) =
                                read_stream_frame(&mut recv, MAX_QUIC_CONTROL_MSG_BYTES).await
                            {
                                let v2: serde_json::Value =
                                    serde_json::from_slice(&b2).unwrap_or_default();
                                seen.push(v2["t"].as_str().unwrap_or("").to_string());
                            }
                        } else {
                            let _ = write_stream_frame(
                                &mut send,
                                STREAM_FRAME_TEXT,
                                br#"{"t":"quic:auth-error","error":"unauthorized"}"#,
                                MAX_QUIC_CONTROL_MSG_BYTES,
                            )
                            .await;
                            let _ = send.finish();
                            let _ = send.stopped().await;
                        }
                    }
                    let _ = obs.send(seen).await;
                });
            }
            endpoint.close(0u32.into(), b"stop");
        });

        // 1. Valid token -> quic:auth MUST arrive BEFORE rc:keyframe!
        let mut ok_cfg = QuicDirectConfig::new(addr, cert_sha256.clone(), "s-auth", Permissions::VIEW);
        ok_cfg.auth_token = Some(RedactedToken::new("valid-secret-token"));
        let (ev_tx, _ev_rx) = mpsc::channel(16);
        let q_ok = QuicMediaTransport::connect(ok_cfg, ev_tx, CancellationToken::new())
            .await
            .expect("valid quic:auth connects cleanly");
        let order = tokio::time::timeout(Duration::from_secs(2), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(order, vec!["quic:auth".to_string(), "rc:keyframe".to_string()]);
        q_ok.close().await.unwrap();

        // 2. Wrong token -> MUST fail closed and NEVER send rc:keyframe!
        let mut bad_cfg = QuicDirectConfig::new(addr, cert_sha256, "s-auth", Permissions::VIEW);
        bad_cfg.auth_token = Some(RedactedToken::new("wrong-token"));
        let (ev_tx2, _ev_rx2) = mpsc::channel(16);
        let err = QuicMediaTransport::connect(bad_cfg, ev_tx2, CancellationToken::new())
            .await
            .err()
            .expect("wrong quic:auth token must fail closed");
        assert!(err.to_string().contains("rejected"));
        let order2 = tokio::time::timeout(Duration::from_secs(2), obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(order2, vec!["quic:auth".to_string()]);

        srv_cancel.cancel();
    }
}
