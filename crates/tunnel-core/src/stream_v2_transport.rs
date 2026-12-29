// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Shared `meshharbor-stream@v2` resumable async transport engine, native QUIC v2
//! virtual-UDP (`quinn`) carrier helpers, and policy-gated interactive carrier
//! selection.
//!
//! Built on top of [`meshharbor_remote_control::stream_v2`], this module powers:
//! - Resilient `mh ssh` v2 sessions (over native QUIC v2 virtual-UDP or TCP/SSH),
//! - Resumable `mh proxy` (`ssh-config`), `mh forward`, `mh socks5`, and
//!   `[[tunnel_routes]]` streams that survive transient overlay/carrier drops,
//! - Persistent multiplexed Public Ingress reverse tunnels.
//!
//! Key guarantees:
//! - **Lossless resume with quiesce-before-snapshot**: before exchanging `Resume`
//!   / `Resumed` offsets on a drop or make-before-break candidate swap, any
//!   in-flight local socket write is quiesced and its exact partial byte count
//!   is committed via [`DirectionState::record_partial_write`] +
//!   [`DirectionState::commit_quiesce`], preventing both lost and duplicated bytes.
//! - **Monotonic fencing**: [`AttachmentFence`] rejects stale epochs and permits
//!   same-owner make-before-break promotion without self-supersession.
//! - **Bounded flow control**: credit-based `WindowUpdate` refills prevent slow
//!   consumers from overflowing memory or stalling live peers.
//! - **Weak-network QUIC v2 over virtual UDP**: [`VirtualUdpSocket`] bridges any
//!   virtual datagram pipe (e.g. `SplitTun` / overlay UDP) into a `quinn`
//!   endpoint tuned for high-RTT / lossy links (300 ms initial RTT, 120 s idle,
//!   10 s keepalive, BBR congestion control, 1200 B overlay-safe MTU, 0-RTT/1-RTT
//!   reconnect).

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use futures::task::AtomicWaker;
pub use meshharbor_remote_control::stream_v2::{
    AttachmentEpoch, AttachmentFence, CandidateAction, DEFAULT_STREAM_RING_BYTES, DirectionState,
    FenceError, MAX_STREAM_DATA_CHUNK, QuiesceError, ReplayBuffer, STREAM_PROTO_NAME,
    STREAM_PROTO_VERSION, StreamFrame, StreamFrameDecoder, StreamFrameError, StreamId, StreamKind,
    StreamRefuseCode, StreamRole,
};
use quinn::AsyncUdpSocket;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::udp::{RecvMeta, Transmit};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, hmac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::{debug, info};

/// 8-byte wire magic prefix emitted by a `stream_v2` client carrier to
/// distinguish resumable framed streams from legacy raw-byte TCP/SSH/HTTP
/// streams. Never collides with SSH (`SSH-2.0-`), HTTP (`GET `/`POST `), TLS
/// (`0x16 0x03`), or SOCKS5 (`0x05`).
pub const STREAM_V2_MAGIC: &[u8; 8] = b"MHSTRV2\0";

/// 8-byte response magic emitted by a `stream_v2`-capable server carrier right
/// before its `StreamFrame::Opened` / `StreamFrame::Resumed` / `Refused` frame.
pub const STREAM_V2_ACK_MAGIC: &[u8; 8] = b"MHSTRV2!";

/// Default ALPN protocols advertised on native QUIC v2 carriers.
pub const QUIC_V2_ALPN_STREAM: &[u8] = b"meshharbor-stream-v2";
pub const QUIC_V2_ALPN_SSH: &[u8] = b"meshharbor-ssh-v2";

/// Default SNI placeholder used with fingerprint-pinned QUIC v2 endpoints.
pub const QUIC_V2_SNI: &str = "meshharbor-stream-v2";

/// Errors returned by the `stream_v2` async transport engine.
#[derive(Debug, Error)]
pub enum StreamV2Error {
    #[error("stream_v2 i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("stream_v2 framing error: {0}")]
    Frame(#[from] StreamFrameError),
    #[error("stream_v2 refused ({code:?}): {detail}")]
    Refused {
        code: StreamRefuseCode,
        detail: String,
    },
    #[error("stream_v2 reset (code={code}): {reason}")]
    Reset { code: u32, reason: String },
    #[error("stream_v2 unrecoverable replay gap of {gap_bytes} bytes")]
    ReplayOverflow { gap_bytes: u64 },
    #[error("stream_v2 reconnect exhausted after {attempts} attempts: {last_error}")]
    ReconnectExhausted { attempts: u32, last_error: String },
    #[error("stream_v2 protocol error: {0}")]
    Protocol(String),
    #[error("stream_v2 attachment fence error: {0}")]
    Fence(#[from] FenceError),
    #[error("stream_v2 closed: {0}")]
    Closed(String),
}

// ────────────────────────────────────────────────────────────────────────────
// Cryptographic Resume Proof Helpers
// ────────────────────────────────────────────────────────────────────────────

/// Generate a fresh 256-bit resume secret using OS CSPRNG.
pub fn generate_resume_secret() -> [u8; 32] {
    let rng = SystemRandom::new();
    let mut out = [0u8; 32];
    rng.fill(&mut out)
        .expect("OS CSPRNG unavailable for stream_v2 resume secret");
    out
}

/// Generate a fresh 256-bit challenge nonce.
pub fn generate_nonce() -> [u8; 32] {
    let rng = SystemRandom::new();
    let mut out = [0u8; 32];
    rng.fill(&mut out)
        .expect("OS CSPRNG unavailable for stream_v2 nonce");
    out
}

/// Generate a fresh 128-bit attachment candidate identifier.
pub fn generate_candidate_id() -> [u8; 16] {
    let rng = SystemRandom::new();
    let mut out = [0u8; 16];
    rng.fill(&mut out)
        .expect("OS CSPRNG unavailable for stream_v2 candidate id");
    out
}

/// Compute `SHA-256("mh-stream-v2-token" || stream_id || secret)` published in
/// `StreamFrame::Opened::resume_token_hash` so both sides bind the session key
/// without transmitting the raw secret in `Resume` frames.
pub fn derive_resume_token_hash(secret: &[u8; 32], stream_id: &StreamId) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"mh-stream-v2-token");
    ctx.update(stream_id.as_bytes());
    ctx.update(secret);
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn build_resume_mac_input(
    domain: &[u8],
    stream_id: &StreamId,
    epoch: AttachmentEpoch,
    candidate_id: &[u8; 16],
    peer_rx_acked: u64,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + 16 + 8 + 16 + 8 + 32 + 32);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(stream_id.as_bytes());
    msg.extend_from_slice(&epoch.value().to_be_bytes());
    msg.extend_from_slice(candidate_id);
    msg.extend_from_slice(&peer_rx_acked.to_be_bytes());
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    msg
}

/// Compute client authentication proof sent in `StreamFrame::Resume`.
pub fn compute_client_resume_proof(
    secret: &[u8; 32],
    stream_id: &StreamId,
    epoch: AttachmentEpoch,
    candidate_id: &[u8; 16],
    peer_rx_acked: u64,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let input = build_resume_mac_input(
        b"mh-stream-v2-resume-client",
        stream_id,
        epoch,
        candidate_id,
        peer_rx_acked,
        client_nonce,
        server_nonce,
    );
    let tag = hmac::sign(&key, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verify client authentication proof in constant time.
#[allow(clippy::too_many_arguments)]
pub fn verify_client_resume_proof(
    secret: &[u8; 32],
    stream_id: &StreamId,
    epoch: AttachmentEpoch,
    candidate_id: &[u8; 16],
    peer_rx_acked: u64,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let input = build_resume_mac_input(
        b"mh-stream-v2-resume-client",
        stream_id,
        epoch,
        candidate_id,
        peer_rx_acked,
        client_nonce,
        server_nonce,
    );
    hmac::verify(&key, &input, proof).is_ok()
}

/// Compute server authentication proof sent in `StreamFrame::Resumed`.
pub fn compute_server_resume_proof(
    secret: &[u8; 32],
    stream_id: &StreamId,
    epoch: AttachmentEpoch,
    candidate_id: &[u8; 16],
    peer_rx_acked: u64,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let input = build_resume_mac_input(
        b"mh-stream-v2-resume-server",
        stream_id,
        epoch,
        candidate_id,
        peer_rx_acked,
        client_nonce,
        server_nonce,
    );
    let tag = hmac::sign(&key, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verify server authentication proof in constant time.
#[allow(clippy::too_many_arguments)]
pub fn verify_server_resume_proof(
    secret: &[u8; 32],
    stream_id: &StreamId,
    epoch: AttachmentEpoch,
    candidate_id: &[u8; 16],
    peer_rx_acked: u64,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let input = build_resume_mac_input(
        b"mh-stream-v2-resume-server",
        stream_id,
        epoch,
        candidate_id,
        peer_rx_acked,
        client_nonce,
        server_nonce,
    );
    hmac::verify(&key, &input, proof).is_ok()
}

// ────────────────────────────────────────────────────────────────────────────
// Backward-Compatible Magic Detection & Prefixed Stream
// ────────────────────────────────────────────────────────────────────────────

/// Async byte stream that yields any already-peeked prefix bytes before reading
/// from the inner transport. Used for zero-loss fallback to raw legacy peers.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    pub fn into_inner(self) -> (S, Vec<u8>) {
        let rest = if self.pos < self.prefix.len() {
            self.prefix[self.pos..].to_vec()
        } else {
            Vec::new()
        };
        (self.inner, rest)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Outcome of probing an inbound carrier for [`STREAM_V2_MAGIC`].
pub enum DetectedStream<S> {
    /// Peer presented [`STREAM_V2_MAGIC`] followed by a valid initial frame
    /// (`Open` or `Resume`).
    StreamV2 { first_frame: StreamFrame, io: S },
    /// Peer is a legacy raw-byte stream (or sent nothing within `peek_timeout`).
    /// Any peeked bytes are preserved verbatim in [`PrefixedStream`].
    LegacyRaw { io: PrefixedStream<S> },
    /// Carrier reached EOF cleanly before sending any bytes.
    Closed,
}

/// Inspect the initial bytes of an inbound carrier to detect whether the peer
/// speaks `meshharbor-stream@v2`. Returns [`DetectedStream::LegacyRaw`]
/// immediately as soon as any byte diverges from [`STREAM_V2_MAGIC`] (zero wait
/// for HTTP, TLS, SSH, or DB client-first protocols) or when `peek_timeout`
/// elapses without client bytes (for server-first protocols).
pub async fn detect_stream_v2_server<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    peek_timeout: Duration,
) -> io::Result<DetectedStream<S>> {
    let mut peeked = Vec::with_capacity(STREAM_V2_MAGIC.len());
    let mut byte = [0u8; 1];
    let deadline = tokio::time::Instant::now() + peek_timeout;

    while peeked.len() < STREAM_V2_MAGIC.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Ok(DetectedStream::LegacyRaw {
                io: PrefixedStream::new(io, peeked),
            });
        }
        match tokio::time::timeout(rem, io.read(&mut byte)).await {
            Ok(Ok(0)) => {
                if peeked.is_empty() {
                    return Ok(DetectedStream::Closed);
                }
                return Ok(DetectedStream::LegacyRaw {
                    io: PrefixedStream::new(io, peeked),
                });
            }
            Ok(Ok(_)) => {
                let idx = peeked.len();
                peeked.push(byte[0]);
                if byte[0] != STREAM_V2_MAGIC[idx] {
                    return Ok(DetectedStream::LegacyRaw {
                        io: PrefixedStream::new(io, peeked),
                    });
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Ok(DetectedStream::LegacyRaw {
                    io: PrefixedStream::new(io, peeked),
                });
            }
        }
    }

    match StreamFrame::read_from(&mut io).await {
        Ok(Some(first_frame)) => Ok(DetectedStream::StreamV2 { first_frame, io }),
        Ok(None) => Ok(DetectedStream::Closed),
        Err(StreamFrameError::Io(e)) => Err(e),
        Err(other) => Err(io::Error::new(io::ErrorKind::InvalidData, other.to_string())),
    }
}

/// Write [`STREAM_V2_MAGIC`] followed by an initial client `Open` or `Resume`
/// frame onto a newly dialed carrier.
pub async fn write_client_magic_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &StreamFrame,
) -> Result<(), StreamV2Error> {
    let encoded = frame.encode()?;
    let mut buf = Vec::with_capacity(STREAM_V2_MAGIC.len() + encoded.len());
    buf.extend_from_slice(STREAM_V2_MAGIC);
    buf.extend_from_slice(&encoded);
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Write [`STREAM_V2_ACK_MAGIC`] followed by the server's `Opened`, `Resumed`,
/// or `Refused` frame.
pub async fn write_server_magic_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &StreamFrame,
) -> Result<(), StreamV2Error> {
    let encoded = frame.encode()?;
    let mut buf = Vec::with_capacity(STREAM_V2_ACK_MAGIC.len() + encoded.len());
    buf.extend_from_slice(STREAM_V2_ACK_MAGIC);
    buf.extend_from_slice(&encoded);
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Outcome of a client probing a peer with [`STREAM_V2_MAGIC`].
pub enum ClientProbeOutcome<S> {
    /// Peer answered with [`STREAM_V2_ACK_MAGIC`] and a valid control frame.
    StreamV2 { frame: StreamFrame, io: S },
    /// Peer did not speak `stream_v2` (e.g. sent an `SSH-2.0-` banner directly).
    /// Any bytes received from the peer are preserved in [`PrefixedStream`].
    LegacyPeer { io: PrefixedStream<S> },
}

/// Send `STREAM_V2_MAGIC + frame` and inspect the peer's response within
/// `handshake_timeout`, returning [`ClientProbeOutcome::LegacyPeer`] cleanly if
/// the peer responds with non-magic bytes (such as an older peer's SSH banner).
pub async fn probe_stream_v2_client<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    frame: &StreamFrame,
    handshake_timeout: Duration,
) -> Result<ClientProbeOutcome<S>, StreamV2Error> {
    write_client_magic_frame(&mut io, frame).await?;

    let mut peeked = Vec::with_capacity(STREAM_V2_ACK_MAGIC.len());
    let mut byte = [0u8; 1];
    let deadline = tokio::time::Instant::now() + handshake_timeout;

    while peeked.len() < STREAM_V2_ACK_MAGIC.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Ok(ClientProbeOutcome::LegacyPeer {
                io: PrefixedStream::new(io, peeked),
            });
        }
        match tokio::time::timeout(rem, io.read(&mut byte)).await {
            Ok(Ok(0)) => {
                return Err(StreamV2Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed stream during stream_v2 probe",
                )));
            }
            Ok(Ok(_)) => {
                let idx = peeked.len();
                peeked.push(byte[0]);
                if byte[0] != STREAM_V2_ACK_MAGIC[idx] {
                    return Ok(ClientProbeOutcome::LegacyPeer {
                        io: PrefixedStream::new(io, peeked),
                    });
                }
            }
            Ok(Err(e)) => return Err(StreamV2Error::Io(e)),
            Err(_) => {
                return Ok(ClientProbeOutcome::LegacyPeer {
                    io: PrefixedStream::new(io, peeked),
                });
            }
        }
    }

    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let reply = tokio::time::timeout(rem, StreamFrame::read_from(&mut io))
        .await
        .map_err(|_| {
            StreamV2Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out reading stream_v2 handshake frame",
            ))
        })??
        .ok_or_else(|| {
            StreamV2Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading stream_v2 handshake frame",
            ))
        })?;
    Ok(ClientProbeOutcome::StreamV2 { frame: reply, io })
}

// ────────────────────────────────────────────────────────────────────────────
// SRTT-Tolerant Keepalive Estimator & Bridge Config
// ────────────────────────────────────────────────────────────────────────────

/// RFC 6298 SRTT/RTTVAR estimator driving SRTT-tolerant liveness deadlines:
/// `D = max(min_deadline, SRTT + max(4 * RTTVAR, tick_granularity))`.
#[derive(Debug, Clone)]
pub struct SrttKeepaliveEstimator {
    srtt: Option<Duration>,
    rttvar: Duration,
    min_deadline: Duration,
    tick_granularity: Duration,
    samples: u64,
}

impl SrttKeepaliveEstimator {
    pub fn new(initial_srtt: Duration, min_deadline: Duration) -> Self {
        Self {
            srtt: Some(initial_srtt),
            rttvar: initial_srtt / 2,
            min_deadline: min_deadline.max(Duration::from_millis(50)),
            tick_granularity: Duration::from_millis(50),
            samples: 0,
        }
    }

    /// Incorporate one observed round-trip time sample (from `Ping` -> `Pong`).
    pub fn record_rtt(&mut self, sample: Duration) {
        let sample = sample.max(Duration::from_millis(1));
        if self.samples == 0 {
            self.srtt = Some(sample);
            self.rttvar = sample / 2;
        } else if let Some(prev_srtt) = self.srtt {
            let diff = prev_srtt.abs_diff(sample);
            // RTTVAR <- 3/4 * RTTVAR + 1/4 * |SRTT - R|
            self.rttvar = (self.rttvar.mul_f64(0.75)) + (diff.mul_f64(0.25));
            // SRTT <- 7/8 * SRTT + 1/8 * R
            self.srtt = Some(prev_srtt.mul_f64(0.875) + sample.mul_f64(0.125));
        }
        self.samples = self.samples.saturating_add(1);
    }

    pub fn srtt(&self) -> Duration {
        self.srtt.unwrap_or(self.min_deadline)
    }

    pub fn rttvar(&self) -> Duration {
        self.rttvar
    }

    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// Suspect threshold `D = max(min_deadline, SRTT + max(4*RTTVAR, tick))`.
    pub fn suspect_deadline(&self) -> Duration {
        let srtt = self.srtt();
        let var_term = self.rttvar.saturating_mul(4).max(self.tick_granularity);
        srtt.saturating_add(var_term).max(self.min_deadline)
    }

    /// Failure threshold `3 * D`, used to declare a carrier unresponsive after
    /// keepalive silence.
    pub fn failure_deadline(&self) -> Duration {
        self.suspect_deadline().saturating_mul(3)
    }

    /// Effective keepalive send cadence scaled cleanly when SRTT is large.
    pub fn effective_keepalive_interval(&self, base: Duration) -> Duration {
        base.max(self.suspect_deadline().saturating_mul(2))
    }
}

/// Tunable configuration for [`StreamV2Client`] and [`StreamV2ServerSession`].
#[derive(Debug, Clone)]
pub struct StreamV2BridgeConfig {
    /// Bounded replay ring capacity per direction (bytes).
    pub ring_bytes: usize,
    /// Initial peer send credit granted at session open (bytes).
    pub initial_send_credit: u64,
    /// Consumed RX byte threshold before emitting a `WindowUpdate` credit refill.
    pub window_refill_threshold: usize,
    /// Unacknowledged RX byte threshold before emitting an immediate `Ack`.
    pub ack_coalesce_bytes: usize,
    /// Maximum delay before flushing a pending cumulative `Ack`.
    pub ack_coalesce_delay: Duration,
    /// Maximum payload carried in one `StreamFrame::Data`.
    pub max_data_chunk: usize,
    /// Initial SRTT assumption before the first `Ping`/`Pong` sample.
    pub initial_srtt: Duration,
    /// Minimum SRTT suspect deadline floor (`D >= min_liveness_floor`).
    pub min_liveness_floor: Duration,
    /// Base keepalive ping cadence.
    pub keepalive_interval: Duration,
    /// Maximum reconnect attempts (`0` means unlimited until `resume_grace_timeout`).
    pub max_reconnect_attempts: u32,
    /// Initial reconnect backoff delay.
    pub reconnect_backoff_min: Duration,
    /// Maximum reconnect backoff delay.
    pub reconnect_backoff_max: Duration,
    /// How long a detached server session stays alive awaiting `Resume`.
    pub resume_grace_timeout: Duration,
    /// Timeout for a single `Open`/`Resume` handshake on a newly dialed carrier.
    pub handshake_timeout: Duration,
    /// Maximum wait to drain an in-flight local write during quiesce-before-snapshot.
    pub quiesce_timeout: Duration,
    /// Whether carrier streams prepend [`STREAM_V2_MAGIC`] / [`STREAM_V2_ACK_MAGIC`].
    pub use_magic_preamble: bool,
}

impl Default for StreamV2BridgeConfig {
    fn default() -> Self {
        Self {
            ring_bytes: DEFAULT_STREAM_RING_BYTES,
            initial_send_credit: 512 * 1024,
            window_refill_threshold: 128 * 1024,
            ack_coalesce_bytes: 32 * 1024,
            ack_coalesce_delay: Duration::from_millis(25),
            max_data_chunk: 32 * 1024,
            initial_srtt: Duration::from_millis(100),
            min_liveness_floor: Duration::from_millis(250),
            keepalive_interval: Duration::from_secs(10),
            max_reconnect_attempts: 12,
            reconnect_backoff_min: Duration::from_millis(100),
            reconnect_backoff_max: Duration::from_secs(5),
            resume_grace_timeout: Duration::from_secs(120),
            handshake_timeout: Duration::from_secs(10),
            quiesce_timeout: Duration::from_secs(2),
            use_magic_preamble: true,
        }
    }
}

impl StreamV2BridgeConfig {
    fn effective_chunk_size(&self) -> usize {
        self.max_data_chunk.clamp(1024, MAX_STREAM_DATA_CHUNK)
    }

    fn effective_ring_bytes(&self) -> usize {
        self.ring_bytes.max(4096)
    }
}

/// Cumulative runtime telemetry for a `stream_v2` bridge session.
#[derive(Debug, Default)]
pub struct StreamV2Stats {
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub bytes_replayed: AtomicU64,
    pub reconnects: AtomicU64,
    pub make_before_break_swaps: AtomicU64,
    pub partial_writes_accounted: AtomicU64,
}

impl StreamV2Stats {
    pub fn snapshot(&self) -> StreamV2StatsSnapshot {
        StreamV2StatsSnapshot {
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            bytes_replayed: self.bytes_replayed.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            make_before_break_swaps: self.make_before_break_swaps.load(Ordering::Relaxed),
            partial_writes_accounted: self.partial_writes_accounted.load(Ordering::Relaxed),
        }
    }
}

/// Immutable snapshot of [`StreamV2Stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamV2StatsSnapshot {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub bytes_replayed: u64,
    pub reconnects: u64,
    pub make_before_break_swaps: u64,
    pub partial_writes_accounted: u64,
}

// ────────────────────────────────────────────────────────────────────────────
// Quiesce-Before-Snapshot Partial-Write Accounting Helper
// ────────────────────────────────────────────────────────────────────────────

/// Exact outcome of a quiesceable incremental write to a local socket/sink.
#[derive(Debug)]
pub struct PartialWriteOutcome {
    /// Exact number of bytes accepted by the local writer before completion,
    /// quiesce interruption, or I/O error.
    pub written: usize,
    /// `true` iff every byte in `data` was accepted.
    pub completed: bool,
    /// `true` iff the write paused because the quiesce signal fired mid-write.
    pub quiesced: bool,
    /// Underlying local sink I/O error, if any.
    pub error: Option<io::Error>,
}

/// Incrementally write `data` to `writer` while racing against `quiesce`.
///
/// Unlike `AsyncWriteExt::write_all` (which loses track of how many bytes
/// landed if cancelled mid-write), this helper always returns the exact
/// `written` count so the caller can feed it into
/// [`DirectionState::record_partial_write`] + [`DirectionState::commit_quiesce`].
pub async fn write_all_quiesceable<W, Q>(
    writer: &mut W,
    data: &[u8],
    quiesce: Q,
) -> PartialWriteOutcome
where
    W: AsyncWrite + Unpin,
    Q: Future<Output = ()>,
{
    tokio::pin!(quiesce);
    let mut written = 0usize;
    while written < data.len() {
        tokio::select! {
            biased;
            _ = &mut quiesce => {
                return PartialWriteOutcome {
                    written,
                    completed: false,
                    quiesced: true,
                    error: None,
                };
            }
            res = writer.write(&data[written..]) => {
                match res {
                    Ok(0) => {
                        return PartialWriteOutcome {
                            written,
                            completed: false,
                            quiesced: false,
                            error: Some(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "local sink wrote 0 bytes",
                            )),
                        };
                    }
                    Ok(n) => {
                        written += n;
                    }
                    Err(e) => {
                        return PartialWriteOutcome {
                            written,
                            completed: false,
                            quiesced: false,
                            error: Some(e),
                        };
                    }
                }
            }
        }
    }
    PartialWriteOutcome {
        written,
        completed: true,
        quiesced: false,
        error: None,
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Core Shared Carrier Pump (used by both Client & Server sessions)
// ────────────────────────────────────────────────────────────────────────────

enum CarrierLoopExit {
    /// Both directions completed cleanly (mutual EOF/HalfClose or Close).
    CleanClose,
    /// The underlying carrier dropped or timed out; local stream is still alive
    /// and ready to resume on a new carrier.
    CarrierLost(String),
    /// A make-before-break candidate swap was requested; local sink is quiesced
    /// and exact partial-write bytes are committed in `DirectionState`.
    QuiescedForSwap,
    /// Unrecoverable local I/O error or peer Reset.
    Fatal(StreamV2Error),
}

struct SharedPumpState {
    direction: DirectionState,
    srtt: SrttKeepaliveEstimator,
    unacked_rx_bytes: usize,
    pending_window_credit: usize,
    local_eof_sent: bool,
    /// `true` ONLY after our `StreamFrame::HalfClose` has actually been written
    /// and flushed onto the live carrier (or peer explicitly confirmed via `Close`).
    local_half_close_written: bool,
    peer_eof_received: bool,
}

impl SharedPumpState {
    fn new(cfg: &StreamV2BridgeConfig) -> Self {
        Self {
            direction: DirectionState::new(cfg.effective_ring_bytes(), cfg.initial_send_credit),
            srtt: SrttKeepaliveEstimator::new(cfg.initial_srtt, cfg.min_liveness_floor),
            unacked_rx_bytes: 0,
            pending_window_credit: 0,
            local_eof_sent: false,
            local_half_close_written: false,
            peer_eof_received: false,
        }
    }

    /// Strict clean-close predicate: requires empty replay queue, ALL outbound
    /// bytes acknowledged by peer (`acked_offset >= head_offset`), local
    /// `HalfClose` actually written/flushed on the carrier, and peer EOF received.
    fn is_cleanly_complete(&self, pending_replay: &VecDeque<StreamFrame>) -> bool {
        let all_tx_acked =
            self.direction.tx_ring().acked_offset() >= self.direction.tx_ring().head_offset();
        pending_replay.is_empty()
            && self.local_eof_sent
            && self.local_half_close_written
            && self.peer_eof_received
            && all_tx_acked
    }
}

/// Queue any unacknowledged bytes in `state.direction.tx_ring()` starting at
/// `peer_rx_acked` into `pending_replay` so [`pump_attached_carrier`] drains
/// them concurrently with reading inbound frames (preventing full-duplex pipe
/// deadlocks on small carrier buffers).
fn enqueue_unacked_tx_replay(
    epoch: AttachmentEpoch,
    peer_rx_acked: u64,
    state: &mut SharedPumpState,
    cfg: &StreamV2BridgeConfig,
    pending_replay: &mut VecDeque<StreamFrame>,
) -> Result<(), StreamV2Error> {
    if !state.direction.tx_ring().can_replay_from(peer_rx_acked) {
        let gap_bytes = state.direction.tx_ring().gap_from(peer_rx_acked);
        return Err(StreamV2Error::ReplayOverflow { gap_bytes });
    }

    state.direction.tx_ring_mut().ack(peer_rx_acked);
    // Replenish send credit on resume so a WindowUpdate lost on the prior
    // carrier cannot stall outbound flow control.
    let target_credit = cfg.initial_send_credit;
    if state.direction.send_credit() < target_credit {
        let missing = (target_credit - state.direction.send_credit()).min(u32::MAX as u64) as u32;
        state.direction.add_send_credit(missing);
    }

    if let Some(pending) = state.direction.tx_ring().unacked_from(peer_rx_acked)
        && !pending.is_empty()
    {
        let chunk_sz = cfg.effective_chunk_size();
        let mut seq = peer_rx_acked;
        for chunk in pending.chunks(chunk_sz) {
            pending_replay.push_back(StreamFrame::Data {
                epoch,
                seq,
                bytes: chunk.to_vec(),
            });
            seq = seq.saturating_add(chunk.len() as u64);
        }
    }

    if state.local_eof_sent
        && let Some(final_seq) = state.direction.tx_half_closed_at()
    {
        state.local_half_close_written = false;
        pending_replay.push_back(StreamFrame::HalfClose { epoch, final_seq });
    }

    Ok(())
}

/// Command passed into the single serialized carrier writer task so every frame
/// (replay or live) is written atomically via `write_all` + `flush` with zero
/// mid-frame cancellation or cross-frame prefix interleaving.
struct OutboundFrameCmd {
    encoded: Vec<u8>,
    is_half_close: bool,
    replay_data_len: usize,
    done: Option<oneshot::Sender<Result<(), String>>>,
}

enum CarrierWriterEvent {
    ReplayDataWritten(usize),
    HalfCloseWritten,
    Failed(String),
}

const CARRIER_WRITER_QUEUE_CAP: usize = 64;
const CARRIER_WRITER_CONTROL_RESERVE: usize = 8;

async fn enqueue_outbound_frame(
    writer_tx: &mpsc::Sender<OutboundFrameCmd>,
    frame: &StreamFrame,
    is_half_close: bool,
) -> Result<(), String> {
    let encoded = frame.encode().map_err(|e| e.to_string())?;
    writer_tx
        .send(OutboundFrameCmd {
            encoded,
            is_half_close,
            replay_data_len: 0,
            done: None,
        })
        .await
        .map_err(|_| "carrier writer task stopped".to_string())
}

async fn flush_terminal_outbound_frame(
    writer_tx: &mpsc::Sender<OutboundFrameCmd>,
    frame: &StreamFrame,
    timeout: Duration,
) -> Result<(), String> {
    let encoded = frame.encode().map_err(|e| e.to_string())?;
    let (done_tx, done_rx) = oneshot::channel();
    writer_tx
        .send(OutboundFrameCmd {
            encoded,
            is_half_close: false,
            replay_data_len: 0,
            done: Some(done_tx),
        })
        .await
        .map_err(|_| "carrier writer task stopped".to_string())?;
    match tokio::time::timeout(timeout, done_rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err("carrier writer dropped before flushing terminal frame".into()),
        Err(_) => Err("timed out flushing terminal frame on carrier".into()),
    }
}

/// Run one attached carrier epoch pumping bidirectionally between `(local_rx, local_tx)`
/// and `carrier`, stopping cleanly on mutual EOF, carrier drop, or `swap_signal`.
///
/// Uses a persistent [`StreamFrameDecoder`] + cancel-safe `AsyncReadExt::read`
/// for inbound framing (competing `select!` branches NEVER discard partial frame
/// bytes) and a dedicated serialized writer task for atomic per-frame `write_all`
/// (replay and live frames NEVER interleave or leave partial prefixes).
#[allow(clippy::too_many_arguments)]
async fn pump_attached_carrier<LR, LW, C>(
    local_rx: &mut LR,
    local_tx: &mut LW,
    carrier: C,
    epoch: AttachmentEpoch,
    state: &mut SharedPumpState,
    pending_replay: &mut VecDeque<StreamFrame>,
    cfg: &StreamV2BridgeConfig,
    stats: &StreamV2Stats,
    swap_notify: &Notify,
    swap_requested: &AtomicBool,
    is_client: bool,
) -> CarrierLoopExit
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut carrier_rx, mut carrier_tx) = tokio::io::split(carrier);
    let chunk_sz = cfg.effective_chunk_size();
    let mut local_read_buf = vec![0u8; chunk_sz];
    let mut carrier_read_buf = vec![0u8; chunk_sz.max(16 * 1024)];
    let mut frame_decoder = StreamFrameDecoder::new();

    let (writer_tx, mut writer_rx) = mpsc::channel::<OutboundFrameCmd>(CARRIER_WRITER_QUEUE_CAP);
    let (writer_ev_tx, mut writer_ev_rx) = mpsc::unbounded_channel::<CarrierWriterEvent>();
    let writer_task = tokio::spawn(async move {
        while let Some(cmd) = writer_rx.recv().await {
            let write_res = async {
                carrier_tx.write_all(&cmd.encoded).await?;
                carrier_tx.flush().await
            }
            .await;
            match write_res {
                Ok(()) => {
                    if cmd.replay_data_len > 0 {
                        let _ =
                            writer_ev_tx.send(CarrierWriterEvent::ReplayDataWritten(cmd.replay_data_len));
                    }
                    if cmd.is_half_close {
                        let _ = writer_ev_tx.send(CarrierWriterEvent::HalfCloseWritten);
                    }
                    if let Some(done) = cmd.done {
                        let _ = done.send(Ok(()));
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if let Some(done) = cmd.done {
                        let _ = done.send(Err(msg.clone()));
                    }
                    let _ = writer_ev_tx.send(CarrierWriterEvent::Failed(msg));
                    break;
                }
            }
        }
    });

    let started = Instant::now();
    let mut last_rx_activity = Instant::now();
    let mut pending_ping_sent: Option<(u64, Instant)> = None;
    let mut ack_deadline: Option<tokio::time::Instant> = None;
    let mut keepalive_timer = tokio::time::interval(cfg.keepalive_interval);
    keepalive_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive_timer.tick().await;

    let exit = 'pump: loop {
        // Drain any completed writer events (HalfClose written, replay accounting, or failure).
        while let Ok(ev) = writer_ev_rx.try_recv() {
            match ev {
                CarrierWriterEvent::ReplayDataWritten(n) => {
                    stats.bytes_replayed.fetch_add(n as u64, Ordering::Relaxed);
                }
                CarrierWriterEvent::HalfCloseWritten => {
                    state.local_half_close_written = true;
                }
                CarrierWriterEvent::Failed(msg) => {
                    if state.is_cleanly_complete(pending_replay) {
                        break 'pump CarrierLoopExit::CleanClose;
                    }
                    break 'pump CarrierLoopExit::CarrierLost(msg);
                }
            }
        }

        if state.is_cleanly_complete(pending_replay) {
            let close_frame = StreamFrame::Close {
                epoch,
                reason: "eof".into(),
            };
            let _ = flush_terminal_outbound_frame(
                &writer_tx,
                &close_frame,
                Duration::from_millis(500),
            )
            .await;
            break 'pump CarrierLoopExit::CleanClose;
        }
        if swap_requested.load(Ordering::Acquire) {
            state.direction.begin_quiesce();
            let _ = state.direction.commit_quiesce();
            break 'pump CarrierLoopExit::QuiescedForSwap;
        }

        // Process at most one already-decoded inbound frame per iteration so
        // CleanClose and swap_requested are re-evaluated promptly between frames.
        match frame_decoder.next_frame() {
            Ok(Some(frame)) => {
                last_rx_activity = Instant::now();
                match frame {
                    StreamFrame::Data {
                        epoch: fe,
                        seq,
                        bytes,
                    } => {
                        if fe != epoch {
                            debug!(?fe, ?epoch, "stream_v2 ignoring stale-epoch Data frame");
                            continue;
                        }
                        let fresh = match state.direction.fresh_rx_slice(seq, &bytes) {
                            Ok(slice) => slice.to_vec(),
                            Err(_) => continue,
                        };
                        if fresh.is_empty() {
                            // Duplicate / already-committed range: nudge peer with cumulative ACK.
                            let upto = state.direction.rx_committed();
                            let _ = enqueue_outbound_frame(
                                &writer_tx,
                                &StreamFrame::Ack { epoch, upto },
                                false,
                            )
                            .await;
                            continue;
                        }

                        // Quiesce-before-snapshot aware write to local sink:
                        // if a carrier swap triggers mid-write, record the exact
                        // partial byte count so resume starts at the exact byte!
                        let quiesce_wait = async {
                            loop {
                                if swap_requested.load(Ordering::Acquire) {
                                    return;
                                }
                                swap_notify.notified().await;
                            }
                        };
                        let outcome =
                            write_all_quiesceable(local_tx, &fresh, quiesce_wait).await;

                        if outcome.quiesced {
                            state.direction.begin_quiesce();
                            if outcome.written > 0 {
                                let _ = state.direction.record_partial_write(outcome.written);
                                stats
                                    .bytes_rx
                                    .fetch_add(outcome.written as u64, Ordering::Relaxed);
                                stats
                                    .partial_writes_accounted
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            let _ = state.direction.commit_quiesce();
                            break 'pump CarrierLoopExit::QuiescedForSwap;
                        }

                        if let Some(err) = outcome.error {
                            if outcome.written > 0 {
                                state.direction.begin_quiesce();
                                let _ = state.direction.record_partial_write(outcome.written);
                                let _ = state.direction.commit_quiesce();
                                stats
                                    .bytes_rx
                                    .fetch_add(outcome.written as u64, Ordering::Relaxed);
                                stats
                                    .partial_writes_accounted
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            let reset = StreamFrame::Reset {
                                epoch,
                                code: 2,
                                reason: format!("local write failed: {err}"),
                            };
                            let _ = flush_terminal_outbound_frame(
                                &writer_tx,
                                &reset,
                                Duration::from_millis(200),
                            )
                            .await;
                            break 'pump CarrierLoopExit::Fatal(StreamV2Error::Io(err));
                        }

                        let _ = state.direction.advance_rx(outcome.written);
                        stats
                            .bytes_rx
                            .fetch_add(outcome.written as u64, Ordering::Relaxed);
                        state.unacked_rx_bytes =
                            state.unacked_rx_bytes.saturating_add(outcome.written);
                        state.pending_window_credit =
                            state.pending_window_credit.saturating_add(outcome.written);

                        if state.unacked_rx_bytes >= cfg.ack_coalesce_bytes {
                            let upto = state.direction.rx_committed();
                            if let Err(e) = enqueue_outbound_frame(
                                &writer_tx,
                                &StreamFrame::Ack { epoch, upto },
                                false,
                            )
                            .await
                            {
                                break 'pump CarrierLoopExit::CarrierLost(e);
                            }
                            state.unacked_rx_bytes = 0;
                            ack_deadline = None;
                        } else if ack_deadline.is_none() {
                            ack_deadline =
                                Some(tokio::time::Instant::now() + cfg.ack_coalesce_delay);
                        }

                        if state.pending_window_credit >= cfg.window_refill_threshold {
                            let credit_bytes =
                                state.pending_window_credit.min(u32::MAX as usize) as u32;
                            if let Err(e) = enqueue_outbound_frame(
                                &writer_tx,
                                &StreamFrame::WindowUpdate {
                                    epoch,
                                    credit_bytes,
                                },
                                false,
                            )
                            .await
                            {
                                break 'pump CarrierLoopExit::CarrierLost(e);
                            }
                            state.pending_window_credit = 0;
                        }
                    }
                    StreamFrame::Ack { epoch: fe, upto } => {
                        if fe != epoch {
                            continue;
                        }
                        state.direction.tx_ring_mut().ack(upto);
                    }
                    StreamFrame::WindowUpdate {
                        epoch: fe,
                        credit_bytes,
                    } => {
                        if fe != epoch {
                            continue;
                        }
                        state.direction.add_send_credit(credit_bytes);
                    }
                    StreamFrame::HalfClose {
                        epoch: fe,
                        final_seq,
                    } => {
                        if fe != epoch {
                            continue;
                        }
                        state.direction.mark_rx_half_close(final_seq);
                        if state.direction.rx_committed() >= final_seq && !state.peer_eof_received {
                            state.peer_eof_received = true;
                            let _ = local_tx.shutdown().await;
                            // Immediately ACK up to final_seq so the peer knows all
                            // tail bytes landed and can finish CleanClose safely.
                            let _ = enqueue_outbound_frame(
                                &writer_tx,
                                &StreamFrame::Ack {
                                    epoch,
                                    upto: state.direction.rx_committed(),
                                },
                                false,
                            )
                            .await;
                            state.unacked_rx_bytes = 0;
                            ack_deadline = None;
                        }
                    }
                    StreamFrame::Ping { t_ms } => {
                        if let Err(e) = enqueue_outbound_frame(
                            &writer_tx,
                            &StreamFrame::Pong { t_ms },
                            false,
                        )
                        .await
                        {
                            break 'pump CarrierLoopExit::CarrierLost(e);
                        }
                    }
                    StreamFrame::Pong { t_ms } => {
                        if let Some((sent_t, sent_at)) = pending_ping_sent
                            && sent_t == t_ms
                        {
                            state.srtt.record_rtt(sent_at.elapsed());
                            pending_ping_sent = None;
                        }
                    }
                    StreamFrame::Suspend { reason, .. } => {
                        break 'pump CarrierLoopExit::CarrierLost(format!(
                            "peer suspended carrier: {reason}"
                        ));
                    }
                    StreamFrame::Close { epoch: fe, .. } => {
                        if fe != epoch {
                            continue;
                        }
                        if !state.peer_eof_received {
                            state.peer_eof_received = true;
                            let _ = local_tx.shutdown().await;
                        }
                        // Peer only emits Close after receiving our HalfClose & all bytes.
                        if state.local_eof_sent {
                            let head = state.direction.tx_ring().head_offset();
                            state.direction.tx_ring_mut().ack(head);
                            pending_replay.clear();
                            state.local_half_close_written = true;
                            break 'pump CarrierLoopExit::CleanClose;
                        }
                    }
                    StreamFrame::Reset {
                        epoch: fe,
                        code,
                        reason,
                    } => {
                        if fe != epoch {
                            continue;
                        }
                        break 'pump CarrierLoopExit::Fatal(StreamV2Error::Reset { code, reason });
                    }
                    StreamFrame::Refused { code, detail } => {
                        break 'pump CarrierLoopExit::Fatal(StreamV2Error::Refused { code, detail });
                    }
                    StreamFrame::Open { .. }
                    | StreamFrame::Opened { .. }
                    | StreamFrame::Resume { .. }
                    | StreamFrame::Resumed { .. } => {
                        debug!("stream_v2 ignoring unexpected handshake frame on live carrier");
                    }
                }

                // If peer previously sent HalfClose and we just caught up to final_seq.
                if !state.peer_eof_received
                    && let Some(final_seq) = state.direction.rx_half_closed_at()
                    && state.direction.rx_committed() >= final_seq
                {
                    state.peer_eof_received = true;
                    let _ = local_tx.shutdown().await;
                    let _ = enqueue_outbound_frame(
                        &writer_tx,
                        &StreamFrame::Ack {
                            epoch,
                            upto: state.direction.rx_committed(),
                        },
                        false,
                    )
                    .await;
                    state.unacked_rx_bytes = 0;
                    ack_deadline = None;
                }
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                if state.is_cleanly_complete(pending_replay) {
                    break 'pump CarrierLoopExit::CleanClose;
                }
                break 'pump CarrierLoopExit::CarrierLost(e.to_string());
            }
        }

        // Only read fresh local bytes once queued replay frames have drained,
        // when we have send credit + replay ring headroom, and when the writer
        // queue retains headroom reserved for control frames (Ack/Pong/HalfClose).
        let has_replay = !pending_replay.is_empty();
        let can_read_local = !has_replay
            && !state.local_eof_sent
            && state.direction.send_credit() > 0
            && state.direction.tx_ring().buffered_len() < state.direction.tx_ring().max_bytes()
            && writer_tx.capacity() > CARRIER_WRITER_CONTROL_RESERVE;

        let max_read = if can_read_local {
            let credit_cap = state.direction.send_credit().min(chunk_sz as u64) as usize;
            let ring_room = state
                .direction
                .tx_ring()
                .max_bytes()
                .saturating_sub(state.direction.tx_ring().buffered_len());
            credit_cap.min(ring_room).min(local_read_buf.len()).max(1)
        } else {
            0
        };

        let ack_sleep = async {
            match ack_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;

            _ = swap_notify.notified() => {
                if swap_requested.load(Ordering::Acquire) {
                    state.direction.begin_quiesce();
                    let _ = state.direction.commit_quiesce();
                    break 'pump CarrierLoopExit::QuiescedForSwap;
                }
            }

            ev = writer_ev_rx.recv() => {
                match ev {
                    Some(CarrierWriterEvent::ReplayDataWritten(n)) => {
                        stats.bytes_replayed.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Some(CarrierWriterEvent::HalfCloseWritten) => {
                        state.local_half_close_written = true;
                    }
                    Some(CarrierWriterEvent::Failed(msg)) => {
                        if state.is_cleanly_complete(pending_replay) {
                            break 'pump CarrierLoopExit::CleanClose;
                        }
                        break 'pump CarrierLoopExit::CarrierLost(msg);
                    }
                    None => {
                        if state.is_cleanly_complete(pending_replay) {
                            break 'pump CarrierLoopExit::CleanClose;
                        }
                        break 'pump CarrierLoopExit::CarrierLost("carrier writer stopped".into());
                    }
                }
            }

            // Cancel-safe reservation into the serialized writer queue for replay frames.
            permit_res = writer_tx.reserve(), if has_replay => {
                match permit_res {
                    Ok(permit) => {
                        if let Some(frame) = pending_replay.pop_front() {
                            let is_half_close = matches!(frame, StreamFrame::HalfClose { .. });
                            let replay_data_len = match &frame {
                                StreamFrame::Data { bytes, .. } => bytes.len(),
                                _ => 0,
                            };
                            match frame.encode() {
                                Ok(encoded) => {
                                    permit.send(OutboundFrameCmd {
                                        encoded,
                                        is_half_close,
                                        replay_data_len,
                                        done: None,
                                    });
                                }
                                Err(e) => {
                                    break 'pump CarrierLoopExit::Fatal(StreamV2Error::Frame(e));
                                }
                            }
                        }
                    }
                    Err(_) => {
                        if state.is_cleanly_complete(pending_replay) {
                            break 'pump CarrierLoopExit::CleanClose;
                        }
                        break 'pump CarrierLoopExit::CarrierLost("carrier writer closed during replay".into());
                    }
                }
            }

            // Cancel-safe raw byte read into persistent StreamFrameDecoder: competing
            // select! branches NEVER discard partially received frame prefixes!
            carrier_res = carrier_rx.read(&mut carrier_read_buf) => {
                match carrier_res {
                    Ok(0) => {
                        if frame_decoder.buffered_len() == 0
                            && state.is_cleanly_complete(pending_replay)
                        {
                            break 'pump CarrierLoopExit::CleanClose;
                        }
                        break 'pump CarrierLoopExit::CarrierLost("carrier EOF".into());
                    }
                    Ok(n) => {
                        frame_decoder.push(&carrier_read_buf[..n]);
                    }
                    Err(e) => {
                        if frame_decoder.buffered_len() == 0
                            && state.is_cleanly_complete(pending_replay)
                        {
                            break 'pump CarrierLoopExit::CleanClose;
                        }
                        break 'pump CarrierLoopExit::CarrierLost(e.to_string());
                    }
                }
            }

            read_res = local_rx.read(&mut local_read_buf[..max_read]), if can_read_local => {
                match read_res {
                    Ok(0) => {
                        let final_seq = state.direction.tx_ring().head_offset();
                        state.direction.mark_tx_half_close(final_seq);
                        state.local_eof_sent = true;
                        state.local_half_close_written = false;
                        let hc = StreamFrame::HalfClose { epoch, final_seq };
                        if let Err(e) = enqueue_outbound_frame(&writer_tx, &hc, true).await {
                            break 'pump CarrierLoopExit::CarrierLost(e);
                        }
                    }
                    Ok(n) => {
                        let chunk = &local_read_buf[..n];
                        let seq = state.direction.tx_ring_mut().push(chunk);
                        let _ = state.direction.consume_send_credit(n);
                        stats.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
                        let data_frame = StreamFrame::Data {
                            epoch,
                            seq,
                            bytes: chunk.to_vec(),
                        };
                        if let Err(e) = enqueue_outbound_frame(&writer_tx, &data_frame, false).await {
                            break 'pump CarrierLoopExit::CarrierLost(e);
                        }
                    }
                    Err(e) => {
                        let reset = StreamFrame::Reset {
                            epoch,
                            code: 3,
                            reason: format!("local read error: {e}"),
                        };
                        let _ = flush_terminal_outbound_frame(
                            &writer_tx,
                            &reset,
                            Duration::from_millis(200),
                        )
                        .await;
                        break 'pump CarrierLoopExit::Fatal(StreamV2Error::Io(e));
                    }
                }
            }

            _ = ack_sleep, if ack_deadline.is_some() => {
                ack_deadline = None;
                if state.unacked_rx_bytes > 0 {
                    let upto = state.direction.rx_committed();
                    if let Err(e) = enqueue_outbound_frame(
                        &writer_tx,
                        &StreamFrame::Ack { epoch, upto },
                        false,
                    )
                    .await
                    {
                        break 'pump CarrierLoopExit::CarrierLost(e);
                    }
                    state.unacked_rx_bytes = 0;
                }
                if state.pending_window_credit > 0 {
                    let credit_bytes = state.pending_window_credit.min(u32::MAX as usize) as u32;
                    if let Err(e) = enqueue_outbound_frame(
                        &writer_tx,
                        &StreamFrame::WindowUpdate {
                            epoch,
                            credit_bytes,
                        },
                        false,
                    )
                    .await
                    {
                        break 'pump CarrierLoopExit::CarrierLost(e);
                    }
                    state.pending_window_credit = 0;
                }
            }

            _ = keepalive_timer.tick() => {
                let failure_dl = state
                    .srtt
                    .failure_deadline()
                    .max(cfg.keepalive_interval.saturating_mul(3));
                if last_rx_activity.elapsed() > failure_dl {
                    break 'pump CarrierLoopExit::CarrierLost(format!(
                        "keepalive silence exceeded {}ms",
                        failure_dl.as_millis()
                    ));
                }
                if is_client && pending_ping_sent.is_none() {
                    let t_ms = started.elapsed().as_millis() as u64;
                    if let Err(e) = enqueue_outbound_frame(
                        &writer_tx,
                        &StreamFrame::Ping { t_ms },
                        false,
                    )
                    .await
                    {
                        break 'pump CarrierLoopExit::CarrierLost(e);
                    }
                    pending_ping_sent = Some((t_ms, Instant::now()));
                }
            }
        }
    };

    drop(writer_tx);
    match exit {
        CarrierLoopExit::CleanClose => {
            let _ = tokio::time::timeout(Duration::from_millis(250), writer_task).await;
        }
        _ => {
            writer_task.abort();
        }
    }
    exit
}

// ────────────────────────────────────────────────────────────────────────────
// StreamV2Client & Make-Before-Break Handoff Handle
// ────────────────────────────────────────────────────────────────────────────

/// Control handle for a live [`StreamV2Client`], enabling make-before-break
/// candidate carrier handoff and telemetry inspection while streaming.
pub struct StreamV2ClientHandle<C> {
    stream_id: StreamId,
    candidate_tx: mpsc::Sender<C>,
    swap_requested: Arc<AtomicBool>,
    swap_notify: Arc<Notify>,
    stats: Arc<StreamV2Stats>,
}

impl<C> Clone for StreamV2ClientHandle<C> {
    fn clone(&self) -> Self {
        Self {
            stream_id: self.stream_id,
            candidate_tx: self.candidate_tx.clone(),
            swap_requested: Arc::clone(&self.swap_requested),
            swap_notify: Arc::clone(&self.swap_notify),
            stats: Arc::clone(&self.stats),
        }
    }
}

impl<C> StreamV2ClientHandle<C> {
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub fn stats(&self) -> StreamV2StatsSnapshot {
        self.stats.snapshot()
    }

    /// Offer a pre-warmed replacement carrier for make-before-break handoff.
    /// The active carrier quiesces any in-flight write, promotes the candidate
    /// with exact partial-write offsets, and then retires the old carrier.
    pub async fn offer_candidate(&self, candidate: C) -> Result<(), StreamV2Error> {
        self.candidate_tx
            .send(candidate)
            .await
            .map_err(|_| StreamV2Error::Closed("stream_v2 client loop exited".into()))?;
        self.swap_requested.store(true, Ordering::Release);
        self.swap_notify.notify_waiters();
        Ok(())
    }
}

/// Resumable client-side `meshharbor-stream@v2` bridge.
pub struct StreamV2Client<C> {
    stream_id: StreamId,
    kind: StreamKind,
    target: String,
    metadata_json: serde_json::Value,
    config: StreamV2BridgeConfig,
    resume_secret: [u8; 32],
    candidate_id: [u8; 16],
    stats: Arc<StreamV2Stats>,
    candidate_tx: mpsc::Sender<C>,
    candidate_rx: mpsc::Receiver<C>,
    swap_requested: Arc<AtomicBool>,
    swap_notify: Arc<Notify>,
}

impl<C> StreamV2Client<C>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(kind: StreamKind, target: impl Into<String>, config: StreamV2BridgeConfig) -> Self {
        let (candidate_tx, candidate_rx) = mpsc::channel(4);
        Self {
            stream_id: StreamId::generate(),
            kind,
            target: target.into(),
            metadata_json: serde_json::Value::Null,
            config,
            resume_secret: generate_resume_secret(),
            candidate_id: generate_candidate_id(),
            stats: Arc::new(StreamV2Stats::default()),
            candidate_tx,
            candidate_rx,
            swap_requested: Arc::new(AtomicBool::new(false)),
            swap_notify: Arc::new(Notify::new()),
        }
    }

    pub fn with_metadata(mut self, metadata_json: serde_json::Value) -> Self {
        self.metadata_json = metadata_json;
        self
    }

    pub fn with_resume_secret(mut self, secret: [u8; 32]) -> Self {
        self.resume_secret = secret;
        self
    }

    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub fn resume_secret(&self) -> &[u8; 32] {
        &self.resume_secret
    }

    pub fn handle(&self) -> StreamV2ClientHandle<C> {
        StreamV2ClientHandle {
            stream_id: self.stream_id,
            candidate_tx: self.candidate_tx.clone(),
            swap_requested: Arc::clone(&self.swap_requested),
            swap_notify: Arc::clone(&self.swap_notify),
            stats: Arc::clone(&self.stats),
        }
    }

    /// Run the client bridge between `(local_rx, local_tx)` and carriers
    /// produced by `dial_carrier(attempt)`.
    ///
    /// Automatically performs:
    /// 1. Initial `Open` -> `Opened` handshake (with shared resume secret in
    ///    `metadata_json["resume_secret_hex"]` or pre-shared key).
    /// 2. Bidirectional pumping with replay ring + credit flow control.
    /// 3. Lossless reconnect or make-before-break candidate handoff with
    ///    quiesce-before-snapshot partial-write accounting on carrier drop.
    pub async fn run<LR, LW, Dial, DialFut>(
        mut self,
        mut local_rx: LR,
        mut local_tx: LW,
        mut dial_carrier: Dial,
    ) -> Result<StreamV2StatsSnapshot, StreamV2Error>
    where
        LR: AsyncRead + Unpin + Send,
        LW: AsyncWrite + Unpin + Send,
        Dial: FnMut(u32) -> DialFut,
        DialFut: Future<Output = Result<C, io::Error>>,
    {
        // Embed resume secret in Open metadata so server & client share a
        // session-scoped authentication key across carrier reconnects.
        let mut meta = match self.metadata_json.clone() {
            serde_json::Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        meta.insert(
            "resume_secret_hex".to_string(),
            serde_json::Value::String(hex::encode(self.resume_secret)),
        );
        meta.insert(
            "candidate_id_hex".to_string(),
            serde_json::Value::String(hex::encode(self.candidate_id)),
        );

        let mut initial_carrier = dial_carrier(0).await?;
        let open_frame = StreamFrame::Open {
            stream_id: self.stream_id,
            kind: self.kind,
            protocol_version: STREAM_PROTO_VERSION,
            target: self.target.clone(),
            metadata_json: serde_json::Value::Object(meta),
            ring_bytes: self.config.effective_ring_bytes() as u32,
        };

        let opened_frame = self
            .send_handshake_and_read(&mut initial_carrier, &open_frame)
            .await?;
        let (mut current_epoch, mut server_nonce) = match opened_frame {
            StreamFrame::Opened {
                stream_id,
                resume_token_hash,
                epoch,
                ring_bytes: _,
                server_nonce,
            } => {
                if stream_id != self.stream_id {
                    return Err(StreamV2Error::Protocol(format!(
                        "mismatched stream_id in Opened: expected {}, got {stream_id}",
                        self.stream_id
                    )));
                }
                let expected_hash = derive_resume_token_hash(&self.resume_secret, &self.stream_id);
                if resume_token_hash != expected_hash {
                    return Err(StreamV2Error::Protocol(
                        "resume_token_hash mismatch in Opened".into(),
                    ));
                }
                (epoch, server_nonce)
            }
            StreamFrame::Refused { code, detail } => {
                return Err(StreamV2Error::Refused { code, detail });
            }
            other => {
                return Err(StreamV2Error::Protocol(format!(
                    "expected Opened after Open, got {other:?}"
                )));
            }
        };

        let mut state = SharedPumpState::new(&self.config);
        let mut pending_replay: VecDeque<StreamFrame> = VecDeque::new();
        let mut active_carrier = initial_carrier;

        loop {
            let exit = pump_attached_carrier(
                &mut local_rx,
                &mut local_tx,
                active_carrier,
                current_epoch,
                &mut state,
                &mut pending_replay,
                &self.config,
                &self.stats,
                &self.swap_notify,
                &self.swap_requested,
                true,
            )
            .await;

            match exit {
                CarrierLoopExit::CleanClose => return Ok(self.stats.snapshot()),
                CarrierLoopExit::Fatal(err) => return Err(err),
                CarrierLoopExit::QuiescedForSwap => {
                    self.swap_requested.store(false, Ordering::Release);
                    if state.is_cleanly_complete(&pending_replay) {
                        return Ok(self.stats.snapshot());
                    }
                    let Some(mut cand) = self.candidate_rx.recv().await else {
                        return Err(StreamV2Error::Closed("candidate channel closed".into()));
                    };
                    let next_epoch = current_epoch.next();
                    pending_replay.clear();
                    let new_epoch = self
                        .perform_resume_handshake(
                            &mut cand,
                            next_epoch,
                            &server_nonce,
                            &mut state,
                            &mut pending_replay,
                        )
                        .await?;
                    current_epoch = new_epoch;
                    self.stats
                        .make_before_break_swaps
                        .fetch_add(1, Ordering::Relaxed);
                    active_carrier = cand;
                }
                CarrierLoopExit::CarrierLost(why) => {
                    if state.is_cleanly_complete(&pending_replay) {
                        return Ok(self.stats.snapshot());
                    }
                    debug!(
                        stream_id = %self.stream_id,
                        epoch = %current_epoch,
                        %why,
                        "stream_v2 client carrier lost; beginning lossless reconnect"
                    );
                    state.direction.begin_quiesce();
                    let _ = state.direction.commit_quiesce();

                    let mut attempts = 0u32;
                    let mut backoff = self.config.reconnect_backoff_min;
                    let grace_deadline = Instant::now() + self.config.resume_grace_timeout;
                    let mut last_error = why;

                    let reattached = loop {
                        // Prefer a pre-offered make-before-break candidate if already queued!
                        if let Ok(mut cand) = self.candidate_rx.try_recv() {
                            self.swap_requested.store(false, Ordering::Release);
                            let next_epoch = current_epoch.next();
                            pending_replay.clear();
                            match self
                                .perform_resume_handshake(
                                    &mut cand,
                                    next_epoch,
                                    &server_nonce,
                                    &mut state,
                                    &mut pending_replay,
                                )
                                .await
                            {
                                Ok(new_epoch) => {
                                    current_epoch = new_epoch;
                                    self.stats
                                        .make_before_break_swaps
                                        .fetch_add(1, Ordering::Relaxed);
                                    break cand;
                                }
                                Err(e) => {
                                    last_error = e.to_string();
                                }
                            }
                        }

                        if self.config.max_reconnect_attempts > 0
                            && attempts >= self.config.max_reconnect_attempts
                        {
                            return Err(StreamV2Error::ReconnectExhausted {
                                attempts,
                                last_error,
                            });
                        }
                        if Instant::now() >= grace_deadline {
                            return Err(StreamV2Error::ReconnectExhausted {
                                attempts,
                                last_error,
                            });
                        }
                        attempts = attempts.saturating_add(1);

                        match dial_carrier(attempts).await {
                            Ok(mut new_carrier) => {
                                let next_epoch = current_epoch.next();
                                pending_replay.clear();
                                match self
                                    .perform_resume_handshake(
                                        &mut new_carrier,
                                        next_epoch,
                                        &server_nonce,
                                        &mut state,
                                        &mut pending_replay,
                                    )
                                    .await
                                {
                                    Ok(new_epoch) => {
                                        current_epoch = new_epoch;
                                        self.stats.reconnects.fetch_add(1, Ordering::Relaxed);
                                        break new_carrier;
                                    }
                                    Err(
                                        e @ (StreamV2Error::Refused {
                                            code:
                                                StreamRefuseCode::UnknownStream
                                                | StreamRefuseCode::BadProof
                                                | StreamRefuseCode::ReplayOverflow
                                                | StreamRefuseCode::Closed
                                                | StreamRefuseCode::PolicyDenied,
                                            ..
                                        }
                                        | StreamV2Error::ReplayOverflow { .. }),
                                    ) => return Err(e),
                                    Err(e) => {
                                        last_error = e.to_string();
                                    }
                                }
                            }
                            Err(e) => {
                                last_error = e.to_string();
                            }
                        }

                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(self.config.reconnect_backoff_max);
                    };

                    let _ = &mut server_nonce;
                    active_carrier = reattached;
                }
            }
        }
    }

    async fn send_handshake_and_read(
        &self,
        carrier: &mut C,
        frame: &StreamFrame,
    ) -> Result<StreamFrame, StreamV2Error> {
        if self.config.use_magic_preamble {
            match probe_stream_v2_client(carrier, frame, self.config.handshake_timeout).await? {
                ClientProbeOutcome::StreamV2 { frame, .. } => Ok(frame),
                ClientProbeOutcome::LegacyPeer { .. } => Err(StreamV2Error::Protocol(
                    "peer did not acknowledge stream_v2 magic preamble".into(),
                )),
            }
        } else {
            frame.write_to(carrier).await?;
            tokio::time::timeout(self.config.handshake_timeout, StreamFrame::read_from(carrier))
                .await
                .map_err(|_| {
                    StreamV2Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for stream_v2 handshake reply",
                    ))
                })??
                .ok_or_else(|| {
                    StreamV2Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF waiting for stream_v2 handshake reply",
                    ))
                })
        }
    }

    async fn perform_resume_handshake(
        &self,
        carrier: &mut C,
        next_epoch: AttachmentEpoch,
        server_nonce: &[u8; 32],
        state: &mut SharedPumpState,
        pending_replay: &mut VecDeque<StreamFrame>,
    ) -> Result<AttachmentEpoch, StreamV2Error> {
        let client_nonce = generate_nonce();
        let rx_acked = state.direction.rx_committed();
        let last_tx_seq = state.direction.tx_ring().head_offset();
        let proof = compute_client_resume_proof(
            &self.resume_secret,
            &self.stream_id,
            next_epoch,
            &self.candidate_id,
            rx_acked,
            &client_nonce,
            server_nonce,
        );
        let resume_frame = StreamFrame::Resume {
            stream_id: self.stream_id,
            epoch: next_epoch,
            candidate_id: self.candidate_id,
            role: StreamRole::Active,
            peer_rx_acked: rx_acked,
            last_tx_seq,
            proof,
            client_nonce,
        };
        let reply = self.send_handshake_and_read(carrier, &resume_frame).await?;
        match reply {
            StreamFrame::Resumed {
                epoch,
                peer_rx_acked,
                server_proof,
                replay_from: _,
                partial_write_acked: _,
                truncated_gap_bytes,
            } => {
                if epoch < next_epoch {
                    return Err(StreamV2Error::Protocol(format!(
                        "server returned stale epoch {epoch} (expected >= {next_epoch})"
                    )));
                }
                if !verify_server_resume_proof(
                    &self.resume_secret,
                    &self.stream_id,
                    epoch,
                    &self.candidate_id,
                    peer_rx_acked,
                    &client_nonce,
                    server_nonce,
                    &server_proof,
                ) {
                    return Err(StreamV2Error::Refused {
                        code: StreamRefuseCode::BadProof,
                        detail: "invalid server_proof in Resumed".into(),
                    });
                }
                if truncated_gap_bytes > 0 {
                    return Err(StreamV2Error::ReplayOverflow {
                        gap_bytes: truncated_gap_bytes,
                    });
                }
                if let Err(e) = enqueue_unacked_tx_replay(
                    epoch,
                    peer_rx_acked,
                    state,
                    &self.config,
                    pending_replay,
                ) {
                    let reset = StreamFrame::Reset {
                        epoch,
                        code: 1,
                        reason: e.to_string(),
                    };
                    let _ = reset.write_to(carrier).await;
                    return Err(e);
                }
                Ok(epoch)
            }
            StreamFrame::Refused { code, detail } => Err(StreamV2Error::Refused { code, detail }),
            other => Err(StreamV2Error::Protocol(format!(
                "expected Resumed after Resume, got {other:?}"
            ))),
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// StreamV2ServerSession & StreamV2SessionHub
// ────────────────────────────────────────────────────────────────────────────

/// Boxed bidirectional carrier stream accepted by [`StreamV2ServerSession`].
pub trait BoxedCarrierIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> BoxedCarrierIo for T {}
pub type DynCarrierIo = Box<dyn BoxedCarrierIo>;

struct IncomingResumeAttachment {
    carrier: DynCarrierIo,
    epoch: AttachmentEpoch,
    candidate_id: [u8; 16],
    role: StreamRole,
    peer_rx_acked: u64,
    proof: [u8; 32],
    client_nonce: [u8; 32],
    result_tx: oneshot::Sender<Result<(), StreamV2Error>>,
}

/// Server-side resumable session owning one live backend stream and accepting
/// reattachments / make-before-break candidate handoffs through [`AttachmentFence`].
pub struct StreamV2ServerSession {
    stream_id: StreamId,
    kind: StreamKind,
    target: String,
    created_at: Instant,
    resume_tx: mpsc::Sender<IncomingResumeAttachment>,
    swap_requested: Arc<AtomicBool>,
    swap_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
    stats: Arc<StreamV2Stats>,
}

impl StreamV2ServerSession {
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub fn kind(&self) -> StreamKind {
        self.kind
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> StreamV2StatsSnapshot {
        self.stats.snapshot()
    }

    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    /// Spawn a new server session bound to an already-open backend `(backend_rx, backend_tx)`
    /// and its initial client carrier `initial_carrier`.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn<BR, BW>(
        stream_id: StreamId,
        kind: StreamKind,
        target: String,
        resume_secret: [u8; 32],
        initial_candidate_id: [u8; 16],
        initial_carrier: DynCarrierIo,
        backend_rx: BR,
        backend_tx: BW,
        config: StreamV2BridgeConfig,
    ) -> Result<Arc<Self>, StreamV2Error>
    where
        BR: AsyncRead + Unpin + Send + 'static,
        BW: AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_internal(
            stream_id,
            kind,
            target,
            resume_secret,
            initial_candidate_id,
            initial_carrier,
            backend_rx,
            backend_tx,
            config,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_and_register<BR, BW>(
        stream_id: StreamId,
        kind: StreamKind,
        target: String,
        resume_secret: [u8; 32],
        initial_candidate_id: [u8; 16],
        initial_carrier: DynCarrierIo,
        backend_rx: BR,
        backend_tx: BW,
        config: StreamV2BridgeConfig,
        registry: &Mutex<HashMap<StreamId, Arc<Self>>>,
    ) -> Result<Arc<Self>, StreamV2Error>
    where
        BR: AsyncRead + Unpin + Send + 'static,
        BW: AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_internal(
            stream_id,
            kind,
            target,
            resume_secret,
            initial_candidate_id,
            initial_carrier,
            backend_rx,
            backend_tx,
            config,
            Some(registry),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_internal<BR, BW>(
        stream_id: StreamId,
        kind: StreamKind,
        target: String,
        resume_secret: [u8; 32],
        initial_candidate_id: [u8; 16],
        mut initial_carrier: DynCarrierIo,
        backend_rx: BR,
        backend_tx: BW,
        config: StreamV2BridgeConfig,
        registry: Option<&Mutex<HashMap<StreamId, Arc<Self>>>>,
    ) -> Result<Arc<Self>, StreamV2Error>
    where
        BR: AsyncRead + Unpin + Send + 'static,
        BW: AsyncWrite + Unpin + Send + 'static,
    {
        let server_nonce = generate_nonce();
        let initial_epoch = AttachmentEpoch::new(1);
        let mut fence = AttachmentFence::new();
        fence.stage_candidate(initial_candidate_id, initial_epoch, StreamRole::Active)?;
        fence.promote_candidate(initial_candidate_id)?;

        let (resume_tx, resume_rx) = mpsc::channel::<IncomingResumeAttachment>(8);
        let swap_requested = Arc::new(AtomicBool::new(false));
        let swap_notify = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(StreamV2Stats::default());

        let session = Arc::new(Self {
            stream_id,
            kind,
            target,
            created_at: Instant::now(),
            resume_tx,
            swap_requested: Arc::clone(&swap_requested),
            swap_notify: Arc::clone(&swap_notify),
            closed: Arc::clone(&closed),
            stats: Arc::clone(&stats),
        });

        // Register BEFORE emitting Opened so an immediate client Resume can
        // never race ahead of hub insertion.
        if let Some(reg) = registry {
            reg.lock().await.insert(stream_id, Arc::clone(&session));
        }

        let opened = StreamFrame::Opened {
            stream_id,
            resume_token_hash: derive_resume_token_hash(&resume_secret, &stream_id),
            epoch: initial_epoch,
            ring_bytes: config.effective_ring_bytes() as u32,
            server_nonce,
        };
        let send_res = if config.use_magic_preamble {
            write_server_magic_frame(&mut initial_carrier, &opened).await
        } else {
            opened.write_to(&mut initial_carrier).await.map_err(Into::into)
        };
        if let Err(e) = send_res {
            closed.store(true, Ordering::Release);
            if let Some(reg) = registry {
                reg.lock().await.remove(&stream_id);
            }
            return Err(e);
        }

        tokio::spawn(run_server_session_loop(
            stream_id,
            resume_secret,
            server_nonce,
            fence,
            initial_carrier,
            backend_rx,
            backend_tx,
            config,
            resume_rx,
            swap_requested,
            swap_notify,
            closed,
            stats,
        ));

        Ok(session)
    }

    /// Hand a newly arrived `Resume` carrier into this live session, triggering
    /// quiesce-before-snapshot on any currently active carrier before promotion.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_resume(
        &self,
        carrier: DynCarrierIo,
        epoch: AttachmentEpoch,
        candidate_id: [u8; 16],
        role: StreamRole,
        peer_rx_acked: u64,
        proof: [u8; 32],
        client_nonce: [u8; 32],
    ) -> Result<(), StreamV2Error> {
        let (result_tx, result_rx) = oneshot::channel();
        self.resume_tx
            .send(IncomingResumeAttachment {
                carrier,
                epoch,
                candidate_id,
                role,
                peer_rx_acked,
                proof,
                client_nonce,
                result_tx,
            })
            .await
            .map_err(|_| StreamV2Error::Refused {
                code: StreamRefuseCode::Closed,
                detail: "session already closed".into(),
            })?;
        // Signal any currently active carrier pump to quiesce immediately for
        // make-before-break handoff!
        self.swap_requested.store(true, Ordering::Release);
        self.swap_notify.notify_waiters();

        result_rx
            .await
            .map_err(|_| StreamV2Error::Closed("session terminated during resume".into()))?
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server_session_loop<BR, BW>(
    stream_id: StreamId,
    resume_secret: [u8; 32],
    server_nonce: [u8; 32],
    mut fence: AttachmentFence,
    initial_carrier: DynCarrierIo,
    mut backend_rx: BR,
    mut backend_tx: BW,
    config: StreamV2BridgeConfig,
    mut resume_rx: mpsc::Receiver<IncomingResumeAttachment>,
    swap_requested: Arc<AtomicBool>,
    swap_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
    stats: Arc<StreamV2Stats>,
) where
    BR: AsyncRead + Unpin + Send + 'static,
    BW: AsyncWrite + Unpin + Send + 'static,
{
    let mut state = SharedPumpState::new(&config);
    let mut pending_replay: VecDeque<StreamFrame> = VecDeque::new();
    let mut active_carrier: Option<DynCarrierIo> = Some(initial_carrier);

    loop {
        if let Some(carrier) = active_carrier.take() {
            let epoch = fence.current_epoch();
            let exit = pump_attached_carrier(
                &mut backend_rx,
                &mut backend_tx,
                carrier,
                epoch,
                &mut state,
                &mut pending_replay,
                &config,
                &stats,
                &swap_notify,
                &swap_requested,
                false,
            )
            .await;

            match exit {
                CarrierLoopExit::CleanClose => break,
                CarrierLoopExit::Fatal(err) => {
                    debug!(%stream_id, %err, "stream_v2 server session ended");
                    break;
                }
                CarrierLoopExit::QuiescedForSwap => {
                    swap_requested.store(false, Ordering::Release);
                    stats
                        .make_before_break_swaps
                        .fetch_add(1, Ordering::Relaxed);
                }
                CarrierLoopExit::CarrierLost(why) => {
                    debug!(%stream_id, %why, "stream_v2 server carrier detached; awaiting resume");
                    state.direction.begin_quiesce();
                    let _ = state.direction.commit_quiesce();
                }
            }
        }

        // Detached or quiesced-for-swap state: wait for an authenticated Resume
        // attachment within `resume_grace_timeout` while continuing to buffer
        // outbound backend bytes into the bounded ReplayBuffer so fast producers
        // aren't stalled unnecessarily.
        let grace_deadline = tokio::time::Instant::now() + config.resume_grace_timeout;
        let mut backend_buf = vec![0u8; config.effective_chunk_size()];

        let promoted = loop {
            let rem = grace_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                info!(%stream_id, "stream_v2 detached session expired after grace timeout");
                break None;
            }
            let can_buffer_backend = !state.local_eof_sent
                && state.direction.tx_ring().buffered_len()
                    < state.direction.tx_ring().max_bytes();

            tokio::select! {
                biased;

                maybe_resume = resume_rx.recv() => {
                    let Some(mut att) = maybe_resume else {
                        break None;
                    };
                    swap_requested.store(false, Ordering::Release);

                    // 1. Verify HMAC proof before mutating fence state.
                    if !verify_client_resume_proof(
                        &resume_secret,
                        &stream_id,
                        att.epoch,
                        &att.candidate_id,
                        att.peer_rx_acked,
                        &att.client_nonce,
                        &server_nonce,
                        &att.proof,
                    ) {
                        let refused = StreamFrame::Refused {
                            code: StreamRefuseCode::BadProof,
                            detail: "invalid client resume proof".into(),
                        };
                        let _ = send_server_control(&mut att.carrier, &refused, config.use_magic_preamble).await;
                        let _ = att.result_tx.send(Err(StreamV2Error::Refused {
                            code: StreamRefuseCode::BadProof,
                            detail: "invalid client resume proof".into(),
                        }));
                        continue;
                    }

                    // 2. Stage and promote via AttachmentFence.
                    let staged = fence.stage_candidate(att.candidate_id, att.epoch, att.role);
                    match staged {
                        Ok(CandidateAction::AttachedWatcher { .. }) => {
                            let refused = StreamFrame::Refused {
                                code: StreamRefuseCode::PolicyDenied,
                                detail: "watcher role not supported on raw byte bridge".into(),
                            };
                            let _ = send_server_control(&mut att.carrier, &refused, config.use_magic_preamble).await;
                            let _ = att.result_tx.send(Err(StreamV2Error::Refused {
                                code: StreamRefuseCode::PolicyDenied,
                                detail: "watcher role not supported on raw byte bridge".into(),
                            }));
                            continue;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            let code = match err {
                                FenceError::StaleEpoch { .. } => StreamRefuseCode::StaleEpoch,
                                FenceError::ActiveOwnerConflict { .. } => StreamRefuseCode::ActiveOwnerBusy,
                                FenceError::CandidateMismatch => StreamRefuseCode::Internal,
                            };
                            let refused = StreamFrame::Refused {
                                code,
                                detail: err.to_string(),
                            };
                            let _ = send_server_control(&mut att.carrier, &refused, config.use_magic_preamble).await;
                            let _ = att.result_tx.send(Err(StreamV2Error::Fence(err)));
                            continue;
                        }
                    }

                    let new_epoch = match fence.promote_candidate(att.candidate_id) {
                        Ok(ep) => ep,
                        Err(err) => {
                            let refused = StreamFrame::Refused {
                                code: StreamRefuseCode::StaleEpoch,
                                detail: err.to_string(),
                            };
                            let _ = send_server_control(&mut att.carrier, &refused, config.use_magic_preamble).await;
                            let _ = att.result_tx.send(Err(StreamV2Error::Fence(err)));
                            continue;
                        }
                    };

                    // 3. Check replay availability and emit Resumed + replay unacked bytes.
                    let gap_bytes = state.direction.tx_ring().gap_from(att.peer_rx_acked);
                    let rx_committed = state.direction.rx_committed();
                    let partial_write_acked = state.direction.last_partial_write_acked();
                    let server_proof = compute_server_resume_proof(
                        &resume_secret,
                        &stream_id,
                        new_epoch,
                        &att.candidate_id,
                        rx_committed,
                        &att.client_nonce,
                        &server_nonce,
                    );
                    let resumed = StreamFrame::Resumed {
                        epoch: new_epoch,
                        peer_rx_acked: rx_committed,
                        server_proof,
                        replay_from: att.peer_rx_acked.max(state.direction.tx_ring().base_offset()),
                        partial_write_acked,
                        truncated_gap_bytes: gap_bytes,
                    };
                    if let Err(e) = send_server_control(&mut att.carrier, &resumed, config.use_magic_preamble).await {
                        let _ = att.result_tx.send(Err(e));
                        continue;
                    }
                    if gap_bytes > 0 {
                        let _ = att.result_tx.send(Err(StreamV2Error::ReplayOverflow { gap_bytes }));
                        break None;
                    }

                    pending_replay.clear();
                    if let Err(e) = enqueue_unacked_tx_replay(
                        new_epoch,
                        att.peer_rx_acked,
                        &mut state,
                        &config,
                        &mut pending_replay,
                    ) {
                        let _ = att.result_tx.send(Err(e));
                        continue;
                    }

                    stats.reconnects.fetch_add(1, Ordering::Relaxed);
                    let _ = att.result_tx.send(Ok(()));
                    break Some(att.carrier);
                }

                read_res = backend_rx.read(&mut backend_buf), if can_buffer_backend => {
                    match read_res {
                        Ok(0) => {
                            let final_seq = state.direction.tx_ring().head_offset();
                            state.direction.mark_tx_half_close(final_seq);
                            state.local_eof_sent = true;
                            state.local_half_close_written = false;
                        }
                        Ok(n) => {
                            let _ = state.direction.tx_ring_mut().push(&backend_buf[..n]);
                            stats.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        Err(e) => {
                            debug!(%stream_id, %e, "stream_v2 backend read failed while detached");
                            break None;
                        }
                    }
                }

                _ = tokio::time::sleep(rem) => {
                    info!(%stream_id, "stream_v2 detached session timed out");
                    break None;
                }
            }
        };

        match promoted {
            Some(c) => active_carrier = Some(c),
            None => break,
        }
    }

    closed.store(true, Ordering::Release);
    let _ = backend_tx.shutdown().await;
}

async fn send_server_control(
    carrier: &mut DynCarrierIo,
    frame: &StreamFrame,
    use_magic_preamble: bool,
) -> Result<(), StreamV2Error> {
    if use_magic_preamble {
        write_server_magic_frame(carrier, frame).await
    } else {
        frame.write_to(carrier).await?;
        Ok(())
    }
}

/// Thread-safe registry of active/detached [`StreamV2ServerSession`] instances,
/// enabling reconnecting carriers to reattach to the exact same live backend
/// connection by [`StreamId`].
pub struct StreamV2SessionHub {
    sessions: Mutex<HashMap<StreamId, Arc<StreamV2ServerSession>>>,
    max_sessions: usize,
    config: StreamV2BridgeConfig,
}

impl StreamV2SessionHub {
    pub fn new(max_sessions: usize, config: StreamV2BridgeConfig) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            max_sessions: max_sessions.max(1),
            config,
        }
    }

    pub fn config(&self) -> &StreamV2BridgeConfig {
        &self.config
    }

    /// Prune closed sessions and return remaining live count.
    pub async fn prune_closed(&self) -> usize {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, s| !s.is_closed());
        guard.len()
    }

    pub async fn active_count(&self) -> usize {
        self.prune_closed().await
    }

    /// Handle one already-framed initial `StreamFrame` (`Open` or `Resume`) on
    /// `carrier`.
    ///
    /// On `Open`: invokes `open_backend(target, kind)` to obtain the live
    /// backend `(rx, tx)` pair, spawns a new [`StreamV2ServerSession`], and
    /// registers it in this hub.
    /// On `Resume`: looks up the live session by `stream_id` and promotes the
    /// carrier cleanly WITHOUT calling `open_backend`.
    pub async fn handle_initial_frame<BR, BW, OpenFn, OpenFut>(
        &self,
        first_frame: StreamFrame,
        mut carrier: DynCarrierIo,
        open_backend: OpenFn,
    ) -> Result<StreamId, StreamV2Error>
    where
        BR: AsyncRead + Unpin + Send + 'static,
        BW: AsyncWrite + Unpin + Send + 'static,
        OpenFn: FnOnce(String, StreamKind) -> OpenFut,
        OpenFut: Future<Output = Result<(BR, BW), io::Error>>,
    {
        match first_frame {
            StreamFrame::Open {
                stream_id,
                kind,
                protocol_version,
                target,
                metadata_json,
                ring_bytes,
            } => {
                if protocol_version != STREAM_PROTO_VERSION {
                    let refused = StreamFrame::Refused {
                        code: StreamRefuseCode::UnsupportedVersion,
                        detail: format!("unsupported stream_v2 version {protocol_version}"),
                    };
                    let _ = send_server_control(
                        &mut carrier,
                        &refused,
                        self.config.use_magic_preamble,
                    )
                    .await;
                    return Err(StreamV2Error::Refused {
                        code: StreamRefuseCode::UnsupportedVersion,
                        detail: format!("unsupported stream_v2 version {protocol_version}"),
                    });
                }

                let live = self.prune_closed().await;
                if live >= self.max_sessions {
                    let refused = StreamFrame::Refused {
                        code: StreamRefuseCode::PolicyDenied,
                        detail: "stream_v2 session limit reached".into(),
                    };
                    let _ = send_server_control(
                        &mut carrier,
                        &refused,
                        self.config.use_magic_preamble,
                    )
                    .await;
                    return Err(StreamV2Error::Refused {
                        code: StreamRefuseCode::PolicyDenied,
                        detail: "stream_v2 session limit reached".into(),
                    });
                }

                let resume_secret = extract_hex_32(&metadata_json, "resume_secret_hex")
                    .unwrap_or_else(generate_resume_secret);
                let candidate_id = extract_hex_16(&metadata_json, "candidate_id_hex")
                    .unwrap_or_else(generate_candidate_id);

                let (backend_rx, backend_tx) = match open_backend(target.clone(), kind).await {
                    Ok(pair) => pair,
                    Err(err) => {
                        let refused = StreamFrame::Refused {
                            code: StreamRefuseCode::TargetUnreachable,
                            detail: err.to_string(),
                        };
                        let _ = send_server_control(
                            &mut carrier,
                            &refused,
                            self.config.use_magic_preamble,
                        )
                        .await;
                        return Err(StreamV2Error::Refused {
                            code: StreamRefuseCode::TargetUnreachable,
                            detail: err.to_string(),
                        });
                    }
                };

                let mut cfg = self.config.clone();
                if ring_bytes > 0 {
                    cfg.ring_bytes = (ring_bytes as usize).clamp(4096, 8 * 1024 * 1024);
                }

                let session = StreamV2ServerSession::spawn_and_register(
                    stream_id,
                    kind,
                    target,
                    resume_secret,
                    candidate_id,
                    carrier,
                    backend_rx,
                    backend_tx,
                    cfg,
                    &self.sessions,
                )
                .await?;
                let _ = session;
                Ok(stream_id)
            }
            StreamFrame::Resume {
                stream_id,
                epoch,
                candidate_id,
                role,
                peer_rx_acked,
                last_tx_seq: _,
                proof,
                client_nonce,
            } => {
                let maybe = {
                    let mut guard = self.sessions.lock().await;
                    guard.retain(|_, s| !s.is_closed());
                    guard.get(&stream_id).cloned()
                };
                let Some(session) = maybe else {
                    let refused = StreamFrame::Refused {
                        code: StreamRefuseCode::UnknownStream,
                        detail: format!("unknown or expired stream_id {stream_id}"),
                    };
                    let _ = send_server_control(
                        &mut carrier,
                        &refused,
                        self.config.use_magic_preamble,
                    )
                    .await;
                    return Err(StreamV2Error::Refused {
                        code: StreamRefuseCode::UnknownStream,
                        detail: format!("unknown or expired stream_id {stream_id}"),
                    });
                };

                session
                    .attach_resume(
                        carrier,
                        epoch,
                        candidate_id,
                        role,
                        peer_rx_acked,
                        proof,
                        client_nonce,
                    )
                    .await?;
                Ok(stream_id)
            }
            other => {
                let refused = StreamFrame::Refused {
                    code: StreamRefuseCode::Internal,
                    detail: format!("unexpected initial stream_v2 frame {other:?}"),
                };
                let _ =
                    send_server_control(&mut carrier, &refused, self.config.use_magic_preamble)
                        .await;
                Err(StreamV2Error::Protocol(format!(
                    "expected Open or Resume, got {other:?}"
                )))
            }
        }
    }
}

fn extract_hex_32(meta: &serde_json::Value, key: &str) -> Option<[u8; 32]> {
    let s = meta.get(key)?.as_str()?;
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

fn extract_hex_16(meta: &serde_json::Value, key: &str) -> Option<[u8; 16]> {
    let s = meta.get(key)?.as_str()?;
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

/// High-level unified facade exposing `stream_v2` client creation, server hub
/// creation, and interactive carrier selection.
pub struct StreamV2Endpoint {
    config: StreamV2BridgeConfig,
    quic_config: QuicV2CarrierConfig,
}

impl Default for StreamV2Endpoint {
    fn default() -> Self {
        Self::new(StreamV2BridgeConfig::default(), QuicV2CarrierConfig::default())
    }
}

impl StreamV2Endpoint {
    pub fn new(config: StreamV2BridgeConfig, quic_config: QuicV2CarrierConfig) -> Self {
        Self {
            config,
            quic_config,
        }
    }

    pub fn config(&self) -> &StreamV2BridgeConfig {
        &self.config
    }

    pub fn quic_config(&self) -> &QuicV2CarrierConfig {
        &self.quic_config
    }

    pub fn client<C>(&self, kind: StreamKind, target: impl Into<String>) -> StreamV2Client<C>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        StreamV2Client::new(kind, target, self.config.clone())
    }

    pub fn server_hub(&self, max_sessions: usize) -> Arc<StreamV2SessionHub> {
        Arc::new(StreamV2SessionHub::new(max_sessions, self.config.clone()))
    }

    pub fn select_carrier(
        &self,
        preferred: &[InteractiveCarrierPreference],
        availability: &InteractiveCarrierAvailability,
    ) -> InteractiveCarrierSelection {
        InteractiveCarrierSelector::select(preferred, availability)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Native QUIC v2 Virtual-UDP Transport Helper (`quinn`)
// ────────────────────────────────────────────────────────────────────────────

/// Prioritized logical stream classes for native QUIC v2 interactive sessions
/// (`mh ssh` v2 and resumable tunnels). Higher numeric values schedule first in
/// `quinn::SendStream::set_priority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicV2StreamPriority {
    Control,
    Input,
    LiveOutput,
    Snapshot,
    Metadata,
    History,
}

impl QuicV2StreamPriority {
    pub const fn weight(self) -> i32 {
        match self {
            Self::Control => 100,
            Self::Input => 90,
            Self::LiveOutput => 50,
            Self::Snapshot => 40,
            Self::Metadata => 20,
            Self::History => 10,
        }
    }

    pub fn apply(self, stream: &quinn::SendStream) {
        let _ = stream.set_priority(self.weight());
    }

    /// True for interactive control-plane classes (`Control`, `Input`) that receive
    /// reserved queue capacity immune to bulk output saturation.
    pub const fn is_control_reserved(self) -> bool {
        matches!(self, Self::Control | Self::Input)
    }

    /// Dense 0..6 array index ordered highest-to-lowest priority.
    pub const fn class_index(self) -> usize {
        match self {
            Self::Control => 0,
            Self::Input => 1,
            Self::LiveOutput => 2,
            Self::Snapshot => 3,
            Self::Metadata => 4,
            Self::History => 5,
        }
    }

    /// Inverse of [`Self::class_index`].
    pub const fn from_class_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Control),
            1 => Some(Self::Input),
            2 => Some(Self::LiveOutput),
            3 => Some(Self::Snapshot),
            4 => Some(Self::Metadata),
            5 => Some(Self::History),
            _ => None,
        }
    }
}

/// Weak-network QUIC v2 carrier tuning for virtual-UDP (`SplitTun`/overlay) and
/// direct UDP endpoints.
#[derive(Debug, Clone)]
pub struct QuicV2CarrierConfig {
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Initial RTT estimate (300 ms default for weak/mobile/transcontinental links).
    pub initial_rtt: Duration,
    /// Idle timeout before closing an inactive connection (120 s default).
    pub max_idle_timeout: Duration,
    /// Periodic QUIC PING keepalive interval (10 s default).
    pub keep_alive_interval: Duration,
    /// Per-stream receive flow-control window (bytes).
    pub stream_receive_window: u32,
    /// Connection-wide receive flow-control window (bytes).
    pub connection_receive_window: u32,
    /// Connection-wide send window (bytes).
    pub send_window: u64,
    /// Safe initial UDP payload MTU (1200 B fits inside 1280 B overlay MTU).
    pub initial_mtu: u16,
    /// Disable PLPMTUD probes when riding fixed-MTU virtual UDP / SplitTun.
    pub disable_pmtud: bool,
    /// Use BBR congestion control for loss-resilient throughput on weak networks.
    pub use_bbr: bool,
    /// Enable TLS 1.3 0-RTT early data tickets for fast reconnects.
    pub enable_0rtt: bool,
    /// Bounded virtual UDP queue depth per direction.
    pub virtual_udp_queue_cap: usize,
}

impl Default for QuicV2CarrierConfig {
    fn default() -> Self {
        Self {
            alpn_protocols: vec![QUIC_V2_ALPN_STREAM.to_vec(), QUIC_V2_ALPN_SSH.to_vec()],
            initial_rtt: Duration::from_millis(300),
            max_idle_timeout: Duration::from_secs(120),
            keep_alive_interval: Duration::from_secs(10),
            stream_receive_window: 4 * 1024 * 1024,
            connection_receive_window: 8 * 1024 * 1024,
            send_window: 8 * 1024 * 1024,
            initial_mtu: 1200,
            disable_pmtud: true,
            use_bbr: true,
            enable_0rtt: true,
            virtual_udp_queue_cap: 512,
        }
    }
}

impl QuicV2CarrierConfig {
    /// Build a tuned [`quinn::TransportConfig`].
    pub fn build_transport_config(&self) -> Arc<quinn::TransportConfig> {
        let mut t = quinn::TransportConfig::default();
        t.initial_rtt(self.initial_rtt);
        t.keep_alive_interval(Some(self.keep_alive_interval));
        let idle = quinn::IdleTimeout::try_from(self.max_idle_timeout)
            .unwrap_or_else(|_| quinn::IdleTimeout::try_from(Duration::from_secs(120)).unwrap());
        t.max_idle_timeout(Some(idle));
        t.stream_receive_window(quinn::VarInt::from_u32(self.stream_receive_window));
        t.receive_window(quinn::VarInt::from_u32(self.connection_receive_window));
        t.send_window(self.send_window);
        t.initial_mtu(self.initial_mtu.max(1200));
        if self.disable_pmtud {
            t.mtu_discovery_config(None);
        }
        if self.use_bbr {
            t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        Arc::new(t)
    }

    /// Build a hardened interactive session carrier configuration for a measured
    /// outer carrier path MTU.
    ///
    /// - Strictly honors RFC 9000 `>= 1200 B` minimum UDP payload MTU.
    /// - Disables 0-RTT early data whenever `allow_early_data` is `false` (mandatory
    ///   for mutating session operations).
    /// - Adjusts congestion control & PLPMTUD cleanly when riding an ordered TCP
    ///   outer underlay (e.g. DERP-WSS).
    pub fn interactive_session_for_carrier(
        measured_payload_mtu: u16,
        ordered_tcp_underlay: bool,
        allow_early_data: bool,
    ) -> Self {
        Self {
            alpn_protocols: vec![b"meshharbor-session".to_vec()],
            initial_rtt: Duration::from_millis(if ordered_tcp_underlay { 250 } else { 150 }),
            max_idle_timeout: Duration::from_secs(120),
            keep_alive_interval: Duration::from_secs(15),
            stream_receive_window: 2 * 1024 * 1024,
            connection_receive_window: 4 * 1024 * 1024,
            send_window: 4 * 1024 * 1024,
            initial_mtu: measured_payload_mtu.clamp(1200, 1452),
            disable_pmtud: true,
            use_bbr: !ordered_tcp_underlay,
            enable_0rtt: allow_early_data,
            virtual_udp_queue_cap: 512,
        }
    }

    /// Hardened interactive session configuration for mutating operations with
    /// TLS 1.3 0-RTT strictly disabled.
    pub fn for_mutating_session(measured_payload_mtu: u16, ordered_tcp_underlay: bool) -> Self {
        Self::interactive_session_for_carrier(measured_payload_mtu, ordered_tcp_underlay, false)
    }
}

/// Statistics tracked by a [`VirtualUdpSocket`].
#[derive(Debug, Default)]
pub struct VirtualUdpStats {
    pub tx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_would_block: AtomicU64,
}

/// A `quinn::AsyncUdpSocket` backed by bounded in-process datagram channels so
/// native QUIC v2 endpoints can run directly over `SplitTun` / overlay virtual
/// UDP pipes without binding an OS UDP socket or triggering TCP-over-TCP meltdown.
pub struct VirtualUdpSocket {
    local_addr: SocketAddr,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    tx_waker: Arc<AtomicWaker>,
    rx: StdMutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    stats: Arc<VirtualUdpStats>,
}

impl fmt::Debug for VirtualUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualUdpSocket")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

/// Public RAII guard aborting a [`VirtualUdpSocket`] demux bridge pump on drop.
#[cfg(feature = "overlay")]
pub struct DemuxPumpGuard(#[allow(dead_code)] crate::driver::AbortOnDrop<()>);

impl VirtualUdpSocket {
    /// Wrap explicit datagram channels `(outbound_tx, inbound_rx)` as a
    /// [`quinn::AsyncUdpSocket`]. `tx_waker` is woken whenever the consumer
    /// drains outbound datagrams from `outbound_rx`.
    pub fn from_channels(
        local_addr: SocketAddr,
        tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
        rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        tx_waker: Arc<AtomicWaker>,
    ) -> Self {
        Self {
            local_addr,
            tx,
            tx_waker,
            rx: StdMutex::new(rx),
            stats: Arc::new(VirtualUdpStats::default()),
        }
    }

    /// Construct two directly connected [`VirtualUdpSocket`] endpoints with
    /// full-duplex forwarding tasks (ideal for overlay virtual-UDP adapters and
    /// deterministic QUIC v2 tests).
    pub fn pair(
        addr_a: SocketAddr,
        addr_b: SocketAddr,
        queue_cap: usize,
    ) -> (Self, Self, VirtualUdpLinkHandle) {
        let cap = queue_cap.max(8);
        let (a_out_tx, mut a_out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(cap);
        let (b_out_tx, mut b_out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(cap);
        let (a_in_tx, a_in_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(cap);
        let (b_in_tx, b_in_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(cap);
        let a_waker = Arc::new(AtomicWaker::new());
        let b_waker = Arc::new(AtomicWaker::new());
        let blackholed = Arc::new(AtomicBool::new(false));

        let a_waker_t = Arc::clone(&a_waker);
        let bh_ab = Arc::clone(&blackholed);
        let task_ab = tokio::spawn(async move {
            while let Some((_dst, pkt)) = a_out_rx.recv().await {
                a_waker_t.wake();
                if bh_ab.load(Ordering::Acquire) {
                    continue;
                }
                let _ = b_in_tx.try_send((addr_a, pkt));
            }
            a_waker_t.wake();
        });

        let b_waker_t = Arc::clone(&b_waker);
        let bh_ba = Arc::clone(&blackholed);
        let task_ba = tokio::spawn(async move {
            while let Some((_dst, pkt)) = b_out_rx.recv().await {
                b_waker_t.wake();
                if bh_ba.load(Ordering::Acquire) {
                    continue;
                }
                let _ = a_in_tx.try_send((addr_b, pkt));
            }
            b_waker_t.wake();
        });

        let sock_a = Self::from_channels(addr_a, a_out_tx, a_in_rx, a_waker);
        let sock_b = Self::from_channels(addr_b, b_out_tx, b_in_rx, b_waker);
        let link = VirtualUdpLinkHandle {
            blackholed,
            _task_ab: crate::driver::AbortOnDrop::new(task_ab),
            _task_ba: crate::driver::AbortOnDrop::new(task_ba),
        };
        (sock_a, sock_b, link)
    }

    pub fn stats(&self) -> Arc<VirtualUdpStats> {
        Arc::clone(&self.stats)
    }

    /// Bind a [`VirtualUdpSocket`] directly onto an authenticated [`crate::overlay::service_udp_demux::ServiceUdpDemux`]
    /// peer connection (`DemuxTxHandle` + ingress datagram receiver).
    ///
    /// Outbound QUIC datagrams flow exclusively through `tx_handle` (never injecting
    /// raw destination IPs/ports into `SplitTun`); inbound datagrams are accepted only
    /// when their immutable `PeerBinding` matches `tx_handle.binding()`.
    #[cfg(feature = "overlay")]
    pub fn from_service_demux_handle(
        local_addr: SocketAddr,
        peer_pseudo_addr: SocketAddr,
        tx_handle: crate::overlay::service_udp_demux::DemuxTxHandle,
        mut ingress_rx: mpsc::Receiver<crate::overlay::service_udp_demux::DemuxIngressDatagram>,
        queue_cap: usize,
    ) -> (Self, DemuxPumpGuard) {
        let cap = queue_cap.max(8);
        let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(cap);
        let (in_tx, in_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(cap);
        let waker = Arc::new(AtomicWaker::new());
        let expected_binding = tx_handle.binding();
        let waker_pump = Arc::clone(&waker);

        let pump = tokio::spawn(async move {
            let mut ingress_open = true;
            let mut egress_open = true;
            while ingress_open || egress_open {
                tokio::select! {
                    maybe_out = out_rx.recv(), if egress_open => {
                        waker_pump.wake();
                        match maybe_out {
                            Some((_dst, pkt)) => {
                                if tx_handle.send(bytes::Bytes::from(pkt)).await.is_err() {
                                    break;
                                }
                            }
                            None => egress_open = false,
                        }
                    }
                    maybe_in = ingress_rx.recv(), if ingress_open => {
                        match maybe_in {
                            Some(dgram) => {
                                if dgram.binding == expected_binding {
                                    let _ = in_tx.try_send((peer_pseudo_addr, dgram.payload.to_vec()));
                                }
                            }
                            None => ingress_open = false,
                        }
                    }
                }
            }
            tx_handle.close();
            waker_pump.wake();
        });

        let sock = Self::from_channels(local_addr, out_tx, in_rx, waker);
        (sock, DemuxPumpGuard(crate::driver::AbortOnDrop::new(pump)))
    }
}

/// Control handle for a [`VirtualUdpSocket::pair`] link; allows toggling
/// simulated blackouts cleanly in tests and aborts relay tasks on drop.
pub struct VirtualUdpLinkHandle {
    blackholed: Arc<AtomicBool>,
    _task_ab: crate::driver::AbortOnDrop<()>,
    _task_ba: crate::driver::AbortOnDrop<()>,
}

impl VirtualUdpLinkHandle {
    pub fn set_blackholed(&self, blackholed: bool) {
        self.blackholed.store(blackholed, Ordering::Release);
    }
}

#[derive(Debug)]
struct VirtualUdpPoller {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    waker: Arc<AtomicWaker>,
}

impl quinn::UdpPoller for VirtualUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual UDP channel closed",
            )));
        }
        if self.tx.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        self.waker.register(cx.waker());
        if self.tx.is_closed() {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual UDP channel closed",
            )))
        } else if self.tx.capacity() > 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncUdpSocket for VirtualUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(VirtualUdpPoller {
            tx: self.tx.clone(),
            waker: Arc::clone(&self.tx_waker),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        match self.tx.try_reserve() {
            Ok(permit) => {
                let len = transmit.contents.len() as u64;
                permit.send((transmit.destination, transmit.contents.to_vec()));
                self.stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                self.stats.tx_bytes.fetch_add(len, Ordering::Relaxed);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                self.stats.tx_would_block.fetch_add(1, Ordering::Relaxed);
                Err(io::ErrorKind::WouldBlock.into())
            }
            Err(mpsc::error::TrySendError::Closed(())) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual UDP channel closed",
            )),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut rx = self
            .rx
            .lock()
            .map_err(|_| io::Error::other("virtual UDP recv mutex poisoned"))?;
        match rx.poll_recv(cx) {
            Poll::Ready(Some((src, data))) => {
                let n = data.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&data[..n]);
                meta[0] = RecvMeta {
                    addr: src,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                self.stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                self.stats.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual UDP channel closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

/// Adapter exposing a `(quinn::SendStream, quinn::RecvStream)` bidirectional
/// QUIC stream as a unified `AsyncRead + AsyncWrite + Unpin` byte stream so
/// [`StreamV2Client`] and [`StreamV2ServerSession`] can ride QUIC v2 directly.
pub struct QuicBiStreamIo {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl QuicBiStreamIo {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }

    pub fn with_priority(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        priority: QuicV2StreamPriority,
    ) -> Self {
        priority.apply(&send);
        Self { send, recv }
    }

    pub fn into_parts(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

impl AsyncRead for QuicBiStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Builder for native QUIC v2 endpoints (virtual UDP or real UDP) using `ring`
/// TLS 1.3 + fingerprint pinning + 0-RTT/1-RTT resumption.
pub struct QuicV2EndpointBuilder;

impl QuicV2EndpointBuilder {
    /// Build a server [`quinn::ServerConfig`] with an ephemeral self-signed
    /// certificate and return `(config, cert_sha256_hex)`.
    pub fn build_server_config(cfg: &QuicV2CarrierConfig) -> Result<(quinn::ServerConfig, String)> {
        let certified = rcgen::generate_simple_self_signed(vec![QUIC_V2_SNI.to_string()])
            .context("rcgen self-signed cert for QUIC v2")?;
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let fingerprint = hex::encode(Sha256::digest(cert_der.as_ref()));
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("quic v2 server: TLS 1.3 only")?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .context("quic v2 server: single cert")?;
        tls.alpn_protocols = cfg.alpn_protocols.clone();
        if cfg.enable_0rtt {
            tls.max_early_data_size = u32::MAX;
        }
        let qsc = QuicServerConfig::try_from(tls).context("quic v2 server config")?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        server_config.transport_config(cfg.build_transport_config());
        Ok((server_config, fingerprint))
    }

    /// Build a client [`quinn::ClientConfig`] pinning `pinned_cert_sha256_hex`
    /// with optional TLS 1.3 0-RTT resumption.
    pub fn build_client_config(
        cfg: &QuicV2CarrierConfig,
        pinned_cert_sha256_hex: &str,
    ) -> Result<quinn::ClientConfig> {
        let pinned = decode_sha256_hex(pinned_cert_sha256_hex)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedFingerprintVerifier {
            pinned,
            provider: Arc::clone(&provider),
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("quic v2 client: TLS 1.3 only")?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls.alpn_protocols = cfg.alpn_protocols.clone();
        if cfg.enable_0rtt {
            tls.enable_early_data = true;
        }
        let qcc = QuicClientConfig::try_from(tls).context("quic v2 client config")?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(qcc));
        client_config.transport_config(cfg.build_transport_config());
        Ok(client_config)
    }

    /// Create a server [`quinn::Endpoint`] over a [`VirtualUdpSocket`].
    pub fn server_over_virtual_udp(
        socket: VirtualUdpSocket,
        cfg: &QuicV2CarrierConfig,
    ) -> Result<(quinn::Endpoint, String)> {
        let (server_cfg, fp) = Self::build_server_config(cfg)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| anyhow!("no tokio async runtime available for QUIC v2"))?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            Arc::new(socket),
            runtime,
        )
        .context("build virtual-UDP QUIC v2 server endpoint")?;
        Ok((endpoint, fp))
    }

    /// Create a client [`quinn::Endpoint`] over a [`VirtualUdpSocket`].
    pub fn client_over_virtual_udp(
        socket: VirtualUdpSocket,
        cfg: &QuicV2CarrierConfig,
        pinned_cert_sha256_hex: &str,
    ) -> Result<quinn::Endpoint> {
        let client_cfg = Self::build_client_config(cfg, pinned_cert_sha256_hex)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| anyhow!("no tokio async runtime available for QUIC v2"))?;
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(socket),
            runtime,
        )
        .context("build virtual-UDP QUIC v2 client endpoint")?;
        endpoint.set_default_client_config(client_cfg);
        Ok(endpoint)
    }

    /// Create a server [`quinn::Endpoint`] bound on an OS UDP socket.
    pub fn server_over_udp(
        bind: SocketAddr,
        cfg: &QuicV2CarrierConfig,
    ) -> Result<(quinn::Endpoint, String)> {
        let (server_cfg, fp) = Self::build_server_config(cfg)?;
        let endpoint = quinn::Endpoint::server(server_cfg, bind)
            .with_context(|| format!("bind QUIC v2 server on {bind}"))?;
        Ok((endpoint, fp))
    }

    /// Create a client [`quinn::Endpoint`] bound on an OS UDP socket.
    pub fn client_over_udp(
        bind: SocketAddr,
        cfg: &QuicV2CarrierConfig,
        pinned_cert_sha256_hex: &str,
    ) -> Result<quinn::Endpoint> {
        let client_cfg = Self::build_client_config(cfg, pinned_cert_sha256_hex)?;
        let mut endpoint = quinn::Endpoint::client(bind)
            .with_context(|| format!("bind QUIC v2 client on {bind}"))?;
        endpoint.set_default_client_config(client_cfg);
        Ok(endpoint)
    }

    /// Connect with 0-RTT early data when a cached session ticket exists,
    /// transparently completing a full 1-RTT handshake otherwise.
    pub async fn connect_0rtt_or_1rtt(
        endpoint: &quinn::Endpoint,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<(quinn::Connection, bool)> {
        let connecting = endpoint
            .connect(remote, server_name)
            .with_context(|| format!("start QUIC v2 connect to {remote}"))?;
        match connecting.into_0rtt() {
            Ok((conn, zero_rtt_accepted)) => {
                // Keep 0-RTT connection immediately usable; caller gets `used_0rtt = true`.
                let _ = zero_rtt_accepted;
                Ok((conn, true))
            }
            Err(connecting) => {
                let conn = connecting.await.context("QUIC handshake failed")?;
                Ok((conn, false))
            }
        }
    }

    /// Connect using a strict full TLS 1.3 handshake with 0-RTT explicitly disabled
    /// (required for mutating session operations).
    pub async fn connect_strict_handshake(
        endpoint: &quinn::Endpoint,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<quinn::Connection> {
        let connecting = endpoint
            .connect(remote, server_name)
            .with_context(|| format!("start strict QUIC connect to {remote}"))?;
        connecting.await.context("strict QUIC handshake failed")
    }

    /// Connect honoring operation safety: mutating operations ALWAYS complete a full
    /// handshake (`used_0rtt == false`); only non-mutating reads may use 0-RTT tickets.
    pub async fn connect_for_operation_safety(
        endpoint: &quinn::Endpoint,
        remote: SocketAddr,
        server_name: &str,
        mutating: bool,
    ) -> Result<(quinn::Connection, bool)> {
        if mutating {
            let conn = Self::connect_strict_handshake(endpoint, remote, server_name).await?;
            Ok((conn, false))
        } else {
            Self::connect_0rtt_or_1rtt(endpoint, remote, server_name).await
        }
    }
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(hex_str.trim()).context("invalid SHA-256 hex fingerprint")?;
    if raw.len() != 32 {
        bail!("expected 32-byte SHA-256 fingerprint, got {} bytes", raw.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    pinned: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let got = Sha256::digest(end_entity.as_ref());
        if subtle::ConstantTimeEq::ct_eq(got.as_slice(), self.pinned.as_slice()).unwrap_u8() == 1 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "QUIC v2 certificate SHA-256 fingerprint mismatch",
                )))),
            ))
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

// ────────────────────────────────────────────────────────────────────────────
// Policy-Gated Interactive Carrier Selector
// ────────────────────────────────────────────────────────────────────────────

/// Interactive carrier classes ordered by preference for SSH v2 / `mh proxy` /
/// resumable interactive tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InteractiveCarrierPreference {
    /// Native QUIC v2 over virtual UDP (`SplitTun` / overlay UDP).
    QuicV2,
    /// Linux kernel WireGuard fast-lane (`mh-kwg0` orchestrated by `fabricd`).
    KwgFastLane,
    /// HarborFabric (`fabricd`) policy-gated interactive carrier route.
    FabricInteractive,
    /// Universal `meshharbor-stream@v2` over overlay TCP / SSH fallback.
    StreamV2Tcp,
}

impl InteractiveCarrierPreference {
    /// Default SOTA interactive preference ladder.
    pub const DEFAULT_ORDER: &'static [Self] = &[
        Self::QuicV2,
        Self::KwgFastLane,
        Self::FabricInteractive,
        Self::StreamV2Tcp,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuicV2 => "quic_v2",
            Self::KwgFastLane => "kwg_fastlane",
            Self::FabricInteractive => "fabric_interactive",
            Self::StreamV2Tcp => "stream_v2_tcp",
        }
    }
}

/// Runtime policy & availability signals evaluated fail-closed by
/// [`InteractiveCarrierSelector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveCarrierAvailability {
    /// Native QUIC v2 virtual-UDP transport is reachable / supported by peer.
    pub quic_v2_available: bool,
    /// `mh-kwg0` kernel WireGuard fast-lane is ready on this host (Linux).
    pub kwg_fastlane_ready: bool,
    /// Policy permits `mh-kwg0` fast-lane (false when disabled/contained/quota-blocked).
    pub kwg_policy_allowed: bool,
    /// `fabricd` interactive carrier is healthy and has an eligible route.
    pub fabric_interactive_ready: bool,
    /// Policy permits `fabricd` interactive routing for this principal/peer.
    pub fabric_policy_allowed: bool,
    /// Host or enrollment is under `ReceiveOnly` zero-trust containment.
    pub receive_only_contained: bool,
    /// Universal TCP fallback (`stream_v2` over TCP/SSH) is available.
    pub stream_v2_tcp_available: bool,
}

impl Default for InteractiveCarrierAvailability {
    fn default() -> Self {
        Self {
            quic_v2_available: true,
            kwg_fastlane_ready: false,
            kwg_policy_allowed: cfg!(target_os = "linux"),
            fabric_interactive_ready: false,
            fabric_policy_allowed: cfg!(target_os = "linux"),
            receive_only_contained: false,
            stream_v2_tcp_available: true,
        }
    }
}

impl InteractiveCarrierAvailability {
    /// Derive default availability respecting current OS platform & env kill
    /// switches without breaking cross-platform builds (Windows/macOS/OpenWrt).
    pub fn from_env_and_platform(
        quic_v2_available: bool,
        kwg_fastlane_ready: bool,
        fabric_interactive_ready: bool,
        receive_only_contained: bool,
    ) -> Self {
        let kwg_disabled = crate::env::flag("KWG_DISABLED", false);
        let fabric_disabled = crate::env::flag("FABRIC_INTERACTIVE_DISABLED", false);
        Self {
            quic_v2_available,
            kwg_fastlane_ready: cfg!(target_os = "linux") && kwg_fastlane_ready,
            kwg_policy_allowed: cfg!(target_os = "linux") && !kwg_disabled,
            fabric_interactive_ready: cfg!(target_os = "linux") && fabric_interactive_ready,
            fabric_policy_allowed: cfg!(target_os = "linux") && !fabric_disabled,
            receive_only_contained,
            stream_v2_tcp_available: true,
        }
    }
}

/// Selection outcome produced by [`InteractiveCarrierSelector::select`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveCarrierSelection {
    /// Highest-priority eligible carrier.
    pub chosen: InteractiveCarrierPreference,
    /// Complete eligible fallback ladder in priority order.
    pub fallback_order: Vec<InteractiveCarrierPreference>,
    /// Carriers skipped along with deterministic policy/availability reasons.
    pub skipped: Vec<(InteractiveCarrierPreference, &'static str)>,
}

/// Deterministic policy-gated interactive carrier selector.
pub struct InteractiveCarrierSelector;

impl InteractiveCarrierSelector {
    /// Evaluate `preferred` against `avail` fail-closed. If `preferred` omits
    /// [`InteractiveCarrierPreference::StreamV2Tcp`], `StreamV2Tcp` is still
    /// appended as the final fallback when `stream_v2_tcp_available` is true.
    pub fn select(
        preferred: &[InteractiveCarrierPreference],
        avail: &InteractiveCarrierAvailability,
    ) -> InteractiveCarrierSelection {
        let order = if preferred.is_empty() {
            InteractiveCarrierPreference::DEFAULT_ORDER
        } else {
            preferred
        };

        let mut eligible = Vec::new();
        let mut skipped = Vec::new();

        for &cand in order {
            if eligible.contains(&cand) {
                continue;
            }
            match Self::check_candidate(cand, avail) {
                Ok(()) => eligible.push(cand),
                Err(reason) => skipped.push((cand, reason)),
            }
        }

        if avail.stream_v2_tcp_available
            && !eligible.contains(&InteractiveCarrierPreference::StreamV2Tcp)
        {
            eligible.push(InteractiveCarrierPreference::StreamV2Tcp);
        }

        let chosen = eligible
            .first()
            .copied()
            .unwrap_or(InteractiveCarrierPreference::StreamV2Tcp);

        InteractiveCarrierSelection {
            chosen,
            fallback_order: eligible,
            skipped,
        }
    }

    fn check_candidate(
        cand: InteractiveCarrierPreference,
        avail: &InteractiveCarrierAvailability,
    ) -> std::result::Result<(), &'static str> {
        match cand {
            InteractiveCarrierPreference::QuicV2 => {
                if avail.quic_v2_available {
                    Ok(())
                } else {
                    Err("quic_v2_unavailable")
                }
            }
            InteractiveCarrierPreference::KwgFastLane => {
                if avail.receive_only_contained {
                    Err("receive_only_contained")
                } else if !avail.kwg_policy_allowed {
                    Err("kwg_policy_denied")
                } else if !avail.kwg_fastlane_ready {
                    Err("kwg_not_ready")
                } else {
                    Ok(())
                }
            }
            InteractiveCarrierPreference::FabricInteractive => {
                if avail.receive_only_contained {
                    Err("receive_only_contained")
                } else if !avail.fabric_policy_allowed {
                    Err("fabric_policy_denied")
                } else if !avail.fabric_interactive_ready {
                    Err("fabric_not_ready")
                } else {
                    Ok(())
                }
            }
            InteractiveCarrierPreference::StreamV2Tcp => {
                if avail.stream_v2_tcp_available {
                    Ok(())
                } else {
                    Err("stream_v2_tcp_unavailable")
                }
            }
        }
    }
}

/// Convenience helper returning loopback virtual addresses for virtual-UDP tests
/// and local overlay adapters.
pub fn loopback_virtual_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A custom writer that accepts only `first_chunk_limit` bytes on its first
    /// write call, then blocks until woken — directly exercising
    /// quiesce-before-snapshot partial write accounting!
    struct PartialStallingWriter {
        inner: Vec<u8>,
        first_limit: Option<usize>,
        stalled: Arc<Notify>,
        release: Arc<AtomicBool>,
        release_notify: Arc<Notify>,
    }

    impl AsyncWrite for PartialStallingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(limit) = self.first_limit.take() {
                let n = limit.min(buf.len());
                self.inner.extend_from_slice(&buf[..n]);
                return Poll::Ready(Ok(n));
            }
            if !self.release.load(Ordering::Acquire) {
                self.stalled.notify_one();
                let waker = cx.waker().clone();
                let rel_notify = Arc::clone(&self.release_notify);
                tokio::spawn(async move {
                    rel_notify.notified().await;
                    waker.wake();
                });
                return Poll::Pending;
            }
            self.inner.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn quiesce_before_snapshot_records_exact_partial_write_count() {
        let stalled = Arc::new(Notify::new());
        let release = Arc::new(AtomicBool::new(false));
        let release_notify = Arc::new(Notify::new());
        let mut writer = PartialStallingWriter {
            inner: Vec::new(),
            first_limit: Some(17),
            stalled: Arc::clone(&stalled),
            release: Arc::clone(&release),
            release_notify: Arc::clone(&release_notify),
        };

        let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!!";
        let trigger = Arc::new(Notify::new());
        let trigger_wait = Arc::clone(&trigger);
        let stalled_wait = Arc::clone(&stalled);

        let quiescer = tokio::spawn(async move {
            stalled_wait.notified().await;
            trigger.notify_one();
        });

        let outcome =
            write_all_quiesceable(&mut writer, payload, trigger_wait.notified()).await;
        quiescer.await.unwrap();

        assert!(outcome.quiesced);
        assert!(!outcome.completed);
        assert_eq!(outcome.written, 17);
        assert_eq!(writer.inner, &payload[..17]);

        // Fold exact partial write into DirectionState and verify exact fresh slice on resume!
        let mut dir = DirectionState::new(64 * 1024, 64 * 1024);
        dir.begin_quiesce();
        dir.record_partial_write(outcome.written).unwrap();
        let committed = dir.commit_quiesce();
        assert_eq!(committed, 17);
        assert_eq!(dir.last_partial_write_acked(), 17);

        // Peer replays from 0 with the full payload -> fresh slice starts at exact byte 17!
        let fresh = dir.fresh_rx_slice(0, payload).unwrap();
        assert_eq!(fresh, &payload[17..]);
        release.store(true, Ordering::Release);
        release_notify.notify_waiters();
        let rest = write_all_quiesceable(&mut writer, fresh, std::future::pending()).await;
        assert!(rest.completed);
        assert_eq!(writer.inner, payload);
    }

    #[tokio::test]
    async fn stream_v2_lossless_delivery_across_mid_stream_drop_and_make_before_break() {
        let cfg = StreamV2BridgeConfig {
            ring_bytes: 256 * 1024,
            initial_send_credit: 64 * 1024,
            window_refill_threshold: 16 * 1024,
            ack_coalesce_bytes: 8 * 1024,
            ack_coalesce_delay: Duration::from_millis(5),
            max_data_chunk: 4096,
            reconnect_backoff_min: Duration::from_millis(10),
            reconnect_backoff_max: Duration::from_millis(50),
            resume_grace_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(5),
            keepalive_interval: Duration::from_secs(5),
            ..Default::default()
        };

        let hub = Arc::new(StreamV2SessionHub::new(16, cfg.clone()));

        // Backend echo server behind a duplex pair, kept alive across carrier drops & MBB swaps!
        let (backend_client, mut backend_srv) = tokio::io::duplex(64 * 1024);
        let backend_echo = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match backend_srv.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if backend_srv.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = backend_srv.shutdown().await;
        });

        let backend_slot = Arc::new(Mutex::new(Some(backend_client)));

        // Carrier switchboard: creates a duplex carrier and hands the server end
        // to the StreamV2SessionHub. Also supports forcibly dropping carrier #1 mid-stream!
        let (carrier_kill_tx, carrier_kill_rx) = oneshot::channel::<()>();
        let carrier_kill_rx = Arc::new(Mutex::new(Some(carrier_kill_rx)));
        let dial_count = Arc::new(AtomicUsize::new(0));

        let hub_for_dial = Arc::clone(&hub);
        let backend_for_dial = Arc::clone(&backend_slot);
        let kill_rx_for_dial = Arc::clone(&carrier_kill_rx);
        let dial_count_for_dial = Arc::clone(&dial_count);

        let make_carrier = move |drop_on_signal: bool| {
            let hub = Arc::clone(&hub_for_dial);
            let backend_slot = Arc::clone(&backend_for_dial);
            let kill_rx = Arc::clone(&kill_rx_for_dial);
            let dial_count = Arc::clone(&dial_count_for_dial);
            async move {
                let idx = dial_count.fetch_add(1, Ordering::SeqCst);
                let (cli_io, srv_io) = tokio::io::duplex(16 * 1024);

                let srv_stream: DynCarrierIo = if drop_on_signal && idx == 0 {
                    // Proxy through a killable bridge so we can simulate an abrupt
                    // mid-stream transport blackout on carrier #0!
                    let (mut a, b) = tokio::io::duplex(16 * 1024);
                    let mut srv_outer = srv_io;
                    let rx_opt = kill_rx.lock().await.take();
                    tokio::spawn(async move {
                        if let Some(rx) = rx_opt {
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut srv_outer, &mut a) => {}
                                _ = rx => {
                                    // Abrupt drop of carrier #0!
                                }
                            }
                        }
                    });
                    Box::new(b)
                } else {
                    Box::new(srv_io)
                };

                tokio::spawn(async move {
                    match detect_stream_v2_server(srv_stream, Duration::from_secs(2)).await {
                        Ok(DetectedStream::StreamV2 { first_frame, io }) => {
                            let _ = hub
                                .handle_initial_frame(first_frame, io, |_target, _kind| async {
                                    let b = backend_slot
                                        .lock()
                                        .await
                                        .take()
                                        .ok_or_else(|| {
                                            io::Error::other("backend already attached")
                                        })?;
                                    Ok(tokio::io::split(b))
                                })
                                .await;
                        }
                        other => panic!(
                            "expected StreamV2 frame on server carrier, got {:?}",
                            other.is_ok()
                        ),
                    }
                });

                Ok::<_, io::Error>(cli_io)
            }
        };

        let client: StreamV2Client<tokio::io::DuplexStream> =
            StreamV2Client::new(StreamKind::TcpForward, "echo:9000", cfg.clone());
        let handle = client.handle();

        let (app_io, bridge_io) = tokio::io::duplex(64 * 1024);
        let (mut app_rx, mut app_tx) = tokio::io::split(app_io);
        let (bridge_rx, bridge_tx) = tokio::io::split(bridge_io);

        let make_for_client = make_carrier.clone();
        let client_task = tokio::spawn(async move {
            client
                .run(bridge_rx, bridge_tx, move |_attempt| {
                    let f = make_for_client.clone();
                    async move { f(true).await }
                })
                .await
        });

        // Phase 1: send 32 KiB on carrier #0 and verify echo.
        let part1: Vec<u8> = (0..32_768u32).map(|i| (i % 251) as u8).collect();
        app_tx.write_all(&part1).await.unwrap();
        let mut got1 = vec![0u8; part1.len()];
        app_rx.read_exact(&mut got1).await.unwrap();
        assert_eq!(got1, part1);

        // Phase 2: trigger abrupt mid-stream carrier drop while sending part2!
        let part2: Vec<u8> = (0..49_152u32).map(|i| ((i * 7 + 13) % 251) as u8).collect();
        let write_part2 = async {
            app_tx.write_all(&part2[..8192]).await.unwrap();
            let _ = carrier_kill_tx.send(()); // Kill carrier #0 mid-flight!
            tokio::time::sleep(Duration::from_millis(15)).await;
            app_tx.write_all(&part2[8192..]).await.unwrap();
        };
        let mut got2 = vec![0u8; part2.len()];
        let ((), read_res) = tokio::join!(write_part2, app_rx.read_exact(&mut got2));
        read_res.unwrap();
        assert_eq!(
            got2, part2,
            "all bytes across abrupt mid-stream drop must arrive losslessly without duplication"
        );

        // Phase 3: proactive make-before-break candidate handoff while streaming part3!
        let cand = make_carrier(false).await.unwrap();
        handle.offer_candidate(cand).await.unwrap();

        let part3: Vec<u8> = (0..32_768u32).map(|i| ((i * 11 + 3) % 251) as u8).collect();
        app_tx.write_all(&part3).await.unwrap();
        app_tx.shutdown().await.unwrap();

        let mut got3 = Vec::new();
        app_rx.read_to_end(&mut got3).await.unwrap();
        assert_eq!(
            got3, part3,
            "all bytes across make-before-break handoff must arrive losslessly"
        );

        let stats = client_task.await.unwrap().expect("client bridge clean close");
        backend_echo.await.unwrap();
        assert!(stats.reconnects >= 1, "expected at least 1 reconnect: {stats:?}");
        assert!(
            stats.make_before_break_swaps >= 1,
            "expected at least 1 make-before-break swap: {stats:?}"
        );
        assert_eq!(
            stats.bytes_tx,
            (part1.len() + part2.len() + part3.len()) as u64
        );
        assert_eq!(
            stats.bytes_rx,
            (part1.len() + part2.len() + part3.len()) as u64
        );
    }

    #[tokio::test]
    async fn detect_stream_v2_falls_back_immediately_for_legacy_raw_streams() {
        let (mut cli, srv) = tokio::io::duplex(1024);
        cli.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        cli.shutdown().await.unwrap();

        match detect_stream_v2_server(srv, Duration::from_secs(2))
            .await
            .unwrap()
        {
            DetectedStream::LegacyRaw { mut io } => {
                let mut out = Vec::new();
                io.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, b"SSH-2.0-OpenSSH_9.6\r\n");
            }
            _ => panic!("expected LegacyRaw fallback"),
        }
    }

    #[tokio::test]
    async fn quic_v2_over_virtual_udp_carries_prioritized_stream_v2_session() {
        let quic_cfg = QuicV2CarrierConfig {
            initial_rtt: Duration::from_millis(50),
            ..Default::default()
        };
        let addr_srv = loopback_virtual_addr(41001);
        let addr_cli = loopback_virtual_addr(41002);
        let (sock_srv, sock_cli, _link) =
            VirtualUdpSocket::pair(addr_srv, addr_cli, quic_cfg.virtual_udp_queue_cap);

        let (srv_ep, fp) = QuicV2EndpointBuilder::server_over_virtual_udp(sock_srv, &quic_cfg)
            .expect("virtual-UDP QUIC v2 server");
        let cli_ep = QuicV2EndpointBuilder::client_over_virtual_udp(sock_cli, &quic_cfg, &fp)
            .expect("virtual-UDP QUIC v2 client");

        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.expect("incoming QUIC v2 conn");
            let conn = incoming.await.expect("accept QUIC v2 handshake");
            let (send, recv) = conn.accept_bi().await.expect("accept bi stream");
            let mut io = QuicBiStreamIo::with_priority(send, recv, QuicV2StreamPriority::Control);
            let mut buf = [0u8; 64];
            let n = io.read(&mut buf).await.unwrap();
            io.write_all(b"QUICV2:").await.unwrap();
            io.write_all(&buf[..n]).await.unwrap();
            io.shutdown().await.unwrap();
            // Keep connection alive briefly for client to read FIN.
            let _ = conn.closed().await;
        });

        let (conn, _used_0rtt) =
            QuicV2EndpointBuilder::connect_0rtt_or_1rtt(&cli_ep, addr_srv, QUIC_V2_SNI)
                .await
                .expect("connect virtual-UDP QUIC v2");
        let (send, recv) = conn.open_bi().await.expect("open bi stream");
        let mut io = QuicBiStreamIo::with_priority(send, recv, QuicV2StreamPriority::Input);
        io.write_all(b"hello-over-virtual-udp").await.unwrap();
        io.shutdown().await.unwrap();

        let mut reply = Vec::new();
        io.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"QUICV2:hello-over-virtual-udp");
        conn.close(0u32.into(), b"done");
        srv_task.await.unwrap();
    }

    #[test]
    fn srtt_keepalive_estimator_scales_with_rtt_and_variance() {
        let mut est = SrttKeepaliveEstimator::new(
            Duration::from_millis(100),
            Duration::from_millis(250),
        );
        // Low-RTT link respects 250 ms floor.
        est.record_rtt(Duration::from_millis(20));
        assert_eq!(est.suspect_deadline(), Duration::from_millis(250));
        assert_eq!(est.failure_deadline(), Duration::from_millis(750));

        // High-RTT jittery link scales suspect/failure deadlines smoothly above 250 ms.
        for ms in [600u64, 900, 750, 1100] {
            est.record_rtt(Duration::from_millis(ms));
        }
        assert!(est.suspect_deadline() > Duration::from_millis(700));
        assert_eq!(est.failure_deadline(), est.suspect_deadline() * 3);
    }

    #[test]
    fn interactive_carrier_selector_enforces_policy_and_falls_back_cleanly() {
        let full = InteractiveCarrierAvailability {
            quic_v2_available: true,
            kwg_fastlane_ready: true,
            kwg_policy_allowed: true,
            fabric_interactive_ready: true,
            fabric_policy_allowed: true,
            receive_only_contained: false,
            stream_v2_tcp_available: true,
        };
        let sel = InteractiveCarrierSelector::select(
            InteractiveCarrierPreference::DEFAULT_ORDER,
            &full,
        );
        assert_eq!(sel.chosen, InteractiveCarrierPreference::QuicV2);
        assert_eq!(sel.fallback_order.len(), 4);
        assert!(sel.skipped.is_empty());

        // Under ReceiveOnly containment, KWG and Fabric interactive are skipped fail-closed!
        let contained = InteractiveCarrierAvailability {
            quic_v2_available: false,
            receive_only_contained: true,
            ..full.clone()
        };
        let sel2 = InteractiveCarrierSelector::select(
            InteractiveCarrierPreference::DEFAULT_ORDER,
            &contained,
        );
        assert_eq!(sel2.chosen, InteractiveCarrierPreference::StreamV2Tcp);
        assert_eq!(sel2.fallback_order, vec![InteractiveCarrierPreference::StreamV2Tcp]);
        assert!(sel2
            .skipped
            .contains(&(InteractiveCarrierPreference::KwgFastLane, "receive_only_contained")));
        assert!(sel2.skipped.contains(&(
            InteractiveCarrierPreference::FabricInteractive,
            "receive_only_contained"
        )));

        // Policy-disabled KWG falls through to FabricInteractive when QUIC is unavailable.
        let fabric_only = InteractiveCarrierAvailability {
            quic_v2_available: false,
            kwg_policy_allowed: false,
            ..full
        };
        let sel3 = InteractiveCarrierSelector::select(
            InteractiveCarrierPreference::DEFAULT_ORDER,
            &fabric_only,
        );
        assert_eq!(sel3.chosen, InteractiveCarrierPreference::FabricInteractive);
        assert_eq!(
            sel3.fallback_order,
            vec![
                InteractiveCarrierPreference::FabricInteractive,
                InteractiveCarrierPreference::StreamV2Tcp,
            ]
        );
    }

    /// Carrier wrapper that caps every `poll_read` to `max_read_chunk` bytes
    /// (splitting 4-byte length prefixes and payloads across many `select!`
    /// iterations) and records every raw outbound byte written to `wire_log`.
    struct TrickleAndCaptureCarrier {
        inner: tokio::io::DuplexStream,
        max_read_chunk: usize,
        wire_log: Arc<StdMutex<Vec<u8>>>,
    }

    impl AsyncRead for TrickleAndCaptureCarrier {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let cap = buf.remaining().min(self.max_read_chunk);
            let mut tmp = vec![0u8; cap];
            let mut sub = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    buf.put_slice(sub.filled());
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl AsyncWrite for TrickleAndCaptureCarrier {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            // Also force small partial writes (<= 7 bytes) to stress atomic per-frame `write_all`.
            let slice = &buf[..buf.len().min(7)];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(n)) => {
                    self.wire_log.lock().unwrap().extend_from_slice(&slice[..n]);
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn cancel_safe_reader_preserves_partial_frames_and_serialized_writer_avoids_interleaving() {
        let cfg = StreamV2BridgeConfig {
            ring_bytes: 128 * 1024,
            initial_send_credit: 64 * 1024,
            window_refill_threshold: 4096,
            ack_coalesce_bytes: 2048,
            ack_coalesce_delay: Duration::from_millis(2),
            max_data_chunk: 512,
            keepalive_interval: Duration::from_millis(10),
            reconnect_backoff_min: Duration::from_millis(10),
            reconnect_backoff_max: Duration::from_millis(50),
            resume_grace_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(5),
            max_reconnect_attempts: 0,
            use_magic_preamble: false,
            ..Default::default()
        };

        let (cli_duplex, srv_duplex) = tokio::io::duplex(64 * 1024);
        let wire_log = Arc::new(StdMutex::new(Vec::new()));
        let cli_carrier = TrickleAndCaptureCarrier {
            inner: cli_duplex,
            max_read_chunk: 2, // Splits every 4-byte length prefix & payload across competing select! polls!
            wire_log: Arc::clone(&wire_log),
        };

        let hub = Arc::new(StreamV2SessionHub::new(4, cfg.clone()));
        let (backend_cli, mut backend_srv) = tokio::io::duplex(64 * 1024);
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                match backend_srv.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if backend_srv.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = backend_srv.shutdown().await;
        });

        let mut srv_io = srv_duplex;
        let hub_srv = Arc::clone(&hub);
        tokio::spawn(async move {
            let first = StreamFrame::read_from(&mut srv_io).await.unwrap().unwrap();
            hub_srv
                .handle_initial_frame(first, Box::new(srv_io), |_t, _k| async move {
                    Ok(tokio::io::split(backend_cli))
                })
                .await
                .unwrap();
        });

        let client: StreamV2Client<TrickleAndCaptureCarrier> =
            StreamV2Client::new(StreamKind::TcpForward, "trickle:1", cfg.clone());
        let (app_io, bridge_io) = tokio::io::duplex(64 * 1024);
        let (mut app_rx, mut app_tx) = tokio::io::split(app_io);
        let (bridge_rx, bridge_tx) = tokio::io::split(bridge_io);

        let carrier_slot = Arc::new(Mutex::new(Some(cli_carrier)));
        let cli_task = tokio::spawn(async move {
            client
                .run(bridge_rx, bridge_tx, move |attempt| {
                    let slot = Arc::clone(&carrier_slot);
                    async move {
                        if attempt == 0 {
                            slot.lock()
                                .await
                                .take()
                                .ok_or_else(|| io::Error::other("carrier consumed"))
                        } else {
                            Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "no reconnect allowed: partial reads must never corrupt frame stream",
                            ))
                        }
                    }
                })
                .await
        });

        // Stream 12 KiB in small bursts so local_rx reads, ack timers, keepalive pings,
        // and 2-byte split carrier reads compete heavily inside `tokio::select!`.
        let payload: Vec<u8> = (0..12_288u32).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let write_fut = async {
            for chunk in payload.chunks(257) {
                app_tx.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
            app_tx.shutdown().await.unwrap();
        };
        let mut echoed = Vec::new();
        let ((), read_res) = tokio::join!(write_fut, app_rx.read_to_end(&mut echoed));
        read_res.unwrap();
        assert_eq!(echoed, payload);

        let stats = cli_task
            .await
            .unwrap()
            .expect("must finish cleanly on carrier #0 without framing corruption");
        echo_task.await.unwrap();
        assert_eq!(
            stats.reconnects, 0,
            "cancel-safe reader must never corrupt frames or trigger reconnect"
        );

        // Verify EVERY frame emitted onto the outbound wire decodes cleanly with zero interleaving!
        let captured = wire_log.lock().unwrap().clone();
        let mut dec = StreamFrameDecoder::new();
        dec.push(&captured);
        let mut decoded_count = 0usize;
        while let Some(_f) = dec
            .next_frame()
            .expect("every serialized outbound frame must decode cleanly without interleaving")
        {
            decoded_count += 1;
        }
        assert_eq!(
            dec.buffered_len(),
            0,
            "zero trailing partial frame bytes allowed on clean close"
        );
        assert!(decoded_count >= 5);
    }

    /// Carrier wrapper that cuts outbound writes (`BrokenPipe`) once `cut_writes` is armed.
    struct CuttableWriteCarrier {
        inner: tokio::io::DuplexStream,
        cut_writes: Arc<AtomicBool>,
    }

    impl AsyncRead for CuttableWriteCarrier {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CuttableWriteCarrier {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.cut_writes.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected carrier drop right before local HalfClose",
                )));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.cut_writes.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected carrier flush drop right before local HalfClose",
                )));
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn drop_before_local_half_close_with_trailing_unacked_bytes_resumes_and_delivers_all() {
        let cfg = StreamV2BridgeConfig {
            ring_bytes: 128 * 1024,
            initial_send_credit: 64 * 1024,
            ack_coalesce_delay: Duration::from_millis(5),
            max_data_chunk: 4096,
            reconnect_backoff_min: Duration::from_millis(10),
            reconnect_backoff_max: Duration::from_millis(30),
            resume_grace_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(5),
            keepalive_interval: Duration::from_secs(5),
            ..Default::default()
        };

        let hub = Arc::new(StreamV2SessionHub::new(8, cfg.clone()));

        // Server backend sends a greeting and IMMEDIATELY half-closes its TX
        // (so client sees peer_eof_received == true!), then reads all client
        // trailing bytes to EOF and sends them back over a verification channel!
        let (backend_cli, mut backend_srv) = tokio::io::duplex(64 * 1024);
        let (received_tx, received_rx) = oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            backend_srv.write_all(b"SERVER-EOF-FIRST").await.unwrap();
            backend_srv.shutdown().await.unwrap();
            let mut from_client = Vec::new();
            backend_srv.read_to_end(&mut from_client).await.unwrap();
            let _ = received_tx.send(from_client);
        });

        let backend_slot = Arc::new(Mutex::new(Some(backend_cli)));
        let cut_carrier0_writes = Arc::new(AtomicBool::new(false));
        let dial_attempts = Arc::new(AtomicUsize::new(0));

        let hub_for_dial = Arc::clone(&hub);
        let backend_for_dial = Arc::clone(&backend_slot);
        let cut_flag_for_dial = Arc::clone(&cut_carrier0_writes);
        let attempts_for_dial = Arc::clone(&dial_attempts);

        let client: StreamV2Client<CuttableWriteCarrier> =
            StreamV2Client::new(StreamKind::TcpForward, "halfclose-test:1", cfg.clone());
        let (app_io, bridge_io) = tokio::io::duplex(64 * 1024);
        let (mut app_rx, mut app_tx) = tokio::io::split(app_io);
        let (bridge_rx, bridge_tx) = tokio::io::split(bridge_io);

        let cli_task = tokio::spawn(async move {
            client
                .run(bridge_rx, bridge_tx, move |attempt| {
                    let hub = Arc::clone(&hub_for_dial);
                    let backend_slot = Arc::clone(&backend_for_dial);
                    let cut0 = Arc::clone(&cut_flag_for_dial);
                    let dial_ctr = Arc::clone(&attempts_for_dial);
                    async move {
                        dial_ctr.fetch_add(1, Ordering::SeqCst);
                        let (cli_io, srv_io) = tokio::io::duplex(32 * 1024);
                        tokio::spawn(async move {
                            match detect_stream_v2_server(srv_io, Duration::from_secs(2)).await {
                                Ok(DetectedStream::StreamV2 { first_frame, io }) => {
                                    let _ = hub
                                        .handle_initial_frame(
                                            first_frame,
                                            Box::new(io),
                                            |_t, _k| async {
                                                let b = backend_slot
                                                    .lock()
                                                    .await
                                                    .take()
                                                    .ok_or_else(|| io::Error::other("used"))?;
                                                Ok(tokio::io::split(b))
                                            },
                                        )
                                        .await;
                                }
                                _ => panic!("expected StreamV2 frame"),
                            }
                        });
                        // Only carrier #0 has the injected write-cut trigger; resumed carrier #1 is healthy!
                        let cut_flag = if attempt == 0 {
                            cut0
                        } else {
                            Arc::new(AtomicBool::new(false))
                        };
                        Ok::<_, io::Error>(CuttableWriteCarrier {
                            inner: cli_io,
                            cut_writes: cut_flag,
                        })
                    }
                })
                .await
        });

        // 1. Read server's greeting + peer EOF (`peer_eof_received` is now `true` on client!).
        let mut from_server = Vec::new();
        app_rx.read_to_end(&mut from_server).await.unwrap();
        assert_eq!(from_server, b"SERVER-EOF-FIRST");

        // 2. Arm the drop on carrier #0 RIGHT BEFORE sending trailing client bytes + local EOF!
        cut_carrier0_writes.store(true, Ordering::Release);
        let trailing = b"TRAILING-UNACKED-BYTES-MUST-NOT-BE-SILENTLY-DROPPED-0123456789".to_vec();
        app_tx.write_all(&trailing).await.unwrap();
        app_tx.shutdown().await.unwrap();

        // 3. Client MUST NOT prematurely return Ok(()) — it must reconnect and deliver 100%!
        let stats = cli_task
            .await
            .unwrap()
            .expect("client must resume and deliver all trailing bytes cleanly");
        assert!(
            stats.reconnects >= 1,
            "must reconnect when carrier drops with trailing unacked bytes before local HalfClose"
        );
        assert!(dial_attempts.load(Ordering::SeqCst) >= 2);

        let delivered = tokio::time::timeout(Duration::from_secs(3), received_rx)
            .await
            .expect("server must receive replayed trailing bytes + HalfClose")
            .unwrap();
        assert_eq!(
            delivered, trailing,
            "100% of trailing bytes must land intact after resume"
        );
    }

    #[tokio::test]
    async fn drop_before_local_half_close_with_exhausted_budget_returns_error_not_ok() {
        let cfg = StreamV2BridgeConfig {
            ring_bytes: 64 * 1024,
            max_reconnect_attempts: 1,
            reconnect_backoff_min: Duration::from_millis(5),
            reconnect_backoff_max: Duration::from_millis(10),
            resume_grace_timeout: Duration::from_secs(2),
            handshake_timeout: Duration::from_secs(2),
            keepalive_interval: Duration::from_secs(5),
            ..Default::default()
        };

        let hub = Arc::new(StreamV2SessionHub::new(4, cfg.clone()));
        let (backend_cli, mut backend_srv) = tokio::io::duplex(32 * 1024);
        tokio::spawn(async move {
            backend_srv.write_all(b"PEER-EOF").await.unwrap();
            backend_srv.shutdown().await.unwrap();
            let mut sink = Vec::new();
            let _ = backend_srv.read_to_end(&mut sink).await;
        });

        let backend_slot = Arc::new(Mutex::new(Some(backend_cli)));
        let cut0 = Arc::new(AtomicBool::new(false));
        let cut0_for_dial = Arc::clone(&cut0);

        let client: StreamV2Client<CuttableWriteCarrier> =
            StreamV2Client::new(StreamKind::TcpForward, "halfclose-fail:1", cfg.clone());
        let (app_io, bridge_io) = tokio::io::duplex(32 * 1024);
        let (mut app_rx, mut app_tx) = tokio::io::split(app_io);
        let (bridge_rx, bridge_tx) = tokio::io::split(bridge_io);

        let cli_task = tokio::spawn(async move {
            client
                .run(bridge_rx, bridge_tx, move |attempt| {
                    let hub = Arc::clone(&hub);
                    let backend_slot = Arc::clone(&backend_slot);
                    let cut_flag = Arc::clone(&cut0_for_dial);
                    async move {
                        if attempt > 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "reconnect permanently unavailable",
                            ));
                        }
                        let (cli_io, srv_io) = tokio::io::duplex(16 * 1024);
                        tokio::spawn(async move {
                            if let Ok(DetectedStream::StreamV2 { first_frame, io }) =
                                detect_stream_v2_server(srv_io, Duration::from_secs(2)).await
                            {
                                let _ = hub
                                    .handle_initial_frame(first_frame, Box::new(io), |_t, _k| async {
                                        let b = backend_slot
                                            .lock()
                                            .await
                                            .take()
                                            .ok_or_else(|| io::Error::other("used"))?;
                                        Ok(tokio::io::split(b))
                                    })
                                    .await;
                            }
                        });
                        Ok(CuttableWriteCarrier {
                            inner: cli_io,
                            cut_writes: cut_flag,
                        })
                    }
                })
                .await
        });

        let mut from_server = Vec::new();
        app_rx.read_to_end(&mut from_server).await.unwrap();
        assert_eq!(from_server, b"PEER-EOF");

        cut0.store(true, Ordering::Release);
        app_tx.write_all(b"UNACKED-TAIL-MUST-ERR").await.unwrap();
        app_tx.shutdown().await.unwrap();

        let err = cli_task
            .await
            .unwrap()
            .expect_err("must return error when unacked trailing bytes cannot be resumed");
        assert!(
            matches!(err, StreamV2Error::ReconnectExhausted { .. }),
            "expected ReconnectExhausted, got {err:?}"
        );
    }
}
