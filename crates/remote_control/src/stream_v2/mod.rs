// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `meshharbor-stream@v2` — transport-independent resumable byte-stream protocol.
//!
//! Shared across SSH v2 (`mh ssh`), `mh proxy` (`ssh-config`), `mh forward` /
//! `mh socks5` / `[[tunnel_routes]]`, and persistent Public Ingress reverse
//! tunnels. Provides:
//! - Compact binary framing for hot data-plane frames (`Data`, `Ack`,
//!   `WindowUpdate`, `Ping`, `Pong`, `HalfClose`, `Reset`) and forward-compatible
//!   JSON framing for control frames (`Open`, `Opened`, `Resume`, `Resumed`,
//!   `Suspend`, `Close`, `Refused`).
//! - Monotonic target-authoritative attachment fencing (`AttachmentEpoch`,
//!   `AttachmentFence`) with make-before-break candidate staging & promotion so
//!   a reconnecting owner never self-supersedes while stale attachments are
//!   strictly rejected.
//! - Bounded byte-offset replay buffers (`ReplayBuffer`) and per-direction state
//!   (`DirectionState`) with explicit **quiesce-before-snapshot** partial write
//!   accounting so in-flight socket writes are neither lost nor double-committed
//!   across carrier failover or resume.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Wire protocol identifier negotiated on stream open / subsystem selection.
pub const STREAM_PROTO_NAME: &str = "meshharbor-stream@v2";

/// Current `meshharbor-stream@v2` protocol version.
pub const STREAM_PROTO_VERSION: u16 = 2;

/// Default replay ring capacity per direction (1 MiB).
pub const DEFAULT_STREAM_RING_BYTES: usize = 1024 * 1024;

/// Maximum serialized frame payload length (1 MiB, including 1-byte type tag).
pub const MAX_STREAM_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum raw data payload carried in a single `StreamFrame::Data` frame (64 KiB).
pub const MAX_STREAM_DATA_CHUNK: usize = 64 * 1024;

// Control frames (JSON body).
pub const FRAME_OPEN: u8 = 0x01;
pub const FRAME_OPENED: u8 = 0x02;
pub const FRAME_RESUME: u8 = 0x03;
pub const FRAME_RESUMED: u8 = 0x04;
pub const FRAME_SUSPEND: u8 = 0x05;
pub const FRAME_CLOSE: u8 = 0x06;
pub const FRAME_REFUSED: u8 = 0x07;

// Hot data-plane frames (compact binary body).
pub const FRAME_DATA: u8 = 0x10;
pub const FRAME_ACK: u8 = 0x11;
pub const FRAME_WINDOW_UPDATE: u8 = 0x12;
pub const FRAME_HALF_CLOSE: u8 = 0x13;
pub const FRAME_RESET: u8 = 0x14;
pub const FRAME_PING: u8 = 0x20;
pub const FRAME_PONG: u8 = 0x21;

/// 128-bit cryptographically random stream identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(pub [u8; 16]);

impl StreamId {
    /// Generate a fresh CSPRNG `StreamId` using `ring::rand::SystemRandom`.
    pub fn generate() -> Self {
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 16];
        rng.fill(&mut bytes)
            .expect("OS CSPRNG unavailable for StreamId generation");
        Self(bytes)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Full 32-character lowercase hex string.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Short 16-character lowercase hex prefix for logs and UI.
    pub fn short_hex(&self) -> String {
        encode_hex(&self.0[..8])
    }

    /// Parse a 32-character hex string into a `StreamId`.
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        if trimmed.len() != 32 {
            return Err(format!("expected 32 hex chars, got {}", trimmed.len()));
        }
        let mut out = [0u8; 16];
        decode_hex(trimmed, &mut out)?;
        Ok(Self(out))
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamId({})", self.short_hex())
    }
}

impl Serialize for StreamId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for StreamId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Monotonic target-authoritative attachment fencing token.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct AttachmentEpoch(pub u64);

impl AttachmentEpoch {
    pub const ZERO: Self = Self(0);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for AttachmentEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Role requested when attaching or resuming a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamRole {
    /// Primary bidirectional controller/carrier attachment.
    Active,
    /// Read-only observer; never advances active epoch or takes over ownership.
    Watcher,
    /// Explicitly supersedes a different active owner with a strictly newer epoch.
    Takeover,
}

/// Logical consumer class riding `meshharbor-stream@v2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    SshPty,
    SshPipes,
    ProxyStdio,
    TcpForward,
    Socks5,
    PublicIngress,
}

/// Structured refusal code returned in [`StreamFrame::Refused`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamRefuseCode {
    UnknownStream,
    BadProof,
    StaleEpoch,
    ActiveOwnerBusy,
    ReplayOverflow,
    UnsupportedVersion,
    PolicyDenied,
    TargetUnreachable,
    Closed,
    Internal,
}

/// Errors produced by [`AttachmentFence`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FenceError {
    #[error("stale attachment epoch {presented} (current is {current})")]
    StaleEpoch {
        current: AttachmentEpoch,
        presented: AttachmentEpoch,
    },
    #[error("stream already has an active owner at epoch {active_epoch}; use Takeover")]
    ActiveOwnerConflict { active_epoch: AttachmentEpoch },
    #[error("no matching staged candidate for promotion")]
    CandidateMismatch,
}

/// Decision returned by [`AttachmentFence::stage_candidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateAction {
    /// Read-only watcher attached without modifying active owner or epoch.
    AttachedWatcher { epoch: AttachmentEpoch },
    /// No active owner was present; fresh candidate staged for promotion.
    FreshStaged { epoch: AttachmentEpoch },
    /// Same owner reconnecting (make-before-break) without self-supersession.
    SameOwnerStaged { epoch: AttachmentEpoch },
    /// Distinct owner staged with explicit `Takeover`; previous owner will be superseded on promotion.
    TakeoverStaged {
        superseded_owner: [u8; 16],
        epoch: AttachmentEpoch,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingCandidate {
    candidate_id: [u8; 16],
    staged_epoch: AttachmentEpoch,
}

/// Monotonic fencing guard preventing stale epochs from mutating stream state
/// while supporting make-before-break candidate handoff without self-supersession.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentFence {
    current_epoch: AttachmentEpoch,
    active_owner: Option<[u8; 16]>,
    pending_candidate: Option<PendingCandidate>,
}

impl Default for AttachmentFence {
    fn default() -> Self {
        Self::new()
    }
}

impl AttachmentFence {
    pub const fn new() -> Self {
        Self {
            current_epoch: AttachmentEpoch::ZERO,
            active_owner: None,
            pending_candidate: None,
        }
    }

    pub const fn with_initial(epoch: AttachmentEpoch, owner: Option<[u8; 16]>) -> Self {
        Self {
            current_epoch: epoch,
            active_owner: owner,
            pending_candidate: None,
        }
    }

    pub const fn current_epoch(&self) -> AttachmentEpoch {
        self.current_epoch
    }

    pub const fn active_owner(&self) -> Option<[u8; 16]> {
        self.active_owner
    }

    pub fn pending_candidate(&self) -> Option<([u8; 16], AttachmentEpoch)> {
        self.pending_candidate
            .map(|p| (p.candidate_id, p.staged_epoch))
    }

    /// Check that an incoming data/control frame belongs to the currently active epoch.
    pub fn validate_epoch(&self, epoch: AttachmentEpoch) -> Result<(), FenceError> {
        if epoch != self.current_epoch {
            return Err(FenceError::StaleEpoch {
                current: self.current_epoch,
                presented: epoch,
            });
        }
        Ok(())
    }

    /// Strictly advance the monotonic epoch, rejecting `epoch <= current_epoch`.
    pub fn try_advance(&mut self, epoch: AttachmentEpoch) -> Result<AttachmentEpoch, FenceError> {
        if epoch <= self.current_epoch {
            return Err(FenceError::StaleEpoch {
                current: self.current_epoch,
                presented: epoch,
            });
        }
        self.current_epoch = epoch;
        self.pending_candidate = None;
        Ok(self.current_epoch)
    }

    /// Stage a make-before-break attachment candidate before cutting over.
    ///
    /// - Same owner (`active_owner == Some(candidate_id)`) may stage at
    ///   `epoch >= current_epoch` so make-before-break path swaps promote cleanly
    ///   without self-supersession.
    /// - A different owner requires `StreamRole::Takeover` and a strictly greater
    ///   `epoch > current_epoch`.
    /// - `StreamRole::Watcher` never alters `current_epoch` or `active_owner`.
    pub fn stage_candidate(
        &mut self,
        candidate_id: [u8; 16],
        epoch: AttachmentEpoch,
        role: StreamRole,
    ) -> Result<CandidateAction, FenceError> {
        if role == StreamRole::Watcher {
            if epoch > AttachmentEpoch::ZERO && epoch < self.current_epoch {
                return Err(FenceError::StaleEpoch {
                    current: self.current_epoch,
                    presented: epoch,
                });
            }
            return Ok(CandidateAction::AttachedWatcher {
                epoch: self.current_epoch,
            });
        }

        if epoch < self.current_epoch {
            return Err(FenceError::StaleEpoch {
                current: self.current_epoch,
                presented: epoch,
            });
        }

        match self.active_owner {
            Some(owner) if owner == candidate_id => {
                // Same-owner make-before-break handoff: accept current or newer epoch
                // without flagging self-supersession.
                let staged_epoch = if epoch > self.current_epoch {
                    epoch
                } else {
                    self.current_epoch.next()
                };
                self.pending_candidate = Some(PendingCandidate {
                    candidate_id,
                    staged_epoch,
                });
                Ok(CandidateAction::SameOwnerStaged {
                    epoch: staged_epoch,
                })
            }
            None => {
                if epoch <= self.current_epoch {
                    return Err(FenceError::StaleEpoch {
                        current: self.current_epoch,
                        presented: epoch,
                    });
                }
                self.pending_candidate = Some(PendingCandidate {
                    candidate_id,
                    staged_epoch: epoch,
                });
                Ok(CandidateAction::FreshStaged { epoch })
            }
            Some(other_owner) => {
                if role != StreamRole::Takeover {
                    return Err(FenceError::ActiveOwnerConflict {
                        active_epoch: self.current_epoch,
                    });
                }
                if epoch <= self.current_epoch {
                    return Err(FenceError::StaleEpoch {
                        current: self.current_epoch,
                        presented: epoch,
                    });
                }
                self.pending_candidate = Some(PendingCandidate {
                    candidate_id,
                    staged_epoch: epoch,
                });
                Ok(CandidateAction::TakeoverStaged {
                    superseded_owner: other_owner,
                    epoch,
                })
            }
        }
    }

    /// Atomically commit a previously staged candidate as the active owner and epoch.
    pub fn promote_candidate(
        &mut self,
        candidate_id: [u8; 16],
    ) -> Result<AttachmentEpoch, FenceError> {
        let Some(pending) = self.pending_candidate else {
            return Err(FenceError::CandidateMismatch);
        };
        if pending.candidate_id != candidate_id {
            return Err(FenceError::CandidateMismatch);
        }
        if pending.staged_epoch < self.current_epoch {
            self.pending_candidate = None;
            return Err(FenceError::StaleEpoch {
                current: self.current_epoch,
                presented: pending.staged_epoch,
            });
        }
        self.current_epoch = pending.staged_epoch;
        self.active_owner = Some(pending.candidate_id);
        self.pending_candidate = None;
        Ok(self.current_epoch)
    }

    /// Release active ownership only if the caller still owns the stream.
    /// Prevents a superseded carrier's late disconnect from clearing the new owner.
    pub fn release_owner(&mut self, candidate_id: [u8; 16]) -> bool {
        if self.active_owner == Some(candidate_id) {
            self.active_owner = None;
            true
        } else {
            false
        }
    }

    /// Clear active owner on lease timeout while preserving monotonic epoch.
    pub fn force_detach_active(&mut self) {
        self.active_owner = None;
    }
}

/// Errors encountered while encoding or decoding `meshharbor-stream@v2` frames.
#[derive(Debug, Error)]
pub enum StreamFrameError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame length {0} out of bounds (1..={MAX_STREAM_FRAME_BYTES})")]
    InvalidLength(u32),
    #[error("unknown stream_v2 frame type 0x{0:02x}")]
    UnknownType(u8),
    #[error("malformed payload for stream_v2 frame 0x{0:02x}: {1}")]
    Malformed(u8, String),
    #[error("data chunk {0} exceeds {MAX_STREAM_DATA_CHUNK} bytes")]
    DataTooLarge(usize),
}

/// Wire frames for `meshharbor-stream@v2`.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamFrame {
    Open {
        stream_id: StreamId,
        kind: StreamKind,
        protocol_version: u16,
        target: String,
        metadata_json: serde_json::Value,
        ring_bytes: u32,
    },
    Opened {
        stream_id: StreamId,
        resume_token_hash: [u8; 32],
        epoch: AttachmentEpoch,
        ring_bytes: u32,
        server_nonce: [u8; 32],
    },
    Resume {
        stream_id: StreamId,
        epoch: AttachmentEpoch,
        candidate_id: [u8; 16],
        role: StreamRole,
        peer_rx_acked: u64,
        last_tx_seq: u64,
        proof: [u8; 32],
        client_nonce: [u8; 32],
    },
    Resumed {
        epoch: AttachmentEpoch,
        peer_rx_acked: u64,
        server_proof: [u8; 32],
        replay_from: u64,
        partial_write_acked: u64,
        truncated_gap_bytes: u64,
    },
    Data {
        epoch: AttachmentEpoch,
        seq: u64,
        bytes: Vec<u8>,
    },
    Ack {
        epoch: AttachmentEpoch,
        upto: u64,
    },
    WindowUpdate {
        epoch: AttachmentEpoch,
        credit_bytes: u32,
    },
    HalfClose {
        epoch: AttachmentEpoch,
        final_seq: u64,
    },
    Reset {
        epoch: AttachmentEpoch,
        code: u32,
        reason: String,
    },
    Ping {
        t_ms: u64,
    },
    Pong {
        t_ms: u64,
    },
    Suspend {
        reason: String,
        retry_after_ms: u64,
    },
    Close {
        epoch: AttachmentEpoch,
        reason: String,
    },
    Refused {
        code: StreamRefuseCode,
        detail: String,
    },
}

// Serde helper structs for JSON control frames.
#[derive(Serialize, Deserialize)]
struct OpenPayload {
    stream_id: StreamId,
    kind: StreamKind,
    protocol_version: u16,
    target: String,
    #[serde(default)]
    metadata_json: serde_json::Value,
    ring_bytes: u32,
}

#[derive(Serialize, Deserialize)]
struct OpenedPayload {
    stream_id: StreamId,
    resume_token_hash: [u8; 32],
    epoch: AttachmentEpoch,
    ring_bytes: u32,
    server_nonce: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct ResumePayload {
    stream_id: StreamId,
    epoch: AttachmentEpoch,
    candidate_id: [u8; 16],
    role: StreamRole,
    peer_rx_acked: u64,
    last_tx_seq: u64,
    proof: [u8; 32],
    client_nonce: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct ResumedPayload {
    epoch: AttachmentEpoch,
    peer_rx_acked: u64,
    server_proof: [u8; 32],
    replay_from: u64,
    #[serde(default)]
    partial_write_acked: u64,
    #[serde(default)]
    truncated_gap_bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct SuspendPayload {
    reason: String,
    retry_after_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct ClosePayload {
    epoch: AttachmentEpoch,
    reason: String,
}

#[derive(Serialize, Deserialize)]
struct RefusedPayload {
    code: StreamRefuseCode,
    #[serde(default)]
    detail: String,
}

impl StreamFrame {
    /// Encode into `(frame_type, body)` without the 4-byte length prefix.
    pub fn encode_parts(&self) -> Result<(u8, Vec<u8>), StreamFrameError> {
        let (ty, body) = match self {
            Self::Open {
                stream_id,
                kind,
                protocol_version,
                target,
                metadata_json,
                ring_bytes,
            } => (
                FRAME_OPEN,
                json_encode(
                    FRAME_OPEN,
                    &OpenPayload {
                        stream_id: *stream_id,
                        kind: *kind,
                        protocol_version: *protocol_version,
                        target: target.clone(),
                        metadata_json: metadata_json.clone(),
                        ring_bytes: *ring_bytes,
                    },
                )?,
            ),
            Self::Opened {
                stream_id,
                resume_token_hash,
                epoch,
                ring_bytes,
                server_nonce,
            } => (
                FRAME_OPENED,
                json_encode(
                    FRAME_OPENED,
                    &OpenedPayload {
                        stream_id: *stream_id,
                        resume_token_hash: *resume_token_hash,
                        epoch: *epoch,
                        ring_bytes: *ring_bytes,
                        server_nonce: *server_nonce,
                    },
                )?,
            ),
            Self::Resume {
                stream_id,
                epoch,
                candidate_id,
                role,
                peer_rx_acked,
                last_tx_seq,
                proof,
                client_nonce,
            } => (
                FRAME_RESUME,
                json_encode(
                    FRAME_RESUME,
                    &ResumePayload {
                        stream_id: *stream_id,
                        epoch: *epoch,
                        candidate_id: *candidate_id,
                        role: *role,
                        peer_rx_acked: *peer_rx_acked,
                        last_tx_seq: *last_tx_seq,
                        proof: *proof,
                        client_nonce: *client_nonce,
                    },
                )?,
            ),
            Self::Resumed {
                epoch,
                peer_rx_acked,
                server_proof,
                replay_from,
                partial_write_acked,
                truncated_gap_bytes,
            } => (
                FRAME_RESUMED,
                json_encode(
                    FRAME_RESUMED,
                    &ResumedPayload {
                        epoch: *epoch,
                        peer_rx_acked: *peer_rx_acked,
                        server_proof: *server_proof,
                        replay_from: *replay_from,
                        partial_write_acked: *partial_write_acked,
                        truncated_gap_bytes: *truncated_gap_bytes,
                    },
                )?,
            ),
            Self::Data { epoch, seq, bytes } => {
                if bytes.len() > MAX_STREAM_DATA_CHUNK {
                    return Err(StreamFrameError::DataTooLarge(bytes.len()));
                }
                let mut buf = Vec::with_capacity(16 + bytes.len());
                buf.extend_from_slice(&epoch.value().to_be_bytes());
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(bytes);
                (FRAME_DATA, buf)
            }
            Self::Ack { epoch, upto } => {
                let mut buf = Vec::with_capacity(16);
                buf.extend_from_slice(&epoch.value().to_be_bytes());
                buf.extend_from_slice(&upto.to_be_bytes());
                (FRAME_ACK, buf)
            }
            Self::WindowUpdate {
                epoch,
                credit_bytes,
            } => {
                let mut buf = Vec::with_capacity(12);
                buf.extend_from_slice(&epoch.value().to_be_bytes());
                buf.extend_from_slice(&credit_bytes.to_be_bytes());
                (FRAME_WINDOW_UPDATE, buf)
            }
            Self::HalfClose { epoch, final_seq } => {
                let mut buf = Vec::with_capacity(16);
                buf.extend_from_slice(&epoch.value().to_be_bytes());
                buf.extend_from_slice(&final_seq.to_be_bytes());
                (FRAME_HALF_CLOSE, buf)
            }
            Self::Reset {
                epoch,
                code,
                reason,
            } => {
                let mut buf = Vec::with_capacity(12 + reason.len());
                buf.extend_from_slice(&epoch.value().to_be_bytes());
                buf.extend_from_slice(&code.to_be_bytes());
                buf.extend_from_slice(reason.as_bytes());
                (FRAME_RESET, buf)
            }
            Self::Ping { t_ms } => (FRAME_PING, t_ms.to_be_bytes().to_vec()),
            Self::Pong { t_ms } => (FRAME_PONG, t_ms.to_be_bytes().to_vec()),
            Self::Suspend {
                reason,
                retry_after_ms,
            } => (
                FRAME_SUSPEND,
                json_encode(
                    FRAME_SUSPEND,
                    &SuspendPayload {
                        reason: reason.clone(),
                        retry_after_ms: *retry_after_ms,
                    },
                )?,
            ),
            Self::Close { epoch, reason } => (
                FRAME_CLOSE,
                json_encode(
                    FRAME_CLOSE,
                    &ClosePayload {
                        epoch: *epoch,
                        reason: reason.clone(),
                    },
                )?,
            ),
            Self::Refused { code, detail } => (
                FRAME_REFUSED,
                json_encode(
                    FRAME_REFUSED,
                    &RefusedPayload {
                        code: *code,
                        detail: detail.clone(),
                    },
                )?,
            ),
        };
        if 1 + body.len() > MAX_STREAM_FRAME_BYTES {
            return Err(StreamFrameError::InvalidLength((1 + body.len()) as u32));
        }
        Ok((ty, body))
    }

    /// Encode with `[u32 BE len][u8 type][body]`.
    pub fn encode(&self) -> Result<Vec<u8>, StreamFrameError> {
        let (ty, body) = self.encode_parts()?;
        encode_raw_frame(ty, &body)
    }

    /// Decode from `(frame_type, body)`.
    pub fn decode_parts(frame_type: u8, body: &[u8]) -> Result<Self, StreamFrameError> {
        match frame_type {
            FRAME_OPEN => {
                let p: OpenPayload = json_decode(frame_type, body)?;
                Ok(Self::Open {
                    stream_id: p.stream_id,
                    kind: p.kind,
                    protocol_version: p.protocol_version,
                    target: p.target,
                    metadata_json: p.metadata_json,
                    ring_bytes: p.ring_bytes,
                })
            }
            FRAME_OPENED => {
                let p: OpenedPayload = json_decode(frame_type, body)?;
                Ok(Self::Opened {
                    stream_id: p.stream_id,
                    resume_token_hash: p.resume_token_hash,
                    epoch: p.epoch,
                    ring_bytes: p.ring_bytes,
                    server_nonce: p.server_nonce,
                })
            }
            FRAME_RESUME => {
                let p: ResumePayload = json_decode(frame_type, body)?;
                Ok(Self::Resume {
                    stream_id: p.stream_id,
                    epoch: p.epoch,
                    candidate_id: p.candidate_id,
                    role: p.role,
                    peer_rx_acked: p.peer_rx_acked,
                    last_tx_seq: p.last_tx_seq,
                    proof: p.proof,
                    client_nonce: p.client_nonce,
                })
            }
            FRAME_RESUMED => {
                let p: ResumedPayload = json_decode(frame_type, body)?;
                Ok(Self::Resumed {
                    epoch: p.epoch,
                    peer_rx_acked: p.peer_rx_acked,
                    server_proof: p.server_proof,
                    replay_from: p.replay_from,
                    partial_write_acked: p.partial_write_acked,
                    truncated_gap_bytes: p.truncated_gap_bytes,
                })
            }
            FRAME_DATA => {
                if body.len() < 16 {
                    return Err(StreamFrameError::Malformed(
                        frame_type,
                        "data frame too short".into(),
                    ));
                }
                let payload = &body[16..];
                if payload.len() > MAX_STREAM_DATA_CHUNK {
                    return Err(StreamFrameError::DataTooLarge(payload.len()));
                }
                let epoch = AttachmentEpoch::new(u64::from_be_bytes(body[0..8].try_into().unwrap()));
                let seq = u64::from_be_bytes(body[8..16].try_into().unwrap());
                Ok(Self::Data {
                    epoch,
                    seq,
                    bytes: payload.to_vec(),
                })
            }
            FRAME_ACK => {
                if body.len() != 16 {
                    return Err(StreamFrameError::Malformed(
                        frame_type,
                        "ack frame must be 16 bytes".into(),
                    ));
                }
                Ok(Self::Ack {
                    epoch: AttachmentEpoch::new(u64::from_be_bytes(body[0..8].try_into().unwrap())),
                    upto: u64::from_be_bytes(body[8..16].try_into().unwrap()),
                })
            }
            FRAME_WINDOW_UPDATE => {
                if body.len() != 12 {
                    return Err(StreamFrameError::Malformed(
                        frame_type,
                        "window_update frame must be 12 bytes".into(),
                    ));
                }
                Ok(Self::WindowUpdate {
                    epoch: AttachmentEpoch::new(u64::from_be_bytes(body[0..8].try_into().unwrap())),
                    credit_bytes: u32::from_be_bytes(body[8..12].try_into().unwrap()),
                })
            }
            FRAME_HALF_CLOSE => {
                if body.len() != 16 {
                    return Err(StreamFrameError::Malformed(
                        frame_type,
                        "half_close frame must be 16 bytes".into(),
                    ));
                }
                Ok(Self::HalfClose {
                    epoch: AttachmentEpoch::new(u64::from_be_bytes(body[0..8].try_into().unwrap())),
                    final_seq: u64::from_be_bytes(body[8..16].try_into().unwrap()),
                })
            }
            FRAME_RESET => {
                if body.len() < 12 {
                    return Err(StreamFrameError::Malformed(
                        frame_type,
                        "reset frame too short".into(),
                    ));
                }
                let epoch = AttachmentEpoch::new(u64::from_be_bytes(body[0..8].try_into().unwrap()));
                let code = u32::from_be_bytes(body[8..12].try_into().unwrap());
                let reason = String::from_utf8(body[12..].to_vec())
                    .map_err(|e| StreamFrameError::Malformed(frame_type, e.to_string()))?;
                Ok(Self::Reset {
                    epoch,
                    code,
                    reason,
                })
            }
            FRAME_PING => {
                if body.len() != 8 {
                    return Err(StreamFrameError::Malformed(
                        frame_type,
                        "ping frame must be 8 bytes".into(),
                    ));
                }
                Ok(Self::Ping {
                    t_ms: u64::from_be_bytes(body[0..8].try_into().unwrap()),
                })
            }
            FRAME_PONG => {
                if body.len() != 8 {
                    return Err(StreamFrameError::Malformed(
                        frame_type,
                        "pong frame must be 8 bytes".into(),
                    ));
                }
                Ok(Self::Pong {
                    t_ms: u64::from_be_bytes(body[0..8].try_into().unwrap()),
                })
            }
            FRAME_SUSPEND => {
                let p: SuspendPayload = json_decode(frame_type, body)?;
                Ok(Self::Suspend {
                    reason: p.reason,
                    retry_after_ms: p.retry_after_ms,
                })
            }
            FRAME_CLOSE => {
                let p: ClosePayload = json_decode(frame_type, body)?;
                Ok(Self::Close {
                    epoch: p.epoch,
                    reason: p.reason,
                })
            }
            FRAME_REFUSED => {
                let p: RefusedPayload = json_decode(frame_type, body)?;
                Ok(Self::Refused {
                    code: p.code,
                    detail: p.detail,
                })
            }
            other => Err(StreamFrameError::UnknownType(other)),
        }
    }

    /// Read one frame from an async stream. Returns `Ok(None)` on clean EOF at a frame boundary.
    pub async fn read_from<R: AsyncRead + Unpin>(
        r: &mut R,
    ) -> Result<Option<Self>, StreamFrameError> {
        let mut len_buf = [0u8; 4];
        match r.read_exact(&mut len_buf[..1]).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(StreamFrameError::Io(e)),
        }
        r.read_exact(&mut len_buf[1..]).await?;
        let len = u32::from_be_bytes(len_buf);
        if len == 0 || (len as usize) > MAX_STREAM_FRAME_BYTES {
            return Err(StreamFrameError::InvalidLength(len));
        }
        let mut payload = vec![0u8; len as usize];
        r.read_exact(&mut payload).await?;
        let ty = payload[0];
        let body = &payload[1..];
        Self::decode_parts(ty, body).map(Some)
    }

    /// Write one length-prefixed frame to an async stream and flush.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<(), StreamFrameError> {
        let encoded = self.encode()?;
        w.write_all(&encoded).await?;
        w.flush().await?;
        Ok(())
    }
}

/// Incremental non-async frame decoder suitable for fragmented callbacks (SSH channels, QUIC chunks).
#[derive(Debug, Default)]
pub struct StreamFrameDecoder {
    buf: Vec<u8>,
}

impl StreamFrameDecoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn next_raw(&mut self) -> Result<Option<(u8, Vec<u8>)>, StreamFrameError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes(self.buf[0..4].try_into().unwrap());
        if len == 0 || (len as usize) > MAX_STREAM_FRAME_BYTES {
            self.buf.clear();
            return Err(StreamFrameError::InvalidLength(len));
        }
        let need = 4 + len as usize;
        if self.buf.len() < need {
            return Ok(None);
        }
        let ty = self.buf[4];
        let body = self.buf[5..need].to_vec();
        self.buf.drain(..need);
        Ok(Some((ty, body)))
    }

    pub fn next_frame(&mut self) -> Result<Option<StreamFrame>, StreamFrameError> {
        let Some((ty, body)) = self.next_raw()? else {
            return Ok(None);
        };
        StreamFrame::decode_parts(ty, &body).map(Some)
    }
}

/// Bounded exact byte-offset replay ring buffer.
///
/// Tracks absolute offsets `[base_offset .. head_offset)` and cumulative peer
/// acknowledgement `acked_offset`. Acknowledged bytes are drained promptly; if
/// unacknowledged data exceeds `max_bytes`, the oldest bytes are evicted and
/// `gap_from(acked_offset)` reports the exact unrecoverable gap size.
#[derive(Debug, Clone)]
pub struct ReplayBuffer {
    buf: VecDeque<u8>,
    max_bytes: usize,
    base_offset: u64,
    head_offset: u64,
    acked_offset: u64,
}

impl ReplayBuffer {
    pub fn new(max_bytes: usize) -> Self {
        let cap = max_bytes.max(1024);
        Self {
            buf: VecDeque::with_capacity(cap.min(64 * 1024)),
            max_bytes: cap,
            base_offset: 0,
            head_offset: 0,
            acked_offset: 0,
        }
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    pub fn head_offset(&self) -> u64 {
        self.head_offset
    }

    pub fn acked_offset(&self) -> u64 {
        self.acked_offset
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn unacked_len(&self) -> u64 {
        self.head_offset.saturating_sub(self.acked_offset)
    }

    /// Append outbound bytes to the ring and return the starting offset assigned to `data`.
    pub fn push(&mut self, data: &[u8]) -> u64 {
        let start = self.head_offset;
        if data.is_empty() {
            return start;
        }
        if data.len() >= self.max_bytes {
            let keep = &data[data.len() - self.max_bytes..];
            self.buf.clear();
            self.buf.extend(keep.iter().copied());
            self.head_offset = self.head_offset.saturating_add(data.len() as u64);
            self.base_offset = self.head_offset.saturating_sub(self.max_bytes as u64);
            return start;
        }
        let overflow = (self.buf.len() + data.len()).saturating_sub(self.max_bytes);
        if overflow > 0 {
            self.buf.drain(..overflow);
            self.base_offset = self.base_offset.saturating_add(overflow as u64);
        }
        self.buf.extend(data.iter().copied());
        self.head_offset = self.head_offset.saturating_add(data.len() as u64);
        start
    }

    /// Advance cumulative peer ACK offset and release confirmed prefix bytes.
    pub fn ack(&mut self, upto: u64) {
        let clamped = upto.min(self.head_offset);
        if clamped <= self.acked_offset {
            return;
        }
        self.acked_offset = clamped;
        if clamped > self.base_offset {
            let drop_n = (clamped - self.base_offset) as usize;
            let actual = drop_n.min(self.buf.len());
            self.buf.drain(..actual);
            self.base_offset = self.base_offset.saturating_add(actual as u64);
        }
    }

    /// True iff all bytes in `from_offset..head_offset` remain available for exact replay.
    pub fn can_replay_from(&self, from_offset: u64) -> bool {
        from_offset >= self.base_offset && from_offset <= self.head_offset
    }

    /// Exact number of unreplayable bytes missing before `base_offset` (0 if replayable).
    pub fn gap_from(&self, from_offset: u64) -> u64 {
        self.base_offset.saturating_sub(from_offset)
    }

    /// Copy all buffered bytes in `from_offset..head_offset`.
    /// Returns `None` if `from_offset < base_offset` (ring overflow) or `from_offset > head_offset`.
    pub fn unacked_from(&self, from_offset: u64) -> Option<Vec<u8>> {
        if !self.can_replay_from(from_offset) {
            return None;
        }
        let skip = (from_offset - self.base_offset) as usize;
        let len = self.buf.len().saturating_sub(skip);
        let mut out = Vec::with_capacity(len);
        let (a, b) = self.buf.as_slices();
        if skip < a.len() {
            out.extend_from_slice(&a[skip..]);
            out.extend_from_slice(b);
        } else {
            out.extend_from_slice(&b[skip - a.len()..]);
        }
        Some(out)
    }
}

/// Errors produced by quiesce-before-snapshot accounting on [`DirectionState`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuiesceError {
    #[error("normal RX advance refused while quiesce-before-snapshot is in progress")]
    QuiescingInProgress,
    #[error("partial write recorded outside an active quiesce window")]
    NotQuiescing,
}

/// Per-endpoint bidirectional offset, flow-credit, and **quiesce-before-snapshot** state.
///
/// During carrier failover or resume, the endpoint calls [`Self::begin_quiesce`],
/// awaits any in-flight local socket/PTY write to finish or error with a partial
/// byte count, passes that exact count to [`Self::record_partial_write`], and then
/// calls [`Self::commit_quiesce`] to obtain the authoritative committed RX offset
/// to exchange in `Resume`/`Resumed`. No partial write can ever be lost or
/// double-committed.
#[derive(Debug, Clone)]
pub struct DirectionState {
    tx_ring: ReplayBuffer,
    rx_committed: u64,
    quiescing: bool,
    quiesce_partial_pending: u64,
    last_partial_write_acked: u64,
    send_credit_bytes: u64,
    tx_half_closed_at: Option<u64>,
    rx_half_closed_at: Option<u64>,
}

impl DirectionState {
    pub fn new(ring_bytes: usize, initial_send_credit: u64) -> Self {
        Self {
            tx_ring: ReplayBuffer::new(ring_bytes),
            rx_committed: 0,
            quiescing: false,
            quiesce_partial_pending: 0,
            last_partial_write_acked: 0,
            send_credit_bytes: initial_send_credit,
            tx_half_closed_at: None,
            rx_half_closed_at: None,
        }
    }

    pub fn tx_ring(&self) -> &ReplayBuffer {
        &self.tx_ring
    }

    pub fn tx_ring_mut(&mut self) -> &mut ReplayBuffer {
        &mut self.tx_ring
    }

    pub fn rx_committed(&self) -> u64 {
        self.rx_committed
    }

    pub fn is_quiescing(&self) -> bool {
        self.quiescing
    }

    /// Partial-write bytes folded into `rx_committed` during the most recent committed quiesce.
    pub fn last_partial_write_acked(&self) -> u64 {
        self.last_partial_write_acked
    }

    /// Enter quiesce-before-snapshot mode prior to exchanging resume offsets.
    /// Safe to call idempotently if already quiescing.
    pub fn begin_quiesce(&mut self) {
        if !self.quiescing {
            self.quiescing = true;
            self.quiesce_partial_pending = 0;
        }
    }

    /// Record exact bytes landed by an in-flight write while draining before snapshot.
    pub fn record_partial_write(&mut self, written_len: usize) -> Result<u64, QuiesceError> {
        if !self.quiescing {
            return Err(QuiesceError::NotQuiescing);
        }
        self.quiesce_partial_pending = self
            .quiesce_partial_pending
            .saturating_add(written_len as u64);
        Ok(self.rx_committed.saturating_add(self.quiesce_partial_pending))
    }

    /// Finalize the quiesce window, folding any recorded partial writes once into
    /// `rx_committed` and returning the exact committed offset for `Resume`/`Resumed`.
    /// Calling `commit_quiesce` repeatedly without a new `begin_quiesce` is idempotent.
    pub fn commit_quiesce(&mut self) -> u64 {
        if self.quiescing {
            let added = self.quiesce_partial_pending;
            self.rx_committed = self.rx_committed.saturating_add(added);
            self.quiesce_partial_pending = 0;
            self.last_partial_write_acked = added;
            self.quiescing = false;
        }
        self.rx_committed
    }

    /// Advance committed RX offset after a normal local sink write completes.
    pub fn advance_rx(&mut self, written_len: usize) -> Result<u64, QuiesceError> {
        if self.quiescing {
            return Err(QuiesceError::QuiescingInProgress);
        }
        self.rx_committed = self.rx_committed.saturating_add(written_len as u64);
        Ok(self.rx_committed)
    }

    /// Compute the fresh non-duplicate suffix of an incoming `(seq, data)` frame
    /// relative to `rx_committed` WITHOUT advancing `rx_committed` yet (caller
    /// advances after writing to the local sink, or via quiesce partial accounting).
    pub fn fresh_rx_slice<'a>(&self, seq: u64, data: &'a [u8]) -> Result<&'a [u8], QuiesceError> {
        if self.quiescing {
            return Err(QuiesceError::QuiescingInProgress);
        }
        if data.is_empty() || seq > self.rx_committed {
            return Ok(&[]);
        }
        let end = seq.saturating_add(data.len() as u64);
        if end <= self.rx_committed {
            return Ok(&[]);
        }
        let skip = (self.rx_committed - seq) as usize;
        Ok(&data[skip..])
    }

    pub fn send_credit(&self) -> u64 {
        self.send_credit_bytes
    }

    pub fn add_send_credit(&mut self, credit_bytes: u32) {
        self.send_credit_bytes = self.send_credit_bytes.saturating_add(credit_bytes as u64);
    }

    pub fn consume_send_credit(&mut self, bytes: usize) -> bool {
        let need = bytes as u64;
        if self.send_credit_bytes < need {
            return false;
        }
        self.send_credit_bytes -= need;
        true
    }

    pub fn mark_tx_half_close(&mut self, final_seq: u64) {
        self.tx_half_closed_at = Some(final_seq);
    }

    pub fn mark_rx_half_close(&mut self, final_seq: u64) {
        self.rx_half_closed_at = Some(final_seq);
    }

    pub fn tx_half_closed_at(&self) -> Option<u64> {
        self.tx_half_closed_at
    }

    pub fn rx_half_closed_at(&self) -> Option<u64> {
        self.rx_half_closed_at
    }
}

fn encode_raw_frame(frame_type: u8, body: &[u8]) -> Result<Vec<u8>, StreamFrameError> {
    let total = 1usize
        .checked_add(body.len())
        .ok_or(StreamFrameError::InvalidLength(u32::MAX))?;
    if total > MAX_STREAM_FRAME_BYTES {
        return Err(StreamFrameError::InvalidLength(total as u32));
    }
    let mut out = Vec::with_capacity(4 + total);
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.push(frame_type);
    out.extend_from_slice(body);
    Ok(out)
}

fn json_encode<T: Serialize>(ty: u8, value: &T) -> Result<Vec<u8>, StreamFrameError> {
    serde_json::to_vec(value).map_err(|e| StreamFrameError::Malformed(ty, e.to_string()))
}

fn json_decode<T: for<'de> Deserialize<'de>>(
    ty: u8,
    body: &[u8],
) -> Result<T, StreamFrameError> {
    serde_json::from_slice(body).map_err(|e| StreamFrameError::Malformed(ty, e.to_string()))
}

fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str, out: &mut [u8]) -> Result<(), String> {
    let raw = s.as_bytes();
    if raw.len() != out.len() * 2 {
        return Err(format!(
            "expected {} hex chars, got {}",
            out.len() * 2,
            raw.len()
        ));
    }
    for (idx, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_id_generate_hex_and_serde_roundtrip() {
        let a = StreamId::generate();
        let b = StreamId::generate();
        assert_ne!(a, b);
        let hex_str = a.to_hex();
        assert_eq!(hex_str.len(), 32);
        assert_eq!(StreamId::from_hex(&hex_str).unwrap(), a);
        assert_eq!(a.short_hex().len(), 16);

        let json = serde_json::to_string(&a).unwrap();
        let back: StreamId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, a);
        assert!(StreamId::from_hex("zz").is_err());
    }

    #[test]
    fn stream_v2_frame_roundtrip_and_fragmentation() {
        let sid = StreamId::generate();
        let frames = vec![
            StreamFrame::Open {
                stream_id: sid,
                kind: StreamKind::ProxyStdio,
                protocol_version: STREAM_PROTO_VERSION,
                target: "dev-box:22".into(),
                metadata_json: serde_json::json!({"client": "vscode"}),
                ring_bytes: DEFAULT_STREAM_RING_BYTES as u32,
            },
            StreamFrame::Opened {
                stream_id: sid,
                resume_token_hash: [0x11; 32],
                epoch: AttachmentEpoch::new(1),
                ring_bytes: DEFAULT_STREAM_RING_BYTES as u32,
                server_nonce: [0x22; 32],
            },
            StreamFrame::Resume {
                stream_id: sid,
                epoch: AttachmentEpoch::new(2),
                candidate_id: [0x33; 16],
                role: StreamRole::Active,
                peer_rx_acked: 4096,
                last_tx_seq: 8192,
                proof: [0x44; 32],
                client_nonce: [0x55; 32],
            },
            StreamFrame::Resumed {
                epoch: AttachmentEpoch::new(2),
                peer_rx_acked: 8000,
                server_proof: [0x66; 32],
                replay_from: 4096,
                partial_write_acked: 128,
                truncated_gap_bytes: 0,
            },
            StreamFrame::Data {
                epoch: AttachmentEpoch::new(2),
                seq: 8192,
                bytes: b"hello meshharbor-stream@v2".to_vec(),
            },
            StreamFrame::Ack {
                epoch: AttachmentEpoch::new(2),
                upto: 8218,
            },
            StreamFrame::WindowUpdate {
                epoch: AttachmentEpoch::new(2),
                credit_bytes: 256 * 1024,
            },
            StreamFrame::HalfClose {
                epoch: AttachmentEpoch::new(2),
                final_seq: 8218,
            },
            StreamFrame::Reset {
                epoch: AttachmentEpoch::new(2),
                code: 42,
                reason: "unrecoverable replay gap".into(),
            },
            StreamFrame::Ping { t_ms: 123_456 },
            StreamFrame::Pong { t_ms: 123_456 },
            StreamFrame::Suspend {
                reason: "target_restarting".into(),
                retry_after_ms: 1500,
            },
            StreamFrame::Close {
                epoch: AttachmentEpoch::new(2),
                reason: "done".into(),
            },
            StreamFrame::Refused {
                code: StreamRefuseCode::StaleEpoch,
                detail: "epoch 1 < 2".into(),
            },
        ];

        let mut dec = StreamFrameDecoder::new();
        for f in &frames {
            let wire = f.encode().expect("encode");
            // Feed in uneven 3-byte fragments to stress partial header & payload decoding.
            for chunk in wire.chunks(3) {
                dec.push(chunk);
            }
            let got = dec.next_frame().expect("decode").expect("complete frame");
            assert_eq!(&got, f);
        }
        assert!(dec.next_frame().expect("empty").is_none());
    }

    #[tokio::test]
    async fn stream_v2_async_read_write_roundtrip() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let f1 = StreamFrame::Data {
            epoch: AttachmentEpoch::new(3),
            seq: 99,
            bytes: b"stream-bytes".to_vec(),
        };
        let f2 = StreamFrame::WindowUpdate {
            epoch: AttachmentEpoch::new(3),
            credit_bytes: 65_536,
        };
        f1.write_to(&mut tx).await.unwrap();
        f2.write_to(&mut tx).await.unwrap();
        drop(tx);

        assert_eq!(StreamFrame::read_from(&mut rx).await.unwrap(), Some(f1));
        assert_eq!(StreamFrame::read_from(&mut rx).await.unwrap(), Some(f2));
        assert_eq!(StreamFrame::read_from(&mut rx).await.unwrap(), None);
    }

    #[test]
    fn attachment_fence_rejects_stale_and_supports_make_before_break() {
        let owner_a = [0xAA; 16];
        let owner_b = [0xBB; 16];
        let mut fence = AttachmentFence::new();

        // Fresh owner A stages & promotes to epoch 1.
        let act = fence
            .stage_candidate(owner_a, AttachmentEpoch::new(1), StreamRole::Active)
            .unwrap();
        assert_eq!(
            act,
            CandidateAction::FreshStaged {
                epoch: AttachmentEpoch::new(1)
            }
        );
        assert_eq!(
            fence.promote_candidate(owner_a).unwrap(),
            AttachmentEpoch::new(1)
        );
        assert!(fence.validate_epoch(AttachmentEpoch::new(1)).is_ok());
        assert!(matches!(
            fence.validate_epoch(AttachmentEpoch::new(0)),
            Err(FenceError::StaleEpoch { .. })
        ));

        // Stale try_advance rejected.
        assert!(matches!(
            fence.try_advance(AttachmentEpoch::new(1)),
            Err(FenceError::StaleEpoch { .. })
        ));

        // Same owner make-before-break candidate handoff promotes cleanly without self-supersession!
        let mbb = fence
            .stage_candidate(owner_a, AttachmentEpoch::new(2), StreamRole::Active)
            .unwrap();
        assert_eq!(
            mbb,
            CandidateAction::SameOwnerStaged {
                epoch: AttachmentEpoch::new(2)
            }
        );
        assert_eq!(
            fence.promote_candidate(owner_a).unwrap(),
            AttachmentEpoch::new(2)
        );

        // Watcher attaches without stealing ownership or advancing epoch.
        let watch = fence
            .stage_candidate(owner_b, AttachmentEpoch::new(2), StreamRole::Watcher)
            .unwrap();
        assert_eq!(
            watch,
            CandidateAction::AttachedWatcher {
                epoch: AttachmentEpoch::new(2)
            }
        );
        assert_eq!(fence.active_owner(), Some(owner_a));

        // Different owner with Active role is refused; Takeover succeeds and supersedes A.
        assert!(matches!(
            fence.stage_candidate(owner_b, AttachmentEpoch::new(3), StreamRole::Active),
            Err(FenceError::ActiveOwnerConflict { .. })
        ));
        let take = fence
            .stage_candidate(owner_b, AttachmentEpoch::new(3), StreamRole::Takeover)
            .unwrap();
        assert_eq!(
            take,
            CandidateAction::TakeoverStaged {
                superseded_owner: owner_a,
                epoch: AttachmentEpoch::new(3),
            }
        );
        assert_eq!(
            fence.promote_candidate(owner_b).unwrap(),
            AttachmentEpoch::new(3)
        );
        // Late disconnect from superseded owner A cannot clear owner B.
        assert!(!fence.release_owner(owner_a));
        assert_eq!(fence.active_owner(), Some(owner_b));
        // Stale epoch 2 frames are now rejected.
        assert!(matches!(
            fence.validate_epoch(AttachmentEpoch::new(2)),
            Err(FenceError::StaleEpoch { .. })
        ));
    }

    #[test]
    fn replay_buffer_exact_replay_ack_and_overflow_gap() {
        let mut ring = ReplayBuffer::new(1024);
        assert_eq!(ring.push(b"0123456789"), 0);
        assert_eq!(ring.push(b"abcdefghij"), 10);
        assert!(ring.can_replay_from(0));
        assert_eq!(ring.unacked_from(0).unwrap(), b"0123456789abcdefghij");
        assert_eq!(ring.unacked_from(10).unwrap(), b"abcdefghij");

        // Cumulative ACK releases prefix and keeps unacked tail.
        ring.ack(10);
        assert_eq!(ring.acked_offset(), 10);
        assert_eq!(ring.base_offset(), 10);
        assert_eq!(ring.unacked_from(10).unwrap(), b"abcdefghij");

        // Overflow unacked data beyond 1024-byte cap -> gap accurately detected.
        let big = vec![b'X'; 2048];
        ring.push(&big);
        assert!(!ring.can_replay_from(10));
        assert!(ring.gap_from(10) > 0);
        assert_eq!(ring.gap_from(10), ring.base_offset() - 10);
        assert!(ring.unacked_from(10).is_none());
        let tail = ring.unacked_from(ring.base_offset()).unwrap();
        assert_eq!(tail.len(), 1024);
        assert!(tail.iter().all(|&b| b == b'X'));
    }

    #[test]
    fn direction_state_quiesce_before_snapshot_partial_write_accounting() {
        let mut dir = DirectionState::new(4096, 16_384);

        // Normal RX delivery of 1000 bytes.
        assert_eq!(dir.advance_rx(1000).unwrap(), 1000);

        // Partial write occurs outside quiesce -> rejected.
        assert_eq!(
            dir.record_partial_write(50),
            Err(QuiesceError::NotQuiescing)
        );

        // Carrier drops while a 500-byte write (1000..1500) is in flight to local socket.
        dir.begin_quiesce();
        assert!(dir.is_quiescing());
        // Concurrent normal RX writes are blocked while quiescing.
        assert_eq!(dir.advance_rx(10), Err(QuiesceError::QuiescingInProgress));
        assert_eq!(
            dir.fresh_rx_slice(1000, b"abc"),
            Err(QuiesceError::QuiescingInProgress)
        );

        // In-flight write drains with 180 bytes actually written before error/cancel.
        assert_eq!(dir.record_partial_write(180).unwrap(), 1180);
        // Commit quiesce -> folds 180 bytes exactly once into rx_committed.
        let committed = dir.commit_quiesce();
        assert_eq!(committed, 1180);
        assert_eq!(dir.rx_committed(), 1180);
        assert_eq!(dir.last_partial_write_acked(), 180);
        assert!(!dir.is_quiescing());

        // Idempotent second commit_quiesce NEVER double-commits!
        assert_eq!(dir.commit_quiesce(), 1180);
        assert_eq!(dir.rx_committed(), 1180);

        // Peer replays bytes 1000..1500 on resume; fresh_rx_slice trims exact already-landed 180B prefix!
        let replayed = vec![b'Z'; 500];
        let fresh = dir.fresh_rx_slice(1000, &replayed).unwrap();
        assert_eq!(fresh.len(), 320);
        assert_eq!(dir.advance_rx(fresh.len()).unwrap(), 1500);
    }
}
