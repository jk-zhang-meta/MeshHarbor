// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Dedicated binary streaming LocalAPI protocol (`/api/local/session/stream`).
//!
//! Strictly isolated from HTTP request/response `localapi_pool` retry connections:
//! - Every data, credit, control, and snapshot frame carries immutable
//!   `(account_epoch, stream_id, output_generation)` fencing.
//! - End-to-end byte credit accounting: the host pauses live output when
//!   `remaining_credit_bytes == 0` while keeping `Control` and `Input` unblocked;
//!   the client replenishes credits explicitly only after consuming bytes
//!   (e.g. inside `xterm.write(chunk, cb)`).
//! - Explicit `SnapshotBarrier` framing lets CLI and Desktop viewers install
//!   `SnapshotFrame` atomically and discard all live frames with `< output_generation`.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 4-byte binary wire magic for LocalAPI session stream frames (`"MHSS"`).
pub const SESSION_STREAM_MAGIC: [u8; 4] = *b"MHSS";

/// Fixed binary frame header length in bytes:
/// `[magic:4 | kind:1 | flags:1 | reserved:2 | account_epoch:8 | stream_id:16 | output_generation:8 | payload_len:4]`.
pub const SESSION_STREAM_HEADER_LEN: usize = 44;

/// Maximum binary payload size per frame (2 MiB — matches `max_snapshot_bytes`).
pub const MAX_SESSION_STREAM_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Maximum client-advertised receive credit window per stream (2 MiB).
pub const MAX_SESSION_STREAM_CREDIT_WINDOW: usize = 2 * 1024 * 1024;

/// Default initial credit window granted on stream open (256 KiB).
pub const DEFAULT_INITIAL_CREDIT_BYTES: u32 = 256 * 1024;

/// Maximum single live-output chunk emitted per frame (32 KiB).
pub const MAX_LIVE_OUTPUT_CHUNK_BYTES: usize = 32 * 1024;

/// Maximum queued live-output bytes buffered per local stream before producer pause (512 KiB).
pub const MAX_HOST_PENDING_OUTPUT_BYTES: usize = 512 * 1024;

/// Binary frame kinds carried on `/api/local/session/stream` and opaque E2EE browser relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SessionStreamFrameKind {
    Hello = 1,
    Ready = 2,
    Input = 3,
    InputAck = 4,
    Control = 5,
    Output = 6,
    CreditReplenish = 7,
    SnapshotBarrier = 8,
    SnapshotBarrierAck = 9,
    Error = 10,
    Close = 11,
    CipherHandshake = 12,
    CipherPayload = 13,
}

impl SessionStreamFrameKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Hello),
            2 => Some(Self::Ready),
            3 => Some(Self::Input),
            4 => Some(Self::InputAck),
            5 => Some(Self::Control),
            6 => Some(Self::Output),
            7 => Some(Self::CreditReplenish),
            8 => Some(Self::SnapshotBarrier),
            9 => Some(Self::SnapshotBarrierAck),
            10 => Some(Self::Error),
            11 => Some(Self::Close),
            12 => Some(Self::CipherHandshake),
            13 => Some(Self::CipherPayload),
            _ => None,
        }
    }

    /// True when this outer frame kind carries zero plaintext terminal/recording content
    /// and is permitted to traverse the opaque server relay.
    pub const fn is_opaque_relay_outer_kind(self) -> bool {
        matches!(
            self,
            Self::Ready
                | Self::CreditReplenish
                | Self::SnapshotBarrierAck
                | Self::Close
                | Self::CipherHandshake
                | Self::CipherPayload
        )
    }
}

/// Direction tag embedded inside [`SessionStreamFrameKind::CipherPayload`] frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherDirection {
    ClientToAgent = 1,
    AgentToClient = 2,
}

/// Canonical HKDF/AAD domain prefixes shared byte-for-byte between Rust (`ring`)
/// and Browser (`WebCrypto`) P-256 ECDH + HKDF-SHA256 + AES-256-GCM implementations.
pub const SESSION_E2EE_INFO_C2S_PREFIX: &[u8] = b"meshharbor-session-e2ee:c2s:";
pub const SESSION_E2EE_INFO_S2C_PREFIX: &[u8] = b"meshharbor-session-e2ee:s2c:";
pub const SESSION_E2EE_HANDSHAKE_LABEL: &[u8] = b"meshharbor-session-e2ee-hs:";
pub const SESSION_E2EE_NONCE_C2S_PREFIX: [u8; 4] = *b"C2S\0";
pub const SESSION_E2EE_NONCE_S2C_PREFIX: [u8; 4] = *b"S2C\0";
pub const RECORDING_E2EE_INFO_PREFIX: &[u8] = b"meshharbor-recording-e2ee:";
pub const RECORDING_E2EE_HANDSHAKE_LABEL: &[u8] = b"meshharbor-recording-e2ee-hs:";
pub const RECORDING_E2EE_NONCE_PREFIX: [u8; 4] = *b"REC\0";

/// Mode byte bound into stream HKDF info, AEAD AAD, and handshake transcript.
pub fn session_e2ee_mode_byte(mode: &str) -> u8 {
    match mode.trim().to_ascii_lowercase().as_str() {
        "watch" | "observer" => 2,
        "replay" => 3,
        _ => 1,
    }
}

impl CipherDirection {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::ClientToAgent),
            2 => Some(Self::AgentToClient),
            _ => None,
        }
    }
}

/// JSON payload carried inside [`SessionStreamFrameKind::CipherHandshake`].
///
/// Establishes an ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM session directly
/// between the browser/client and target agent without exposing terminal or recording
/// plaintext to the coordinating server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherHandshakePayload {
    /// `"client"` or `"agent"`.
    pub role: String,
    /// Standard base64-encoded 65-byte uncompressed P-256 public point (`0x04 || X || Y`).
    pub pub_key_b64: String,
    /// Standard base64-encoded 16-byte random handshake nonce.
    pub nonce_b64: String,
    /// Optional agent device-key ECDSA-P256-SHA256 signature (base64url) over the handshake transcript.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_auth_sig_b64: Option<String>,
}

/// Role requested when opening a dedicated session stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStreamRole {
    Writer,
    Observer,
    Replay,
}

/// Client handshake payload inside [`SessionStreamFrameKind::Hello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStreamHello {
    pub agent_id: String,
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    pub role: SessionStreamRole,
    pub initial_credit_bytes: u32,
    /// Optional explicit recipient binding ID for targeted native handoff promotion
    /// (prevents unrelated writer streams from claiming another tab's prepared slot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_binding_id: Option<Uuid>,
}

/// Host readiness payload inside [`SessionStreamFrameKind::Ready`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStreamReady {
    pub initial_offset: u64,
    pub granted_credit_bytes: u32,
}

/// Control-plane message carried inside [`SessionStreamFrameKind::Control`].
/// Never blocked by `remaining_credit_bytes == 0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SessionStreamControl {
    Resize {
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
        resize_seq: u64,
        cols: u16,
        rows: u16,
    },
    Signal {
        sig: String,
    },
    Detach,
    Ping {
        seq: u64,
    },
    Pong {
        seq: u64,
    },
    LatencyTelemetry {
        local_sched_ms: Option<f64>,
        transport_rtt_ms: Option<f64>,
        pty_commit_ms: Option<f64>,
    },
    /// Authoritative writer lease grant pushed exclusively to the matching recipient stream
    /// after immediate or quiescence-delayed handoff / steal / reconnect commit.
    LeaseGrant {
        writer_gen: u64,
        binding_gen: u64,
        binding_id: Uuid,
        confirmed_input_offset: u64,
    },
    /// Authoritative notification policy update persisted on the target host.
    NotifyPolicy {
        min_duration_secs: u32,
        on_nonzero_exit: bool,
        #[serde(default)]
        disabled: bool,
    },
}

/// Snapshot payload carried inside [`SessionStreamFrameKind::SnapshotBarrier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotBarrierPayload {
    pub barrier_seq: u64,
    pub at_offset: u64,
    pub resize_seq: u64,
    pub cols: u16,
    pub rows: u16,
    pub degraded: bool,
    pub state_b64: String,
    pub parser_carry_b64: String,
}

/// Fenced binary frame transmitted over the dedicated LocalAPI streaming channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStreamFrame {
    pub kind: SessionStreamFrameKind,
    pub flags: u8,
    pub account_epoch: u64,
    pub stream_id: Uuid,
    pub output_generation: u64,
    pub payload: Vec<u8>,
}

/// Binary framing decode/validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum SessionStreamError {
    TruncatedHeader { got: usize },
    InvalidMagic,
    UnknownFrameKind { kind: u8 },
    PayloadTooLarge { len: usize, max: usize },
    TruncatedPayload { expected: usize, got: usize },
    AccountEpochMismatch { expected: u64, got: u64 },
    StreamIdMismatch { expected: Uuid, got: Uuid },
    StaleOutputGeneration { min_generation: u64, got: u64 },
    InvalidPayload { detail: String },
    CreditWindowOverflow { current: usize, delta: u32, max: usize },
}

impl std::fmt::Display for SessionStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SessionStreamError {}

impl SessionStreamFrame {
    pub fn new(
        kind: SessionStreamFrameKind,
        account_epoch: u64,
        stream_id: Uuid,
        output_generation: u64,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            kind,
            flags: 0,
            account_epoch,
            stream_id,
            output_generation,
            payload,
        }
    }

    pub fn output(
        account_epoch: u64,
        stream_id: Uuid,
        output_generation: u64,
        start_offset: u64,
        bytes: &[u8],
    ) -> Self {
        let mut payload = Vec::with_capacity(8 + bytes.len());
        payload.extend_from_slice(&start_offset.to_be_bytes());
        payload.extend_from_slice(bytes);
        Self::new(
            SessionStreamFrameKind::Output,
            account_epoch,
            stream_id,
            output_generation,
            payload,
        )
    }

    pub fn decode_output(&self) -> Result<(u64, &[u8]), SessionStreamError> {
        if self.kind != SessionStreamFrameKind::Output || self.payload.len() < 8 {
            return Err(SessionStreamError::InvalidPayload {
                detail: "invalid Output frame payload".into(),
            });
        }
        let start_offset = u64::from_be_bytes(self.payload[0..8].try_into().unwrap());
        Ok((start_offset, &self.payload[8..]))
    }

    pub fn credit_replenish(
        account_epoch: u64,
        stream_id: Uuid,
        output_generation: u64,
        credit_bytes: u32,
    ) -> Self {
        Self::new(
            SessionStreamFrameKind::CreditReplenish,
            account_epoch,
            stream_id,
            output_generation,
            credit_bytes.to_be_bytes().to_vec(),
        )
    }

    pub fn decode_credit_replenish(&self) -> Result<u32, SessionStreamError> {
        if self.kind != SessionStreamFrameKind::CreditReplenish || self.payload.len() != 4 {
            return Err(SessionStreamError::InvalidPayload {
                detail: "CreditReplenish requires exact 4-byte u32 payload".into(),
            });
        }
        Ok(u32::from_be_bytes(self.payload[0..4].try_into().unwrap()))
    }

    pub fn input_ack(
        account_epoch: u64,
        stream_id: Uuid,
        output_generation: u64,
        written_offset: u64,
        pty_commit_ms: f64,
        local_sched_ms: f64,
    ) -> Self {
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&written_offset.to_be_bytes());
        let pty_x100 = (pty_commit_ms.max(0.0) * 100.0).min(u32::MAX as f64) as u32;
        let sched_x100 = (local_sched_ms.max(0.0) * 100.0).min(u32::MAX as f64) as u32;
        payload.extend_from_slice(&pty_x100.to_be_bytes());
        payload.extend_from_slice(&sched_x100.to_be_bytes());
        Self::new(
            SessionStreamFrameKind::InputAck,
            account_epoch,
            stream_id,
            output_generation,
            payload,
        )
    }

    pub fn decode_input_ack(&self) -> Result<(u64, f64, f64), SessionStreamError> {
        if self.kind != SessionStreamFrameKind::InputAck || self.payload.len() != 16 {
            return Err(SessionStreamError::InvalidPayload {
                detail: "InputAck requires exact 16-byte payload".into(),
            });
        }
        let written_offset = u64::from_be_bytes(self.payload[0..8].try_into().unwrap());
        let pty_x100 = u32::from_be_bytes(self.payload[8..12].try_into().unwrap());
        let sched_x100 = u32::from_be_bytes(self.payload[12..16].try_into().unwrap());
        Ok((written_offset, pty_x100 as f64 / 100.0, sched_x100 as f64 / 100.0))
    }

    pub fn snapshot_barrier_ack(
        account_epoch: u64,
        stream_id: Uuid,
        output_generation: u64,
        barrier_seq: u64,
    ) -> Self {
        Self::new(
            SessionStreamFrameKind::SnapshotBarrierAck,
            account_epoch,
            stream_id,
            output_generation,
            barrier_seq.to_be_bytes().to_vec(),
        )
    }

    pub fn decode_snapshot_barrier_ack(&self) -> Result<u64, SessionStreamError> {
        if self.kind != SessionStreamFrameKind::SnapshotBarrierAck || self.payload.len() != 8 {
            return Err(SessionStreamError::InvalidPayload {
                detail: "SnapshotBarrierAck requires exact 8-byte u64 payload".into(),
            });
        }
        Ok(u64::from_be_bytes(self.payload[0..8].try_into().unwrap()))
    }

    pub fn cipher_handshake(
        account_epoch: u64,
        stream_id: Uuid,
        payload: &CipherHandshakePayload,
    ) -> Result<Self, SessionStreamError> {
        let bytes = serde_json::to_vec(payload).map_err(|e| SessionStreamError::InvalidPayload {
            detail: format!("encode CipherHandshakePayload: {e}"),
        })?;
        Ok(Self::new(
            SessionStreamFrameKind::CipherHandshake,
            account_epoch,
            stream_id,
            0,
            bytes,
        ))
    }

    pub fn decode_cipher_handshake(&self) -> Result<CipherHandshakePayload, SessionStreamError> {
        if self.kind != SessionStreamFrameKind::CipherHandshake {
            return Err(SessionStreamError::InvalidPayload {
                detail: "frame is not CipherHandshake".into(),
            });
        }
        serde_json::from_slice(&self.payload).map_err(|e| SessionStreamError::InvalidPayload {
            detail: format!("decode CipherHandshakePayload: {e}"),
        })
    }

    /// Encode an opaque AEAD-encrypted inner frame: `[dir:1 | seq:8 BE | ciphertext_with_tag]`.
    pub fn cipher_payload(
        account_epoch: u64,
        stream_id: Uuid,
        direction: CipherDirection,
        seq: u64,
        ciphertext: &[u8],
    ) -> Self {
        let mut payload = Vec::with_capacity(9 + ciphertext.len());
        payload.push(direction as u8);
        payload.extend_from_slice(&seq.to_be_bytes());
        payload.extend_from_slice(ciphertext);
        Self::new(
            SessionStreamFrameKind::CipherPayload,
            account_epoch,
            stream_id,
            0,
            payload,
        )
    }

    pub fn decode_cipher_payload(&self) -> Result<(CipherDirection, u64, &[u8]), SessionStreamError> {
        if self.kind != SessionStreamFrameKind::CipherPayload || self.payload.len() < 9 + 16 {
            return Err(SessionStreamError::InvalidPayload {
                detail: "CipherPayload requires 9-byte header plus 16-byte AEAD tag".into(),
            });
        }
        let dir = CipherDirection::from_u8(self.payload[0]).ok_or_else(|| {
            SessionStreamError::InvalidPayload {
                detail: format!("unknown CipherDirection byte {}", self.payload[0]),
            }
        })?;
        let seq = u64::from_be_bytes(self.payload[1..9].try_into().unwrap());
        Ok((dir, seq, &self.payload[9..]))
    }

    pub fn encode(&self) -> Result<Vec<u8>, SessionStreamError> {
        if self.payload.len() > MAX_SESSION_STREAM_FRAME_BYTES {
            return Err(SessionStreamError::PayloadTooLarge {
                len: self.payload.len(),
                max: MAX_SESSION_STREAM_FRAME_BYTES,
            });
        }
        let mut out = Vec::with_capacity(SESSION_STREAM_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&SESSION_STREAM_MAGIC);
        out.push(self.kind as u8);
        out.push(self.flags);
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&self.account_epoch.to_be_bytes());
        out.extend_from_slice(self.stream_id.as_bytes());
        out.extend_from_slice(&self.output_generation.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, SessionStreamError> {
        if raw.len() < SESSION_STREAM_HEADER_LEN {
            return Err(SessionStreamError::TruncatedHeader { got: raw.len() });
        }
        if raw[0..4] != SESSION_STREAM_MAGIC {
            return Err(SessionStreamError::InvalidMagic);
        }
        let kind = SessionStreamFrameKind::from_u8(raw[4])
            .ok_or(SessionStreamError::UnknownFrameKind { kind: raw[4] })?;
        let flags = raw[5];
        let account_epoch = u64::from_be_bytes(raw[8..16].try_into().unwrap());
        let stream_id = Uuid::from_bytes(raw[16..32].try_into().unwrap());
        let output_generation = u64::from_be_bytes(raw[32..40].try_into().unwrap());
        let payload_len = u32::from_be_bytes(raw[40..44].try_into().unwrap()) as usize;
        if payload_len > MAX_SESSION_STREAM_FRAME_BYTES {
            return Err(SessionStreamError::PayloadTooLarge {
                len: payload_len,
                max: MAX_SESSION_STREAM_FRAME_BYTES,
            });
        }
        let got_payload = raw.len() - SESSION_STREAM_HEADER_LEN;
        if got_payload != payload_len {
            return Err(SessionStreamError::TruncatedPayload {
                expected: payload_len,
                got: got_payload,
            });
        }
        Ok(Self {
            kind,
            flags,
            account_epoch,
            stream_id,
            output_generation,
            payload: raw[SESSION_STREAM_HEADER_LEN..].to_vec(),
        })
    }
}

/// Host-side per-stream fencing, byte-credit flow controller, and atomic
/// `SnapshotBarrier` state machine.
///
/// Guarantees:
/// - Pauses emitting `Output` frames immediately when `remaining_credit_bytes == 0`
///   or while awaiting a `SnapshotBarrierAck`.
/// - NEVER blocks `Input` or `Control` handling when `remaining_credit_bytes == 0`.
/// - Strictly validates `(account_epoch, stream_id)` on every inbound frame.
#[derive(Debug)]
pub struct HostStreamFlowController {
    account_epoch: u64,
    stream_id: Uuid,
    output_generation: u64,
    remaining_credit_bytes: usize,
    max_credit_window: usize,
    pending_barrier_seq: Option<u64>,
    next_barrier_seq: u64,
    pending_output: VecDeque<(u64, Vec<u8>)>,
    pending_output_bytes: usize,
    max_pending_output_bytes: usize,
}

impl HostStreamFlowController {
    pub fn new(account_epoch: u64, stream_id: Uuid, initial_credit_bytes: u32) -> Self {
        Self::new_resumed(account_epoch, stream_id, initial_credit_bytes, 1, 1)
    }

    /// Construct a flow controller resuming a migrated stream while strictly preserving
    /// monotonically increasing `output_generation` and `next_barrier_seq` fencing.
    pub fn new_resumed(
        account_epoch: u64,
        stream_id: Uuid,
        initial_credit_bytes: u32,
        output_generation: u64,
        next_barrier_seq: u64,
    ) -> Self {
        let initial = (initial_credit_bytes as usize).min(MAX_SESSION_STREAM_CREDIT_WINDOW);
        Self {
            account_epoch,
            stream_id,
            output_generation: output_generation.max(1),
            remaining_credit_bytes: initial,
            max_credit_window: MAX_SESSION_STREAM_CREDIT_WINDOW,
            pending_barrier_seq: None,
            next_barrier_seq: next_barrier_seq.max(1),
            pending_output: VecDeque::new(),
            pending_output_bytes: 0,
            max_pending_output_bytes: MAX_HOST_PENDING_OUTPUT_BYTES,
        }
    }

    pub fn next_barrier_seq(&self) -> u64 {
        self.next_barrier_seq
    }

    pub fn account_epoch(&self) -> u64 {
        self.account_epoch
    }

    pub fn stream_id(&self) -> Uuid {
        self.stream_id
    }

    pub fn output_generation(&self) -> u64 {
        self.output_generation
    }

    pub fn remaining_credit_bytes(&self) -> usize {
        self.remaining_credit_bytes
    }

    pub fn pending_output_bytes(&self) -> usize {
        self.pending_output_bytes
    }

    pub fn is_output_paused(&self) -> bool {
        self.remaining_credit_bytes == 0 || self.pending_barrier_seq.is_some()
    }

    /// Validate `(account_epoch, stream_id)` fencing on any client-to-host frame.
    pub fn validate_inbound_fence(&self, frame: &SessionStreamFrame) -> Result<(), SessionStreamError> {
        if frame.account_epoch != self.account_epoch {
            return Err(SessionStreamError::AccountEpochMismatch {
                expected: self.account_epoch,
                got: frame.account_epoch,
            });
        }
        if frame.stream_id != self.stream_id {
            return Err(SessionStreamError::StreamIdMismatch {
                expected: self.stream_id,
                got: frame.stream_id,
            });
        }
        Ok(())
    }

    /// Process a client `CreditReplenish` frame, resuming paused live output cleanly.
    pub fn apply_credit_replenish(
        &mut self,
        frame: &SessionStreamFrame,
    ) -> Result<usize, SessionStreamError> {
        self.validate_inbound_fence(frame)?;
        let delta = frame.decode_credit_replenish()?;
        let next = self
            .remaining_credit_bytes
            .checked_add(delta as usize)
            .ok_or(SessionStreamError::CreditWindowOverflow {
                current: self.remaining_credit_bytes,
                delta,
                max: self.max_credit_window,
            })?;
        if next > self.max_credit_window {
            return Err(SessionStreamError::CreditWindowOverflow {
                current: self.remaining_credit_bytes,
                delta,
                max: self.max_credit_window,
            });
        }
        self.remaining_credit_bytes = next;
        Ok(self.remaining_credit_bytes)
    }

    /// Buffer live output bytes subject to `max_pending_output_bytes`.
    /// Returns `false` if the host output buffer is full (caller applies PTY backpressure
    /// or escalates slow viewer to `SnapshotBarrier`).
    pub fn enqueue_live_output(&mut self, start_offset: u64, bytes: Vec<u8>) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if self.pending_output_bytes.saturating_add(bytes.len()) > self.max_pending_output_bytes {
            return false;
        }
        self.pending_output_bytes += bytes.len();
        self.pending_output.push_back((start_offset, bytes));
        true
    }

    /// Emit the next credit-bounded `Output` frame if credits > 0 and no snapshot barrier is open.
    pub fn pop_outbound_output(&mut self) -> Option<SessionStreamFrame> {
        if self.is_output_paused() {
            return None;
        }
        let (start_offset, mut chunk) = self.pending_output.pop_front()?;
        let allowed = self
            .remaining_credit_bytes
            .min(MAX_LIVE_OUTPUT_CHUNK_BYTES);
        if chunk.len() <= allowed {
            self.pending_output_bytes = self.pending_output_bytes.saturating_sub(chunk.len());
            self.remaining_credit_bytes = self.remaining_credit_bytes.saturating_sub(chunk.len());
            Some(SessionStreamFrame::output(
                self.account_epoch,
                self.stream_id,
                self.output_generation,
                start_offset,
                &chunk,
            ))
        } else {
            let tail = chunk.split_off(allowed);
            let next_offset = start_offset.saturating_add(allowed as u64);
            self.pending_output.push_front((next_offset, tail));
            self.pending_output_bytes = self.pending_output_bytes.saturating_sub(allowed);
            self.remaining_credit_bytes = self.remaining_credit_bytes.saturating_sub(allowed);
            Some(SessionStreamFrame::output(
                self.account_epoch,
                self.stream_id,
                self.output_generation,
                start_offset,
                &chunk,
            ))
        }
    }

    /// Begin an atomic `SnapshotBarrier`: increments `output_generation`, discards stale
    /// pre-barrier live output, pauses live output until `SnapshotBarrierAck`, and emits
    /// the fenced `SnapshotBarrier` frame.
    pub fn begin_snapshot_barrier(
        &mut self,
        mut payload: SnapshotBarrierPayload,
    ) -> Result<SessionStreamFrame, SessionStreamError> {
        self.output_generation = self.output_generation.saturating_add(1);
        let barrier_seq = self.next_barrier_seq;
        self.next_barrier_seq = self.next_barrier_seq.saturating_add(1);
        payload.barrier_seq = barrier_seq;
        self.pending_barrier_seq = Some(barrier_seq);
        self.pending_output.clear();
        self.pending_output_bytes = 0;
        let encoded = serde_json::to_vec(&payload).map_err(|e| SessionStreamError::InvalidPayload {
            detail: e.to_string(),
        })?;
        Ok(SessionStreamFrame::new(
            SessionStreamFrameKind::SnapshotBarrier,
            self.account_epoch,
            self.stream_id,
            self.output_generation,
            encoded,
        ))
    }

    /// Complete an open `SnapshotBarrier` when the client confirms atomic installation.
    pub fn complete_snapshot_barrier(
        &mut self,
        frame: &SessionStreamFrame,
    ) -> Result<bool, SessionStreamError> {
        self.validate_inbound_fence(frame)?;
        let ack_seq = frame.decode_snapshot_barrier_ack()?;
        if self.pending_barrier_seq == Some(ack_seq)
            && frame.output_generation == self.output_generation
        {
            self.pending_barrier_seq = None;
            return Ok(true);
        }
        Ok(false)
    }
}

/// Action returned by [`ClientStreamFence::accept_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFenceAction {
    /// Stale `Output` frame with `output_generation < min_output_generation` — discarded!
    DiscardedStaleOutput { frame_gen: u64, min_gen: u64 },
    /// Live `Output` bytes ready for `xterm.write(bytes, cb)`.
    DeliverOutput {
        output_generation: u64,
        start_offset: u64,
        bytes: Vec<u8>,
    },
    /// Atomic `SnapshotBarrier`: viewer MUST install `snapshot`, discard `< output_generation`,
    /// and send `ack_frame` once installed.
    InstallSnapshotBarrier {
        output_generation: u64,
        snapshot: SnapshotBarrierPayload,
        ack_frame: SessionStreamFrame,
    },
    /// Non-output frame (`InputAck`, `Control`, `Ready`, `Error`, `Close`).
    DeliverControl(SessionStreamFrame),
}

/// Client-side fencing verifier matching CLI and Desktop (`xterm.js`) contracts (`I8`).
#[derive(Debug)]
pub struct ClientStreamFence {
    account_epoch: u64,
    stream_id: Uuid,
    min_output_generation: u64,
}

impl ClientStreamFence {
    pub fn new(account_epoch: u64, stream_id: Uuid) -> Self {
        Self {
            account_epoch,
            stream_id,
            min_output_generation: 1,
        }
    }

    pub fn min_output_generation(&self) -> u64 {
        self.min_output_generation
    }

    pub fn accept_frame(
        &mut self,
        frame: SessionStreamFrame,
    ) -> Result<ClientFenceAction, SessionStreamError> {
        if frame.account_epoch != self.account_epoch {
            return Err(SessionStreamError::AccountEpochMismatch {
                expected: self.account_epoch,
                got: frame.account_epoch,
            });
        }
        if frame.stream_id != self.stream_id {
            return Err(SessionStreamError::StreamIdMismatch {
                expected: self.stream_id,
                got: frame.stream_id,
            });
        }
        match frame.kind {
            SessionStreamFrameKind::Output => {
                if frame.output_generation < self.min_output_generation {
                    return Ok(ClientFenceAction::DiscardedStaleOutput {
                        frame_gen: frame.output_generation,
                        min_gen: self.min_output_generation,
                    });
                }
                let (start_offset, bytes) = frame.decode_output()?;
                Ok(ClientFenceAction::DeliverOutput {
                    output_generation: frame.output_generation,
                    start_offset,
                    bytes: bytes.to_vec(),
                })
            }
            SessionStreamFrameKind::SnapshotBarrier => {
                if frame.output_generation < self.min_output_generation {
                    return Err(SessionStreamError::StaleOutputGeneration {
                        min_generation: self.min_output_generation,
                        got: frame.output_generation,
                    });
                }
                let snapshot: SnapshotBarrierPayload = serde_json::from_slice(&frame.payload)
                    .map_err(|e| SessionStreamError::InvalidPayload {
                        detail: e.to_string(),
                    })?;
                self.min_output_generation = frame.output_generation;
                let ack_frame = SessionStreamFrame::snapshot_barrier_ack(
                    self.account_epoch,
                    self.stream_id,
                    frame.output_generation,
                    snapshot.barrier_seq,
                );
                Ok(ClientFenceAction::InstallSnapshotBarrier {
                    output_generation: frame.output_generation,
                    snapshot,
                    ack_frame,
                })
            }
            _ => Ok(ClientFenceAction::DeliverControl(frame)),
        }
    }

    /// Build a fenced `CreditReplenish` frame after the viewer finishes consuming `consumed_bytes`.
    pub fn build_credit_replenish(&self, consumed_bytes: u32) -> SessionStreamFrame {
        SessionStreamFrame::credit_replenish(
            self.account_epoch,
            self.stream_id,
            self.min_output_generation,
            consumed_bytes,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frame_roundtrips_with_fencing_tuple() {
        let sid = Uuid::new_v4();
        let frame = SessionStreamFrame::output(42, sid, 7, 1024, b"hello world");
        let wire = frame.encode().unwrap();
        assert_eq!(wire.len(), SESSION_STREAM_HEADER_LEN + 8 + 11);
        let decoded = SessionStreamFrame::decode(&wire).unwrap();
        assert_eq!(decoded, frame);
        let (off, data) = decoded.decode_output().unwrap();
        assert_eq!(off, 1024);
        assert_eq!(data, b"hello world");
    }

    #[test]
    fn host_pauses_output_at_zero_credits_without_blocking_control_or_input_and_resumes_on_replenish() {
        let sid = Uuid::new_v4();
        let mut host = HostStreamFlowController::new(9, sid, 10);
        let mut client = ClientStreamFence::new(9, sid);

        assert!(host.enqueue_live_output(0, b"0123456789ABCDEF".to_vec()));

        // First emit consumes all 10 initial byte credits.
        let f1 = host.pop_outbound_output().expect("first 10 bytes");
        assert_eq!(host.remaining_credit_bytes(), 0);
        assert!(host.is_output_paused());
        assert!(host.pop_outbound_output().is_none());

        // While credits == 0, Input and Control frames STILL pass fence validation unobstructed!
        let input_frame = SessionStreamFrame::new(SessionStreamFrameKind::Input, 9, sid, 1, vec![0x03]);
        host.validate_inbound_fence(&input_frame).unwrap();
        let ctrl_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            9,
            sid,
            1,
            serde_json::to_vec(&SessionStreamControl::Ping { seq: 1 }).unwrap(),
        );
        host.validate_inbound_fence(&ctrl_frame).unwrap();

        // Wrong account_epoch or stream_id is rejected immediately.
        let bad_epoch = SessionStreamFrame::new(SessionStreamFrameKind::Input, 10, sid, 1, vec![1]);
        assert!(matches!(
            host.validate_inbound_fence(&bad_epoch),
            Err(SessionStreamError::AccountEpochMismatch {
                expected: 9,
                got: 10
            })
        ));

        // Client consumes f1 and explicitly replenishes 10 bytes -> host resumes remaining 6 bytes!
        match client.accept_frame(f1).unwrap() {
            ClientFenceAction::DeliverOutput { bytes, start_offset, .. } => {
                assert_eq!(start_offset, 0);
                assert_eq!(bytes, b"0123456789");
                let replenish = client.build_credit_replenish(bytes.len() as u32);
                host.apply_credit_replenish(&replenish).unwrap();
            }
            other => panic!("unexpected action: {other:?}"),
        }

        let f2 = host.pop_outbound_output().expect("remaining 6 bytes");
        let (off2, data2) = f2.decode_output().unwrap();
        assert_eq!(off2, 10);
        assert_eq!(data2, b"ABCDEF");
        assert_eq!(host.remaining_credit_bytes(), 4);
    }

    #[test]
    fn snapshot_barrier_advances_generation_and_client_discards_stale_output() {
        let sid = Uuid::new_v4();
        let mut host = HostStreamFlowController::new(3, sid, 4096);
        let mut client = ClientStreamFence::new(3, sid);

        // Stale gen-1 frame produced before snapshot barrier.
        let stale_gen1 = SessionStreamFrame::output(3, sid, 1, 50, b"stale-bytes");

        let barrier = host
            .begin_snapshot_barrier(SnapshotBarrierPayload {
                barrier_seq: 0,
                at_offset: 100,
                resize_seq: 2,
                cols: 120,
                rows: 40,
                degraded: false,
                state_b64: String::new(),
                parser_carry_b64: String::new(),
            })
            .unwrap();
        assert_eq!(barrier.output_generation, 2);
        assert!(host.is_output_paused(), "live output paused until barrier ack");

        // Client installs SnapshotBarrier(gen=2) atomically.
        let ack = match client.accept_frame(barrier).unwrap() {
            ClientFenceAction::InstallSnapshotBarrier {
                output_generation,
                ack_frame,
                ..
            } => {
                assert_eq!(output_generation, 2);
                ack_frame
            }
            other => panic!("unexpected action: {other:?}"),
        };

        // Any delayed gen-1 frame arriving after barrier is deterministically discarded!
        assert_eq!(
            client.accept_frame(stale_gen1).unwrap(),
            ClientFenceAction::DiscardedStaleOutput {
                frame_gen: 1,
                min_gen: 2
            }
        );

        // Host receives SnapshotBarrierAck -> resumes gen-2 live output starting at offset 100!
        assert!(host.complete_snapshot_barrier(&ack).unwrap());
        assert!(!host.is_output_paused());
        assert!(host.enqueue_live_output(100, b"fresh-gen2".to_vec()));
        let f_fresh = host.pop_outbound_output().unwrap();
        assert_eq!(f_fresh.output_generation, 2);
        match client.accept_frame(f_fresh).unwrap() {
            ClientFenceAction::DeliverOutput {
                output_generation,
                start_offset,
                bytes,
            } => {
                assert_eq!(output_generation, 2);
                assert_eq!(start_offset, 100);
                assert_eq!(bytes, b"fresh-gen2");
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn splitting_chunk_on_frame_cap_subtracts_only_emitted_bytes_from_credit() {
        let sid = Uuid::new_v4();
        let initial_credit = (MAX_LIVE_OUTPUT_CHUNK_BYTES * 2) as u32; // 64 KiB
        let mut host = HostStreamFlowController::new(5, sid, initial_credit);
        let chunk_len = MAX_LIVE_OUTPUT_CHUNK_BYTES + 10_000; // 42 KiB-ish
        assert!(host.enqueue_live_output(0, vec![b'x'; chunk_len]));

        let first = host.pop_outbound_output().expect("first 32 KiB chunk");
        let (off1, data1) = first.decode_output().unwrap();
        assert_eq!(off1, 0);
        assert_eq!(data1.len(), MAX_LIVE_OUTPUT_CHUNK_BYTES);
        assert_eq!(
            host.remaining_credit_bytes(),
            MAX_LIVE_OUTPUT_CHUNK_BYTES,
            "unused credit MUST NOT be zeroed when 32 KiB frame limit splits the chunk"
        );
        assert!(!host.is_output_paused());

        let second = host.pop_outbound_output().expect("remaining 10,000 bytes");
        let (off2, data2) = second.decode_output().unwrap();
        assert_eq!(off2, MAX_LIVE_OUTPUT_CHUNK_BYTES as u64);
        assert_eq!(data2.len(), 10_000);
        assert_eq!(
            host.remaining_credit_bytes(),
            MAX_LIVE_OUTPUT_CHUNK_BYTES - 10_000
        );
    }

    #[test]
    fn cipher_handshake_payload_and_lease_grant_roundtrip() {
        let sid = Uuid::new_v4();
        let bid = Uuid::new_v4();
        let hs = CipherHandshakePayload {
            role: "client".to_string(),
            pub_key_b64: "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            nonce_b64: "AAAAAAAAAAAAAAAAAAAAAA==".to_string(),
            peer_auth_sig_b64: None,
        };
        let hs_frame = SessionStreamFrame::cipher_handshake(9, sid, &hs).unwrap();
        assert!(hs_frame.kind.is_opaque_relay_outer_kind());
        let hs_dec = SessionStreamFrame::decode(&hs_frame.encode().unwrap())
            .unwrap()
            .decode_cipher_handshake()
            .unwrap();
        assert_eq!(hs_dec, hs);

        let ct = vec![0xABu8; 32];
        let cp_frame =
            SessionStreamFrame::cipher_payload(9, sid, CipherDirection::ClientToAgent, 7, &ct);
        assert!(cp_frame.kind.is_opaque_relay_outer_kind());
        assert!(!SessionStreamFrameKind::Output.is_opaque_relay_outer_kind());
        assert!(!SessionStreamFrameKind::Input.is_opaque_relay_outer_kind());
        let decoded_cp = SessionStreamFrame::decode(&cp_frame.encode().unwrap()).unwrap();
        let (dir, seq, body) = decoded_cp.decode_cipher_payload().unwrap();
        assert_eq!(dir, CipherDirection::ClientToAgent);
        assert_eq!(seq, 7);
        assert_eq!(body, ct.as_slice());

        let ctrl = SessionStreamControl::LeaseGrant {
            writer_gen: 4,
            binding_gen: 2,
            binding_id: bid,
            confirmed_input_offset: 128,
        };
        let ctrl_json = serde_json::to_vec(&ctrl).unwrap();
        let decoded: SessionStreamControl = serde_json::from_slice(&ctrl_json).unwrap();
        assert_eq!(decoded, ctrl);
    }
}
