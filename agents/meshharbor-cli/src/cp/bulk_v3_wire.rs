// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Shared wire protocol, bounds validation, transfer state machine, and ordered
//! `ring` SHA-256 reorder window for MeshHarbor v7.9.0 `BulkProtocol::V3` over
//! HarborFabric authenticated split-TCP trunk lanes (`bulk-channel-v3@meshharbor.net`).
//!
//! Shared between `meshharbor-cli` (origin client) and `meshharbord` (destination
//! built-in SFTP transfer owner) so both ends enforce byte-exact framing, window
//! safety, constant-time token/channel-binding checks, and ordered hashing.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// SSH/SFTP extension name advertised ONLY when the destination parent broker
/// authorizes Bulk V3 for this session (never advertised on contained hosts).
pub const BULK_CHANNEL_V3_EXT: &str = "bulk-channel-v3@meshharbor.net";

/// Canonical HarborFabric trunk service tag for MeshHarbor Bulk V3.
pub const BULK_V3_SERVICE_TAG: &str = "mh.cp.v3";

/// Rollback kill-switch environment variable (`"0"`, `"false"`, `"no"`, `"off"` disables V3).
pub const ENV_BULK_V3_ENABLED: &str = "MESHHARBOR_BULK_V3_ENABLED";

/// Fixed 24-byte big-endian wire header length for all V3 trunk frames (§4.4).
pub const BULK_V3_HEADER_LEN: usize = 24;

/// Normal host block size (512 KiB).
pub const BULK_V3_NORMAL_BLOCK_SIZE: u32 = 512 * 1024;

/// Low-memory constrained/router host block size (64 KiB).
pub const BULK_V3_CONSTRAINED_BLOCK_SIZE: u32 = 64 * 1024;

/// Maximum per-transfer receiver window cap (128 MiB).
pub const BULK_V3_MAX_WINDOW_BYTES: u64 = 128 * 1024 * 1024;

/// Per-lane receiver window contribution (32 MiB/lane).
pub const BULK_V3_PER_LANE_WINDOW_BYTES: u64 = 32 * 1024 * 1024;

/// Constrained-host receiver window cap (4 MiB).
pub const BULK_V3_CONSTRAINED_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum in-memory out-of-order buffer budget on normal hosts before falling
/// back to positioned reads from the pinned staging handle (32 MiB).
pub const BULK_V3_MAX_REORDER_RAM_BYTES: usize = 32 * 1024 * 1024;

/// Maximum in-memory out-of-order buffer budget on constrained hosts (1 MiB).
pub const BULK_V3_CONSTRAINED_REORDER_RAM_BYTES: usize = 1024 * 1024;

/// Bounded per-lane byte epoch qualifying for Linux 6.12 `kTLS` offload (16 GiB).
pub const BULK_V3_KTLS_EPOCH_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Proactive lane rotation threshold before hitting the 16 GiB `kTLS` epoch (15 GiB).
pub const BULK_V3_KTLS_ROTATE_THRESHOLD: u64 = 15 * 1024 * 1024 * 1024;

/// Durable checkpoint byte trigger ceiling (128 MiB <= 256 MiB / 2 snapshot lead).
pub const BULK_V3_CHECKPOINT_INTERVAL_BYTES: u64 = 128 * 1024 * 1024;

/// Durable checkpoint wall-clock interval (2 seconds).
pub const BULK_V3_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);

/// Maximum outstanding sender legal-boundary SHA-256 snapshots (512 * 512 KiB = 256 MiB lead).
pub const BULK_V3_MAX_HASH_SNAPSHOTS: usize = 512;

/// Maximum concurrent parallel trunk lanes per transfer bundle.
pub const BULK_V3_MAX_LANES: u8 = 8;

/// Transfer deadlines (§4.4).
pub const BULK_V3_ESTABLISH_DEADLINE: Duration = Duration::from_secs(8);
pub const BULK_V3_FIRST_PAYLOAD_DEADLINE: Duration = Duration::from_secs(5);
pub const BULK_V3_IDLE_DEADLINE: Duration = Duration::from_secs(60);

/// Transfer direction constants shared by SFTP ARM & trunk `BIND` frames.
pub const BULK_V3_OP_DOWNLOAD: u8 = 0;
pub const BULK_V3_OP_UPLOAD: u8 = 1;

/// Sub-command tag for `bulk-channel-v3@meshharbor.net` SFTP extension packets.
pub const BULK_V3_EXT_CMD_ARM: u8 = 1;
pub const BULK_V3_EXT_CMD_CANCEL: u8 = 2;

/// Maximum UTF-8 reason length inside an `ABORT` frame.
pub const BULK_V3_MAX_ABORT_REASON_LEN: usize = 256;

/// Safe total remaining transfer threshold qualifying for bounded Linux 6.12 `kTLS` offload (15 GiB).
pub const KTLS_SAFE_LANE_EPOCH_BYTES: u64 = BULK_V3_KTLS_ROTATE_THRESHOLD;

/// Compute optional `bounded_transfer_bytes` for `DialTrunkRequest` (§4.4 / P1-6).
///
/// - When `remaining <= 15 GiB` (`KTLS_SAFE_LANE_EPOCH_BYTES`), returns `(Some(remaining.max(1)), None)`
///   so HarborFabric engages Linux 6.12 `kTLS` offload on EVERY lane, and EVEN IF ONE lane carries
///   100% of the transfer it can NEVER approach the 16 GiB kTLS ceiling OR sit capped/idle past the
///   60s peer idle deadline!
/// - When `remaining > 15 GiB`, returns `(None, None)` so HarborFabric uses unbounded full-duplex
///   userspace TLS 1.3 (native `KeyUpdate` forever, zero 16 GiB cliff, zero premature lane capping).
pub const fn compute_ktls_epoch_budget(remaining: u64, _lane_count: u8) -> (Option<u64>, Option<u64>) {
    if remaining == 0 {
        (Some(1), None)
    } else if remaining <= KTLS_SAFE_LANE_EPOCH_BYTES {
        (Some(remaining), None)
    } else {
        (None, None)
    }
}

/// Check whether `BulkProtocol::V3` is enabled (defaults to `true`; setting
/// `MESHHARBOR_BULK_V3_ENABLED` to `0`/`false`/`no`/`off` cleanly disables V3).
pub fn bulk_v3_enabled() -> bool {
    bulk_v3_enabled_with_lookup(|k| std::env::var(k).ok())
}

/// Pure env-lookup helper for unit-testing the V3 kill-switch without mutating process env.
pub fn bulk_v3_enabled_with_lookup<F>(lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(ENV_BULK_V3_ENABLED) {
        Some(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        None => true,
    }
}

/// Compute receiver window size `W = min(128 MiB, P * 32 MiB)` (or constrained cap).
pub fn window_bytes_for_lanes(lanes: u8, constrained: bool) -> u64 {
    let p = u64::from(lanes.clamp(1, BULK_V3_MAX_LANES));
    if constrained {
        (p * BULK_V3_CONSTRAINED_WINDOW_BYTES).min(BULK_V3_CONSTRAINED_WINDOW_BYTES)
    } else {
        (p * BULK_V3_PER_LANE_WINDOW_BYTES).min(BULK_V3_MAX_WINDOW_BYTES)
    }
}

/// Compute durable checkpoint byte threshold (`min(128 MiB, W)` on multi-lane normal
/// windows >= 64 MiB so checkpoints trigger at most once per 128 MiB while staying strictly
/// <= half of the 256 MiB snapshot lead; `W / 2` on 1-lane, constrained, and small windows).
pub fn checkpoint_bytes_for_window(window_bytes: u64, block_size: u32) -> u64 {
    let target = if window_bytes >= 64 * 1024 * 1024 {
        window_bytes.min(BULK_V3_CHECKPOINT_INTERVAL_BYTES)
    } else {
        window_bytes / 2
    };
    target.max(u64::from(block_size))
}

/// Compute bounded reusable block buffer pool capacity for normal vs constrained hosts.
pub fn bulk_v3_buffer_pool_capacity(lane_count: usize, constrained: bool) -> usize {
    if constrained {
        (lane_count.saturating_mul(2)).max(2)
    } else {
        (lane_count.saturating_mul(4)).clamp(4, 24)
    }
}

/// Lock-free split into independent read and write halves (eliminating `tokio::io::split`'s
/// `BiLock` contention on high-throughput Unix/TCP sockets while keeping `#![forbid(unsafe_code)]`).
pub trait SplittableLaneStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    type ReadHalf: AsyncRead + Unpin + Send + 'static;
    type WriteHalf: AsyncWrite + Unpin + Send + 'static;

    fn into_split_halves(self) -> (Self::ReadHalf, Self::WriteHalf);
}

impl SplittableLaneStream for tokio::net::TcpStream {
    type ReadHalf = tokio::net::tcp::OwnedReadHalf;
    type WriteHalf = tokio::net::tcp::OwnedWriteHalf;

    fn into_split_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        self.into_split()
    }
}

#[cfg(unix)]
impl SplittableLaneStream for tokio::net::UnixStream {
    type ReadHalf = tokio::net::unix::OwnedReadHalf;
    type WriteHalf = tokio::net::unix::OwnedWriteHalf;

    fn into_split_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        self.into_split()
    }
}

impl SplittableLaneStream for tokio::io::DuplexStream {
    type ReadHalf = tokio::io::ReadHalf<tokio::io::DuplexStream>;
    type WriteHalf = tokio::io::WriteHalf<tokio::io::DuplexStream>;

    fn into_split_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        tokio::io::split(self)
    }
}

/// Constant-time 32-byte equality check (zero warnings, zero unsafe).
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Decode a 64-char hex string into `[u8; 32]`.
pub fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

/// Decode a 32-char hex string into `[u8; 16]`.
pub fn decode_hex_16(hex_str: &str) -> Option<[u8; 16]> {
    if hex_str.len() != 32 {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    let arr: [u8; 16] = bytes.try_into().ok()?;
    Some(arr)
}

// ============================================================================
// Wire frame types, flags, and strict pre-allocation header validation (§4.4)
// ============================================================================

/// Bounded framed V3 message types inside an E2E-protected HarborFabric trunk lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    /// Lane binding to SSH transfer generation + single-use bind token + trunk channel binding `C`.
    Bind = 1,
    /// Positioned file block payload (`512 KiB` normal / `64 KiB` constrained; final block may be shorter).
    Data = 2,
    /// Positioned write completed on receiver -> releases window credit on sender.
    Written = 3,
    /// Contiguous verified prefix synced (`sync_data`) + durably checkpointed (or final commit ack).
    Durable = 4,
    /// Lane/transfer data stream completed.
    End = 5,
    /// Immediate typed abort with machine-readable code & bounded diagnostic reason.
    Abort = 6,
    /// Controlled lane rotation request/ack before approaching the 16 GiB `kTLS` epoch.
    Drain = 7,
}

impl FrameType {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Bind),
            2 => Some(Self::Data),
            3 => Some(Self::Written),
            4 => Some(Self::Durable),
            5 => Some(Self::End),
            6 => Some(Self::Abort),
            7 => Some(Self::Drain),
            _ => None,
        }
    }

    /// Mask of valid flag bits for this frame type. Any other bit MUST be rejected before allocation.
    pub const fn allowed_flags_mask(self) -> u8 {
        match self {
            Self::Bind => BIND_FLAG_ACK,
            Self::Data => DATA_FLAG_FINAL_BLOCK | DATA_FLAG_RETRY_REASSIGN,
            Self::Written => 0,
            Self::Durable => DURABLE_FLAG_VERIFIED | DURABLE_FLAG_COMMITTED,
            Self::End => END_FLAG_HAS_WHOLE_SHA256 | END_FLAG_LANE_FAILOVER,
            Self::Abort => 0,
            Self::Drain => DRAIN_FLAG_KTLS_EPOCH | DRAIN_FLAG_ACK,
        }
    }

    /// Maximum legal payload length for this frame type given negotiated `max_block_size`.
    pub const fn max_payload_len(self, max_block_size: u32) -> u32 {
        match self {
            Self::Bind => BIND_PAYLOAD_LEN as u32,
            Self::Data => max_block_size,
            Self::Written => WRITTEN_PAYLOAD_LEN as u32,
            Self::Durable => DURABLE_PAYLOAD_LEN as u32,
            Self::End => END_PAYLOAD_LEN as u32,
            Self::Abort => (4 + BULK_V3_MAX_ABORT_REASON_LEN) as u32,
            Self::Drain => DRAIN_PAYLOAD_LEN as u32,
        }
    }
}

/// `BIND` flag: server acknowledgement of a caller-initiated lane `BIND`.
pub const BIND_FLAG_ACK: u8 = 0x01;
/// `DATA` flag: marks the final block touching EOF.
pub const DATA_FLAG_FINAL_BLOCK: u8 = 0x01;
/// `DATA` flag: block was reassigned to a surviving lane after draining a failed lane.
pub const DATA_FLAG_RETRY_REASSIGN: u8 = 0x02;
/// `DURABLE` flag: transfer reached EOF and passed whole-file verification (staged).
pub const DURABLE_FLAG_VERIFIED: u8 = 0x01;
/// `DURABLE` flag: transfer completed the full 12-step atomic commit into `dest_path`.
pub const DURABLE_FLAG_COMMITTED: u8 = 0x02;
/// `END` flag: payload carries `EndPayload` with the sender's whole-file SHA-256.
pub const END_FLAG_HAS_WHOLE_SHA256: u8 = 0x01;
/// `END` flag: sender performed clean per-lane failover; `EndPayload.total_lanes` is the
/// exact number of surviving lanes sending `END` after draining failed lane(s).
pub const END_FLAG_LANE_FAILOVER: u8 = 0x02;
/// `DRAIN` flag: rotation triggered by 16 GiB bounded `kTLS` epoch.
pub const DRAIN_FLAG_KTLS_EPOCH: u8 = 0x01;
/// `DRAIN` flag: receiver acknowledgement that drained lane finished all in-flight writes.
pub const DRAIN_FLAG_ACK: u8 = 0x02;

/// Fixed payload byte sizes for control frames.
pub const BIND_PAYLOAD_LEN: usize = 72;
pub const WRITTEN_PAYLOAD_LEN: usize = 4;
pub const DURABLE_PAYLOAD_LEN: usize = 40;
pub const END_PAYLOAD_LEN: usize = 40;
pub const DRAIN_PAYLOAD_LEN: usize = 4;

/// Machine-readable abort classification carried in `ABORT` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AbortCode {
    ProtocolError = 1,
    AuthorizationRevoked = 2,
    Containment = 3,
    CarrierPolicyRejected = 4,
    QuotaExhausted = 5,
    ReplayRejected = 6,
    IoError = 7,
    HashMismatch = 8,
    Cancelled = 9,
    StaleGeneration = 10,
    DeliveryUncertain = 11,
}

impl AbortCode {
    pub fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::ProtocolError,
            2 => Self::AuthorizationRevoked,
            3 => Self::Containment,
            4 => Self::CarrierPolicyRejected,
            5 => Self::QuotaExhausted,
            6 => Self::ReplayRejected,
            7 => Self::IoError,
            8 => Self::HashMismatch,
            9 => Self::Cancelled,
            10 => Self::StaleGeneration,
            11 => Self::DeliveryUncertain,
            _ => Self::ProtocolError,
        }
    }

    /// Hard security/policy/quota aborts that MUST NEVER trigger fallback to V2/V1/SFTP.
    pub const fn is_hard_deny(self) -> bool {
        matches!(
            self,
            Self::AuthorizationRevoked
                | Self::Containment
                | Self::CarrierPolicyRejected
                | Self::QuotaExhausted
                | Self::ReplayRejected
        )
    }
}

/// Errors produced during V3 wire framing validation or I/O.
#[derive(Debug, thiserror::Error)]
pub enum BulkV3FrameError {
    #[error("unknown V3 frame type {0}")]
    UnknownFrameType(u8),
    #[error("unknown mandatory flags 0x{flags:02x} for frame {frame_type:?}")]
    UnknownFlags { frame_type: FrameType, flags: u8 },
    #[error("non-zero reserved header field 0x{0:04x}")]
    NonZeroReserved(u16),
    #[error("payload length {payload_len} exceeds limit {limit} for frame {frame_type:?}")]
    PayloadTooLarge {
        frame_type: FrameType,
        payload_len: u32,
        limit: u32,
    },
    #[error("invalid payload encoding for {frame_type:?}: {detail}")]
    InvalidPayload {
        frame_type: FrameType,
        detail: String,
    },
    #[error("unexpected EOF reading V3 frame")]
    Eof,
    #[error("V3 frame I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Exact 24-byte big-endian frame header (§4.4):
/// `type: u8 | flags: u8 | reserved: u16 | payload_length: u32 | transfer_generation: u64 | file_offset: u64`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub frame_type: FrameType,
    pub flags: u8,
    pub reserved: u16,
    pub payload_length: u32,
    pub transfer_generation: u64,
    pub file_offset: u64,
}

impl FrameHeader {
    pub fn new(
        frame_type: FrameType,
        flags: u8,
        payload_length: u32,
        transfer_generation: u64,
        file_offset: u64,
    ) -> Self {
        Self {
            frame_type,
            flags,
            reserved: 0,
            payload_length,
            transfer_generation,
            file_offset,
        }
    }

    pub fn encode(&self) -> [u8; BULK_V3_HEADER_LEN] {
        let mut out = [0u8; BULK_V3_HEADER_LEN];
        out[0] = self.frame_type as u8;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.reserved.to_be_bytes());
        out[4..8].copy_from_slice(&self.payload_length.to_be_bytes());
        out[8..16].copy_from_slice(&self.transfer_generation.to_be_bytes());
        out[16..24].copy_from_slice(&self.file_offset.to_be_bytes());
        out
    }

    /// Decode and strictly validate a 24-byte header BEFORE any payload allocation.
    pub fn decode_and_validate(
        raw: &[u8; BULK_V3_HEADER_LEN],
        max_block_size: u32,
    ) -> Result<Self, BulkV3FrameError> {
        let frame_type =
            FrameType::from_u8(raw[0]).ok_or(BulkV3FrameError::UnknownFrameType(raw[0]))?;
        let flags = raw[1];
        if (flags & !frame_type.allowed_flags_mask()) != 0 {
            return Err(BulkV3FrameError::UnknownFlags { frame_type, flags });
        }
        let reserved = u16::from_be_bytes([raw[2], raw[3]]);
        if reserved != 0 {
            return Err(BulkV3FrameError::NonZeroReserved(reserved));
        }
        let payload_length = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let limit = frame_type.max_payload_len(max_block_size);
        if payload_length > limit {
            return Err(BulkV3FrameError::PayloadTooLarge {
                frame_type,
                payload_len: payload_length,
                limit,
            });
        }
        // Reject exact-length mismatches on fixed control frames before allocation.
        match frame_type {
            FrameType::Bind if payload_length as usize != BIND_PAYLOAD_LEN => {
                return Err(BulkV3FrameError::InvalidPayload {
                    frame_type,
                    detail: format!("BIND payload must be {BIND_PAYLOAD_LEN} bytes, got {payload_length}"),
                });
            }
            FrameType::Written if payload_length as usize != WRITTEN_PAYLOAD_LEN => {
                return Err(BulkV3FrameError::InvalidPayload {
                    frame_type,
                    detail: format!(
                        "WRITTEN payload must be {WRITTEN_PAYLOAD_LEN} bytes, got {payload_length}"
                    ),
                });
            }
            FrameType::Durable if payload_length as usize != DURABLE_PAYLOAD_LEN => {
                return Err(BulkV3FrameError::InvalidPayload {
                    frame_type,
                    detail: format!(
                        "DURABLE payload must be {DURABLE_PAYLOAD_LEN} bytes, got {payload_length}"
                    ),
                });
            }
            FrameType::End
                if (flags & END_FLAG_HAS_WHOLE_SHA256) != 0
                    && payload_length as usize != END_PAYLOAD_LEN =>
            {
                return Err(BulkV3FrameError::InvalidPayload {
                    frame_type,
                    detail: format!(
                        "END payload with SHA-256 flag must be {END_PAYLOAD_LEN} bytes, got {payload_length}"
                    ),
                });
            }
            FrameType::End if (flags & END_FLAG_HAS_WHOLE_SHA256) == 0 && payload_length != 0 => {
                return Err(BulkV3FrameError::InvalidPayload {
                    frame_type,
                    detail: format!("END payload without SHA-256 flag must be 0 bytes, got {payload_length}"),
                });
            }
            FrameType::Drain if payload_length as usize != DRAIN_PAYLOAD_LEN => {
                return Err(BulkV3FrameError::InvalidPayload {
                    frame_type,
                    detail: format!(
                        "DRAIN payload must be {DRAIN_PAYLOAD_LEN} bytes, got {payload_length}"
                    ),
                });
            }
            FrameType::Abort if payload_length < 4 => {
                return Err(BulkV3FrameError::InvalidPayload {
                    frame_type,
                    detail: format!("ABORT payload must be >= 4 bytes, got {payload_length}"),
                });
            }
            _ => {}
        }

        let transfer_generation = u64::from_be_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let file_offset = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);

        Ok(Self {
            frame_type,
            flags,
            reserved,
            payload_length,
            transfer_generation,
            file_offset,
        })
    }
}

/// `BIND` frame payload (72 bytes) authenticating a caller-initiated trunk lane to a
/// specific SSH-authorized transfer generation and trunk channel binding `C`.
#[derive(Clone, PartialEq, Eq)]
pub struct BindPayload {
    pub op: u8,
    pub lane_index: u8,
    pub lane_count: u8,
    pub block_size: u32,
    pub bind_token: [u8; 32],
    pub channel_binding: [u8; 32],
}

impl fmt::Debug for BindPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindPayload")
            .field("op", &self.op)
            .field("lane_index", &self.lane_index)
            .field("lane_count", &self.lane_count)
            .field("block_size", &self.block_size)
            .field("bind_token", &"[REDACTED]")
            .field("channel_binding", &hex::encode(self.channel_binding))
            .finish()
    }
}

impl BindPayload {
    pub fn encode(&self) -> [u8; BIND_PAYLOAD_LEN] {
        let mut out = [0u8; BIND_PAYLOAD_LEN];
        out[0] = self.op;
        out[1] = self.lane_index;
        out[2] = self.lane_count;
        out[3] = 0;
        out[4..8].copy_from_slice(&self.block_size.to_be_bytes());
        out[8..40].copy_from_slice(&self.bind_token);
        out[40..72].copy_from_slice(&self.channel_binding);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BulkV3FrameError> {
        if raw.len() != BIND_PAYLOAD_LEN {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Bind,
                detail: format!("expected {BIND_PAYLOAD_LEN} bytes, got {}", raw.len()),
            });
        }
        if raw[3] != 0 {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Bind,
                detail: format!("non-zero BIND reserved byte 0x{:02x}", raw[3]),
            });
        }
        let op = raw[0];
        if op != BULK_V3_OP_DOWNLOAD && op != BULK_V3_OP_UPLOAD {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Bind,
                detail: format!("invalid BIND op {op}"),
            });
        }
        let lane_index = raw[1];
        let lane_count = raw[2];
        if lane_count == 0 || lane_count > BULK_V3_MAX_LANES || lane_index >= lane_count {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Bind,
                detail: format!("invalid lane bounds {lane_index}/{lane_count}"),
            });
        }
        let block_size = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if block_size != BULK_V3_NORMAL_BLOCK_SIZE && block_size != BULK_V3_CONSTRAINED_BLOCK_SIZE {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Bind,
                detail: format!("unsupported block_size {block_size}"),
            });
        }
        let mut bind_token = [0u8; 32];
        bind_token.copy_from_slice(&raw[8..40]);
        let mut channel_binding = [0u8; 32];
        channel_binding.copy_from_slice(&raw[40..72]);
        Ok(Self {
            op,
            lane_index,
            lane_count,
            block_size,
            bind_token,
            channel_binding,
        })
    }
}

/// `WRITTEN` frame payload acknowledging positioned write completion for `block_len` bytes
/// at `header.file_offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenPayload {
    pub block_len: u32,
}

impl WrittenPayload {
    pub fn encode(&self) -> [u8; WRITTEN_PAYLOAD_LEN] {
        self.block_len.to_be_bytes()
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BulkV3FrameError> {
        if raw.len() != WRITTEN_PAYLOAD_LEN {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Written,
                detail: format!("expected {WRITTEN_PAYLOAD_LEN} bytes, got {}", raw.len()),
            });
        }
        Ok(Self {
            block_len: u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
        })
    }
}

/// `DURABLE` frame payload carrying contiguous synced offset + SHA-256 over `[0..verified_offset)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurablePayload {
    pub verified_offset: u64,
    pub sha256: [u8; 32],
}

impl DurablePayload {
    pub fn encode(&self) -> [u8; DURABLE_PAYLOAD_LEN] {
        let mut out = [0u8; DURABLE_PAYLOAD_LEN];
        out[0..8].copy_from_slice(&self.verified_offset.to_be_bytes());
        out[8..40].copy_from_slice(&self.sha256);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BulkV3FrameError> {
        if raw.len() != DURABLE_PAYLOAD_LEN {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Durable,
                detail: format!("expected {DURABLE_PAYLOAD_LEN} bytes, got {}", raw.len()),
            });
        }
        let verified_offset = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&raw[8..40]);
        Ok(Self {
            verified_offset,
            sha256,
        })
    }
}

/// Optional `END` payload carrying sender's whole-file SHA-256 and total lanes used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndPayload {
    pub total_lanes: u32,
    pub whole_sha256: [u8; 32],
}

impl EndPayload {
    pub fn encode(&self) -> [u8; END_PAYLOAD_LEN] {
        let mut out = [0u8; END_PAYLOAD_LEN];
        out[0..4].copy_from_slice(&self.total_lanes.to_be_bytes());
        out[4..8].copy_from_slice(&0u32.to_be_bytes());
        out[8..40].copy_from_slice(&self.whole_sha256);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BulkV3FrameError> {
        if raw.len() != END_PAYLOAD_LEN {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::End,
                detail: format!("expected {END_PAYLOAD_LEN} bytes, got {}", raw.len()),
            });
        }
        let total_lanes = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let mut whole_sha256 = [0u8; 32];
        whole_sha256.copy_from_slice(&raw[8..40]);
        Ok(Self {
            total_lanes,
            whole_sha256,
        })
    }
}

/// `ABORT` frame payload carrying typed error code + bounded UTF-8 reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbortPayload {
    pub code: AbortCode,
    pub reason: String,
}

impl AbortPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut trimmed = self.reason.as_bytes();
        if trimmed.len() > BULK_V3_MAX_ABORT_REASON_LEN {
            let mut cut = BULK_V3_MAX_ABORT_REASON_LEN;
            while cut > 0 && !self.reason.is_char_boundary(cut) {
                cut -= 1;
            }
            trimmed = &self.reason.as_bytes()[..cut];
        }
        let mut out = Vec::with_capacity(4 + trimmed.len());
        out.push(self.code as u8);
        out.push(0);
        out.extend_from_slice(&(trimmed.len() as u16).to_be_bytes());
        out.extend_from_slice(trimmed);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BulkV3FrameError> {
        if raw.len() < 4 {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Abort,
                detail: "truncated ABORT payload".into(),
            });
        }
        let code = AbortCode::from_u8(raw[0]);
        let reason_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if reason_len > BULK_V3_MAX_ABORT_REASON_LEN || raw.len() != 4 + reason_len {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Abort,
                detail: format!(
                    "ABORT reason_len={reason_len} mismatch with payload len {}",
                    raw.len()
                ),
            });
        }
        let reason = String::from_utf8_lossy(&raw[4..4 + reason_len]).into_owned();
        Ok(Self { code, reason })
    }
}

/// `DRAIN` frame payload for controlled lane rotation before 16 GiB `kTLS` limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainPayload {
    pub reason_code: u8,
}

impl DrainPayload {
    pub const REASON_KTLS_EPOCH: u8 = 1;
    pub const REASON_LANE_REPLACEMENT: u8 = 2;

    pub fn encode(&self) -> [u8; DRAIN_PAYLOAD_LEN] {
        [self.reason_code, 0, 0, 0]
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BulkV3FrameError> {
        if raw.len() != DRAIN_PAYLOAD_LEN {
            return Err(BulkV3FrameError::InvalidPayload {
                frame_type: FrameType::Drain,
                detail: format!("expected {DRAIN_PAYLOAD_LEN} bytes, got {}", raw.len()),
            });
        }
        Ok(Self {
            reason_code: raw[0],
        })
    }
}

/// Read and strictly validate a 24-byte V3 header BEFORE allocating payload storage.
pub async fn read_frame_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_block_size: u32,
) -> Result<FrameHeader, BulkV3FrameError> {
    let mut raw = [0u8; BULK_V3_HEADER_LEN];
    let mut read_so_far = 0usize;
    while read_so_far < BULK_V3_HEADER_LEN {
        let n = reader.read(&mut raw[read_so_far..]).await?;
        if n == 0 {
            return Err(BulkV3FrameError::Eof);
        }
        read_so_far += n;
    }
    FrameHeader::decode_and_validate(&raw, max_block_size)
}

/// Read a full frame (validated header + exact payload) into a caller-supplied reusable buffer,
/// avoiding redundant zero-fill / `mmap` reallocation when `buf` already holds resident pages.
pub async fn read_frame_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_block_size: u32,
    buf: &mut Vec<u8>,
) -> Result<FrameHeader, BulkV3FrameError> {
    let hdr = read_frame_header(reader, max_block_size).await?;
    let len = hdr.payload_length as usize;
    if buf.len() >= len {
        buf.truncate(len);
    } else {
        buf.resize(len, 0);
    }
    if len > 0 {
        reader.read_exact(&mut buf[..len]).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                BulkV3FrameError::Eof
            } else {
                BulkV3FrameError::Io(e)
            }
        })?;
    }
    Ok(hdr)
}

/// Write a framed V3 header + payload using a single vectored `writev` syscall when supported
/// (handling arbitrary partial writes cleanly across the header + payload `IoSlice` boundary).
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &FrameHeader,
    payload: &[u8],
) -> Result<(), BulkV3FrameError> {
    debug_assert_eq!(header.payload_length as usize, payload.len());
    let hdr_bytes = header.encode();
    if payload.is_empty() {
        writer.write_all(&hdr_bytes).await?;
        return Ok(());
    }
    let mut hdr_pos = 0usize;
    let mut pay_pos = 0usize;
    while hdr_pos < hdr_bytes.len() {
        let bufs = [
            std::io::IoSlice::new(&hdr_bytes[hdr_pos..]),
            std::io::IoSlice::new(&payload[pay_pos..]),
        ];
        let n = writer.write_vectored(&bufs).await?;
        if n == 0 {
            return Err(BulkV3FrameError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_vectored returned 0 bytes",
            )));
        }
        let hdr_rem = hdr_bytes.len() - hdr_pos;
        if n <= hdr_rem {
            hdr_pos += n;
        } else {
            let pay_adv = n - hdr_rem;
            hdr_pos = hdr_bytes.len();
            pay_pos = pay_pos.saturating_add(pay_adv).min(payload.len());
        }
    }
    if pay_pos < payload.len() {
        writer.write_all(&payload[pay_pos..]).await?;
    }
    Ok(())
}

// ============================================================================
// SFTP `bulk-channel-v3@meshharbor.net` Control ARM / CANCEL Codec
// ============================================================================

/// Control request sent over the authenticated SSH/SFTP control channel to arm a
/// `BulkProtocol::V3` transfer generation on an open SFTP file handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkV3ArmRequest {
    pub op: u8,
    pub handle: String,
    pub start_offset: u64,
    pub total_size: u64,
    pub requested_lanes: u8,
    pub bundle_id: [u8; 16],
    /// Optional final destination path for server-side §4.5 12-step atomic commit (upload only).
    /// When empty, transfer verifies & syncs staging handle without renaming so caller commits.
    pub commit_dest_path: String,
    /// Optional file permissions to apply handle-bound before atomic commit (`0` = preserve/default).
    pub commit_mode: u32,
    /// Optional modification timestamp (`unix_secs`) to apply before commit (`0` = omit).
    pub commit_mtime_secs: u64,
}

impl BulkV3ArmRequest {
    pub fn encode(&self) -> Vec<u8> {
        let handle_b = self.handle.as_bytes();
        let dest_b = self.commit_dest_path.as_bytes();
        let mut out = Vec::with_capacity(1 + 1 + 4 + handle_b.len() + 8 + 8 + 1 + 16 + 4 + dest_b.len() + 4 + 8);
        out.push(BULK_V3_EXT_CMD_ARM);
        out.push(self.op);
        out.extend_from_slice(&(handle_b.len() as u32).to_be_bytes());
        out.extend_from_slice(handle_b);
        out.extend_from_slice(&self.start_offset.to_be_bytes());
        out.extend_from_slice(&self.total_size.to_be_bytes());
        out.push(self.requested_lanes);
        out.extend_from_slice(&self.bundle_id);
        out.extend_from_slice(&(dest_b.len() as u32).to_be_bytes());
        out.extend_from_slice(dest_b);
        out.extend_from_slice(&self.commit_mode.to_be_bytes());
        out.extend_from_slice(&self.commit_mtime_secs.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let mut cur = data;
        let cmd = *cur.first()?;
        if cmd != BULK_V3_EXT_CMD_ARM {
            return None;
        }
        cur = &cur[1..];
        let op = *cur.first()?;
        cur = &cur[1..];
        let handle = read_ssh_string(&mut cur, 1024)?;
        let start_offset = read_be_u64(&mut cur)?;
        let total_size = read_be_u64(&mut cur)?;
        let requested_lanes = *cur.first()?;
        cur = &cur[1..];
        if cur.len() < 16 {
            return None;
        }
        let mut bundle_id = [0u8; 16];
        bundle_id.copy_from_slice(&cur[..16]);
        cur = &cur[16..];
        let commit_dest_path = read_ssh_string(&mut cur, 8192)?;
        let commit_mode = read_be_u32(&mut cur)?;
        let commit_mtime_secs = read_be_u64(&mut cur)?;
        if !cur.is_empty() {
            return None;
        }
        Some(Self {
            op,
            handle,
            start_offset,
            total_size,
            requested_lanes,
            bundle_id,
            commit_dest_path,
            commit_mode,
            commit_mtime_secs,
        })
    }
}

/// Control reply returned by the destination SFTP server for `BulkV3ArmRequest`.
#[derive(Clone, PartialEq, Eq)]
pub struct BulkV3ArmReply {
    pub transfer_generation: u64,
    pub bind_token: [u8; 32],
    pub service_tag: String,
    pub block_size: u32,
    pub granted_lanes: u8,
    pub window_bytes: u64,
    pub remote_size: u64,
}

impl fmt::Debug for BulkV3ArmReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkV3ArmReply")
            .field("transfer_generation", &self.transfer_generation)
            .field("bind_token", &"[REDACTED]")
            .field("service_tag", &self.service_tag)
            .field("block_size", &self.block_size)
            .field("granted_lanes", &self.granted_lanes)
            .field("window_bytes", &self.window_bytes)
            .field("remote_size", &self.remote_size)
            .finish()
    }
}

impl BulkV3ArmReply {
    pub fn encode(&self) -> Vec<u8> {
        let tag_b = self.service_tag.as_bytes();
        let mut out = Vec::with_capacity(8 + 32 + 4 + tag_b.len() + 4 + 1 + 8 + 8);
        out.extend_from_slice(&self.transfer_generation.to_be_bytes());
        out.extend_from_slice(&self.bind_token);
        out.extend_from_slice(&(tag_b.len() as u32).to_be_bytes());
        out.extend_from_slice(tag_b);
        out.extend_from_slice(&self.block_size.to_be_bytes());
        out.push(self.granted_lanes);
        out.extend_from_slice(&self.window_bytes.to_be_bytes());
        out.extend_from_slice(&self.remote_size.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let mut cur = data;
        let transfer_generation = read_be_u64(&mut cur)?;
        if cur.len() < 32 {
            return None;
        }
        let mut bind_token = [0u8; 32];
        bind_token.copy_from_slice(&cur[..32]);
        cur = &cur[32..];
        let service_tag = read_ssh_string(&mut cur, 128)?;
        let block_size = read_be_u32(&mut cur)?;
        let granted_lanes = *cur.first()?;
        cur = &cur[1..];
        let window_bytes = read_be_u64(&mut cur)?;
        let remote_size = read_be_u64(&mut cur)?;
        if !cur.is_empty() {
            return None;
        }
        Some(Self {
            transfer_generation,
            bind_token,
            service_tag,
            block_size,
            granted_lanes,
            window_bytes,
            remote_size,
        })
    }
}

/// Cancel control request (`BULK_V3_EXT_CMD_CANCEL || u64 transfer_generation`).
pub fn encode_bulk_v3_cancel_req(transfer_generation: u64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = BULK_V3_EXT_CMD_CANCEL;
    out[1..9].copy_from_slice(&transfer_generation.to_be_bytes());
    out
}

pub fn decode_bulk_v3_cancel_req(data: &[u8]) -> Option<u64> {
    if data.len() != 9 || data[0] != BULK_V3_EXT_CMD_CANCEL {
        return None;
    }
    Some(u64::from_be_bytes([
        data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
    ]))
}

fn read_be_u32(cur: &mut &[u8]) -> Option<u32> {
    if cur.len() < 4 {
        return None;
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Some(v)
}

fn read_be_u64(cur: &mut &[u8]) -> Option<u64> {
    if cur.len() < 8 {
        return None;
    }
    let v = u64::from_be_bytes([
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ]);
    *cur = &cur[8..];
    Some(v)
}

fn read_ssh_string(cur: &mut &[u8], max_len: usize) -> Option<String> {
    let len = read_be_u32(cur)? as usize;
    if len > max_len || cur.len() < len {
        return None;
    }
    let s = std::str::from_utf8(&cur[..len]).ok()?.to_owned();
    *cur = &cur[len..];
    Some(s)
}

// ============================================================================
// Explicit Transfer Owner State Machine (§4.5)
// ============================================================================

/// Explicit lifecycle state machine for a unique `(file_identity, transfer_generation)`
/// Bulk V3 Transfer Owner (§4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BulkV3TransferState {
    Authorized,
    Armed,
    Streaming,
    Draining,
    Frozen,
    Verified,
    Committing,
    Committed,
    Aborted,
    OutcomeUnknown,
}

impl BulkV3TransferState {
    /// Validate and advance the state machine along legal §4.5 transitions.
    pub fn transition(&mut self, next: Self) -> Result<(), String> {
        let allowed = matches!(
            (*self, next),
            (Self::Authorized, Self::Armed | Self::Aborted)
                | (Self::Armed, Self::Streaming | Self::Frozen | Self::Aborted)
                | (
                    Self::Streaming,
                    Self::Draining | Self::Frozen | Self::Aborted
                )
                | (
                    Self::Draining,
                    Self::Streaming | Self::Frozen | Self::Aborted
                )
                | (Self::Frozen, Self::Verified | Self::Aborted)
                | (
                    Self::Verified,
                    Self::Committing | Self::Committed | Self::Aborted
                )
                | (
                    Self::Committing,
                    Self::Committed | Self::Aborted | Self::OutcomeUnknown
                )
                | (Self::Aborted, Self::Aborted)
        );
        if allowed {
            *self = next;
            Ok(())
        } else {
            Err(format!(
                "illegal Bulk V3 state transition {:?} -> {:?}",
                *self, next
            ))
        }
    }

    pub const fn accepts_data(self) -> bool {
        matches!(self, Self::Armed | Self::Streaming | Self::Draining)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::Aborted | Self::OutcomeUnknown)
    }
}

// ============================================================================
// Out-of-Order Reorder Window + Ordered `ring` SHA-256 Engine (§4.4)
// ============================================================================

/// Rejection reasons returned by [`BulkV3ReorderWindow::validate_and_reserve_block`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReorderReject {
    #[error("transfer generation mismatch: expected {expected}, got {got}")]
    WrongGeneration { expected: u64, got: u64 },
    #[error("transfer state {0:?} does not accept data blocks")]
    NotAcceptingData(BulkV3TransferState),
    #[error("block offset {offset} out of range [{start}..{total})")]
    OffsetOutOfRange { offset: u64, start: u64, total: u64 },
    #[error("block offset {offset} not aligned to block_size {block_size} from start {start}")]
    MisalignedOffset {
        offset: u64,
        start: u64,
        block_size: u32,
    },
    #[error("block offset {offset} + len {len} overflows u64")]
    OffsetOverflow { offset: u64, len: u32 },
    #[error("block length mismatch at offset {offset}: expected {expected}, got {got}")]
    InvalidBlockLength { offset: u64, expected: u32, got: u32 },
    #[error("duplicate or overlapping block at offset {offset}")]
    DuplicateBlock { offset: u64 },
    #[error("block [{offset}..{end}) exceeds window [{window_base}..{window_limit})")]
    OutsideWindow {
        offset: u64,
        end: u64,
        window_base: u64,
        window_limit: u64,
    },
}

/// Result returned by [`BulkV3ReorderWindow::record_written_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorderAdvance {
    /// New highest offset where all blocks `[start_offset..contiguous_written_end)` are on disk.
    pub contiguous_written_end: u64,
    /// Number of evicted out-of-order ranges queued inside the reorder window awaiting
    /// serialized disk read-back by the exclusive ordered hash coordinator.
    pub pending_disk_rehash_count: usize,
}

/// Receiver-side out-of-order block tracker with lowest-missing-block reservation and
/// ordered `ring::digest::Context` SHA-256 hashing (§4.4).
///
/// Guarantees:
/// - Rejects duplicate/overlapping blocks, wrong generation, misaligned offsets,
///   overflowing offsets, invalid block lengths, and blocks outside `W`.
/// - ALWAYS accepts the lowest missing block (`offset == contiguous_written_end`)
///   even if higher out-of-order blocks filled the RAM cache (zero reorder deadlock!).
/// - Hashes contiguous bytes directly from incoming RAM buffers with ZERO disk re-reads,
///   falling back to pinned staging handle reads ONLY for backpressure-evicted out-of-order blocks.
pub struct BulkV3ReorderWindow {
    transfer_generation: u64,
    state: BulkV3TransferState,
    start_offset: u64,
    total_size: u64,
    block_size: u32,
    window_bytes: u64,
    max_buffered_bytes: usize,
    /// Highest offset where every block `[start_offset..contiguous_written_end)` is written on disk.
    contiguous_written_end: u64,
    /// Highest offset where `ring::digest::Context` has hashed `[0..hashed_end)` in exact order.
    hashed_end: u64,
    /// Highest durable synced checkpoint offset (`sync_data` completed).
    durable_offset: u64,
    /// Active in-flight positioned writes (prevents concurrent duplicate writes).
    in_flight: BTreeSet<u64>,
    /// Out-of-order blocks already written to disk above `contiguous_written_end`.
    completed_above: BTreeMap<u64, u32>,
    /// RAM copies of out-of-order blocks awaiting `contiguous_written_end` (bounded by `max_buffered_bytes`).
    buffered_above: BTreeMap<u64, Vec<u8>>,
    buffered_bytes: usize,
    /// Ordered `ring` SHA-256 over `[0..hashed_end)`.
    hasher: ring::digest::Context,
    /// Evicted ranges queued for strictly serialized ordered positioned read-back before advancing `hashed_end`.
    pending_disk_rehash: VecDeque<(u64, u32)>,
}

impl BulkV3ReorderWindow {
    /// Construct a new reorder window.
    ///
    /// If `start_offset > 0` (resumed transfer), `prefix_hasher` MUST already contain
    /// the verified bytes `[0..start_offset)`.
    pub fn new(
        transfer_generation: u64,
        start_offset: u64,
        total_size: u64,
        block_size: u32,
        window_bytes: u64,
        max_buffered_bytes: usize,
        prefix_hasher: Option<ring::digest::Context>,
    ) -> Self {
        let hasher = prefix_hasher.unwrap_or_else(|| ring::digest::Context::new(&ring::digest::SHA256));
        Self {
            transfer_generation,
            state: BulkV3TransferState::Armed,
            start_offset,
            total_size,
            block_size: block_size.max(1),
            window_bytes: window_bytes.max(u64::from(block_size.max(1))),
            max_buffered_bytes,
            contiguous_written_end: start_offset,
            hashed_end: start_offset,
            durable_offset: start_offset,
            in_flight: BTreeSet::new(),
            completed_above: BTreeMap::new(),
            buffered_above: BTreeMap::new(),
            buffered_bytes: 0,
            hasher,
            pending_disk_rehash: VecDeque::new(),
        }
    }

    pub fn state(&self) -> BulkV3TransferState {
        self.state
    }

    pub fn transition_state(&mut self, next: BulkV3TransferState) -> Result<(), String> {
        self.state.transition(next)
    }

    pub fn start_offset(&self) -> u64 {
        self.start_offset
    }

    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn window_bytes(&self) -> u64 {
        self.window_bytes
    }

    pub fn contiguous_written_end(&self) -> u64 {
        self.contiguous_written_end
    }

    pub fn hashed_end(&self) -> u64 {
        self.hashed_end
    }

    pub fn durable_offset(&self) -> u64 {
        self.durable_offset
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn is_complete(&self) -> bool {
        self.contiguous_written_end == self.total_size && self.in_flight.is_empty()
    }

    pub fn is_fully_hashed(&self) -> bool {
        self.hashed_end == self.total_size && self.pending_disk_rehash.is_empty()
    }

    pub fn is_legal_checkpoint_offset(&self, offset: u64) -> bool {
        if offset == self.total_size {
            return true;
        }
        offset >= self.start_offset
            && offset <= self.total_size
            && (offset - self.start_offset).is_multiple_of(u64::from(self.block_size))
    }

    /// Strictly validate incoming `DATA` block bounds, alignment, duplicate status, and window,
    /// reserving the offset in `in_flight` until `pwrite` finishes (or `release_failed_block` runs).
    pub fn validate_and_reserve_block(
        &mut self,
        transfer_generation: u64,
        file_offset: u64,
        payload_len: u32,
    ) -> Result<(), ReorderReject> {
        if transfer_generation != self.transfer_generation {
            return Err(ReorderReject::WrongGeneration {
                expected: self.transfer_generation,
                got: transfer_generation,
            });
        }
        if !self.state.accepts_data() {
            return Err(ReorderReject::NotAcceptingData(self.state));
        }
        if file_offset < self.start_offset || file_offset >= self.total_size {
            return Err(ReorderReject::OffsetOutOfRange {
                offset: file_offset,
                start: self.start_offset,
                total: self.total_size,
            });
        }
        if !(file_offset - self.start_offset).is_multiple_of(u64::from(self.block_size)) {
            return Err(ReorderReject::MisalignedOffset {
                offset: file_offset,
                start: self.start_offset,
                block_size: self.block_size,
            });
        }
        let end = file_offset
            .checked_add(u64::from(payload_len))
            .ok_or(ReorderReject::OffsetOverflow {
                offset: file_offset,
                len: payload_len,
            })?;
        let remaining = self.total_size - file_offset;
        let expected_len = remaining.min(u64::from(self.block_size)) as u32;
        if payload_len != expected_len || payload_len == 0 {
            return Err(ReorderReject::InvalidBlockLength {
                offset: file_offset,
                expected: expected_len,
                got: payload_len,
            });
        }
        if file_offset < self.contiguous_written_end
            || self.completed_above.contains_key(&file_offset)
            || self.in_flight.contains(&file_offset)
        {
            return Err(ReorderReject::DuplicateBlock {
                offset: file_offset,
            });
        }
        // Lowest-missing-block reservation: `file_offset == contiguous_written_end` is ALWAYS
        // inside the window even if higher blocks are buffered.
        let window_limit = self.contiguous_written_end.saturating_add(self.window_bytes);
        if file_offset != self.contiguous_written_end && end > window_limit {
            return Err(ReorderReject::OutsideWindow {
                offset: file_offset,
                end,
                window_base: self.contiguous_written_end,
                window_limit,
            });
        }
        if self.state == BulkV3TransferState::Armed {
            let _ = self.state.transition(BulkV3TransferState::Streaming);
        }
        self.in_flight.insert(file_offset);
        Ok(())
    }

    /// Returns `true` if `file_offset` has already completed disk write (and is NOT currently
    /// in flight), allowing idempotent `WRITTEN` reply on a failover-reassigned block whose
    /// original ACK was lost on a dropped lane.
    pub fn is_already_written(&self, file_offset: u64) -> bool {
        !self.in_flight.contains(&file_offset)
            && (file_offset < self.contiguous_written_end
                || self.completed_above.contains_key(&file_offset))
    }

    /// Release a reserved block if positioned disk I/O failed before commit.
    pub fn release_failed_block(&mut self, file_offset: u64) {
        self.in_flight.remove(&file_offset);
    }

    /// Record a positioned block write as completed on disk, advancing `contiguous_written_end`
    /// and hashing contiguous bytes directly from RAM buffers when available.
    ///
    /// If any out-of-order block had its RAM copy evicted due to `max_buffered_bytes`, its
    /// range stays queued inside `pending_disk_rehash` in strict ascending offset order so an
    /// exclusive ordered hash coordinator drains it via [`Self::next_pending_rehash_range`] and
    /// [`Self::complete_pending_rehash_range`] without cross-lane races.
    pub fn record_written_block(&mut self, file_offset: u64, data: Vec<u8>) -> ReorderAdvance {
        let mut discarded = Vec::new();
        self.record_written_block_with_recycle(file_offset, data, &mut discarded)
    }

    /// Zero-`mmap` recycling variant of [`Self::record_written_block`]: returns `data` (when
    /// immediately hashed or evicted on RAM cap) and every drained `buffered_above` buffer into
    /// `recycled` so callers can return resident `512 KiB` buffers to their bounded pool instead
    /// of unmapping and refaulting pages on every block!
    pub fn record_written_block_with_recycle(
        &mut self,
        file_offset: u64,
        data: Vec<u8>,
        recycled: &mut Vec<Vec<u8>>,
    ) -> ReorderAdvance {
        self.in_flight.remove(&file_offset);
        let len = data.len() as u32;

        if file_offset == self.contiguous_written_end {
            // Lowest missing block arrived: advance immediately without touching RAM cache!
            let can_hash_directly = self.hashed_end == self.contiguous_written_end
                && self.pending_disk_rehash.is_empty();
            if can_hash_directly {
                self.hasher.update(&data);
                self.hashed_end += u64::from(len);
            } else {
                // Pending evicted ranges exist ahead of hasher; queue this range to keep strict order.
                self.pending_disk_rehash.push_back((file_offset, len));
            }
            recycled.push(data);
            self.contiguous_written_end += u64::from(len);

            // Drain any consecutive out-of-order blocks now contiguous!
            while let Some(next_len) = self.completed_above.remove(&self.contiguous_written_end) {
                let off = self.contiguous_written_end;
                if let Some(buf) = self.buffered_above.remove(&off) {
                    self.buffered_bytes = self.buffered_bytes.saturating_sub(buf.len());
                    if self.hashed_end == off && self.pending_disk_rehash.is_empty() {
                        self.hasher.update(&buf);
                        self.hashed_end += u64::from(next_len);
                    } else {
                        self.pending_disk_rehash.push_back((off, next_len));
                    }
                    recycled.push(buf);
                } else {
                    self.pending_disk_rehash.push_back((off, next_len));
                }
                self.contiguous_written_end += u64::from(next_len);
            }
        } else {
            // Out-of-order block above `contiguous_written_end`: record disk completion and
            // keep RAM buffer ONLY while within `max_buffered_bytes` budget.
            self.completed_above.insert(file_offset, len);
            if self.buffered_bytes.saturating_add(data.len()) <= self.max_buffered_bytes {
                self.buffered_bytes += data.len();
                self.buffered_above.insert(file_offset, data);
            } else {
                recycled.push(data);
            }
        }

        ReorderAdvance {
            contiguous_written_end: self.contiguous_written_end,
            pending_disk_rehash_count: self.pending_disk_rehash.len(),
        }
    }

    /// Peek the next evicted range `(offset, len)` awaiting serialized disk read-back.
    pub fn next_pending_rehash_range(&self) -> Option<(u64, u32)> {
        self.pending_disk_rehash.front().copied()
    }

    /// Complete the head pending rehash range in strict offset order (called exclusively by
    /// the serialized ordered hash coordinator).
    pub fn complete_pending_rehash_range(
        &mut self,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), String> {
        let Some(&(expected_off, expected_len)) = self.pending_disk_rehash.front() else {
            return Err(format!(
                "unexpected disk rehash completion at offset {offset} with empty queue"
            ));
        };
        if offset != expected_off || offset != self.hashed_end || bytes.len() != expected_len as usize
        {
            return Err(format!(
                "out-of-order disk rehash completion: expected ({expected_off}, {expected_len}) at hashed_end={}, got ({offset}, {})",
                self.hashed_end,
                bytes.len()
            ));
        }
        self.pending_disk_rehash.pop_front();
        self.hasher.update(bytes);
        self.hashed_end += bytes.len() as u64;
        Ok(())
    }

    /// Snapshot current ordered SHA-256 over `[0..hashed_end)` in O(1) without consuming the hasher.
    pub fn current_sha256_snapshot(&self) -> (u64, [u8; 32]) {
        let digest = self.hasher.clone().finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        (self.hashed_end, out)
    }

    /// Advance `durable_offset` to an exact `(snapshot_offset, snapshot_sha256)` that was
    /// frozen BEFORE `sync_data()` + checkpoint persistence (allowing concurrent lanes to have
    /// advanced `hashed_end` further during `sync_data()` without leaking unsynced bytes into
    /// this `DURABLE` frame!).
    pub fn mark_durable_snapshot(
        &mut self,
        snapshot_offset: u64,
        snapshot_sha256: [u8; 32],
    ) -> Result<DurablePayload, String> {
        if snapshot_offset > self.hashed_end || !self.is_legal_checkpoint_offset(snapshot_offset) {
            return Err(format!(
                "illegal durable snapshot offset {snapshot_offset} (hashed_end={}, total={})",
                self.hashed_end, self.total_size
            ));
        }
        if snapshot_offset > self.durable_offset {
            self.durable_offset = snapshot_offset;
        }
        Ok(DurablePayload {
            verified_offset: snapshot_offset,
            sha256: snapshot_sha256,
        })
    }

    /// Mark `durable_offset` advanced to current `hashed_end` (only valid when frozen/quiesced, e.g. EOF).
    pub fn mark_durable(&mut self, offset: u64) -> Result<DurablePayload, String> {
        if offset > self.hashed_end || !self.is_legal_checkpoint_offset(offset) {
            return Err(format!(
                "illegal durable checkpoint offset {offset} (hashed_end={}, total={})",
                self.hashed_end, self.total_size
            ));
        }
        if offset != self.hashed_end {
            return Err(format!(
                "durable checkpoint offset {offset} must match current hashed_end {}",
                self.hashed_end
            ));
        }
        let (_, sha256) = self.current_sha256_snapshot();
        self.mark_durable_snapshot(offset, sha256)
    }
}

// ============================================================================
// Sender-side Aligned Credit & Reorder-Frontier Window Tracker (§4.4 / P1-3)
// ============================================================================

/// Tracks aggregate outstanding in-flight bytes (`<= W`), per-lane outstanding bytes
/// (`<= min(W, 32 MiB)`, §4.3 / P1-8), AND the contiguous receiver-acknowledged `WRITTEN`
/// frontier (`offset + len <= contiguous_acked_end + W`, P1-3) so neither a slow lowest-offset
/// block nor an imbalanced fast lane can violate receiver reorder or per-lane bounds!
#[derive(Debug, Clone)]
pub struct SenderWindowTracker {
    contiguous_acked_end: u64,
    acked_above: BTreeMap<u64, u32>,
    in_flight_bytes: u64,
    in_flight_per_lane: [u64; 8],
    offset_to_lane: BTreeMap<u64, u8>,
    window_bytes: u64,
    per_lane_limit: u64,
}

impl SenderWindowTracker {
    pub fn new(start_offset: u64, window_bytes: u64) -> Self {
        let w = window_bytes.max(1);
        Self {
            contiguous_acked_end: start_offset,
            acked_above: BTreeMap::new(),
            in_flight_bytes: 0,
            in_flight_per_lane: [0u64; 8],
            offset_to_lane: BTreeMap::new(),
            window_bytes: w,
            per_lane_limit: w.min(BULK_V3_PER_LANE_WINDOW_BYTES),
        }
    }

    pub fn contiguous_acked_end(&self) -> u64 {
        self.contiguous_acked_end
    }

    pub fn in_flight_bytes(&self) -> u64 {
        self.in_flight_bytes
    }

    pub fn in_flight_for_lane(&self, lane_index: u8) -> u64 {
        self.in_flight_per_lane
            .get(usize::from(lane_index))
            .copied()
            .unwrap_or(0)
    }

    pub fn per_lane_limit(&self) -> u64 {
        self.per_lane_limit
    }

    /// Returns `true` ONLY when dispatching `[offset..offset+len)` stays within BOTH the
    /// aggregate outstanding in-flight byte budget (`<= W`) AND the receiver's reorder frontier
    /// (`offset + len <= contiguous_acked_end + W`, with lowest-missing-block reservation).
    pub fn can_dispatch(&self, offset: u64, len: u64) -> bool {
        let within_inflight = self.in_flight_bytes.saturating_add(len) <= self.window_bytes;
        let reorder_limit = self.contiguous_acked_end.saturating_add(self.window_bytes);
        let within_reorder =
            offset == self.contiguous_acked_end || offset.saturating_add(len) <= reorder_limit;
        within_inflight && within_reorder
    }

    /// Returns `true` ONLY when `lane_index` has room under its 32 MiB per-lane outstanding cap
    /// (§4.3 / P1-8) for a block of `len` bytes.
    pub fn can_lane_take(&self, lane_index: u8, len: u64) -> bool {
        let Some(&lane_used) = self.in_flight_per_lane.get(usize::from(lane_index)) else {
            return false;
        };
        lane_used.saturating_add(len) <= self.per_lane_limit
    }

    /// Atomically check both aggregate window AND per-lane 32 MiB limit, reserving credit for
    /// `lane_index` at `offset` (convenience helper for single-step dispatchers & unit tests).
    pub fn try_acquire(&mut self, lane_index: u8, offset: u64, len: u64) -> bool {
        if !self.can_dispatch(offset, len) || !self.can_lane_take(lane_index, len) {
            return false;
        }
        self.on_dispatch(len);
        self.on_lane_send(lane_index, offset, len);
        true
    }

    /// Reserve aggregate in-flight bytes when the ordered producer enqueues a block.
    pub fn on_dispatch(&mut self, len: u64) {
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(len);
    }

    /// Attribute an enqueued block `[offset..offset+len)` to `lane_index` when that lane
    /// pulls it from the work queue, enforcing the per-lane 32 MiB outstanding limit (P1-8).
    pub fn on_lane_send(&mut self, lane_index: u8, offset: u64, len: u64) {
        if let Some(slot) = self.in_flight_per_lane.get_mut(usize::from(lane_index)) {
            *slot = slot.saturating_add(len);
            self.offset_to_lane.insert(offset, lane_index);
        }
    }

    /// Release per-lane outstanding accounting for drained blocks belonging to a failed lane
    /// before those blocks are re-dispatched onto surviving lanes (keeping aggregate
    /// `in_flight_bytes` accurate because the blocks are still awaiting `WRITTEN`).
    pub fn release_failed_lane_blocks(&mut self, lane_index: u8, offsets_and_lens: &[(u64, u64)]) {
        for &(offset, len) in offsets_and_lens {
            if self.offset_to_lane.get(&offset).copied() == Some(lane_index) {
                self.offset_to_lane.remove(&offset);
                if let Some(slot) = self.in_flight_per_lane.get_mut(usize::from(lane_index)) {
                    *slot = slot.saturating_sub(len);
                }
            }
        }
    }

    /// Record a `WRITTEN(offset, len)` acknowledgment from the receiver, releasing BOTH aggregate
    /// and per-lane byte credit and advancing `contiguous_acked_end` across consecutive blocks.
    pub fn on_written(&mut self, offset: u64, len: u32) -> bool {
        if len == 0
            || offset < self.contiguous_acked_end
            || self.acked_above.contains_key(&offset)
        {
            return false;
        }
        let len_u64 = u64::from(len);
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(len_u64);
        if let Some(lane_idx) = self.offset_to_lane.remove(&offset)
            && let Some(slot) = self.in_flight_per_lane.get_mut(usize::from(lane_idx))
        {
            *slot = slot.saturating_sub(len_u64);
        }
        if offset == self.contiguous_acked_end {
            self.contiguous_acked_end = self.contiguous_acked_end.saturating_add(len_u64);
            while let Some(next_len) = self.acked_above.remove(&self.contiguous_acked_end) {
                self.contiguous_acked_end =
                    self.contiguous_acked_end.saturating_add(u64::from(next_len));
            }
        } else {
            self.acked_above.insert(offset, len);
        }
        true
    }
}

// ============================================================================
// Sender-side Legal-Boundary SHA-256 Snapshot Tracker (§4.4)
// ============================================================================

/// Bounded sender snapshot tracker holding at most [`BULK_V3_MAX_HASH_SNAPSHOTS`] (512)
/// legal block-boundary SHA-256 digests so incoming `DURABLE` frames are verified in O(1)
/// without re-reading the source file.
#[derive(Debug, Default)]
pub struct HashSnapshotTracker {
    snapshots: BTreeMap<u64, [u8; 32]>,
    verified_durable_offset: u64,
}

impl HashSnapshotTracker {
    pub fn new(start_offset: u64) -> Self {
        Self {
            snapshots: BTreeMap::new(),
            verified_durable_offset: start_offset,
        }
    }

    pub fn len(&self) -> usize {
        self.snapshots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.snapshots.len() >= BULK_V3_MAX_HASH_SNAPSHOTS
    }

    pub fn verified_durable_offset(&self) -> u64 {
        self.verified_durable_offset
    }

    /// Record a legal block-boundary (or EOF) SHA-256 snapshot after hashing block `[..end_offset)`.
    pub fn record_boundary(&mut self, end_offset: u64, sha256: [u8; 32]) -> Result<(), String> {
        if self.snapshots.len() >= BULK_V3_MAX_HASH_SNAPSHOTS {
            return Err("sender hash snapshot window full (512 outstanding)".into());
        }
        self.snapshots.insert(end_offset, sha256);
        Ok(())
    }

    /// Validate a receiver `DURABLE(verified_offset, peer_sha256)` frame in constant time
    /// WITHOUT advancing `verified_durable_offset` or pruning snapshots yet (P1-1).
    /// Call [`Self::commit_durable`] ONLY AFTER durable checkpoint persistence returns `Ok(())`!
    /// Returns `Ok(true)` when the offset is strictly newer than `verified_durable_offset`,
    /// or `Ok(false)` when stale/duplicate (no-op).
    pub fn check_durable(&self, payload: &DurablePayload) -> Result<bool, String> {
        if payload.verified_offset <= self.verified_durable_offset {
            return Ok(false);
        }
        let Some(expected) = self.snapshots.get(&payload.verified_offset) else {
            return Err(format!(
                "receiver DURABLE offset {} is not a recorded legal block boundary",
                payload.verified_offset
            ));
        };
        if !ct_eq_32(expected, &payload.sha256) {
            return Err(format!(
                "receiver DURABLE SHA-256 mismatch at offset {}",
                payload.verified_offset
            ));
        }
        Ok(true)
    }

    /// Advance `verified_durable_offset` and prune snapshots `<= verified_offset` ONLY AFTER
    /// durable checkpoint persistence has succeeded (P1-1).
    pub fn commit_durable(&mut self, verified_offset: u64) {
        if verified_offset > self.verified_durable_offset {
            self.verified_durable_offset = verified_offset;
            self.snapshots = self.snapshots.split_off(&(verified_offset + 1));
        }
    }

    /// Validate a receiver `DURABLE(verified_offset, peer_sha256)` frame in constant time
    /// and prune all snapshots `<= verified_offset`.
    pub fn verify_durable(&mut self, payload: &DurablePayload) -> Result<bool, String> {
        let newer = self.check_durable(payload)?;
        if newer {
            self.commit_durable(payload.verified_offset);
        }
        Ok(newer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    #[test]
    fn kill_switch_defaults_true_and_respects_falsy_overrides() {
        assert!(bulk_v3_enabled_with_lookup(|_| None));
        assert!(bulk_v3_enabled_with_lookup(|_| Some("1".into())));
        assert!(bulk_v3_enabled_with_lookup(|_| Some("true".into())));
        for off in ["0", "false", "FALSE", "no", "off", " False "] {
            assert!(!bulk_v3_enabled_with_lookup(|_| Some(off.into())));
        }
    }

    #[test]
    fn header_validation_rejects_oversized_unknown_flags_and_nonzero_reserved_before_alloc() {
        // 1. Valid DATA frame
        let hdr = FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, 1024, 99, 524288);
        let enc = hdr.encode();
        assert_eq!(enc.len(), 24);
        let dec = FrameHeader::decode_and_validate(&enc, BULK_V3_NORMAL_BLOCK_SIZE).unwrap();
        assert_eq!(dec, hdr);

        // 2. Oversized DATA payload (> max_block_size) rejected before allocation
        let mut bad_size = hdr.encode();
        bad_size[4..8].copy_from_slice(&(BULK_V3_NORMAL_BLOCK_SIZE + 1).to_be_bytes());
        assert!(matches!(
            FrameHeader::decode_and_validate(&bad_size, BULK_V3_NORMAL_BLOCK_SIZE),
            Err(BulkV3FrameError::PayloadTooLarge { .. })
        ));

        // 3. Unknown mandatory flag bit rejected before allocation
        let mut bad_flags = hdr.encode();
        bad_flags[1] = 0x80;
        assert!(matches!(
            FrameHeader::decode_and_validate(&bad_flags, BULK_V3_NORMAL_BLOCK_SIZE),
            Err(BulkV3FrameError::UnknownFlags { .. })
        ));

        // 4. Non-zero reserved bytes rejected before allocation
        let mut bad_rsv = hdr.encode();
        bad_rsv[2] = 0x01;
        assert!(matches!(
            FrameHeader::decode_and_validate(&bad_rsv, BULK_V3_NORMAL_BLOCK_SIZE),
            Err(BulkV3FrameError::NonZeroReserved(0x0100))
        ));

        // 5. Unknown frame type rejected
        let mut bad_type = hdr.encode();
        bad_type[0] = 99;
        assert!(matches!(
            FrameHeader::decode_and_validate(&bad_type, BULK_V3_NORMAL_BLOCK_SIZE),
            Err(BulkV3FrameError::UnknownFrameType(99))
        ));

        // 6. Control frame length mismatch rejected
        let mut bad_bind = FrameHeader::new(FrameType::Bind, 0, 12, 1, 0).encode();
        assert!(matches!(
            FrameHeader::decode_and_validate(&bad_bind, BULK_V3_NORMAL_BLOCK_SIZE),
            Err(BulkV3FrameError::InvalidPayload { .. })
        ));
        bad_bind[4..8].copy_from_slice(&(BIND_PAYLOAD_LEN as u32).to_be_bytes());
        assert!(FrameHeader::decode_and_validate(&bad_bind, BULK_V3_NORMAL_BLOCK_SIZE).is_ok());
    }

    #[test]
    fn bind_durable_abort_arm_codecs_roundtrip_and_redact_secrets() {
        let bind = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 2,
            lane_count: 4,
            block_size: BULK_V3_NORMAL_BLOCK_SIZE,
            bind_token: [0xAB; 32],
            channel_binding: [0xCD; 32],
        };
        assert!(!format!("{bind:?}").contains("abababab"));
        assert!(format!("{bind:?}").contains("[REDACTED]"));
        assert_eq!(BindPayload::decode(&bind.encode()).unwrap(), bind);

        let durable = DurablePayload {
            verified_offset: 1024 * 1024,
            sha256: [0x11; 32],
        };
        assert_eq!(DurablePayload::decode(&durable.encode()).unwrap(), durable);

        let abort = AbortPayload {
            code: AbortCode::Containment,
            reason: "receive-only containment engaged".into(),
        };
        assert!(abort.code.is_hard_deny());
        assert_eq!(AbortPayload::decode(&abort.encode()).unwrap(), abort);

        let arm = BulkV3ArmRequest {
            op: BULK_V3_OP_UPLOAD,
            handle: "h-42".into(),
            start_offset: 512 * 1024,
            total_size: 4 * 1024 * 1024,
            requested_lanes: 4,
            bundle_id: [0x55; 16],
            commit_dest_path: "/tmp/final.bin".into(),
            commit_mode: 0o644,
            commit_mtime_secs: 1_750_000_000,
        };
        assert_eq!(BulkV3ArmRequest::decode(&arm.encode()).unwrap(), arm);

        let reply = BulkV3ArmReply {
            transfer_generation: 77,
            bind_token: [0xEF; 32],
            service_tag: BULK_V3_SERVICE_TAG.into(),
            block_size: BULK_V3_NORMAL_BLOCK_SIZE,
            granted_lanes: 4,
            window_bytes: 128 * 1024 * 1024,
            remote_size: 4 * 1024 * 1024,
        };
        assert!(!format!("{reply:?}").contains("efefefef"));
        assert_eq!(BulkV3ArmReply::decode(&reply.encode()).unwrap(), reply);
    }

    #[test]
    fn reorder_window_rejects_bad_blocks_and_avoids_deadlock_with_slow_lowest_lane() {
        let blk = 64 * 1024u32; // 64 KiB for fast unit test
        let total = u64::from(blk) * 5 + 1234;
        let payload: Vec<u8> = (0..total as usize)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let expected_whole = sha256_bytes(&payload);

        // Tight RAM buffer (only 2 blocks = 128 KiB) to force backpressure eviction while
        // proving lowest-missing-block reservation prevents reorder deadlock!
        let mut win = BulkV3ReorderWindow::new(
            10,
            0,
            total,
            blk,
            u64::from(blk) * 6,
            (blk as usize) * 2,
            None,
        );

        // Reject wrong generation, misaligned offset, invalid length, out-of-window
        assert!(matches!(
            win.validate_and_reserve_block(11, 0, blk),
            Err(ReorderReject::WrongGeneration { .. })
        ));
        assert!(matches!(
            win.validate_and_reserve_block(10, 123, blk),
            Err(ReorderReject::MisalignedOffset { .. })
        ));
        assert!(matches!(
            win.validate_and_reserve_block(10, 0, blk - 1),
            Err(ReorderReject::InvalidBlockLength { .. })
        ));
        assert!(matches!(
            win.validate_and_reserve_block(10, total, 1),
            Err(ReorderReject::OffsetOutOfRange { .. })
        ));

        // Deliver blocks 1, 2, 3, 4, 5 OUT OF ORDER while block 0 (slow lowest lane!) hasn't arrived yet.
        // Blocks 1 & 2 stay in RAM cache; blocks 3, 4, 5 evict RAM buffer (written on disk only).
        for idx in [1u64, 2, 3, 4, 5] {
            let off = idx * u64::from(blk);
            let end = (off + u64::from(blk)).min(total);
            let slice = payload[off as usize..end as usize].to_vec();
            win.validate_and_reserve_block(10, off, slice.len() as u32)
                .unwrap();
            // Duplicate while in-flight rejected!
            assert!(matches!(
                win.validate_and_reserve_block(10, off, slice.len() as u32),
                Err(ReorderReject::DuplicateBlock { .. })
            ));
            let adv = win.record_written_block(off, slice);
            assert_eq!(adv.contiguous_written_end, 0);
            assert_eq!(adv.pending_disk_rehash_count, 0);
            // Duplicate after completion rejected!
            assert!(matches!(
                win.validate_and_reserve_block(10, off, (end - off) as u32),
                Err(ReorderReject::DuplicateBlock { .. })
            ));
        }

        // Now slow lane finally delivers block 0 — MUST be accepted (lowest-missing-block reservation)!
        let b0 = payload[0..blk as usize].to_vec();
        win.validate_and_reserve_block(10, 0, blk).unwrap();
        let adv = win.record_written_block(0, b0);
        assert_eq!(adv.contiguous_written_end, total);
        // Blocks 0, 1, 2 hashed from RAM; blocks 3, 4, 5 queued in exact ascending order for disk rehash!
        assert_eq!(adv.pending_disk_rehash_count, 3);
        let mut drained = Vec::new();
        while let Some((off, len)) = win.next_pending_rehash_range() {
            drained.push((off, len));
            win.complete_pending_rehash_range(
                off,
                &payload[off as usize..(off + u64::from(len)) as usize],
            )
            .unwrap();
        }
        assert_eq!(
            drained,
            vec![
                (u64::from(blk) * 3, blk),
                (u64::from(blk) * 4, blk),
                (u64::from(blk) * 5, 1234),
            ]
        );
        assert!(win.is_complete());
        assert!(win.is_fully_hashed());
        let durable = win.mark_durable(total).unwrap();
        assert_eq!(durable.verified_offset, total);
        assert_eq!(durable.sha256, expected_whole);
    }

    #[test]
    fn sender_window_tracker_bounds_delayed_block0_within_receiver_reorder_window() {
        let blk = 512 * 1024u64;
        let win_bytes = 64 * 1024 * 1024u64; // 128 blocks (2-lane W = 64 MiB)
        let mut tracker = SenderWindowTracker::new(0, win_bytes);

        // Dispatch block 0 (delayed!) and blocks 1..128 (fill full 64 MiB window)
        for i in 0..128u64 {
            let off = i * blk;
            assert!(tracker.can_dispatch(off, blk), "block {i} should fit in window");
            tracker.on_dispatch(blk);
        }
        // Blocks 1..128 all finish on lane 1 and return WRITTEN while block 0 is still delayed!
        for i in 1..128u64 {
            assert!(tracker.on_written(i * blk, blk as u32));
        }
        // Even though in_flight_bytes dropped back to 512 KiB, block 128 (64.0..64.5 MiB)
        // MUST NOT be dispatched because contiguous_acked_end is still 0 (reorder_limit = 64 MiB)!
        assert_eq!(tracker.in_flight_bytes(), blk);
        assert_eq!(tracker.contiguous_acked_end(), 0);
        assert!(
            !tracker.can_dispatch(128 * blk, blk),
            "must pause strictly at receiver reorder bound while block 0 is pending"
        );

        // Once block 0 arrives, contiguous_acked_end leaps to 64 MiB and dispatch resumes cleanly!
        assert!(tracker.on_written(0, blk as u32));
        assert_eq!(tracker.in_flight_bytes(), 0);
        assert_eq!(tracker.contiguous_acked_end(), 64 * 1024 * 1024);
        assert!(tracker.can_dispatch(128 * blk, blk));
    }

    #[test]
    fn mark_durable_snapshot_preserves_frozen_pre_sync_digest_while_hashed_end_advances() {
        let blk = 64 * 1024u32;
        let total = u64::from(blk) * 3;
        let payload: Vec<u8> = (0..total as usize).map(|i| ((i * 19) & 0xff) as u8).collect();
        let mut win = BulkV3ReorderWindow::new(1, 0, total, blk, u64::from(blk) * 4, 256 * 1024, None);

        win.validate_and_reserve_block(1, 0, blk).unwrap();
        win.record_written_block(0, payload[..blk as usize].to_vec());
        // Freeze exact (offset, sha256) BEFORE sync_data()!
        let (snap_off, snap_sha) = win.current_sha256_snapshot();
        assert_eq!(snap_off, u64::from(blk));
        assert_eq!(snap_sha, sha256_bytes(&payload[..blk as usize]));

        // Simulate concurrent lane writing block 1 DURING sync_data()!
        win.validate_and_reserve_block(1, u64::from(blk), blk).unwrap();
        win.record_written_block(u64::from(blk), payload[blk as usize..(blk as usize) * 2].to_vec());
        assert_eq!(win.hashed_end(), u64::from(blk) * 2);

        // Marking the pre-sync snapshot MUST emit exact snap_off & snap_sha (NEVER block 1)!
        let dp = win.mark_durable_snapshot(snap_off, snap_sha).unwrap();
        assert_eq!(dp.verified_offset, u64::from(blk));
        assert_eq!(dp.sha256, snap_sha);
        assert_eq!(win.durable_offset(), u64::from(blk));
    }

    #[test]
    fn ktls_epoch_budget_uses_bounded_ktls_up_to_15gib_total_and_unbounded_above() {
        let gib = 1024u64 * 1024 * 1024;
        // <= 15 GiB total (1 or 4 lanes) -> bounded kTLS `Some(remaining)` with ZERO per-lane cap!
        assert_eq!(compute_ktls_epoch_budget(10 * gib, 1), (Some(10 * gib), None));
        assert_eq!(compute_ktls_epoch_budget(15 * gib, 4), (Some(15 * gib), None));
        // > 15 GiB total (even on 2 or 4 lanes, e.g. 29 GiB!) -> unbounded TLS 1.3 (`None, None`)
        // so NO lane ever stops early and hits the 60s peer idle timeout!
        assert_eq!(compute_ktls_epoch_budget(17 * gib, 1), (None, None));
        assert_eq!(compute_ktls_epoch_budget(29 * gib, 2), (None, None));
        assert_eq!(compute_ktls_epoch_budget(50 * gib, 4), (None, None));
    }

    #[test]
    fn sender_window_tracker_enforces_32mib_per_lane_outstanding_cap_independently() {
        let blk = 512 * 1024u64; // 512 KiB
        let win_bytes = 128 * 1024 * 1024u64; // 4-lane aggregate W = 128 MiB
        let mut tracker = SenderWindowTracker::new(0, win_bytes);
        assert_eq!(tracker.per_lane_limit(), 32 * 1024 * 1024);

        // Lane 0 fills its full 32 MiB (64 * 512 KiB) cap
        for i in 0..64u64 {
            assert!(
                tracker.try_acquire(0, i * blk, blk),
                "lane 0 block {i} should fit under 32 MiB"
            );
        }
        assert_eq!(tracker.in_flight_for_lane(0), 32 * 1024 * 1024);
        // 65th block on Lane 0 MUST be blocked by the 32 MiB per-lane cap even though aggregate
        // window only used 32 / 128 MiB!
        assert!(
            !tracker.try_acquire(0, 64 * blk, blk),
            "lane 0 MUST cap strictly at 32 MiB"
        );
        // Meanwhile Lane 1 can still dispatch up to its OWN 32 MiB!
        for i in 64..128u64 {
            assert!(
                tracker.try_acquire(1, i * blk, blk),
                "lane 1 block {i} should fit under lane 1's own 32 MiB cap"
            );
        }
        assert_eq!(tracker.in_flight_for_lane(1), 32 * 1024 * 1024);
        assert!(!tracker.try_acquire(1, 128 * blk, blk));

        // Once one block on lane 0 is WRITTEN, lane 0 frees exactly 512 KiB and can send 1 more!
        assert!(tracker.on_written(0, blk as u32));
        assert_eq!(tracker.in_flight_for_lane(0), 32 * 1024 * 1024 - blk);
        assert!(tracker.try_acquire(0, 128 * blk, blk));
        assert_eq!(tracker.in_flight_for_lane(0), 32 * 1024 * 1024);
    }

    #[test]
    fn hash_snapshot_tracker_verifies_legal_boundaries_and_prunes() {
        let mut tracker = HashSnapshotTracker::new(0);
        let h1 = sha256_bytes(b"block0");
        let h2 = sha256_bytes(b"block0block1");
        tracker.record_boundary(524288, h1).unwrap();
        tracker.record_boundary(1048576, h2).unwrap();

        // Wrong digest fails hard
        assert!(tracker
            .verify_durable(&DurablePayload {
                verified_offset: 524288,
                sha256: [0u8; 32],
            })
            .is_err());

        // Unknown offset fails hard
        assert!(tracker
            .verify_durable(&DurablePayload {
                verified_offset: 12345,
                sha256: h1,
            })
            .is_err());

        // Valid durable advances and prunes
        assert!(tracker
            .verify_durable(&DurablePayload {
                verified_offset: 1048576,
                sha256: h2,
            })
            .unwrap());
        assert_eq!(tracker.verified_durable_offset(), 1048576);
        assert!(tracker.is_empty());
    }

    #[test]
    fn transfer_state_machine_enforces_section_4_5_transitions() {
        let mut st = BulkV3TransferState::Authorized;
        assert!(st.transition(BulkV3TransferState::Committed).is_err());
        st.transition(BulkV3TransferState::Armed).unwrap();
        st.transition(BulkV3TransferState::Streaming).unwrap();
        st.transition(BulkV3TransferState::Draining).unwrap();
        st.transition(BulkV3TransferState::Streaming).unwrap();
        st.transition(BulkV3TransferState::Frozen).unwrap();
        assert!(!st.accepts_data());
        st.transition(BulkV3TransferState::Verified).unwrap();
        st.transition(BulkV3TransferState::Committing).unwrap();
        st.transition(BulkV3TransferState::Committed).unwrap();
        assert!(st.is_terminal());
        assert!(st.transition(BulkV3TransferState::Aborted).is_err());
    }

    #[test]
    fn hash_snapshot_tracker_check_durable_does_not_advance_until_commit_durable() {
        let mut tracker = HashSnapshotTracker::new(0);
        let h1 = sha256_bytes(b"blk1");
        let h2 = sha256_bytes(b"blk2");
        tracker.record_boundary(524_288, h1).unwrap();
        tracker.record_boundary(1_048_576, h2).unwrap();

        let dp1 = DurablePayload {
            verified_offset: 524_288,
            sha256: h1,
        };
        // P1-1: `check_durable` validates WITHOUT advancing/pruning so a subsequent
        // checkpoint persistence failure leaves the tracker unmutated!
        assert!(tracker.check_durable(&dp1).unwrap());
        assert_eq!(tracker.verified_durable_offset(), 0);
        assert_eq!(tracker.len(), 2);
        // Repeating `check_durable` before commit still validates cleanly.
        assert!(tracker.check_durable(&dp1).unwrap());

        // Only `commit_durable` (called AFTER persistence returns Ok(())) advances & prunes!
        tracker.commit_durable(524_288);
        assert_eq!(tracker.verified_durable_offset(), 524_288);
        assert_eq!(tracker.len(), 1);
    }

    #[tokio::test]
    async fn vectored_write_frame_handles_7byte_partial_writes_across_header_and_payload() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct ChunkedWriter {
            out: Vec<u8>,
            max_per_call: usize,
            vectored_calls: usize,
        }

        impl AsyncWrite for ChunkedWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let n = buf.len().min(self.max_per_call);
                self.out.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[std::io::IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                self.vectored_calls += 1;
                let mut rem = self.max_per_call;
                let mut written = 0usize;
                for slice in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = slice.len().min(rem);
                    self.out.extend_from_slice(&slice[..take]);
                    written += take;
                    rem -= take;
                }
                Poll::Ready(Ok(written))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let payload: Vec<u8> = (0..103u8).map(|i| i.wrapping_mul(13) ^ 0x5A).collect();
        let hdr = FrameHeader::new(FrameType::Data, 0, payload.len() as u32, 99, 1024);
        let mut w = ChunkedWriter {
            out: Vec::new(),
            max_per_call: 7,
            vectored_calls: 0,
        };
        write_frame(&mut w, &hdr, &payload).await.unwrap();
        assert!(
            w.vectored_calls >= 4,
            "must exercise partial vectored writes across 24B header boundary"
        );
        let mut expected = hdr.encode().to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(w.out, expected);
    }

    #[test]
    fn reorder_window_recycles_all_buffers_on_contiguous_eviction_and_drain() {
        let blk = 64 * 1024u32;
        let total = u64::from(blk) * 4;
        // RAM cap = 1 block -> block 1 buffered, block 2 evicted immediately to `recycled`,
        // then block 0 drains block 1 so BOTH block 0 & block 1 return in `recycled`!
        let mut win =
            BulkV3ReorderWindow::new(1, 0, total, blk, u64::from(blk) * 4, blk as usize, None);
        let mut rec = Vec::new();

        // Out-of-order block 1 -> kept in RAM cache
        win.validate_and_reserve_block(1, u64::from(blk), blk)
            .unwrap();
        win.record_written_block_with_recycle(u64::from(blk), vec![1u8; blk as usize], &mut rec);
        assert_eq!(rec.len(), 0);

        // Out-of-order block 2 -> exceeds 1-block RAM cap -> immediately recycled!
        win.validate_and_reserve_block(1, u64::from(blk) * 2, blk)
            .unwrap();
        win.record_written_block_with_recycle(
            u64::from(blk) * 2,
            vec![2u8; blk as usize],
            &mut rec,
        );
        assert_eq!(rec.len(), 1);
        assert!(rec[0].capacity() >= blk as usize);
        rec.clear();

        // Contiguous block 0 -> hashes block 0 + drains buffered block 1 -> BOTH recycled!
        win.validate_and_reserve_block(1, 0, blk).unwrap();
        win.record_written_block_with_recycle(0, vec![0u8; blk as usize], &mut rec);
        assert_eq!(rec.len(), 2);
        assert!(rec.iter().all(|b| b.capacity() >= blk as usize));
    }
}
