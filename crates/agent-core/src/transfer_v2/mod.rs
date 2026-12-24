// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `transfer_v2` — receiver-authoritative 4 MiB BLAKE3 chunk-tree manifest,
//! sparse bitmap + exclusive chunk lease coordinator with write-drain fence,
//! and crash-safe dual-end transfer ledger with idempotent committed receipts
//! and orphan `.stage` GC.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Default chunk size for BLAKE3 chunk-tree resume (4 MiB).
pub const TRANSFER_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Default retention before unreferenced orphan `.stage` files are eligible for GC (7 days).
pub const DEFAULT_ORPHAN_STAGE_GC_SECS: u64 = 7 * 86_400;

const ROOT_DOMAIN_TAG: &[u8] = b"meshharbor/transfer-v2/chunk-tree-root/v1";
const LEDGER_WAL_MAGIC: &[u8; 4] = b"MHTL";
const LEDGER_SCHEMA_VERSION: u32 = 2;
const AUTO_COMPACT_WAL_RECORDS: usize = 128;
const MAX_WAL_RECORD_BYTES: usize = 8 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 128-bit unique transfer identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransferId(pub [u8; 16]);

impl TransferId {
    pub fn generate() -> Self {
        let mut raw = [0u8; 16];
        rand::rng().fill_bytes(&mut raw);
        Self(raw)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..8])
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        if trimmed.len() != 32 {
            return Err(format!("expected 32 hex chars, got {}", trimmed.len()));
        }
        let raw = hex::decode(trimmed).map_err(|e| format!("invalid transfer id hex: {e}"))?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&raw);
        Ok(Self(out))
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId({})", self.short_hex())
    }
}

impl Serialize for TransferId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for TransferId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Direction of a file transfer relative to the initiating side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

impl TransferDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

/// Durable lifecycle state of a transfer record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Pending,
    Running,
    Paused,
    Committing,
    Committed,
    Failed,
    Cancelled,
}

impl TransferState {
    pub const fn is_active_or_resumable(self) -> bool {
        matches!(
            self,
            Self::Pending | Self::Running | Self::Paused | Self::Committing
        )
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::Failed | Self::Cancelled)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Committing => "committing",
            Self::Committed => "committed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Errors produced by `transfer_v2` primitives and [`TransferLedger`].
#[derive(Debug, Error)]
pub enum TransferError {
    #[error("transfer I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transfer serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("chunk index {index} out of range (total {total})")]
    ChunkOutOfRange { index: usize, total: usize },
    #[error("chunk {index} is not available for lease (currently {state})")]
    ChunkUnavailable { index: usize, state: &'static str },
    #[error("stale or mismatched chunk lease for chunk {index} (lane {lane_id}, epoch {epoch})")]
    StaleLease {
        index: usize,
        lane_id: u32,
        epoch: u64,
    },
    #[error("invalid bitmap payload: expected {expected} bytes for {num_chunks} chunks, got {actual}")]
    InvalidBitmapLength {
        num_chunks: usize,
        expected: usize,
        actual: usize,
    },
    #[error("corrupt transfer ledger: {0}")]
    CorruptLedger(String),
}

/// 4 MiB BLAKE3 chunk-tree manifest supporting sparse verification and legacy SHA-256 fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkTreeManifest {
    pub total_size: u64,
    pub chunk_size: u32,
    pub chunk_hashes: Vec<[u8; 32]>,
    pub root_blake3: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_sha256: Option<[u8; 32]>,
    pub mtime_ns: i64,
    pub file_mode: u32,
}

impl ChunkTreeManifest {
    pub fn chunk_count(&self) -> usize {
        self.chunk_hashes.len()
    }

    /// Return `(byte_offset, byte_len)` for chunk `index`.
    pub fn chunk_range(&self, index: usize) -> Option<(u64, usize)> {
        if index >= self.chunk_hashes.len() || self.chunk_size == 0 {
            return None;
        }
        let cs = u64::from(self.chunk_size);
        let offset = (index as u64).checked_mul(cs)?;
        if offset >= self.total_size {
            return None;
        }
        let rem = self.total_size - offset;
        let len = rem.min(cs) as usize;
        Some((offset, len))
    }

    /// Compute a chunk-tree manifest for an in-memory byte slice.
    pub fn compute_for_bytes(
        data: &[u8],
        chunk_size: u32,
        mtime_ns: i64,
        file_mode: u32,
        include_compat_sha256: bool,
    ) -> Self {
        let cs = chunk_size.max(1) as usize;
        let mut chunk_hashes = Vec::with_capacity(data.len().div_ceil(cs));
        let mut sha = include_compat_sha256.then(Sha256::new);
        if !data.is_empty() {
            for slice in data.chunks(cs) {
                chunk_hashes.push(*blake3::hash(slice).as_bytes());
                if let Some(ref mut s) = sha {
                    s.update(slice);
                }
            }
        }
        let total_size = data.len() as u64;
        let root_blake3 = compute_root_blake3(total_size, cs as u32, &chunk_hashes);
        let compat_sha256 = sha.map(|s| s.finalize().into());
        Self {
            total_size,
            chunk_size: cs as u32,
            chunk_hashes,
            root_blake3,
            compat_sha256,
            mtime_ns,
            file_mode,
        }
    }

    /// Stream a file from disk in `chunk_size` slices to build its manifest without
    /// loading the whole file into memory.
    pub fn compute_for_file(
        path: &Path,
        chunk_size: u32,
        include_compat_sha256: bool,
    ) -> std::io::Result<Self> {
        let cs = chunk_size.max(1) as usize;
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let total_size = meta.len();
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);
        #[cfg(unix)]
        let file_mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        };
        #[cfg(not(unix))]
        let file_mode = 0o644u32;

        let expected_chunks = if total_size == 0 {
            0
        } else {
            total_size.div_ceil(cs as u64) as usize
        };
        let mut chunk_hashes = Vec::with_capacity(expected_chunks);
        let mut sha = include_compat_sha256.then(Sha256::new);
        let mut buf = vec![0u8; cs.min(TRANSFER_CHUNK_SIZE.max(cs))];
        let mut total_read = 0u64;

        loop {
            let n = read_full_chunk(&mut file, &mut buf[..cs])?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            chunk_hashes.push(*blake3::hash(slice).as_bytes());
            if let Some(ref mut s) = sha {
                s.update(slice);
            }
            total_read = total_read.saturating_add(n as u64);
        }

        let root_blake3 = compute_root_blake3(total_read, cs as u32, &chunk_hashes);
        let compat_sha256 = sha.map(|s| s.finalize().into());
        Ok(Self {
            total_size: total_read,
            chunk_size: cs as u32,
            chunk_hashes,
            root_blake3,
            compat_sha256,
            mtime_ns,
            file_mode,
        })
    }

    /// Constant-time verification of one chunk's exact length and BLAKE3 digest.
    pub fn verify_chunk(&self, index: usize, data: &[u8]) -> bool {
        let Some((_, expected_len)) = self.chunk_range(index) else {
            return false;
        };
        if data.len() != expected_len {
            return false;
        }
        let actual = blake3::hash(data);
        bool::from(actual.as_bytes().ct_eq(&self.chunk_hashes[index]))
    }

    /// Verify that `root_blake3` matches `(total_size, chunk_size, chunk_hashes)`.
    pub fn verify_root(&self) -> bool {
        let expected = compute_root_blake3(self.total_size, self.chunk_size, &self.chunk_hashes);
        bool::from(expected.ct_eq(&self.root_blake3))
    }
}

fn compute_root_blake3(total_size: u64, chunk_size: u32, chunk_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ROOT_DOMAIN_TAG);
    hasher.update(&total_size.to_be_bytes());
    hasher.update(&chunk_size.to_be_bytes());
    hasher.update(&(chunk_hashes.len() as u64).to_be_bytes());
    for h in chunk_hashes {
        hasher.update(h);
    }
    *hasher.finalize().as_bytes()
}

fn read_full_chunk(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Compact serializable bitset tracking verified chunk indices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseBitmap {
    num_chunks: usize,
    bits: Vec<u8>,
}

impl SparseBitmap {
    pub fn new(num_chunks: usize) -> Self {
        Self {
            num_chunks,
            bits: vec![0u8; num_chunks.div_ceil(8)],
        }
    }

    pub fn num_chunks(&self) -> usize {
        self.num_chunks
    }

    pub fn get(&self, index: usize) -> bool {
        if index >= self.num_chunks {
            return false;
        }
        (self.bits[index / 8] & (1u8 << (index % 8))) != 0
    }

    pub fn set(&mut self, index: usize, value: bool) -> bool {
        if index >= self.num_chunks {
            return false;
        }
        let mask = 1u8 << (index % 8);
        if value {
            self.bits[index / 8] |= mask;
        } else {
            self.bits[index / 8] &= !mask;
        }
        true
    }

    pub fn completed_count(&self) -> usize {
        let mut count = 0usize;
        for idx in 0..self.num_chunks {
            if self.get(idx) {
                count += 1;
            }
        }
        count
    }

    pub fn is_complete(&self) -> bool {
        self.completed_count() == self.num_chunks
    }

    pub fn missing_indices(&self) -> Vec<usize> {
        (0..self.num_chunks).filter(|&i| !self.get(i)).collect()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bits.clone()
    }

    pub fn from_bytes(num_chunks: usize, bytes: &[u8]) -> Result<Self, TransferError> {
        let expected = num_chunks.div_ceil(8);
        if bytes.len() != expected {
            return Err(TransferError::InvalidBitmapLength {
                num_chunks,
                expected,
                actual: bytes.len(),
            });
        }
        let mut bits = bytes.to_vec();
        // Mask off unused trailing bits in final byte.
        let rem = num_chunks % 8;
        if rem != 0
            && let Some(last) = bits.last_mut()
        {
            *last &= (1u8 << rem) - 1;
        }
        Ok(Self { num_chunks, bits })
    }
}

/// Per-chunk ownership and write-drain state inside [`ChunkLeaseCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkSlotState {
    Missing,
    Leased {
        lane_id: u32,
        lease_epoch: u64,
        assigned_at_ms: u64,
    },
    /// Lane failed or was cancelled; chunk CANNOT be reassigned or transfer
    /// committed until the lane's in-flight write drains via `mark_write_drained`.
    Draining {
        lane_id: u32,
        lease_epoch: u64,
    },
    Verified {
        blake3: [u8; 32],
    },
}

impl ChunkSlotState {
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Leased { .. } => "leased",
            Self::Draining { .. } => "draining",
            Self::Verified { .. } => "verified",
        }
    }
}

/// Exclusive multi-lane chunk lease coordinator with strict **write-drain fence**.
///
/// Safety invariants:
/// 1. A chunk can NEVER be leased to two lanes simultaneously.
/// 2. A failed/cancelled lane's chunks move to `Draining { lane_id, lease_epoch }`
///    and CANNOT be reassigned to another lane until `mark_write_drained(lane_id, lease_epoch)`
///    confirms all in-flight writes have exited.
/// 3. `can_commit()` returns `true` ONLY when every chunk is `Verified` AND zero
///    chunks are `Leased` or `Draining` (preventing concurrent stale writes from
///    corrupting `.stage` during atomic rename publication).
#[derive(Debug, Clone)]
pub struct ChunkLeaseCoordinator {
    slots: Vec<ChunkSlotState>,
    next_epoch: u64,
    /// Tracks active draining write tokens `(lane_id, lease_epoch)` even if a
    /// chunk were somehow verified elsewhere, guaranteeing `can_commit()` stays
    /// `false` until every single write drain completes.
    pending_drains: HashSet<(u32, u64)>,
}

impl ChunkLeaseCoordinator {
    pub fn new(num_chunks: usize) -> Self {
        Self {
            slots: vec![ChunkSlotState::Missing; num_chunks],
            next_epoch: 1,
            pending_drains: HashSet::new(),
        }
    }

    /// Initialize coordinator from a persisted [`SparseBitmap`] + [`ChunkTreeManifest`].
    pub fn from_verified_bitmap(
        bitmap: &SparseBitmap,
        manifest: &ChunkTreeManifest,
    ) -> Result<Self, TransferError> {
        let n = manifest.chunk_count();
        if bitmap.num_chunks() != n {
            return Err(TransferError::InvalidBitmapLength {
                num_chunks: n,
                expected: n.div_ceil(8),
                actual: bitmap.to_bytes().len(),
            });
        }
        let mut slots = Vec::with_capacity(n);
        for (idx, hash) in manifest.chunk_hashes.iter().enumerate() {
            if bitmap.get(idx) {
                slots.push(ChunkSlotState::Verified { blake3: *hash });
            } else {
                slots.push(ChunkSlotState::Missing);
            }
        }
        Ok(Self {
            slots,
            next_epoch: 1,
            pending_drains: HashSet::new(),
        })
    }

    pub fn num_chunks(&self) -> usize {
        self.slots.len()
    }

    pub fn slot_state(&self, chunk_index: usize) -> Option<&ChunkSlotState> {
        self.slots.get(chunk_index)
    }

    /// Lease the lowest-index `Missing` chunk exclusively to `lane_id`, returning
    /// `(chunk_index, lease_epoch)`. Never leases `Leased`, `Draining`, or `Verified` chunks.
    pub fn lease_next(&mut self, lane_id: u32, now_ms: u64) -> Option<(usize, u64)> {
        let idx = self
            .slots
            .iter()
            .position(|s| matches!(s, ChunkSlotState::Missing))?;
        let epoch = self.allocate_epoch();
        self.slots[idx] = ChunkSlotState::Leased {
            lane_id,
            lease_epoch: epoch,
            assigned_at_ms: now_ms,
        };
        Some((idx, epoch))
    }

    /// Lease a specific `chunk_index` exclusively to `lane_id`.
    pub fn lease_chunk(
        &mut self,
        chunk_index: usize,
        lane_id: u32,
        now_ms: u64,
    ) -> Result<u64, TransferError> {
        let total = self.slots.len();
        let slot = self
            .slots
            .get_mut(chunk_index)
            .ok_or(TransferError::ChunkOutOfRange {
                index: chunk_index,
                total,
            })?;
        if !matches!(slot, ChunkSlotState::Missing) {
            return Err(TransferError::ChunkUnavailable {
                index: chunk_index,
                state: slot.kind_name(),
            });
        }
        let epoch = self.next_epoch;
        self.next_epoch = self.next_epoch.saturating_add(1);
        *slot = ChunkSlotState::Leased {
            lane_id,
            lease_epoch: epoch,
            assigned_at_ms: now_ms,
        };
        Ok(epoch)
    }

    /// Commit a verified chunk written by `(lane_id, lease_epoch)`.
    /// Rejects stale epochs, wrong lanes, and draining/non-leased chunks.
    pub fn complete_chunk(
        &mut self,
        chunk_index: usize,
        lane_id: u32,
        lease_epoch: u64,
        blake3: [u8; 32],
    ) -> Result<(), TransferError> {
        let total = self.slots.len();
        let slot = self
            .slots
            .get_mut(chunk_index)
            .ok_or(TransferError::ChunkOutOfRange {
                index: chunk_index,
                total,
            })?;
        match *slot {
            ChunkSlotState::Leased {
                lane_id: cur_lane,
                lease_epoch: cur_epoch,
                ..
            } if cur_lane == lane_id && cur_epoch == lease_epoch => {
                *slot = ChunkSlotState::Verified { blake3 };
                Ok(())
            }
            _ => Err(TransferError::StaleLease {
                index: chunk_index,
                lane_id,
                epoch: lease_epoch,
            }),
        }
    }

    /// Transition one leased chunk into `Draining` while waiting for its in-flight
    /// disk write to exit.
    pub fn begin_chunk_drain(
        &mut self,
        chunk_index: usize,
        lane_id: u32,
        lease_epoch: u64,
    ) -> Result<(), TransferError> {
        let total = self.slots.len();
        let slot = self
            .slots
            .get_mut(chunk_index)
            .ok_or(TransferError::ChunkOutOfRange {
                index: chunk_index,
                total,
            })?;
        match *slot {
            ChunkSlotState::Leased {
                lane_id: cur_lane,
                lease_epoch: cur_epoch,
                ..
            } if cur_lane == lane_id && cur_epoch == lease_epoch => {
                *slot = ChunkSlotState::Draining {
                    lane_id,
                    lease_epoch,
                };
                self.pending_drains.insert((lane_id, lease_epoch));
                Ok(())
            }
            _ => Err(TransferError::StaleLease {
                index: chunk_index,
                lane_id,
                epoch: lease_epoch,
            }),
        }
    }

    /// Transition ALL currently leased chunks owned by failed `lane_id` into `Draining`.
    /// Returns the list of `(chunk_index, lease_epoch)` pairs awaiting write drain.
    pub fn begin_lane_drain(&mut self, lane_id: u32) -> Vec<(usize, u64)> {
        let mut drained = Vec::new();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let ChunkSlotState::Leased {
                lane_id: cur_lane,
                lease_epoch,
                ..
            } = *slot
                && cur_lane == lane_id
            {
                *slot = ChunkSlotState::Draining {
                    lane_id,
                    lease_epoch,
                };
                self.pending_drains.insert((lane_id, lease_epoch));
                drained.push((idx, lease_epoch));
            }
        }
        drained
    }

    /// Confirm that in-flight writes for `(lane_id, lease_epoch)` have completely
    /// exited, releasing any `Draining` chunks back to `Missing` for reassignment.
    pub fn mark_write_drained(&mut self, lane_id: u32, lease_epoch: u64) -> usize {
        self.pending_drains.remove(&(lane_id, lease_epoch));
        let mut released = 0usize;
        for slot in &mut self.slots {
            if matches!(
                *slot,
                ChunkSlotState::Draining {
                    lane_id: l,
                    lease_epoch: e
                } if l == lane_id && e == lease_epoch
            ) {
                *slot = ChunkSlotState::Missing;
                released += 1;
            }
        }
        released
    }

    /// True if any chunk is currently `Leased`, `Draining`, or has an unconfirmed drain token.
    pub fn has_inflight_or_draining(&self) -> bool {
        !self.pending_drains.is_empty()
            || self.slots.iter().any(|s| {
                matches!(
                    s,
                    ChunkSlotState::Leased { .. } | ChunkSlotState::Draining { .. }
                )
            })
    }

    /// Commit publication fence: returns `true` ONLY when EVERY chunk is `Verified`
    /// AND zero chunks are `Leased` or `Draining` (including pending drain tokens).
    pub fn can_commit(&self) -> bool {
        if self.has_inflight_or_draining() {
            return false;
        }
        self.slots
            .iter()
            .all(|s| matches!(s, ChunkSlotState::Verified { .. }))
    }

    pub fn verified_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, ChunkSlotState::Verified { .. }))
            .count()
    }

    pub fn missing_indices(&self) -> Vec<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| matches!(s, ChunkSlotState::Missing).then_some(i))
            .collect()
    }

    pub fn to_sparse_bitmap(&self) -> SparseBitmap {
        let mut bm = SparseBitmap::new(self.slots.len());
        for (i, s) in self.slots.iter().enumerate() {
            if matches!(s, ChunkSlotState::Verified { .. }) {
                bm.set(i, true);
            }
        }
        bm
    }

    fn allocate_epoch(&mut self) -> u64 {
        let e = self.next_epoch;
        self.next_epoch = self.next_epoch.saturating_add(1);
        e
    }
}

/// Deterministic lookup tuple allowing re-invocation of `mh cp src dst` to
/// auto-resume an existing partial transfer instead of orphaning `.stage`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TransferLookupKey {
    pub src_fingerprint: String,
    pub canonical_dst: String,
    pub node_id: String,
    pub tenant_id: String,
    pub direction: TransferDirection,
}

/// Persistent transfer record stored in both Client A and Receiver B ledgers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    pub transfer_id: TransferId,
    pub direction: TransferDirection,
    pub state: TransferState,
    pub node_id: String,
    pub tenant_id: String,
    pub src_path: String,
    pub src_fingerprint: String,
    pub dest_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_path: Option<String>,
    pub total_size: u64,
    pub chunk_size: u32,
    pub root_blake3: [u8; 32],
    #[serde(default)]
    pub bitmap_bytes: Vec<u8>,
    #[serde(default)]
    pub bytes_completed: u64,
    pub created_ms: u64,
    pub updated_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Durable receiver-side commit receipt enabling idempotent post-commit reconnects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedReceipt {
    pub transfer_id: TransferId,
    pub dest_path: String,
    pub root_blake3: [u8; 32],
    pub total_size: u64,
    pub committed_at_ms: u64,
}

/// Outcome of [`TransferLedger::check_committed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitCheck {
    NotCommitted,
    AlreadyCommitted(CommittedReceipt),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerSnapshot {
    version: u32,
    transfers: BTreeMap<TransferId, TransferRecord>,
    committed_receipts: BTreeMap<TransferId, CommittedReceipt>,
}

impl Default for LedgerSnapshot {
    fn default() -> Self {
        Self {
            version: LEDGER_SCHEMA_VERSION,
            transfers: BTreeMap::new(),
            committed_receipts: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum LedgerWalOp {
    UpsertTransfer(Box<TransferRecord>),
    RemoveTransfer { transfer_id: TransferId },
    RecordCommitted(CommittedReceipt),
    RemoveReceipt { transfer_id: TransferId },
}

struct LedgerLockGuard {
    file: File,
}

impl Drop for LedgerLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Pure-Rust crash-safe file-locked JSON+WAL transfer ledger usable on both
/// sender A and receiver B.
#[derive(Debug, Clone)]
pub struct TransferLedger {
    root_dir: PathBuf,
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    lock_path: PathBuf,
}

impl TransferLedger {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, TransferError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_dir)?;
        let ledger = Self {
            snapshot_path: root_dir.join("ledger.json"),
            wal_path: root_dir.join("ledger.wal"),
            lock_path: root_dir.join("ledger.lock"),
            root_dir,
        };
        let _guard = ledger.acquire_lock()?;
        let _ = ledger.load_locked()?;
        Ok(ledger)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn acquire_lock(&self) -> Result<LedgerLockGuard, TransferError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)?;
        file.lock()?;
        Ok(LedgerLockGuard { file })
    }

    fn load_locked(&self) -> Result<(LedgerSnapshot, usize), TransferError> {
        let mut snap = if self.snapshot_path.exists() {
            let raw = std::fs::read(&self.snapshot_path)?;
            if raw.is_empty() {
                LedgerSnapshot::default()
            } else {
                let parsed: LedgerSnapshot = serde_json::from_slice(&raw)
                    .map_err(|e| TransferError::CorruptLedger(e.to_string()))?;
                if parsed.version != LEDGER_SCHEMA_VERSION {
                    return Err(TransferError::CorruptLedger(format!(
                        "unsupported ledger version {}",
                        parsed.version
                    )));
                }
                parsed
            }
        } else {
            LedgerSnapshot::default()
        };

        let mut wal_records = 0usize;
        if self.wal_path.exists() {
            let raw = std::fs::read(&self.wal_path)?;
            for op in decode_valid_ledger_wal(&raw) {
                wal_records += 1;
                apply_ledger_op(&mut snap, op);
            }
        }
        Ok((snap, wal_records))
    }

    fn append_wal_ops_locked(&self, ops: &[LedgerWalOp]) -> Result<(), TransferError> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.wal_path)?;
        let mut existing = Vec::new();
        file.read_to_end(&mut existing)?;
        let valid_end = scan_valid_ledger_wal_end(&existing);
        if valid_end < existing.len() {
            file.set_len(valid_end as u64)?;
        }
        file.seek(SeekFrom::End(0))?;
        for op in ops {
            let encoded = encode_ledger_wal_record(op)?;
            file.write_all(&encoded)?;
        }
        file.sync_all()?;
        Ok(())
    }

    fn write_snapshot_and_reset_wal_locked(
        &self,
        snap: &LedgerSnapshot,
    ) -> Result<(), TransferError> {
        let json = serde_json::to_vec_pretty(snap)?;
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .root_dir
            .join(format!(".ledger.json.{}.{seq}.tmp", std::process::id()));
        {
            let mut tmp = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            tmp.write_all(&json)?;
            tmp.sync_all()?;
        }
        if let Err(e) = std::fs::rename(&tmp_path, &self.snapshot_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(TransferError::Io(e));
        }
        sync_parent_dir(&self.root_dir);
        let wal = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.wal_path)?;
        wal.sync_all()?;
        Ok(())
    }

    fn commit_ops_locked(
        &self,
        snap: &mut LedgerSnapshot,
        wal_records: usize,
        ops: Vec<LedgerWalOp>,
    ) -> Result<(), TransferError> {
        if ops.is_empty() {
            return Ok(());
        }
        for op in &ops {
            apply_ledger_op(snap, op.clone());
        }
        if wal_records + ops.len() >= AUTO_COMPACT_WAL_RECORDS {
            self.write_snapshot_and_reset_wal_locked(snap)
        } else {
            self.append_wal_ops_locked(&ops)
        }
    }

    /// Persist or update a transfer record durably.
    pub fn upsert_transfer(&self, record: TransferRecord) -> Result<(), TransferError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        self.commit_ops_locked(
            &mut snap,
            wal_records,
            vec![LedgerWalOp::UpsertTransfer(Box::new(record))],
        )
    }

    pub fn get_transfer(&self, id: &TransferId) -> Result<Option<TransferRecord>, TransferError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        Ok(snap.transfers.get(id).cloned())
    }

    /// Lookup an active or paused transfer matching a deterministic `(src, dst, node, tenant, dir)` tuple.
    pub fn find_resumable(
        &self,
        key: &TransferLookupKey,
    ) -> Result<Option<TransferRecord>, TransferError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        let found = snap
            .transfers
            .values()
            .filter(|r| {
                r.state.is_active_or_resumable()
                    && r.direction == key.direction
                    && r.node_id == key.node_id
                    && r.tenant_id == key.tenant_id
                    && r.dest_path == key.canonical_dst
                    && r.src_fingerprint == key.src_fingerprint
            })
            .max_by_key(|r| r.updated_ms)
            .cloned();
        Ok(found)
    }

    pub fn list_transfers(&self, include_completed: bool) -> Result<Vec<TransferRecord>, TransferError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        let mut out: Vec<TransferRecord> = snap
            .transfers
            .values()
            .filter(|r| include_completed || !r.state.is_terminal())
            .cloned()
            .collect();
        out.sort_by(|a, b| b.updated_ms.cmp(&a.updated_ms));
        Ok(out)
    }

    /// Durably record a receiver-side committed receipt (and mark any matching
    /// transfer record `Committed`), guaranteeing post-commit reconnects receive
    /// [`CommitCheck::AlreadyCommitted`] idempotently.
    pub fn record_committed(&self, receipt: CommittedReceipt) -> Result<(), TransferError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        let mut ops = Vec::with_capacity(2);
        if let Some(existing) = snap.transfers.get(&receipt.transfer_id) {
            let mut updated = existing.clone();
            updated.state = TransferState::Committed;
            updated.bytes_completed = receipt.total_size;
            updated.updated_ms = receipt.committed_at_ms;
            updated.error = None;
            ops.push(LedgerWalOp::UpsertTransfer(Box::new(updated)));
        }
        ops.push(LedgerWalOp::RecordCommitted(receipt));
        self.commit_ops_locked(&mut snap, wal_records, ops)
    }

    /// Idempotent post-commit check on receiver B.
    pub fn check_committed(&self, id: &TransferId) -> Result<CommitCheck, TransferError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        Ok(match snap.committed_receipts.get(id) {
            Some(r) => CommitCheck::AlreadyCommitted(r.clone()),
            None => CommitCheck::NotCommitted,
        })
    }

    pub fn remove_transfer(&self, id: &TransferId) -> Result<bool, TransferError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        if !snap.transfers.contains_key(id) {
            return Ok(false);
        }
        self.commit_ops_locked(
            &mut snap,
            wal_records,
            vec![LedgerWalOp::RemoveTransfer { transfer_id: *id }],
        )?;
        Ok(true)
    }

    /// Identify expired or unreferenced `.stage` paths eligible for deletion.
    ///
    /// Guarantees that NO `.stage` path referenced by an active, pending,
    /// committing, or paused transfer within `max_age_secs` is ever returned!
    pub fn gc_orphan_stages(
        &self,
        stage_candidates: &[(PathBuf, u64)],
        now_ms: u64,
        max_age_secs: u64,
    ) -> Result<Vec<PathBuf>, TransferError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        let max_age_ms = max_age_secs.saturating_mul(1_000);

        let mut protected: HashSet<PathBuf> = HashSet::new();
        for rec in snap.transfers.values() {
            if let Some(ref stage) = rec.stage_path {
                let is_fresh_paused = rec.state == TransferState::Paused
                    && now_ms.saturating_sub(rec.updated_ms) <= max_age_ms;
                let is_live = matches!(
                    rec.state,
                    TransferState::Pending | TransferState::Running | TransferState::Committing
                );
                if is_live || is_fresh_paused {
                    protected.insert(PathBuf::from(stage));
                }
            }
        }

        let mut victims = Vec::new();
        for (path, mtime_ms) in stage_candidates {
            if protected.contains(path) {
                continue;
            }
            if now_ms.saturating_sub(*mtime_ms) >= max_age_ms {
                victims.push(path.clone());
            }
        }
        Ok(victims)
    }

    /// Prune committed receipts older than `receipt_ttl_secs`.
    pub fn prune_expired_receipts(
        &self,
        now_ms: u64,
        receipt_ttl_secs: u64,
    ) -> Result<usize, TransferError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        let ttl_ms = receipt_ttl_secs.saturating_mul(1_000);
        let ops: Vec<LedgerWalOp> = snap
            .committed_receipts
            .values()
            .filter(|r| now_ms.saturating_sub(r.committed_at_ms) >= ttl_ms)
            .map(|r| LedgerWalOp::RemoveReceipt {
                transfer_id: r.transfer_id,
            })
            .collect();
        let n = ops.len();
        self.commit_ops_locked(&mut snap, wal_records, ops)?;
        Ok(n)
    }

    pub fn compact(&self) -> Result<(), TransferError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        self.write_snapshot_and_reset_wal_locked(&snap)
    }
}

fn apply_ledger_op(snap: &mut LedgerSnapshot, op: LedgerWalOp) {
    match op {
        LedgerWalOp::UpsertTransfer(rec) => {
            snap.transfers.insert(rec.transfer_id, *rec);
        }
        LedgerWalOp::RemoveTransfer { transfer_id } => {
            snap.transfers.remove(&transfer_id);
        }
        LedgerWalOp::RecordCommitted(receipt) => {
            snap.committed_receipts.insert(receipt.transfer_id, receipt);
        }
        LedgerWalOp::RemoveReceipt { transfer_id } => {
            snap.committed_receipts.remove(&transfer_id);
        }
    }
}

fn encode_ledger_wal_record(op: &LedgerWalOp) -> Result<Vec<u8>, TransferError> {
    let payload = serde_json::to_vec(op)?;
    let hash = blake3::hash(&payload);
    let mut out = Vec::with_capacity(4 + 4 + 32 + payload.len());
    out.extend_from_slice(LEDGER_WAL_MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_valid_ledger_wal(raw: &[u8]) -> Vec<LedgerWalOp> {
    let mut ops = Vec::new();
    let mut offset = 0usize;
    while offset + 40 <= raw.len() {
        if &raw[offset..offset + 4] != LEDGER_WAL_MAGIC {
            break;
        }
        let len = u32::from_be_bytes(raw[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if len == 0 || len > MAX_WAL_RECORD_BYTES {
            break;
        }
        let payload_start = offset + 40;
        let Some(payload_end) = payload_start.checked_add(len) else {
            break;
        };
        if payload_end > raw.len() {
            break;
        }
        let payload = &raw[payload_start..payload_end];
        if blake3::hash(payload).as_bytes() != &raw[offset + 8..offset + 40] {
            break;
        }
        let Ok(op) = serde_json::from_slice::<LedgerWalOp>(payload) else {
            break;
        };
        ops.push(op);
        offset = payload_end;
    }
    ops
}

fn scan_valid_ledger_wal_end(raw: &[u8]) -> usize {
    let mut offset = 0usize;
    while offset + 40 <= raw.len() {
        if &raw[offset..offset + 4] != LEDGER_WAL_MAGIC {
            break;
        }
        let len = u32::from_be_bytes(raw[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if len == 0 || len > MAX_WAL_RECORD_BYTES {
            break;
        }
        let payload_start = offset + 40;
        let Some(payload_end) = payload_start.checked_add(len) else {
            break;
        };
        if payload_end > raw.len() {
            break;
        }
        let payload = &raw[payload_start..payload_end];
        if blake3::hash(payload).as_bytes() != &raw[offset + 8..offset + 40] {
            break;
        }
        if serde_json::from_slice::<LedgerWalOp>(payload).is_err() {
            break;
        }
        offset = payload_end;
    }
    offset
}

fn sync_parent_dir(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(f) = File::open(dir) {
            let _ = f.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_tree_manifest_bytes_file_and_verification() {
        let mut data = Vec::with_capacity(250_000);
        for i in 0..250_000usize {
            data.push((i % 251) as u8);
        }
        let cs = 64 * 1024u32;
        let m_bytes = ChunkTreeManifest::compute_for_bytes(&data, cs, 1234, 0o644, true);
        assert_eq!(m_bytes.chunk_count(), 4);
        assert!(m_bytes.verify_root());
        assert!(m_bytes.compat_sha256.is_some());

        // Every chunk verifies cleanly; single-bit flip is caught immediately.
        for idx in 0..m_bytes.chunk_count() {
            let (off, len) = m_bytes.chunk_range(idx).unwrap();
            let slice = &data[off as usize..off as usize + len];
            assert!(m_bytes.verify_chunk(idx, slice));
            let mut tampered = slice.to_vec();
            tampered[0] ^= 0x80;
            assert!(!m_bytes.verify_chunk(idx, &tampered));
        }

        // File streaming produces identical hashes & root.
        let dir = tempfile::tempdir().unwrap();
        let fpath = dir.path().join("blob.bin");
        std::fs::write(&fpath, &data).unwrap();
        let m_file = ChunkTreeManifest::compute_for_file(&fpath, cs, true).unwrap();
        assert_eq!(m_file.chunk_hashes, m_bytes.chunk_hashes);
        assert_eq!(m_file.root_blake3, m_bytes.root_blake3);
        assert_eq!(m_file.compat_sha256, m_bytes.compat_sha256);

        // Empty 0-byte file manifest works cleanly.
        let m_empty = ChunkTreeManifest::compute_for_bytes(&[], TRANSFER_CHUNK_SIZE as u32, 0, 0o644, false);
        assert_eq!(m_empty.chunk_count(), 0);
        assert!(m_empty.verify_root());
    }

    #[test]
    fn sparse_bitmap_serialization_and_missing_indices() {
        let mut bm = SparseBitmap::new(11);
        bm.set(0, true);
        bm.set(3, true);
        bm.set(10, true);
        assert_eq!(bm.completed_count(), 3);
        assert!(!bm.is_complete());
        assert_eq!(bm.missing_indices(), vec![1, 2, 4, 5, 6, 7, 8, 9]);

        let raw = bm.to_bytes();
        let restored = SparseBitmap::from_bytes(11, &raw).unwrap();
        assert_eq!(restored, bm);
        assert!(SparseBitmap::from_bytes(11, &[0u8]).is_err());
    }

    #[test]
    fn chunk_lease_exclusive_ownership_write_drain_and_commit_fence() {
        let mut coord = ChunkLeaseCoordinator::new(2);
        let h0 = *blake3::hash(b"chunk0").as_bytes();
        let h1 = *blake3::hash(b"chunk1").as_bytes();

        // Lane 1 leases chunk 0, Lane 2 leases chunk 1.
        let (c0, e0) = coord.lease_next(1, 100).unwrap();
        let (c1, e1) = coord.lease_next(2, 100).unwrap();
        assert_eq!((c0, c1), (0, 1));

        // Exclusive ownership: no third lane can lease anything while both are leased!
        assert!(coord.lease_next(3, 101).is_none());
        assert!(matches!(
            coord.lease_chunk(0, 3, 101),
            Err(TransferError::ChunkUnavailable { index: 0, state: "leased" })
        ));

        // Lane 2 finishes chunk 1 cleanly, but chunk 0 is still leased -> cannot commit!
        coord.complete_chunk(c1, 2, e1, h1).unwrap();
        assert!(!coord.can_commit());

        // Lane 1 dies -> chunk 0 enters Draining (NOT Missing!).
        let draining = coord.begin_lane_drain(1);
        assert_eq!(draining, vec![(0, e0)]);
        assert!(matches!(
            coord.slot_state(0),
            Some(ChunkSlotState::Draining { lane_id: 1, lease_epoch }) if *lease_epoch == e0
        ));

        // CRITICAL INVARIANT: Lane 3 CANNOT lease chunk 0 while Lane 1's write is still draining!
        assert!(coord.lease_next(3, 200).is_none());
        // Stale completion from Lane 1 after entering drain is rejected.
        assert!(matches!(
            coord.complete_chunk(0, 1, e0, h0),
            Err(TransferError::StaleLease { .. })
        ));
        assert!(!coord.can_commit());

        // Once Lane 1's in-flight write exits -> mark_write_drained releases chunk 0 to Missing.
        assert_eq!(coord.mark_write_drained(1, e0), 1);
        let (c0_re, e0_re) = coord.lease_next(3, 300).unwrap();
        assert_eq!(c0_re, 0);
        assert!(e0_re > e0);

        // Lane 3 finishes chunk 0 -> now ALL chunks Verified and ZERO draining -> can_commit() == true!
        coord.complete_chunk(c0_re, 3, e0_re, h0).unwrap();
        assert!(coord.can_commit());
        assert!(coord.to_sparse_bitmap().is_complete());
    }

    #[test]
    fn ledger_crash_recovery_committed_receipt_idempotency_and_orphan_gc() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = TransferLedger::open(dir.path()).unwrap();

        let tid_active = TransferId::generate();
        let tid_paused = TransferId::generate();
        let tid_done = TransferId::generate();

        let rec_active = TransferRecord {
            transfer_id: tid_active,
            direction: TransferDirection::Upload,
            state: TransferState::Running,
            node_id: "node-b".into(),
            tenant_id: "org-1".into(),
            src_path: "/tmp/big.bin".into(),
            src_fingerprint: "fp-big-1".into(),
            dest_path: "/data/big.bin".into(),
            stage_path: Some("/data/.big.bin.active.stage".into()),
            total_size: 100_000_000,
            chunk_size: TRANSFER_CHUNK_SIZE as u32,
            root_blake3: [0x11; 32],
            bitmap_bytes: vec![0x03],
            bytes_completed: 8 * 1024 * 1024,
            created_ms: 1_000,
            updated_ms: 2_000,
            error: None,
        };
        let rec_paused = TransferRecord {
            transfer_id: tid_paused,
            state: TransferState::Paused,
            src_fingerprint: "fp-paused".into(),
            dest_path: "/data/paused.bin".into(),
            stage_path: Some("/data/.paused.stage".into()),
            updated_ms: 200_000_000 - 3_600_000,
            ..rec_active.clone()
        };
        let rec_done = TransferRecord {
            transfer_id: tid_done,
            state: TransferState::Committing,
            src_fingerprint: "fp-done".into(),
            dest_path: "/data/done.bin".into(),
            stage_path: Some("/data/.done.stage".into()),
            updated_ms: 3_000,
            ..rec_active.clone()
        };

        ledger.upsert_transfer(rec_active.clone()).unwrap();
        ledger.upsert_transfer(rec_paused.clone()).unwrap();
        ledger.upsert_transfer(rec_done.clone()).unwrap();

        // Record committed receipt on receiver B.
        let receipt = CommittedReceipt {
            transfer_id: tid_done,
            dest_path: "/data/done.bin".into(),
            root_blake3: [0x11; 32],
            total_size: 100_000_000,
            committed_at_ms: 4_000,
        };
        ledger.record_committed(receipt.clone()).unwrap();

        // Simulate crash leaving partial garbage at tail of ledger.wal.
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(dir.path().join("ledger.wal"))
                .unwrap();
            f.write_all(b"MHTL\x00\x00\x00\x50truncated-crash-tail")
                .unwrap();
            f.sync_all().unwrap();
        }

        // Reopen ledger after crash.
        let ledger2 = TransferLedger::open(dir.path()).unwrap();
        // Idempotent post-commit reconnect returns AlreadyCommitted!
        assert_eq!(
            ledger2.check_committed(&tid_done).unwrap(),
            CommitCheck::AlreadyCommitted(receipt)
        );
        assert_eq!(
            ledger2.check_committed(&tid_active).unwrap(),
            CommitCheck::NotCommitted
        );

        // Deterministic auto-resume lookup finds active transfer.
        let found = ledger2
            .find_resumable(&TransferLookupKey {
                src_fingerprint: "fp-big-1".into(),
                canonical_dst: "/data/big.bin".into(),
                node_id: "node-b".into(),
                tenant_id: "org-1".into(),
                direction: TransferDirection::Upload,
            })
            .unwrap()
            .expect("resumable match");
        assert_eq!(found.transfer_id, tid_active);

        // Orphan GC protects active and fresh paused stages, evicts old unreferenced orphan.
        let now_ms = 200_000_000u64; // > 24h after t=1_000, 1h after rec_paused.updated_ms
        let max_age_secs = 86_400; // 24h
        let candidates = vec![
            (PathBuf::from("/data/.big.bin.active.stage"), 1_000), // active -> protected even if old!
            (PathBuf::from("/data/.paused.stage"), 1_000),         // paused within retention -> protected!
            (PathBuf::from("/data/.orphan-old.stage"), 1_000),     // unreferenced + old -> GC!
            (PathBuf::from("/data/.orphan-fresh.stage"), now_ms - 10_000), // unreferenced but fresh -> keep!
        ];
        let victims = ledger2
            .gc_orphan_stages(&candidates, now_ms, max_age_secs)
            .unwrap();
        assert_eq!(victims, vec![PathBuf::from("/data/.orphan-old.stage")]);

        // Compaction writes clean snapshot and zeroes WAL.
        ledger2.compact().unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join("ledger.wal"))
                .unwrap()
                .len(),
            0
        );
    }
}
