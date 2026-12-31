// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Encrypted Account-Scoped Clipboard Relay, Quick Drop Relay,
//! and Super-Admin 3-Axis Global Platform Endpoints (`?user_id=...&agent_id=...`).
//!
//! Personal account endpoints (strictly own-account isolation, zero cross-tenant leakage):
//! - `POST /api/account/clipboard/push` (accepts User JWT OR own live Agent JWT; `<= 5 MiB`, 10-min TTL)
//! - `GET /api/account/clipboard/history` (`Cache-Control: no-store`, up to 20 unexpired items)
//! - `POST /api/account/quick-drop/relay` (enforces Unified RBAC Capability Matrix!)
//!
//! Platform Super-Admin endpoints (strictly `trusted_superadmin_home` PersonalWeb `:57006` ONLY,
//! returning `404` on non-super-admin, audited, all supporting `?user_id=...&agent_id=...` filtering):
//! - `GET /api/platform/clipboard/history?user_id=...&agent_id=...`
//! - `POST /api/platform/clipboard/push`
//! - `DELETE /api/platform/clipboard/history/{user_id}`
//! - `GET /api/platform/alerts/rules?user_id=...&agent_id=...`
//! - `GET /api/platform/alerts/events?user_id=...&agent_id=...`
//! - `GET /api/platform/shares?user_id=...&agent_id=...`
//! - `POST /api/platform/shares/{share_id}/revoke`

use axum::{
    Json,
    extract::{FromRequestParts, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::IntoResponse,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use meshharbor_core::{ApiError, Core, extractors::auth::AuthUser, grants, guards};
use meshharbor_db::models::{AccountApprovalState, DeviceShareOperation, User};
use meshharbor_id::{DateTimeExt, DbDateTime, ObjectId, from_millis, now_ms_truncated};
use meshharbor_services::dao::{
    base::{DaoError, map_pg_err},
    device_share::DeviceShareDao,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};

use crate::middleware::auth_rate_limit::AuthRateLimiter;
use crate::state::AppState;

pub const QUICK_DROP_RECIPIENT_UNAVAILABLE_ERR: &str = "Recipient unavailable for Quick Drop";
pub const CROSS_ACCOUNT_POLICY_NONE: &str = "none";
pub const CROSS_ACCOUNT_POLICY_SHARED_CONTACTS: &str = "shared_contacts";
pub const CROSS_ACCOUNT_POLICY_ANYONE_WITH_CONFIRM: &str = "anyone_with_confirm";

pub const CLIPBOARD_MAX_RAW_BYTES: usize = 5 * 1024 * 1024; // 5 MiB
pub const CLIPBOARD_TTL_MS: i64 = 10 * 60 * 1000; // 10 minutes
pub const CLIPBOARD_MAX_HISTORY_ITEMS: usize = 20;
const QUICK_DROP_MAX_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const QUICK_DROP_MAX_INLINE_RAW_BYTES: usize = 4 * 1024 * 1024; // 4 MiB decoded raw
pub const QUICK_DROP_MAX_TRACKED: usize = 1024;
pub const QUICK_DROP_MAX_ABSENCE_WATERMARKS: usize = 4096;
pub const QUICK_DROP_TRACK_TTL_MS: i64 = 15 * 60 * 1000; // 15 minutes
pub const QUICK_DROP_RESERVATION_TTL_MS: i64 = 30 * 1000; // 30 seconds
pub const QUICK_DROP_MAX_TRACKED_CHUNKS: usize = 8192;

/// Strict terminal-state predicate for Quick Drop transfers: once a transfer enters
/// any terminal state (`completed`, `failed`, `rejected`, `cancelled`), no subsequent
/// `offer`, `chunk`, `accept`, or `status` call may regress it to a non-terminal or
/// conflicting state.
pub(crate) fn is_terminal_quick_drop_status(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "rejected" | "cancelled")
}

/// Explicit monotonic state-machine transition matrix for Quick Drop transfers.
/// - Terminal states (`completed | failed | rejected | cancelled`) can never transition
///   to any other state.
/// - Non-terminal states may only advance forward (`queued -> awaiting_accept -> sending`)
///   or terminate (`failed | rejected | cancelled`).
/// - Completion (`completed`) is ONLY reachable from `sending` (never directly from
///   `queued` or `awaiting_accept`), and additionally requires receiver confirmation
///   and exact authoritative byte parity (`bytes_sent == bytes_total`).
pub(crate) fn allowed_status_transition(from: &str, to: &str) -> bool {
    if from == to {
        return true;
    }
    if is_terminal_quick_drop_status(from) {
        return false;
    }
    matches!(
        (from, to),
        ("queued", "awaiting_accept" | "sending" | "failed" | "rejected" | "cancelled")
            | ("awaiting_accept", "sending" | "failed" | "rejected" | "cancelled")
            | ("sending", "completed" | "failed" | "rejected" | "cancelled")
    )
}

/// Actor identity evaluated under the per-transfer row lock when validating whether
/// a `status = "completed"` transition is legitimately receiver-confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuickDropStatusActor {
    /// Validated receiver-side signal path (`record_quick_drop_signal_status`).
    ReceiverSignal,
    /// Authenticated HTTP caller checked against the row-locked transfer metadata.
    HttpCaller {
        user_id: ObjectId,
        device_id: Option<ObjectId>,
        is_agent_token: bool,
    },
}

impl QuickDropStatusActor {
    pub(crate) fn is_receiver(self, transfer: &TrackedQuickDropTransfer) -> bool {
        match self {
            Self::ReceiverSignal => true,
            Self::HttpCaller {
                user_id,
                device_id,
                is_agent_token,
            } => {
                if is_agent_token {
                    device_id == Some(transfer.target_device_id)
                } else {
                    // Non-agent User JWT: only the recipient owner on a cross-account
                    // share (distinct from the sender) counts as receiver side; a sender
                    // on their own account must not self-confirm on behalf of the target device.
                    user_id == transfer.target_owner_user_id && user_id != transfer.sender_user_id
                }
            }
        }
    }
}

/// Durable per-chunk in-flight reservation record persisted in `pending_chunks`.
/// Carries a unique `reservation_id` fence and bounded `expires_at_ms` TTL so
/// interrupted dispatches auto-reap cleanly and delayed Phase 2 attempts can never
/// promote or remove a newer retry's reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingQuickDropChunk {
    pub reservation_id: String,
    pub bytes: u64,
    pub expires_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PendingQuickDropChunkWire {
    Full(PendingQuickDropChunk),
    LegacyBytes(u64),
}

fn deserialize_pending_chunks_map<'de, D>(
    deserializer: D,
) -> Result<std::collections::BTreeMap<u32, PendingQuickDropChunk>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw =
        std::collections::BTreeMap::<u32, PendingQuickDropChunkWire>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|(idx, wire)| match wire {
            PendingQuickDropChunkWire::Full(entry) => (idx, entry),
            PendingQuickDropChunkWire::LegacyBytes(bytes) => (
                idx,
                PendingQuickDropChunk {
                    reservation_id: format!("legacy:{idx}"),
                    bytes,
                    expires_at_ms: 0,
                },
            ),
        })
        .collect())
}

/// Authoritative Quick Drop transfer status record (persisted in PostgreSQL
/// `quick_drop_transfers` for cross-pod consistency with a 15-minute TTL, and
/// mirrored in the bounded [`QuickDropTransferTracker`] for lock-atomic local access).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedQuickDropTransfer {
    pub transfer_id: String,
    pub target_device_id: ObjectId,
    pub target_owner_user_id: ObjectId,
    pub sender_user_id: ObjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_device_id: Option<ObjectId>,
    #[serde(default)]
    pub cross_account: bool,
    #[serde(default)]
    pub superadmin_auto_accept: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_label: Option<String>,
    pub kind: String,
    #[serde(default)]
    pub payload_mode: String,
    pub status: String,
    pub bytes_sent: u64,
    pub bytes_total: u64,
    #[serde(default)]
    pub received_chunks: std::collections::BTreeSet<u32>,
    #[serde(default, deserialize_with = "deserialize_pending_chunks_map")]
    pub pending_chunks: std::collections::BTreeMap<u32, PendingQuickDropChunk>,
    #[serde(default)]
    pub generation: i64,
    #[serde(default)]
    pub version: i64,
    pub error: Option<String>,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QuickDropMirrorSnapshot {
    pub generation: i64,
    pub version: i64,
    pub seq: u64,
    pub pg_authoritative: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QuickDropAbsenceWatermark {
    generation: i64,
    version: i64,
    /// Monotonic tracker sequence when authoritative PG absence was recorded.
    /// Used both for bounded LRU eviction and fencing earlier-started unlocked PG reads.
    seq: u64,
}

#[derive(Debug, Default)]
pub(crate) struct QuickDropTransferTracker {
    entries: std::collections::HashMap<String, TrackedQuickDropTransfer>,
    pg_authoritative: std::collections::HashSet<String>,
    entry_seqs: std::collections::HashMap<String, u64>,
    absence_watermarks: std::collections::HashMap<String, QuickDropAbsenceWatermark>,
    /// Monotonic high-water sequence floor across all evicted absence watermarks so even
    /// after `QUICK_DROP_MAX_ABSENCE_WATERMARKS` (4,096) newer absences evict a specific
    /// transfer's watermark, an earlier-started delayed PG read/commit (`op_seq < floor`)
    /// can NEVER resurrect an invalidated entry (R5-P1-04).
    evicted_absence_seq_floor: u64,
    next_seq: u64,
    #[cfg(test)]
    next_local_generation: i64,
}

impl QuickDropTransferTracker {
    pub(crate) fn prune(&mut self, now_ms: i64) {
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.updated_at_ms) <= QUICK_DROP_TRACK_TTL_MS);
        self.pg_authoritative
            .retain(|k| self.entries.contains_key(k));
        self.entry_seqs.retain(|k, _| self.entries.contains_key(k));
        while self.entries.len() > QUICK_DROP_MAX_TRACKED {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.updated_at_ms)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    self.entries.remove(&k);
                    self.pg_authoritative.remove(&k);
                    self.entry_seqs.remove(&k);
                }
                None => break,
            }
        }
    }

    pub(crate) fn upsert(&mut self, rec: TrackedQuickDropTransfer, now_ms: i64) {
        self.prune(now_ms);
        if self.entries.len() >= QUICK_DROP_MAX_TRACKED
            && !self.entries.contains_key(&rec.transfer_id)
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.updated_at_ms)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
            self.pg_authoritative.remove(&oldest_key);
            self.entry_seqs.remove(&oldest_key);
        }
        self.pg_authoritative.remove(&rec.transfer_id);
        self.next_seq = self.next_seq.saturating_add(1);
        self.entry_seqs
            .insert(rec.transfer_id.clone(), self.next_seq);
        self.entries.insert(rec.transfer_id.clone(), rec);
    }

    fn record_absence_watermark(&mut self, transfer_id: &str, generation: i64, version: i64) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if let Some(existing) = self.absence_watermarks.get_mut(transfer_id) {
            if (generation, version) > (existing.generation, existing.version) {
                existing.generation = generation;
                existing.version = version;
            }
            existing.seq = seq;
            return;
        }
        while self.absence_watermarks.len() >= QUICK_DROP_MAX_ABSENCE_WATERMARKS {
            let oldest_key = self
                .absence_watermarks
                .iter()
                .min_by_key(|(_, wm)| wm.seq)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    if let Some(evicted) = self.absence_watermarks.remove(&k) {
                        self.evicted_absence_seq_floor =
                            self.evicted_absence_seq_floor.max(evicted.seq);
                    }
                }
                None => break,
            }
        }
        self.absence_watermarks.insert(
            transfer_id.to_string(),
            QuickDropAbsenceWatermark {
                generation,
                version,
                seq,
            },
        );
    }

    /// Mirror an authoritative PostgreSQL row into the local tracker ordered strictly by
    /// immutable transfer `(generation, version)` with zero timestamp heuristics.
    /// Non-PG local entries are always superseded unconditionally; authoritative PG entries
    /// are replaced only when `(incoming.generation, incoming.version) > (existing.generation, existing.version)`.
    /// Incoming snapshots at or below an authoritative absence watermark are ignored so a
    /// delayed PG read can never resurrect an evicted/deleted transfer, while any strictly
    /// newer `(generation, version)` supersedes and clears the watermark.
    pub(crate) fn mirror_from_pg(&mut self, committed: TrackedQuickDropTransfer, now_ms: i64) {
        self.prune(now_ms);
        if now_ms.saturating_sub(committed.updated_at_ms) > QUICK_DROP_TRACK_TTL_MS {
            return;
        }
        let tid = committed.transfer_id.clone();
        if let Some(wm) = self.absence_watermarks.get(&tid)
            && (committed.generation, committed.version) <= (wm.generation, wm.version)
        {
            return;
        }
        let keep_existing = self.pg_authoritative.contains(&tid)
            && self.entries.get(&tid).is_some_and(|cur| {
                (committed.generation, committed.version) <= (cur.generation, cur.version)
            });
        if keep_existing {
            return;
        }
        self.upsert(committed, now_ms);
        self.pg_authoritative.insert(tid.clone());
        self.absence_watermarks.remove(&tid);
    }

    /// Mirror an unlocked PostgreSQL read (or pre-commit-sequenced PG transaction) while
    /// fencing against BOTH resident per-transfer absence watermarks AND the global evicted
    /// watermark sequence floor (`read_seq < evicted_absence_seq_floor`) so delayed reads
    /// can NEVER resurrect an invalidated entry even after >4,096 newer absences evict its
    /// specific watermark (R5-P1-04).
    pub(crate) fn mirror_from_pg_read(
        &mut self,
        committed: TrackedQuickDropTransfer,
        now_ms: i64,
        read_seq: u64,
    ) {
        self.prune(now_ms);
        if read_seq < self.evicted_absence_seq_floor {
            return;
        }
        if let Some(wm) = self.absence_watermarks.get(&committed.transfer_id)
            && ((committed.generation, committed.version) <= (wm.generation, wm.version)
                || read_seq < wm.seq)
        {
            return;
        }
        self.mirror_from_pg(committed, now_ms);
    }

    pub(crate) fn current_seq(&self) -> u64 {
        self.next_seq
    }

    /// Capture the local mirror's `(generation, version, seq)` token before a PostgreSQL
    /// lookup so an authoritative `None` result can race-safely invalidate stale entries
    /// without clobbering a concurrent newer transfer instance or version.
    pub(crate) fn snapshot_entry(&self, transfer_id: &str) -> Option<QuickDropMirrorSnapshot> {
        self.entries.get(transfer_id).map(|cur| QuickDropMirrorSnapshot {
            generation: cur.generation,
            version: cur.version,
            seq: self.entry_seqs.get(transfer_id).copied().unwrap_or(0),
            pg_authoritative: self.pg_authoritative.contains(transfer_id),
        })
    }

    /// Capture both the per-entry mirror snapshot and the current global tracker sequence
    /// prior to an unlocked PostgreSQL read.
    pub(crate) fn snapshot_entry_with_seq(
        &self,
        transfer_id: &str,
    ) -> (Option<QuickDropMirrorSnapshot>, u64) {
        (self.snapshot_entry(transfer_id), self.next_seq)
    }

    /// Race-safely remove a local mirror entry after PostgreSQL authoritatively returned
    /// `None` (absent/expired), ONLY if no newer `(generation, version)` or local update
    /// has arrived since `snapshot` was captured prior to the PG read, and record a bounded
    /// high-water absence tombstone so delayed PG reads can never resurrect the evicted entry.
    pub(crate) fn invalidate_on_pg_absence(
        &mut self,
        transfer_id: &str,
        snapshot: Option<QuickDropMirrorSnapshot>,
        now_ms: i64,
    ) -> bool {
        self.prune(now_ms);
        let Some(snap) = snapshot else {
            // Even when the mirror was empty prior to the PG read, record a sequence-only
            // absence tombstone if no live entry has arrived in the meantime so an earlier-
            // started unlocked PG read cannot resurrect a deleted row into the empty mirror.
            if !self.entries.contains_key(transfer_id) {
                self.record_absence_watermark(transfer_id, 0, 0);
            }
            return false;
        };
        let Some(cur) = self.entries.get(transfer_id) else {
            // Once an authoritative PG generation is absent (deleted/expired), PostgreSQL
            // assigns strictly greater generations (`>= gen + 1`) on reuse, so tombstoning
            // `(snap.generation, i64::MAX)` blocks delayed reads of any version of `snap.generation`.
            if snap.pg_authoritative {
                self.record_absence_watermark(transfer_id, snap.generation, i64::MAX);
            }
            return false;
        };
        let cur_pg = self.pg_authoritative.contains(transfer_id);
        let cur_seq = self.entry_seqs.get(transfer_id).copied().unwrap_or(0);
        let cur_tuple = (cur.generation, cur.version);
        let snap_tuple = (snap.generation, snap.version);
        let should_remove = if cur_pg {
            snap.pg_authoritative && cur_tuple <= snap_tuple
        } else {
            !snap.pg_authoritative && cur_seq == snap.seq
        };
        if should_remove {
            self.entries.remove(transfer_id);
            self.pg_authoritative.remove(transfer_id);
            self.entry_seqs.remove(transfer_id);
            if snap.pg_authoritative {
                let absent_gen = cur_tuple.0.max(snap_tuple.0);
                self.record_absence_watermark(transfer_id, absent_gen, i64::MAX);
            }
            return true;
        }
        false
    }

    /// Race-safely invalidate a PG-authoritative local mirror entry when Phase 2 observes
    /// authoritative absence for `(generation, version)`, never removing newer generations
    /// or newer versions, and record an absence tombstone preventing delayed resurrection.
    pub(crate) fn invalidate_pg_at_most(
        &mut self,
        transfer_id: &str,
        generation: i64,
        version: i64,
        now_ms: i64,
    ) -> bool {
        self.prune(now_ms);
        if let Some(cur) = self.entries.get(transfer_id) {
            if !self.pg_authoritative.contains(transfer_id) {
                return false;
            }
            let cur_tuple = (cur.generation, cur.version);
            if cur_tuple <= (generation, version) {
                self.entries.remove(transfer_id);
                self.pg_authoritative.remove(transfer_id);
                self.entry_seqs.remove(transfer_id);
                let absent_gen = generation.max(cur_tuple.0);
                self.record_absence_watermark(transfer_id, absent_gen, i64::MAX);
                return true;
            }
            return false;
        }
        self.record_absence_watermark(transfer_id, generation, i64::MAX);
        false
    }

    /// Perform an atomic in-lock read-modify-write against the tracker so concurrent
    /// chunks never lose progress and earlier requests never overwrite later terminal
    /// transitions (`cancelled`/`rejected`/`completed`/`failed`).
    pub(crate) fn update_transfer_atomic<R, F>(
        &mut self,
        transfer_id: &str,
        now_ms: i64,
        f: F,
    ) -> R
    where
        F: FnOnce(Option<&mut TrackedQuickDropTransfer>) -> (Option<TrackedQuickDropTransfer>, R),
    {
        self.prune(now_ms);
        let (to_insert, out) = if let Some(existing) = self.entries.get_mut(transfer_id) {
            self.pg_authoritative.remove(transfer_id);
            self.next_seq = self.next_seq.saturating_add(1);
            self.entry_seqs
                .insert(transfer_id.to_string(), self.next_seq);
            f(Some(existing))
        } else {
            f(None)
        };
        if let Some(rec) = to_insert {
            self.upsert(rec, now_ms);
        }
        out
    }

    /// Apply a validated [`QuickDropTransition`] atomically under the tracker lock.
    #[cfg(test)]
    pub(crate) fn apply_transition_atomic(
        &mut self,
        transition: &QuickDropTransition,
    ) -> Result<TrackedQuickDropTransfer, ApiError> {
        let tid = transition.transfer_id().to_string();
        let now_ms = transition.now_ms();
        let mut next_gen = self.next_local_generation;
        let result = self.update_transfer_atomic(&tid, now_ms, |existing| {
            match apply_quick_drop_transition(existing, transition) {
                Ok((mut rec, is_new)) => {
                    if is_new {
                        next_gen = next_gen.saturating_add(1);
                        rec.generation = next_gen;
                        (Some(rec.clone()), Ok(rec))
                    } else {
                        (None, Ok(rec))
                    }
                }
                Err(e) => (None, Err(e)),
            }
        });
        self.next_local_generation = next_gen;
        result
    }

    #[cfg(test)]
    pub(crate) fn get(&mut self, transfer_id: &str, now_ms: i64) -> Option<TrackedQuickDropTransfer> {
        self.prune(now_ms);
        self.entries.get(transfer_id).cloned()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn can_access(
        rec: &TrackedQuickDropTransfer,
        caller_user_id: ObjectId,
        caller_device_id: Option<ObjectId>,
        is_superadmin: bool,
    ) -> bool {
        Self::can_access_checked(
            rec,
            caller_user_id,
            caller_device_id,
            false,
            is_superadmin,
            false,
        )
    }

    pub(crate) fn can_access_checked(
        rec: &TrackedQuickDropTransfer,
        caller_user_id: ObjectId,
        caller_device_id: Option<ObjectId>,
        is_agent_token: bool,
        is_platform_admin_user: bool,
        is_superadmin_device: bool,
    ) -> bool {
        if is_platform_admin_user {
            return true;
        }
        if caller_device_id == Some(rec.target_device_id) {
            return true;
        }
        if is_agent_token {
            if rec.sender_user_id == caller_user_id {
                let origin_ok = match rec.origin_device_id {
                    Some(origin) => caller_device_id == Some(origin),
                    None => !rec.superadmin_auto_accept,
                };
                let superadmin_ok = !rec.superadmin_auto_accept || is_superadmin_device;
                return origin_ok && superadmin_ok;
            }
            return false;
        }
        rec.sender_user_id == caller_user_id || rec.target_owner_user_id == caller_user_id
    }
}

#[derive(Debug, Clone)]
pub(crate) enum QuickDropTransition {
    Offer {
        transfer_id: String,
        target_device_id: ObjectId,
        target_owner_user_id: ObjectId,
        sender_user_id: ObjectId,
        kind: String,
        bytes_total: u64,
        inline_decoded_len: Option<usize>,
        is_chunked: bool,
        requires_receiver_consent: bool,
        delivered: bool,
        error: Option<String>,
        now_ms: i64,
    },
    Chunk {
        transfer_id: String,
        target_device_id: ObjectId,
        decoded_len: u64,
        bytes_total: u64,
        chunk_index: Option<u32>,
        total_chunks: Option<u32>,
        offset: Option<u64>,
        delivered: bool,
        error: Option<String>,
        now_ms: i64,
    },
    Accept {
        transfer_id: String,
        target_device_id: ObjectId,
        delivered: bool,
        error: Option<String>,
        now_ms: i64,
    },
    Reject {
        transfer_id: String,
        target_device_id: ObjectId,
        target_owner_user_id: ObjectId,
        sender_user_id: ObjectId,
        kind: String,
        bytes_total: u64,
        error: Option<String>,
        now_ms: i64,
    },
    Cancel {
        transfer_id: String,
        target_device_id: ObjectId,
        target_owner_user_id: ObjectId,
        sender_user_id: ObjectId,
        kind: String,
        bytes_total: u64,
        error: Option<String>,
        now_ms: i64,
    },
    Status {
        transfer_id: String,
        target_device_id: Option<ObjectId>,
        next_status: &'static str,
        bytes_sent: Option<u64>,
        bytes_total: u64,
        actor: QuickDropStatusActor,
        error: Option<String>,
        now_ms: i64,
    },
}

impl QuickDropTransition {
    fn transfer_id(&self) -> &str {
        match self {
            Self::Offer { transfer_id, .. }
            | Self::Chunk { transfer_id, .. }
            | Self::Accept { transfer_id, .. }
            | Self::Reject { transfer_id, .. }
            | Self::Cancel { transfer_id, .. }
            | Self::Status { transfer_id, .. } => transfer_id,
        }
    }

    fn now_ms(&self) -> i64 {
        match self {
            Self::Offer { now_ms, .. }
            | Self::Chunk { now_ms, .. }
            | Self::Accept { now_ms, .. }
            | Self::Reject { now_ms, .. }
            | Self::Cancel { now_ms, .. }
            | Self::Status { now_ms, .. } => *now_ms,
        }
    }
}

fn pending_chunks_total_bytes(
    pending: &std::collections::BTreeMap<u32, PendingQuickDropChunk>,
) -> Result<u64, ApiError> {
    pending.values().try_fold(0u64, |acc, entry| {
        acc.checked_add(entry.bytes)
            .ok_or_else(|| ApiError::Conflict("Quick Drop byte counter overflow".into()))
    })
}

/// Remove all expired in-flight chunk reservations (`expires_at_ms <= now_ms`) from a
/// transfer record. Always invoked under the per-transfer row lock prior to reservation,
/// status/completion validation, and Phase 2 finalization/reconciliation.
fn reap_expired_pending_chunks(rec: &mut TrackedQuickDropTransfer, now_ms: i64) -> usize {
    let before = rec.pending_chunks.len();
    rec.pending_chunks
        .retain(|_, entry| entry.expires_at_ms > now_ms);
    before.saturating_sub(rec.pending_chunks.len())
}

fn offer_payload_mode(
    inline_decoded_len: Option<usize>,
    is_chunked: bool,
    bytes_total: u64,
) -> &'static str {
    if inline_decoded_len.is_some() || (!is_chunked && bytes_total == 0) {
        "inline"
    } else {
        "chunked"
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_offer_transition(
    existing: Option<&TrackedQuickDropTransfer>,
    target_device_id: ObjectId,
    sender_user_id: ObjectId,
    kind: &str,
    bytes_total: u64,
    inline_decoded_len: Option<usize>,
    is_chunked: bool,
    requires_receiver_consent: bool,
    delivered: bool,
    error: Option<&str>,
) -> Result<(&'static str, u64, &'static str), ApiError> {
    if bytes_total > QUICK_DROP_MAX_FILE_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Quick Drop size {bytes_total} exceeds 512 MiB ceiling"
        )));
    }
    if let Some(dec) = inline_decoded_len {
        if is_chunked {
            return Err(ApiError::BadRequest(
                "Quick Drop offer cannot be both chunked and inline".into(),
            ));
        }
        if bytes_total != dec as u64 {
            return Err(ApiError::BadRequest(format!(
                "Quick Drop offer bytes_total ({bytes_total}) must equal inline_content_b64 decoded size ({dec})"
            )));
        }
        if kind == "text" && dec == 0 {
            return Err(ApiError::BadRequest(
                "Quick Drop text offer must not be empty".into(),
            ));
        }
    } else {
        if is_chunked && bytes_total == 0 {
            return Err(ApiError::BadRequest(
                "Quick Drop chunked offer requires bytes_total > 0".into(),
            ));
        }
        if kind == "text" && bytes_total == 0 {
            return Err(ApiError::BadRequest(
                "Quick Drop text offer requires non-empty payload".into(),
            ));
        }
    }
    let incoming_mode = offer_payload_mode(inline_decoded_len, is_chunked, bytes_total);
    let (target_status, offer_bytes_sent) = if !delivered {
        if error.is_some() {
            ("failed", 0)
        } else {
            ("queued", 0)
        }
    } else if requires_receiver_consent {
        // Inline payload bytes (if any) are decoded and dispatched with the offer.
        ("awaiting_accept", inline_decoded_len.unwrap_or(0) as u64)
    } else if is_chunked || inline_decoded_len.is_none() {
        ("sending", 0)
    } else {
        // Single-shot inline payload dispatched: stay in `sending` until
        // receiver explicitly confirms `completed` (never prematurely completed).
        ("sending", inline_decoded_len.unwrap_or(0) as u64)
    };
    if let Some(cur) = existing {
        if is_terminal_quick_drop_status(&cur.status) {
            return Err(ApiError::Conflict(format!(
                "Quick Drop transfer is already in terminal state `{}`",
                cur.status
            )));
        }
        if cur.target_device_id != target_device_id || cur.sender_user_id != sender_user_id {
            return Err(ApiError::Forbidden(
                "Quick Drop transfer_id already belongs to another transfer".into(),
            ));
        }
        if cur.bytes_total != bytes_total {
            return Err(ApiError::BadRequest(format!(
                "Quick Drop offer bytes_total ({bytes_total}) does not match existing transfer bytes_total ({})",
                cur.bytes_total
            )));
        }
        if !cur.payload_mode.is_empty() && cur.payload_mode != incoming_mode {
            return Err(ApiError::Conflict(format!(
                "Quick Drop transfer payload mode is immutable (`{}` cannot switch to `{incoming_mode}`)",
                cur.payload_mode
            )));
        }
        if inline_decoded_len.is_some()
            && (cur.payload_mode == "chunked"
                || !cur.pending_chunks.is_empty()
                || !cur.received_chunks.is_empty()
                || cur.bytes_sent > 0)
        {
            return Err(ApiError::Conflict(
                "Quick Drop inline offer is not allowed on a chunked transfer or a transfer with existing/pending bytes".into(),
            ));
        }
        if !allowed_status_transition(&cur.status, target_status) {
            return Err(ApiError::BadRequest(format!(
                "Invalid Quick Drop offer transition `{}` -> `{target_status}`",
                cur.status
            )));
        }
    }
    Ok((target_status, offer_bytes_sent, incoming_mode))
}

fn validate_chunk_transition(
    existing: Option<&TrackedQuickDropTransfer>,
    target_device_id: ObjectId,
    decoded_len: u64,
    bytes_total: u64,
    chunk_index: Option<u32>,
    total_chunks: Option<u32>,
    offset: Option<u64>,
) -> Result<(u32, u64), ApiError> {
    let Some(idx) = chunk_index else {
        return Err(ApiError::BadRequest(
            "chunk_index is required for Quick Drop action `chunk`".into(),
        ));
    };
    if let Some(total) = total_chunks
        && (total == 0 || idx >= total)
    {
        return Err(ApiError::BadRequest(format!(
            "Quick Drop chunk_index {idx} out of range for total_chunks {total}"
        )));
    }
    if decoded_len == 0 {
        return Err(ApiError::BadRequest(
            "Quick Drop chunk payload must not be empty".into(),
        ));
    }
    let Some(cur) = existing else {
        return Err(ApiError::NotFound(
            "Quick Drop transfer not found; submit an offer before sending chunks".into(),
        ));
    };
    if is_terminal_quick_drop_status(&cur.status) {
        return Err(ApiError::Conflict(format!(
            "Quick Drop transfer is already in terminal state `{}`",
            cur.status
        )));
    }
    if cur.target_device_id != target_device_id {
        return Err(ApiError::Forbidden(
            "target_device_id does not match tracked transfer".into(),
        ));
    }
    // Fail-closed cross-account gate: transfers awaiting manual recipient confirmation
    // (or any ordinary cross-account transfer not yet in `sending`) CANNOT accept chunks.
    if cur.status == "awaiting_accept"
        || (cur.cross_account && !cur.superadmin_auto_accept && cur.status != "sending")
    {
        return Err(ApiError::Conflict(
            "Cross-account Quick Drop requires explicit recipient acceptance before sending chunks"
                .into(),
        ));
    }
    if cur.bytes_total == 0 {
        return Err(ApiError::BadRequest(
            "Quick Drop chunks are not allowed when bytes_total is 0".into(),
        ));
    }
    if cur.payload_mode == "inline"
        || (cur.payload_mode.is_empty() && cur.bytes_sent > 0 && cur.received_chunks.is_empty())
    {
        return Err(ApiError::Conflict(
            "Quick Drop chunks are not allowed on an inline transfer".into(),
        ));
    }
    if bytes_total > 0 && bytes_total != cur.bytes_total {
        return Err(ApiError::BadRequest(format!(
            "Quick Drop chunk bytes_total ({bytes_total}) does not match transfer bytes_total ({})",
            cur.bytes_total
        )));
    }
    if cur.received_chunks.contains(&idx) || cur.pending_chunks.contains_key(&idx) {
        return Err(ApiError::Conflict(format!(
            "Duplicate Quick Drop chunk_index {idx}"
        )));
    }
    if cur
        .received_chunks
        .len()
        .saturating_add(cur.pending_chunks.len())
        >= QUICK_DROP_MAX_TRACKED_CHUNKS
    {
        return Err(ApiError::BadRequest(
            "Quick Drop chunk count exceeds tracked limit".into(),
        ));
    }
    let pending_total = pending_chunks_total_bytes(&cur.pending_chunks)?;
    let projected_total = cur
        .bytes_sent
        .checked_add(pending_total)
        .and_then(|v| v.checked_add(decoded_len))
        .ok_or_else(|| ApiError::Conflict("Quick Drop byte counter overflow".into()))?;
    if projected_total > cur.bytes_total {
        return Err(ApiError::Conflict(format!(
            "Quick Drop chunk ({decoded_len} bytes) would overflow bytes_total ({})",
            cur.bytes_total
        )));
    }
    if let Some(off) = offset {
        let end = off.checked_add(decoded_len).ok_or_else(|| {
            ApiError::BadRequest("Quick Drop chunk offset overflow".into())
        })?;
        if end > cur.bytes_total {
            return Err(ApiError::BadRequest(format!(
                "Quick Drop chunk offset+len ({end}) exceeds bytes_total ({})",
                cur.bytes_total
            )));
        }
    }
    let next_sent = cur
        .bytes_sent
        .checked_add(decoded_len)
        .ok_or_else(|| ApiError::Conflict("Quick Drop byte counter overflow".into()))?;
    Ok((idx, next_sent))
}

fn validate_accept_transition(
    existing: Option<&TrackedQuickDropTransfer>,
    target_device_id: ObjectId,
    delivered: bool,
) -> Result<(), ApiError> {
    let Some(cur) = existing else {
        return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
    };
    if is_terminal_quick_drop_status(&cur.status) {
        return Err(ApiError::Conflict(format!(
            "Quick Drop transfer is already in terminal state `{}`",
            cur.status
        )));
    }
    if cur.target_device_id != target_device_id {
        return Err(ApiError::Forbidden(
            "target_device_id does not match tracked transfer".into(),
        ));
    }
    if delivered && !allowed_status_transition(&cur.status, "sending") {
        return Err(ApiError::BadRequest(format!(
            "Invalid Quick Drop accept transition `{}` -> `sending`",
            cur.status
        )));
    }
    Ok(())
}

/// Pure atomic state-machine transition shared by BOTH the PostgreSQL row-locked
/// transaction and the local mutex tracker. Returns `(updated_record, inserted_new)`.
///
/// Enforces:
/// 1. Strict terminal-state monotonicity (`completed | failed | rejected | cancelled`)
///    and an explicit forward-only non-terminal transition matrix (`allowed_status_transition`).
/// 2. Server-authoritative decoded byte accounting (`bytes_sent <= bytes_total` unconditionally),
///    mandatory explicit `chunk_index` + positive `bytes_total` for chunks, duplicate rejection
///    across both confirmed `received_chunks` and in-flight `pending_chunks`, and strict HTTP 400
///    rejection of client-supplied `bytes_sent` mismatches.
/// 3. Receiver-confirmed completion requiring a receiver actor, zero pending chunks, and exact
///    authoritative byte parity (`bytes_sent == bytes_total`), enforced BEFORE any same-terminal
///    idempotent return.
pub(crate) fn apply_quick_drop_transition(
    mut existing: Option<&mut TrackedQuickDropTransfer>,
    transition: &QuickDropTransition,
) -> Result<(TrackedQuickDropTransfer, bool), ApiError> {
    if let Some(cur) = existing.as_deref_mut() {
        reap_expired_pending_chunks(cur, transition.now_ms());
    }
    match transition {
        QuickDropTransition::Offer {
            transfer_id,
            target_device_id,
            target_owner_user_id,
            sender_user_id,
            kind,
            bytes_total,
            inline_decoded_len,
            is_chunked,
            requires_receiver_consent,
            delivered,
            error,
            now_ms,
        } => {
            let (target_status, offer_bytes_sent, incoming_mode) = validate_offer_transition(
                existing.as_deref(),
                *target_device_id,
                *sender_user_id,
                kind,
                *bytes_total,
                *inline_decoded_len,
                *is_chunked,
                *requires_receiver_consent,
                *delivered,
                error.as_deref(),
            )?;
            if let Some(cur) = existing {
                if !*delivered && error.is_some() {
                    cur.status = "failed".to_string();
                    cur.pending_chunks.clear();
                    cur.error = error.clone();
                } else if *delivered && cur.status == "queued" {
                    let next_sent = cur
                        .bytes_sent
                        .checked_add(offer_bytes_sent)
                        .ok_or_else(|| ApiError::Conflict("Quick Drop byte counter overflow".into()))?;
                    if next_sent > cur.bytes_total {
                        return Err(ApiError::Conflict(format!(
                            "Quick Drop offer byte accounting overflow ({next_sent} > {})",
                            cur.bytes_total
                        )));
                    }
                    if cur.payload_mode.is_empty() {
                        cur.payload_mode = incoming_mode.to_string();
                    }
                    cur.status = target_status.to_string();
                    cur.bytes_sent = next_sent;
                    if error.is_none() {
                        cur.error = None;
                    }
                }
                cur.version = cur.version.saturating_add(1);
                cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
                return Ok((cur.clone(), false));
            }
            let cross_account = *sender_user_id != *target_owner_user_id;
            let superadmin_auto_accept = cross_account && !*requires_receiver_consent;
            let rec = TrackedQuickDropTransfer {
                transfer_id: transfer_id.clone(),
                target_device_id: *target_device_id,
                target_owner_user_id: *target_owner_user_id,
                sender_user_id: *sender_user_id,
                origin_device_id: None,
                cross_account,
                superadmin_auto_accept,
                sender_label: None,
                kind: kind.clone(),
                payload_mode: incoming_mode.to_string(),
                status: target_status.to_string(),
                bytes_sent: offer_bytes_sent,
                bytes_total: *bytes_total,
                received_chunks: std::collections::BTreeSet::new(),
                pending_chunks: std::collections::BTreeMap::new(),
                generation: 1,
                version: 1,
                error: error.clone(),
                updated_at_ms: *now_ms,
            };
            Ok((rec, true))
        }
        QuickDropTransition::Chunk {
            transfer_id: _,
            target_device_id,
            decoded_len,
            bytes_total,
            chunk_index,
            total_chunks,
            offset,
            delivered,
            error,
            now_ms,
        } => {
            let (idx, next_sent) = validate_chunk_transition(
                existing.as_deref(),
                *target_device_id,
                *decoded_len,
                *bytes_total,
                *chunk_index,
                *total_chunks,
                *offset,
            )?;
            let cur = existing.expect("validated existing transfer for chunk");
            if !*delivered {
                cur.status = "failed".to_string();
                cur.pending_chunks.clear();
                cur.error = error
                    .clone()
                    .or_else(|| Some("Target device unreachable for chunk delivery".into()));
                cur.version = cur.version.saturating_add(1);
                cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
                return Ok((cur.clone(), false));
            }
            if cur.payload_mode.is_empty() {
                cur.payload_mode = "chunked".to_string();
            }
            cur.received_chunks.insert(idx);
            cur.bytes_sent = next_sent;
            // NEVER mark chunked transfer `completed` merely from chunk_index/bytes_sent:
            // keep `awaiting_accept` or `sending` until receiver explicitly confirms `completed`.
            if cur.status == "queued" {
                cur.status = "sending".to_string();
            }
            if error.is_some() {
                cur.error = error.clone();
            }
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
            Ok((cur.clone(), false))
        }
        QuickDropTransition::Accept {
            transfer_id: _,
            target_device_id,
            delivered,
            error,
            now_ms,
        } => {
            validate_accept_transition(existing.as_deref(), *target_device_id, *delivered)?;
            let cur = existing.expect("validated existing transfer for accept");
            if *delivered {
                cur.status = "sending".to_string();
                if error.is_none() {
                    cur.error = None;
                }
            } else if error.is_some() {
                cur.error = error.clone();
            }
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
            Ok((cur.clone(), false))
        }
        QuickDropTransition::Reject {
            transfer_id,
            target_device_id,
            target_owner_user_id,
            sender_user_id,
            kind,
            bytes_total,
            error,
            now_ms,
        } => {
            if let Some(cur) = existing {
                if is_terminal_quick_drop_status(&cur.status) {
                    if cur.status == "rejected" {
                        return Ok((cur.clone(), false));
                    }
                    return Err(ApiError::Conflict(format!(
                        "Quick Drop transfer is already in terminal state `{}`",
                        cur.status
                    )));
                }
                cur.status = "rejected".to_string();
                cur.pending_chunks.clear();
                if error.is_some() {
                    cur.error = error.clone();
                }
                cur.version = cur.version.saturating_add(1);
                cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
                return Ok((cur.clone(), false));
            }
            let rec = TrackedQuickDropTransfer {
                transfer_id: transfer_id.clone(),
                target_device_id: *target_device_id,
                target_owner_user_id: *target_owner_user_id,
                sender_user_id: *sender_user_id,
                origin_device_id: None,
                cross_account: *sender_user_id != *target_owner_user_id,
                superadmin_auto_accept: false,
                sender_label: None,
                kind: kind.clone(),
                payload_mode: String::new(),
                status: "rejected".to_string(),
                bytes_sent: 0,
                bytes_total: *bytes_total,
                received_chunks: std::collections::BTreeSet::new(),
                pending_chunks: std::collections::BTreeMap::new(),
                generation: 1,
                version: 1,
                error: error.clone(),
                updated_at_ms: *now_ms,
            };
            Ok((rec, true))
        }
        QuickDropTransition::Cancel {
            transfer_id,
            target_device_id,
            target_owner_user_id,
            sender_user_id,
            kind,
            bytes_total,
            error,
            now_ms,
        } => {
            if let Some(cur) = existing {
                if is_terminal_quick_drop_status(&cur.status) {
                    if cur.status == "cancelled" {
                        return Ok((cur.clone(), false));
                    }
                    return Err(ApiError::Conflict(format!(
                        "Quick Drop transfer is already in terminal state `{}`",
                        cur.status
                    )));
                }
                cur.status = "cancelled".to_string();
                cur.pending_chunks.clear();
                if error.is_some() {
                    cur.error = error.clone();
                }
                cur.version = cur.version.saturating_add(1);
                cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
                return Ok((cur.clone(), false));
            }
            let rec = TrackedQuickDropTransfer {
                transfer_id: transfer_id.clone(),
                target_device_id: *target_device_id,
                target_owner_user_id: *target_owner_user_id,
                sender_user_id: *sender_user_id,
                origin_device_id: None,
                cross_account: *sender_user_id != *target_owner_user_id,
                superadmin_auto_accept: false,
                sender_label: None,
                kind: kind.clone(),
                payload_mode: String::new(),
                status: "cancelled".to_string(),
                bytes_sent: 0,
                bytes_total: *bytes_total,
                received_chunks: std::collections::BTreeSet::new(),
                pending_chunks: std::collections::BTreeMap::new(),
                generation: 1,
                version: 1,
                error: error.clone(),
                updated_at_ms: *now_ms,
            };
            Ok((rec, true))
        }
        QuickDropTransition::Status {
            transfer_id: _,
            target_device_id,
            next_status,
            bytes_sent,
            bytes_total,
            actor,
            error,
            now_ms,
        } => {
            let Some(cur) = existing else {
                return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
            };
            match target_device_id {
                Some(expected) if cur.target_device_id != *expected => {
                    return Err(ApiError::Forbidden(
                        "target_device_id does not match tracked transfer".into(),
                    ));
                }
                None if !matches!(actor, QuickDropStatusActor::ReceiverSignal) => {
                    return Err(ApiError::Forbidden(
                        "target_device_id is required for HTTP status updates".into(),
                    ));
                }
                _ => {}
            }
            if is_terminal_quick_drop_status(&cur.status) && cur.status != *next_status {
                return Err(ApiError::Conflict(format!(
                    "Quick Drop transfer is already in terminal state `{}`",
                    cur.status
                )));
            }
            if !is_terminal_quick_drop_status(&cur.status)
                && !allowed_status_transition(&cur.status, next_status)
            {
                return Err(ApiError::BadRequest(format!(
                    "Invalid Quick Drop status transition `{}` -> `{next_status}`",
                    cur.status
                )));
            }
            if *bytes_total > 0 && *bytes_total != cur.bytes_total {
                return Err(ApiError::BadRequest(format!(
                    "Reported bytes_total ({bytes_total}) does not match transfer bytes_total ({})",
                    cur.bytes_total
                )));
            }
            if let Some(reported) = *bytes_sent {
                if reported > cur.bytes_total {
                    return Err(ApiError::BadRequest(format!(
                        "Reported bytes_sent ({reported}) exceeds bytes_total ({})",
                        cur.bytes_total
                    )));
                }
                if reported != cur.bytes_sent {
                    return Err(ApiError::BadRequest(format!(
                        "Reported bytes_sent ({reported}) does not match authoritative decoded bytes ({})",
                        cur.bytes_sent
                    )));
                }
            }
            // Enforce receiver authorization for EVERY acceptance-granting or rejection
            // transition out of `awaiting_accept` under the transfer lock (preventing a
            // sender status update from bypassing cross-account manual confirmation!).
            if cur.status == "awaiting_accept"
                && matches!(*next_status, "sending" | "completed" | "rejected")
                && !actor.is_receiver(cur)
            {
                return Err(ApiError::Forbidden(
                    "Quick Drop acceptance or rejection requires receiver confirmation".into(),
                ));
            }
            // Enforce receiver authorization, zero pending chunks, and exact authoritative byte
            // parity for `"completed"` BEFORE returning on the same-terminal-status branch!
            if *next_status == "completed" {
                if !actor.is_receiver(cur) {
                    return Err(ApiError::Forbidden(
                        "Quick Drop completion requires receiver confirmation".into(),
                    ));
                }
                if !cur.pending_chunks.is_empty() {
                    return Err(ApiError::BadRequest(format!(
                        "Cannot complete Quick Drop transfer: {} chunk(s) still pending delivery confirmation",
                        cur.pending_chunks.len()
                    )));
                }
                if cur.bytes_sent != cur.bytes_total {
                    return Err(ApiError::BadRequest(format!(
                        "Cannot complete Quick Drop transfer: authoritative decoded bytes ({}) != bytes_total ({})",
                        cur.bytes_sent, cur.bytes_total
                    )));
                }
            }
            if is_terminal_quick_drop_status(&cur.status) {
                return Ok((cur.clone(), false));
            }
            // Authoritative `cur.bytes_sent` is strictly derived from confirmed server-decoded
            // payloads and is NEVER overridden or fabricated by status updates.
            cur.status = (*next_status).to_string();
            if is_terminal_quick_drop_status(&cur.status) {
                cur.pending_chunks.clear();
            }
            if error.is_some() {
                cur.error = error.clone();
            }
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
            Ok((cur.clone(), false))
        }
    }
}

struct Phase1ReservationOutcome {
    record: TrackedQuickDropTransfer,
    is_new: bool,
    reservation_id: String,
    reserved_chunk_index: Option<u32>,
    reserved_offer_target_status: Option<&'static str>,
    reserved_offer_inline_bytes: u64,
}

/// Pure Phase 1 pre-dispatch reservation state transform:
/// - `Chunk`: inserts `PendingQuickDropChunk { reservation_id, bytes, expires_at_ms }`
///   into `pending_chunks` and bumps `version` WITHOUT prematurely incrementing `bytes_sent`
///   or `received_chunks`.
/// - `Offer`: inserts `queued` (`bytes_sent = 0`, immutable `payload_mode`, `version = 1`)
///   or bumps `version` on existing non-terminal row WITHOUT prematurely committing
///   `sending`/`awaiting_accept` or inline bytes.
/// - `Accept`: validates and bumps `version` WITHOUT prematurely marking `sending`.
/// - `Reject` / `Cancel` / `Status`: commits directly via [`apply_quick_drop_transition`].
fn reserve_quick_drop_transition(
    mut existing: Option<&mut TrackedQuickDropTransfer>,
    transition: &QuickDropTransition,
) -> Result<Phase1ReservationOutcome, ApiError> {
    if let Some(cur) = existing.as_deref_mut() {
        reap_expired_pending_chunks(cur, transition.now_ms());
    }
    let reservation_id = ObjectId::new().to_hex();
    match transition {
        QuickDropTransition::Offer {
            transfer_id,
            target_device_id,
            target_owner_user_id,
            sender_user_id,
            kind,
            bytes_total,
            inline_decoded_len,
            is_chunked,
            requires_receiver_consent,
            delivered,
            error,
            now_ms,
        } => {
            let (target_status, offer_bytes_sent, incoming_mode) = validate_offer_transition(
                existing.as_deref(),
                *target_device_id,
                *sender_user_id,
                kind,
                *bytes_total,
                *inline_decoded_len,
                *is_chunked,
                *requires_receiver_consent,
                *delivered,
                error.as_deref(),
            )?;
            if let Some(cur) = existing {
                if cur.payload_mode.is_empty() {
                    cur.payload_mode = incoming_mode.to_string();
                }
                cur.version = cur.version.saturating_add(1);
                cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
                return Ok(Phase1ReservationOutcome {
                    record: cur.clone(),
                    is_new: false,
                    reservation_id,
                    reserved_chunk_index: None,
                    reserved_offer_target_status: Some(target_status),
                    reserved_offer_inline_bytes: offer_bytes_sent,
                });
            }
            let cross_account = *sender_user_id != *target_owner_user_id;
            let superadmin_auto_accept = cross_account && !*requires_receiver_consent;
            let rec = TrackedQuickDropTransfer {
                transfer_id: transfer_id.clone(),
                target_device_id: *target_device_id,
                target_owner_user_id: *target_owner_user_id,
                sender_user_id: *sender_user_id,
                origin_device_id: None,
                cross_account,
                superadmin_auto_accept,
                sender_label: None,
                kind: kind.clone(),
                payload_mode: incoming_mode.to_string(),
                status: "queued".to_string(),
                bytes_sent: 0,
                bytes_total: *bytes_total,
                received_chunks: std::collections::BTreeSet::new(),
                pending_chunks: std::collections::BTreeMap::new(),
                generation: 1,
                version: 1,
                error: None,
                updated_at_ms: *now_ms,
            };
            Ok(Phase1ReservationOutcome {
                record: rec,
                is_new: true,
                reservation_id,
                reserved_chunk_index: None,
                reserved_offer_target_status: Some(target_status),
                reserved_offer_inline_bytes: offer_bytes_sent,
            })
        }
        QuickDropTransition::Chunk {
            transfer_id: _,
            target_device_id,
            decoded_len,
            bytes_total,
            chunk_index,
            total_chunks,
            offset,
            delivered: _,
            error: _,
            now_ms,
        } => {
            let (idx, _) = validate_chunk_transition(
                existing.as_deref(),
                *target_device_id,
                *decoded_len,
                *bytes_total,
                *chunk_index,
                *total_chunks,
                *offset,
            )?;
            let cur = existing.expect("validated existing transfer for chunk reservation");
            if cur.payload_mode.is_empty() {
                cur.payload_mode = "chunked".to_string();
            }
            cur.pending_chunks.insert(
                idx,
                PendingQuickDropChunk {
                    reservation_id: reservation_id.clone(),
                    bytes: *decoded_len,
                    expires_at_ms: now_ms.saturating_add(QUICK_DROP_RESERVATION_TTL_MS),
                },
            );
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
            Ok(Phase1ReservationOutcome {
                record: cur.clone(),
                is_new: false,
                reservation_id,
                reserved_chunk_index: Some(idx),
                reserved_offer_target_status: None,
                reserved_offer_inline_bytes: 0,
            })
        }
        QuickDropTransition::Accept {
            transfer_id: _,
            target_device_id,
            delivered,
            error: _,
            now_ms,
        } => {
            validate_accept_transition(existing.as_deref(), *target_device_id, *delivered)?;
            let cur = existing.expect("validated existing transfer for accept reservation");
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(*now_ms);
            Ok(Phase1ReservationOutcome {
                record: cur.clone(),
                is_new: false,
                reservation_id,
                reserved_chunk_index: None,
                reserved_offer_target_status: None,
                reserved_offer_inline_bytes: 0,
            })
        }
        QuickDropTransition::Reject { .. }
        | QuickDropTransition::Cancel { .. }
        | QuickDropTransition::Status { .. } => {
            let (record, is_new) = apply_quick_drop_transition(existing, transition)?;
            Ok(Phase1ReservationOutcome {
                record,
                is_new,
                reservation_id,
                reserved_chunk_index: None,
                reserved_offer_target_status: None,
                reserved_offer_inline_bytes: 0,
            })
        }
    }
}

/// Truthful Quick Drop transport delivery outcome (never marks `cluster_routed = true`
/// when Redis publication failed or was unconfigured).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuickDropDeliveryOutcome {
    pub delivered_local: bool,
    pub cluster_routed: bool,
    pub delivered: bool,
    pub delivery_status: &'static str,
    pub publish_error: Option<String>,
}

pub(crate) fn resolve_quick_drop_delivery(
    delivered_local: bool,
    cluster_publish: Result<bool, String>,
) -> QuickDropDeliveryOutcome {
    if delivered_local {
        return QuickDropDeliveryOutcome {
            delivered_local: true,
            cluster_routed: false,
            delivered: true,
            delivery_status: "delivered_local",
            publish_error: None,
        };
    }
    match cluster_publish {
        Ok(true) => QuickDropDeliveryOutcome {
            delivered_local: false,
            cluster_routed: true,
            delivered: true,
            delivery_status: "routed_cluster",
            publish_error: None,
        },
        Ok(false) => QuickDropDeliveryOutcome {
            delivered_local: false,
            cluster_routed: false,
            delivered: false,
            delivery_status: "offline",
            publish_error: None,
        },
        Err(err) => QuickDropDeliveryOutcome {
            delivered_local: false,
            cluster_routed: false,
            delivered: false,
            delivery_status: "publish_failed",
            publish_error: Some(err),
        },
    }
}

/// Ensure PostgreSQL `quick_drop_transfers` table and monotonic transfer generation
/// sequence exist idempotently for cross-pod Quick Drop state consistency (15-min TTL),
/// including two-phase commit columns (`payload_mode`, `pending_chunks`, `generation`, `version`).
pub async fn ensure_quick_drop_table(pool: &PgPool) -> Result<(), ApiError> {
    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ddl:quick_drop_transfers'))")
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE SEQUENCE IF NOT EXISTS quick_drop_transfer_gen_seq START WITH 2 INCREMENT BY 1",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS quick_drop_transfers (
            transfer_id TEXT PRIMARY KEY,
            target_device_id TEXT NOT NULL,
            target_owner_user_id TEXT NOT NULL,
            sender_user_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            payload_mode TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            bytes_sent BIGINT NOT NULL DEFAULT 0,
            bytes_total BIGINT NOT NULL DEFAULT 0,
            received_chunks JSONB NOT NULL DEFAULT '[]'::jsonb,
            pending_chunks JSONB NOT NULL DEFAULT '{}'::jsonb,
            generation BIGINT NOT NULL DEFAULT 1,
            version BIGINT NOT NULL DEFAULT 0,
            error TEXT NULL,
            updated_at_ms BIGINT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS pending_chunks JSONB NOT NULL DEFAULT '{}'::jsonb",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 0",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS payload_mode TEXT NOT NULL DEFAULT ''",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 1",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS cross_account BOOLEAN NOT NULL DEFAULT FALSE",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS superadmin_auto_accept BOOLEAN NOT NULL DEFAULT FALSE",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS sender_label TEXT NULL",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "ALTER TABLE quick_drop_transfers
         ADD COLUMN IF NOT EXISTS origin_device_id TEXT NULL",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS account_quick_drop_settings (
            user_id TEXT PRIMARY KEY,
            accept_cross_account_from TEXT NOT NULL DEFAULT 'anyone_with_confirm',
            updated_at TIMESTAMPTZ NOT NULL
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_quick_drop_transfers_expires_at
         ON quick_drop_transfers (expires_at)",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    tx.commit().await.map_err(map_pg_err)?;
    spawn_clipboard_expiry_reaper(pool.clone());
    Ok(())
}

fn encode_pending_chunks(
    pending: &std::collections::BTreeMap<u32, PendingQuickDropChunk>,
) -> serde_json::Value {
    let map: serde_json::Map<String, serde_json::Value> = pending
        .iter()
        .map(|(idx, entry)| {
            (
                idx.to_string(),
                serde_json::json!({
                    "reservation_id": entry.reservation_id,
                    "bytes": entry.bytes,
                    "expires_at_ms": entry.expires_at_ms,
                }),
            )
        })
        .collect();
    serde_json::Value::Object(map)
}

fn decode_pending_chunks(
    val: &serde_json::Value,
    row_updated_at_ms: i64,
) -> std::collections::BTreeMap<u32, PendingQuickDropChunk> {
    val.as_object()
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    let idx = k.parse::<u32>().ok()?;
                    if let Some(len) = v.as_u64() {
                        // Backwards-compatible decoding for pre-upgrade `{ "<idx>": <bytes> }` rows.
                        return Some((
                            idx,
                            PendingQuickDropChunk {
                                reservation_id: format!("legacy:{idx}"),
                                bytes: len,
                                expires_at_ms: row_updated_at_ms
                                    .saturating_add(QUICK_DROP_RESERVATION_TTL_MS),
                            },
                        ));
                    }
                    let entry: PendingQuickDropChunk = serde_json::from_value(v.clone()).ok()?;
                    Some((idx, entry))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn decode_quick_drop_row(row: &sqlx::postgres::PgRow) -> Result<TrackedQuickDropTransfer, ApiError> {
    let target_device_str: String = row.try_get("target_device_id").map_err(map_pg_err)?;
    let target_owner_str: String = row.try_get("target_owner_user_id").map_err(map_pg_err)?;
    let sender_str: String = row.try_get("sender_user_id").map_err(map_pg_err)?;
    let bytes_sent: i64 = row.try_get("bytes_sent").map_err(map_pg_err)?;
    let bytes_total: i64 = row.try_get("bytes_total").map_err(map_pg_err)?;
    let updated_at_ms: i64 = row.try_get("updated_at_ms").map_err(map_pg_err)?;
    let chunks_json: serde_json::Value = row.try_get("received_chunks").map_err(map_pg_err)?;
    let received_chunks: std::collections::BTreeSet<u32> = chunks_json
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default();
    let pending_json: serde_json::Value = row.try_get("pending_chunks").map_err(map_pg_err)?;
    let pending_chunks = decode_pending_chunks(&pending_json, updated_at_ms);
    let generation: i64 = row.try_get("generation").map_err(map_pg_err)?;
    let version: i64 = row.try_get("version").map_err(map_pg_err)?;
    let target_owner_user_id = ObjectId::parse_str(&target_owner_str)
        .map_err(|_| ApiError::Internal("corrupt quick_drop target_owner_user_id".into()))?;
    let sender_user_id = ObjectId::parse_str(&sender_str)
        .map_err(|_| ApiError::Internal("corrupt quick_drop sender_user_id".into()))?;
    let cross_account: bool = row
        .try_get("cross_account")
        .unwrap_or(sender_user_id != target_owner_user_id);
    let superadmin_auto_accept: bool = row.try_get("superadmin_auto_accept").unwrap_or(false);
    let sender_label: Option<String> = row.try_get("sender_label").unwrap_or(None);
    let origin_device_id = row
        .try_get::<Option<String>, _>("origin_device_id")
        .unwrap_or(None)
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ObjectId::parse_str)
        .transpose()
        .map_err(|_| ApiError::Internal("corrupt quick_drop origin_device_id".into()))?;
    Ok(TrackedQuickDropTransfer {
        transfer_id: row.try_get("transfer_id").map_err(map_pg_err)?,
        target_device_id: ObjectId::parse_str(&target_device_str)
            .map_err(|_| ApiError::Internal("corrupt quick_drop target_device_id".into()))?,
        target_owner_user_id,
        sender_user_id,
        origin_device_id,
        cross_account,
        superadmin_auto_accept,
        sender_label,
        kind: row.try_get("kind").map_err(map_pg_err)?,
        payload_mode: row.try_get("payload_mode").map_err(map_pg_err)?,
        status: row.try_get("status").map_err(map_pg_err)?,
        bytes_sent: bytes_sent.max(0) as u64,
        bytes_total: bytes_total.max(0) as u64,
        received_chunks,
        pending_chunks,
        generation,
        version,
        error: row.try_get("error").map_err(map_pg_err)?,
        updated_at_ms,
    })
}

async fn fetch_quick_drop_row_for_update(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tid: &str,
    now_dt: DbDateTime,
) -> Result<Option<TrackedQuickDropTransfer>, ApiError> {
    let row = sqlx::query(
        "SELECT transfer_id, target_device_id, target_owner_user_id, sender_user_id,
                origin_device_id, cross_account, superadmin_auto_accept, sender_label,
                kind, payload_mode, status, bytes_sent, bytes_total, received_chunks,
                pending_chunks, generation, version, error, updated_at_ms
         FROM quick_drop_transfers
         WHERE transfer_id = $1 AND expires_at > $2
         FOR UPDATE",
    )
    .bind(tid)
    .bind(now_dt)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    match row {
        Some(r) => Ok(Some(decode_quick_drop_row(&r)?)),
        None => Ok(None),
    }
}

/// Insert a new transfer row or replace an expired transfer row, strictly assigning a fresh
/// monotonic `generation` from `quick_drop_transfer_gen_seq` (never resetting on reuse).
async fn persist_quick_drop_insert(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rec: &TrackedQuickDropTransfer,
    expires_at: DbDateTime,
    now_dt: DbDateTime,
) -> Result<i64, ApiError> {
    let chunks_vec: Vec<u32> = rec.received_chunks.iter().copied().collect();
    let chunks_json = serde_json::json!(chunks_vec);
    let pending_json = encode_pending_chunks(&rec.pending_chunks);
    let bytes_sent_i64 = i64::try_from(rec.bytes_sent).unwrap_or(i64::MAX);
    let bytes_total_i64 = i64::try_from(rec.bytes_total).unwrap_or(i64::MAX);
    let row = sqlx::query(
        "INSERT INTO quick_drop_transfers
         (transfer_id, target_device_id, target_owner_user_id, sender_user_id,
          origin_device_id, cross_account, superadmin_auto_accept, sender_label,
          kind, payload_mode, status, bytes_sent, bytes_total, received_chunks, pending_chunks,
          generation, version, error, updated_at_ms, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,nextval('quick_drop_transfer_gen_seq'),$16,$17,$18,$19)
         ON CONFLICT (transfer_id) DO UPDATE SET
           target_device_id = EXCLUDED.target_device_id,
           target_owner_user_id = EXCLUDED.target_owner_user_id,
           sender_user_id = EXCLUDED.sender_user_id,
           origin_device_id = EXCLUDED.origin_device_id,
           cross_account = EXCLUDED.cross_account,
           superadmin_auto_accept = EXCLUDED.superadmin_auto_accept,
           sender_label = EXCLUDED.sender_label,
           kind = EXCLUDED.kind,
           payload_mode = EXCLUDED.payload_mode,
           status = EXCLUDED.status,
           bytes_sent = EXCLUDED.bytes_sent,
           bytes_total = EXCLUDED.bytes_total,
           received_chunks = EXCLUDED.received_chunks,
           pending_chunks = EXCLUDED.pending_chunks,
           generation = GREATEST(EXCLUDED.generation, quick_drop_transfers.generation + 1),
           version = EXCLUDED.version,
           error = EXCLUDED.error,
           updated_at_ms = EXCLUDED.updated_at_ms,
           expires_at = EXCLUDED.expires_at
         WHERE quick_drop_transfers.expires_at <= $20
         RETURNING generation",
    )
    .bind(&rec.transfer_id)
    .bind(rec.target_device_id.to_hex())
    .bind(rec.target_owner_user_id.to_hex())
    .bind(rec.sender_user_id.to_hex())
    .bind(rec.origin_device_id.map(|id| id.to_hex()))
    .bind(rec.cross_account)
    .bind(rec.superadmin_auto_accept)
    .bind(&rec.sender_label)
    .bind(&rec.kind)
    .bind(&rec.payload_mode)
    .bind(&rec.status)
    .bind(bytes_sent_i64)
    .bind(bytes_total_i64)
    .bind(&chunks_json)
    .bind(&pending_json)
    .bind(rec.version)
    .bind(&rec.error)
    .bind(rec.updated_at_ms)
    .bind(expires_at)
    .bind(now_dt)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    let Some(row) = row else {
        return Err(ApiError::Conflict(
            "Quick Drop transfer already exists and is not expired".into(),
        ));
    };
    let assigned_generation: i64 = row.try_get("generation").map_err(map_pg_err)?;
    Ok(assigned_generation)
}

async fn persist_quick_drop_update_non_terminal(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rec: &TrackedQuickDropTransfer,
    expires_at: DbDateTime,
) -> Result<(), ApiError> {
    let chunks_vec: Vec<u32> = rec.received_chunks.iter().copied().collect();
    let chunks_json = serde_json::json!(chunks_vec);
    let pending_json = encode_pending_chunks(&rec.pending_chunks);
    let bytes_sent_i64 = i64::try_from(rec.bytes_sent).unwrap_or(i64::MAX);
    let bytes_total_i64 = i64::try_from(rec.bytes_total).unwrap_or(i64::MAX);
    sqlx::query(
        "UPDATE quick_drop_transfers
         SET payload_mode = CASE WHEN payload_mode = '' THEN $2 ELSE payload_mode END,
             status = $3,
             bytes_sent = $4,
             bytes_total = $5,
             received_chunks = $6,
             pending_chunks = $7,
             version = $8,
             error = $9,
             updated_at_ms = $10,
             expires_at = $11
         WHERE transfer_id = $1
           AND generation = $12
           AND status NOT IN ('completed', 'failed', 'rejected', 'cancelled')",
    )
    .bind(&rec.transfer_id)
    .bind(&rec.payload_mode)
    .bind(&rec.status)
    .bind(bytes_sent_i64)
    .bind(bytes_total_i64)
    .bind(&chunks_json)
    .bind(&pending_json)
    .bind(rec.version)
    .bind(&rec.error)
    .bind(rec.updated_at_ms)
    .bind(expires_at)
    .bind(rec.generation)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn persist_quick_drop_pending_cleanup(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rec: &TrackedQuickDropTransfer,
) -> Result<(), ApiError> {
    let pending_json = encode_pending_chunks(&rec.pending_chunks);
    sqlx::query(
        "UPDATE quick_drop_transfers
         SET pending_chunks = $2,
             version = $3
         WHERE transfer_id = $1
           AND generation = $4",
    )
    .bind(&rec.transfer_id)
    .bind(&pending_json)
    .bind(rec.version)
    .bind(rec.generation)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

fn snapshot_quick_drop_mirror(transfer_id: &str) -> Option<QuickDropMirrorSnapshot> {
    let guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.snapshot_entry(transfer_id)
}

fn snapshot_quick_drop_mirror_with_seq(
    transfer_id: &str,
) -> (Option<QuickDropMirrorSnapshot>, u64) {
    let guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.snapshot_entry_with_seq(transfer_id)
}

fn invalidate_quick_drop_mirror_on_absence(
    transfer_id: &str,
    snapshot: Option<QuickDropMirrorSnapshot>,
    now_ms: i64,
) {
    let effective_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let mut guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.invalidate_on_pg_absence(transfer_id, snapshot, effective_now_ms);
}

fn invalidate_quick_drop_mirror_at_most(
    transfer_id: &str,
    generation: i64,
    version: i64,
    now_ms: i64,
) {
    let effective_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let mut guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.invalidate_pg_at_most(transfer_id, generation, version, effective_now_ms);
}

pub(crate) async fn load_quick_drop_transfer_pg(
    pool: &PgPool,
    transfer_id: &str,
    now_ms: i64,
) -> Result<Option<TrackedQuickDropTransfer>, ApiError> {
    ensure_quick_drop_table(pool).await?;
    let (mirror_snap, read_seq) = snapshot_quick_drop_mirror_with_seq(transfer_id);
    let effective_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let now_dt = from_millis(effective_now_ms);
    let row = sqlx::query(
        "SELECT transfer_id, target_device_id, target_owner_user_id, sender_user_id,
                origin_device_id, cross_account, superadmin_auto_accept, sender_label,
                kind, payload_mode, status, bytes_sent, bytes_total, received_chunks,
                pending_chunks, generation, version, error, updated_at_ms
         FROM quick_drop_transfers
         WHERE transfer_id = $1 AND expires_at > $2",
    )
    .bind(transfer_id)
    .bind(now_dt)
    .fetch_optional(pool)
    .await
    .map_err(map_pg_err)?;
    match row {
        Some(r) => {
            let rec = decode_quick_drop_row(&r)?;
            let post_read_now_ms = effective_now_ms.max(Utc::now().timestamp_millis());
            if rec
                .pending_chunks
                .values()
                .any(|entry| entry.expires_at_ms <= post_read_now_ms)
            {
                let mut tx = pool.begin().await.map_err(map_pg_err)?;
                sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                    .bind(format!("quick_drop_transfer:{transfer_id}"))
                    .execute(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;
                let post_lock_now_ms = post_read_now_ms.max(Utc::now().timestamp_millis());
                let post_lock_dt = from_millis(post_lock_now_ms);
                let Some(mut locked) =
                    fetch_quick_drop_row_for_update(&mut tx, transfer_id, post_lock_dt).await?
                else {
                    tx.commit().await.map_err(map_pg_err)?;
                    invalidate_quick_drop_mirror_on_absence(
                        transfer_id,
                        mirror_snap,
                        post_lock_now_ms,
                    );
                    return Ok(None);
                };
                let reap_now_ms = post_lock_now_ms.max(Utc::now().timestamp_millis());
                if reap_expired_pending_chunks(&mut locked, reap_now_ms) > 0 {
                    locked.version = locked.version.saturating_add(1);
                    persist_quick_drop_pending_cleanup(&mut tx, &locked).await?;
                }
                let commit_seq = current_quick_drop_tracker_seq();
                tx.commit().await.map_err(map_pg_err)?;
                mirror_from_pg_authoritative_at_seq(&locked, reap_now_ms, commit_seq);
                return Ok(Some(locked));
            }
            mirror_from_pg_read(&rec, post_read_now_ms, read_seq);
            Ok(Some(rec))
        }
        None => {
            let absence_now_ms = effective_now_ms.max(Utc::now().timestamp_millis());
            invalidate_quick_drop_mirror_on_absence(transfer_id, mirror_snap, absence_now_ms);
            Ok(None)
        }
    }
}

/// Snapshot returned by Phase 1 pre-dispatch reservation so Phase 2a (commit on delivery)
/// and Phase 2b (failure reconciliation) can atomically finalize or roll back fenced by
/// immutable transfer `generation`, durable `reservation_id`, and `reserved_version`.
#[derive(Debug, Clone)]
pub(crate) struct QuickDropReservation {
    pub record: TrackedQuickDropTransfer,
    pub generation: i64,
    pub reservation_id: String,
    pub previous_status: Option<String>,
    pub previous_bytes_sent: u64,
    pub reserved_version: i64,
    pub reserved_chunk_index: Option<u32>,
    pub reserved_offer_target_status: Option<&'static str>,
    pub reserved_offer_inline_bytes: u64,
}

fn current_quick_drop_tracker_seq() -> u64 {
    quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .current_seq()
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn mirror_from_pg_authoritative(
    committed: &TrackedQuickDropTransfer,
    now_ms: i64,
) {
    let effective_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let mut guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.mirror_from_pg(committed.clone(), effective_now_ms);
}

fn mirror_from_pg_authoritative_at_seq(
    committed: &TrackedQuickDropTransfer,
    now_ms: i64,
    commit_seq: u64,
) {
    let effective_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let mut guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.mirror_from_pg_read(committed.clone(), effective_now_ms, commit_seq);
}

fn mirror_from_pg_read(
    committed: &TrackedQuickDropTransfer,
    now_ms: i64,
    read_seq: u64,
) {
    let effective_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let mut guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.mirror_from_pg_read(committed.clone(), effective_now_ms, read_seq);
}

/// Phase 1 (Pre-dispatch reservation): atomically validate and reserve `transition` in
/// PostgreSQL under per-transfer `pg_advisory_xact_lock` + `SELECT ... FOR UPDATE`.
/// - Auto-reaps expired `pending_chunks` (`expires_at_ms <= now_ms`) before validation.
/// - For `chunk`: reserves `PendingQuickDropChunk { reservation_id, bytes, expires_at_ms }`
///   in `pending_chunks` and bumps `version` WITHOUT prematurely adding unconfirmed bytes
///   to `bytes_sent`/`received_chunks`.
/// - For `offer`/`accept`: validates preconditions (including immutable `payload_mode`) and
///   bumps `version` (`reserved_version`) WITHOUT prematurely committing `sending`/`awaiting_accept`
///   or inline bytes.
/// - For `reject`/`cancel`: commits the terminal decision immediately.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn reserve_quick_drop_transition_pg(
    pool: &PgPool,
    transition: &QuickDropTransition,
) -> Result<QuickDropReservation, ApiError> {
    reserve_quick_drop_transition_pg_with_origin(pool, transition, None).await
}

pub(crate) async fn reserve_quick_drop_transition_pg_with_origin(
    pool: &PgPool,
    transition: &QuickDropTransition,
    origin_device_id: Option<ObjectId>,
) -> Result<QuickDropReservation, ApiError> {
    ensure_quick_drop_table(pool).await?;
    let tid = transition.transfer_id();
    let now_ms = transition.now_ms();
    let mirror_snap = snapshot_quick_drop_mirror(tid);

    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("quick_drop_transfer:{tid}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    let post_lock_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let now_dt = from_millis(post_lock_now_ms);
    let mut existing = fetch_quick_drop_row_for_update(&mut tx, tid, now_dt).await?;
    // Enforce origin-device binding atomically INSIDE the per-transfer PG
    // advisory + row lock so concurrent offers/chunks from two devices of the
    // same sender cannot race and dispatch with mismatched origins.
    if let Some(ref cur) = existing
        && let Some(caller_origin) = origin_device_id
        && caller_origin != cur.target_device_id
        && matches!(
            transition,
            QuickDropTransition::Offer { .. }
                | QuickDropTransition::Chunk { .. }
                | QuickDropTransition::Cancel { .. }
        )
    {
        let origin_mismatch = match cur.origin_device_id {
            Some(bound) => bound != caller_origin,
            None => cur.superadmin_auto_accept,
        };
        if origin_mismatch {
            let _ = tx.rollback().await;
            return Err(ApiError::Forbidden(
                "Quick Drop transfer is already bound to a different originating device".into(),
            ));
        }
    }
    let effective_now_ms = post_lock_now_ms.max(Utc::now().timestamp_millis());
    let effective_now_dt = from_millis(effective_now_ms);
    let expires_at = from_millis(effective_now_ms.saturating_add(QUICK_DROP_TRACK_TTL_MS));
    let reaped = existing
        .as_mut()
        .map(|cur| reap_expired_pending_chunks(cur, effective_now_ms))
        .unwrap_or(0);
    let previous_status = existing.as_ref().map(|e| e.status.clone());
    let previous_bytes_sent = existing.as_ref().map(|e| e.bytes_sent).unwrap_or(0);
    let was_terminal = existing
        .as_ref()
        .is_some_and(|e| is_terminal_quick_drop_status(&e.status));
    let mut outcome = match reserve_quick_drop_transition(existing.as_mut(), transition) {
        Ok(outcome) => outcome,
        Err(err) => {
            if existing.is_none() && matches!(err, ApiError::NotFound(_)) {
                let _ = tx.rollback().await;
                invalidate_quick_drop_mirror_on_absence(tid, mirror_snap, effective_now_ms);
            } else if reaped > 0
                && let Some(mut cur) = existing
            {
                cur.version = cur.version.saturating_add(1);
                persist_quick_drop_pending_cleanup(&mut tx, &cur).await?;
                let commit_seq = current_quick_drop_tracker_seq();
                tx.commit().await.map_err(map_pg_err)?;
                mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
            }
            return Err(err);
        }
    };

    if outcome.is_new {
        outcome.record.origin_device_id = origin_device_id;
        let assigned_gen =
            persist_quick_drop_insert(&mut tx, &outcome.record, expires_at, effective_now_dt)
                .await?;
        outcome.record.generation = assigned_gen;
    } else if !was_terminal {
        persist_quick_drop_update_non_terminal(&mut tx, &outcome.record, expires_at).await?;
    } else if reaped > 0 {
        outcome.record.version = outcome.record.version.saturating_add(1);
        persist_quick_drop_pending_cleanup(&mut tx, &outcome.record).await?;
    }

    let commit_seq = current_quick_drop_tracker_seq();
    tx.commit().await.map_err(map_pg_err)?;
    mirror_from_pg_authoritative_at_seq(&outcome.record, effective_now_ms, commit_seq);

    let generation = outcome.record.generation;
    let reserved_version = outcome.record.version;
    Ok(QuickDropReservation {
        record: outcome.record,
        generation,
        reservation_id: outcome.reservation_id,
        previous_status,
        previous_bytes_sent,
        reserved_version,
        reserved_chunk_index: outcome.reserved_chunk_index,
        reserved_offer_target_status: outcome.reserved_offer_target_status,
        reserved_offer_inline_bytes: outcome.reserved_offer_inline_bytes,
    })
}

/// Apply a single-phase committed transition atomically in PostgreSQL under per-transfer
/// `pg_advisory_xact_lock` + `SELECT ... FOR UPDATE` (used by `action="status"`, receiver
/// WS signal status updates, and direct state transitions), auto-reaping expired pending
/// chunks before validation and mirroring authoritatively.
pub(crate) async fn apply_quick_drop_transition_pg(
    pool: &PgPool,
    transition: &QuickDropTransition,
) -> Result<TrackedQuickDropTransfer, ApiError> {
    apply_quick_drop_transition_pg_with_origin(pool, transition, None).await
}

async fn apply_quick_drop_transition_pg_with_origin(
    pool: &PgPool,
    transition: &QuickDropTransition,
    required_sender_origin_device: Option<ObjectId>,
) -> Result<TrackedQuickDropTransfer, ApiError> {
    ensure_quick_drop_table(pool).await?;
    let tid = transition.transfer_id();
    let now_ms = transition.now_ms();
    let mirror_snap = snapshot_quick_drop_mirror(tid);

    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("quick_drop_transfer:{tid}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    let post_lock_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let now_dt = from_millis(post_lock_now_ms);
    let mut existing = fetch_quick_drop_row_for_update(&mut tx, tid, now_dt).await?;
    if let (Some(required_dev), Some(cur)) = (required_sender_origin_device, existing.as_ref())
        && cur.target_device_id != required_dev
        && cur.origin_device_id != Some(required_dev)
    {
        let _ = tx.rollback().await;
        return Err(ApiError::Forbidden(
            "this transfer belongs to a different originating device".into(),
        ));
    }
    let effective_now_ms = post_lock_now_ms.max(Utc::now().timestamp_millis());
    let effective_now_dt = from_millis(effective_now_ms);
    let expires_at = from_millis(effective_now_ms.saturating_add(QUICK_DROP_TRACK_TTL_MS));
    let reaped = existing
        .as_mut()
        .map(|cur| reap_expired_pending_chunks(cur, effective_now_ms))
        .unwrap_or(0);
    let was_terminal = existing
        .as_ref()
        .is_some_and(|e| is_terminal_quick_drop_status(&e.status));
    let (mut updated, is_new) = match apply_quick_drop_transition(existing.as_mut(), transition) {
        Ok(res) => res,
        Err(err) => {
            if existing.is_none() && matches!(err, ApiError::NotFound(_)) {
                let _ = tx.rollback().await;
                invalidate_quick_drop_mirror_on_absence(tid, mirror_snap, effective_now_ms);
            } else if reaped > 0
                && let Some(mut cur) = existing
            {
                cur.version = cur.version.saturating_add(1);
                persist_quick_drop_pending_cleanup(&mut tx, &cur).await?;
                let commit_seq = current_quick_drop_tracker_seq();
                tx.commit().await.map_err(map_pg_err)?;
                mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
            }
            return Err(err);
        }
    };

    if is_new {
        let assigned_gen =
            persist_quick_drop_insert(&mut tx, &updated, expires_at, effective_now_dt).await?;
        updated.generation = assigned_gen;
    } else if !was_terminal {
        persist_quick_drop_update_non_terminal(&mut tx, &updated, expires_at).await?;
    } else if reaped > 0 {
        updated.version = updated.version.saturating_add(1);
        persist_quick_drop_pending_cleanup(&mut tx, &updated).await?;
    }

    let commit_seq = current_quick_drop_tracker_seq();
    tx.commit().await.map_err(map_pg_err)?;
    mirror_from_pg_authoritative_at_seq(&updated, effective_now_ms, commit_seq);
    Ok(updated)
}

/// Phase 2a (Dispatch succeeded): promote a Phase 1 reservation into authoritative
/// PostgreSQL state under `pg_advisory_xact_lock` + `SELECT ... FOR UPDATE`.
/// - Strictly verifies `cur.generation == reservation.generation` so a delayed commit from an
///   expired transfer can NEVER mutate a replacement transfer reusing the same `transfer_id`.
/// - Samples the live wall clock AFTER acquiring the advisory + row locks
///   (`effective_now_ms = now_ms.max(Utc::now().timestamp_millis())`) and auto-reaps expired
///   `pending_chunks` (`expires_at_ms <= effective_now_ms`), ensuring Phase 1 work, dispatch
///   time, and DB lock-wait time are always counted against the 30s reservation deadline.
/// - For `chunk`: verifies `entry.reservation_id == reservation.reservation_id`, enforces
///   immutable `payload_mode != "inline"`, and uses strict `checked_add` with ZERO clamping
///   (explicitly rejecting any accounting overflow).
/// - For `offer` / `accept`: advances status (and checked non-clamped inline bytes strictly
///   on `"inline"` transfers) forward-only without regressing concurrent progress.
pub(crate) async fn commit_quick_drop_dispatch_pg(
    pool: &PgPool,
    action: &str,
    reservation: &QuickDropReservation,
    body_error: Option<String>,
    now_ms: i64,
) -> Result<TrackedQuickDropTransfer, ApiError> {
    if matches!(action, "reject" | "cancel") {
        return Ok(reservation.record.clone());
    }
    let tid = reservation.record.transfer_id.as_str();

    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("quick_drop_transfer:{tid}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    let post_lock_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let now_dt = from_millis(post_lock_now_ms);

    let Some(mut cur) = fetch_quick_drop_row_for_update(&mut tx, tid, now_dt).await? else {
        tx.commit().await.map_err(map_pg_err)?;
        invalidate_quick_drop_mirror_at_most(
            tid,
            reservation.generation,
            reservation.reserved_version,
            post_lock_now_ms,
        );
        return Err(ApiError::Conflict(
            "Quick Drop transfer expired before dispatch commit".into(),
        ));
    };

    let effective_now_ms = post_lock_now_ms.max(Utc::now().timestamp_millis());
    let expires_at = from_millis(effective_now_ms.saturating_add(QUICK_DROP_TRACK_TTL_MS));

    if cur.generation != reservation.generation {
        let commit_seq = current_quick_drop_tracker_seq();
        tx.commit().await.map_err(map_pg_err)?;
        mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
        return Err(ApiError::Conflict(
            "Quick Drop transfer expired and was replaced before dispatch commit".into(),
        ));
    }

    let reaped = reap_expired_pending_chunks(&mut cur, effective_now_ms);

    if is_terminal_quick_drop_status(&cur.status) {
        let removed_own = reservation.reserved_chunk_index.is_some_and(|idx| {
            let owns = cur
                .pending_chunks
                .get(&idx)
                .is_some_and(|e| e.reservation_id == reservation.reservation_id);
            if owns {
                cur.pending_chunks.remove(&idx).is_some()
            } else {
                false
            }
        });
        if reaped > 0 || removed_own {
            cur.version = cur.version.saturating_add(1);
            persist_quick_drop_pending_cleanup(&mut tx, &cur).await?;
        }
        let commit_seq = current_quick_drop_tracker_seq();
        tx.commit().await.map_err(map_pg_err)?;
        mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
        return Ok(cur);
    }

    let mut mutated = false;
    let mut post_commit_err: Option<ApiError> = None;
    match action {
        "chunk" => {
            let owns_chunk = reservation.reserved_chunk_index.is_some_and(|idx| {
                cur.pending_chunks
                    .get(&idx)
                    .is_some_and(|e| e.reservation_id == reservation.reservation_id)
            });
            if let Some(idx) = reservation.reserved_chunk_index
                && owns_chunk
            {
                if cur.payload_mode == "inline" {
                    cur.pending_chunks.remove(&idx);
                    cur.version = cur.version.saturating_add(1);
                    cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
                    mutated = true;
                    post_commit_err = Some(ApiError::Conflict(
                        "Quick Drop chunks are not allowed on an inline transfer".into(),
                    ));
                } else if let Some(entry) = cur.pending_chunks.remove(&idx) {
                    match cur.bytes_sent.checked_add(entry.bytes) {
                        Some(new_bytes) if new_bytes <= cur.bytes_total => {
                            cur.received_chunks.insert(idx);
                            cur.bytes_sent = new_bytes;
                            if cur.status == "queued" {
                                cur.status = "sending".to_string();
                            }
                            if body_error.is_some() {
                                cur.error = body_error;
                            } else {
                                cur.error = None;
                            }
                            cur.version = cur.version.saturating_add(1);
                            cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
                            mutated = true;
                        }
                        _ => {
                            cur.version = cur.version.saturating_add(1);
                            cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
                            mutated = true;
                            post_commit_err = Some(ApiError::Conflict(format!(
                                "Quick Drop chunk commit byte accounting overflow (bytes_sent={} + chunk={} > bytes_total={})",
                                cur.bytes_sent, entry.bytes, cur.bytes_total
                            )));
                        }
                    }
                }
            } else {
                post_commit_err = Some(ApiError::Conflict(
                    "Quick Drop chunk reservation expired or was superseded before commit".into(),
                ));
            }
        }
        "offer" => {
            if reservation.reserved_offer_inline_bytes > 0 {
                if cur.payload_mode != "inline"
                    || !cur.pending_chunks.is_empty()
                    || !cur.received_chunks.is_empty()
                {
                    post_commit_err = Some(ApiError::Conflict(
                        "Quick Drop inline offer cannot commit onto a chunked transfer".into(),
                    ));
                } else {
                    match cur
                        .bytes_sent
                        .checked_add(reservation.reserved_offer_inline_bytes)
                    {
                        Some(new_bytes) if new_bytes <= cur.bytes_total => {
                            let target_status =
                                reservation.reserved_offer_target_status.unwrap_or("sending");
                            if cur.status == "queued"
                                || (cur.status != target_status
                                    && allowed_status_transition(&cur.status, target_status))
                            {
                                cur.status = target_status.to_string();
                            }
                            cur.bytes_sent = new_bytes;
                            if body_error.is_some() {
                                cur.error = body_error;
                            } else if cur.version == reservation.reserved_version {
                                cur.error = None;
                            }
                            cur.version = cur.version.saturating_add(1);
                            cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
                            mutated = true;
                        }
                        _ => {
                            post_commit_err = Some(ApiError::Conflict(format!(
                                "Quick Drop inline offer byte accounting overflow (bytes_sent={} + inline={} > bytes_total={})",
                                cur.bytes_sent,
                                reservation.reserved_offer_inline_bytes,
                                cur.bytes_total
                            )));
                        }
                    }
                }
            } else {
                let target_status = reservation.reserved_offer_target_status.unwrap_or("sending");
                if cur.status == "queued"
                    || (cur.status != target_status
                        && allowed_status_transition(&cur.status, target_status))
                {
                    cur.status = target_status.to_string();
                }
                if body_error.is_some() {
                    if cur.version == reservation.reserved_version || cur.error.is_none() {
                        cur.error = body_error;
                    }
                } else if cur.version == reservation.reserved_version {
                    cur.error = None;
                }
                cur.version = cur.version.saturating_add(1);
                cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
                mutated = true;
            }
        }
        "accept" => {
            if allowed_status_transition(&cur.status, "sending") {
                cur.status = "sending".to_string();
            }
            if body_error.is_some() {
                if cur.version == reservation.reserved_version || cur.error.is_none() {
                    cur.error = body_error;
                }
            } else if cur.version == reservation.reserved_version {
                cur.error = None;
            }
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
            mutated = true;
        }
        _ => {}
    }

    if !mutated && reaped > 0 {
        cur.version = cur.version.saturating_add(1);
        cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
        mutated = true;
    }

    if mutated {
        persist_quick_drop_update_non_terminal(&mut tx, &cur, expires_at).await?;
    }

    let commit_seq = current_quick_drop_tracker_seq();
    tx.commit().await.map_err(map_pg_err)?;
    mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
    if let Some(err) = post_commit_err {
        return Err(err);
    }
    Ok(cur)
}

/// Phase 2b (Dispatch failed — `offline` or `publish_failed` 503): reconcile a Phase 1
/// reservation under `pg_advisory_xact_lock` + `SELECT ... FOR UPDATE`.
/// - Strictly verifies `cur.generation == reservation.generation` so a delayed failure
///   reconciliation from an expired transfer can NEVER mutate a replacement transfer.
/// - Samples the live wall clock AFTER acquiring the advisory + row locks
///   (`effective_now_ms = now_ms.max(Utc::now().timestamp_millis())`) and auto-reaps expired
///   `pending_chunks` (`expires_at_ms <= effective_now_ms`), ensuring Phase 1 work, dispatch
///   time, and DB lock-wait time are always counted against the 30s reservation deadline.
/// - For `chunk`: removes `chunk_index` and reconciles ONLY when `pending_chunks[chunk_index]`
///   still matches `reservation.reservation_id` (including on terminal rows), so a stale
///   abandoned attempt NEVER removes or fails a newer retry's reservation.
/// - For `offer` / `accept`: ONLY restores previous status/bytes when
///   `cur.generation == reservation.generation && cur.version == reservation.reserved_version`,
///   guaranteeing concurrent committed non-terminal transitions are NEVER erased.
/// - For `reject` / `cancel`: preserves the committed terminal user/receiver decision.
pub(crate) async fn reconcile_quick_drop_delivery_failure_pg(
    pool: &PgPool,
    action: &str,
    reservation: &QuickDropReservation,
    delivery: &QuickDropDeliveryOutcome,
    body_error: Option<String>,
    now_ms: i64,
) -> Result<TrackedQuickDropTransfer, ApiError> {
    if matches!(action, "reject" | "cancel") {
        return Ok(reservation.record.clone());
    }
    let tid = reservation.record.transfer_id.as_str();

    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("quick_drop_transfer:{tid}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    let post_lock_now_ms = now_ms.max(Utc::now().timestamp_millis());
    let now_dt = from_millis(post_lock_now_ms);

    let Some(mut cur) = fetch_quick_drop_row_for_update(&mut tx, tid, now_dt).await? else {
        tx.commit().await.map_err(map_pg_err)?;
        invalidate_quick_drop_mirror_at_most(
            tid,
            reservation.generation,
            reservation.reserved_version,
            post_lock_now_ms,
        );
        return Ok(reservation.record.clone());
    };

    let effective_now_ms = post_lock_now_ms.max(Utc::now().timestamp_millis());
    let expires_at = from_millis(effective_now_ms.saturating_add(QUICK_DROP_TRACK_TTL_MS));

    if cur.generation != reservation.generation {
        let commit_seq = current_quick_drop_tracker_seq();
        tx.commit().await.map_err(map_pg_err)?;
        mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
        return Ok(reservation.record.clone());
    }

    let reaped = reap_expired_pending_chunks(&mut cur, effective_now_ms);

    if is_terminal_quick_drop_status(&cur.status) {
        let removed_own = reservation.reserved_chunk_index.is_some_and(|idx| {
            let owns = cur
                .pending_chunks
                .get(&idx)
                .is_some_and(|e| e.reservation_id == reservation.reservation_id);
            if owns {
                cur.pending_chunks.remove(&idx).is_some()
            } else {
                false
            }
        });
        if reaped > 0 || removed_own {
            cur.version = cur.version.saturating_add(1);
            persist_quick_drop_pending_cleanup(&mut tx, &cur).await?;
        }
        let commit_seq = current_quick_drop_tracker_seq();
        tx.commit().await.map_err(map_pg_err)?;
        mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
        return Ok(cur);
    }

    let mut mutated = false;
    match action {
        "chunk" => {
            let owns_chunk = reservation.reserved_chunk_index.is_some_and(|idx| {
                cur.pending_chunks
                    .get(&idx)
                    .is_some_and(|e| e.reservation_id == reservation.reservation_id)
            });
            if let Some(idx) = reservation.reserved_chunk_index
                && owns_chunk
            {
                cur.pending_chunks.remove(&idx);
                if let Some(ref pub_err) = delivery.publish_error {
                    // Keep non-terminal so client retry of this chunk_index succeeds after 503.
                    cur.error = Some(pub_err.clone());
                } else {
                    cur.status = "failed".to_string();
                    cur.pending_chunks.clear();
                    cur.error = body_error
                        .or_else(|| Some("Target device unreachable for chunk delivery".into()));
                }
                cur.version = cur.version.saturating_add(1);
                cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
                mutated = true;
            }
        }
        "offer" if cur.version == reservation.reserved_version => {
            if reservation.previous_bytes_sent > cur.bytes_total {
                let commit_seq = current_quick_drop_tracker_seq();
                tx.commit().await.map_err(map_pg_err)?;
                mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
                return Err(ApiError::Conflict(format!(
                    "Quick Drop offer rollback byte accounting overflow ({} > {})",
                    reservation.previous_bytes_sent, cur.bytes_total
                )));
            }
            cur.bytes_sent = reservation.previous_bytes_sent;
            if let Some(ref pub_err) = delivery.publish_error {
                cur.status = reservation
                    .previous_status
                    .clone()
                    .unwrap_or_else(|| "queued".to_string());
                cur.error = Some(pub_err.clone());
            } else if body_error.is_some() {
                cur.status = "failed".to_string();
                cur.pending_chunks.clear();
                cur.error = body_error;
            } else {
                cur.status = reservation
                    .previous_status
                    .clone()
                    .unwrap_or_else(|| "queued".to_string());
            }
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
            mutated = true;
        }
        "accept" if cur.version == reservation.reserved_version => {
            cur.status = reservation
                .previous_status
                .clone()
                .unwrap_or_else(|| "awaiting_accept".to_string());
            cur.error = delivery.publish_error.clone().or(body_error);
            cur.version = cur.version.saturating_add(1);
            cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
            mutated = true;
        }
        _ => {}
    }

    if !mutated && reaped > 0 {
        cur.version = cur.version.saturating_add(1);
        cur.updated_at_ms = cur.updated_at_ms.max(effective_now_ms);
        mutated = true;
    }

    if mutated {
        persist_quick_drop_update_non_terminal(&mut tx, &cur, expires_at).await?;
    }

    let commit_seq = current_quick_drop_tracker_seq();
    tx.commit().await.map_err(map_pg_err)?;
    mirror_from_pg_authoritative_at_seq(&cur, effective_now_ms, commit_seq);
    Ok(cur)
}

/// Two-phase commit around transport dispatch:
/// - Phase 1 (`reserve_quick_drop_transition_pg`): atomically validates and reserves before
///   dispatch; rejected calls (`409`/`400`/`403`/`404`) perform ZERO dispatch.
/// - Phase 2a (`commit_quick_drop_dispatch_pg`): commits confirmed bytes/status when transport
///   delivery succeeds.
/// - Phase 2b (`reconcile_quick_drop_delivery_failure_pg`): cleans up pending reservations and
///   generation+version-guarded rollbacks when delivery fails (`offline` or `publish_failed` 503).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn execute_quick_drop_reserved_dispatch_pg<F, Fut>(
    pool: &PgPool,
    action: &str,
    transition: &QuickDropTransition,
    body_error: Option<String>,
    dispatch: F,
) -> Result<(TrackedQuickDropTransfer, QuickDropDeliveryOutcome), ApiError>
where
    F: FnOnce(&TrackedQuickDropTransfer) -> Fut,
    Fut: std::future::Future<Output = QuickDropDeliveryOutcome>,
{
    execute_quick_drop_reserved_dispatch_pg_with_origin(
        pool, action, transition, None, body_error, dispatch,
    )
    .await
}

pub(crate) async fn execute_quick_drop_reserved_dispatch_pg_with_origin<F, Fut>(
    pool: &PgPool,
    action: &str,
    transition: &QuickDropTransition,
    origin_device_id: Option<ObjectId>,
    body_error: Option<String>,
    dispatch: F,
) -> Result<(TrackedQuickDropTransfer, QuickDropDeliveryOutcome), ApiError>
where
    F: FnOnce(&TrackedQuickDropTransfer) -> Fut,
    Fut: std::future::Future<Output = QuickDropDeliveryOutcome>,
{
    let reservation =
        reserve_quick_drop_transition_pg_with_origin(pool, transition, origin_device_id).await?;
    let dispatch_started = std::time::Instant::now();
    let delivery = dispatch(&reservation.record).await;
    let elapsed_ms = i64::try_from(dispatch_started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let phase2_now_ms = transition
        .now_ms()
        .saturating_add(elapsed_ms)
        .max(Utc::now().timestamp_millis());
    if delivery.delivered {
        let committed = commit_quick_drop_dispatch_pg(
            pool,
            action,
            &reservation,
            body_error,
            phase2_now_ms,
        )
        .await?;
        return Ok((committed, delivery));
    }
    let reconciled = reconcile_quick_drop_delivery_failure_pg(
        pool,
        action,
        &reservation,
        &delivery,
        body_error,
        phase2_now_ms,
    )
    .await?;
    Ok((reconciled, delivery))
}

static QUICK_DROP_TRACKER: std::sync::OnceLock<std::sync::Mutex<QuickDropTransferTracker>> =
    std::sync::OnceLock::new();

fn quick_drop_tracker() -> &'static std::sync::Mutex<QuickDropTransferTracker> {
    QUICK_DROP_TRACKER.get_or_init(|| std::sync::Mutex::new(QuickDropTransferTracker::default()))
}

fn normalize_quick_drop_action(raw: Option<&str>, accept: Option<bool>) -> Result<&'static str, ApiError> {
    let norm = raw.map(str::trim).unwrap_or("").to_ascii_lowercase();
    match norm.as_str() {
        "" | "offer" => Ok("offer"),
        "chunk" => Ok("chunk"),
        "complete" => Ok("complete"),
        "accept" => Ok("accept"),
        "reject" => Ok("reject"),
        "respond" => Ok(if accept.unwrap_or(false) { "accept" } else { "reject" }),
        "cancel" => Ok("cancel"),
        "status" => Ok("status"),
        other => Err(ApiError::BadRequest(format!(
            "Unsupported Quick Drop action `{other}`"
        ))),
    }
}

fn normalize_quick_drop_status(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "queued" => Ok("queued"),
        "awaiting_accept" => Ok("awaiting_accept"),
        "sending" => Ok("sending"),
        "completed" => Ok("completed"),
        "failed" => Ok("failed"),
        "rejected" => Ok("rejected"),
        "cancelled" | "canceled" => Ok("cancelled"),
        other => Err(ApiError::BadRequest(format!(
            "Unsupported Quick Drop status `{other}`"
        ))),
    }
}

/// Update tracked Quick Drop status atomically from a validated daemon/receiver WS signal
/// (`completed`, `failed`, `rejected`, `cancelled`, `sending`, `awaiting_accept`).
/// Persists directly through PostgreSQL (`apply_quick_drop_transition_pg`) and mirrors the
/// committed PG row unconditionally whenever a `PgPool` is supplied, so HTTP status, WS
/// receiver signals, and the local mirror share ONE authoritative state with zero divergence.
/// Falls back to the in-memory tracker only in pure unit-test setups without a DB pool.
pub async fn record_quick_drop_signal_status(
    pool: Option<&PgPool>,
    transfer_id: &str,
    status: &str,
    bytes_sent: Option<u64>,
    error: Option<String>,
) -> Result<TrackedQuickDropTransfer, ApiError> {
    let norm_status = normalize_quick_drop_status(status)?;
    let now_ms = now_ms_truncated().timestamp_millis();
    let tid = transfer_id.trim();
    if tid.is_empty() || tid.len() > 64 {
        return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
    }
    if let Some(pool) = pool {
        let transition = QuickDropTransition::Status {
            transfer_id: tid.to_string(),
            target_device_id: None,
            next_status: norm_status,
            bytes_sent,
            bytes_total: 0,
            actor: QuickDropStatusActor::ReceiverSignal,
            error,
            now_ms,
        };
        return apply_quick_drop_transition_pg(pool, &transition).await;
    }
    let mut guard = quick_drop_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.update_transfer_atomic(tid, now_ms, |slot| {
        let Some(rec) = slot else {
            return (
                None,
                Err(ApiError::NotFound("Quick Drop transfer not found".into())),
            );
        };
        let transition = QuickDropTransition::Status {
            transfer_id: rec.transfer_id.clone(),
            target_device_id: Some(rec.target_device_id),
            next_status: norm_status,
            bytes_sent,
            bytes_total: 0,
            actor: QuickDropStatusActor::ReceiverSignal,
            error,
            now_ms,
        };
        match apply_quick_drop_transition(Some(rec), &transition) {
            Ok((updated, _)) => (None, Ok(updated)),
            Err(e) => (None, Err(e)),
        }
    })
}

static CLIPBOARD_REAPER_STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Spawn the single process-wide periodic expiry cleanup task reclaiming expired
/// clipboard items (10-min TTL) and expired Quick Drop transfer rows (15-min TTL).
pub fn spawn_clipboard_expiry_reaper(pool: PgPool) {
    if CLIPBOARD_REAPER_STARTED.set(()).is_ok()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        handle.spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                interval.tick().await;
                let now = now_ms_truncated();
                if let Err(e) = sqlx::query(
                    "DELETE FROM account_clipboard_items WHERE expires_at <= $1",
                )
                .bind(now)
                .execute(&pool)
                .await
                {
                    tracing::warn!(error = %e, "clipboard expiry reaper sweep failed");
                }
                let _ = sqlx::query(
                    "DELETE FROM account_clipboard_blobs WHERE expires_at <= $1",
                )
                .bind(now)
                .execute(&pool)
                .await;
                let _ = sqlx::query(
                    "DELETE FROM quick_drop_transfers WHERE expires_at <= $1",
                )
                .bind(now)
                .execute(&pool)
                .await;
            }
        });
    }
}

/// Extractor accepting either a live authenticated User JWT (`AuthUser`) OR a live
/// non-guest, non-temporary Agent JWT (`AuthAgent`), resolving the owning `user_id`.
#[derive(Debug, Clone)]
pub struct AccountOrAgentCaller {
    pub user_id: ObjectId,
    pub source_tenant_id: Option<ObjectId>,
    pub source_device_id: Option<ObjectId>,
    pub source_device_name: Option<String>,
    pub is_agent_token: bool,
}

impl FromRequestParts<AppState> for AccountOrAgentCaller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Ok(auth_user) = AuthUser::from_request_parts(parts, state).await {
            return Ok(Self {
                user_id: auth_user.user_id,
                source_tenant_id: None,
                source_device_id: None,
                source_device_name: None,
                is_agent_token: false,
            });
        }

        #[cfg(feature = "fleet")]
        if let Some(fleet) = state.modules.fleet.as_ref()
            && let Ok(auth_agent) =
                meshharbor_mod_fleet::auth_agent::authenticate(fleet, &parts.headers).await
        {
            let is_temp = meshharbor_mod_fleet::device_invite::grant_for_agent(
                fleet,
                auth_agent.agent_id,
            )
            .await
            .map(|g| g.is_some())
            .unwrap_or(true);
            // Strictly reject guest or temporary invited devices.
            // Use canonical admission check so bootstrap owner (`jk.zhang.meta@gmail.com`)
            // and deployments with optional approval disabled are authorized consistently
            // with HTTP/WS login (`meshharbor_core::admission::require_user`).
            if !auth_agent.agent.is_guest
                && !is_temp
                && let Ok(owner) = state
                    .core
                    .users
                    .find_by_id(auth_agent.agent.owner_user_id)
                    .await
                && meshharbor_core::admission::require_user(&state.core, &owner, None).is_ok()
            {
                return Ok(Self {
                    user_id: auth_agent.agent.owner_user_id,
                    source_tenant_id: Some(auth_agent.tenant_id),
                    source_device_id: Some(auth_agent.agent_id),
                    source_device_name: Some(auth_agent.agent.name),
                    is_agent_token: true,
                });
            }
        }

        Err(ApiError::Unauthorized(
            "Valid account or enrolled device credentials required".into(),
        ))
    }
}

pub async fn ensure_clipboard_table(pool: &PgPool) -> Result<(), ApiError> {
    let mut tx = pool.begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ddl:account_clipboard_items'))")
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS account_clipboard_items (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            source_device_id TEXT NOT NULL,
            source_device_name TEXT NOT NULL,
            kind TEXT NOT NULL,
            preview TEXT NOT NULL,
            content_b64 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            meta_json TEXT
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query("ALTER TABLE account_clipboard_items ADD COLUMN IF NOT EXISTS meta_json TEXT")
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS account_clipboard_blobs (
            owner_user_id TEXT NOT NULL,
            item_id TEXT NOT NULL,
            file_index INTEGER NOT NULL,
            chunk_index INTEGER NOT NULL,
            total_chunks INTEGER NOT NULL,
            data BYTEA NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (owner_user_id, item_id, file_index, chunk_index)
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_account_clipboard_blobs_exp
         ON account_clipboard_blobs (expires_at)",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_account_clipboard_owner_exp
         ON account_clipboard_items (owner_user_id, expires_at DESC, created_at DESC)",
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    tx.commit().await.map_err(map_pg_err)?;
    spawn_clipboard_expiry_reaper(pool.clone());

    Ok(())
}

/// Immediately wipe all encrypted clipboard relay rows belonging to `user_id`
/// (invoked on logout, account suspend/reject/delete, password reset, and super-admin clear).
/// Propagates database failures instead of silently reporting success.
pub async fn purge_user_clipboard_items(core: &Core, user_id: ObjectId) -> Result<u64, ApiError> {
    ensure_clipboard_table(core.db.pool()).await?;
    let owner_hex = user_id.to_hex();
    let _ = sqlx::query("DELETE FROM account_clipboard_blobs WHERE owner_user_id = $1")
        .bind(&owner_hex)
        .execute(core.db.pool())
        .await;
    let res = sqlx::query("DELETE FROM account_clipboard_items WHERE owner_user_id = $1")
        .bind(&owner_hex)
        .execute(core.db.pool())
        .await
        .map_err(map_pg_err)?;
    Ok(res.rows_affected())
}

pub const CLIPBOARD_FILES_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
pub const CLIPBOARD_IMAGE_PROMISE_MAX_BYTES: u64 = 20 * 1024 * 1024;
pub const CLIPBOARD_BLOB_CHUNK_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const CLIPBOARD_BLOB_MAX_CHUNKS: i32 = 256;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct ClipboardStoredMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_source: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AccountClipboardPushRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub source_device_id: Option<String>,
    #[serde(default)]
    pub source_device_name: Option<String>,
    pub kind: String,
    #[serde(default)]
    pub content_b64: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub image_mime: Option<String>,
    #[serde(default)]
    pub thumbnail_b64: Option<String>,
    #[serde(default)]
    pub files: Vec<serde_json::Value>,
    #[serde(default)]
    pub transfer_source: Option<serde_json::Value>,
    #[serde(default)]
    pub transport: Option<String>,
    /// Optional initiating principal fence (`Board C #1`): when provided and not
    /// equal to the authenticated caller's `user_id`, rejected with HTTP `409 Conflict`
    /// (`"code": "principal_mismatch"`) BEFORE mutating or broadcasting clipboard state.
    #[serde(default)]
    pub expected_principal_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountClipboardItemView {
    pub id: String,
    pub owner_user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    pub agent_id: String,
    pub source_device_id: String,
    pub source_device_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub kind: String,
    pub preview: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_b64: Option<String>,
    pub size_bytes: usize,
    pub sha256: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_mime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbnail_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_source: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetch_state: Option<String>,
}

fn detect_clipboard_raster_mime(raw: &[u8]) -> Option<&'static str> {
    const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if raw.len() >= 8 && raw[..8] == PNG_MAGIC {
        return Some("image/png");
    }
    if raw.len() >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF {
        return Some("image/jpeg");
    }
    if raw.len() >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if raw.len() >= 6 && (&raw[..6] == b"GIF87a" || &raw[..6] == b"GIF89a") {
        return Some("image/gif");
    }
    if raw.len() >= 2 && &raw[..2] == b"BM" {
        return Some("image/bmp");
    }
    None
}

fn validate_clipboard_payload(
    kind: &str,
    content_b64: &str,
) -> Result<(String, Vec<u8>, String, String), ApiError> {
    let norm_kind = kind.trim().to_ascii_lowercase();
    if norm_kind != "text" && norm_kind != "image_png" {
        return Err(ApiError::BadRequest(
            "kind must be `text`, `image_png`, or `files`".into(),
        ));
    }
    let max_b64 = (CLIPBOARD_MAX_RAW_BYTES / 3 + 2) * 4 + 16;
    if content_b64.len() > max_b64 {
        return Err(ApiError::BadRequest(format!(
            "clipboard payload exceeds maximum {} bytes (5 MiB)",
            CLIPBOARD_MAX_RAW_BYTES
        )));
    }
    let raw = B64
        .decode(content_b64.trim())
        .map_err(|_| ApiError::BadRequest("Invalid base64 content_b64".into()))?;
    if raw.is_empty() || raw.len() > CLIPBOARD_MAX_RAW_BYTES {
        return Err(ApiError::BadRequest(format!(
            "clipboard payload must be 1..={} bytes (5 MiB)",
            CLIPBOARD_MAX_RAW_BYTES
        )));
    }
    let mut detected_img_label = "PNG image";
    if norm_kind == "text" {
        if std::str::from_utf8(&raw).is_err() {
            return Err(ApiError::BadRequest("text payload must be valid UTF-8".into()));
        }
    } else {
        let Some(mime) = detect_clipboard_raster_mime(&raw) else {
            return Err(ApiError::BadRequest(
                "image_png payload must be a valid raster image (PNG/JPEG/WebP/GIF/BMP)".into(),
            ));
        };
        detected_img_label = match mime {
            "image/jpeg" => "JPEG image",
            "image/webp" => "WebP image",
            "image/gif" => "GIF image",
            "image/bmp" => "BMP image",
            _ => "PNG image",
        };
    }
    let sha = hex::encode(Sha256::digest(&raw));
    let preview = if norm_kind == "text" {
        let s = String::from_utf8_lossy(&raw);
        let collapsed: String = s
            .chars()
            .map(|c| if c == '\r' || c == '\n' || c == '\t' { ' ' } else { c })
            .take(160)
            .collect();
        if s.chars().count() > 160 {
            format!("{collapsed}…")
        } else {
            collapsed
        }
    } else {
        format!("{detected_img_label} ({:.1} KiB)", (raw.len() as f64) / 1024.0)
    };
    Ok((norm_kind, raw, sha, preview))
}

struct ValidatedClipboardEnvelope {
    norm_kind: String,
    stored_b64: String,
    size_bytes: usize,
    sha256: String,
    preview: String,
    meta: ClipboardStoredMeta,
}

#[allow(clippy::too_many_arguments)]
fn validate_clipboard_push_envelope(
    kind: &str,
    content_b64: &str,
    declared_sha: Option<&str>,
    declared_size: Option<u64>,
    image_mime: Option<String>,
    thumbnail_b64: Option<String>,
    files: Vec<serde_json::Value>,
    transfer_source: Option<serde_json::Value>,
    transport: Option<String>,
) -> Result<ValidatedClipboardEnvelope, ApiError> {
    let norm_kind = kind.trim().to_ascii_lowercase();
    if let Some(ref thumb) = thumbnail_b64
        && thumb.len() > 256 * 1024
    {
        return Err(ApiError::BadRequest(
            "thumbnail_b64 exceeds 256 KiB limit".into(),
        ));
    }

    if norm_kind == "files" {
        if files.is_empty() || files.len() > 256 {
            return Err(ApiError::BadRequest(
                "files clipboard item must contain 1..=256 files".into(),
            ));
        }
        let mut total: u64 = 0;
        let mut h = Sha256::new();
        h.update(b"mhcb-files-v1\0");
        let mut first_name = String::new();
        for f in &files {
            let name = f
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .ok_or_else(|| ApiError::BadRequest("file descriptor missing valid name".into()))?;
            let fsize = f
                .get("size_bytes")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ApiError::BadRequest("file descriptor missing size_bytes".into()))?;
            let fsha = f
                .get("sha256")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| {
                    ApiError::BadRequest("file descriptor missing valid 64-hex sha256".into())
                })?;
            if first_name.is_empty() {
                first_name = name.to_string();
            }
            total = total
                .checked_add(fsize)
                .ok_or_else(|| ApiError::BadRequest("files total size overflow".into()))?;
            if total > CLIPBOARD_FILES_MAX_TOTAL_BYTES {
                return Err(ApiError::BadRequest(format!(
                    "files clipboard total size {total} exceeds 512 MiB limit"
                )));
            }
            h.update(name.as_bytes());
            h.update(b"\0");
            h.update(fsize.to_le_bytes());
            h.update(b"\0");
            h.update(fsha.to_ascii_lowercase().as_bytes());
            h.update(b"\0");
        }
        let computed_manifest_sha = hex::encode(h.finalize());
        if let Some(ds) = declared_sha.map(str::trim).filter(|s| !s.is_empty())
            && !ds.eq_ignore_ascii_case(&computed_manifest_sha)
        {
            return Err(ApiError::BadRequest(
                "files clipboard manifest sha256 mismatch".into(),
            ));
        }
        // Optional tiny inline payload (<= 5 MiB) is still allowed, otherwise empty metadata promise.
        let stored_b64 = if !content_b64.trim().is_empty() {
            let max_b64 = (CLIPBOARD_MAX_RAW_BYTES / 3 + 2) * 4 + 16;
            if content_b64.len() > max_b64 {
                return Err(ApiError::BadRequest(
                    "inline files content_b64 exceeds 5 MiB".into(),
                ));
            }
            content_b64.trim().to_string()
        } else {
            String::new()
        };
        let size_str = if total < 1024 {
            format!("{total} B")
        } else if total < 1024 * 1024 {
            format!("{:.1} KiB", (total as f64) / 1024.0)
        } else {
            format!("{:.1} MiB", (total as f64) / (1024.0 * 1024.0))
        };
        let preview = if files.len() == 1 {
            format!("{first_name} ({size_str})")
        } else {
            format!("{first_name} +{} files ({size_str})", files.len() - 1)
        };
        let has_p2p = transfer_source
            .as_ref()
            .and_then(|v| v.get("source_overlay_addr"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        return Ok(ValidatedClipboardEnvelope {
            norm_kind,
            stored_b64,
            size_bytes: total as usize,
            sha256: computed_manifest_sha,
            preview,
            meta: ClipboardStoredMeta {
                image_mime: None,
                thumbnail_b64,
                files,
                transfer_source,
                transport: transport.or_else(|| Some(if has_p2p { "p2p" } else { "relay" }.into())),
                fetch_state: Some("available".into()),
            },
        });
    }

    // Large desktop image (> 5 MiB, <= 20 MiB) sent as P2P metadata promise without bloating central relay RAM!
    if norm_kind == "image_png" && content_b64.trim().is_empty() && transfer_source.is_some() {
        let size = declared_size.unwrap_or(0);
        if size == 0 || size > CLIPBOARD_IMAGE_PROMISE_MAX_BYTES {
            return Err(ApiError::BadRequest(format!(
                "promised image size must be 1..={CLIPBOARD_IMAGE_PROMISE_MAX_BYTES} bytes (20 MiB)"
            )));
        }
        let sha = declared_sha
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                ApiError::BadRequest("promised image requires valid 64-hex sha256".into())
            })?
            .to_ascii_lowercase();
        let mime = image_mime
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "image/png" | "image/jpeg" | "image/webp" | "image/gif" | "image/bmp"
                )
            })
            .unwrap_or("image/png")
            .to_ascii_lowercase();
        let preview = format!("Image ({:.1} MiB)", (size as f64) / (1024.0 * 1024.0));
        return Ok(ValidatedClipboardEnvelope {
            norm_kind,
            stored_b64: String::new(),
            size_bytes: size as usize,
            sha256: sha,
            preview,
            meta: ClipboardStoredMeta {
                image_mime: Some(mime),
                thumbnail_b64,
                files: Vec::new(),
                transfer_source,
                transport: transport.or_else(|| Some("p2p".into())),
                fetch_state: Some("available".into()),
            },
        });
    }

    let (norm_kind, raw, sha, preview) = validate_clipboard_payload(kind, content_b64)?;
    let resolved_mime = if norm_kind == "image_png" {
        detect_clipboard_raster_mime(&raw)
            .map(str::to_string)
            .or(image_mime)
    } else {
        None
    };
    Ok(ValidatedClipboardEnvelope {
        norm_kind,
        stored_b64: content_b64.trim().to_string(),
        size_bytes: raw.len(),
        sha256: sha,
        preview,
        meta: ClipboardStoredMeta {
            image_mime: resolved_mime,
            thumbnail_b64,
            files: Vec::new(),
            transfer_source,
            transport: transport.or_else(|| Some("inline".into())),
            fetch_state: Some("ready".into()),
        },
    })
}

fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

/// Validate Quick Drop inline base64 payload against the exact decoded 4 MiB raw ceiling.
pub(crate) fn validate_quick_drop_inline_b64(b64: &str) -> Result<usize, ApiError> {
    let trimmed = b64.trim();
    // Fast-path reject grossly oversized base64 before allocating decode buffer.
    let max_b64_len = (QUICK_DROP_MAX_INLINE_RAW_BYTES / 3 + 2) * 4 + 16;
    if trimmed.len() > max_b64_len {
        return Err(ApiError::BadRequest(format!(
            "inline_content_b64 exceeds {} bytes (4 MiB) decoded raw limit",
            QUICK_DROP_MAX_INLINE_RAW_BYTES
        )));
    }
    let decoded = B64
        .decode(trimmed)
        .map_err(|_| ApiError::BadRequest("Invalid base64 inline_content_b64".into()))?;
    if decoded.len() > QUICK_DROP_MAX_INLINE_RAW_BYTES {
        return Err(ApiError::BadRequest(format!(
            "inline_content_b64 decoded size {} exceeds {} bytes (4 MiB) limit",
            decoded.len(),
            QUICK_DROP_MAX_INLINE_RAW_BYTES
        )));
    }
    Ok(decoded.len())
}

/// Truthful Clipboard transport delivery outcome preserving Redis publication errors
/// so both account and platform push endpoints return HTTP 503 when local delivery misses
/// and cluster publication fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClipboardDeliveryOutcome {
    pub delivered_local: usize,
    pub cluster_routed: bool,
    pub delivered: bool,
    pub delivery_status: &'static str,
    pub publish_error: Option<String>,
}

impl ClipboardDeliveryOutcome {
    pub(crate) fn http_status_and_ok(&self) -> (StatusCode, bool) {
        if self.delivered_local == 0 && self.publish_error.is_some() {
            (StatusCode::SERVICE_UNAVAILABLE, false)
        } else {
            (StatusCode::OK, true)
        }
    }
}

pub(crate) fn resolve_clipboard_delivery(
    delivered_local: usize,
    cluster_publish: Result<bool, String>,
) -> ClipboardDeliveryOutcome {
    match cluster_publish {
        Ok(routed) => {
            let delivery_status = if delivered_local > 0 {
                "delivered_local"
            } else if routed {
                "routed_cluster"
            } else {
                "offline"
            };
            ClipboardDeliveryOutcome {
                delivered_local,
                cluster_routed: routed,
                delivered: delivered_local > 0 || routed,
                delivery_status,
                publish_error: None,
            }
        }
        Err(err) => {
            let delivered = delivered_local > 0;
            let delivery_status = if delivered {
                "delivered_local"
            } else {
                "publish_failed"
            };
            ClipboardDeliveryOutcome {
                delivered_local,
                cluster_routed: false,
                delivered,
                delivery_status,
                publish_error: Some(err),
            }
        }
    }
}

pub(crate) fn clipboard_push_response(
    item: AccountClipboardItemView,
    delivery: &ClipboardDeliveryOutcome,
) -> (StatusCode, HeaderMap, Json<serde_json::Value>) {
    let (status, ok) = delivery.http_status_and_ok();
    let mut body = serde_json::json!({
        "ok": ok,
        "item": item,
        "delivered": delivery.delivered,
        "delivered_devices": delivery.delivered_local,
        "delivered_local": delivery.delivered_local,
        "cluster_routed": delivery.cluster_routed,
        "delivery_status": delivery.delivery_status,
    });
    if let Some(ref err) = delivery.publish_error {
        body["error"] = serde_json::json!(err);
    }
    (status, no_store_headers(), Json(body))
}

/// Persist one clipboard item for `owner_user_id` (10-min TTL, keeping latest 20 items
/// atomically inside a single transaction) and broadcast `ServerMsg::AccountClipboardSync`
/// to online own devices (or a single targeted device / guest+invited devices for super-admin).
#[allow(clippy::too_many_arguments)]
async fn store_and_broadcast_clipboard(
    state: &AppState,
    owner_user_id: ObjectId,
    source_device_id: String,
    source_device_name: String,
    validated: ValidatedClipboardEnvelope,
    explicit_id: Option<&str>,
    only_device_id: Option<ObjectId>,
    include_guest_and_invited: bool,
    superadmin_override: bool,
) -> Result<(AccountClipboardItemView, ClipboardDeliveryOutcome), ApiError> {
    let ValidatedClipboardEnvelope {
        norm_kind,
        stored_b64,
        size_bytes,
        sha256: sha,
        preview,
        meta,
    } = validated;
    ensure_clipboard_table(state.core.db.pool()).await?;

    let now = now_ms_truncated();
    let expires_at = from_millis(now.timestamp_millis() + CLIPBOARD_TTL_MS);
    let item_id = explicit_id
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(str::to_string)
        .unwrap_or_else(|| ObjectId::new().to_hex());
    let owner_hex = owner_user_id.to_hex();
    let meta_json = serde_json::to_string(&meta).ok();

    // Atomic transactional retention: serialize per owner, purge expired items,
    // upsert the new entry, and enforce the bounded 20-item ring.
    let mut tx = state.core.db.pool().begin().await.map_err(map_pg_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("account_clipboard:{owner_hex}"))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

    sqlx::query(
        "DELETE FROM account_clipboard_items WHERE owner_user_id = $1 AND expires_at <= $2",
    )
    .bind(&owner_hex)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "INSERT INTO account_clipboard_items
         (id, owner_user_id, source_device_id, source_device_name, kind, preview,
          content_b64, size_bytes, sha256, created_at, expires_at, meta_json)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         ON CONFLICT (id) DO UPDATE SET
           content_b64 = EXCLUDED.content_b64,
           preview = EXCLUDED.preview,
           size_bytes = EXCLUDED.size_bytes,
           sha256 = EXCLUDED.sha256,
           expires_at = EXCLUDED.expires_at,
           meta_json = EXCLUDED.meta_json",
    )
    .bind(&item_id)
    .bind(&owner_hex)
    .bind(&source_device_id)
    .bind(&source_device_name)
    .bind(&norm_kind)
    .bind(&preview)
    .bind(&stored_b64)
    .bind(size_bytes as i32)
    .bind(&sha)
    .bind(now)
    .bind(expires_at)
    .bind(&meta_json)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query(
        "DELETE FROM account_clipboard_items
         WHERE owner_user_id = $1
           AND id NOT IN (
               SELECT id FROM account_clipboard_items
               WHERE owner_user_id = $1
               ORDER BY created_at DESC, id DESC
               LIMIT $2
           )",
    )
    .bind(&owner_hex)
    .bind(CLIPBOARD_MAX_HISTORY_ITEMS as i64)
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    tx.commit().await.map_err(map_pg_err)?;

    // Resolve target devices.
    let target_ids: Vec<ObjectId> = if let Some(single) = only_device_id {
        vec![single]
    } else if include_guest_and_invited && superadmin_override {
        let rows = sqlx::query(
            "SELECT a.id FROM agents a
             WHERE a.owner_user_id = $1
               AND a.deleted_at IS NULL
               AND a.status != 'quarantined'",
        )
        .bind(owner_user_id)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(map_pg_err)?;
        rows.into_iter()
            .filter_map(|r| r.try_get::<ObjectId, _>("id").ok())
            .filter(|aid| aid.to_hex() != source_device_id)
            .collect()
    } else {
        let rows = sqlx::query(
            "SELECT a.id FROM agents a
             WHERE a.owner_user_id = $1
               AND a.deleted_at IS NULL
               AND a.is_guest = FALSE
               AND a.status != 'quarantined'
               AND NOT EXISTS (
                   SELECT 1 FROM device_invites di
                   WHERE di.agent_id = a.id
                     AND (di.state = 'enrolled' OR di.removal_pending = TRUE)
               )",
        )
        .bind(owner_user_id)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(map_pg_err)?;
        rows.into_iter()
            .filter_map(|r| r.try_get::<ObjectId, _>("id").ok())
            .filter(|aid| aid.to_hex() != source_device_id)
            .collect()
    };

    let mut wire_envelope = serde_json::json!({
        "id": item_id,
        "source_device_id": source_device_id,
        "source_device_name": source_device_name,
        "kind": norm_kind,
        "preview": preview,
        "content_b64": stored_b64,
        "size_bytes": size_bytes,
        "sha256": sha,
        "created_at_ms": now.timestamp_millis(),
    });
    if let Some(ref mime) = meta.image_mime {
        wire_envelope["image_mime"] = serde_json::json!(mime);
    }
    if let Some(ref thumb) = meta.thumbnail_b64 {
        wire_envelope["thumbnail_b64"] = serde_json::json!(thumb);
    }
    if !meta.files.is_empty() {
        wire_envelope["files"] = serde_json::json!(meta.files);
    }
    if let Some(ref src) = meta.transfer_source {
        wire_envelope["transfer_source"] = src.clone();
    }
    if let Some(ref tr) = meta.transport {
        wire_envelope["transport"] = serde_json::json!(tr);
    }
    if superadmin_override {
        wire_envelope["auth_basis"] = serde_json::json!("superadmin");
        wire_envelope["superadmin_override"] = serde_json::json!(true);
    }

    let mut delivered_local = 0usize;
    let mut cluster_publish: Result<bool, String> = Ok(false);
    #[cfg(feature = "fleet")]
    if let Some(fleet) = state.modules.fleet.as_ref() {
        delivered_local = fleet
            .rc_hub
            .send_account_clipboard_to_agents(&target_ids, &wire_envelope);
        if !target_ids.is_empty() {
            let hex_ids: Vec<String> = target_ids.iter().map(|i| i.to_hex()).collect();
            cluster_publish = meshharbor_mod_fleet::ctrl::publish_rc_ctrl_strict(
                &state.core,
                "account_clipboard_sync",
                serde_json::json!({
                    "agent_ids": hex_ids,
                    "item": wire_envelope,
                }),
            )
            .await
            .map_err(|e| {
                tracing::warn!(
                    owner = %owner_user_id,
                    error = %e,
                    "clipboard: cross-pod Redis publish failed"
                );
                format!("cluster publish failed: {e}")
            });
        }
    }
    let delivery = resolve_clipboard_delivery(delivered_local, cluster_publish);

    let view = AccountClipboardItemView {
        id: item_id,
        owner_user_id: owner_hex,
        owner_email: None,
        agent_id: source_device_id.clone(),
        source_device_id,
        source_device_name: source_device_name.clone(),
        device_name: Some(source_device_name),
        kind: norm_kind,
        preview,
        content_b64: None,
        size_bytes,
        sha256: sha,
        created_at_ms: now.timestamp_millis(),
        expires_at_ms: expires_at.timestamp_millis(),
        image_mime: meta.image_mime,
        thumbnail_b64: meta.thumbnail_b64,
        files: meta.files,
        transfer_source: meta.transfer_source,
        transport: meta.transport,
        fetch_state: meta.fetch_state,
    };
    Ok((view, delivery))
}

/// Strict single-account isolation guard for Universal Clipboard:
/// automatic clipboard sync is NEVER permitted across distinct MeshHarbor accounts.
pub(crate) fn ensure_clipboard_same_account(
    caller_user_id: ObjectId,
    target_owner_user_id: ObjectId,
) -> Result<(), ApiError> {
    if caller_user_id != target_owner_user_id {
        return Err(ApiError::Forbidden(
            "Universal Clipboard sync is strictly limited to your own MeshHarbor account".into(),
        ));
    }
    Ok(())
}

/// HTTP request header carrying the initiating principal fence (`Board C #1`).
pub const EXPECTED_PRINCIPAL_ID_HEADER: &str = "x-expected-principal-id";

/// Validate optional `X-Expected-Principal-Id` header and optional JSON
/// `expected_principal_id` field against the currently authenticated `caller_user_id`.
///
/// Rejects ANY mismatch (or malformed non-UTF-8 header value) immediately with
/// `StatusCode::CONFLICT` and JSON `{"code": "principal_mismatch", ...}` BEFORE
/// mutating or broadcasting clipboard state (`Board C #1`).
pub(crate) fn validate_expected_principal(
    caller_user_id: ObjectId,
    headers: &HeaderMap,
    body_expected_principal: Option<&str>,
) -> Result<(), (StatusCode, HeaderMap, Json<serde_json::Value>)> {
    let actual = caller_user_id.to_hex();
    let mismatch = || {
        (
            StatusCode::CONFLICT,
            no_store_headers(),
            Json(serde_json::json!({
                "ok": false,
                "code": "principal_mismatch",
                "error": "Authenticated principal does not match expected principal",
            })),
        )
    };

    if let Some(raw_header) = headers.get(EXPECTED_PRINCIPAL_ID_HEADER) {
        let Ok(header_str) = raw_header.to_str() else {
            return Err(mismatch());
        };
        let trimmed = header_str.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&actual) {
            return Err(mismatch());
        }
    }

    if let Some(body_expected) = body_expected_principal
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !body_expected.eq_ignore_ascii_case(&actual)
    {
        return Err(mismatch());
    }

    Ok(())
}

/// `POST /api/account/clipboard/push` — Apple Universal Clipboard all-own-device push.
pub async fn account_clipboard_push(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    headers: HeaderMap,
    Json(body): Json<AccountClipboardPushRequest>,
) -> Result<axum::response::Response, ApiError> {
    if let Err(conflict) =
        validate_expected_principal(caller.user_id, &headers, body.expected_principal_id.as_deref())
    {
        return Ok(conflict.into_response());
    }
    ensure_clipboard_same_account(caller.user_id, caller.user_id)?;
    let source_device_id = caller
        .source_device_id
        .map(|i| i.to_hex())
        .or_else(|| {
            body.source_device_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "web".to_string());
    let source_device_name = caller
        .source_device_name
        .or_else(|| {
            body.source_device_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "Web Browser".to_string());

    let validated = validate_clipboard_push_envelope(
        &body.kind,
        &body.content_b64,
        body.sha256.as_deref(),
        body.size_bytes,
        body.image_mime,
        body.thumbnail_b64,
        body.files,
        body.transfer_source,
        body.transport,
    )?;

    let (item, delivery) = store_and_broadcast_clipboard(
        &state,
        caller.user_id,
        source_device_id,
        source_device_name,
        validated,
        body.id.as_deref(),
        None,
        false,
        false,
    )
    .await?;

    Ok(clipboard_push_response(item, &delivery).into_response())
}

/// `GET /api/account/clipboard/history` — strictly own-account, unexpired (10-min TTL), `no-store`.
pub async fn account_clipboard_history(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    headers: HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    if let Err(conflict) = validate_expected_principal(caller.user_id, &headers, None) {
        return Ok(conflict.into_response());
    }
    ensure_clipboard_table(state.core.db.pool()).await?;
    let now = now_ms_truncated();
    let rows = sqlx::query(
        "SELECT id, owner_user_id, source_device_id, source_device_name, kind, preview,
                content_b64, size_bytes, sha256, created_at, expires_at, meta_json
         FROM account_clipboard_items
         WHERE owner_user_id = $1 AND expires_at > $2
         ORDER BY created_at DESC
         LIMIT $3",
    )
    .bind(caller.user_id.to_hex())
    .bind(now)
    .bind(CLIPBOARD_MAX_HISTORY_ITEMS as i64)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(decode_clipboard_row(&row, true)?);
    }
    Ok((
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({ "items": items })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
pub struct ClipboardBlobChunkQuery {
    #[serde(default)]
    pub chunk_index: Option<i32>,
    #[serde(default)]
    pub total_chunks: Option<i32>,
}

/// `PUT /api/account/clipboard/blobs/{item_id}/{file_index}` — upload one chunk (<= 4 MiB,
/// 10-min TTL) for Central Relay fallback when direct P2P overlay `:19092` is unreachable.
pub async fn account_clipboard_blob_put(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    headers: HeaderMap,
    Path((item_id, file_index)): Path<(String, u32)>,
    Query(q): Query<ClipboardBlobChunkQuery>,
    body: axum::body::Bytes,
) -> Result<axum::response::Response, ApiError> {
    if let Err(conflict) = validate_expected_principal(caller.user_id, &headers, None) {
        return Ok(conflict.into_response());
    }
    let clean_id = item_id.trim();
    if clean_id.is_empty() || clean_id.len() > 64 {
        return Err(ApiError::BadRequest("Invalid clipboard item_id".into()));
    }
    if file_index >= 256 {
        return Err(ApiError::BadRequest("file_index out of range (0..256)".into()));
    }
    if body.is_empty() || body.len() > CLIPBOARD_BLOB_CHUNK_MAX_BYTES {
        return Err(ApiError::BadRequest(format!(
            "clipboard blob chunk must be 1..={CLIPBOARD_BLOB_CHUNK_MAX_BYTES} bytes"
        )));
    }
    let chunk_index = q.chunk_index.unwrap_or(0);
    let total_chunks = q.total_chunks.unwrap_or(1);
    if chunk_index < 0 || total_chunks <= 0 || total_chunks > CLIPBOARD_BLOB_MAX_CHUNKS || chunk_index >= total_chunks {
        return Err(ApiError::BadRequest(
            "invalid chunk_index/total_chunks bounds".into(),
        ));
    }

    ensure_clipboard_table(state.core.db.pool()).await?;
    let now = now_ms_truncated();
    let expires_at = from_millis(now.timestamp_millis() + CLIPBOARD_TTL_MS);
    let owner_hex = caller.user_id.to_hex();

    sqlx::query(
        "INSERT INTO account_clipboard_blobs
         (owner_user_id, item_id, file_index, chunk_index, total_chunks, data, created_at, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (owner_user_id, item_id, file_index, chunk_index) DO UPDATE SET
           total_chunks = EXCLUDED.total_chunks,
           data = EXCLUDED.data,
           expires_at = EXCLUDED.expires_at",
    )
    .bind(&owner_hex)
    .bind(clean_id)
    .bind(file_index as i32)
    .bind(chunk_index)
    .bind(total_chunks)
    .bind(body.as_ref())
    .bind(now)
    .bind(expires_at)
    .execute(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;

    Ok((
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({
            "ok": true,
            "item_id": clean_id,
            "file_index": file_index,
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
            "bytes": body.len(),
        })),
    )
        .into_response())
}

/// `GET /api/account/clipboard/blobs/{item_id}/{file_index}` — download one chunk (`?chunk_index=N`)
/// or the reassembled relay fallback payload (`Cache-Control: no-store`, own-account scoped).
pub async fn account_clipboard_blob_get(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    req_headers: HeaderMap,
    Path((item_id, file_index)): Path<(String, u32)>,
    Query(q): Query<ClipboardBlobChunkQuery>,
) -> Result<axum::response::Response, ApiError> {
    if let Err(conflict) = validate_expected_principal(caller.user_id, &req_headers, None) {
        return Ok(conflict.into_response());
    }
    let clean_id = item_id.trim();
    if clean_id.is_empty() || clean_id.len() > 64 {
        return Err(ApiError::BadRequest("Invalid clipboard item_id".into()));
    }
    ensure_clipboard_table(state.core.db.pool()).await?;
    let now = now_ms_truncated();
    let owner_hex = caller.user_id.to_hex();

    if let Some(chunk_idx) = q.chunk_index {
        let row = sqlx::query(
            "SELECT total_chunks, data FROM account_clipboard_blobs
             WHERE owner_user_id = $1 AND item_id = $2 AND file_index = $3
               AND chunk_index = $4 AND expires_at > $5",
        )
        .bind(&owner_hex)
        .bind(clean_id)
        .bind(file_index as i32)
        .bind(chunk_idx)
        .bind(now)
        .fetch_optional(state.core.db.pool())
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| ApiError::NotFound("Clipboard relay blob chunk not found".into()))?;
        let total_chunks: i32 = row.try_get("total_chunks").map_err(map_pg_err)?;
        let data: Vec<u8> = row.try_get("data").map_err(map_pg_err)?;
        let mut headers = no_store_headers();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Ok(v) = HeaderValue::from_str(&total_chunks.to_string()) {
            headers.insert("x-meshharbor-total-chunks", v);
        }
        return Ok((StatusCode::OK, headers, data).into_response());
    }

    let rows = sqlx::query(
        "SELECT chunk_index, total_chunks, data FROM account_clipboard_blobs
         WHERE owner_user_id = $1 AND item_id = $2 AND file_index = $3 AND expires_at > $4
         ORDER BY chunk_index ASC",
    )
    .bind(&owner_hex)
    .bind(clean_id)
    .bind(file_index as i32)
    .bind(now)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;
    if rows.is_empty() {
        return Err(ApiError::NotFound("Clipboard relay blob not found".into()));
    }
    let expected_total: i32 = rows[0].try_get("total_chunks").map_err(map_pg_err)?;
    if rows.len() as i32 != expected_total {
        return Err(ApiError::NotFound("Clipboard relay blob upload incomplete".into()));
    }
    const MAX_SINGLE_SHOT_BLOB: usize = 64 * 1024 * 1024;
    let mut combined = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        let ci: i32 = row.try_get("chunk_index").map_err(map_pg_err)?;
        if ci != idx as i32 {
            return Err(ApiError::NotFound("Clipboard relay blob missing chunk".into()));
        }
        let data: Vec<u8> = row.try_get("data").map_err(map_pg_err)?;
        if combined.len().saturating_add(data.len()) > MAX_SINGLE_SHOT_BLOB {
            return Err(ApiError::BadRequest(
                "Use ?chunk_index=N for blobs larger than 64 MiB".into(),
            ));
        }
        combined.extend_from_slice(&data);
    }
    let mut headers = no_store_headers();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&expected_total.to_string()) {
        headers.insert("x-meshharbor-total-chunks", v);
    }
    Ok((StatusCode::OK, headers, combined).into_response())
}

// ─── Cross-Account Quick Drop Settings & Safe Recipient Discovery ────────────

fn quick_drop_resolve_limiter() -> &'static AuthRateLimiter {
    static LIMITER: std::sync::OnceLock<AuthRateLimiter> = std::sync::OnceLock::new();
    LIMITER.get_or_init(|| AuthRateLimiter::new(2_000, 20))
}

/// Server-authoritative Platform Superadmin User JWT determination for Quick
/// Drop administration. Never elevates agent tokens to blanket transfer access.
async fn resolve_is_platform_admin_user(core: &Core, caller: &AccountOrAgentCaller) -> bool {
    !caller.is_agent_token
        && (guards::is_platform_admin(core, caller.user_id)
            || grants::platform::web_superadmin_home(core, caller.user_id)
                .await
                .is_some())
}

/// Server-authoritative Superadmin Management Device determination for Quick
/// Drop sending and origin-bound follow-ups. Verified live against
/// `superadmin_management_device_checked`.
async fn resolve_is_superadmin_device(core: &Core, caller: &AccountOrAgentCaller) -> bool {
    if !caller.is_agent_token {
        return false;
    }
    let (Some(origin_tid), Some(origin_aid)) = (caller.source_tenant_id, caller.source_device_id)
    else {
        return false;
    };
    grants::platform::superadmin_management_device_checked(
        core,
        caller.user_id,
        origin_tid,
        origin_aid,
    )
    .await
    .ok()
    .flatten()
    .is_some()
}

pub(crate) fn normalize_cross_account_policy(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        CROSS_ACCOUNT_POLICY_NONE => Ok(CROSS_ACCOUNT_POLICY_NONE),
        CROSS_ACCOUNT_POLICY_SHARED_CONTACTS => Ok(CROSS_ACCOUNT_POLICY_SHARED_CONTACTS),
        CROSS_ACCOUNT_POLICY_ANYONE_WITH_CONFIRM => Ok(CROSS_ACCOUNT_POLICY_ANYONE_WITH_CONFIRM),
        other => Err(ApiError::BadRequest(format!(
            "accept_cross_account_from must be `none`, `shared_contacts`, or `anyone_with_confirm`, got `{other}`"
        ))),
    }
}

/// Pure recipient cross-account policy check.
/// Platform Superadmin ALWAYS bypasses recipient policy; otherwise fail-closed.
pub(crate) fn allows_cross_account_sender(
    policy: &str,
    sender_is_superadmin: bool,
    is_shared_contact: bool,
) -> bool {
    if sender_is_superadmin {
        return true;
    }
    match policy {
        CROSS_ACCOUNT_POLICY_NONE => false,
        CROSS_ACCOUNT_POLICY_SHARED_CONTACTS => is_shared_contact,
        CROSS_ACCOUNT_POLICY_ANYONE_WITH_CONFIRM => true,
        _ => false,
    }
}

/// Privacy-preserving device display label for cross-account Quick Drop discovery:
/// NEVER exposes raw hostnames, overlay IPs, or public IPs.
pub(crate) fn safe_recipient_device_display_name(
    display_name: Option<&str>,
    os_kind: &str,
) -> String {
    if let Some(d) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
        return d.to_string();
    }
    match os_kind.trim().to_ascii_lowercase().as_str() {
        "macos" => "Mac Device".to_string(),
        "windows" => "Windows Device".to_string(),
        "linux" => "Linux Device".to_string(),
        "ios" => "iOS Device".to_string(),
        "android" => "Android Device".to_string(),
        _ => "MeshHarbor Device".to_string(),
    }
}

pub(crate) fn format_sender_label(display_name: &str, username: &str) -> String {
    let dn = display_name.trim();
    let un = username.trim();
    if !dn.is_empty() && !un.is_empty() && !dn.eq_ignore_ascii_case(un) {
        format!("{dn} (@{un})")
    } else if !un.is_empty() {
        format!("@{un}")
    } else if !dn.is_empty() {
        dn.to_string()
    } else {
        "MeshHarbor User".to_string()
    }
}

pub(crate) fn is_eligible_quick_drop_recipient(approval_enabled: bool, user: &User) -> bool {
    if user.deleted_at.is_some() || !user.is_verified {
        return false;
    }
    if approval_enabled {
        meshharbor_core::device_share::require_recipient(user).is_ok()
    } else {
        !matches!(
            user.account_approval.state,
            AccountApprovalState::Rejected | AccountApprovalState::Suspended
        )
    }
}

async fn lookup_user_by_account_identifier(
    core: &Core,
    raw_account: &str,
) -> Result<Option<User>, ApiError> {
    let trimmed = raw_account.trim();
    if trimmed.is_empty()
        || trimmed.len() > 320
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Ok(None);
    }
    let res = if trimmed.contains('@') {
        core.users.find_by_email(trimmed).await
    } else {
        core.users.find_by_username(trimmed).await
    };
    match res {
        Ok(u) => Ok(Some(u)),
        Err(DaoError::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

async fn load_user_cross_account_policy(
    pool: &PgPool,
    user_id: ObjectId,
) -> Result<String, ApiError> {
    ensure_quick_drop_table(pool).await?;
    let val: Option<String> = sqlx::query_scalar(
        "SELECT accept_cross_account_from FROM account_quick_drop_settings WHERE user_id = $1",
    )
    .bind(user_id.to_hex())
    .fetch_optional(pool)
    .await
    .map_err(map_pg_err)?;
    Ok(val
        .and_then(|v| normalize_cross_account_policy(&v).ok().map(str::to_string))
        .unwrap_or_else(|| CROSS_ACCOUNT_POLICY_ANYONE_WITH_CONFIRM.to_string()))
}

async fn users_are_shared_contacts(
    pool: &PgPool,
    user_a: ObjectId,
    user_b: ObjectId,
) -> Result<bool, ApiError> {
    let now = now_ms_truncated();
    let shared: bool = sqlx::query_scalar(
        "SELECT (
            EXISTS (
                SELECT 1
                FROM tenant_members m1
                JOIN tenant_members m2 ON m1.tenant_id = m2.tenant_id
                JOIN tenants t ON t.id = m1.tenant_id
                WHERE m1.user_id = $1
                  AND m2.user_id = $2
                  AND NOT m1.is_pending
                  AND NOT m2.is_pending
                  AND t.deleted_at IS NULL
                  AND NOT t.is_archived
            )
            OR EXISTS (
                SELECT 1
                FROM device_share_grants g
                WHERE g.revoked_at IS NULL
                  AND g.expires_at > $3
                  AND (
                      (g.owner_user_id = $1 AND g.recipient_user_id = $2)
                      OR (g.owner_user_id = $2 AND g.recipient_user_id = $1)
                  )
            )
        )",
    )
    .bind(user_a)
    .bind(user_b)
    .bind(now)
    .fetch_one(pool)
    .await
    .map_err(map_pg_err)?;
    Ok(shared)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropSettingsPayload {
    pub accept_cross_account_from: String,
}

/// `GET /api/account/quick-drop/settings` — read the authenticated user's cross-account Quick Drop policy.
pub async fn account_quick_drop_get_settings(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
) -> Result<impl IntoResponse, ApiError> {
    let caller_user = state.core.users.find_by_id(caller.user_id).await?;
    meshharbor_core::admission::require_user(&state.core, &caller_user, None)?;
    let policy = load_user_cross_account_policy(state.core.db.pool(), caller.user_id).await?;
    Ok((
        StatusCode::OK,
        no_store_headers(),
        Json(QuickDropSettingsPayload {
            accept_cross_account_from: policy,
        }),
    ))
}

/// `PUT /api/account/quick-drop/settings` — update the authenticated user's cross-account Quick Drop policy.
pub async fn account_quick_drop_put_settings(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    Json(body): Json<QuickDropSettingsPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let caller_user = state.core.users.find_by_id(caller.user_id).await?;
    meshharbor_core::admission::require_user(&state.core, &caller_user, None)?;
    let policy = normalize_cross_account_policy(&body.accept_cross_account_from)?;
    ensure_quick_drop_table(state.core.db.pool()).await?;
    let now = now_ms_truncated();
    sqlx::query(
        "INSERT INTO account_quick_drop_settings (user_id, accept_cross_account_from, updated_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (user_id) DO UPDATE SET
           accept_cross_account_from = EXCLUDED.accept_cross_account_from,
           updated_at = EXCLUDED.updated_at",
    )
    .bind(caller.user_id.to_hex())
    .bind(policy)
    .bind(now)
    .execute(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;
    Ok((
        StatusCode::OK,
        no_store_headers(),
        Json(QuickDropSettingsPayload {
            accept_cross_account_from: policy.to_string(),
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct QuickDropResolveRecipientRequest {
    pub recipient_account: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropRecipientDeviceView {
    pub device_id: String,
    pub display_name: String,
    pub os_kind: String,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuickDropResolveRecipientResponse {
    pub recipient_user_id: String,
    pub recipient_label: String,
    pub devices: Vec<QuickDropRecipientDeviceView>,
}

/// `POST /api/account/quick-drop/resolve-recipient` — safe, rate-limited, anti-enumeration
/// cross-account Quick Drop recipient discovery. Returns ONLY online eligible devices
/// (`{ device_id, display_name, os_kind, online: true }`) with ZERO overlay IPs, ZERO public
/// IPs, ZERO raw hostnames, and ZERO offline device inventory.
pub async fn account_quick_drop_resolve_recipient(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    Json(body): Json<QuickDropResolveRecipientRequest>,
) -> Result<axum::response::Response, ApiError> {
    let caller_user = state.core.users.find_by_id(caller.user_id).await?;
    meshharbor_core::admission::require_user(&state.core, &caller_user, None)?;

    let sender_is_superadmin = resolve_is_platform_admin_user(&state.core, &caller).await
        || resolve_is_superadmin_device(&state.core, &caller).await;
    if !sender_is_superadmin {
        let key_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        if let Err(retry_after) = quick_drop_resolve_limiter().check(key_ip, &caller.user_id.to_hex()) {
            let mut headers = no_store_headers();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                headers.insert(header::RETRY_AFTER, val);
            }
            return Ok((
                StatusCode::TOO_MANY_REQUESTS,
                headers,
                Json(serde_json::json!({
                    "error": "too_many_requests",
                    "message": "Too many recipient lookup requests; please retry shortly",
                })),
            )
                .into_response());
        }
    }

    let unavailable = || ApiError::NotFound(QUICK_DROP_RECIPIENT_UNAVAILABLE_ERR.to_string());
    let Some(recipient_user) =
        lookup_user_by_account_identifier(&state.core, &body.recipient_account).await?
    else {
        return Err(unavailable());
    };
    let Some(recipient_id) = recipient_user.id else {
        return Err(unavailable());
    };
    if !sender_is_superadmin
        && (recipient_id == caller.user_id
            || !is_eligible_quick_drop_recipient(
                state.core.settings.auth.account_approval.enabled,
                &recipient_user,
            ))
    {
        return Err(unavailable());
    }
    if sender_is_superadmin && recipient_user.deleted_at.is_some() {
        return Err(unavailable());
    }

    if !sender_is_superadmin {
        let policy = load_user_cross_account_policy(state.core.db.pool(), recipient_id).await?;
        let shared = if policy == CROSS_ACCOUNT_POLICY_SHARED_CONTACTS {
            users_are_shared_contacts(state.core.db.pool(), caller.user_id, recipient_id).await?
        } else {
            false
        };
        if !allows_cross_account_sender(&policy, false, shared) {
            return Err(unavailable());
        }
    }

    let rows = sqlx::query(
        "SELECT a.id, a.display_name, a.os, a.status, a.last_seen_at
         FROM agents a
         WHERE a.owner_user_id = $1
           AND a.deleted_at IS NULL
           AND a.status != 'quarantined'
           AND ($2 OR (
               a.is_guest = FALSE
               AND NOT EXISTS (
                   SELECT 1 FROM device_invites di
                   WHERE di.agent_id = a.id
                     AND (di.state = 'enrolled' OR di.removal_pending = TRUE)
               )
           ))
         ORDER BY a.last_seen_at DESC, a.id ASC",
    )
    .bind(recipient_id)
    .bind(sender_is_superadmin)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let candidate_ids: Vec<ObjectId> = rows
        .iter()
        .filter_map(|r| r.try_get::<ObjectId, _>("id").ok())
        .collect();
    let redis_fresh: std::collections::HashSet<ObjectId> = if !candidate_ids.is_empty()
        && let Some(redis) = &state.core.redis_pubsub
    {
        let hexes: Vec<String> = candidate_ids.iter().map(|i| i.to_hex()).collect();
        match tokio::time::timeout(
            std::time::Duration::from_millis(200),
            redis.agent_presence_get_many(&hexes),
        )
        .await
        {
            Ok(Ok(vals)) => candidate_ids
                .iter()
                .copied()
                .zip(vals)
                .filter_map(|(id, v)| v.map(|_| id))
                .collect(),
            _ => std::collections::HashSet::new(),
        }
    } else {
        std::collections::HashSet::new()
    };

    let now = now_ms_truncated();
    #[cfg(feature = "fleet")]
    let fleet_ref = state.modules.fleet.as_ref();

    let mut devices = Vec::new();
    for row in rows {
        let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
        let status: String = row.try_get("status").map_err(map_pg_err)?;
        let last_seen_at: DbDateTime = row.try_get("last_seen_at").map_err(map_pg_err)?;
        let hub_online = {
            #[cfg(feature = "fleet")]
            {
                fleet_ref.is_some_and(|f| f.rc_hub.is_agent_online(id))
            }
            #[cfg(not(feature = "fleet"))]
            {
                false
            }
        };
        let recently_seen = status.eq_ignore_ascii_case("online")
            && (now.timestamp_millis() - last_seen_at.timestamp_millis()) < 90_000;
        let online = hub_online || redis_fresh.contains(&id) || recently_seen;
        if !online {
            continue;
        }
        let disp: Option<String> = row.try_get("display_name").map_err(map_pg_err)?;
        let os_kind: String = row.try_get("os").map_err(map_pg_err)?;
        devices.push(QuickDropRecipientDeviceView {
            device_id: id.to_hex(),
            display_name: safe_recipient_device_display_name(disp.as_deref(), &os_kind),
            os_kind,
            online: true,
        });
    }

    if !sender_is_superadmin && devices.is_empty() {
        return Err(unavailable());
    }

    let recipient_label =
        format_sender_label(&recipient_user.display_name, &recipient_user.username);
    Ok((
        StatusCode::OK,
        no_store_headers(),
        Json(QuickDropResolveRecipientResponse {
            recipient_user_id: recipient_id.to_hex(),
            recipient_label,
            devices,
        }),
    )
        .into_response())
}

// ─── Quick Drop Relay (Unified RBAC Capability Matrix + Cross-Account) ───────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QuickDropOfferAuthority {
    pub is_own_device: bool,
    pub cross_account: bool,
    pub requires_receiver_consent: bool,
    pub superadmin_auto_accept: bool,
    pub auth_basis: &'static str,
}

/// Pure server-authoritative offer authority matrix:
/// 1. Platform Superadmin (`sender_is_superadmin == true`): ALWAYS auto-accepted without
///    confirmation (`superadmin_auto_accept = true`, `requires_receiver_consent = false`)!
/// 2. Own device (`sender_user_id == target_owner_user_id`): own-account drop.
/// 3. Ordinary cross-account sender (`has_share_grant || cross_account_policy_allows`):
///    ALWAYS forces `requires_receiver_consent = true`, `superadmin_auto_accept = false`!
/// 4. Denied otherwise (`403 Forbidden`).
pub(crate) fn resolve_offer_authority(
    sender_user_id: ObjectId,
    target_owner_user_id: ObjectId,
    sender_is_superadmin: bool,
    has_share_grant: bool,
    cross_account_policy_allows: bool,
) -> Result<QuickDropOfferAuthority, ApiError> {
    let cross_account = sender_user_id != target_owner_user_id;
    if !cross_account {
        return Ok(QuickDropOfferAuthority {
            is_own_device: true,
            cross_account: false,
            requires_receiver_consent: false,
            superadmin_auto_accept: false,
            auth_basis: "owner",
        });
    }
    if sender_is_superadmin {
        return Ok(QuickDropOfferAuthority {
            is_own_device: false,
            cross_account: true,
            requires_receiver_consent: false,
            superadmin_auto_accept: true,
            auth_basis: "superadmin",
        });
    }
    if has_share_grant {
        return Ok(QuickDropOfferAuthority {
            is_own_device: false,
            cross_account: true,
            requires_receiver_consent: true,
            superadmin_auto_accept: false,
            auth_basis: "share_grant",
        });
    }
    if cross_account_policy_allows {
        return Ok(QuickDropOfferAuthority {
            is_own_device: false,
            cross_account: true,
            requires_receiver_consent: true,
            superadmin_auto_accept: false,
            auth_basis: "cross_account",
        });
    }
    Err(ApiError::Forbidden(
        "Quick Drop denied: recipient does not accept cross-account Quick Drop from your account"
            .into(),
    ))
}

/// Strict per-action authorization matrix for every follow-up Quick Drop action:
/// - `chunk` / `complete`: ONLY `sender_user_id` (or Platform Superadmin);
/// - `accept` / `reject`: ONLY `target_owner_user_id` (or the target receiver daemon);
/// - `cancel`: `sender_user_id` OR `target_owner_user_id` (or target daemon / superadmin);
/// - `status`: `sender_user_id` OR `target_owner_user_id` (or target daemon / superadmin;
///   `status = "completed"` is additionally restricted strictly to receiver actor);
/// - `offer` (retry): ONLY `sender_user_id` (or Platform Superadmin).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn authorize_quick_drop_action(
    action: &str,
    tracked: &TrackedQuickDropTransfer,
    caller_user_id: ObjectId,
    caller_device_id: Option<ObjectId>,
    is_agent_token: bool,
    is_superadmin: bool,
) -> Result<(), ApiError> {
    authorize_quick_drop_action_checked(
        action,
        tracked,
        caller_user_id,
        caller_device_id,
        is_agent_token,
        is_superadmin,
        false,
    )
}

/// Strict per-action authorization matrix for follow-up Quick Drop actions,
/// separating blanket Platform Admin User JWT authority from origin-bound
/// Superadmin Management Device authority:
/// - `chunk` / `complete`: `sender` (bound to `origin_device_id` + live
///   `is_superadmin_device` for agent tokens) OR `is_platform_admin_user`;
/// - `accept` / `reject`: ONLY `target_owner_user_id` (User JWT) or exact
///   `target_device_id` daemon;
/// - `cancel` / `status`: `sender` OR `recipient` OR `is_platform_admin_user`.
pub(crate) fn authorize_quick_drop_action_checked(
    action: &str,
    tracked: &TrackedQuickDropTransfer,
    caller_user_id: ObjectId,
    caller_device_id: Option<ObjectId>,
    is_agent_token: bool,
    is_platform_admin_user: bool,
    is_superadmin_device: bool,
) -> Result<(), ApiError> {
    let is_sender_user = caller_user_id == tracked.sender_user_id;
    let is_sender = if !is_sender_user {
        false
    } else if is_agent_token {
        let origin_ok = match tracked.origin_device_id {
            Some(origin) => caller_device_id == Some(origin),
            None => !tracked.superadmin_auto_accept,
        };
        let superadmin_ok = !tracked.superadmin_auto_accept || is_superadmin_device;
        origin_ok && superadmin_ok
    } else {
        true
    };
    let is_recipient = (!is_agent_token && caller_user_id == tracked.target_owner_user_id)
        || (is_agent_token && caller_device_id == Some(tracked.target_device_id));
    let allowed = match action {
        "offer" | "chunk" | "complete" => is_sender || is_platform_admin_user,
        "accept" | "reject" => is_recipient,
        "cancel" | "status" => is_sender || is_recipient || is_platform_admin_user,
        _ => false,
    };
    if !allowed {
        return Err(ApiError::Forbidden(format!(
            "Quick Drop action `{action}` is not authorized for this account"
        )));
    }
    Ok(())
}

/// Pure validation for sender `action = "complete"`:
/// - Requires existing transfer matching `target_device_id`;
/// - Rejects non-accepted cross-account transfers fail-closed (`409 Conflict`);
/// - Rejects terminal non-completed transfers (`409 Conflict`);
/// - Rejects pending chunks or incomplete byte counts (`400 BadRequest`).
pub(crate) fn validate_complete_transition(
    existing: Option<&TrackedQuickDropTransfer>,
    target_device_id: ObjectId,
) -> Result<(), ApiError> {
    let Some(cur) = existing else {
        return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
    };
    if cur.target_device_id != target_device_id {
        return Err(ApiError::Forbidden(
            "target_device_id does not match tracked transfer".into(),
        ));
    }
    if cur.status == "completed" {
        return Ok(());
    }
    if is_terminal_quick_drop_status(&cur.status) {
        return Err(ApiError::Conflict(format!(
            "Quick Drop transfer is already in terminal state `{}`",
            cur.status
        )));
    }
    if cur.status == "awaiting_accept"
        || (cur.cross_account && !cur.superadmin_auto_accept && cur.status != "sending")
    {
        return Err(ApiError::Conflict(
            "Cross-account Quick Drop requires explicit recipient acceptance before completion"
                .into(),
        ));
    }
    if !cur.pending_chunks.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "Cannot signal Quick Drop completion: {} chunk(s) still pending",
            cur.pending_chunks.len()
        )));
    }
    if cur.bytes_sent != cur.bytes_total {
        return Err(ApiError::BadRequest(format!(
            "Cannot signal Quick Drop completion: bytes_sent ({}) != bytes_total ({})",
            cur.bytes_sent, cur.bytes_total
        )));
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
pub struct QuickDropRelayRequest {
    /// Lifecycle action: `"offer"` (default), `"chunk"`, `"complete"`, `"accept"`, `"reject"`,
    /// `"respond"` (paired with `accept: bool`), `"cancel"`, or `"status"`.
    #[serde(default, alias = "signal_type")]
    pub action: Option<String>,
    #[serde(default)]
    pub accept: Option<bool>,
    #[serde(default)]
    pub transfer_id: Option<String>,
    #[serde(default)]
    pub source_device_id: Option<String>,
    #[serde(default)]
    pub source_device_name: Option<String>,
    /// Optional recipient MeshHarbor username or email for cross-account Quick Drop
    /// (`"隔空传书"`). Verified against `target_device_id`'s owner on the server.
    #[serde(default)]
    pub recipient_account: Option<String>,
    /// Required for `"offer"`; optional for follow-up actions (`"chunk"`, `"complete"`,
    /// `"accept"`, `"reject"`, `"respond"`, `"cancel"`, `"status"`) where it is resolved
    /// from the tracked transfer while strictly enforcing ownership / RBAC.
    #[serde(default)]
    pub target_device_id: Option<String>,
    /// Required (`"text"` or `"file"`) for `"offer"`; optional for follow-up actions
    /// (defaults to the tracked transfer's `kind` or `"file"`).
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub text_preview: Option<String>,
    #[serde(default)]
    pub bytes_total: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub inline_content_b64: Option<String>,
    #[serde(default)]
    pub chunk_index: Option<u32>,
    #[serde(default)]
    pub total_chunks: Option<u32>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub chunk_bytes: Option<u64>,
    #[serde(default)]
    pub chunk_sha256: Option<String>,
    #[serde(default)]
    pub chunk_b64: Option<String>,
    #[serde(default)]
    pub chunked: Option<bool>,
    #[serde(default)]
    pub chunk_size: Option<u64>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub bytes_sent: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
    /// Ignored for ALL non-superadmin callers; server computes `superadmin_auto_accept`
    /// exclusively from verified Platform Superadmin identity.
    #[serde(default)]
    pub auto_accept: bool,
    /// Client-supplied spoofed field is strictly ignored/overwritten by the server.
    #[serde(default)]
    pub superadmin_auto_accept: bool,
}

/// Strictly validate action-scoped payload fields on `POST /api/account/quick-drop/relay`
/// so mixed or action-mismatched payloads can NEVER bypass byte accounting or dispatch
/// unvalidated bytes:
/// - Rejects any request carrying BOTH `inline_content_b64` and `chunk_b64` (`400`).
/// - Rejects `inline_content_b64` on any action other than `"offer"` (`400`).
/// - Rejects `chunk_b64` on any action other than `"chunk"` (`400`).
/// - On `"chunk"`, requires non-empty `chunk_b64` and `chunk_index` (`400`).
fn validate_quick_drop_relay_payloads(
    action: &str,
    body: &QuickDropRelayRequest,
) -> Result<(Option<usize>, Option<usize>), ApiError> {
    if body.inline_content_b64.is_some() && body.chunk_b64.is_some() {
        return Err(ApiError::BadRequest(
            "Quick Drop request cannot supply both inline_content_b64 and chunk_b64".into(),
        ));
    }
    if body.inline_content_b64.is_some() && action != "offer" {
        return Err(ApiError::BadRequest(format!(
            "inline_content_b64 is only allowed for Quick Drop action `offer`, not `{action}`"
        )));
    }
    if body.chunk_b64.is_some() && action != "chunk" {
        return Err(ApiError::BadRequest(format!(
            "chunk_b64 is only allowed for Quick Drop action `chunk`, not `{action}`"
        )));
    }
    let inline_decoded_len = match (action, body.inline_content_b64.as_deref()) {
        ("offer", Some(b64)) => Some(validate_quick_drop_inline_b64(b64)?),
        _ => None,
    };
    let chunk_decoded_len = match (action, body.chunk_b64.as_deref()) {
        ("chunk", Some(b64)) => Some(validate_quick_drop_inline_b64(b64)?),
        _ => None,
    };
    if action == "chunk" {
        let Some(dec_len) = chunk_decoded_len else {
            return Err(ApiError::BadRequest(
                "chunk_b64 is required for Quick Drop action `chunk`".into(),
            ));
        };
        if dec_len == 0 {
            return Err(ApiError::BadRequest(
                "Quick Drop chunk payload must not be empty".into(),
            ));
        }
        if body.chunk_index.is_none() {
            return Err(ApiError::BadRequest(
                "chunk_index is required for Quick Drop action `chunk`".into(),
            ));
        }
    }
    Ok((inline_decoded_len, chunk_decoded_len))
}

/// Construct the outbound Quick Drop signal JSON with strict action-gated payload forwarding
/// (defense-in-depth): `"offer"` forwards only `inline_content_b64`, `"chunk"` forwards only
/// `chunk_b64` + server-decoded `chunk_bytes`, and control actions (`"accept"`, `"reject"`,
/// `"cancel"`) forward neither payload field.
#[allow(clippy::too_many_arguments)]
fn build_quick_drop_signal_payload(
    action: &str,
    transfer_id: &str,
    source_device_id: &str,
    source_device_name: &str,
    sender_user_id: ObjectId,
    sender_label: &str,
    target_owner_user_id: ObjectId,
    is_own_device: bool,
    auth_basis: &str,
    kind: &str,
    bytes_total: u64,
    chunk_decoded_len: Option<usize>,
    superadmin_auto_accept: bool,
    body: &QuickDropRelayRequest,
) -> serde_json::Value {
    let cross_account = sender_user_id != target_owner_user_id;
    let mut signal_payload = serde_json::json!({
        "signal_type": action,
        "action": action,
        "transfer_id": transfer_id,
        "source_device_id": source_device_id,
        "source_device_name": source_device_name,
        "sender_user_id": sender_user_id.to_hex(),
        "sender_label": sender_label,
        "target_owner_user_id": target_owner_user_id.to_hex(),
        "cross_account": cross_account,
        "is_own_device": is_own_device && !cross_account,
        "auth_basis": auth_basis,
        "superadmin_auto_accept": superadmin_auto_accept,
        "kind": kind,
        "file_name": body.file_name,
        "text_preview": body.text_preview,
        "bytes_total": bytes_total,
        "sha256": body.sha256,
    });
    match action {
        "offer" => {
            if let Some(ref ib64) = body.inline_content_b64 {
                signal_payload["inline_content_b64"] = serde_json::json!(ib64);
            }
            if let Some(tc) = body.total_chunks {
                signal_payload["total_chunks"] = serde_json::json!(tc);
            }
            if let Some(ch) = body.chunked {
                signal_payload["chunked"] = serde_json::json!(ch);
            }
            if let Some(cs) = body.chunk_size {
                signal_payload["chunk_size"] = serde_json::json!(cs);
            }
        }
        "chunk" => {
            if let Some(idx) = body.chunk_index {
                signal_payload["chunk_index"] = serde_json::json!(idx);
            }
            if let Some(tc) = body.total_chunks {
                signal_payload["total_chunks"] = serde_json::json!(tc);
            }
            if let Some(off) = body.offset {
                signal_payload["offset"] = serde_json::json!(off);
            }
            if let Some(decoded_len) = chunk_decoded_len {
                // Always stamp exact server-decoded byte length — never trust client-declared `chunk_bytes`.
                signal_payload["chunk_bytes"] = serde_json::json!(decoded_len as u64);
            }
            if let Some(ref csha) = body.chunk_sha256 {
                signal_payload["chunk_sha256"] = serde_json::json!(csha);
            }
            if let Some(ref cb64) = body.chunk_b64 {
                signal_payload["chunk_b64"] = serde_json::json!(cb64);
            }
        }
        "accept" | "reject" => {
            signal_payload["accept"] = serde_json::json!(action == "accept");
        }
        _ => {}
    }
    if let Some(ref err) = body.error {
        signal_payload["error"] = serde_json::json!(err);
    }
    if superadmin_auto_accept {
        signal_payload["auto_accept"] = serde_json::json!(true);
    }
    signal_payload
}

/// Pure decision gate for same-account Quick Drop offers enforcing the 3-tier
/// one-way device hierarchy (`management` > `standard` > `invited`) and guest
/// isolation without ever allowing untrusted `body.source_device_id` to elevate
/// User JWTs.
#[allow(clippy::too_many_arguments)]
fn decide_same_account_quick_drop_files_gate(
    is_agent_token: bool,
    caller_source_device_id: Option<ObjectId>,
    is_platform_admin_user: bool,
    sender_can_superadmin_send: bool,
    target_is_guest: bool,
    target_is_mgmt: bool,
    agent_origin_files_allowed: bool,
    browser_paired_files_allowed: bool,
    body_source_files_allowed: Option<bool>,
) -> Result<(), ApiError> {
    if target_is_guest && !sender_can_superadmin_send {
        return Err(ApiError::Forbidden(
            "Quick Drop denied: target guest device requires superadmin authority".into(),
        ));
    }
    if is_agent_token {
        if caller_source_device_id.is_none() {
            return Err(ApiError::Forbidden(
                "Quick Drop denied: agent token missing originating device identity".into(),
            ));
        }
        if !agent_origin_files_allowed {
            return Err(ApiError::Forbidden(
                "Quick Drop denied: source device is not allowed to send files to this target device"
                    .into(),
            ));
        }
    } else if !is_platform_admin_user {
        if target_is_mgmt && !browser_paired_files_allowed {
            return Err(ApiError::Forbidden(
                "Quick Drop denied: target management device requires management authorization"
                    .into(),
            ));
        }
        if body_source_files_allowed == Some(false) {
            return Err(ApiError::Forbidden(
                "Quick Drop denied: source device is not allowed to send files to this target device"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// `POST /api/account/quick-drop/relay` — enforces the Unified RBAC Capability Matrix
/// across the full Quick Drop lifecycle (`offer`, `chunk`, `accept`, `reject`, `cancel`, `status`):
/// 1. Super-Admin (`trusted_superadmin_home` PersonalWeb `:57006` ONLY): permitted across all live
///    devices with explicit audit log (and optional `auto_accept`).
/// 2. Account Owner: permitted to any live non-deleted device they own (`is_own_device = true`).
/// 3. Share Recipient: permitted ONLY when a live, non-revoked, non-expired `device_share_grants`
///    row grants `files_write` (forces `is_own_device = false`, `requires_receiver_consent = true`).
/// 4. Receiving Target Daemon (agent JWT for `target_device_id`): permitted to post authoritative
///    `accept`/`reject`/`cancel`/`status` lifecycle updates for transfers targeting itself.
/// 5. Temporary Guest / Suspended / Expired / Revoked: DENIED (`403`).
pub async fn account_quick_drop_relay(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    Json(body): Json<QuickDropRelayRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let action = normalize_quick_drop_action(body.action.as_deref(), body.accept)?;
    let now_ms = now_ms_truncated().timestamp_millis();

    if body.bytes_total > QUICK_DROP_MAX_FILE_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Quick Drop size {} exceeds 512 MiB ceiling",
            body.bytes_total
        )));
    }
    let (inline_decoded_len, chunk_decoded_len) = validate_quick_drop_relay_payloads(action, &body)?;

    let caller_user = state.core.users.find_by_id(caller.user_id).await?;
    meshharbor_core::admission::require_user(&state.core, &caller_user, None)?;

    let is_platform_admin_user = resolve_is_platform_admin_user(&state.core, &caller).await;
    let is_superadmin_device = resolve_is_superadmin_device(&state.core, &caller).await;
    let sender_label = format_sender_label(&caller_user.display_name, &caller_user.username);

    let requested_tid = body
        .transfer_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(str::to_string);

    if action != "offer" && requested_tid.is_none() {
        return Err(ApiError::BadRequest(format!(
            "transfer_id is required for Quick Drop action `{action}`"
        )));
    }

    // Load transfer metadata for RBAC & target resolution. All state-machine checks,
    // terminal monotonicity, chunk deduplication, and byte bounds execute atomically
    // inside `reserve_quick_drop_transition_pg_with_origin` BEFORE any WS/Redis dispatch!
    let existing_tracked = match requested_tid.as_deref() {
        Some(tid) => load_quick_drop_transfer_pg(state.core.db.pool(), tid, now_ms).await?,
        None => None,
    };

    if let Some(ref tracked) = existing_tracked {
        if !QuickDropTransferTracker::can_access_checked(
            tracked,
            caller.user_id,
            caller.source_device_id,
            caller.is_agent_token,
            is_platform_admin_user,
            is_superadmin_device,
        ) {
            return Err(ApiError::Forbidden(
                "Quick Drop denied: transfer belongs to another account".into(),
            ));
        }
        authorize_quick_drop_action_checked(
            action,
            tracked,
            caller.user_id,
            caller.source_device_id,
            caller.is_agent_token,
            is_platform_admin_user,
            is_superadmin_device,
        )?;
    }

    let target_id = match body
        .target_device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let parsed = ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid target_device_id".into()))?;
            if let Some(ref tracked) = existing_tracked
                && action != "offer"
                && tracked.target_device_id != parsed
            {
                return Err(ApiError::Forbidden(
                    "target_device_id does not match tracked transfer".into(),
                ));
            }
            parsed
        }
        None => match existing_tracked.as_ref() {
            Some(tracked) if action != "offer" => tracked.target_device_id,
            _ if action == "offer" => {
                return Err(ApiError::BadRequest("target_device_id is required".into()));
            }
            _ => {
                return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
            }
        },
    };

    let kind = match body
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(k) => {
            let norm = k.to_ascii_lowercase();
            if norm != "text" && norm != "file" {
                return Err(ApiError::BadRequest(
                    "kind must be `text` or `file`".into(),
                ));
            }
            norm
        }
        None if action == "offer" => {
            return Err(ApiError::BadRequest(
                "kind must be `text` or `file`".into(),
            ));
        }
        None => existing_tracked
            .as_ref()
            .map(|t| t.kind.clone())
            .unwrap_or_else(|| "file".to_string()),
    };

    // Load target device cleanly (fail closed if deleted/quarantined/not found).
    let target_row = sqlx::query(
        "SELECT id, tenant_id, owner_user_id, name, status, deleted_at, is_guest
         FROM agents WHERE id = $1",
    )
    .bind(target_id)
    .fetch_optional(state.core.db.pool())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| ApiError::NotFound("Target device not found".into()))?;

    let deleted_at: Option<DbDateTime> = target_row.try_get("deleted_at").map_err(map_pg_err)?;
    let status: String = target_row.try_get("status").map_err(map_pg_err)?;
    let target_tenant_id: ObjectId = target_row.try_get("tenant_id").map_err(map_pg_err)?;
    let target_owner: ObjectId = target_row.try_get("owner_user_id").map_err(map_pg_err)?;
    let target_is_guest: bool = target_row.try_get("is_guest").map_err(map_pg_err)?;

    if deleted_at.is_some()
        || (!is_platform_admin_user && status.eq_ignore_ascii_case("quarantined"))
    {
        return Err(ApiError::Forbidden("Target device is unavailable".into()));
    }

    // Capability separation for superadmin management device cross-account
    // sends and follow-ups: verify target tenant is active/non-archived and
    // the origin management device holds `Capability::Files` for the target.
    let superadmin_device_permitted = if is_superadmin_device && target_owner != caller.user_id {
        let tenant_active = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tenants WHERE id = $1 AND deleted_at IS NULL AND NOT is_archived)",
        )
        .bind(target_tenant_id)
        .fetch_one(state.core.db.pool())
        .await
        .map_err(map_pg_err)?;
        tenant_active
            && grants::access(
                &state.core,
                target_tenant_id,
                caller.user_id,
                caller.source_device_id,
                target_id,
            )
            .await
            .allows(grants::Capability::Files)
    } else {
        false
    };
    let sender_can_superadmin_send = is_platform_admin_user || superadmin_device_permitted;

    // On follow-up actions by a superadmin management device against a
    // `superadmin_auto_accept` transfer, re-check capability & target tenant liveness.
    if let Some(ref tracked) = existing_tracked
        && caller.is_agent_token
        && tracked.superadmin_auto_accept
        && caller.source_device_id != Some(tracked.target_device_id)
        && !superadmin_device_permitted
    {
        return Err(ApiError::Forbidden(
            "Quick Drop denied: superadmin device capability or target is no longer valid".into(),
        ));
    }

    let is_target_receiver_daemon = caller.is_agent_token
        && caller.source_device_id == Some(target_id)
        && matches!(action, "accept" | "reject" | "cancel" | "status");

    let authority = if let Some(ref tracked) = existing_tracked
        && action != "offer"
    {
        // Follow-up action already strictly authorized by `authorize_quick_drop_action_checked` above!
        QuickDropOfferAuthority {
            is_own_device: !tracked.cross_account,
            cross_account: tracked.cross_account,
            requires_receiver_consent: tracked.cross_account && !tracked.superadmin_auto_accept,
            superadmin_auto_accept: tracked.superadmin_auto_accept,
            auth_basis: if tracked.superadmin_auto_accept {
                "superadmin"
            } else if is_target_receiver_daemon {
                "receiver_daemon"
            } else if tracked.cross_account {
                "cross_account"
            } else {
                "owner"
            },
        }
    } else if action != "offer" {
        // Reject/cancel on a transfer not yet in PG: enforce recipient-only for reject and
        // participant-only for cancel.
        if action == "reject" && caller.user_id != target_owner && !is_target_receiver_daemon {
            return Err(ApiError::Forbidden(
                "Quick Drop reject is only authorized for the recipient".into(),
            ));
        }
        if action == "cancel"
            && caller.user_id != target_owner
            && !is_target_receiver_daemon
            && !is_platform_admin_user
        {
            return Err(ApiError::Forbidden(
                "Quick Drop cancel is not authorized for this account".into(),
            ));
        }
        if matches!(action, "chunk" | "complete" | "accept" | "status") {
            return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
        }
        QuickDropOfferAuthority {
            is_own_device: caller.user_id == target_owner,
            cross_account: caller.user_id != target_owner,
            requires_receiver_consent: caller.user_id != target_owner && !is_platform_admin_user,
            superadmin_auto_accept: is_platform_admin_user && caller.user_id != target_owner,
            auth_basis: if is_target_receiver_daemon {
                "receiver_daemon"
            } else if is_platform_admin_user {
                "superadmin"
            } else if caller.user_id == target_owner {
                "owner"
            } else {
                "cross_account"
            },
        }
    } else if target_owner == caller.user_id {
        let mut target_is_mgmt = false;
        let mut agent_origin_files_allowed = false;
        let mut browser_paired_files_allowed = false;
        let mut body_source_files_allowed = None;
        if caller.is_agent_token {
            if let Some(origin_id) = caller.source_device_id {
                agent_origin_files_allowed = grants::access(
                    &state.core,
                    target_tenant_id,
                    caller.user_id,
                    Some(origin_id),
                    target_id,
                )
                .await
                .allows(grants::Capability::Files);
            }
        } else if !is_platform_admin_user {
            target_is_mgmt = match grants::management_devices(&state.core, target_tenant_id).await {
                Ok(ids) => ids.is_some_and(|set| set.contains(&target_id)),
                Err(ApiError::Forbidden(_)) => true,
                Err(e) => return Err(e),
            };
            if target_is_mgmt {
                browser_paired_files_allowed = grants::access(
                    &state.core,
                    target_tenant_id,
                    caller.user_id,
                    None,
                    target_id,
                )
                .await
                .allows(grants::Capability::Files);
            }
            if let Some(body_src) = body
                .source_device_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|raw| ObjectId::parse_str(raw).ok())
            {
                body_source_files_allowed = Some(
                    grants::access(
                        &state.core,
                        target_tenant_id,
                        caller.user_id,
                        Some(body_src),
                        target_id,
                    )
                    .await
                    .allows(grants::Capability::Files),
                );
            }
        }
        decide_same_account_quick_drop_files_gate(
            caller.is_agent_token,
            caller.source_device_id,
            is_platform_admin_user,
            sender_can_superadmin_send,
            target_is_guest,
            target_is_mgmt,
            agent_origin_files_allowed,
            browser_paired_files_allowed,
            body_source_files_allowed,
        )?;
        resolve_offer_authority(
            caller.user_id,
            target_owner,
            sender_can_superadmin_send,
            false,
            false,
        )?
    } else if sender_can_superadmin_send {
        if let Some(ref acct) = body.recipient_account
            && !acct.trim().is_empty()
        {
            let matched = lookup_user_by_account_identifier(&state.core, acct).await?;
            if matched.and_then(|u| u.id) != Some(target_owner) {
                return Err(ApiError::BadRequest(
                    "recipient_account does not match target_device_id owner".into(),
                ));
            }
        }
        tracing::info!(
            operator = %caller.user_id,
            origin_device = ?caller.source_device_id,
            target_device = %target_id,
            target_owner = %target_owner,
            action,
            via_superadmin_device = superadmin_device_permitted,
            "platform superadmin: authorized cross-account Quick Drop relay with automatic acceptance"
        );
        resolve_offer_authority(caller.user_id, target_owner, true, false, true)?
    } else {
        // Ordinary cross-account offer:
        // 1. If recipient_account was provided, verify it matches target_owner (no account/device mismatch).
        if let Some(ref acct) = body.recipient_account
            && !acct.trim().is_empty()
        {
            let matched = lookup_user_by_account_identifier(&state.core, acct).await?;
            if matched.and_then(|u| u.id) != Some(target_owner) {
                return Err(ApiError::Forbidden(
                    QUICK_DROP_RECIPIENT_UNAVAILABLE_ERR.to_string(),
                ));
            }
        }
        // 2. Check existing live `files_write` device share grant first.
        let share_row = sqlx::query(
            "SELECT id FROM device_share_grants
             WHERE device_id = $1
               AND recipient_user_id = $2
               AND revoked_at IS NULL
               AND expires_at > $3
             LIMIT 1",
        )
        .bind(target_id)
        .bind(caller.user_id)
        .bind(now_ms_truncated())
        .fetch_optional(state.core.db.pool())
        .await
        .map_err(map_pg_err)?;
        let mut has_share_grant = false;
        if let Some(row) = share_row {
            let grant_id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
            if meshharbor_core::device_share::authorize_grant(
                &state.core,
                caller.user_id,
                grant_id,
                DeviceShareOperation::FilesWrite,
            )
            .await
            .is_ok()
            {
                has_share_grant = true;
            }
        }
        // 3. Otherwise evaluate recipient's cross-account Quick Drop policy (non-guest permanent device).
        let mut cross_account_allowed = false;
        if !has_share_grant && !target_is_guest {
            let is_temp_invite: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                     SELECT 1 FROM device_invites
                     WHERE agent_id = $1 AND (state = 'enrolled' OR removal_pending = TRUE)
                 )",
            )
            .bind(target_id)
            .fetch_one(state.core.db.pool())
            .await
            .map_err(map_pg_err)?;
            if !is_temp_invite
                && let Ok(recipient_user) = state.core.users.find_by_id(target_owner).await
                && is_eligible_quick_drop_recipient(
                    state.core.settings.auth.account_approval.enabled,
                    &recipient_user,
                )
            {
                let policy =
                    load_user_cross_account_policy(state.core.db.pool(), target_owner).await?;
                let shared = if policy == CROSS_ACCOUNT_POLICY_SHARED_CONTACTS {
                    users_are_shared_contacts(state.core.db.pool(), caller.user_id, target_owner)
                        .await?
                } else {
                    false
                };
                cross_account_allowed = allows_cross_account_sender(&policy, false, shared);
            }
        }
        resolve_offer_authority(
            caller.user_id,
            target_owner,
            false,
            has_share_grant,
            cross_account_allowed,
        )?
    };
    let (is_own_device, requires_receiver_consent, auth_basis, superadmin_auto_accept) = (
        authority.is_own_device,
        authority.requires_receiver_consent,
        authority.auth_basis,
        authority.superadmin_auto_accept,
    );
    let cross_account = authority.cross_account;

    let transfer_id = requested_tid.unwrap_or_else(|| ObjectId::new().to_hex());

    // Handle sender-signaled `action = "complete"` after validating byte parity & acceptance.
    if action == "complete" {
        let current = load_quick_drop_transfer_pg(state.core.db.pool(), &transfer_id, now_ms).await?;
        validate_complete_transition(current.as_ref(), target_id)?;
        let cur = current.expect("validated existing transfer for complete");
        if caller.is_agent_token {
            let Some(caller_dev) = caller.source_device_id else {
                return Err(ApiError::Forbidden(
                    "agent token missing originating device identity".into(),
                ));
            };
            if cur.target_device_id != caller_dev
                && (cur.sender_user_id != caller.user_id || cur.origin_device_id != Some(caller_dev))
            {
                return Err(ApiError::Forbidden(
                    "this transfer belongs to a different originating device".into(),
                ));
            }
        } else if !is_platform_admin_user
            && cur.sender_user_id != caller.user_id
            && cur.target_owner_user_id != caller.user_id
        {
            return Err(ApiError::Forbidden(
                "not authorized to complete this transfer".into(),
            ));
        }
        let source_device_id = caller
            .source_device_id
            .map(|i| i.to_hex())
            .or_else(|| body.source_device_id.clone())
            .unwrap_or_default();
        let source_device_name = caller
            .source_device_name
            .or_else(|| body.source_device_name.clone())
            .unwrap_or_else(|| caller_user.display_name.clone());
        let effective_label = cur.sender_label.as_deref().unwrap_or(&sender_label);
        let signal_payload = build_quick_drop_signal_payload(
            "complete",
            &transfer_id,
            &source_device_id,
            &source_device_name,
            cur.sender_user_id,
            effective_label,
            cur.target_owner_user_id,
            !cur.cross_account,
            auth_basis,
            &cur.kind,
            cur.bytes_total,
            None,
            cur.superadmin_auto_accept,
            &body,
        );
        let mut delivered_local = false;
        let mut cluster_publish: Result<bool, String> = Ok(false);
        #[cfg(feature = "fleet")]
        if let Some(fleet) = state.modules.fleet.as_ref() {
            delivered_local = fleet
                .rc_hub
                .send_quick_drop_to_agent(target_id, signal_payload.clone());
            if !delivered_local {
                cluster_publish = meshharbor_mod_fleet::ctrl::publish_rc_ctrl_strict(
                    &state.core,
                    "quick_drop_signal",
                    serde_json::json!({
                        "target_agent_id": target_id.to_hex(),
                        "payload": signal_payload,
                    }),
                )
                .await
                .map_err(|e| format!("cluster publish failed: {e}"));
            }
        }
        let delivery = resolve_quick_drop_delivery(delivered_local, cluster_publish);
        let (http_status, ok_flag) = if delivery.publish_error.is_some() {
            (StatusCode::SERVICE_UNAVAILABLE, false)
        } else {
            (StatusCode::OK, true)
        };
        return Ok((
            http_status,
            Json(serde_json::json!({
                "ok": ok_flag,
                "transfer_id": cur.transfer_id,
                "delivered": delivery.delivered,
                "status": cur.status,
                "bytes_sent": cur.bytes_sent,
                "bytes_total": cur.bytes_total,
                "error": delivery.publish_error.or(cur.error),
                "updated_at_ms": cur.updated_at_ms,
                "authorized": true,
                "cross_account": cur.cross_account,
                "sender_label": effective_label,
                "superadmin_auto_accept": cur.superadmin_auto_accept,
                "delivery_status": delivery.delivery_status,
            })),
        ));
    }

    // Handle authoritative status update atomically in PostgreSQL (and local mirror).
    if action == "status" {
        let next_status = normalize_quick_drop_status(
            body.status
                .as_deref()
                .ok_or_else(|| ApiError::BadRequest("status field is required for action=status".into()))?,
        )?;
        let transition = QuickDropTransition::Status {
            transfer_id: transfer_id.clone(),
            target_device_id: Some(target_id),
            next_status,
            bytes_sent: body.bytes_sent,
            bytes_total: body.bytes_total,
            actor: QuickDropStatusActor::HttpCaller {
                user_id: caller.user_id,
                device_id: caller.source_device_id,
                is_agent_token: caller.is_agent_token,
            },
            error: body.error.clone(),
            now_ms,
        };
        let required_sender_origin = if caller.is_agent_token {
            caller.source_device_id
        } else {
            None
        };
        let updated = apply_quick_drop_transition_pg_with_origin(
            state.core.db.pool(),
            &transition,
            required_sender_origin,
        )
        .await?;
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "transfer_id": updated.transfer_id,
                "delivered": true,
                "status": updated.status,
                "bytes_sent": updated.bytes_sent,
                "bytes_total": updated.bytes_total,
                "error": updated.error,
                "updated_at_ms": updated.updated_at_ms,
                "authorized": true,
            })),
        ));
    }

    let is_chunked = body.chunked.unwrap_or(false)
        || body.total_chunks.is_some_and(|n| n > 1);

    // Phase 1: Build pre-dispatch reservation transition (serialized via PG advisory lock +
    // SELECT ... FOR UPDATE BEFORE any WS/Redis payload is dispatched to the target).
    let reserve_transition = match action {
        "offer" => QuickDropTransition::Offer {
            transfer_id: transfer_id.clone(),
            target_device_id: target_id,
            target_owner_user_id: target_owner,
            sender_user_id: caller.user_id,
            kind: kind.clone(),
            bytes_total: body.bytes_total,
            inline_decoded_len,
            is_chunked,
            requires_receiver_consent,
            delivered: true,
            error: body.error.clone(),
            now_ms,
        },
        "chunk" => QuickDropTransition::Chunk {
            transfer_id: transfer_id.clone(),
            target_device_id: target_id,
            decoded_len: chunk_decoded_len.unwrap_or(0) as u64,
            bytes_total: body.bytes_total,
            chunk_index: body.chunk_index,
            total_chunks: body.total_chunks,
            offset: body.offset,
            delivered: true,
            error: body.error.clone(),
            now_ms,
        },
        "accept" => QuickDropTransition::Accept {
            transfer_id: transfer_id.clone(),
            target_device_id: target_id,
            delivered: true,
            error: body.error.clone(),
            now_ms,
        },
        "reject" => QuickDropTransition::Reject {
            transfer_id: transfer_id.clone(),
            target_device_id: target_id,
            target_owner_user_id: target_owner,
            sender_user_id: caller.user_id,
            kind: kind.clone(),
            bytes_total: body.bytes_total,
            error: body.error.clone(),
            now_ms,
        },
        "cancel" => QuickDropTransition::Cancel {
            transfer_id: transfer_id.clone(),
            target_device_id: target_id,
            target_owner_user_id: target_owner,
            sender_user_id: caller.user_id,
            kind: kind.clone(),
            bytes_total: body.bytes_total,
            error: body.error.clone(),
            now_ms,
        },
        _ => unreachable!("normalized Quick Drop actions are exhaustive"),
    };

    let source_device_id = caller
        .source_device_id
        .map(|i| i.to_hex())
        .or_else(|| body.source_device_id.clone())
        .unwrap_or_default();
    let source_device_name = caller
        .source_device_name
        .or_else(|| body.source_device_name.clone())
        .unwrap_or_else(|| caller_user.display_name.clone());
    let body_error = body.error.clone();
    let transfer_id_for_log = transfer_id.clone();

    let effective_sender_label = existing_tracked
        .as_ref()
        .and_then(|t| t.sender_label.clone())
        .unwrap_or_else(|| sender_label.clone());
    let (tracked_rec, delivery) = execute_quick_drop_reserved_dispatch_pg_with_origin(
        state.core.db.pool(),
        action,
        &reserve_transition,
        caller.source_device_id,
        body_error,
        |reserved| {
            let signal_payload = build_quick_drop_signal_payload(
                action,
                &transfer_id,
                &source_device_id,
                &source_device_name,
                reserved.sender_user_id,
                &effective_sender_label,
                reserved.target_owner_user_id,
                is_own_device,
                auth_basis,
                &kind,
                reserved.bytes_total,
                chunk_decoded_len,
                superadmin_auto_accept,
                &body,
            );

            let state_ref = &state;
            async move {
                let mut delivered_local = false;
                let mut cluster_publish: Result<bool, String> = Ok(false);
                #[cfg(feature = "fleet")]
                if let Some(fleet) = state_ref.modules.fleet.as_ref() {
                    delivered_local = fleet
                        .rc_hub
                        .send_quick_drop_to_agent(target_id, signal_payload.clone());
                    if !delivered_local {
                        cluster_publish = meshharbor_mod_fleet::ctrl::publish_rc_ctrl_strict(
                            &state_ref.core,
                            "quick_drop_signal",
                            serde_json::json!({
                                "target_agent_id": target_id.to_hex(),
                                "payload": signal_payload,
                            }),
                        )
                        .await
                        .map_err(|e| {
                            tracing::warn!(
                                transfer_id = %transfer_id_for_log,
                                target_device = %target_id,
                                action,
                                error = %e,
                                "quick-drop: cross-pod Redis publish failed"
                            );
                            format!("cluster publish failed: {e}")
                        });
                    }
                }
                resolve_quick_drop_delivery(delivered_local, cluster_publish)
            }
        },
    )
    .await?;

    if action == "offer" {
        let _ = sqlx::query(
            "UPDATE quick_drop_transfers
             SET sender_label = COALESCE(sender_label, $2),
                 superadmin_auto_accept = $3,
                 cross_account = $4
             WHERE transfer_id = $1 AND generation = $5",
        )
        .bind(&transfer_id)
        .bind(&effective_sender_label)
        .bind(superadmin_auto_accept)
        .bind(cross_account)
        .bind(tracked_rec.generation)
        .execute(state.core.db.pool())
        .await;
    }

    let (http_status, ok_flag) = if delivery.publish_error.is_some() {
        (StatusCode::SERVICE_UNAVAILABLE, false)
    } else if action == "chunk" && !delivery.delivered {
        (StatusCode::OK, false)
    } else {
        (StatusCode::OK, true)
    };
    let response_error = delivery.publish_error.or(tracked_rec.error);

    Ok((
        http_status,
        Json(serde_json::json!({
            "ok": ok_flag,
            "transfer_id": transfer_id,
            "delivered": delivery.delivered,
            "status": tracked_rec.status,
            "bytes_sent": tracked_rec.bytes_sent,
            "bytes_total": tracked_rec.bytes_total,
            "error": response_error,
            "updated_at_ms": tracked_rec.updated_at_ms,
            "authorized": true,
            "is_own_device": is_own_device,
            "cross_account": cross_account,
            "sender_label": effective_sender_label,
            "superadmin_auto_accept": superadmin_auto_accept,
            "requires_receiver_consent": requires_receiver_consent,
            "target_online": delivery.delivered_local,
            "delivered_local": delivery.delivered_local,
            "cluster_routed": delivery.cluster_routed,
            "delivery_status": delivery.delivery_status,
        })),
    ))
}

/// `GET /api/account/quick-drop/relay/{transfer_id}` — authoritative cross-pod Quick Drop
/// transfer status polling endpoint backed by PostgreSQL `quick_drop_transfers`.
/// Returns `404` when the transfer is unknown, expired (> 15 min), or belongs to another
/// account (unless caller is `trusted_superadmin_home`).
pub async fn account_quick_drop_status(
    State(state): State<AppState>,
    caller: AccountOrAgentCaller,
    Path(raw_transfer_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let tid = raw_transfer_id.trim();
    if tid.is_empty() || tid.len() > 64 {
        return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
    }
    let caller_user = state.core.users.find_by_id(caller.user_id).await?;
    meshharbor_core::admission::require_user(&state.core, &caller_user, None)?;
    let is_platform_admin_user = resolve_is_platform_admin_user(&state.core, &caller).await;
    let is_superadmin_device = resolve_is_superadmin_device(&state.core, &caller).await;
    let now_ms = now_ms_truncated().timestamp_millis();
    let rec = load_quick_drop_transfer_pg(state.core.db.pool(), tid, now_ms).await?;
    let Some(rec) = rec else {
        return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
    };
    if !QuickDropTransferTracker::can_access_checked(
        &rec,
        caller.user_id,
        caller.source_device_id,
        caller.is_agent_token,
        is_platform_admin_user,
        is_superadmin_device,
    ) {
        return Err(ApiError::NotFound("Quick Drop transfer not found".into()));
    }
    Ok((
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({
            "ok": true,
            "transfer_id": rec.transfer_id,
            "status": rec.status,
            "bytes_sent": rec.bytes_sent,
            "bytes_total": rec.bytes_total,
            "cross_account": rec.cross_account,
            "sender_label": rec.sender_label,
            "superadmin_auto_accept": rec.superadmin_auto_accept,
            "error": rec.error,
            "updated_at_ms": rec.updated_at_ms,
        })),
    ))
}

// ─── Super-Admin 3-Axis Global Platform Endpoints (`trusted_superadmin_home`) ─

#[derive(Debug, Default, Deserialize)]
pub struct PlatformFilterQuery {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub include_ended: bool,
}

async fn require_superadmin_home(core: &Core, auth: &AuthUser) -> Result<(ObjectId, ObjectId), ApiError> {
    let Some(home) = grants::platform::trusted_superadmin_home(core, auth.user_id).await else {
        return Err(ApiError::NotFound("Not found".into()));
    };
    Ok((auth.user_id, home))
}

async fn require_superadmin(core: &Core, auth: &AuthUser) -> Result<ObjectId, ApiError> {
    require_superadmin_home(core, auth).await.map(|(op, _)| op)
}

/// SQL statement for `platform_clipboard_history` — deliberately omits `c.content_b64`
/// to prevent materializing up to 500 x 6.67 MiB (~3.26 GiB) of Base64 blobs in memory.
pub(crate) const PLATFORM_CLIPBOARD_HISTORY_METADATA_SQL: &str =
    "SELECT c.id, c.owner_user_id, u.email AS owner_email,
            c.source_device_id, c.source_device_name, a.name AS device_name,
            c.kind, c.preview, c.size_bytes, c.sha256,
            c.created_at, c.expires_at
     FROM account_clipboard_items c
     LEFT JOIN users u ON u.id = c.owner_user_id
     LEFT JOIN agents a ON a.id = c.source_device_id
     WHERE c.expires_at > $1
       AND ($2::BOOL = FALSE OR a.is_guest = TRUE)
       AND ($3::TEXT IS NULL OR c.owner_user_id = $3)
       AND ($4::TEXT IS NULL OR c.source_device_id = $4)
     ORDER BY c.created_at DESC
     LIMIT $5";

/// `GET /api/platform/clipboard/history?user_id=...&agent_id=...`
/// Supports `?user_id=__guest__` cleanly (`a.is_guest = TRUE`).
pub async fn platform_clipboard_history(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<PlatformFilterQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let _op = require_superadmin(&state.core, &auth).await?;
    ensure_clipboard_table(state.core.db.pool()).await?;

    let raw_user = q
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let guest_only = raw_user == Some("__guest__");
    let user_filter = if guest_only { None } else { raw_user };
    let agent_filter = q
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let now = now_ms_truncated();

    let rows = sqlx::query(PLATFORM_CLIPBOARD_HISTORY_METADATA_SQL)
        .bind(now)
        .bind(guest_only)
        .bind(user_filter)
        .bind(agent_filter)
        .bind(limit)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(map_pg_err)?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(decode_clipboard_row(&row, false)?);
    }
    Ok((
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({ "items": items })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct PlatformClipboardPushRequest {
    #[serde(default)]
    pub target_user_id: Option<String>,
    #[serde(default)]
    pub target_device_id: Option<String>,
    #[serde(default)]
    pub include_guest_and_invited: bool,
    pub kind: String,
    pub content_b64: String,
}

/// `POST /api/platform/clipboard/push` — audited Super-Admin clipboard push to a user or specific device
/// (including guest/invited targets when `include_guest_and_invited` or explicit `target_device_id` is set).
pub async fn platform_clipboard_push(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlatformClipboardPushRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let operator = require_superadmin(&state.core, &auth).await?;

    let target_device = match body
        .target_device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid target_device_id".into()))?,
        ),
        None => None,
    };

    let raw_target_user = body
        .target_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let include_guest_and_invited =
        body.include_guest_and_invited || raw_target_user == Some("__guest__");

    let target_user = match raw_target_user {
        Some("__guest__") => {
            if let Some(dev_id) = target_device {
                sqlx::query_scalar::<_, ObjectId>("SELECT owner_user_id FROM agents WHERE id = $1")
                    .bind(dev_id)
                    .fetch_optional(state.core.db.pool())
                    .await
                    .map_err(map_pg_err)?
                    .ok_or_else(|| ApiError::NotFound("Target device not found".into()))?
            } else {
                operator
            }
        }
        Some(raw) => ObjectId::parse_str(raw)
            .map_err(|_| ApiError::BadRequest("Invalid target_user_id".into()))?,
        None => {
            if let Some(dev_id) = target_device {
                sqlx::query_scalar::<_, ObjectId>("SELECT owner_user_id FROM agents WHERE id = $1")
                    .bind(dev_id)
                    .fetch_optional(state.core.db.pool())
                    .await
                    .map_err(map_pg_err)?
                    .ok_or_else(|| ApiError::NotFound("Target device not found".into()))?
            } else {
                operator
            }
        }
    };

    let validated = validate_clipboard_push_envelope(
        &body.kind,
        &body.content_b64,
        None,
        None,
        None,
        None,
        Vec::new(),
        None,
        None,
    )?;

    let (item, delivery) = store_and_broadcast_clipboard(
        &state,
        target_user,
        format!("superadmin-{}", operator.to_hex()),
        "Platform Admin Console".to_string(),
        validated,
        None,
        target_device,
        include_guest_and_invited,
        true,
    )
    .await?;

    tracing::info!(
        operator = %operator,
        target_user = %target_user,
        target_device = ?target_device,
        include_guest_and_invited,
        delivered_local = delivery.delivered_local,
        cluster_routed = delivery.cluster_routed,
        delivery_status = delivery.delivery_status,
        publish_error = ?delivery.publish_error,
        "platform superadmin: pushed clipboard item"
    );

    Ok(clipboard_push_response(item, &delivery))
}

/// `DELETE /api/platform/clipboard/history/{user_id}` — audited Super-Admin clear.
/// Propagates DB deletion errors and logs success ONLY after confirmed DB completion.
pub async fn platform_clipboard_clear(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_user_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let operator = require_superadmin(&state.core, &auth).await?;
    let target_user = ObjectId::parse_str(raw_user_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?;
    let deleted = purge_user_clipboard_items(&state.core, target_user).await?;
    tracing::info!(
        operator = %operator,
        target_user = %target_user,
        deleted,
        "platform superadmin: cleared account clipboard history"
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "user_id": target_user.to_hex(),
        "deleted": deleted,
    })))
}

/// `GET /api/platform/alerts/rules?user_id=...&agent_id=...`
#[cfg(feature = "fleet")]
pub async fn platform_alerts_rules(
    State(core): State<Core>,
    auth: AuthUser,
    Query(q): Query<PlatformFilterQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _op = require_superadmin(&core, &auth).await?;
    let rules = meshharbor_mod_fleet::alerts::list_platform_rules(
        &core,
        q.user_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        q.agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    )
    .await?;
    Ok(Json(serde_json::json!({ "rules": rules })))
}

/// `POST /api/platform/alerts/rules` — Super-Admin global alert rule creation.
#[cfg(feature = "fleet")]
pub async fn platform_create_alert_rule(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<meshharbor_mod_fleet::alerts::CreateAlertRuleRequest>,
) -> Result<(StatusCode, Json<meshharbor_mod_fleet::alerts::AlertRuleView>), ApiError> {
    let (operator, home_tid) = require_superadmin_home(&state.core, &auth).await?;
    let fleet = state
        .modules
        .fleet
        .as_ref()
        .ok_or_else(|| ApiError::ServiceUnavailable("Fleet module unavailable".into()))?;
    let created =
        meshharbor_mod_fleet::alerts::create_platform_rule(fleet, operator, home_tid, body).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `PATCH /api/platform/alerts/rules/{id}` — Super-Admin global selective atomic alert rule PATCH.
#[cfg(feature = "fleet")]
pub async fn platform_patch_alert_rule(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(rule_id): Path<String>,
    Json(body): Json<meshharbor_mod_fleet::alerts::PatchAlertRuleRequest>,
) -> Result<Json<meshharbor_mod_fleet::alerts::AlertRuleView>, ApiError> {
    let operator = require_superadmin(&state.core, &auth).await?;
    let fleet = state
        .modules
        .fleet
        .as_ref()
        .ok_or_else(|| ApiError::ServiceUnavailable("Fleet module unavailable".into()))?;
    let updated =
        meshharbor_mod_fleet::alerts::patch_platform_rule(fleet, operator, &rule_id, body).await?;
    Ok(Json(updated))
}

/// `DELETE /api/platform/alerts/rules/{id}` — Super-Admin global alert rule deletion.
#[cfg(feature = "fleet")]
pub async fn platform_delete_alert_rule(
    State(core): State<Core>,
    auth: AuthUser,
    Path(rule_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let operator = require_superadmin(&core, &auth).await?;
    meshharbor_mod_fleet::alerts::delete_platform_rule(&core, operator, &rule_id).await?;
    Ok(Json(serde_json::json!({ "ok": true, "id": rule_id.trim() })))
}

/// `GET /api/platform/alerts/events?user_id=...&agent_id=...`
#[cfg(feature = "fleet")]
pub async fn platform_alerts_events(
    State(core): State<Core>,
    auth: AuthUser,
    Query(q): Query<PlatformFilterQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _op = require_superadmin(&core, &auth).await?;
    let events = meshharbor_mod_fleet::alerts::list_platform_events(
        &core,
        q.user_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        q.agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        q.limit.unwrap_or(100),
    )
    .await?;
    Ok(Json(serde_json::json!({ "events": events })))
}

/// `GET /api/platform/shares?user_id=...&agent_id=...` — Super-Admin 3-Axis overview
/// of all device shares & active temporary device invites across accounts.
/// Supports `?user_id=__guest__` cleanly (`a.is_guest = TRUE`) and matches
/// `agent_id`, `staged_agent_id`, and `hosts` JSONB on `device_invites`.
#[cfg(feature = "fleet")]
pub async fn platform_list_shares(
    State(core): State<Core>,
    auth: AuthUser,
    Query(q): Query<PlatformFilterQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _op = require_superadmin(&core, &auth).await?;
    let raw_user = q.user_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let guest_only = raw_user == Some("__guest__");
    let user_filter = if guest_only {
        None
    } else {
        match raw_user {
            Some(raw) => Some(
                ObjectId::parse_str(raw)
                    .map_err(|_| ApiError::BadRequest("Invalid user_id".into()))?,
            ),
            None => None,
        }
    };
    let agent_filter = match q.agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?,
        ),
        None => None,
    };

    let share_rows = sqlx::query(
        "SELECT s.id, s.device_id, a.name AS device_name,
                s.owner_user_id, ou.email AS owner_email,
                s.recipient_user_id, ru.email AS recipient_email,
                s.permissions, s.created_at, s.expires_at, s.revoked_at, s.revision
         FROM device_share_grants s
         LEFT JOIN agents a ON a.id = s.device_id
         LEFT JOIN users ou ON ou.id = s.owner_user_id
         LEFT JOIN users ru ON ru.id = s.recipient_user_id
         WHERE ($1::BOOL = FALSE OR a.is_guest = TRUE)
           AND ($2::TEXT IS NULL OR s.owner_user_id = $2 OR s.recipient_user_id = $2)
           AND ($3::TEXT IS NULL OR s.device_id = $3)
         ORDER BY s.created_at DESC
         LIMIT 500",
    )
    .bind(guest_only)
    .bind(user_filter.map(|i| i.to_hex()))
    .bind(agent_filter.map(|i| i.to_hex()))
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut shares = Vec::with_capacity(share_rows.len());
    for r in share_rows {
        let id: ObjectId = r.try_get("id").map_err(map_pg_err)?;
        let device_id: ObjectId = r.try_get("device_id").map_err(map_pg_err)?;
        let owner_id: ObjectId = r.try_get("owner_user_id").map_err(map_pg_err)?;
        let recipient_id: ObjectId = r.try_get("recipient_user_id").map_err(map_pg_err)?;
        let created_at: DbDateTime = r.try_get("created_at").map_err(map_pg_err)?;
        let expires_at: DbDateTime = r.try_get("expires_at").map_err(map_pg_err)?;
        let revoked_at: Option<DbDateTime> = r.try_get("revoked_at").map_err(map_pg_err)?;
        let revision: i32 = r.try_get("revision").map_err(map_pg_err)?;
        let perms: serde_json::Value = r.try_get("permissions").unwrap_or_default();
        shares.push(serde_json::json!({
            "id": id.to_hex(),
            "agent_id": device_id.to_hex(),
            "device_id": device_id.to_hex(),
            "device_name": r.try_get::<Option<String>, _>("device_name").ok().flatten(),
            "owner_user_id": owner_id.to_hex(),
            "owner_email": r.try_get::<Option<String>, _>("owner_email").ok().flatten(),
            "recipient_user_id": recipient_id.to_hex(),
            "recipient_email": r.try_get::<Option<String>, _>("recipient_email").ok().flatten(),
            "permissions": perms,
            "revision": revision,
            "created_at": created_at.to_rfc3339_utc(),
            "expires_at": expires_at.to_rfc3339_utc(),
            "revoked_at": revoked_at.map(|d| d.to_rfc3339_utc()),
        }));
    }

    let now = now_ms_truncated();
    let invite_rows = sqlx::query(
        "SELECT i.id, COALESCE(i.agent_id, i.staged_agent_id) AS resolved_agent_id,
                i.staged_agent_id, i.hosts, a.name AS device_name,
                i.inviter_user_id, u.email AS owner_email,
                i.tenant_id, i.state, i.created_at, i.access_until
         FROM device_invites i
         LEFT JOIN agents a ON a.id = COALESCE(i.agent_id, i.staged_agent_id)
         LEFT JOIN users u ON u.id = i.inviter_user_id
         WHERE ($1::BOOL = FALSE OR a.is_guest = TRUE)
           AND ($2::TEXT IS NULL OR i.inviter_user_id = $2)
           AND (
               $3::TEXT IS NULL
               OR i.agent_id = $3
               OR i.staged_agent_id = $3
               OR EXISTS (
                   SELECT 1
                   FROM jsonb_array_elements(
                       CASE WHEN jsonb_typeof(i.hosts) = 'array' THEN i.hosts ELSE '[]'::jsonb END
                   ) AS h
                   WHERE h->>'agent_id' = $3
               )
           )
           AND (
               $4::BOOL = TRUE
               OR (i.state <> 'ended' AND i.access_until > $5)
               OR i.revocation_pending = TRUE
               OR i.activation_pending = TRUE
               OR i.removal_pending = TRUE
           )
         ORDER BY i.created_at DESC
         LIMIT 250",
    )
    .bind(guest_only)
    .bind(user_filter.map(|i| i.to_hex()))
    .bind(agent_filter.map(|i| i.to_hex()))
    .bind(q.include_ended)
    .bind(now)
    .fetch_all(core.db.pool())
    .await
    .map_err(map_pg_err)?;

    let mut invites = Vec::with_capacity(invite_rows.len());
    for r in invite_rows {
        let id: String = r.try_get("id").map_err(map_pg_err)?;
        let agent_id: Option<String> = r.try_get("resolved_agent_id").ok().flatten();
        let staged_agent_id: Option<String> = r.try_get("staged_agent_id").ok().flatten();
        let inviter: String = r.try_get("inviter_user_id").map_err(map_pg_err)?;
        let tenant_id: Option<String> = r.try_get("tenant_id").ok();
        let created_at: Option<DbDateTime> = r.try_get("created_at").ok();
        let access_until: Option<DbDateTime> = r.try_get("access_until").ok();
        invites.push(serde_json::json!({
            "id": id,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "staged_agent_id": staged_agent_id,
            "device_name": r.try_get::<Option<String>, _>("device_name").ok().flatten(),
            "owner_user_id": inviter,
            "owner_email": r.try_get::<Option<String>, _>("owner_email").ok().flatten(),
            "status": r.try_get::<String, _>("state").unwrap_or_default(),
            "created_at": created_at.map(|d| d.to_rfc3339_utc()),
            "expires_at": access_until.map(|d| d.to_rfc3339_utc()),
        }));
    }

    Ok(Json(serde_json::json!({
        "shares": shares,
        "invites": invites,
    })))
}

/// `POST /api/platform/shares` — Super-Admin cross-account / Guest device share creation
/// (audited on behalf of `agent.owner_user_id`, strictly gated on `trusted_superadmin_home`).
#[cfg(feature = "fleet")]
pub async fn platform_create_share(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<crate::routes::device_share::CreateShare>,
) -> Result<Json<crate::routes::device_share::ShareView>, ApiError> {
    let _op = require_superadmin(&state.core, &auth).await?;
    crate::routes::device_share::create(State(state), auth, Json(body)).await
}

/// `DELETE /api/platform/invites/{invite_id}` — Super-Admin global temporary invite revocation
/// across any tenant (strictly gated on `trusted_superadmin_home`).
#[cfg(feature = "fleet")]
pub async fn platform_revoke_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_invite_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let operator = require_superadmin(&state.core, &auth).await?;
    let invite_id = ObjectId::parse_str(raw_invite_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid invite_id".into()))?;
    let fleet = state
        .modules
        .fleet
        .as_ref()
        .ok_or_else(|| ApiError::ServiceUnavailable("Fleet module unavailable".into()))?;
    let tenant_id: ObjectId = sqlx::query_scalar(
        "SELECT tenant_id FROM device_invites WHERE id = $1",
    )
    .bind(invite_id)
    .fetch_optional(state.core.db.pool())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| ApiError::NotFound("Invitation not found".into()))?;
    tracing::info!(
        operator = %operator,
        invite_id = %invite_id,
        tenant_id = %tenant_id,
        "platform superadmin: revoking temporary device invitation"
    );
    meshharbor_mod_fleet::device_invite::revoke(
        State(fleet.clone()),
        auth,
        Path((tenant_id.to_hex(), invite_id.to_hex())),
    )
    .await
}

fn map_share_revoke_lookup_err(err: meshharbor_services::dao::base::DaoError) -> ApiError {
    match err {
        meshharbor_services::dao::base::DaoError::NotFound => {
            ApiError::Conflict("Share already revoked or missing".into())
        }
        other => ApiError::from(other),
    }
}

/// `POST /api/platform/shares/{share_id}/revoke` — Super-Admin immediate share revocation (`<= 5s`).
#[cfg(feature = "fleet")]
pub async fn platform_revoke_share(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_share_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let operator = require_superadmin(&state.core, &auth).await?;
    let share_id = ObjectId::parse_str(raw_share_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid share_id".into()))?;
    let dao = DeviceShareDao::new(&state.core.db);
    let grant = dao
        .find_by_id(share_id)
        .await
        .map_err(map_share_revoke_lookup_err)?;
    let now = now_ms_truncated();
    let _revised = dao
        .revoke(share_id, grant.owner_user_id, grant.revision, now)
        .await?
        .ok_or_else(|| ApiError::Conflict("Share changed; reload before reviewing".into()))?;

    // Immediately terminate active shared RC & SSH sessions across all pods (`<= 5s`).
    if let Some(fleet) = state.modules.fleet.as_ref() {
        let _ = fleet.rc_hub.terminate_sessions_for_share_grant(
            share_id,
            meshharbor_remote_control::models::EndReason::AdminTerminated,
        );
        let _ = fleet.rc_hub.send_to_agent(
            grant.device_id,
            meshharbor_remote_control::signaling::ServerMsg::SshRevoke {
                scope: "principal".to_string(),
                principal: Some(grant.recipient_user_id.to_hex()),
                sid: None,
                reason: Some("superadmin_share_revoked".to_string()),
            },
        );
    }
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
        &state.core,
        "share_revoked",
        serde_json::json!({
            "grant_id": share_id.to_hex(),
            "device_id": grant.device_id.to_hex(),
            "recipient_user_id": grant.recipient_user_id.to_hex(),
        }),
    )
    .await;

    tracing::info!(
        operator = %operator,
        share_id = %share_id,
        device_id = %grant.device_id,
        recipient = %grant.recipient_user_id,
        "platform superadmin: immediately revoked device share"
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "share_id": share_id.to_hex(),
    })))
}

/// `POST /api/platform/agents/{agent_id}/vpn/command` — Super-Admin sovereignty endpoint
/// (`trusted_superadmin_home` PersonalWeb `:57006` ONLY) to send typed revisioned
/// `DeviceVPNService` commands to ANY live device across all tenants (including guests)
/// with transparent cross-pod forwarding.
#[cfg(feature = "fleet")]
pub async fn platform_agent_vpn_command(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_agent_id): Path<String>,
    Json(envelope): Json<meshharbor_remote_control::models::DeviceVpnCommandEnvelope>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let operator = require_superadmin(&state.core, &auth).await?;
    let agent_id = ObjectId::parse_str(raw_agent_id.trim())
        .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;
    let Some(fleet) = state.modules.fleet.as_ref() else {
        return Err(ApiError::ServiceUnavailable("Fleet module unavailable".into()));
    };
    let agent = fleet.agents.find_by_id(agent_id).await?;
    if agent.deleted_at.is_some() {
        return Err(ApiError::NotFound("Target device not found".into()));
    }
    let now_ms = now_ms_truncated().timestamp_millis().max(0) as u64;
    let validated = envelope
        .validate_and_stamp(agent_id, operator, true, now_ms)
        .map_err(ApiError::BadRequest)?;
    let wire = serde_json::to_value(&validated)
        .map_err(|e| ApiError::Internal(format!("serialize vpn command envelope: {e}")))?;
    let resp = meshharbor_mod_fleet::ctrl::dispatch_vpn_command_cluster(
        fleet,
        agent_id,
        None,
        wire,
        std::time::Duration::from_secs(15),
    )
    .await?;
    #[cfg(feature = "network")]
    {
        let (rev, epoch) =
            meshharbor_mod_network::vpn::extract_device_vpn_revision_from_json(&resp);
        meshharbor_mod_network::vpn::record_device_vpn_revision(agent_id, rev, epoch);
    }
    tracing::info!(
        operator = %operator,
        agent_id = %agent_id,
        target_tenant = %agent.tenant_id,
        operation = ?validated.operation,
        "platform superadmin: executed DeviceVPNService command"
    );
    Ok(Json(resp))
}

fn decode_clipboard_row(
    row: &sqlx::postgres::PgRow,
    include_content: bool,
) -> Result<AccountClipboardItemView, ApiError> {
    let created_at: DbDateTime = row.try_get("created_at").map_err(map_pg_err)?;
    let expires_at: DbDateTime = row.try_get("expires_at").map_err(map_pg_err)?;
    let size_bytes: i32 = row.try_get("size_bytes").map_err(map_pg_err)?;
    let source_device_id: String = row.try_get("source_device_id").map_err(map_pg_err)?;
    let source_device_name: String = row.try_get("source_device_name").map_err(map_pg_err)?;
    let device_name: Option<String> = row
        .try_get::<Option<String>, _>("device_name")
        .ok()
        .flatten()
        .or_else(|| Some(source_device_name.clone()));
    let meta: ClipboardStoredMeta = row
        .try_get::<Option<String>, _>("meta_json")
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<ClipboardStoredMeta>(&s).ok())
        .unwrap_or_default();
    let content_b64 = if include_content {
        row.try_get::<String, _>("content_b64")
            .ok()
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    Ok(AccountClipboardItemView {
        id: row.try_get("id").map_err(map_pg_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(map_pg_err)?,
        owner_email: row.try_get("owner_email").ok(),
        agent_id: source_device_id.clone(),
        source_device_id,
        source_device_name,
        device_name,
        kind: row.try_get("kind").map_err(map_pg_err)?,
        preview: row.try_get("preview").map_err(map_pg_err)?,
        content_b64,
        size_bytes: size_bytes.max(0) as usize,
        sha256: row.try_get("sha256").map_err(map_pg_err)?,
        created_at_ms: created_at.timestamp_millis(),
        expires_at_ms: expires_at.timestamp_millis(),
        image_mime: meta.image_mime,
        thumbnail_b64: meta.thumbnail_b64,
        files: meta.files,
        transfer_source: meta.transfer_source,
        transport: meta.transport,
        fetch_state: meta.fetch_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_payload_validation_enforces_kind_utf8_png_magic_and_5mib_cap() {
        let b64 = B64.encode(b"hello\nworld");
        let (kind, raw, sha, preview) = validate_clipboard_payload("text", &b64).expect("text ok");
        assert_eq!(kind, "text");
        assert_eq!(raw, b"hello\nworld");
        assert_eq!(sha.len(), 64);
        assert_eq!(preview, "hello world");

        // Valid PNG magic header accepted
        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
        let png_b64 = B64.encode(png);
        let (kind, _, _, preview) =
            validate_clipboard_payload("image_png", &png_b64).expect("png ok");
        assert_eq!(kind, "image_png");
        assert!(preview.starts_with("PNG image"));

        // Forged PNG magic rejected
        assert!(validate_clipboard_payload("image_png", &B64.encode(b"not-a-png")).is_err());
        // Non-UTF-8 text rejected
        assert!(validate_clipboard_payload("text", &B64.encode([0xFF, 0xFE, 0xFD])).is_err());
        // Unknown kind rejected
        assert!(validate_clipboard_payload("html", &b64).is_err());
        // Empty payload rejected
        assert!(validate_clipboard_payload("text", "").is_err());
        // Oversized (> 5 MiB) rejected
        let oversized = vec![b'a'; CLIPBOARD_MAX_RAW_BYTES + 1];
        assert!(validate_clipboard_payload("text", &B64.encode(&oversized)).is_err());

        // Multi-format JPEG & WebP raster images accepted
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 16, b'J', b'F', b'I', b'F'];
        let (kind_j, _, _, prev_j) =
            validate_clipboard_payload("image_png", &B64.encode(jpeg)).expect("jpeg ok");
        assert_eq!(kind_j, "image_png");
        assert!(prev_j.starts_with("JPEG image"));

        // Files metadata promise accepted cleanly (up to 512 MiB, zero inline bytes needed!)
        let f_sha = hex::encode(Sha256::digest(b"file-content"));
        let files = vec![serde_json::json!({
            "name": "slides.pdf",
            "size_bytes": 12_500_000u64,
            "sha256": f_sha,
            "mime": "application/pdf",
        })];
        let env = validate_clipboard_push_envelope(
            "files",
            "",
            None,
            None,
            None,
            None,
            files,
            Some(serde_json::json!({
                "source_overlay_addr": "100.64.0.10:19092",
                "fetch_token": "tok-1"
            })),
            None,
        )
        .expect("files promise ok");
        assert_eq!(env.norm_kind, "files");
        assert_eq!(env.size_bytes, 12_500_000);
        assert_eq!(env.meta.transport.as_deref(), Some("p2p"));
        assert_eq!(env.meta.fetch_state.as_deref(), Some("available"));
        assert!(env.preview.contains("slides.pdf"));

        // Large image (> 5 MiB, <= 20 MiB) metadata promise accepted cleanly
        let img_env = validate_clipboard_push_envelope(
            "image_png",
            "",
            Some(&"ab".repeat(32)),
            Some(12 * 1024 * 1024),
            Some("image/webp".into()),
            None,
            Vec::new(),
            Some(serde_json::json!({
                "source_overlay_addr": "100.64.0.10:19092",
                "fetch_token": "tok-img"
            })),
            None,
        )
        .expect("large image promise ok");
        assert_eq!(img_env.size_bytes, 12 * 1024 * 1024);
        assert_eq!(img_env.meta.image_mime.as_deref(), Some("image/webp"));
    }

    #[test]
    fn no_store_headers_forbid_caching() {
        let headers = no_store_headers();
        let cc = headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(cc.contains("no-store"));
    }

    #[test]
    fn platform_clipboard_history_sql_omits_content_b64_to_prevent_oom() {
        let lower = PLATFORM_CLIPBOARD_HISTORY_METADATA_SQL.to_ascii_lowercase();
        assert!(
            !lower.contains("content_b64"),
            "platform_clipboard_history query MUST NOT fetch content_b64 blobs"
        );
        assert!(lower.contains("a.is_guest = true"));
    }

    #[test]
    fn quick_drop_inline_limit_enforces_exact_4mib_raw_bytes() {
        let exact_4mib = vec![b'x'; QUICK_DROP_MAX_INLINE_RAW_BYTES];
        assert_eq!(
            validate_quick_drop_inline_b64(&B64.encode(&exact_4mib)).unwrap(),
            QUICK_DROP_MAX_INLINE_RAW_BYTES
        );
        // 4 MiB + 1 byte (~5.33 MiB Base64, under the old 6 MiB check!) MUST be rejected.
        let over_4mib = vec![b'x'; QUICK_DROP_MAX_INLINE_RAW_BYTES + 1];
        assert!(validate_quick_drop_inline_b64(&B64.encode(&over_4mib)).is_err());
        assert!(validate_quick_drop_inline_b64("%%%not-base64%%%").is_err());
    }

    #[tokio::test]
    async fn quick_drop_lifecycle_actions_and_tracker_enforce_rbac_ttl_and_chunked_cancel() {
        // Follow-up chunk/cancel/respond/status payloads parse cleanly without `kind` or `target_device_id`.
        let cancel_req: QuickDropRelayRequest =
            serde_json::from_str(r#"{"action":"cancel","transfer_id":"tx-1"}"#).unwrap();
        assert_eq!(
            normalize_quick_drop_action(cancel_req.action.as_deref(), cancel_req.accept).unwrap(),
            "cancel"
        );
        let respond_req: QuickDropRelayRequest =
            serde_json::from_str(r#"{"action":"respond","transfer_id":"tx-1","accept":false}"#)
                .unwrap();
        assert_eq!(
            normalize_quick_drop_action(respond_req.action.as_deref(), respond_req.accept).unwrap(),
            "reject"
        );
        let chunk_req: QuickDropRelayRequest = serde_json::from_str(
            r#"{"signal_type":"chunk","transfer_id":"tx-1","chunk_index":0,"total_chunks":2,"chunk_sha256":"abc","chunk_b64":"aGVsbG8="}"#,
        )
        .unwrap();
        assert_eq!(
            normalize_quick_drop_action(chunk_req.action.as_deref(), chunk_req.accept).unwrap(),
            "chunk"
        );
        assert!(normalize_quick_drop_action(Some("bogus"), None).is_err());

        // Tracker RBAC, TTL expiry, and bounded capacity.
        let sender = ObjectId::new();
        let target_owner = ObjectId::new();
        let target_dev = ObjectId::new();
        let intruder = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;

        let mut tracker = QuickDropTransferTracker::default();
        let rec = TrackedQuickDropTransfer {
            transfer_id: "tx-chunk-1".into(),
            target_device_id: target_dev,
            target_owner_user_id: target_owner,
            sender_user_id: sender,
            origin_device_id: None,
            cross_account: true,
            superadmin_auto_accept: false,
            sender_label: None,
            kind: "file".into(),
            payload_mode: "chunked".into(),
            status: "sending".into(),
            bytes_sent: 1024,
            bytes_total: 4096,
            received_chunks: std::collections::BTreeSet::new(),
            pending_chunks: std::collections::BTreeMap::new(),
            generation: 1,
            version: 1,
            error: None,
            updated_at_ms: now_ms,
        };
        tracker.upsert(rec, now_ms);

        let got = tracker.get("tx-chunk-1", now_ms + 1_000).unwrap();
        assert_eq!(got.status, "sending");
        assert!(QuickDropTransferTracker::can_access(&got, sender, None, false));
        assert!(QuickDropTransferTracker::can_access(&got, target_owner, None, false));
        assert!(QuickDropTransferTracker::can_access(&got, intruder, Some(target_dev), false));
        assert!(QuickDropTransferTracker::can_access(&got, intruder, None, true));
        assert!(!QuickDropTransferTracker::can_access(&got, intruder, None, false));

        // Expired entry (> 15 min) disappears automatically.
        assert!(tracker.get("tx-chunk-1", now_ms + QUICK_DROP_TRACK_TTL_MS + 1).is_none());

        // Daemon signal status update enforces strict terminal monotonicity, explicit
        // monotonic transitions, and strict rejection of mismatched/excessive bytes_sent!
        let tid = format!("tx-sig-{}", ObjectId::new().to_hex());
        {
            let mut g = quick_drop_tracker().lock().unwrap();
            let now = now_ms_truncated().timestamp_millis();
            g.upsert(
                TrackedQuickDropTransfer {
                    transfer_id: tid.clone(),
                    target_device_id: target_dev,
                    target_owner_user_id: target_owner,
                    sender_user_id: sender,
                    origin_device_id: None,
                    cross_account: true,
                    superadmin_auto_accept: false,
                    sender_label: None,
                    kind: "file".into(),
                    payload_mode: "chunked".into(),
                    status: "awaiting_accept".into(),
                    bytes_sent: 0,
                    bytes_total: 2048,
                    received_chunks: std::collections::BTreeSet::new(),
                    pending_chunks: std::collections::BTreeMap::new(),
                    generation: 1,
                    version: 1,
                    error: None,
                    updated_at_ms: now,
                },
                now,
            );
        }
        // Oversized bytes_sent MUST be strictly rejected with HTTP 400 (NEVER clamped/fabricated!).
        assert!(matches!(
            record_quick_drop_signal_status(None, &tid, "sending", Some(999_999), None).await,
            Err(ApiError::BadRequest(_))
        ));
        // Direct awaiting_accept -> completed MUST be rejected with HTTP 400!
        assert!(matches!(
            record_quick_drop_signal_status(None, &tid, "completed", None, None).await,
            Err(ApiError::BadRequest(_))
        ));
        // Valid transition awaiting_accept -> sending with matching decoded bytes (0) succeeds.
        let sending_ok =
            record_quick_drop_signal_status(None, &tid, "sending", Some(0), None)
                .await
                .unwrap();
        assert_eq!(sending_ok.status, "sending");
        assert_eq!(sending_ok.bytes_sent, 0);
        // Premature completed while authoritative bytes_sent (0) < bytes_total (2048) MUST reject (400)!
        assert!(matches!(
            record_quick_drop_signal_status(None, &tid, "completed", None, None).await,
            Err(ApiError::BadRequest(_))
        ));
        // Deliver full 2048 bytes via authoritative chunk accounting, then receiver confirms completed.
        {
            let mut g = quick_drop_tracker().lock().unwrap();
            let now = now_ms_truncated().timestamp_millis();
            g.apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: target_dev,
                decoded_len: 2048,
                bytes_total: 2048,
                chunk_index: Some(0),
                total_chunks: Some(1),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now + 1,
            })
            .unwrap();
        }
        let done = record_quick_drop_signal_status(None, &tid, "completed", None, None)
            .await
            .unwrap();
        assert_eq!(done.status, "completed");
        assert_eq!(done.bytes_sent, 2048);
        // Once terminal (`completed`), subsequent `cancelled` / `sending` MUST return 409 Conflict!
        assert!(matches!(
            record_quick_drop_signal_status(None, &tid, "cancelled", None, None).await,
            Err(ApiError::Conflict(_))
        ));

        // Once terminal (`cancelled`), subsequent `completed` / `sending` MUST return 409 Conflict!
        let tid2 = format!("tx-cancel-{}", ObjectId::new().to_hex());
        {
            let mut g = quick_drop_tracker().lock().unwrap();
            let now = now_ms_truncated().timestamp_millis();
            g.upsert(
                TrackedQuickDropTransfer {
                    transfer_id: tid2.clone(),
                    target_device_id: target_dev,
                    target_owner_user_id: target_owner,
                    sender_user_id: sender,
                    origin_device_id: None,
                    cross_account: true,
                    superadmin_auto_accept: false,
                    sender_label: None,
                    kind: "file".into(),
                    payload_mode: "chunked".into(),
                    status: "sending".into(),
                    bytes_sent: 512,
                    bytes_total: 2048,
                    received_chunks: std::collections::BTreeSet::new(),
                    pending_chunks: std::collections::BTreeMap::new(),
                    generation: 1,
                    version: 1,
                    error: None,
                    updated_at_ms: now,
                },
                now,
            );
        }
        let cancelled = record_quick_drop_signal_status(None, &tid2, "cancelled", None, None)
            .await
            .unwrap();
        assert_eq!(cancelled.status, "cancelled");
        assert!(matches!(
            record_quick_drop_signal_status(None, &tid2, "completed", None, None).await,
            Err(ApiError::Conflict(_))
        ));

        // Bounded tracker capacity stays <= QUICK_DROP_MAX_TRACKED (1024).
        let mut bounded = QuickDropTransferTracker::default();
        for i in 0..(QUICK_DROP_MAX_TRACKED + 25) {
            bounded.upsert(
                TrackedQuickDropTransfer {
                    transfer_id: format!("tx-cap-{i}"),
                    target_device_id: target_dev,
                    target_owner_user_id: target_owner,
                    sender_user_id: sender,
                    origin_device_id: None,
                    cross_account: true,
                    superadmin_auto_accept: false,
                    sender_label: None,
                    kind: "file".into(),
                    payload_mode: "chunked".into(),
                    status: "queued".into(),
                    bytes_sent: 0,
                    bytes_total: 100,
                    received_chunks: std::collections::BTreeSet::new(),
                    pending_chunks: std::collections::BTreeMap::new(),
                    generation: 1,
                    version: 1,
                    error: None,
                    updated_at_ms: now_ms + i as i64,
                },
                now_ms + i as i64,
            );
        }
        assert_eq!(bounded.entries.len(), QUICK_DROP_MAX_TRACKED);
        assert!(bounded.get("tx-cap-0", now_ms + 2000).is_none());
        assert!(bounded.get(&format!("tx-cap-{}", QUICK_DROP_MAX_TRACKED + 24), now_ms + 2000).is_some());
    }

    #[test]
    fn platform_revoke_share_maps_missing_row_to_409_conflict() {
        let err = map_share_revoke_lookup_err(meshharbor_services::dao::base::DaoError::NotFound);
        assert!(
            matches!(err, ApiError::Conflict(_)),
            "missing share must map to 409 Conflict, got {err:?}"
        );
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn quick_drop_state_machine_enforces_terminal_monotonicity_exact_bytes_and_no_premature_complete() {
        let sender = ObjectId::new();
        let target_owner = ObjectId::new();
        let target_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let receiver_actor = QuickDropStatusActor::HttpCaller {
            user_id: target_owner,
            device_id: Some(target_dev),
            is_agent_token: true,
        };
        let mut tracker = QuickDropTransferTracker::default();

        // 1. Chunked offer starts in `sending` (never `completed`).
        let offer = tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-exact-1".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 1000,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert_eq!(offer.status, "sending");
        assert_eq!(offer.bytes_sent, 0);

        // 2. Chunk 0 (600 decoded bytes) advances bytes_sent to 600.
        let c0 = tracker
            .apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-exact-1".into(),
                target_device_id: target_dev,
                decoded_len: 600,
                bytes_total: 1000,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            })
            .unwrap();
        assert_eq!(c0.status, "sending");
        assert_eq!(c0.bytes_sent, 600);

        // 3. Duplicate chunk 0 MUST be rejected with 409 Conflict!
        let dup = tracker.apply_transition_atomic(&QuickDropTransition::Chunk {
            transfer_id: "tx-exact-1".into(),
            target_device_id: target_dev,
            decoded_len: 600,
            bytes_total: 1000,
            chunk_index: Some(0),
            total_chunks: Some(2),
            offset: Some(0),
            delivered: true,
            error: None,
            now_ms: now_ms + 20,
        });
        assert!(matches!(dup, Err(ApiError::Conflict(_))));

        // 4. Overflowing chunk 1 (500 bytes -> 600 + 500 > 1000) MUST be rejected with 409 Conflict!
        let overflow = tracker.apply_transition_atomic(&QuickDropTransition::Chunk {
            transfer_id: "tx-exact-1".into(),
            target_device_id: target_dev,
            decoded_len: 500,
            bytes_total: 1000,
            chunk_index: Some(1),
            total_chunks: Some(2),
            offset: Some(600),
            delivered: true,
            error: None,
            now_ms: now_ms + 30,
        });
        assert!(matches!(overflow, Err(ApiError::Conflict(_))));

        // 5. Final chunk 1 (400 bytes -> 1000/1000, chunk_index+1 == total_chunks) MUST STILL stay
        //    `sending` until receiver daemon explicitly reports `completed`!
        let c1 = tracker
            .apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-exact-1".into(),
                target_device_id: target_dev,
                decoded_len: 400,
                bytes_total: 1000,
                chunk_index: Some(1),
                total_chunks: Some(2),
                offset: Some(600),
                delivered: true,
                error: None,
                now_ms: now_ms + 40,
            })
            .unwrap();
        assert_eq!(c1.bytes_sent, 1000);
        assert_eq!(
            c1.status, "sending",
            "final chunk index MUST NOT prematurely mark transfer completed"
        );

        // 6. Oversized bytes_sent on `completed` MUST be rejected with 400 (NEVER clamped!).
        let bad_progress = tracker.apply_transition_atomic(&QuickDropTransition::Status {
            transfer_id: "tx-exact-1".into(),
            target_device_id: Some(target_dev),
            next_status: "completed",
            bytes_sent: Some(999_999),
            bytes_total: 1000,
            actor: receiver_actor,
            error: None,
            now_ms: now_ms + 45,
        });
        assert!(matches!(bad_progress, Err(ApiError::BadRequest(_))));

        // 7. Receiver reports `completed` with matching authoritative bytes -> terminal.
        //    Subsequent accept/cancel/status MUST 409!
        let done = tracker
            .apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-exact-1".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: Some(1000),
                bytes_total: 1000,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 50,
            })
            .unwrap();
        assert_eq!(done.status, "completed");
        assert_eq!(done.bytes_sent, 1000);

        for regression in [
            QuickDropTransition::Accept {
                transfer_id: "tx-exact-1".into(),
                target_device_id: target_dev,
                delivered: true,
                error: None,
                now_ms: now_ms + 60,
            },
            QuickDropTransition::Cancel {
                transfer_id: "tx-exact-1".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 1000,
                error: None,
                now_ms: now_ms + 60,
            },
            QuickDropTransition::Status {
                transfer_id: "tx-exact-1".into(),
                target_device_id: Some(target_dev),
                next_status: "sending",
                bytes_sent: Some(100),
                bytes_total: 1000,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 60,
            },
        ] {
            let err = tracker.apply_transition_atomic(&regression);
            assert!(
                matches!(err, Err(ApiError::Conflict(_))),
                "terminal transfer must reject regressing/conflicting transition, got {err:?}"
            );
        }

        // 8. Rejected transfer cannot regress via accept or chunk.
        tracker
            .apply_transition_atomic(&QuickDropTransition::Reject {
                transfer_id: "tx-rej-1".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 500,
                error: Some("declined".into()),
                now_ms,
            })
            .unwrap();
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Accept {
                transfer_id: "tx-rej-1".into(),
                target_device_id: target_dev,
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            }),
            Err(ApiError::Conflict(_))
        ));
    }

    #[test]
    fn quick_drop_rejects_client_declared_bytes_sent_fabrication_and_mismatches() {
        let sender = ObjectId::new();
        let target_owner = ObjectId::new();
        let target_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let receiver_actor = QuickDropStatusActor::HttpCaller {
            user_id: target_owner,
            device_id: Some(target_dev),
            is_agent_token: true,
        };
        let mut tracker = QuickDropTransferTracker::default();

        tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-p102".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 1000,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        // Only 100 bytes decoded on server.
        tracker
            .apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-p102".into(),
                target_device_id: target_dev,
                decoded_len: 100,
                bytes_total: 1000,
                chunk_index: Some(0),
                total_chunks: Some(10),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            })
            .unwrap();

        // Client trying to fabricate 1000/1000, 1001/1000, or mismatched 50/1000 -> HTTP 400!
        for bogus in [1000u64, 1001, 50, 250] {
            let err = tracker.apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-p102".into(),
                target_device_id: Some(target_dev),
                next_status: "sending",
                bytes_sent: Some(bogus),
                bytes_total: 1000,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 20,
            });
            assert!(
                matches!(err, Err(ApiError::BadRequest(_))),
                "mismatched bytes_sent={bogus} must be rejected with 400, got {err:?}"
            );
        }
        // Matching 100 bytes succeeds and preserves authoritative decoded count.
        let ok = tracker
            .apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-p102".into(),
                target_device_id: Some(target_dev),
                next_status: "sending",
                bytes_sent: Some(100),
                bytes_total: 1000,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 30,
            })
            .unwrap();
        assert_eq!(ok.bytes_sent, 100);
        assert_eq!(ok.status, "sending");
    }

    #[test]
    fn quick_drop_requires_chunk_index_and_authoritative_bytes_total_unconditionally() {
        let sender = ObjectId::new();
        let target_owner = ObjectId::new();
        let target_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let receiver_actor = QuickDropStatusActor::HttpCaller {
            user_id: target_owner,
            device_id: Some(target_dev),
            is_agent_token: true,
        };
        let mut tracker = QuickDropTransferTracker::default();

        // 1. Chunked offer with bytes_total == 0 MUST fail (400).
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-zero-chunked".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 0,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            }),
            Err(ApiError::BadRequest(_))
        ));

        // 2. Inline offer where bytes_total != inline_decoded_len MUST fail (400).
        for declared in [0u64, 50, 200] {
            assert!(matches!(
                tracker.apply_transition_atomic(&QuickDropTransition::Offer {
                    transfer_id: format!("tx-inline-bad-{declared}"),
                    target_device_id: target_dev,
                    target_owner_user_id: target_owner,
                    sender_user_id: sender,
                    kind: "file".into(),
                    bytes_total: declared,
                    inline_decoded_len: Some(100),
                    is_chunked: false,
                    requires_receiver_consent: false,
                    delivered: true,
                    error: None,
                    now_ms,
                }),
                Err(ApiError::BadRequest(_))
            ));
        }

        // 3. Genuine 0-byte empty file offer is allowed, rejects ANY chunk unconditionally,
        //    and can be completed by receiver (0 == 0).
        let empty = tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-empty-file".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 0,
                inline_decoded_len: None,
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert_eq!(empty.bytes_total, 0);
        assert_eq!(empty.bytes_sent, 0);
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-empty-file".into(),
                target_device_id: target_dev,
                decoded_len: 10,
                bytes_total: 0,
                chunk_index: Some(0),
                total_chunks: Some(1),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 5,
            }),
            Err(ApiError::BadRequest(_))
        ));
        let empty_done = tracker
            .apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-empty-file".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: Some(0),
                bytes_total: 0,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 10,
            })
            .unwrap();
        assert_eq!(empty_done.status, "completed");

        // 4. Missing chunk_index on valid chunked transfer MUST fail (400).
        tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-chunk-idx".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 500,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-chunk-idx".into(),
                target_device_id: target_dev,
                decoded_len: 100,
                bytes_total: 500,
                chunk_index: None,
                total_chunks: Some(5),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            }),
            Err(ApiError::BadRequest(_))
        ));
    }

    #[test]
    fn quick_drop_enforces_monotonic_transition_matrix_and_receiver_confirmed_completion() {
        // Verify explicit transition matrix forbids backward regressions & direct jumps.
        assert!(!allowed_status_transition("sending", "queued"));
        assert!(!allowed_status_transition("sending", "awaiting_accept"));
        assert!(!allowed_status_transition("awaiting_accept", "queued"));
        assert!(!allowed_status_transition("awaiting_accept", "completed"));
        assert!(!allowed_status_transition("queued", "completed"));
        assert!(allowed_status_transition("queued", "awaiting_accept"));
        assert!(allowed_status_transition("awaiting_accept", "sending"));
        assert!(allowed_status_transition("sending", "completed"));

        let sender = ObjectId::new();
        let target_owner = ObjectId::new();
        let sender_dev = ObjectId::new();
        let target_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let receiver_device_actor = QuickDropStatusActor::HttpCaller {
            user_id: target_owner,
            device_id: Some(target_dev),
            is_agent_token: true,
        };
        let sender_device_actor = QuickDropStatusActor::HttpCaller {
            user_id: sender,
            device_id: Some(sender_dev),
            is_agent_token: true,
        };
        let sender_user_actor = QuickDropStatusActor::HttpCaller {
            user_id: sender,
            device_id: None,
            is_agent_token: false,
        };
        let recipient_owner_user_actor = QuickDropStatusActor::HttpCaller {
            user_id: target_owner,
            device_id: None,
            is_agent_token: false,
        };
        let mut tracker = QuickDropTransferTracker::default();

        // Consent-gated inline offer starts in `awaiting_accept` with 128/128 decoded bytes.
        let offer = tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-p104-inline".into(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 128,
                inline_decoded_len: Some(128),
                is_chunked: false,
                requires_receiver_consent: true,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert_eq!(offer.status, "awaiting_accept");
        assert_eq!(offer.bytes_sent, 128);

        // Backward regression `awaiting_accept -> queued` AND jump `awaiting_accept -> completed` rejected!
        for forbidden in ["queued", "completed"] {
            assert!(matches!(
                tracker.apply_transition_atomic(&QuickDropTransition::Status {
                    transfer_id: "tx-p104-inline".into(),
                    target_device_id: Some(target_dev),
                    next_status: forbidden,
                    bytes_sent: None,
                    bytes_total: 128,
                    actor: receiver_device_actor,
                    error: None,
                    now_ms: now_ms + 5,
                }),
                Err(ApiError::BadRequest(_))
            ));
        }

        // Accept advances `awaiting_accept -> sending`.
        let accepted = tracker
            .apply_transition_atomic(&QuickDropTransition::Accept {
                transfer_id: "tx-p104-inline".into(),
                target_device_id: target_dev,
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            })
            .unwrap();
        assert_eq!(accepted.status, "sending");

        // Backward regressions `sending -> queued` and `sending -> awaiting_accept` rejected (400)!
        for forbidden in ["queued", "awaiting_accept"] {
            assert!(matches!(
                tracker.apply_transition_atomic(&QuickDropTransition::Status {
                    transfer_id: "tx-p104-inline".into(),
                    target_device_id: Some(target_dev),
                    next_status: forbidden,
                    bytes_sent: None,
                    bytes_total: 128,
                    actor: receiver_device_actor,
                    error: None,
                    now_ms: now_ms + 15,
                }),
                Err(ApiError::BadRequest(_))
            ));
        }

        // Sender (user JWT or sender device JWT) MUST be denied (`403 Forbidden`) when attempting `completed`!
        for non_receiver in [sender_user_actor, sender_device_actor] {
            assert!(matches!(
                tracker.apply_transition_atomic(&QuickDropTransition::Status {
                    transfer_id: "tx-p104-inline".into(),
                    target_device_id: Some(target_dev),
                    next_status: "completed",
                    bytes_sent: Some(128),
                    bytes_total: 128,
                    actor: non_receiver,
                    error: None,
                    now_ms: now_ms + 20,
                }),
                Err(ApiError::Forbidden(_))
            ));
        }

        // Recipient owner (cross-account) or target device succeeds when bytes_sent == bytes_total!
        let done = tracker
            .apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-p104-inline".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: Some(128),
                bytes_total: 128,
                actor: recipient_owner_user_actor,
                error: None,
                now_ms: now_ms + 25,
            })
            .unwrap();
        assert_eq!(done.status, "completed");
        assert_eq!(done.bytes_sent, 128);

        // Same-account transfer: owner User JWT (who is also the sender) CANNOT self-confirm;
        // ONLY the target device's Agent JWT can confirm `completed`!
        tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-p104-own".into(),
                target_device_id: target_dev,
                target_owner_user_id: sender,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 64,
                inline_decoded_len: Some(64),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-p104-own".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: Some(64),
                bytes_total: 64,
                actor: sender_user_actor,
                error: None,
                now_ms: now_ms + 30,
            }),
            Err(ApiError::Forbidden(_))
        ));
        let own_done = tracker
            .apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-p104-own".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: Some(64),
                bytes_total: 64,
                actor: QuickDropStatusActor::HttpCaller {
                    user_id: sender,
                    device_id: Some(target_dev),
                    is_agent_token: true,
                },
                error: None,
                now_ms: now_ms + 35,
            })
            .unwrap();
        assert_eq!(own_done.status, "completed");
    }

    #[test]
    fn clipboard_delivery_resolution_and_response_propagate_redis_publish_errors_as_503() {
        let sample_item = AccountClipboardItemView {
            id: "clip-1".into(),
            owner_user_id: ObjectId::new().to_hex(),
            owner_email: None,
            agent_id: "web".into(),
            source_device_id: "web".into(),
            source_device_name: "Web".into(),
            device_name: Some("Web".into()),
            kind: "text".into(),
            preview: "hi".into(),
            content_b64: None,
            size_bytes: 2,
            sha256: "00".repeat(32),
            created_at_ms: 1_760_000_000_000,
            expires_at_ms: 1_760_000_600_000,
            image_mime: None,
            thumbnail_b64: None,
            files: Vec::new(),
            transfer_source: None,
            transport: None,
            fetch_state: None,
        };

        // Local miss (0) + Redis publish error -> HTTP 503 with ok:false, delivered:false, cluster_routed:false!
        let failed = resolve_clipboard_delivery(0, Err("cluster publish failed: redis down".into()));
        assert!(!failed.delivered);
        assert!(!failed.cluster_routed);
        assert_eq!(failed.delivery_status, "publish_failed");
        let (status, _headers, Json(body)) = clipboard_push_response(sample_item.clone(), &failed);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["ok"], false);
        assert_eq!(body["delivered"], false);
        assert_eq!(body["cluster_routed"], false);
        assert_eq!(body["delivery_status"], "publish_failed");
        assert!(body["error"].as_str().unwrap().contains("redis down"));

        // Local hit (>0) + Redis publish error -> HTTP 200 with delivered:true, cluster_routed:false, error preserved.
        let partial = resolve_clipboard_delivery(2, Err("redis down".into()));
        let (status_p, _, Json(body_p)) = clipboard_push_response(sample_item.clone(), &partial);
        assert_eq!(status_p, StatusCode::OK);
        assert_eq!(body_p["ok"], true);
        assert_eq!(body_p["delivered"], true);
        assert_eq!(body_p["delivered_local"], 2);
        assert_eq!(body_p["cluster_routed"], false);
        assert_eq!(body_p["delivery_status"], "delivered_local");

        // Local miss + cluster Ok(true) -> HTTP 200 routed_cluster.
        let routed = resolve_clipboard_delivery(0, Ok(true));
        let (status_r, _, Json(body_r)) = clipboard_push_response(sample_item.clone(), &routed);
        assert_eq!(status_r, StatusCode::OK);
        assert_eq!(body_r["ok"], true);
        assert_eq!(body_r["delivered"], true);
        assert_eq!(body_r["cluster_routed"], true);
        assert_eq!(body_r["delivery_status"], "routed_cluster");

        // Local miss + cluster Ok(false) (single-pod / offline) -> HTTP 200 offline.
        let offline = resolve_clipboard_delivery(0, Ok(false));
        let (status_o, _, Json(body_o)) = clipboard_push_response(sample_item, &offline);
        assert_eq!(status_o, StatusCode::OK);
        assert_eq!(body_o["ok"], true);
        assert_eq!(body_o["delivered"], false);
        assert_eq!(body_o["cluster_routed"], false);
        assert_eq!(body_o["delivery_status"], "offline");
    }

    #[test]
    fn quick_drop_delivery_resolution_never_falsely_sets_cluster_routed_on_publish_error() {
        let local = resolve_quick_drop_delivery(true, Ok(false));
        assert!(local.delivered && local.delivered_local && !local.cluster_routed);

        let cluster_ok = resolve_quick_drop_delivery(false, Ok(true));
        assert!(cluster_ok.delivered && !cluster_ok.delivered_local && cluster_ok.cluster_routed);

        let offline = resolve_quick_drop_delivery(false, Ok(false));
        assert!(!offline.delivered && !offline.cluster_routed && offline.publish_error.is_none());

        let failed = resolve_quick_drop_delivery(false, Err("redis down".into()));
        assert!(!failed.delivered);
        assert!(!failed.delivered_local);
        assert!(!failed.cluster_routed);
        assert_eq!(failed.delivery_status, "publish_failed");
        assert_eq!(failed.publish_error.as_deref(), Some("redis down"));
    }

    #[test]
    fn concurrent_quick_drop_tracker_updates_never_lose_chunks_or_overwrite_cancel() {
        use std::sync::{Arc, Barrier, Mutex};

        let tracker = Arc::new(Mutex::new(QuickDropTransferTracker::default()));
        let sender = ObjectId::new();
        let target_owner = ObjectId::new();
        let target_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let tid = "tx-concurrent-1".to_string();

        tracker
            .lock()
            .unwrap()
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: target_dev,
                target_owner_user_id: target_owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 64 * 100,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();

        // 8 threads submit 8 distinct chunks each (64 chunks * 100 bytes = 6400 bytes).
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for t in 0..8u32 {
            let tr = Arc::clone(&tracker);
            let b = Arc::clone(&barrier);
            let tid_c = tid.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                for k in 0..8u32 {
                    let idx = t * 8 + k;
                    tr.lock()
                        .unwrap()
                        .apply_transition_atomic(&QuickDropTransition::Chunk {
                            transfer_id: tid_c.clone(),
                            target_device_id: target_dev,
                            decoded_len: 100,
                            bytes_total: 6400,
                            chunk_index: Some(idx),
                            total_chunks: Some(64),
                            offset: Some(u64::from(idx) * 100),
                            delivered: true,
                            error: None,
                            now_ms: now_ms + i64::from(idx),
                        })
                        .expect("distinct concurrent chunk must succeed");
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let rec = tracker.lock().unwrap().get(&tid, now_ms + 100).unwrap();
        assert_eq!(rec.bytes_sent, 6400, "zero concurrent chunk progress lost");
        assert_eq!(rec.received_chunks.len(), 64);
        assert_eq!(rec.status, "sending", "still awaiting receiver completion");
    }

    /// Ephemeral PostgreSQL cross-pod persistence & concurrency test:
    /// verifies Pod A offer -> Pod B chunks & concurrent cancel -> Pod C GET consistency!
    #[tokio::test]
    async fn pg_quick_drop_transfers_cross_pod_persistence_and_atomic_cancel() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let tid = format!("tx-pg-{}", ObjectId::new().to_hex());
        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();

        // Pod A creates offer
        let offer = apply_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 400,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
        )
        .await
        .expect("pg offer");
        assert_eq!(offer.status, "sending");

        // Pod B applies 4 concurrent chunks (100 bytes each) against the same PG row
        let mut js = tokio::task::JoinSet::new();
        for idx in 0..4u32 {
            let p = pool.clone();
            let t = tid.clone();
            js.spawn(async move {
                apply_quick_drop_transition_pg(
                    &p,
                    &QuickDropTransition::Chunk {
                        transfer_id: t,
                        target_device_id: dev,
                        decoded_len: 100,
                        bytes_total: 400,
                        chunk_index: Some(idx),
                        total_chunks: Some(4),
                        offset: Some(u64::from(idx) * 100),
                        delivered: true,
                        error: None,
                        now_ms: now_ms + i64::from(idx) + 1,
                    },
                )
                .await
            });
        }
        while let Some(res) = js.join_next().await {
            res.unwrap().expect("concurrent pg chunk ok");
        }

        // Pod C reads authoritative state directly from PostgreSQL (completely independent of local RAM)
        let loaded = load_quick_drop_transfer_pg(&pool, &tid, now_ms + 50)
            .await
            .expect("pg load")
            .expect("row exists across pods");
        assert_eq!(loaded.bytes_sent, 400);
        assert_eq!(loaded.received_chunks.len(), 4);
        assert_eq!(loaded.status, "sending");

        // Pod A cancels -> Pod B cannot regress back to `sending` or `completed`!
        let cancelled = apply_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Cancel {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 400,
                error: Some("user_cancelled".into()),
                now_ms: now_ms + 60,
            },
        )
        .await
        .expect("pg cancel");
        assert_eq!(cancelled.status, "cancelled");

        let regress = apply_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Status {
                transfer_id: tid.clone(),
                target_device_id: Some(dev),
                next_status: "completed",
                bytes_sent: Some(400),
                bytes_total: 400,
                actor: QuickDropStatusActor::HttpCaller {
                    user_id: owner,
                    device_id: Some(dev),
                    is_agent_token: true,
                },
                error: None,
                now_ms: now_ms + 70,
            },
        )
        .await;
        assert!(matches!(regress, Err(ApiError::Conflict(_))));
    }

    /// Ephemeral PostgreSQL concurrency & reconciliation test for P1-01/02/03/04:
    /// - Concurrent duplicate chunk_index NEVER double-dispatches (dispatch_count == 1).
    /// - Concurrent cancel blocks subsequent chunk BEFORE dispatch (0 dispatches).
    /// - 503 publish_failed reconciles & reverts chunk reservation so retry succeeds!
    /// - PG rejects backward regressions, fabricated bytes_sent, and non-receiver completion.
    #[tokio::test]
    async fn pg_quick_drop_pre_dispatch_reservation_prevents_concurrent_duplicate_and_cancel_races()
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let tid = format!("tx-pg-race-{}", ObjectId::new().to_hex());
        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();

        // Offer 300 bytes (3 chunks of 100 bytes).
        let (offer_rec, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 300,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("pg offer ok");
        assert_eq!(offer_rec.status, "sending");

        // 1. Race 8 concurrent duplicate submissions of chunk_index = 0!
        //    Exactly ONE reserves & dispatches; 7 reject with 409 BEFORE dispatch!
        let dup_dispatches = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut js = tokio::task::JoinSet::new();
        for n in 0..8usize {
            let p = pool.clone();
            let t = tid.clone();
            let d = Arc::clone(&dup_dispatches);
            let b = Arc::clone(&barrier);
            js.spawn(async move {
                b.wait().await;
                execute_quick_drop_reserved_dispatch_pg(
                    &p,
                    "chunk",
                    &QuickDropTransition::Chunk {
                        transfer_id: t,
                        target_device_id: dev,
                        decoded_len: 100,
                        bytes_total: 300,
                        chunk_index: Some(0),
                        total_chunks: Some(3),
                        offset: Some(0),
                        delivered: true,
                        error: None,
                        now_ms: now_ms + 10 + n as i64,
                    },
                    None,
                    |_| async move {
                        d.fetch_add(1, Ordering::SeqCst);
                        resolve_quick_drop_delivery(true, Ok(false))
                    },
                )
                .await
            });
        }
        let mut ok_count = 0usize;
        let mut conflict_count = 0usize;
        while let Some(res) = js.join_next().await {
            match res.unwrap() {
                Ok(_) => ok_count += 1,
                Err(ApiError::Conflict(_)) => conflict_count += 1,
                Err(other) => panic!("unexpected error in duplicate chunk race: {other:?}"),
            }
        }
        assert_eq!(ok_count, 1, "exactly one duplicate chunk must win");
        assert_eq!(conflict_count, 7, "all other duplicate chunks must 409");
        assert_eq!(
            dup_dispatches.load(Ordering::SeqCst),
            1,
            "duplicate chunks must NEVER double-dispatch"
        );

        // 2. Transient 503 publish failure on chunk_index = 1 reverts reservation so retry succeeds!
        let (reconciled, failed_delivery) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 300,
                chunk_index: Some(1),
                total_chunks: Some(3),
                offset: Some(100),
                delivered: true,
                error: None,
                now_ms: now_ms + 30,
            },
            None,
            |_| async { resolve_quick_drop_delivery(false, Err("cluster publish failed: redis down".into())) },
        )
        .await
        .expect("reconcile after publish_failed succeeds");
        assert_eq!(failed_delivery.delivery_status, "publish_failed");
        assert_eq!(reconciled.status, "sending", "503 must keep transfer retryable");
        assert_eq!(reconciled.bytes_sent, 100, "failed chunk bytes must be rolled back");
        assert!(!reconciled.received_chunks.contains(&1), "failed chunk_index must be removed");

        // Retrying chunk_index = 1 now succeeds instead of getting 409'd!
        let (retried, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 300,
                chunk_index: Some(1),
                total_chunks: Some(3),
                offset: Some(100),
                delivered: true,
                error: None,
                now_ms: now_ms + 40,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("retry of chunk 1 after 503 rollback must succeed");
        assert_eq!(retried.bytes_sent, 200);
        assert!(retried.received_chunks.contains(&1));

        // 3. PG rejects backward transition (`sending -> queued`), fabricated progress, and premature complete!
        assert!(matches!(
            apply_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Status {
                    transfer_id: tid.clone(),
                    target_device_id: Some(dev),
                    next_status: "queued",
                    bytes_sent: None,
                    bytes_total: 300,
                    actor: QuickDropStatusActor::HttpCaller {
                        user_id: owner,
                        device_id: Some(dev),
                        is_agent_token: true,
                    },
                    error: None,
                    now_ms: now_ms + 45,
                },
            )
            .await,
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            apply_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Status {
                    transfer_id: tid.clone(),
                    target_device_id: Some(dev),
                    next_status: "completed",
                    bytes_sent: None,
                    bytes_total: 300,
                    actor: QuickDropStatusActor::HttpCaller {
                        user_id: owner,
                        device_id: Some(dev),
                        is_agent_token: true,
                    },
                    error: None,
                    now_ms: now_ms + 46,
                },
            )
            .await,
            Err(ApiError::BadRequest(_))
        ));

        // 4. Cancel commits -> subsequent chunk_index = 2 MUST 409 BEFORE dispatch (0 dispatches)!
        let (cancelled, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "cancel",
            &QuickDropTransition::Cancel {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 300,
                error: Some("aborted".into()),
                now_ms: now_ms + 50,
            },
            Some("aborted".into()),
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("cancel ok");
        assert_eq!(cancelled.status, "cancelled");

        let post_cancel_dispatches = Arc::new(AtomicUsize::new(0));
        let post_cancel_d = Arc::clone(&post_cancel_dispatches);
        let err = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 300,
                chunk_index: Some(2),
                total_chunks: Some(3),
                offset: Some(200),
                delivered: true,
                error: None,
                now_ms: now_ms + 60,
            },
            None,
            |_| async move {
                post_cancel_d.fetch_add(1, Ordering::SeqCst);
                resolve_quick_drop_delivery(true, Ok(false))
            },
        )
        .await;
        assert!(matches!(err, Err(ApiError::Conflict(_))));
        assert_eq!(
            post_cancel_dispatches.load(Ordering::SeqCst),
            0,
            "chunk after cancel MUST NOT dispatch"
        );

        // 5. Separate transfer verifying full completion + PG/local mirror parity:
        let tid_ok = format!("tx-pg-done-{}", ObjectId::new().to_hex());
        apply_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Offer {
                transfer_id: tid_ok.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: Some(100),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 70,
            },
        )
        .await
        .expect("inline offer ok");
        // Sender cannot confirm completion (403).
        assert!(matches!(
            apply_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Status {
                    transfer_id: tid_ok.clone(),
                    target_device_id: Some(dev),
                    next_status: "completed",
                    bytes_sent: Some(100),
                    bytes_total: 100,
                    actor: QuickDropStatusActor::HttpCaller {
                        user_id: sender,
                        device_id: None,
                        is_agent_token: false,
                    },
                    error: None,
                    now_ms: now_ms + 75,
                },
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        // Receiver device confirms completion -> PG & local mirror agree!
        let done = apply_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Status {
                transfer_id: tid_ok.clone(),
                target_device_id: Some(dev),
                next_status: "completed",
                bytes_sent: Some(100),
                bytes_total: 100,
                actor: QuickDropStatusActor::HttpCaller {
                    user_id: owner,
                    device_id: Some(dev),
                    is_agent_token: true,
                },
                error: None,
                now_ms: now_ms + 80,
            },
        )
        .await
        .expect("receiver confirm ok");
        assert_eq!(done.status, "completed");
        assert_eq!(done.bytes_sent, 100);
        let mirror = quick_drop_tracker()
            .lock()
            .unwrap()
            .get(&tid_ok, now_ms + 85)
            .expect("local mirror populated");
        assert_eq!(mirror.status, "completed");
        assert_eq!(mirror.bytes_sent, 100);
    }

    /// R4-P1-03 unit regression test:
    /// Completion actor check, zero pending chunks check, and authoritative byte parity MUST run
    /// BEFORE returning Ok on the same-terminal-status idempotent branch.
    #[test]
    fn quick_drop_completed_replay_enforces_receiver_and_bytes_before_idempotent_ok() {
        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let sender_dev = ObjectId::new();
        let target_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let receiver_actor = QuickDropStatusActor::HttpCaller {
            user_id: owner,
            device_id: Some(target_dev),
            is_agent_token: true,
        };
        let sender_user_actor = QuickDropStatusActor::HttpCaller {
            user_id: sender,
            device_id: None,
            is_agent_token: false,
        };
        let sender_dev_actor = QuickDropStatusActor::HttpCaller {
            user_id: sender,
            device_id: Some(sender_dev),
            is_agent_token: true,
        };

        let mut tracker = QuickDropTransferTracker::default();
        tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-r5-replay".into(),
                target_device_id: target_dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 128,
                inline_decoded_len: Some(128),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        let done = tracker
            .apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-r5-replay".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: Some(128),
                bytes_total: 128,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 10,
            })
            .unwrap();
        assert_eq!(done.status, "completed");

        // Non-receiver (sender user JWT OR sender device JWT) repeating `status="completed"`
        // on an ALREADY-completed transfer MUST be rejected with 403 Forbidden (never 200 OK!).
        for unauthorized in [sender_user_actor, sender_dev_actor] {
            for reported in [Some(128), None] {
                let err = tracker.apply_transition_atomic(&QuickDropTransition::Status {
                    transfer_id: "tx-r5-replay".into(),
                    target_device_id: Some(target_dev),
                    next_status: "completed",
                    bytes_sent: reported,
                    bytes_total: 128,
                    actor: unauthorized,
                    error: None,
                    now_ms: now_ms + 20,
                });
                assert!(
                    matches!(err, Err(ApiError::Forbidden(_))),
                    "non-receiver replay of completed must 403, got {err:?}"
                );
            }
        }

        // Receiver repeating `status="completed"` with mismatched `bytes_sent` or `bytes_total`
        // MUST be rejected with 400 BadRequest.
        for bad_sent in [Some(0u64), Some(64), Some(129)] {
            assert!(matches!(
                tracker.apply_transition_atomic(&QuickDropTransition::Status {
                    transfer_id: "tx-r5-replay".into(),
                    target_device_id: Some(target_dev),
                    next_status: "completed",
                    bytes_sent: bad_sent,
                    bytes_total: 128,
                    actor: receiver_actor,
                    error: None,
                    now_ms: now_ms + 25,
                }),
                Err(ApiError::BadRequest(_))
            ));
        }
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-r5-replay".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: Some(128),
                bytes_total: 256,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 26,
            }),
            Err(ApiError::BadRequest(_))
        ));

        // Legitimate receiver idempotent replay with exact bytes (or omitted bytes_sent) succeeds.
        for ok_sent in [Some(128), None] {
            let replayed = tracker
                .apply_transition_atomic(&QuickDropTransition::Status {
                    transfer_id: "tx-r5-replay".into(),
                    target_device_id: Some(target_dev),
                    next_status: "completed",
                    bytes_sent: ok_sent,
                    bytes_total: 128,
                    actor: receiver_actor,
                    error: None,
                    now_ms: now_ms + 30,
                })
                .unwrap();
            assert_eq!(replayed.status, "completed");
            assert_eq!(replayed.bytes_sent, 128);
        }

        // Even if a record were corrupted into `completed` with `bytes_sent < bytes_total`,
        // authoritative byte parity check runs BEFORE idempotent return and rejects with 400!
        tracker.upsert(
            TrackedQuickDropTransfer {
                transfer_id: "tx-r5-corrupt".into(),
                target_device_id: target_dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                origin_device_id: None,
                cross_account: true,
                superadmin_auto_accept: false,
                sender_label: None,
                kind: "file".into(),
                payload_mode: "inline".into(),
                status: "completed".into(),
                bytes_sent: 64,
                bytes_total: 128,
                received_chunks: std::collections::BTreeSet::new(),
                pending_chunks: std::collections::BTreeMap::new(),
                generation: 1,
                version: 3,
                error: None,
                updated_at_ms: now_ms,
            },
            now_ms,
        );
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Status {
                transfer_id: "tx-r5-corrupt".into(),
                target_device_id: Some(target_dev),
                next_status: "completed",
                bytes_sent: None,
                bytes_total: 128,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + 35,
            }),
            Err(ApiError::BadRequest(_))
        ));
    }

    /// R4-P1-01 live PG regression test:
    /// Concurrent non-terminal progress committed while an `offer` or `accept` dispatch is in
    /// flight MUST NEVER be erased when that offer/accept dispatch fails and reconciles!
    #[tokio::test]
    async fn pg_quick_drop_offer_and_accept_failure_reconciliation_never_erases_concurrent_progress()
    {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();

        // Case A: Offer dispatch fails with 503 AFTER Chunk 0 concurrently commits (`bytes_sent = 100`,
        // `received_chunks = {0}`, `status = "sending"`). Reconciliation MUST NOT reset `bytes_sent`
        // or revert `status` to `queued`!
        let tid_offer = format!("tx-pg-r5-offer-race-{}", ObjectId::new().to_hex());
        let pool_c = pool.clone();
        let tid_offer_c = tid_offer.clone();
        let (reconciled_offer, offer_delivery) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_offer.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 300,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            move |_reserved| async move {
                // Concurrent chunk 0 reserves, dispatches, and commits while Offer dispatch is in flight!
                let (c0, _) = execute_quick_drop_reserved_dispatch_pg(
                    &pool_c,
                    "chunk",
                    &QuickDropTransition::Chunk {
                        transfer_id: tid_offer_c,
                        target_device_id: dev,
                        decoded_len: 100,
                        bytes_total: 300,
                        chunk_index: Some(0),
                        total_chunks: Some(3),
                        offset: Some(0),
                        delivered: true,
                        error: None,
                        now_ms: now_ms + 5,
                    },
                    None,
                    |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
                )
                .await
                .expect("concurrent chunk 0 commits");
                assert_eq!(c0.status, "sending");
                assert_eq!(c0.bytes_sent, 100);
                // Now the original Offer dispatch fails with 503 publish_failed!
                resolve_quick_drop_delivery(false, Err("cluster publish failed: timeout".into()))
            },
        )
        .await
        .expect("offer failure reconciliation succeeds");
        assert_eq!(offer_delivery.delivery_status, "publish_failed");
        assert_eq!(reconciled_offer.status, "sending");
        assert_eq!(reconciled_offer.bytes_sent, 100);
        assert!(reconciled_offer.received_chunks.contains(&0));
        assert!(reconciled_offer.pending_chunks.is_empty());

        let persisted_offer = load_quick_drop_transfer_pg(&pool, &tid_offer, now_ms + 20)
            .await
            .expect("load offer")
            .expect("row exists");
        assert_eq!(persisted_offer.status, "sending");
        assert_eq!(persisted_offer.bytes_sent, 100);
        assert!(persisted_offer.received_chunks.contains(&0));
        assert!(persisted_offer.pending_chunks.is_empty());

        // Case B: Accept #1 dispatch fails with 503 AFTER concurrent Accept #2 commits `sending`
        // and Chunk 0 commits 100 bytes. Failed Accept #1 MUST NOT restore obsolete `awaiting_accept`!
        let tid_accept = format!("tx-pg-r5-accept-race-{}", ObjectId::new().to_hex());
        let (offered, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_accept.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: true,
                delivered: true,
                error: None,
                now_ms: now_ms + 30,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("consent offer ok");
        assert_eq!(offered.status, "awaiting_accept");

        let pool_a = pool.clone();
        let tid_accept_c = tid_accept.clone();
        let (reconciled_accept, accept_delivery) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "accept",
            &QuickDropTransition::Accept {
                transfer_id: tid_accept.clone(),
                target_device_id: dev,
                delivered: true,
                error: None,
                now_ms: now_ms + 40,
            },
            None,
            move |_reserved| async move {
                // Concurrent Accept #2 succeeds -> commits `sending`, followed by Chunk 0 -> 100 bytes!
                let (acc2, _) = execute_quick_drop_reserved_dispatch_pg(
                    &pool_a,
                    "accept",
                    &QuickDropTransition::Accept {
                        transfer_id: tid_accept_c.clone(),
                        target_device_id: dev,
                        delivered: true,
                        error: None,
                        now_ms: now_ms + 41,
                    },
                    None,
                    |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
                )
                .await
                .expect("concurrent accept #2 commits");
                assert_eq!(acc2.status, "sending");

                let (c0, _) = execute_quick_drop_reserved_dispatch_pg(
                    &pool_a,
                    "chunk",
                    &QuickDropTransition::Chunk {
                        transfer_id: tid_accept_c,
                        target_device_id: dev,
                        decoded_len: 100,
                        bytes_total: 200,
                        chunk_index: Some(0),
                        total_chunks: Some(2),
                        offset: Some(0),
                        delivered: true,
                        error: None,
                        now_ms: now_ms + 42,
                    },
                    None,
                    |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
                )
                .await
                .expect("chunk 0 commits");
                assert_eq!(c0.bytes_sent, 100);

                // Now Accept #1 dispatch fails!
                resolve_quick_drop_delivery(false, Err("cluster publish failed: redis hiccup".into()))
            },
        )
        .await
        .expect("accept #1 reconciliation succeeds");
        assert_eq!(accept_delivery.delivery_status, "publish_failed");
        assert_eq!(reconciled_accept.status, "sending");
        assert_eq!(reconciled_accept.bytes_sent, 100);
        assert!(reconciled_accept.received_chunks.contains(&0));

        let persisted_accept = load_quick_drop_transfer_pg(&pool, &tid_accept, now_ms + 60)
            .await
            .expect("load accept")
            .expect("row exists");
        assert_eq!(persisted_accept.status, "sending");
        assert_eq!(persisted_accept.bytes_sent, 100);
        assert!(persisted_accept.received_chunks.contains(&0));
    }

    /// R4-P1-02 live PG regression test:
    /// - In-flight reserved chunk bytes sit strictly in `pending_chunks` (NEVER `bytes_sent` or
    ///   `received_chunks`), so they CANNOT satisfy `"completed"` validation while unacknowledged,
    ///   yet STILL block duplicate `chunk_index` (409) and combined byte overflow (409).
    /// - Overlapping terminal transition (`cancelled`) + failed OR late-succeeding chunk dispatch
    ///   NEVER leaves unacknowledged bytes or chunk indices in the terminal record.
    #[tokio::test]
    async fn pg_quick_drop_overlapping_terminal_transition_and_chunk_dispatch_never_leaks_pending_bytes()
    {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();
        let receiver_actor = QuickDropStatusActor::HttpCaller {
            user_id: owner,
            device_id: Some(dev),
            is_agent_token: true,
        };

        // Case A: Chunk 1 reserved in `pending_chunks`, concurrent `completed` is rejected (400),
        // concurrent duplicate/overflow are rejected (409/400), concurrent `cancel` commits,
        // and then Chunk 1 dispatch FAILS (503). Terminal record MUST have 0 leaked bytes/chunks!
        let tid = format!("tx-pg-r5-term-fail-{}", ObjectId::new().to_hex());
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("offer ok");

        let (c0, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 5,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("chunk 0 ok");
        assert_eq!(c0.bytes_sent, 100);
        assert!(c0.pending_chunks.is_empty());

        let pool_c = pool.clone();
        let tid_c = tid.clone();
        let (after_fail, delivery_fail) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(1),
                total_chunks: Some(2),
                offset: Some(100),
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            },
            None,
            move |_reserved| async move {
                // While Chunk 1 is in flight:
                // 1. Authoritative `bytes_sent` is STILL 100 (NOT 200!); `pending_chunks` holds `{1: 100}`.
                let mid = load_quick_drop_transfer_pg(&pool_c, &tid_c, now_ms + 11)
                    .await
                    .expect("load mid")
                    .expect("exists");
                assert_eq!(mid.bytes_sent, 100);
                assert!(!mid.received_chunks.contains(&1));
                let pending_entry = mid.pending_chunks.get(&1).expect("pending chunk 1 present");
                assert_eq!(pending_entry.bytes, 100);
                assert!(!pending_entry.reservation_id.is_empty());
                assert!(pending_entry.expires_at_ms > now_ms + 11);

                // 2. Receiver attempting `"completed"` MUST fail (400) — unconfirmed pending bytes
                //    CANNOT satisfy completion!
                assert!(matches!(
                    apply_quick_drop_transition_pg(
                        &pool_c,
                        &QuickDropTransition::Status {
                            transfer_id: tid_c.clone(),
                            target_device_id: Some(dev),
                            next_status: "completed",
                            bytes_sent: None,
                            bytes_total: 200,
                            actor: receiver_actor,
                            error: None,
                            now_ms: now_ms + 12,
                        },
                    )
                    .await,
                    Err(ApiError::BadRequest(_))
                ));

                // 3. Duplicate chunk_index=1 while pending MUST 409 BEFORE dispatch!
                assert!(matches!(
                    reserve_quick_drop_transition_pg(
                        &pool_c,
                        &QuickDropTransition::Chunk {
                            transfer_id: tid_c.clone(),
                            target_device_id: dev,
                            decoded_len: 100,
                            bytes_total: 200,
                            chunk_index: Some(1),
                            total_chunks: Some(2),
                            offset: Some(100),
                            delivered: true,
                            error: None,
                            now_ms: now_ms + 13,
                        },
                    )
                    .await,
                    Err(ApiError::Conflict(_))
                ));

                // 4. Overflowing chunk_index=2 (50 bytes -> 100 + 100 pending + 50 > 200) MUST 409!
                assert!(matches!(
                    reserve_quick_drop_transition_pg(
                        &pool_c,
                        &QuickDropTransition::Chunk {
                            transfer_id: tid_c.clone(),
                            target_device_id: dev,
                            decoded_len: 50,
                            bytes_total: 200,
                            chunk_index: Some(2),
                            total_chunks: Some(3),
                            offset: Some(150),
                            delivered: true,
                            error: None,
                            now_ms: now_ms + 14,
                        },
                    )
                    .await,
                    Err(ApiError::Conflict(_))
                ));

                // 5. Concurrent terminal `cancel` commits while Chunk 1 dispatch is still in flight!
                let cancelled = apply_quick_drop_transition_pg(
                    &pool_c,
                    &QuickDropTransition::Cancel {
                        transfer_id: tid_c,
                        target_device_id: dev,
                        target_owner_user_id: owner,
                        sender_user_id: sender,
                        kind: "file".into(),
                        bytes_total: 200,
                        error: Some("cancelled_mid_flight".into()),
                        now_ms: now_ms + 15,
                    },
                )
                .await
                .expect("cancel commits");
                assert_eq!(cancelled.status, "cancelled");
                assert_eq!(cancelled.bytes_sent, 100);
                assert!(cancelled.pending_chunks.is_empty());

                // 6. Now Chunk 1 dispatch fails with 503!
                resolve_quick_drop_delivery(false, Err("cluster publish failed: broken pipe".into()))
            },
        )
        .await
        .expect("reconcile after overlapping cancel succeeds");
        assert_eq!(delivery_fail.delivery_status, "publish_failed");
        assert_eq!(after_fail.status, "cancelled");
        assert_eq!(after_fail.bytes_sent, 100);
        assert_eq!(after_fail.received_chunks.len(), 1);
        assert!(after_fail.received_chunks.contains(&0));
        assert!(!after_fail.received_chunks.contains(&1));
        assert!(after_fail.pending_chunks.is_empty());

        let persisted = load_quick_drop_transfer_pg(&pool, &tid, now_ms + 25)
            .await
            .expect("load cancelled")
            .expect("exists");
        assert_eq!(persisted.status, "cancelled");
        assert_eq!(persisted.bytes_sent, 100);
        assert!(!persisted.received_chunks.contains(&1));
        assert!(persisted.pending_chunks.is_empty());

        // Case B: White-box check — even if a terminal row in PG still retained a pending chunk
        // entry, Phase 2b reconciliation MUST remove that chunk_index from `pending_chunks` without
        // altering terminal status/bytes/received_chunks!
        let tid_wb = format!("tx-pg-r5-term-wb-{}", ObjectId::new().to_hex());
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_wb.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 30,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("wb offer ok");
        let res = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid_wb.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 31,
            },
        )
        .await
        .expect("wb reserve chunk 0");
        assert_eq!(
            res.record.pending_chunks.get(&0).map(|e| e.bytes),
            Some(100)
        );
        // Simulate external terminal transition that left `pending_chunks` populated.
        sqlx::query("UPDATE quick_drop_transfers SET status = 'cancelled' WHERE transfer_id = $1")
            .bind(&tid_wb)
            .execute(&pool)
            .await
            .expect("force terminal row with pending chunk");
        let cleaned = reconcile_quick_drop_delivery_failure_pg(
            &pool,
            "chunk",
            &res,
            &resolve_quick_drop_delivery(false, Err("publish_failed".into())),
            None,
            now_ms + 35,
        )
        .await
        .expect("reconcile removes pending chunk even on terminal row");
        assert_eq!(cleaned.status, "cancelled");
        assert_eq!(cleaned.bytes_sent, 0);
        assert!(cleaned.received_chunks.is_empty());
        assert!(cleaned.pending_chunks.is_empty());

        let persisted_wb = load_quick_drop_transfer_pg(&pool, &tid_wb, now_ms + 40)
            .await
            .expect("load wb")
            .expect("exists");
        assert_eq!(persisted_wb.status, "cancelled");
        assert_eq!(persisted_wb.bytes_sent, 0);
        assert!(persisted_wb.pending_chunks.is_empty());

        // Case C: Overlapping terminal `cancel` + late-SUCCEEDING chunk dispatch (Phase 2a)
        // MUST NOT corrupt terminal status/bytes/received_chunks and MUST leave `pending_chunks` empty!
        let tid_succ = format!("tx-pg-r5-term-succ-{}", ObjectId::new().to_hex());
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_succ.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 50,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("succ offer ok");
        let pool_s = pool.clone();
        let tid_s = tid_succ.clone();
        let (after_succ, delivery_succ) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid_succ.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 55,
            },
            None,
            move |_reserved| async move {
                apply_quick_drop_transition_pg(
                    &pool_s,
                    &QuickDropTransition::Cancel {
                        transfer_id: tid_s,
                        target_device_id: dev,
                        target_owner_user_id: owner,
                        sender_user_id: sender,
                        kind: "file".into(),
                        bytes_total: 200,
                        error: Some("cancelled_before_ack".into()),
                        now_ms: now_ms + 56,
                    },
                )
                .await
                .expect("cancel commits");
                // Transport dispatch finishes AFTER cancel committed!
                resolve_quick_drop_delivery(true, Ok(false))
            },
        )
        .await
        .expect("late commit after cancel preserves terminal state");
        assert!(delivery_succ.delivered);
        assert_eq!(after_succ.status, "cancelled");
        assert_eq!(after_succ.bytes_sent, 0);
        assert!(after_succ.received_chunks.is_empty());
        assert!(after_succ.pending_chunks.is_empty());
    }

    /// R4-P1-03 live PG regression test:
    /// - Receiver WS signal (`record_quick_drop_signal_status(Some(&pool), ...)`) persists directly
    ///   to PostgreSQL and is immediately visible to `load_quick_drop_transfer_pg` (powering
    ///   `GET /api/account/quick-drop/relay/{transfer_id}`).
    /// - `mirror_from_pg_authoritative` unconditionally overwrites even a locally-terminal
    ///   divergent mirror record, guaranteeing zero PG/mirror divergence.
    /// - Replaying `status="completed"` as non-receiver (403) or with mismatched `bytes_sent` (400)
    ///   is rejected in PostgreSQL even after the transfer is already `"completed"`.
    #[tokio::test]
    async fn pg_quick_drop_receiver_signal_and_completed_replay_keep_pg_and_mirror_authoritative() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let tid = format!("tx-pg-r5-sig-{}", ObjectId::new().to_hex());
        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();

        // 1. Offer + full inline delivery via 2PC -> PG has `sending`, `bytes_sent = 256/256`.
        let (offered, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 256,
                inline_decoded_len: Some(256),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("inline offer commits");
        assert_eq!(offered.status, "sending");
        assert_eq!(offered.bytes_sent, 256);

        // 2. Deliberately poison local in-memory tracker with a locally-terminal divergent record
        //    (`cancelled`, `bytes_sent = 0`) to prove `mirror_from_pg_authoritative` unconditionally
        //    replaces locally-terminal entries instead of refusing PG updates!
        {
            let mut g = quick_drop_tracker().lock().unwrap();
            g.upsert(
                TrackedQuickDropTransfer {
                    transfer_id: tid.clone(),
                    target_device_id: dev,
                    target_owner_user_id: owner,
                    sender_user_id: sender,
                    origin_device_id: None,
                    cross_account: true,
                    superadmin_auto_accept: false,
                    sender_label: None,
                    kind: "file".into(),
                    payload_mode: "inline".into(),
                    status: "cancelled".into(),
                    bytes_sent: 0,
                    bytes_total: 256,
                    received_chunks: std::collections::BTreeSet::new(),
                    pending_chunks: std::collections::BTreeMap::new(),
                    generation: 99,
                    version: 99,
                    error: Some("stale_local_divergence".into()),
                    updated_at_ms: now_ms + 1,
                },
                now_ms + 1,
            );
        }

        // 3. Receiver WS signal completes the transfer through PostgreSQL!
        let completed = record_quick_drop_signal_status(Some(&pool), &tid, "completed", Some(256), None)
            .await
            .expect("receiver WS signal completion persists to PG");
        assert_eq!(completed.status, "completed");
        assert_eq!(completed.bytes_sent, 256);

        // 4. Immediately visible to `load_quick_drop_transfer_pg` (GET status path) AND local mirror!
        let get_view = load_quick_drop_transfer_pg(&pool, &tid, now_ms + 50)
            .await
            .expect("pg get load")
            .expect("transfer visible in PG");
        assert_eq!(get_view.status, "completed");
        assert_eq!(get_view.bytes_sent, 256);
        assert_eq!(get_view.bytes_total, 256);
        assert!(get_view.pending_chunks.is_empty());

        let mirror = quick_drop_tracker()
            .lock()
            .unwrap()
            .get(&tid, now_ms + 50)
            .expect("local mirror exists");
        assert_eq!(mirror.status, "completed", "poisoned locally-terminal mirror must be overwritten");
        assert_eq!(mirror.bytes_sent, 256);
        assert_eq!(mirror.version, get_view.version);
        assert_eq!(mirror.error, get_view.error);

        // 5. Replaying `status="completed"` on already-completed PG row as sender (403) OR with
        //    mismatched `bytes_sent` (400) MUST be rejected!
        assert!(matches!(
            apply_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Status {
                    transfer_id: tid.clone(),
                    target_device_id: Some(dev),
                    next_status: "completed",
                    bytes_sent: Some(256),
                    bytes_total: 256,
                    actor: QuickDropStatusActor::HttpCaller {
                        user_id: sender,
                        device_id: None,
                        is_agent_token: false,
                    },
                    error: None,
                    now_ms: now_ms + 60,
                },
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            record_quick_drop_signal_status(Some(&pool), &tid, "completed", Some(128), None).await,
            Err(ApiError::BadRequest(_))
        ));
        // Legitimate receiver idempotent replay succeeds!
        let replay_ok =
            record_quick_drop_signal_status(Some(&pool), &tid, "completed", Some(256), None)
                .await
                .expect("legitimate receiver idempotent replay ok");
        assert_eq!(replay_ok.status, "completed");
        assert_eq!(replay_ok.bytes_sent, 256);
    }

    /// R5-P1-02 + R5-P1-04 unit regression test:
    /// - Immutable `payload_mode` (`inline` vs `chunked`) prevents mixing inline offers and chunks.
    /// - Legacy integer `pending_chunks` JSON deserializes cleanly into `PendingQuickDropChunk`.
    /// - `QuickDropTransferTracker::mirror_from_pg` orders strictly by `(generation, version)`
    ///   with ZERO `version <= 1` timestamp exception.
    /// - `invalidate_on_pg_absence` removes stale local entries without clobbering concurrent newer rows.
    #[test]
    fn quick_drop_enforces_immutable_payload_mode_and_strict_mirror_ordering() {
        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let mut tracker = QuickDropTransferTracker::default();

        // 1. Chunked transfer rejects subsequent inline offer (`409 Conflict`).
        let chunked = tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-r6-chunked".into(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert_eq!(chunked.payload_mode, "chunked");
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-r6-chunked".into(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: Some(100),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 1,
            }),
            Err(ApiError::Conflict(_))
        ));

        // 2. Inline transfer rejects subsequent chunk (`409 Conflict`) and chunked offer (`409 Conflict`).
        let inline = tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-r6-inline".into(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: Some(100),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert_eq!(inline.payload_mode, "inline");
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-r6-inline".into(),
                target_device_id: dev,
                decoded_len: 50,
                bytes_total: 100,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 2,
            }),
            Err(ApiError::Conflict(_))
        ));
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-r6-inline".into(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 3,
            }),
            Err(ApiError::Conflict(_))
        ));

        // 3. Backwards-compatible deserialization of legacy integer `pending_chunks`.
        let legacy_json = serde_json::json!({
            "transfer_id": "tx-r6-legacy",
            "target_device_id": dev,
            "target_owner_user_id": owner,
            "sender_user_id": sender,
            "kind": "file",
            "status": "sending",
            "bytes_sent": 0,
            "bytes_total": 100,
            "pending_chunks": { "0": 64 },
            "error": null,
            "updated_at_ms": now_ms,
        });
        let parsed: TrackedQuickDropTransfer = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(parsed.pending_chunks.get(&0).map(|e| e.bytes), Some(64));
        assert_eq!(
            parsed
                .pending_chunks
                .get(&0)
                .map(|e| e.reservation_id.as_str()),
            Some("legacy:0")
        );

        // 4. Strict `(generation, version)` mirror ordering (ZERO `version <= 1` timestamp loophole!).
        let make_row = |generation: i64, ver: i64, status: &str, bytes_sent: u64, ts: i64| {
            TrackedQuickDropTransfer {
                transfer_id: "tx-r6-mirror".into(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                origin_device_id: None,
                cross_account: true,
                superadmin_auto_accept: false,
                sender_label: None,
                kind: "file".into(),
                payload_mode: "chunked".into(),
                status: status.into(),
                bytes_sent,
                bytes_total: 100,
                received_chunks: std::collections::BTreeSet::new(),
                pending_chunks: std::collections::BTreeMap::new(),
                generation,
                version: ver,
                error: None,
                updated_at_ms: ts,
            }
        };
        tracker.mirror_from_pg(make_row(2, 3, "sending", 100, now_ms), now_ms);
        // Delayed version=1 from the SAME generation=2 carrying a LATER timestamp MUST NOT overwrite!
        tracker.mirror_from_pg(make_row(2, 1, "queued", 0, now_ms + 60_000), now_ms + 60_000);
        let cur = tracker.get("tx-r6-mirror", now_ms + 60_000).unwrap();
        assert_eq!((cur.generation, cur.version), (2, 3));
        assert_eq!(cur.status, "sending");
        assert_eq!(cur.bytes_sent, 100);

        // Replacement transfer `(gen=3, ver=1)` with an EARLIER timestamp DOES supersede `(gen=2, ver=3)`.
        tracker.mirror_from_pg(make_row(3, 1, "queued", 0, now_ms + 5), now_ms + 60_001);
        let replaced = tracker.get("tx-r6-mirror", now_ms + 60_001).unwrap();
        assert_eq!((replaced.generation, replaced.version), (3, 1));
        assert_eq!(replaced.status, "queued");

        // Delayed old generation `(gen=2, ver=99)` MUST NOT overwrite `(gen=3, ver=1)`.
        tracker.mirror_from_pg(make_row(2, 99, "completed", 100, now_ms + 90_000), now_ms + 90_000);
        let still_gen3 = tracker.get("tx-r6-mirror", now_ms + 90_000).unwrap();
        assert_eq!((still_gen3.generation, still_gen3.version), (3, 1));

        // 5. Race-safe absence invalidation:
        //    - Stale snapshot from `(3, 1)` after `(3, 2)` arrives MUST NOT remove `(3, 2)`.
        let snap_v1 = tracker.snapshot_entry("tx-r6-mirror");
        tracker.mirror_from_pg(make_row(3, 2, "sending", 50, now_ms + 90_010), now_ms + 90_010);
        assert!(
            !tracker.invalidate_on_pg_absence("tx-r6-mirror", snap_v1, now_ms + 90_020),
            "stale None snapshot must not clobber newer (3, 2)"
        );
        assert!(tracker.get("tx-r6-mirror", now_ms + 90_020).is_some());

        //    - Fresh snapshot matching `(3, 2)` cleanly removes the absent entry.
        let snap_v2 = tracker.snapshot_entry("tx-r6-mirror");
        assert!(tracker.invalidate_on_pg_absence("tx-r6-mirror", snap_v2, now_ms + 90_030));
        assert!(tracker.get("tx-r6-mirror", now_ms + 90_030).is_none());
    }

    /// R5-P1-01 live PG regression test:
    /// Expired `transfer_id` reuse assigns a strictly monotonic `generation` (never reset to 1).
    /// Delayed Phase 2a (`commit_quick_drop_dispatch_pg`) and Phase 2b
    /// (`reconcile_quick_drop_delivery_failure_pg`) from an expired transfer instance sharing
    /// the exact same `transfer_id` and `version = 1` MUST NEVER mutate the replacement transfer!
    #[tokio::test]
    async fn pg_quick_drop_generation_fences_reused_transfer_id_against_stale_phase2() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender_a = ObjectId::new();
        let owner_a = ObjectId::new();
        let dev_a = ObjectId::new();
        let sender_b = ObjectId::new();
        let owner_b = ObjectId::new();
        let dev_b = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();

        // Case A: Offer reuse collision where BOTH Transfer A and replacement Transfer B have `version = 1`!
        let tid = format!("tx-pg-r6-gen-offer-{}", ObjectId::new().to_hex());
        let res_a = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev_a,
                target_owner_user_id: owner_a,
                sender_user_id: sender_a,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: Some(100),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
        )
        .await
        .expect("reserve offer A");
        assert_eq!(res_a.reserved_version, 1);
        assert!(res_a.generation >= 2);

        // Expire Transfer A in PostgreSQL.
        sqlx::query("UPDATE quick_drop_transfers SET expires_at = $2 WHERE transfer_id = $1")
            .bind(&tid)
            .bind(from_millis(now_ms - 1_000))
            .execute(&pool)
            .await
            .expect("expire transfer A");

        // Replacement Transfer B reuses the exact same `transfer_id` and also starts at `version = 1`!
        let res_b = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev_b,
                target_owner_user_id: owner_b,
                sender_user_id: sender_b,
                kind: "file".into(),
                bytes_total: 500,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: true,
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            },
        )
        .await
        .expect("reserve replacement offer B");
        assert_eq!(res_b.reserved_version, 1);
        assert!(
            res_b.generation > res_a.generation,
            "replacement transfer must receive strictly greater monotonic generation ({} > {})",
            res_b.generation,
            res_a.generation
        );

        // Delayed Phase 2a from Transfer A MUST fail with 409 and leave Transfer B untouched!
        let stale_commit = commit_quick_drop_dispatch_pg(
            &pool,
            "offer",
            &res_a,
            None,
            now_ms + 20,
        )
        .await;
        assert!(
            matches!(stale_commit, Err(ApiError::Conflict(_))),
            "stale generation commit must 409, got {stale_commit:?}"
        );

        // Delayed Phase 2b (both `offline` with body_error and `publish_failed`) from Transfer A
        // MUST leave Transfer B untouched (still `queued`, `version = 1`, `error = None`)!
        let _ = reconcile_quick_drop_delivery_failure_pg(
            &pool,
            "offer",
            &res_a,
            &resolve_quick_drop_delivery(false, Ok(false)),
            Some("stale_offline_err".into()),
            now_ms + 25,
        )
        .await
        .expect("stale gen reconcile returns cleanly without mutating replacement");
        let _ = reconcile_quick_drop_delivery_failure_pg(
            &pool,
            "offer",
            &res_a,
            &resolve_quick_drop_delivery(false, Err("stale_redis_err".into())),
            None,
            now_ms + 26,
        )
        .await
        .expect("stale gen 503 reconcile returns cleanly without mutating replacement");

        let persisted_b = load_quick_drop_transfer_pg(&pool, &tid, now_ms + 30)
            .await
            .expect("load B")
            .expect("replacement B still present");
        assert_eq!(persisted_b.generation, res_b.generation);
        assert_eq!(persisted_b.version, 1);
        assert_eq!(persisted_b.status, "queued");
        assert_eq!(persisted_b.bytes_sent, 0);
        assert_eq!(persisted_b.bytes_total, 500);
        assert_eq!(persisted_b.target_device_id, dev_b);
        assert_eq!(persisted_b.error, None);

        // Case B: Chunk reuse collision — stale Transfer A chunk Phase 2a/2b MUST NEVER touch
        // Transfer B's chunk 0 reservation!
        let tid_c = format!("tx-pg-r6-gen-chunk-{}", ObjectId::new().to_hex());
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_c.clone(),
                target_device_id: dev_a,
                target_owner_user_id: owner_a,
                sender_user_id: sender_a,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 40,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("offer A chunked");
        let chunk_res_a = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid_c.clone(),
                target_device_id: dev_a,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 41,
            },
        )
        .await
        .expect("reserve chunk 0 A");

        sqlx::query("UPDATE quick_drop_transfers SET expires_at = $2 WHERE transfer_id = $1")
            .bind(&tid_c)
            .bind(from_millis(now_ms - 1_000))
            .execute(&pool)
            .await
            .expect("expire chunk transfer A");

        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_c.clone(),
                target_device_id: dev_b,
                target_owner_user_id: owner_b,
                sender_user_id: sender_b,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 50,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("replacement offer B chunked");
        let chunk_res_b = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid_c.clone(),
                target_device_id: dev_b,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 51,
            },
        )
        .await
        .expect("reserve chunk 0 B");
        assert!(chunk_res_b.generation > chunk_res_a.generation);

        // Stale A Phase 2a & 2b MUST NOT affect B's pending chunk 0 or status!
        assert!(matches!(
            commit_quick_drop_dispatch_pg(&pool, "chunk", &chunk_res_a, None, now_ms + 55).await,
            Err(ApiError::Conflict(_))
        ));
        let _ = reconcile_quick_drop_delivery_failure_pg(
            &pool,
            "chunk",
            &chunk_res_a,
            &resolve_quick_drop_delivery(false, Ok(false)),
            Some("stale_chunk_offline".into()),
            now_ms + 56,
        )
        .await
        .expect("stale chunk reconcile no-op");

        let mid_b = load_quick_drop_transfer_pg(&pool, &tid_c, now_ms + 60)
            .await
            .expect("load chunk B")
            .expect("exists");
        assert_eq!(mid_b.generation, chunk_res_b.generation);
        assert_eq!(mid_b.status, "sending");
        assert_eq!(mid_b.bytes_sent, 0);
        assert_eq!(
            mid_b.pending_chunks.get(&0).map(|e| e.reservation_id.as_str()),
            Some(chunk_res_b.reservation_id.as_str())
        );
    }

    /// R5-P1-02 live PG regression test:
    /// - Enforces immutable `payload_mode` (`inline` vs `chunked`) in PostgreSQL:
    ///   reserving a 60-byte chunk on a 100-byte transfer rejects a 100-byte inline offer (409),
    ///   and an inline transfer rejects chunks (409) and chunked offers (409).
    /// - Eliminates `.min(cur.bytes_total)` silent clamping in Phase 2a: any byte accounting
    ///   overflow (`bytes_sent + commit_bytes > bytes_total`) is explicitly rejected!
    #[tokio::test]
    async fn pg_quick_drop_immutable_payload_mode_and_checked_overflow_no_clamping() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();

        // 1. Codex R5-P1-02 exact scenario: 100-byte chunked transfer + reserved 60-byte chunk
        //    MUST reject a 100-byte inline offer!
        let tid_chunked = format!("tx-pg-r6-mode-chunked-{}", ObjectId::new().to_hex());
        let (offered, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_chunked.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("chunked offer ok");
        assert_eq!(offered.payload_mode, "chunked");

        let chunk_res = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid_chunked.clone(),
                target_device_id: dev,
                decoded_len: 60,
                bytes_total: 100,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 5,
            },
        )
        .await
        .expect("reserve 60-byte chunk");

        // Attempt inline offer while chunk 0 is pending -> MUST reject 409!
        assert!(matches!(
            reserve_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Offer {
                    transfer_id: tid_chunked.clone(),
                    target_device_id: dev,
                    target_owner_user_id: owner,
                    sender_user_id: sender,
                    kind: "file".into(),
                    bytes_total: 100,
                    inline_decoded_len: Some(100),
                    is_chunked: false,
                    requires_receiver_consent: false,
                    delivered: true,
                    error: None,
                    now_ms: now_ms + 6,
                },
            )
            .await,
            Err(ApiError::Conflict(_))
        ));

        // Commit the 60-byte chunk cleanly -> bytes_sent == 60; subsequent inline offer STILL 409!
        let committed_c0 =
            commit_quick_drop_dispatch_pg(&pool, "chunk", &chunk_res, None, now_ms + 7)
                .await
                .expect("commit 60-byte chunk");
        assert_eq!(committed_c0.bytes_sent, 60);
        assert!(matches!(
            reserve_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Offer {
                    transfer_id: tid_chunked.clone(),
                    target_device_id: dev,
                    target_owner_user_id: owner,
                    sender_user_id: sender,
                    kind: "file".into(),
                    bytes_total: 100,
                    inline_decoded_len: Some(100),
                    is_chunked: false,
                    requires_receiver_consent: false,
                    delivered: true,
                    error: None,
                    now_ms: now_ms + 8,
                },
            )
            .await,
            Err(ApiError::Conflict(_))
        ));

        // 2. Inline transfer rejects chunks (`409`) and chunked offers (`409`).
        let tid_inline = format!("tx-pg-r6-mode-inline-{}", ObjectId::new().to_hex());
        let (inline_rec, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_inline.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: Some(100),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("inline offer ok");
        assert_eq!(inline_rec.payload_mode, "inline");
        assert_eq!(inline_rec.bytes_sent, 100);
        assert!(matches!(
            reserve_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Chunk {
                    transfer_id: tid_inline.clone(),
                    target_device_id: dev,
                    decoded_len: 50,
                    bytes_total: 100,
                    chunk_index: Some(0),
                    total_chunks: Some(2),
                    offset: Some(0),
                    delivered: true,
                    error: None,
                    now_ms: now_ms + 11,
                },
            )
            .await,
            Err(ApiError::Conflict(_))
        ));

        // 3. White-box zero-clamping verification in Phase 2a:
        //    (a) Chunk commit where `bytes_sent (80) + chunk (60) = 140 > bytes_total (100)`
        //        MUST return `Err(ApiError::Conflict(_))` instead of clamping to 100!
        let tid_ovf = format!("tx-pg-r6-no-clamp-chunk-{}", ObjectId::new().to_hex());
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_ovf.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 20,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("ovf offer ok");
        let ovf_res = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid_ovf.clone(),
                target_device_id: dev,
                decoded_len: 60,
                bytes_total: 100,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 21,
            },
        )
        .await
        .expect("reserve 60-byte chunk");
        sqlx::query("UPDATE quick_drop_transfers SET bytes_sent = 80 WHERE transfer_id = $1")
            .bind(&tid_ovf)
            .execute(&pool)
            .await
            .expect("simulate accounting drift");
        assert!(matches!(
            commit_quick_drop_dispatch_pg(&pool, "chunk", &ovf_res, None, now_ms + 22).await,
            Err(ApiError::Conflict(_))
        ));
        let after_ovf = load_quick_drop_transfer_pg(&pool, &tid_ovf, now_ms + 23)
            .await
            .expect("load ovf")
            .expect("exists");
        assert_eq!(
            after_ovf.bytes_sent, 80,
            "overflowing chunk MUST NOT silently clamp bytes_sent to bytes_total"
        );
        assert!(!after_ovf.received_chunks.contains(&0));
        assert!(after_ovf.pending_chunks.is_empty());

        //    (b) Inline offer Phase 2a overflow (`bytes_sent (50) + inline (100) = 150 > 100`)
        //        MUST return `Err(ApiError::Conflict(_))` instead of clamping to 100!
        let tid_ovf_inline = format!("tx-pg-r6-no-clamp-inline-{}", ObjectId::new().to_hex());
        let inline_res = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Offer {
                transfer_id: tid_ovf_inline.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: Some(100),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 30,
            },
        )
        .await
        .expect("reserve inline offer");
        sqlx::query("UPDATE quick_drop_transfers SET bytes_sent = 50 WHERE transfer_id = $1")
            .bind(&tid_ovf_inline)
            .execute(&pool)
            .await
            .expect("simulate inline drift");
        assert!(matches!(
            commit_quick_drop_dispatch_pg(&pool, "offer", &inline_res, None, now_ms + 31).await,
            Err(ApiError::Conflict(_))
        ));
        let after_inline_ovf = load_quick_drop_transfer_pg(&pool, &tid_ovf_inline, now_ms + 32)
            .await
            .expect("load inline ovf")
            .expect("exists");
        assert_eq!(after_inline_ovf.bytes_sent, 50);
    }

    /// R5-P1-03 live PG regression test:
    /// - Interrupted/crashed Phase 1 chunk reservations carry durable `{reservation_id, bytes, expires_at_ms}`.
    /// - Before TTL expiry: duplicate retry is blocked (409) and completion is blocked (400).
    /// - After TTL expiry: expired pending chunks auto-reap under the row advisory lock so retry
    ///   succeeds with a new `reservation_id`.
    /// - Delayed Phase 2a (commit) and Phase 2b (offline failure) from the expired attempt are
    ///   fenced by `reservation_id` and NEVER promote, remove, or fail the newer retry's reservation!
    /// - Status/completion check also auto-reaps expired legacy integer pending entries.
    #[tokio::test]
    async fn pg_quick_drop_reservation_expiry_auto_reap_and_id_fencing() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();
        let receiver_actor = QuickDropStatusActor::HttpCaller {
            user_id: owner,
            device_id: Some(dev),
            is_agent_token: true,
        };

        let tid = format!("tx-pg-r6-reap-{}", ObjectId::new().to_hex());
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("offer ok");

        // Commit chunk 0 (100/200).
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 5,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("chunk 0 ok");

        // Reserve chunk 1 (Attempt 1) and simulate crashed/cancelled dispatch (skip Phase 2!).
        let attempt1 = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(1),
                total_chunks: Some(2),
                offset: Some(100),
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            },
        )
        .await
        .expect("attempt 1 reserve chunk 1");
        let p1 = attempt1.record.pending_chunks.get(&1).expect("pending 1");
        assert_eq!(p1.reservation_id, attempt1.reservation_id);
        assert_eq!(p1.expires_at_ms, now_ms + 10 + QUICK_DROP_RESERVATION_TTL_MS);

        // Before expiry (`+5s`): retry is still blocked with 409, completion blocked with 400.
        assert!(matches!(
            reserve_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Chunk {
                    transfer_id: tid.clone(),
                    target_device_id: dev,
                    decoded_len: 100,
                    bytes_total: 200,
                    chunk_index: Some(1),
                    total_chunks: Some(2),
                    offset: Some(100),
                    delivered: true,
                    error: None,
                    now_ms: now_ms + 5_000,
                },
            )
            .await,
            Err(ApiError::Conflict(_))
        ));
        assert!(matches!(
            apply_quick_drop_transition_pg(
                &pool,
                &QuickDropTransition::Status {
                    transfer_id: tid.clone(),
                    target_device_id: Some(dev),
                    next_status: "completed",
                    bytes_sent: None,
                    bytes_total: 200,
                    actor: receiver_actor,
                    error: None,
                    now_ms: now_ms + 5_001,
                },
            )
            .await,
            Err(ApiError::BadRequest(_))
        ));

        // After reservation TTL expiry: Attempt 2 auto-reaps Attempt 1 and reserves chunk 1 cleanly!
        let after_ttl = now_ms + 10 + QUICK_DROP_RESERVATION_TTL_MS + 1;
        let attempt2 = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(1),
                total_chunks: Some(2),
                offset: Some(100),
                delivered: true,
                error: None,
                now_ms: after_ttl,
            },
        )
        .await
        .expect("attempt 2 auto-reaps expired attempt 1 and succeeds");
        assert_ne!(attempt2.reservation_id, attempt1.reservation_id);
        assert_eq!(
            attempt2
                .record
                .pending_chunks
                .get(&1)
                .map(|e| e.reservation_id.as_str()),
            Some(attempt2.reservation_id.as_str())
        );

        // Delayed Phase 2a (commit) from expired Attempt 1 MUST 409 and MUST NOT promote or remove Attempt 2!
        assert!(matches!(
            commit_quick_drop_dispatch_pg(&pool, "chunk", &attempt1, None, after_ttl + 5).await,
            Err(ApiError::Conflict(_))
        ));
        // Delayed Phase 2b (offline failure) from expired Attempt 1 MUST NOT remove Attempt 2 or fail transfer!
        let after_stale_fail = reconcile_quick_drop_delivery_failure_pg(
            &pool,
            "chunk",
            &attempt1,
            &resolve_quick_drop_delivery(false, Ok(false)),
            Some("stale_attempt1_offline".into()),
            after_ttl + 6,
        )
        .await
        .expect("stale attempt1 failure reconcile is fenced");
        assert_eq!(after_stale_fail.status, "sending");
        assert_eq!(after_stale_fail.bytes_sent, 100);
        assert_eq!(
            after_stale_fail
                .pending_chunks
                .get(&1)
                .map(|e| e.reservation_id.as_str()),
            Some(attempt2.reservation_id.as_str())
        );

        // Attempt 2 commits Phase 2a -> 200/200 bytes -> receiver completes transfer!
        let committed2 =
            commit_quick_drop_dispatch_pg(&pool, "chunk", &attempt2, None, after_ttl + 10)
                .await
                .expect("attempt 2 commits cleanly");
        assert_eq!(committed2.bytes_sent, 200);
        assert!(committed2.received_chunks.contains(&1));
        assert!(committed2.pending_chunks.is_empty());

        let done = apply_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Status {
                transfer_id: tid.clone(),
                target_device_id: Some(dev),
                next_status: "completed",
                bytes_sent: Some(200),
                bytes_total: 200,
                actor: receiver_actor,
                error: None,
                now_ms: after_ttl + 15,
            },
        )
        .await
        .expect("receiver completes after recovery");
        assert_eq!(done.status, "completed");

        // Legacy integer `pending_chunks` (`{"9": 50}`) auto-reaps on status/completion check after TTL!
        let tid_legacy = format!("tx-pg-r6-reap-legacy-{}", ObjectId::new().to_hex());
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_legacy.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 100,
                inline_decoded_len: Some(100),
                is_chunked: false,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("legacy test offer ok");
        sqlx::query(
            "UPDATE quick_drop_transfers
             SET pending_chunks = '{\"9\": 50}'::jsonb, updated_at_ms = $2
             WHERE transfer_id = $1",
        )
        .bind(&tid_legacy)
        .bind(now_ms)
        .execute(&pool)
        .await
        .expect("inject legacy pending chunk");
        let completed_legacy = apply_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Status {
                transfer_id: tid_legacy.clone(),
                target_device_id: Some(dev),
                next_status: "completed",
                bytes_sent: Some(100),
                bytes_total: 100,
                actor: receiver_actor,
                error: None,
                now_ms: now_ms + QUICK_DROP_RESERVATION_TTL_MS + 100,
            },
        )
        .await
        .expect("completion auto-reaps expired legacy pending chunk");
        assert_eq!(completed_legacy.status, "completed");
        assert!(completed_legacy.pending_chunks.is_empty());
    }

    /// R5-P1-04 live PG regression test:
    /// - `mirror_from_pg_authoritative` strictly rejects delayed `(gen, version=1)` mirror updates
    ///   even when their request `updated_at_ms` is newer than the committed higher version.
    /// - `load_quick_drop_transfer_pg` returning `None` race-safely invalidates stale local mirror
    ///   entries after PG deletion/expiry, while preserving concurrently inserted newer `(gen, ver)`.
    #[tokio::test]
    async fn pg_quick_drop_mirror_generation_version_ordering_and_race_safe_absence_invalidation() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();
        let tid = format!("tx-pg-r6-mirror-{}", ObjectId::new().to_hex());

        // 1. Create transfer (gen=G1) and commit chunk 0 -> advances PG version > 1.
        let (offered, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("offer ok");
        let (c0, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 5,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("chunk 0 ok");
        assert!(c0.version > 1);
        assert_eq!(c0.generation, offered.generation);

        // 2. Attempt to mirror a delayed version=1 snapshot of the SAME generation with a
        //    strictly LARGER `updated_at_ms` -> MUST be ignored!
        let mut stale_v1 = c0.clone();
        stale_v1.version = 1;
        stale_v1.status = "queued".into();
        stale_v1.bytes_sent = 0;
        stale_v1.updated_at_ms = now_ms + 120_000;
        mirror_from_pg_authoritative(&stale_v1, now_ms + 120_000);

        let mirror_after_stale = quick_drop_tracker()
            .lock()
            .unwrap()
            .get(&tid, now_ms + 120_000)
            .expect("mirror present");
        assert_eq!(mirror_after_stale.generation, c0.generation);
        assert_eq!(mirror_after_stale.version, c0.version);
        assert_eq!(mirror_after_stale.status, "sending");
        assert_eq!(mirror_after_stale.bytes_sent, 100);

        // 3. Delete row in PG -> `load_quick_drop_transfer_pg` returns `None` AND evicts the
        //    stale local mirror entry!
        sqlx::query("DELETE FROM quick_drop_transfers WHERE transfer_id = $1")
            .bind(&tid)
            .execute(&pool)
            .await
            .expect("delete row from pg");
        let loaded = load_quick_drop_transfer_pg(&pool, &tid, now_ms + 50)
            .await
            .expect("pg load after delete");
        assert!(loaded.is_none());
        assert!(
            quick_drop_tracker()
                .lock()
                .unwrap()
                .get(&tid, now_ms + 50)
                .is_none(),
            "authoritative PG absence MUST invalidate stale local mirror entry"
        );

        // 4. Race-safe invalidation: recreate transfer (gen=G2 > G1), snapshot `(G2, v1)`,
        //    commit chunk 0 advancing mirror to `(G2, v2)`, then simulate delayed absence
        //    invalidation from the earlier snapshot -> MUST keep `(G2, v2)`!
        let (recreated, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: now_ms + 60,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("recreated offer ok");
        assert!(recreated.generation > c0.generation);
        let snap_before_chunk = snapshot_quick_drop_mirror(&tid);
        let (c0_gen2, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 65,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("gen2 chunk 0 ok");

        invalidate_quick_drop_mirror_on_absence(&tid, snap_before_chunk, now_ms + 70);
        let preserved = quick_drop_tracker()
            .lock()
            .unwrap()
            .get(&tid, now_ms + 70)
            .expect("newer (G2, version) MUST NOT be clobbered by stale absence snapshot");
        assert_eq!(preserved.generation, c0_gen2.generation);
        assert_eq!(preserved.version, c0_gen2.version);
        assert_eq!(preserved.bytes_sent, 100);
    }

    /// R7 (R5-P1-02) unit regression test:
    /// - Rejects ANY request supplying both `inline_content_b64` and `chunk_b64` (HTTP 400).
    /// - Rejects `inline_content_b64` on any action other than `"offer"` (HTTP 400).
    /// - Rejects `chunk_b64` on any action other than `"chunk"` (HTTP 400).
    /// - Signal builder strictly gates forwarding: `"offer"` forwards only `inline_content_b64`,
    ///   `"chunk"` forwards only `chunk_b64` + server-decoded `chunk_bytes`, and control actions
    ///   (`"accept"`, `"reject"`, `"cancel"`) forward neither payload field.
    #[test]
    fn quick_drop_rejects_mixed_or_mismatched_payload_fields_and_gates_forwarding() {
        let payload_b64 = B64.encode(b"hello-world");

        // 1. Supplying BOTH `inline_content_b64` and `chunk_b64` MUST 400 on every action.
        for action in ["offer", "chunk", "accept", "reject", "cancel", "status"] {
            let mixed = QuickDropRelayRequest {
                action: Some(action.into()),
                inline_content_b64: Some(payload_b64.clone()),
                chunk_b64: Some(payload_b64.clone()),
                chunk_index: Some(0),
                ..Default::default()
            };
            assert!(
                matches!(
                    validate_quick_drop_relay_payloads(action, &mixed),
                    Err(ApiError::BadRequest(_))
                ),
                "mixed inline+chunk payload must 400 for action={action}"
            );
        }

        // 2. Supplying `inline_content_b64` on any non-offer action MUST 400.
        for action in ["chunk", "accept", "reject", "cancel", "status"] {
            let req = QuickDropRelayRequest {
                action: Some(action.into()),
                inline_content_b64: Some(payload_b64.clone()),
                chunk_index: Some(0),
                ..Default::default()
            };
            assert!(
                matches!(
                    validate_quick_drop_relay_payloads(action, &req),
                    Err(ApiError::BadRequest(_))
                ),
                "inline_content_b64 must 400 for action={action}"
            );
        }

        // 3. Supplying `chunk_b64` on any non-chunk action MUST 400.
        for action in ["offer", "accept", "reject", "cancel", "status"] {
            let req = QuickDropRelayRequest {
                action: Some(action.into()),
                chunk_b64: Some(payload_b64.clone()),
                ..Default::default()
            };
            assert!(
                matches!(
                    validate_quick_drop_relay_payloads(action, &req),
                    Err(ApiError::BadRequest(_))
                ),
                "chunk_b64 must 400 for action={action}"
            );
        }

        // 4. Valid offer + valid chunk decode only their action-specific payload.
        let valid_offer = QuickDropRelayRequest {
            action: Some("offer".into()),
            inline_content_b64: Some(payload_b64.clone()),
            ..Default::default()
        };
        assert_eq!(
            validate_quick_drop_relay_payloads("offer", &valid_offer).unwrap(),
            (Some(11), None)
        );

        let valid_chunk = QuickDropRelayRequest {
            action: Some("chunk".into()),
            chunk_b64: Some(payload_b64.clone()),
            chunk_index: Some(0),
            ..Default::default()
        };
        assert_eq!(
            validate_quick_drop_relay_payloads("chunk", &valid_chunk).unwrap(),
            (None, Some(11))
        );

        // 5. Defense-in-depth forwarding check: even if a polluted request reached the
        //    signal builder directly, only the action-owned payload field is ever emitted!
        let polluted = QuickDropRelayRequest {
            inline_content_b64: Some(payload_b64.clone()),
            chunk_b64: Some(payload_b64.clone()),
            chunk_index: Some(0),
            chunk_bytes: Some(999_999),
            chunk_sha256: Some("deadbeef".into()),
            offset: Some(0),
            total_chunks: Some(2),
            chunked: Some(true),
            chunk_size: Some(64),
            ..Default::default()
        };
        let sender = ObjectId::new();

        let offer_sig = build_quick_drop_signal_payload(
            "offer",
            "tx-fwd-1",
            "src-1",
            "Dev",
            sender,
            "@sender",
            sender,
            true,
            "owner",
            "file",
            11,
            None,
            false,
            &polluted,
        );
        assert_eq!(offer_sig.get("inline_content_b64").and_then(|v| v.as_str()), Some(payload_b64.as_str()));
        assert!(offer_sig.get("chunk_b64").is_none());
        assert!(offer_sig.get("chunk_bytes").is_none());
        assert!(offer_sig.get("chunk_index").is_none());

        let chunk_sig = build_quick_drop_signal_payload(
            "chunk",
            "tx-fwd-1",
            "src-1",
            "Dev",
            sender,
            "@sender",
            sender,
            true,
            "owner",
            "file",
            11,
            Some(11),
            false,
            &polluted,
        );
        assert_eq!(chunk_sig.get("chunk_b64").and_then(|v| v.as_str()), Some(payload_b64.as_str()));
        assert_eq!(chunk_sig.get("chunk_bytes").and_then(|v| v.as_u64()), Some(11));
        assert!(chunk_sig.get("inline_content_b64").is_none());

        for ctrl in ["accept", "reject", "cancel"] {
            let ctrl_sig = build_quick_drop_signal_payload(
                ctrl,
                "tx-fwd-1",
                "src-1",
                "Dev",
                sender,
                "@sender",
                sender,
                true,
                "owner",
                "file",
                11,
                Some(11),
                false,
                &polluted,
            );
            assert!(ctrl_sig.get("inline_content_b64").is_none(), "{ctrl} must not forward inline_content_b64");
            assert!(ctrl_sig.get("chunk_b64").is_none(), "{ctrl} must not forward chunk_b64");
            assert!(ctrl_sig.get("chunk_bytes").is_none(), "{ctrl} must not forward chunk_bytes");
        }
    }

    /// R7 (R5-P1-04) unit regression test:
    /// - Bounded high-water `absence_watermarks` prevents delayed PG reads from resurrecting
    ///   evicted entries via `invalidate_on_pg_absence` OR `invalidate_pg_at_most` (including
    ///   higher versions of the absent generation and empty-mirror earlier-started reads).
    /// - A genuinely newer replacement `(generation + 1, 1)` succeeds and clears the watermark.
    /// - Tombstone map stays strictly capped at `QUICK_DROP_MAX_ABSENCE_WATERMARKS` (4,096).
    #[test]
    fn quick_drop_absence_watermarks_prevent_delayed_mirror_resurrection_and_bound_memory() {
        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;
        let mut tracker = QuickDropTransferTracker::default();

        let make_row = |tid: &str, generation: i64, ver: i64, status: &str, ts: i64| {
            TrackedQuickDropTransfer {
                transfer_id: tid.into(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                origin_device_id: None,
                cross_account: true,
                superadmin_auto_accept: false,
                sender_label: None,
                kind: "file".into(),
                payload_mode: "chunked".into(),
                status: status.into(),
                bytes_sent: 50,
                bytes_total: 100,
                received_chunks: std::collections::BTreeSet::new(),
                pending_chunks: std::collections::BTreeMap::new(),
                generation,
                version: ver,
                error: None,
                updated_at_ms: ts,
            }
        };

        // 1. Populate `(gen=2, ver=3)`, evict on authoritative PG absence -> delayed reads of
        //    `(2, 1)`, `(2, 3)`, and even `(2, 4)` MUST NOT resurrect the entry!
        tracker.mirror_from_pg(make_row("tx-r7-wm", 2, 3, "sending", now_ms), now_ms);
        let snap = tracker.snapshot_entry("tx-r7-wm");
        assert!(tracker.invalidate_on_pg_absence("tx-r7-wm", snap, now_ms + 10));
        assert!(tracker.get("tx-r7-wm", now_ms + 10).is_none());

        for stale_ver in [1, 3, 4] {
            tracker.mirror_from_pg(
                make_row("tx-r7-wm", 2, stale_ver, "sending", now_ms + 20),
                now_ms + 20,
            );
            assert!(
                tracker.get("tx-r7-wm", now_ms + 20).is_none(),
                "delayed (gen=2, ver={stale_ver}) must NOT resurrect evicted transfer"
            );
        }

        // Replacement transfer `(gen=3, ver=1)` MUST be accepted and clear the tombstone!
        tracker.mirror_from_pg(make_row("tx-r7-wm", 3, 1, "queued", now_ms + 30), now_ms + 30);
        let replaced = tracker
            .get("tx-r7-wm", now_ms + 30)
            .expect("newer generation replacement must populate mirror");
        assert_eq!((replaced.generation, replaced.version), (3, 1));
        assert!(!tracker.absence_watermarks.contains_key("tx-r7-wm"));

        // 2. `invalidate_pg_at_most` also tombstones absence even when entry is not in local mirror.
        assert!(!tracker.invalidate_pg_at_most("tx-r7-phase2", 5, 2, now_ms + 40));
        tracker.mirror_from_pg(
            make_row("tx-r7-phase2", 5, 2, "sending", now_ms + 45),
            now_ms + 45,
        );
        assert!(tracker.get("tx-r7-phase2", now_ms + 45).is_none());
        tracker.mirror_from_pg(
            make_row("tx-r7-phase2", 6, 1, "queued", now_ms + 50),
            now_ms + 50,
        );
        assert_eq!(
            tracker
                .get("tx-r7-phase2", now_ms + 50)
                .map(|r| (r.generation, r.version)),
            Some((6, 1))
        );

        // 3. Empty-mirror race: unlocked read started at `read_seq_before`, then another read
        //    observed authoritative `None` -> delayed `mirror_from_pg_read` MUST be ignored,
        //    while a read started AFTER the absence succeeds!
        let (_, read_seq_before) = tracker.snapshot_entry_with_seq("tx-r7-empty");
        assert!(!tracker.invalidate_on_pg_absence("tx-r7-empty", None, now_ms + 60));
        tracker.mirror_from_pg_read(
            make_row("tx-r7-empty", 10, 1, "sending", now_ms + 61),
            now_ms + 61,
            read_seq_before,
        );
        assert!(
            tracker.get("tx-r7-empty", now_ms + 61).is_none(),
            "earlier-started unlocked read must not populate after authoritative None"
        );
        let (_, read_seq_after) = tracker.snapshot_entry_with_seq("tx-r7-empty");
        tracker.mirror_from_pg_read(
            make_row("tx-r7-empty", 10, 1, "sending", now_ms + 62),
            now_ms + 62,
            read_seq_after,
        );
        assert!(tracker.get("tx-r7-empty", now_ms + 62).is_some());

        // 4. Watermark map remains strictly bounded at QUICK_DROP_MAX_ABSENCE_WATERMARKS (4,096),
        //    AND evicting a watermark raises `evicted_absence_seq_floor` so an earlier-started
        //    delayed PG read/commit can NEVER resurrect the invalidated entry even after >4,096
        //    newer absence records evict its specific watermark (R5-P1-04).
        tracker.mirror_from_pg(make_row("tx-r8-evict-race", 5, 2, "sending", now_ms + 65), now_ms + 65);
        let (evict_snap, evict_read_seq) = tracker.snapshot_entry_with_seq("tx-r8-evict-race");
        assert!(tracker.invalidate_on_pg_absence("tx-r8-evict-race", evict_snap, now_ms + 66));
        for i in 0..(QUICK_DROP_MAX_ABSENCE_WATERMARKS + 50) {
            tracker.invalidate_pg_at_most(&format!("tx-r7-cap-{i}"), 1, 1, now_ms + 70);
        }
        assert_eq!(
            tracker.absence_watermarks.len(),
            QUICK_DROP_MAX_ABSENCE_WATERMARKS
        );
        assert!(!tracker.absence_watermarks.contains_key("tx-r8-evict-race"));
        assert!(!tracker.absence_watermarks.contains_key("tx-r7-cap-0"));
        assert!(
            tracker
                .absence_watermarks
                .contains_key(&format!("tx-r7-cap-{}", QUICK_DROP_MAX_ABSENCE_WATERMARKS + 49))
        );
        assert!(tracker.evicted_absence_seq_floor > evict_read_seq);
        // Delayed read that started BEFORE absence MUST STILL be rejected after watermark eviction!
        tracker.mirror_from_pg_read(
            make_row("tx-r8-evict-race", 5, 2, "sending", now_ms + 71),
            now_ms + 71,
            evict_read_seq,
        );
        assert!(
            tracker.get("tx-r8-evict-race", now_ms + 71).is_none(),
            "delayed PG read from before absence MUST NOT resurrect after watermark eviction"
        );
        // Fresh read started AFTER eviction succeeds cleanly.
        let (_, post_evict_seq) = tracker.snapshot_entry_with_seq("tx-r8-evict-race");
        tracker.mirror_from_pg_read(
            make_row("tx-r8-evict-race", 6, 1, "queued", now_ms + 72),
            now_ms + 72,
            post_evict_seq,
        );
        assert!(tracker.get("tx-r8-evict-race", now_ms + 72).is_some());
    }

    /// R7 (R5-P1-03) live PG regression test:
    /// Real PostgreSQL `pg_advisory_xact_lock` contention forces both Phase 2a
    /// (`commit_quick_drop_dispatch_pg`) and Phase 2b (`reconcile_quick_drop_delivery_failure_pg`)
    /// to wait past a reservation's 30s deadline while receiving a stale pre-lock `now_ms`.
    /// Both paths MUST sample `Utc::now()` AFTER acquiring the advisory + row locks and reap
    /// the expired reservation instead of promoting or failing the transfer.
    #[tokio::test]
    async fn pg_quick_drop_phase2_post_lock_clock_catches_lock_wait_expiry() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();

        // Case A: Phase 2a (`commit_quick_drop_dispatch_pg`) waits on advisory lock past deadline.
        let tid_a = format!("tx-pg-r7-clock-p2a-{}", ObjectId::new().to_hex());
        let live_now = now_ms_truncated().timestamp_millis();
        let t_offer = live_now - QUICK_DROP_RESERVATION_TTL_MS;
        let t_res = live_now - QUICK_DROP_RESERVATION_TTL_MS + 120; // expires_at_ms = live_now + 120

        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_a.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: t_offer,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("offer A ok");

        let res_a = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid_a.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: t_res,
            },
        )
        .await
        .expect("reserve chunk A");

        // Hold per-transfer advisory lock past `expires_at_ms` while Phase 2a waits with stale `t_res + 5`.
        let mut locker = pool.begin().await.expect("begin locker tx");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("quick_drop_transfer:{tid_a}"))
            .execute(&mut *locker)
            .await
            .expect("acquire advisory lock");

        let pool_a = pool.clone();
        let res_a_c = res_a.clone();
        let commit_task = tokio::spawn(async move {
            commit_quick_drop_dispatch_pg(&pool_a, "chunk", &res_a_c, None, t_res + 5).await
        });

        tokio::time::sleep(std::time::Duration::from_millis(220)).await;
        locker.commit().await.expect("release advisory lock");

        let commit_res = commit_task.await.expect("join commit task");
        assert!(
            matches!(commit_res, Err(ApiError::Conflict(_))),
            "expired reservation after DB lock wait MUST 409 Conflict, got {commit_res:?}"
        );
        let persisted_a = load_quick_drop_transfer_pg(&pool, &tid_a, Utc::now().timestamp_millis())
            .await
            .expect("load A")
            .expect("exists A");
        assert_eq!(persisted_a.bytes_sent, 0);
        assert!(persisted_a.received_chunks.is_empty());
        assert!(persisted_a.pending_chunks.is_empty());

        // Case B: Phase 2b (`reconcile_quick_drop_delivery_failure_pg`) waits on advisory lock past deadline.
        let tid_b = format!("tx-pg-r7-clock-p2b-{}", ObjectId::new().to_hex());
        let live_now_b = now_ms_truncated().timestamp_millis();
        let t_offer_b = live_now_b - QUICK_DROP_RESERVATION_TTL_MS;
        let t_res_b = live_now_b - QUICK_DROP_RESERVATION_TTL_MS + 120;

        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid_b.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: t_offer_b,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("offer B ok");

        let res_b = reserve_quick_drop_transition_pg(
            &pool,
            &QuickDropTransition::Chunk {
                transfer_id: tid_b.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: t_res_b,
            },
        )
        .await
        .expect("reserve chunk B");

        let mut locker_b = pool.begin().await.expect("begin locker B tx");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("quick_drop_transfer:{tid_b}"))
            .execute(&mut *locker_b)
            .await
            .expect("acquire advisory lock B");

        let pool_b = pool.clone();
        let res_b_c = res_b.clone();
        let reconcile_task = tokio::spawn(async move {
            reconcile_quick_drop_delivery_failure_pg(
                &pool_b,
                "chunk",
                &res_b_c,
                &resolve_quick_drop_delivery(false, Ok(false)),
                Some("stale_offline_after_expiry".into()),
                t_res_b + 5,
            )
            .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(220)).await;
        locker_b.commit().await.expect("release advisory lock B");

        let reconciled_b = reconcile_task
            .await
            .expect("join reconcile task")
            .expect("reconcile returns cleaned row");
        assert_eq!(
            reconciled_b.status, "sending",
            "expired reservation in Phase 2b must reap cleanly without marking transfer failed"
        );
        assert_eq!(reconciled_b.bytes_sent, 0);
        assert!(reconciled_b.pending_chunks.is_empty());
    }

    /// R7 (R5-P1-04) live PG regression test:
    /// - Delayed PG read published AFTER `load_quick_drop_transfer_pg` observed authoritative
    ///   PG absence NEVER resurrects the evicted local mirror entry (neither via
    ///   `mirror_from_pg_read` nor via `mirror_from_pg_authoritative`, even with stale `now_ms`).
    /// - Creating a genuinely newer replacement transfer (`generation + 1, version = 1`) in PG
    ///   immediately supersedes the watermark and populates the mirror.
    #[tokio::test]
    async fn pg_quick_drop_absence_watermark_blocks_delayed_read_resurrection_and_allows_replacement()
    {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect test pg");
        ensure_quick_drop_table(&pool).await.expect("ensure table");

        let sender = ObjectId::new();
        let owner = ObjectId::new();
        let dev = ObjectId::new();
        let now_ms = now_ms_truncated().timestamp_millis();
        let tid = format!("tx-pg-r7-resurrect-{}", ObjectId::new().to_hex());

        // 1. Create transfer (gen=G1) and commit chunk 0 -> mirror holds `(G1, ver)`.
        execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 200,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("offer G1 ok");
        let (c0_g1, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "chunk",
            &QuickDropTransition::Chunk {
                transfer_id: tid.clone(),
                target_device_id: dev,
                decoded_len: 100,
                bytes_total: 200,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 5,
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("chunk 0 G1 ok");

        // Capture a pre-deletion read snapshot + sequence simulating an in-flight PG reader.
        let (_, delayed_read_seq) = snapshot_quick_drop_mirror_with_seq(&tid);
        let delayed_snapshot = c0_g1.clone();
        let mut delayed_higher_ver_same_gen = c0_g1.clone();
        delayed_higher_ver_same_gen.version = c0_g1.version + 1;

        // 2. Delete row in PG -> authoritative absence evicts mirror AND records tombstone!
        sqlx::query("DELETE FROM quick_drop_transfers WHERE transfer_id = $1")
            .bind(&tid)
            .execute(&pool)
            .await
            .expect("delete G1 row");
        assert!(
            load_quick_drop_transfer_pg(&pool, &tid, now_ms + 20)
                .await
                .expect("load absent")
                .is_none()
        );
        assert!(quick_drop_tracker().lock().unwrap().get(&tid, now_ms + 20).is_none());

        // 3. Delayed PG reads of G1 (exact version, higher version in G1, and earlier `now_ms`)
        //    MUST NEVER resurrect the evicted mirror entry!
        mirror_from_pg_read(&delayed_snapshot, now_ms + 5, delayed_read_seq);
        mirror_from_pg_authoritative(&delayed_snapshot, now_ms + 5);
        mirror_from_pg_authoritative(&delayed_higher_ver_same_gen, now_ms + 25);
        assert!(
            quick_drop_tracker()
                .lock()
                .unwrap()
                .get(&tid, Utc::now().timestamp_millis())
                .is_none(),
            "delayed PG read MUST NOT resurrect an invalidated mirror entry"
        );

        // 4. Create genuinely newer replacement `(G2 > G1, ver=1)` -> MUST populate mirror!
        let (recreated, _) = execute_quick_drop_reserved_dispatch_pg(
            &pool,
            "offer",
            &QuickDropTransition::Offer {
                transfer_id: tid.clone(),
                target_device_id: dev,
                target_owner_user_id: owner,
                sender_user_id: sender,
                kind: "file".into(),
                bytes_total: 300,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: false,
                delivered: true,
                error: None,
                now_ms: Utc::now().timestamp_millis(),
            },
            None,
            |_| async { resolve_quick_drop_delivery(true, Ok(false)) },
        )
        .await
        .expect("recreated G2 offer ok");
        assert!(recreated.generation > c0_g1.generation);

        let mirror_g2 = quick_drop_tracker()
            .lock()
            .unwrap()
            .get(&tid, Utc::now().timestamp_millis())
            .expect("replacement generation MUST supersede absence watermark");
        assert_eq!(mirror_g2.generation, recreated.generation);
        assert_eq!(mirror_g2.bytes_total, 300);

        // 5. Delayed read of an already-expired row using a stale pre-expiry `now_ms` MUST be
        //    rejected against live `Utc::now()`!
        let tid_exp = format!("tx-pg-r7-stale-ttl-{}", ObjectId::new().to_hex());
        let mut stale_expired = recreated.clone();
        stale_expired.transfer_id = tid_exp.clone();
        stale_expired.generation = recreated.generation + 10;
        stale_expired.updated_at_ms = Utc::now().timestamp_millis() - QUICK_DROP_TRACK_TTL_MS - 5_000;
        mirror_from_pg_authoritative(&stale_expired, stale_expired.updated_at_ms + 1_000);
        assert!(
            quick_drop_tracker()
                .lock()
                .unwrap()
                .get(&tid_exp, Utc::now().timestamp_millis())
                .is_none(),
            "expired PG row must not enter mirror via stale now_ms"
        );
    }

    #[test]
    fn cross_account_quick_drop_enforces_consent_action_rbac_and_superadmin_sovereignty() {
        let alice = ObjectId::new();
        let bob = ObjectId::new();
        let charlie = ObjectId::new();
        let superadmin = ObjectId::new();
        let bob_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;

        // 1. Recipient policy matrix + Superadmin unconditional override.
        assert!(!allows_cross_account_sender("none", false, true));
        assert!(allows_cross_account_sender("none", true, false));
        assert!(!allows_cross_account_sender("shared_contacts", false, false));
        assert!(allows_cross_account_sender("shared_contacts", false, true));
        assert!(allows_cross_account_sender("shared_contacts", true, false));
        assert!(allows_cross_account_sender("anyone_with_confirm", false, false));
        assert!(!allows_cross_account_sender("unknown_policy", false, true));
        assert!(normalize_cross_account_policy("auto_accept").is_err());

        // Safe recipient display name NEVER exposes hostnames.
        assert_eq!(
            safe_recipient_device_display_name(Some("Bob's Studio"), "macos"),
            "Bob's Studio"
        );
        assert_eq!(safe_recipient_device_display_name(None, "macos"), "Mac Device");
        assert_eq!(safe_recipient_device_display_name(Some("  "), "windows"), "Windows Device");
        assert_eq!(format_sender_label("Alice Lin", "alice"), "Alice Lin (@alice)");
        assert_eq!(format_sender_label("alice", "alice"), "@alice");

        // 2. Ordinary cross-account sender CANNOT spoof `superadmin_auto_accept` or `auto_accept`!
        let spoofed_req: QuickDropRelayRequest = serde_json::from_str(
            r#"{"action":"offer","target_device_id":"507f1f77bcf86cd799439022","kind":"file","bytes_total":1024,"auto_accept":true,"superadmin_auto_accept":true}"#,
        )
        .unwrap();
        assert!(spoofed_req.auto_accept);
        assert!(spoofed_req.superadmin_auto_accept);
        let ordinary_auth = resolve_offer_authority(alice, bob, false, false, true).unwrap();
        assert!(ordinary_auth.cross_account);
        assert!(!ordinary_auth.is_own_device);
        assert!(ordinary_auth.requires_receiver_consent);
        assert!(!ordinary_auth.superadmin_auto_accept);
        assert_eq!(ordinary_auth.auth_basis, "cross_account");

        let ordinary_sig = build_quick_drop_signal_payload(
            "offer",
            "tx-cross-1",
            "dev-alice",
            "Alice Mac",
            alice,
            "Alice (@alice)",
            bob,
            ordinary_auth.is_own_device,
            ordinary_auth.auth_basis,
            "file",
            1024,
            None,
            ordinary_auth.superadmin_auto_accept,
            &spoofed_req,
        );
        assert_eq!(ordinary_sig["cross_account"], serde_json::json!(true));
        assert_eq!(ordinary_sig["is_own_device"], serde_json::json!(false));
        assert_eq!(ordinary_sig["superadmin_auto_accept"], serde_json::json!(false));
        assert!(ordinary_sig.get("auto_accept").is_none());
        assert_eq!(ordinary_sig["sender_label"], serde_json::json!("Alice (@alice)"));

        // 3. Ordinary cross-account state machine: MUST NOT allow chunk/complete before recipient accept!
        let mut tracker = QuickDropTransferTracker::default();
        let offered = tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-cross-1".into(),
                target_device_id: bob_dev,
                target_owner_user_id: bob,
                sender_user_id: alice,
                kind: "file".into(),
                bytes_total: 1024,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: ordinary_auth.requires_receiver_consent,
                delivered: true,
                error: None,
                now_ms,
            })
            .unwrap();
        assert_eq!(offered.status, "awaiting_accept");
        assert!(offered.cross_account);
        assert!(!offered.superadmin_auto_accept);

        // Per-action RBAC:
        // - Sender CANNOT accept or reject!
        assert!(matches!(
            authorize_quick_drop_action("accept", &offered, alice, None, false, false),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_quick_drop_action("reject", &offered, alice, None, false, false),
            Err(ApiError::Forbidden(_))
        ));
        // - Third party Charlie CANNOT perform ANY action!
        for act in ["chunk", "complete", "accept", "reject", "cancel", "status"] {
            assert!(
                matches!(
                    authorize_quick_drop_action(act, &offered, charlie, None, false, false),
                    Err(ApiError::Forbidden(_))
                ),
                "stranger must be forbidden from action {act}"
            );
        }
        // - Recipient Bob CANNOT inject chunks or complete!
        assert!(matches!(
            authorize_quick_drop_action("chunk", &offered, bob, None, false, false),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_quick_drop_action("complete", &offered, bob, None, false, false),
            Err(ApiError::Forbidden(_))
        ));
        // - Recipient Bob CAN accept, reject, and cancel; Sender Alice CAN chunk, complete, cancel!
        assert!(authorize_quick_drop_action("accept", &offered, bob, None, false, false).is_ok());
        assert!(authorize_quick_drop_action("reject", &offered, bob, None, false, false).is_ok());
        assert!(authorize_quick_drop_action("cancel", &offered, bob, None, false, false).is_ok());
        assert!(authorize_quick_drop_action("cancel", &offered, alice, None, false, false).is_ok());
        assert!(authorize_quick_drop_action("chunk", &offered, alice, None, false, false).is_ok());
        assert!(authorize_quick_drop_action("complete", &offered, alice, None, false, false).is_ok());

        // - Chunk & complete MUST fail closed before Bob accepts!
        assert!(matches!(
            tracker.apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-cross-1".into(),
                target_device_id: bob_dev,
                decoded_len: 512,
                bytes_total: 1024,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 1,
            }),
            Err(ApiError::Conflict(_))
        ));
        assert!(matches!(
            validate_complete_transition(Some(&offered), bob_dev),
            Err(ApiError::Conflict(_))
        ));

        // - After Bob accepts -> `sending` -> Alice streams chunks & signals complete!
        let accepted = tracker
            .apply_transition_atomic(&QuickDropTransition::Accept {
                transfer_id: "tx-cross-1".into(),
                target_device_id: bob_dev,
                delivered: true,
                error: None,
                now_ms: now_ms + 2,
            })
            .unwrap();
        assert_eq!(accepted.status, "sending");

        let c0 = tracker
            .apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-cross-1".into(),
                target_device_id: bob_dev,
                decoded_len: 512,
                bytes_total: 1024,
                chunk_index: Some(0),
                total_chunks: Some(2),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 3,
            })
            .unwrap();
        assert_eq!(c0.bytes_sent, 512);
        // Incomplete bytes cannot signal complete yet (400).
        assert!(matches!(
            validate_complete_transition(Some(&c0), bob_dev),
            Err(ApiError::BadRequest(_))
        ));

        let c1 = tracker
            .apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-cross-1".into(),
                target_device_id: bob_dev,
                decoded_len: 512,
                bytes_total: 1024,
                chunk_index: Some(1),
                total_chunks: Some(2),
                offset: Some(512),
                delivered: true,
                error: None,
                now_ms: now_ms + 4,
            })
            .unwrap();
        assert_eq!(c1.bytes_sent, 1024);
        assert!(validate_complete_transition(Some(&c1), bob_dev).is_ok());

        // 4. Verified Platform Superadmin bypasses recipient confirmation and auto-accepts!
        let sa_auth = resolve_offer_authority(superadmin, bob, true, false, false).unwrap();
        assert!(sa_auth.cross_account);
        assert!(!sa_auth.requires_receiver_consent);
        assert!(sa_auth.superadmin_auto_accept);
        assert_eq!(sa_auth.auth_basis, "superadmin");

        let sa_sig = build_quick_drop_signal_payload(
            "offer",
            "tx-sa-cross-1",
            "dev-sa",
            "Admin Console",
            superadmin,
            "SuperAdmin (@root)",
            bob,
            sa_auth.is_own_device,
            sa_auth.auth_basis,
            "file",
            1024,
            None,
            sa_auth.superadmin_auto_accept,
            &QuickDropRelayRequest::default(),
        );
        assert_eq!(sa_sig["auth_basis"], serde_json::json!("superadmin"));
        assert_eq!(sa_sig["superadmin_auto_accept"], serde_json::json!(true));
        assert_eq!(sa_sig["auto_accept"], serde_json::json!(true));
        assert_eq!(sa_sig["cross_account"], serde_json::json!(true));

        let sa_offer = tracker
            .apply_transition_atomic(&QuickDropTransition::Offer {
                transfer_id: "tx-sa-cross-1".into(),
                target_device_id: bob_dev,
                target_owner_user_id: bob,
                sender_user_id: superadmin,
                kind: "file".into(),
                bytes_total: 1024,
                inline_decoded_len: None,
                is_chunked: true,
                requires_receiver_consent: sa_auth.requires_receiver_consent,
                delivered: true,
                error: None,
                now_ms: now_ms + 10,
            })
            .unwrap();
        assert_eq!(sa_offer.status, "sending");
        assert!(sa_offer.superadmin_auto_accept);
        // Superadmin streams chunks immediately without waiting for Bob's accept!
        let sa_chunk = tracker
            .apply_transition_atomic(&QuickDropTransition::Chunk {
                transfer_id: "tx-sa-cross-1".into(),
                target_device_id: bob_dev,
                decoded_len: 1024,
                bytes_total: 1024,
                chunk_index: Some(0),
                total_chunks: Some(1),
                offset: Some(0),
                delivered: true,
                error: None,
                now_ms: now_ms + 11,
            })
            .unwrap();
        assert_eq!(sa_chunk.bytes_sent, 1024);
        assert!(validate_complete_transition(Some(&sa_chunk), bob_dev).is_ok());

        // 5. Universal Clipboard stays strictly single-account-only!
        assert!(ensure_clipboard_same_account(alice, alice).is_ok());
        assert!(matches!(
            ensure_clipboard_same_account(alice, bob),
            Err(ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn quick_drop_superadmin_device_binds_origin_and_never_grants_blanket_transfer_access() {
        let superadmin = ObjectId::new();
        let alice = ObjectId::new();
        let bob = ObjectId::new();
        let sa_mgmt_dev = ObjectId::new();
        let sa_other_mgmt_dev = ObjectId::new();
        let sa_non_mgmt_dev = ObjectId::new();
        let bob_dev = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;

        // Transfer initiated by superadmin management device `sa_mgmt_dev` to Bob's device.
        let sa_tx = TrackedQuickDropTransfer {
            transfer_id: "tx-sa-dev-1".into(),
            target_device_id: bob_dev,
            target_owner_user_id: bob,
            sender_user_id: superadmin,
            origin_device_id: Some(sa_mgmt_dev),
            cross_account: true,
            superadmin_auto_accept: true,
            sender_label: Some("@root".into()),
            kind: "file".into(),
            payload_mode: "chunked".into(),
            status: "sending".into(),
            bytes_sent: 0,
            bytes_total: 1024,
            received_chunks: std::collections::BTreeSet::new(),
            pending_chunks: std::collections::BTreeMap::new(),
            generation: 1,
            version: 1,
            error: None,
            updated_at_ms: now_ms,
        };

        // 1. Originating superadmin management device (still live) CAN read/chunk/complete/cancel/status.
        assert!(QuickDropTransferTracker::can_access_checked(
            &sa_tx,
            superadmin,
            Some(sa_mgmt_dev),
            true,
            false,
            true,
        ));
        for act in ["chunk", "complete", "cancel", "status"] {
            assert!(
                authorize_quick_drop_action_checked(
                    act,
                    &sa_tx,
                    superadmin,
                    Some(sa_mgmt_dev),
                    true,
                    false,
                    true,
                )
                .is_ok(),
                "originating superadmin management device must be allowed `{act}`"
            );
        }

        // 2. Same device AFTER revocation (`is_superadmin_device == false`) is DENIED!
        assert!(!QuickDropTransferTracker::can_access_checked(
            &sa_tx,
            superadmin,
            Some(sa_mgmt_dev),
            true,
            false,
            false,
        ));
        assert!(matches!(
            authorize_quick_drop_action_checked(
                "chunk",
                &sa_tx,
                superadmin,
                Some(sa_mgmt_dev),
                true,
                false,
                false,
            ),
            Err(ApiError::Forbidden(_))
        ));

        // 3. Another device of superadmin (even another management device OR non-management device)
        //    is DENIED on `sa_mgmt_dev`'s transfer (strict origin_device_id binding)!
        for other_dev in [sa_other_mgmt_dev, sa_non_mgmt_dev] {
            assert!(!QuickDropTransferTracker::can_access_checked(
                &sa_tx,
                superadmin,
                Some(other_dev),
                true,
                false,
                true,
            ));
            assert!(matches!(
                authorize_quick_drop_action_checked(
                    "chunk",
                    &sa_tx,
                    superadmin,
                    Some(other_dev),
                    true,
                    false,
                    true,
                ),
                Err(ApiError::Forbidden(_))
            ));
        }

        // 4. Target receiver daemon `bob_dev` CAN still read and report status/cancel.
        assert!(QuickDropTransferTracker::can_access_checked(
            &sa_tx,
            bob,
            Some(bob_dev),
            true,
            false,
            false,
        ));
        assert!(authorize_quick_drop_action_checked(
            "status",
            &sa_tx,
            bob,
            Some(bob_dev),
            true,
            false,
            false,
        )
        .is_ok());

        // 5. Superadmin management device agent token NEVER gets blanket access to unrelated
        //    transfers between Alice and Bob!
        let unrelated = TrackedQuickDropTransfer {
            transfer_id: "tx-alice-bob".into(),
            target_device_id: bob_dev,
            target_owner_user_id: bob,
            sender_user_id: alice,
            origin_device_id: Some(ObjectId::new()),
            cross_account: true,
            superadmin_auto_accept: false,
            sender_label: Some("@alice".into()),
            kind: "file".into(),
            payload_mode: "chunked".into(),
            status: "sending".into(),
            bytes_sent: 0,
            bytes_total: 1024,
            received_chunks: std::collections::BTreeSet::new(),
            pending_chunks: std::collections::BTreeMap::new(),
            generation: 1,
            version: 1,
            error: None,
            updated_at_ms: now_ms,
        };
        assert!(!QuickDropTransferTracker::can_access_checked(
            &unrelated,
            superadmin,
            Some(sa_mgmt_dev),
            true,
            false,
            true,
        ));
        for act in ["chunk", "complete", "cancel", "status", "accept", "reject"] {
            assert!(
                matches!(
                    authorize_quick_drop_action_checked(
                        act,
                        &unrelated,
                        superadmin,
                        Some(sa_mgmt_dev),
                        true,
                        false,
                        true,
                    ),
                    Err(ApiError::Forbidden(_))
                ),
                "superadmin agent token must NOT access unrelated transfer via `{act}`"
            );
        }

        // 6. Platform Admin User JWT (non-agent) retains administrative access.
        assert!(QuickDropTransferTracker::can_access_checked(
            &unrelated,
            superadmin,
            None,
            false,
            true,
            false,
        ));
    }

    /// Board C #1: Clipboard endpoints MUST validate `X-Expected-Principal-Id` header
    /// and JSON `expected_principal_id` against the authenticated caller's principal ID,
    /// returning `409 Conflict` (`"code": "principal_mismatch"`) on mismatch before mutation.
    #[test]
    fn account_relay_clipboard_expected_principal_validation_rejects_cross_account_retry() {
        let alice = ObjectId::new();
        let bob = ObjectId::new();

        // 1. Omitted header & body -> allowed.
        let empty = HeaderMap::new();
        assert!(validate_expected_principal(alice, &empty, None).is_ok());

        // 2. Matching header (including uppercase hex) -> allowed.
        let mut match_hdr = HeaderMap::new();
        match_hdr.insert(
            EXPECTED_PRINCIPAL_ID_HEADER,
            HeaderValue::from_str(&alice.to_hex().to_ascii_uppercase()).unwrap(),
        );
        assert!(validate_expected_principal(alice, &match_hdr, Some(&alice.to_hex())).is_ok());

        // 3. Mismatched `X-Expected-Principal-Id` header (e.g. account switched from Alice -> Bob
        //    during 401 refresh/retry) -> 409 Conflict with `"code": "principal_mismatch"`.
        let mut mismatch_hdr = HeaderMap::new();
        mismatch_hdr.insert(
            EXPECTED_PRINCIPAL_ID_HEADER,
            HeaderValue::from_str(&alice.to_hex()).unwrap(),
        );
        let (status, _, Json(body)) = validate_expected_principal(bob, &mismatch_hdr, None)
            .expect_err("mismatched X-Expected-Principal-Id must reject");
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], serde_json::json!("principal_mismatch"));

        // 4. Mismatched JSON `expected_principal_id` even without header -> 409 Conflict!
        let (status2, _, Json(body2)) =
            validate_expected_principal(bob, &empty, Some(&alice.to_hex()))
                .expect_err("mismatched body expected_principal_id must reject");
        assert_eq!(status2, StatusCode::CONFLICT);
        assert_eq!(body2["code"], serde_json::json!("principal_mismatch"));

        // 5. Non-UTF-8 header bytes fail closed with 409 Conflict!
        let mut bad_hdr = HeaderMap::new();
        bad_hdr.insert(
            EXPECTED_PRINCIPAL_ID_HEADER,
            HeaderValue::from_bytes(&[0xFF, 0xFE]).unwrap(),
        );
        let (status3, _, Json(body3)) = validate_expected_principal(alice, &bad_hdr, None)
            .expect_err("non-utf8 header must fail closed");
        assert_eq!(status3, StatusCode::CONFLICT);
        assert_eq!(body3["code"], serde_json::json!("principal_mismatch"));
    }

    #[test]
    fn same_account_quick_drop_enforces_three_tier_one_way_files_policy() {
        let owner = ObjectId::new();
        let mgmt = ObjectId::new();
        let std1 = ObjectId::new();
        let std2 = ObjectId::new();
        let policy = grants::Policy::three_tier_for_management_devices(
            &std::collections::BTreeSet::from([mgmt]),
        );

        let files_allowed = |src: ObjectId, dst: ObjectId| {
            policy
                .evaluate(owner, src, dst, 1, |_, _| {})
                .allows(grants::Capability::Files)
        };

        // 1. Agent JWT: standard -> management MUST BE DENIED (403)!
        assert!(!files_allowed(std1, mgmt));
        assert!(matches!(
            decide_same_account_quick_drop_files_gate(
                true,
                Some(std1),
                false,
                false,
                false,
                true,
                files_allowed(std1, mgmt),
                false,
                None,
            ),
            Err(ApiError::Forbidden(_))
        ));

        // 2. Agent JWT: management -> standard and standard -> standard ALLOWED!
        assert!(files_allowed(mgmt, std1));
        assert!(decide_same_account_quick_drop_files_gate(
            true,
            Some(mgmt),
            false,
            false,
            false,
            false,
            files_allowed(mgmt, std1),
            false,
            None,
        )
        .is_ok());
        assert!(files_allowed(std1, std2));
        assert!(decide_same_account_quick_drop_files_gate(
            true,
            Some(std1),
            false,
            false,
            false,
            false,
            files_allowed(std1, std2),
            false,
            None,
        )
        .is_ok());

        // 3. Agent JWT missing origin identity -> DENIED (403)!
        assert!(matches!(
            decide_same_account_quick_drop_files_gate(
                true, None, false, false, false, false, true, false, None
            ),
            Err(ApiError::Forbidden(_))
        ));

        // 4. User JWT targeting management device without paired browser -> DENIED (403),
        //    even if client spoofs `body.source_device_id = mgmt` (`body_source_files_allowed = Some(true)`).
        assert!(matches!(
            decide_same_account_quick_drop_files_gate(
                false,
                None,
                false,
                false,
                false,
                true,
                false,
                false,
                Some(true),
            ),
            Err(ApiError::Forbidden(_))
        ));

        // 5. User JWT targeting management WITH paired browser -> ALLOWED, unless
        //    `body.source_device_id` names a denied standard device (restrict-only).
        assert!(decide_same_account_quick_drop_files_gate(
            false, None, false, false, false, true, false, true, None
        )
        .is_ok());
        assert!(matches!(
            decide_same_account_quick_drop_files_gate(
                false,
                None,
                false,
                false,
                false,
                true,
                false,
                true,
                Some(false),
            ),
            Err(ApiError::Forbidden(_))
        ));

        // 6. Non-superadmin targeting a guest device -> DENIED (403); superadmin -> ALLOWED.
        assert!(matches!(
            decide_same_account_quick_drop_files_gate(
                true, Some(mgmt), false, false, true, false, true, false, None
            ),
            Err(ApiError::Forbidden(_))
        ));
        assert!(decide_same_account_quick_drop_files_gate(
            true, Some(mgmt), false, true, true, false, true, false, None
        )
        .is_ok());
    }
}
