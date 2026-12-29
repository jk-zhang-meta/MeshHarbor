// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe daemon-owned `OpenSession` Write-Ahead Log (`I4`).
//!
//! Protocol:
//! 1. Validate `(principal_id, operation_id)` against `issued_at_unix_ms`,
//!    `expires_at_unix_ms`, `request_digest`, and inclusive `dedup_evicted_cutoff_unix_ms`.
//! 2. Persist `OPENING(operation_id, preassigned_session_id, digest, issued_at, expires_at)`
//!    and `fsync` (`sync_all()`) BEFORE spawning `ssh-pty-host` with `preassigned_session_id`.
//! 3. Commit `OPENED(session_id, host_incarnation)` + `fsync` upon host ready.
//! 4. On daemon crash between `OPENING` and `OPENED`, startup adoption reconciles every
//!    `OPENING` record against surviving `ssh-pty-host` instances by `preassigned_session_id`
//!    (promoting alive ones to `OPENED`, or marking absent ones `FAILED` so retry is safe).
//! 5. Durable pruning atomically writes `dedup_evicted_cutoff_unix_ms` in the exact same
//!    WAL record (`fsync`ed) as deletion so crash recovery preserves the exact cutoff!

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use meshharbor_node_core::pty_resume::SessionId;
use meshharbor_node_core::session::{MAX_CLOCK_SKEW_MS, OperationClass};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const OPEN_WAL_MAGIC: &[u8; 4] = b"MHOW";
const MAX_WAL_RECORD_BYTES: usize = 1024 * 1024;
const AUTO_COMPACT_THRESHOLD: usize = 256;

static COMPACT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Durable lifecycle state of one `(principal_id, operation_id)` open operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OpenEntryState {
    Opening {
        preassigned_session_id: SessionId,
    },
    Opened {
        session_id: SessionId,
        host_incarnation: Uuid,
        committed_at_unix_ms: u64,
    },
    Failed {
        reason: String,
        failed_at_unix_ms: u64,
    },
}

/// Complete tracked record for one `OpenSession` idempotency key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenWalEntry {
    pub principal_id: String,
    pub operation_id: Uuid,
    pub request_digest: [u8; 32],
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub state: OpenEntryState,
}

/// Append-only WAL record persisted with BLAKE3 checksum + `fsync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum OpenWalRecord {
    Opening {
        #[serde(default)]
        wal_seq: u64,
        principal_id: String,
        operation_id: Uuid,
        preassigned_session_id: SessionId,
        request_digest: [u8; 32],
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    },
    Opened {
        #[serde(default)]
        wal_seq: u64,
        principal_id: String,
        operation_id: Uuid,
        session_id: SessionId,
        host_incarnation: Uuid,
        committed_at_unix_ms: u64,
    },
    Failed {
        #[serde(default)]
        wal_seq: u64,
        principal_id: String,
        operation_id: Uuid,
        reason: String,
        failed_at_unix_ms: u64,
    },
    PruneCutoff {
        #[serde(default)]
        wal_seq: u64,
        pruned_keys: Vec<(String, Uuid)>,
        dedup_evicted_cutoff_unix_ms: u64,
        pruned_at_unix_ms: u64,
    },
}

impl OpenWalRecord {
    fn wal_seq(&self) -> u64 {
        match self {
            Self::Opening { wal_seq, .. }
            | Self::Opened { wal_seq, .. }
            | Self::Failed { wal_seq, .. }
            | Self::PruneCutoff { wal_seq, .. } => *wal_seq,
        }
    }
}

/// Compacted snapshot written atomically when WAL record count crosses threshold.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OpenWalSnapshot {
    #[serde(default)]
    last_wal_seq: u64,
    dedup_evicted_cutoff_unix_ms: u64,
    entries: Vec<OpenWalEntry>,
}

/// Decision returned by [`OpenSessionWal::begin_opening`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginOpeningDecision {
    /// Durable `OPENING` record has been written + `fsync`ed; proceed to spawn `pty-host`
    /// with `preassigned_session_id`.
    Proceed { preassigned_session_id: SessionId },
    /// Operation already committed to a live session (idempotent replay).
    AlreadyOpened {
        session_id: SessionId,
        host_incarnation: Uuid,
    },
    /// Operation is currently `OPENING` in flight (caller should await or avoid duplicate spawn).
    AlreadyOpening { preassigned_session_id: SessionId },
    /// Same `(principal_id, operation_id)` reused with mismatched `request_digest` (`409 Conflict`).
    Conflict,
    /// Request expired, skew-rejected, over 24 h TTL, or `issued_at <= dedup_evicted_cutoff_unix_ms`.
    RequestExpired { cutoff_unix_ms: u64 },
}

/// Summary returned by startup reconciliation of unresolved `OPENING` WAL records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenWalReconcileSummary {
    pub promoted_to_opened: Vec<(Uuid, SessionId, Uuid)>,
    pub marked_failed: Vec<(Uuid, SessionId)>,
}

/// Summary returned by durable TTL pruning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenWalPruneSummary {
    pub pruned_count: usize,
    pub dedup_evicted_cutoff_unix_ms: u64,
}

struct LockGuard {
    file: File,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Crash-safe file-locked daemon WAL for idempotent `OpenSession` operations.
#[derive(Debug, Clone)]
pub struct OpenSessionWal {
    root_dir: PathBuf,
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    lock_path: PathBuf,
}

impl OpenSessionWal {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, String> {
        let root_dir = root_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_dir)
            .map_err(|e| format!("create open-session wal dir {}: {e}", root_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700));
        }

        let wal = Self {
            snapshot_path: root_dir.join("open-session.snapshot.json"),
            wal_path: root_dir.join("open-session.wal"),
            lock_path: root_dir.join("open-session.lock"),
            root_dir,
        };
        let _guard = wal.acquire_lock()?;
        let _ = wal.load_locked()?;
        Ok(wal)
    }

    pub fn dedup_evicted_cutoff_unix_ms(&self) -> Result<u64, String> {
        let _guard = self.acquire_lock()?;
        let (state, _) = self.load_locked()?;
        Ok(state.dedup_evicted_cutoff_unix_ms)
    }

    pub fn get(&self, principal_id: &str, operation_id: Uuid) -> Result<Option<OpenWalEntry>, String> {
        let _guard = self.acquire_lock()?;
        let (state, _) = self.load_locked()?;
        Ok(state
            .entries
            .get(&(principal_id.to_string(), operation_id))
            .cloned())
    }

    /// Validate `(principal_id, operation_id)` and durably persist `OPENING` + `fsync`
    /// BEFORE launching `ssh-pty-host`.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_opening(
        &self,
        principal_id: &str,
        operation_id: Uuid,
        preassigned_session_id: SessionId,
        request_digest: [u8; 32],
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        authority_now_ms: u64,
    ) -> Result<BeginOpeningDecision, String> {
        let _guard = self.acquire_lock()?;
        let (mut state, wal_records) = self.load_locked()?;

        // 1. Validate clock skew, 24 h max TTL, expires_at, and inclusive cutoff (`I4`).
        let cutoff = state.dedup_evicted_cutoff_unix_ms;
        if issued_at_unix_ms > authority_now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
            || expires_at_unix_ms < issued_at_unix_ms
            || (expires_at_unix_ms - issued_at_unix_ms) > OperationClass::OpenSession.max_ttl_ms()
            || expires_at_unix_ms < authority_now_ms
            || issued_at_unix_ms <= cutoff
        {
            return Ok(BeginOpeningDecision::RequestExpired {
                cutoff_unix_ms: cutoff,
            });
        }

        let key = (principal_id.to_string(), operation_id);
        if let Some(existing) = state.entries.get(&key) {
            if existing.request_digest != request_digest {
                return Ok(BeginOpeningDecision::Conflict);
            }
            match &existing.state {
                OpenEntryState::Opened {
                    session_id,
                    host_incarnation,
                    ..
                } => {
                    return Ok(BeginOpeningDecision::AlreadyOpened {
                        session_id: *session_id,
                        host_incarnation: *host_incarnation,
                    });
                }
                OpenEntryState::Opening {
                    preassigned_session_id: existing_sid,
                } => {
                    return Ok(BeginOpeningDecision::AlreadyOpening {
                        preassigned_session_id: *existing_sid,
                    });
                }
                OpenEntryState::Failed { .. } => {
                    // Confirmed failed (e.g., reconciled absent after crash): safe to retry with same digest!
                }
            }
        }

        let record = OpenWalRecord::Opening {
            wal_seq: state.alloc_seq(),
            principal_id: principal_id.to_string(),
            operation_id,
            preassigned_session_id,
            request_digest,
            issued_at_unix_ms,
            expires_at_unix_ms,
        };
        self.append_and_fsync_locked(&[record.clone()])?;
        state.apply(record);
        if wal_records + 1 >= AUTO_COMPACT_THRESHOLD {
            self.compact_locked(&state)?;
        }

        Ok(BeginOpeningDecision::Proceed {
            preassigned_session_id,
        })
    }

    /// Durably commit `OPENING -> OPENED(session_id, host_incarnation)` + `fsync`.
    pub fn commit_opened(
        &self,
        principal_id: &str,
        operation_id: Uuid,
        session_id: SessionId,
        host_incarnation: Uuid,
        committed_at_unix_ms: u64,
    ) -> Result<(), String> {
        let _guard = self.acquire_lock()?;
        let (mut state, wal_records) = self.load_locked()?;
        let record = OpenWalRecord::Opened {
            wal_seq: state.alloc_seq(),
            principal_id: principal_id.to_string(),
            operation_id,
            session_id,
            host_incarnation,
            committed_at_unix_ms,
        };
        self.append_and_fsync_locked(&[record.clone()])?;
        state.apply(record);
        if wal_records + 1 >= AUTO_COMPACT_THRESHOLD {
            self.compact_locked(&state)?;
        }
        Ok(())
    }

    /// Durably mark an `OPENING` record `FAILED` + `fsync` when spawn failed cleanly.
    pub fn mark_failed(
        &self,
        principal_id: &str,
        operation_id: Uuid,
        reason: impl Into<String>,
        failed_at_unix_ms: u64,
    ) -> Result<(), String> {
        let _guard = self.acquire_lock()?;
        let (mut state, wal_records) = self.load_locked()?;
        let record = OpenWalRecord::Failed {
            wal_seq: state.alloc_seq(),
            principal_id: principal_id.to_string(),
            operation_id,
            reason: reason.into(),
            failed_at_unix_ms,
        };
        self.append_and_fsync_locked(&[record.clone()])?;
        state.apply(record);
        if wal_records + 1 >= AUTO_COMPACT_THRESHOLD {
            self.compact_locked(&state)?;
        }
        Ok(())
    }

    /// Startup adoption reconciliation: inspect all unresolved `OPENING` records against
    /// surviving adopted `pty-host` instances keyed by `preassigned_session_id`.
    ///
    /// - If `preassigned_session_id` is present in `surviving_hosts`: atomically promote to `OPENED` + `fsync`!
    /// - If absent: atomically mark `FAILED` + `fsync` so client retry is safe!
    pub fn reconcile_opening_against_adopted(
        &self,
        surviving_hosts: &HashMap<SessionId, Uuid>,
        now_ms: u64,
    ) -> Result<OpenWalReconcileSummary, String> {
        let _guard = self.acquire_lock()?;
        let (mut state, _) = self.load_locked()?;

        let mut records = Vec::new();
        let mut summary = OpenWalReconcileSummary::default();

        let pending_openings: Vec<(String, Uuid, SessionId)> = state
            .entries
            .values()
            .filter_map(|entry| {
                if let OpenEntryState::Opening {
                    preassigned_session_id,
                } = entry.state
                {
                    Some((
                        entry.principal_id.clone(),
                        entry.operation_id,
                        preassigned_session_id,
                    ))
                } else {
                    None
                }
            })
            .collect();

        for (principal_id, operation_id, preassigned_session_id) in pending_openings {
            if let Some(&host_incarnation) = surviving_hosts.get(&preassigned_session_id) {
                records.push(OpenWalRecord::Opened {
                    wal_seq: state.alloc_seq(),
                    principal_id,
                    operation_id,
                    session_id: preassigned_session_id,
                    host_incarnation,
                    committed_at_unix_ms: now_ms,
                });
                summary.promoted_to_opened.push((
                    operation_id,
                    preassigned_session_id,
                    host_incarnation,
                ));
            } else {
                records.push(OpenWalRecord::Failed {
                    wal_seq: state.alloc_seq(),
                    principal_id,
                    operation_id,
                    reason: "daemon_restarted_before_host_ready".into(),
                    failed_at_unix_ms: now_ms,
                });
                summary
                    .marked_failed
                    .push((operation_id, preassigned_session_id));
            }
        }

        if !records.is_empty() {
            self.append_and_fsync_locked(&records)?;
            for rec in records {
                state.apply(rec);
            }
        }

        Ok(summary)
    }

    /// Durably prune all entries whose `expires_at_unix_ms < authority_now_ms`,
    /// atomically advancing & persisting `dedup_evicted_cutoff_unix_ms` in the
    /// exact same WAL record (`fsync`ed) so crash recovery never forgets the cutoff!
    pub fn prune_expired(&self, authority_now_ms: u64) -> Result<OpenWalPruneSummary, String> {
        let _guard = self.acquire_lock()?;
        let (mut state, wal_records) = self.load_locked()?;

        let mut pruned_keys = Vec::new();
        let mut next_cutoff = state.dedup_evicted_cutoff_unix_ms;
        for (key, entry) in &state.entries {
            if entry.expires_at_unix_ms < authority_now_ms {
                pruned_keys.push(key.clone());
                if entry.issued_at_unix_ms > next_cutoff {
                    next_cutoff = entry.issued_at_unix_ms;
                }
            }
        }

        if pruned_keys.is_empty() {
            return Ok(OpenWalPruneSummary {
                pruned_count: 0,
                dedup_evicted_cutoff_unix_ms: state.dedup_evicted_cutoff_unix_ms,
            });
        }

        let count = pruned_keys.len();
        let record = OpenWalRecord::PruneCutoff {
            wal_seq: state.alloc_seq(),
            pruned_keys,
            dedup_evicted_cutoff_unix_ms: next_cutoff,
            pruned_at_unix_ms: authority_now_ms,
        };
        self.append_and_fsync_locked(&[record.clone()])?;
        state.apply(record);
        if wal_records + 1 >= AUTO_COMPACT_THRESHOLD {
            self.compact_locked(&state)?;
        }

        Ok(OpenWalPruneSummary {
            pruned_count: count,
            dedup_evicted_cutoff_unix_ms: state.dedup_evicted_cutoff_unix_ms,
        })
    }

    fn acquire_lock(&self) -> Result<LockGuard, String> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|e| format!("open lock {}: {e}", self.lock_path.display()))?;
        file.lock()
            .map_err(|e| format!("lock {}: {e}", self.lock_path.display()))?;
        Ok(LockGuard { file })
    }

    fn load_locked(&self) -> Result<(LoadedWalState, usize), String> {
        let mut state = LoadedWalState::default();
        if self.snapshot_path.exists() {
            let raw = std::fs::read(&self.snapshot_path)
                .map_err(|e| format!("read {}: {e}", self.snapshot_path.display()))?;
            if !raw.is_empty() {
                let snap: OpenWalSnapshot = serde_json::from_slice(&raw)
                    .map_err(|e| format!("parse {}: {e}", self.snapshot_path.display()))?;
                state.last_wal_seq = snap.last_wal_seq;
                state.dedup_evicted_cutoff_unix_ms = snap.dedup_evicted_cutoff_unix_ms;
                for entry in snap.entries {
                    state
                        .entries
                        .insert((entry.principal_id.clone(), entry.operation_id), entry);
                }
            }
        }

        let snapshot_seq = state.last_wal_seq;
        let mut wal_records = 0usize;
        if self.wal_path.exists() {
            let bytes = std::fs::read(&self.wal_path)
                .map_err(|e| format!("read {}: {e}", self.wal_path.display()))?;
            for rec in decode_valid_wal_prefix(&bytes) {
                wal_records += 1;
                // Skip records already folded into a durably published snapshot when
                // recovering from a crash between snapshot publication and WAL truncation.
                let rec_seq = rec.wal_seq();
                if snapshot_seq > 0 && rec_seq > 0 && rec_seq <= snapshot_seq {
                    continue;
                }
                state.apply(rec);
            }
        }
        Ok((state, wal_records))
    }

    fn append_and_fsync_locked(&self, records: &[OpenWalRecord]) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
            opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
        }
        let mut file = opts
            .open(&self.wal_path)
            .map_err(|e| format!("open {}: {e}", self.wal_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }

        // Truncate any corrupt partial crash tail cleanly before appending.
        let mut existing = Vec::new();
        file.read_to_end(&mut existing)
            .map_err(|e| format!("read wal tail: {e}"))?;
        let valid_end = scan_valid_wal_end(&existing);
        if valid_end < existing.len() {
            file.set_len(valid_end as u64)
                .map_err(|e| format!("truncate corrupt wal tail: {e}"))?;
        }
        file.seek(SeekFrom::End(0))
            .map_err(|e| format!("seek wal end: {e}"))?;

        for rec in records {
            let encoded = encode_wal_record(rec)?;
            file.write_all(&encoded)
                .map_err(|e| format!("write wal record: {e}"))?;
        }
        file.sync_all().map_err(|e| format!("fsync wal: {e}"))?;
        sync_parent_dir_unix(&self.root_dir)?;
        Ok(())
    }

    fn compact_locked(&self, state: &LoadedWalState) -> Result<(), String> {
        let snap = OpenWalSnapshot {
            last_wal_seq: state.last_wal_seq,
            dedup_evicted_cutoff_unix_ms: state.dedup_evicted_cutoff_unix_ms,
            entries: state.entries.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&snap).map_err(|e| format!("encode wal snapshot: {e}"))?;
        let seq = COMPACT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .root_dir
            .join(format!(".open-session.snap.{}.{seq}.tmp", std::process::id()));
        {
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
                opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
            }
            let mut tmp = opts
                .open(&tmp_path)
                .map_err(|e| format!("create tmp snap: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = tmp.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            tmp.write_all(&bytes)
                .map_err(|e| format!("write tmp snap: {e}"))?;
            tmp.sync_all().map_err(|e| format!("fsync tmp snap: {e}"))?;
        }
        // Strict crash-safe barrier across BOTH Unix and Windows (`Board A F11`):
        // - Unix: atomic rename + parent directory fsync.
        // - Windows: `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`
        //   followed by `FlushFileBuffers` (`sync_all`) on the published snapshot file
        //   BEFORE truncating the WAL!
        publish_snapshot_durable(&tmp_path, &self.snapshot_path, &self.root_dir)?;

        // Reset WAL ONLY AFTER snapshot publication is durably flushed to stable storage.
        let mut wal_opts = OpenOptions::new();
        wal_opts.create(true).write(true).truncate(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
            wal_opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
        }
        let mut wal_file = wal_opts
            .open(&self.wal_path)
            .map_err(|e| format!("truncate compacted wal: {e}"))?;
        wal_file.flush().map_err(|e| format!("flush wal: {e}"))?;
        wal_file
            .sync_all()
            .map_err(|e| format!("fsync compacted wal: {e}"))?;
        sync_parent_dir_unix(&self.root_dir)?;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct LoadedWalState {
    last_wal_seq: u64,
    dedup_evicted_cutoff_unix_ms: u64,
    entries: HashMap<(String, Uuid), OpenWalEntry>,
}

impl LoadedWalState {
    fn alloc_seq(&mut self) -> u64 {
        self.last_wal_seq = self.last_wal_seq.saturating_add(1);
        self.last_wal_seq
    }

    fn apply(&mut self, record: OpenWalRecord) {
        let rec_seq = record.wal_seq();
        if rec_seq > self.last_wal_seq {
            self.last_wal_seq = rec_seq;
        }
        match record {
            OpenWalRecord::Opening {
                principal_id,
                operation_id,
                preassigned_session_id,
                request_digest,
                issued_at_unix_ms,
                expires_at_unix_ms,
                ..
            } => {
                self.entries.insert(
                    (principal_id.clone(), operation_id),
                    OpenWalEntry {
                        principal_id,
                        operation_id,
                        request_digest,
                        issued_at_unix_ms,
                        expires_at_unix_ms,
                        state: OpenEntryState::Opening {
                            preassigned_session_id,
                        },
                    },
                );
            }
            OpenWalRecord::Opened {
                principal_id,
                operation_id,
                session_id,
                host_incarnation,
                committed_at_unix_ms,
                ..
            } => {
                if let Some(entry) = self.entries.get_mut(&(principal_id, operation_id)) {
                    entry.state = OpenEntryState::Opened {
                        session_id,
                        host_incarnation,
                        committed_at_unix_ms,
                    };
                }
            }
            OpenWalRecord::Failed {
                principal_id,
                operation_id,
                reason,
                failed_at_unix_ms,
                ..
            } => {
                if let Some(entry) = self.entries.get_mut(&(principal_id, operation_id)) {
                    entry.state = OpenEntryState::Failed {
                        reason,
                        failed_at_unix_ms,
                    };
                }
            }
            OpenWalRecord::PruneCutoff {
                pruned_keys,
                dedup_evicted_cutoff_unix_ms,
                ..
            } => {
                let to_remove: HashSet<(String, Uuid)> = pruned_keys.into_iter().collect();
                for key in to_remove {
                    self.entries.remove(&key);
                }
                if dedup_evicted_cutoff_unix_ms > self.dedup_evicted_cutoff_unix_ms {
                    self.dedup_evicted_cutoff_unix_ms = dedup_evicted_cutoff_unix_ms;
                }
            }
        }
    }
}

fn encode_wal_record(rec: &OpenWalRecord) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(rec).map_err(|e| format!("encode wal record: {e}"))?;
    if payload.len() > MAX_WAL_RECORD_BYTES {
        return Err("open-session wal record exceeds size limit".into());
    }
    let hash = blake3::hash(&payload);
    let mut out = Vec::with_capacity(4 + 4 + 32 + payload.len());
    out.extend_from_slice(OPEN_WAL_MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn scan_valid_wal_end(bytes: &[u8]) -> usize {
    let mut off = 0usize;
    while off + 40 <= bytes.len() {
        if &bytes[off..off + 4] != OPEN_WAL_MAGIC {
            break;
        }
        let len = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]) as usize;
        if len == 0 || len > MAX_WAL_RECORD_BYTES || off + 40 + len > bytes.len() {
            break;
        }
        let expected_hash = &bytes[off + 8..off + 40];
        let payload = &bytes[off + 40..off + 40 + len];
        let actual = blake3::hash(payload);
        if actual.as_bytes() != expected_hash {
            break;
        }
        if serde_json::from_slice::<OpenWalRecord>(payload).is_err() {
            break;
        }
        off += 40 + len;
    }
    off
}

fn decode_valid_wal_prefix(bytes: &[u8]) -> Vec<OpenWalRecord> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 40 <= bytes.len() {
        if &bytes[off..off + 4] != OPEN_WAL_MAGIC {
            break;
        }
        let len = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]) as usize;
        if len == 0 || len > MAX_WAL_RECORD_BYTES || off + 40 + len > bytes.len() {
            break;
        }
        let expected_hash = &bytes[off + 8..off + 40];
        let payload = &bytes[off + 40..off + 40 + len];
        let actual = blake3::hash(payload);
        if actual.as_bytes() != expected_hash {
            break;
        }
        let Ok(rec) = serde_json::from_slice::<OpenWalRecord>(payload) else {
            break;
        };
        out.push(rec);
        off += 40 + len;
    }
    out
}

fn sync_parent_dir_unix(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let d = File::open(dir)
            .map_err(|e| format!("open wal dir {} for fsync: {e}", dir.display()))?;
        d.sync_all()
            .map_err(|e| format!("fsync wal dir {}: {e}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Durably publish a flushed temporary snapshot file onto `dst_path` before
/// truncating the WAL:
/// - Unix: atomic `rename` + parent directory `fsync`.
/// - Windows: `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` +
///   `FlushFileBuffers` (`sync_all`) on the published snapshot file handle.
fn publish_snapshot_durable(tmp_path: &Path, dst_path: &Path, dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        std::fs::rename(tmp_path, dst_path)
            .map_err(|e| format!("rename wal snapshot: {e}"))?;
        sync_parent_dir_unix(dir)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_WRITE_THROUGH, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            MoveFileExW,
        };
        let _ = dir;
        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both `src_w` and `dst_w` are valid null-terminated UTF-16 strings.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            let _ = std::fs::remove_file(tmp_path);
            return Err(format!("MoveFileExW(WRITE_THROUGH) wal snapshot failed: {err}"));
        }
        // Flush the published target file handle via `FlushFileBuffers` (`sync_all`) so both
        // data and directory metadata updates are committed before WAL truncation proceeds.
        let published = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_WRITE_THROUGH)
            .open(dst_path)
            .map_err(|e| format!("reopen published wal snapshot {}: {e}", dst_path.display()))?;
        published
            .sync_all()
            .map_err(|e| format!("FlushFileBuffers on published wal snapshot: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_crash_reconciliation_promotes_alive_host_and_marks_absent_failed_for_safe_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal = OpenSessionWal::open(dir.path()).expect("open wal");
        let now = 1_000_000;

        let op_alive = Uuid::new_v4();
        let sid_alive = SessionId::generate();
        let digest_alive = [0x11u8; 32];

        let op_dead = Uuid::new_v4();
        let sid_dead = SessionId::generate();
        let digest_dead = [0x22u8; 32];

        assert_eq!(
            wal.begin_opening("alice", op_alive, sid_alive, digest_alive, now, now + 60_000, now)
                .unwrap(),
            BeginOpeningDecision::Proceed {
                preassigned_session_id: sid_alive
            }
        );
        assert_eq!(
            wal.begin_opening("alice", op_dead, sid_dead, digest_dead, now, now + 60_000, now)
                .unwrap(),
            BeginOpeningDecision::Proceed {
                preassigned_session_id: sid_dead
            }
        );

        // Simulate daemon crash BEFORE commit_opened! Re-open WAL from disk.
        drop(wal);
        let wal2 = OpenSessionWal::open(dir.path()).expect("reopen wal");
        let inc_alive = Uuid::new_v4();
        let mut surviving = HashMap::new();
        surviving.insert(sid_alive, inc_alive);

        let recon = wal2
            .reconcile_opening_against_adopted(&surviving, now + 5_000)
            .expect("reconcile");
        assert_eq!(recon.promoted_to_opened, vec![(op_alive, sid_alive, inc_alive)]);
        assert_eq!(recon.marked_failed, vec![(op_dead, sid_dead)]);

        // Retry of `op_alive` returns AlreadyOpened (zero double spawn!).
        assert_eq!(
            wal2.begin_opening(
                "alice",
                op_alive,
                SessionId::generate(),
                digest_alive,
                now,
                now + 60_000,
                now + 6_000
            )
            .unwrap(),
            BeginOpeningDecision::AlreadyOpened {
                session_id: sid_alive,
                host_incarnation: inc_alive,
            }
        );

        // Retry of `op_alive` with DIFFERENT digest returns 409 Conflict!
        assert_eq!(
            wal2.begin_opening(
                "alice",
                op_alive,
                SessionId::generate(),
                [0x99u8; 32],
                now,
                now + 60_000,
                now + 6_000
            )
            .unwrap(),
            BeginOpeningDecision::Conflict
        );

        // Retry of `op_dead` (marked Failed after crash) with SAME digest safely proceeds!
        let sid_retry = SessionId::generate();
        assert_eq!(
            wal2.begin_opening(
                "alice",
                op_dead,
                sid_retry,
                digest_dead,
                now,
                now + 60_000,
                now + 6_000
            )
            .unwrap(),
            BeginOpeningDecision::Proceed {
                preassigned_session_id: sid_retry
            }
        );
    }

    #[test]
    fn durable_prune_persists_evicted_cutoff_across_restart_and_truncates_corrupt_tail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal = OpenSessionWal::open(dir.path()).expect("open wal");
        let t0 = 5_000_000;
        let op1 = Uuid::new_v4();
        let sid1 = SessionId::generate();
        let inc1 = Uuid::new_v4();

        assert_eq!(
            wal.begin_opening("bob", op1, sid1, [0x33u8; 32], t0, t0 + 10_000, t0)
                .unwrap(),
            BeginOpeningDecision::Proceed {
                preassigned_session_id: sid1
            }
        );
        wal.commit_opened("bob", op1, sid1, inc1, t0 + 50).unwrap();

        // Prune after expires_at -> atomically advances & fsyncs cutoff = t0.
        let prune = wal.prune_expired(t0 + 20_000).unwrap();
        assert_eq!(prune.pruned_count, 1);
        assert_eq!(prune.dedup_evicted_cutoff_unix_ms, t0);

        // Append corrupt partial bytes to WAL file to simulate torn power-loss write.
        let wal_file = dir.path().join("open-session.wal");
        let mut f = OpenOptions::new().append(true).open(&wal_file).unwrap();
        f.write_all(b"MHOW\x99\x00\x00\x00corrupt-tail").unwrap();
        f.sync_all().unwrap();
        drop(f);
        drop(wal);

        // Reopen WAL: persisted cutoff MUST survive crash AND exact-boundary retry at t0 is RequestExpired!
        let wal2 = OpenSessionWal::open(dir.path()).expect("reopen wal");
        assert_eq!(wal2.dedup_evicted_cutoff_unix_ms().unwrap(), t0);

        assert_eq!(
            wal2.begin_opening(
                "bob",
                op1,
                SessionId::generate(),
                [0x33u8; 32],
                t0,
                t0 + 100_000,
                t0 + 25_000
            )
            .unwrap(),
            BeginOpeningDecision::RequestExpired { cutoff_unix_ms: t0 }
        );

        // Fresh request with issued_at > cutoff succeeds and repairs corrupt tail cleanly.
        let op2 = Uuid::new_v4();
        let sid2 = SessionId::generate();
        assert_eq!(
            wal2.begin_opening(
                "bob",
                op2,
                sid2,
                [0x44u8; 32],
                t0 + 25_000,
                t0 + 100_000,
                t0 + 25_000
            )
            .unwrap(),
            BeginOpeningDecision::Proceed {
                preassigned_session_id: sid2
            }
        );
    }

    #[test]
    fn compaction_durably_syncs_snapshot_before_truncating_wal_and_preserves_all_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal = OpenSessionWal::open(dir.path()).expect("open wal");
        let t0 = 9_000_000u64;
        let mut expected = Vec::new();
        // Drive >= AUTO_COMPACT_THRESHOLD records so compact_locked executes.
        for i in 0..140u64 {
            let op = Uuid::new_v4();
            let sid = SessionId::generate();
            let inc = Uuid::new_v4();
            let mut digest = [0u8; 32];
            digest[0..8].copy_from_slice(&i.to_le_bytes());
            assert_eq!(
                wal.begin_opening("alice", op, sid, digest, t0 + i, t0 + i + 600_000, t0 + i)
                    .unwrap(),
                BeginOpeningDecision::Proceed {
                    preassigned_session_id: sid
                }
            );
            wal.commit_opened("alice", op, sid, inc, t0 + i + 1).unwrap();
            expected.push((op, sid, inc));
        }
        assert!(dir.path().join("open-session.snapshot.json").exists());
        drop(wal);

        let reopened = OpenSessionWal::open(dir.path()).expect("reopen after compaction");
        assert_eq!(
            reopened.get("alice", expected[0].0).unwrap().is_some(),
            true
        );
        for (op, sid, inc) in expected {
            let entry = reopened.get("alice", op).unwrap().expect("entry preserved");
            assert_eq!(
                entry.state,
                OpenEntryState::Opened {
                    session_id: sid,
                    host_incarnation: inc,
                    committed_at_unix_ms: match entry.state {
                        OpenEntryState::Opened {
                            committed_at_unix_ms,
                            ..
                        } => committed_at_unix_ms,
                        _ => unreachable!(),
                    },
                }
            );
        }
    }

    #[test]
    fn recovery_skips_pre_compaction_wal_records_if_crash_precedes_wal_truncation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal = OpenSessionWal::open(dir.path()).expect("open wal");
        let t0 = 12_000_000u64;
        let op = Uuid::new_v4();
        let sid = SessionId::generate();
        let inc = Uuid::new_v4();
        assert_eq!(
            wal.begin_opening("alice", op, sid, [0x77u8; 32], t0, t0 + 60_000, t0)
                .unwrap(),
            BeginOpeningDecision::Proceed {
                preassigned_session_id: sid
            }
        );
        // Save the WAL bytes containing ONLY `Opening(seq=1)` before `Opened(seq=2)`.
        let opening_only_wal = std::fs::read(dir.path().join("open-session.wal")).unwrap();
        wal.commit_opened("alice", op, sid, inc, t0 + 10).unwrap();
        // Force compaction to publish snapshot at `last_wal_seq = 2`.
        {
            let _g = wal.acquire_lock().unwrap();
            let (st, _) = wal.load_locked().unwrap();
            wal.compact_locked(&st).unwrap();
        }
        drop(wal);

        // Simulate a stale pre-truncation WAL remaining on disk with `Opening(seq=1)`:
        // recovery MUST skip `seq <= snapshot.last_wal_seq` and preserve `Opened`!
        std::fs::write(dir.path().join("open-session.wal"), opening_only_wal).unwrap();
        let reopened = OpenSessionWal::open(dir.path()).expect("reopen wal");
        let entry = reopened.get("alice", op).unwrap().expect("entry exists");
        assert!(matches!(entry.state, OpenEntryState::Opened { session_id, host_incarnation, .. } if session_id == sid && host_incarnation == inc));
    }
}
