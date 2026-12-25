// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe, process-locked durable session catalog for `mh ssh` v2.
//!
//! Used on BOTH Client A (cross-device session catalog + separate `0600` local
//! resume secrets) and Target B (host authoritative session catalog).
//!
//! Storage layout inside `root_dir`:
//! - `catalog.lock` — exclusive cross-process advisory lock via `std::fs::File::lock()`
//! - `catalog.json` — atomically written JSON snapshot (`temp -> sync_all -> rename -> dir sync`)
//! - `catalog.wal`  — append-only BLAKE3-verified binary WAL (`[4B magic][4B len][32B blake3][json]`)
//! - `secrets/<sid>.secret` — owner-only private resume secret (`0600` / Windows owner DACL)

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::pty_resume::proof::{ensure_private_dir, write_private_atomic};
use crate::pty_resume::v2::types::{SessionMetadataV2, SessionStateV2};
use crate::pty_resume::SessionId;

const WAL_MAGIC: &[u8; 4] = b"MHCL";
const CATALOG_SCHEMA_VERSION: u32 = 2;
const AUTO_COMPACT_WAL_RECORDS: usize = 128;
const MAX_WAL_RECORD_BYTES: usize = 4 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Candidate returned in [`CatalogError::AmbiguousRef`] so CLI/TUI can prompt the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefCandidate {
    pub session_id: SessionId,
    pub name: Option<String>,
    pub host_name: String,
    pub state: SessionStateV2,
}

/// Errors produced by [`SessionCatalog`].
#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("catalog I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("catalog serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("session '{query}' not found")]
    NotFound { query: String },
    #[error("session reference '{query}' is ambiguous ({} matches)", candidates.len())]
    AmbiguousRef {
        query: String,
        candidates: Vec<RefCandidate>,
    },
    #[error("corrupt catalog snapshot: {0}")]
    CorruptSnapshot(String),
}

/// One catalog entry storing non-secret session metadata plus sync bookkeeping.
/// Local resume secrets are kept outside the JSON metadata in `secrets/<sid>.secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub meta: SessionMetadataV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_secret_ref: Option<String>,
    #[serde(default)]
    pub last_synced_ms: u64,
    #[serde(default)]
    pub locally_dirty: bool,
}

/// Filter criteria for [`SessionCatalog::list_filtered`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogFilter {
    pub host: Option<String>,
    pub tag: Option<String>,
    pub principal: Option<String>,
    pub include_exited: bool,
    pub only_detached: bool,
}

/// Summary returned by [`SessionCatalog::reconcile_remote`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub inserted: usize,
    pub updated: usize,
    pub skipped_stale: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CatalogSnapshot {
    version: u32,
    entries: BTreeMap<SessionId, CatalogEntry>,
}

impl Default for CatalogSnapshot {
    fn default() -> Self {
        Self {
            version: CATALOG_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WalOp {
    Upsert(Box<CatalogEntry>),
    Remove { session_id: SessionId },
}

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Crash-safe durable session catalog backed by `catalog.json`, `catalog.wal`,
/// and `catalog.lock`.
#[derive(Debug, Clone)]
pub struct SessionCatalog {
    root_dir: PathBuf,
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    lock_path: PathBuf,
    secrets_dir: PathBuf,
}

impl SessionCatalog {
    /// Open (or create) a session catalog rooted at `root_dir`.
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, CatalogError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_dir)?;
        let snapshot_path = root_dir.join("catalog.json");
        let wal_path = root_dir.join("catalog.wal");
        let lock_path = root_dir.join("catalog.lock");
        let secrets_dir = root_dir.join("secrets");

        let catalog = Self {
            root_dir,
            snapshot_path,
            wal_path,
            lock_path,
            secrets_dir,
        };
        // Touch lock file and validate existing storage under lock.
        let _guard = catalog.acquire_lock()?;
        let _ = catalog.load_locked()?;
        Ok(catalog)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn acquire_lock(&self) -> Result<FileLockGuard, CatalogError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)?;
        file.lock()?;
        Ok(FileLockGuard { file })
    }

    fn load_locked(&self) -> Result<(CatalogSnapshot, usize), CatalogError> {
        let mut snap = if self.snapshot_path.exists() {
            let raw = std::fs::read(&self.snapshot_path)?;
            if raw.is_empty() {
                CatalogSnapshot::default()
            } else {
                let parsed: CatalogSnapshot = serde_json::from_slice(&raw)
                    .map_err(|e| CatalogError::CorruptSnapshot(e.to_string()))?;
                if parsed.version != CATALOG_SCHEMA_VERSION {
                    return Err(CatalogError::CorruptSnapshot(format!(
                        "unsupported schema version {}",
                        parsed.version
                    )));
                }
                parsed
            }
        } else {
            CatalogSnapshot::default()
        };

        let mut wal_records = 0usize;
        if self.wal_path.exists() {
            let wal_bytes = std::fs::read(&self.wal_path)?;
            for op in decode_valid_wal_prefix(&wal_bytes) {
                wal_records += 1;
                apply_wal_op(&mut snap, op);
            }
        }

        Ok((snap, wal_records))
    }

    fn append_wal_ops_locked(&self, ops: &[WalOp]) -> Result<(), CatalogError> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.wal_path)?;

        // If a previous crash left a corrupt tail, truncate cleanly to the last valid boundary
        // before appending new records so future replays never stop before our newly committed ops!
        let mut existing = Vec::new();
        file.read_to_end(&mut existing)?;
        let valid_end = scan_valid_wal_end(&existing);
        if valid_end < existing.len() {
            file.set_len(valid_end as u64)?;
        }
        file.seek(SeekFrom::End(0))?;

        for op in ops {
            let encoded = encode_wal_record(op)?;
            file.write_all(&encoded)?;
        }
        file.sync_all()?;
        Ok(())
    }

    fn write_snapshot_and_reset_wal_locked(
        &self,
        snap: &CatalogSnapshot,
    ) -> Result<(), CatalogError> {
        let json = serde_json::to_vec_pretty(snap)?;
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .root_dir
            .join(format!(".catalog.json.{}.{seq}.tmp", std::process::id()));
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
            return Err(CatalogError::Io(e));
        }
        sync_parent_dir(&self.root_dir)?;

        // Truncate WAL after snapshot is durably renamed.
        let wal = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.wal_path)?;
        wal.sync_all()?;
        Ok(())
    }

    /// Insert or update a session record durably.
    pub fn upsert(
        &self,
        meta: SessionMetadataV2,
        synced_ms: u64,
    ) -> Result<CatalogEntry, CatalogError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        let existing_secret_ref = snap
            .entries
            .get(&meta.session_id)
            .and_then(|e| e.local_secret_ref.clone());
        let entry = CatalogEntry {
            meta,
            local_secret_ref: existing_secret_ref,
            last_synced_ms: synced_ms,
            locally_dirty: false,
        };
        let op = WalOp::Upsert(Box::new(entry.clone()));
        apply_wal_op(&mut snap, op.clone());
        if wal_records + 1 >= AUTO_COMPACT_WAL_RECORDS {
            self.write_snapshot_and_reset_wal_locked(&snap)?;
        } else {
            self.append_wal_ops_locked(&[op])?;
        }
        Ok(entry)
    }

    /// Fetch a session entry by exact [`SessionId`].
    pub fn get_by_id(&self, id: &SessionId) -> Result<Option<CatalogEntry>, CatalogError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        Ok(snap.entries.get(id).cloned())
    }

    /// Resolve a user-supplied reference (`<full-hex-id>`, `<hex-prefix>`,
    /// `<name>`, `<host>/<name-or-prefix>`, or `<host>#<name-or-prefix>`).
    /// Returns [`CatalogError::AmbiguousRef`] with structured candidates if multiple match.
    pub fn resolve_ref(&self, query: &str) -> Result<CatalogEntry, CatalogError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Err(CatalogError::NotFound {
                query: query.to_string(),
            });
        }
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;

        // 1. Exact 32-char hex SessionId.
        if let Ok(sid) = SessionId::from_hex(trimmed) {
            return snap.entries.get(&sid).cloned().ok_or_else(|| {
                CatalogError::NotFound {
                    query: trimmed.to_string(),
                }
            });
        }

        // 2. Host-qualified reference: `host/ref` or `host#ref`.
        if let Some((host_part, ref_part)) = split_host_ref(trimmed) {
            let scoped: Vec<&CatalogEntry> = snap
                .entries
                .values()
                .filter(|e| {
                    e.meta.host_name.eq_ignore_ascii_case(host_part)
                        || e.meta.host_agent_id.eq_ignore_ascii_case(host_part)
                })
                .collect();
            return resolve_within(trimmed, ref_part, &scoped);
        }

        // 3. Unscoped resolution across all entries.
        let all: Vec<&CatalogEntry> = snap.entries.values().collect();
        resolve_within(trimmed, trimmed, &all)
    }

    /// List entries matching `filter`, ordered newest-activity first.
    pub fn list_filtered(&self, filter: &CatalogFilter) -> Result<Vec<CatalogEntry>, CatalogError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        let mut out: Vec<CatalogEntry> = snap
            .entries
            .values()
            .filter(|e| {
                if !filter.include_exited && e.meta.state.is_terminal() {
                    return false;
                }
                if filter.only_detached && !e.meta.state.is_detached_like() {
                    return false;
                }
                if let Some(ref host) = filter.host
                    && !e.meta.host_name.eq_ignore_ascii_case(host)
                    && !e.meta.host_agent_id.eq_ignore_ascii_case(host)
                {
                    return false;
                }
                if let Some(ref tag) = filter.tag
                    && !e.meta.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
                {
                    return false;
                }
                if let Some(ref principal) = filter.principal
                    && e.meta.principal != *principal
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.meta
                .last_attached_ms
                .cmp(&a.meta.last_attached_ms)
                .then_with(|| b.meta.created_ms.cmp(&a.meta.created_ms))
        });
        Ok(out)
    }

    /// Remove a session entry and any associated local private resume secret.
    pub fn remove(&self, id: &SessionId) -> Result<bool, CatalogError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        let existed = snap.entries.contains_key(id);
        if existed {
            let op = WalOp::Remove { session_id: *id };
            apply_wal_op(&mut snap, op.clone());
            if wal_records + 1 >= AUTO_COMPACT_WAL_RECORDS {
                self.write_snapshot_and_reset_wal_locked(&snap)?;
            } else {
                self.append_wal_ops_locked(&[op])?;
            }
        }
        let secret_path = self.secret_path(id);
        match std::fs::remove_file(&secret_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CatalogError::Io(e)),
        }
        Ok(existed)
    }

    /// Reconcile remote host session metadata monotonically by `(revision, last_synced_ms)`.
    ///
    /// Never deletes local entries absent from `remote_records` and never regresses
    /// a session to an older `revision`.
    pub fn reconcile_remote(
        &self,
        remote_records: &[SessionMetadataV2],
        now_ms: u64,
    ) -> Result<ReconcileReport, CatalogError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        let mut report = ReconcileReport::default();
        let mut ops = Vec::new();

        for remote in remote_records {
            match snap.entries.get(&remote.session_id) {
                None => {
                    let entry = CatalogEntry {
                        meta: remote.clone(),
                        local_secret_ref: None,
                        last_synced_ms: now_ms,
                        locally_dirty: false,
                    };
                    ops.push(WalOp::Upsert(Box::new(entry)));
                    report.inserted += 1;
                }
                Some(local) => {
                    let merged_meta = if remote.revision > local.meta.revision {
                        Some(remote.clone())
                    } else if remote.revision == local.meta.revision
                        && now_ms >= local.last_synced_ms
                    {
                        // Never regress a locally terminal session back to live at equal revision.
                        if local.meta.state.is_terminal() && !remote.state.is_terminal() {
                            None
                        } else {
                            let recovered_reachability = local.meta.state
                                == SessionStateV2::Unreachable
                                && remote.state != SessionStateV2::Unreachable;
                            let terminal_progress =
                                !local.meta.state.is_terminal() && remote.state.is_terminal();
                            let activity_progress = remote.last_output_ms
                                > local.meta.last_output_ms
                                || remote.last_attached_ms > local.meta.last_attached_ms
                                || remote.s2c_head > local.meta.s2c_head;
                            let metadata_changed = (remote.cwd.is_some()
                                && remote.cwd != local.meta.cwd)
                                || (remote.fg_process.is_some()
                                    && remote.fg_process != local.meta.fg_process)
                                || (remote.fg_cmdline.is_some()
                                    && remote.fg_cmdline != local.meta.fg_cmdline)
                                || (remote.title.is_some() && remote.title != local.meta.title)
                                || (remote.state != local.meta.state
                                    && remote.state != SessionStateV2::Unreachable)
                                || remote.attached_clients != local.meta.attached_clients
                                || remote.watcher_clients != local.meta.watcher_clients;
                            if recovered_reachability
                                || terminal_progress
                                || activity_progress
                                || metadata_changed
                            {
                                let mut merged = remote.clone();
                                if merged.cwd.is_none() {
                                    merged.cwd = local.meta.cwd.clone();
                                }
                                if merged.fg_process.is_none() {
                                    merged.fg_process = local.meta.fg_process.clone();
                                }
                                if merged.fg_cmdline.is_none() {
                                    merged.fg_cmdline = local.meta.fg_cmdline.clone();
                                }
                                if merged.title.is_none() {
                                    merged.title = local.meta.title.clone();
                                }
                                merged.s2c_head = merged.s2c_head.max(local.meta.s2c_head);
                                merged.last_output_ms =
                                    merged.last_output_ms.max(local.meta.last_output_ms);
                                merged.last_attached_ms =
                                    merged.last_attached_ms.max(local.meta.last_attached_ms);
                                Some(merged)
                            } else {
                                None
                            }
                        }
                    } else {
                        None
                    };
                    if let Some(meta) = merged_meta {
                        let entry = CatalogEntry {
                            meta,
                            local_secret_ref: local.local_secret_ref.clone(),
                            last_synced_ms: now_ms,
                            locally_dirty: false,
                        };
                        ops.push(WalOp::Upsert(Box::new(entry)));
                        report.updated += 1;
                    } else {
                        report.skipped_stale += 1;
                    }
                }
            }
        }

        if !ops.is_empty() {
            for op in &ops {
                apply_wal_op(&mut snap, op.clone());
            }
            if wal_records + ops.len() >= AUTO_COMPACT_WAL_RECORDS {
                self.write_snapshot_and_reset_wal_locked(&snap)?;
            } else {
                self.append_wal_ops_locked(&ops)?;
            }
        }
        Ok(report)
    }

    /// Mark live sessions belonging to `host_agent_id` as [`SessionStateV2::Unreachable`]
    /// without deleting records or advancing `revision` (so subsequent authoritative
    /// remote sync reconciles cleanly).
    pub fn mark_unreachable(
        &self,
        host_agent_id: &str,
        now_ms: u64,
    ) -> Result<usize, CatalogError> {
        let _guard = self.acquire_lock()?;
        let (mut snap, wal_records) = self.load_locked()?;
        let mut ops = Vec::new();
        for entry in snap.entries.values() {
            if entry.meta.host_agent_id == host_agent_id && entry.meta.state.is_live() {
                let mut updated = entry.clone();
                updated.meta.state = SessionStateV2::Unreachable;
                updated.last_synced_ms = now_ms;
                ops.push(WalOp::Upsert(Box::new(updated)));
            }
        }
        let count = ops.len();
        if count > 0 {
            for op in &ops {
                apply_wal_op(&mut snap, op.clone());
            }
            if wal_records + count >= AUTO_COMPACT_WAL_RECORDS {
                self.write_snapshot_and_reset_wal_locked(&snap)?;
            } else {
                self.append_wal_ops_locked(&ops)?;
            }
        }
        Ok(count)
    }

    /// Rewrite `catalog.json` atomically and truncate `catalog.wal`.
    pub fn compact(&self) -> Result<(), CatalogError> {
        let _guard = self.acquire_lock()?;
        let (snap, _) = self.load_locked()?;
        self.write_snapshot_and_reset_wal_locked(&snap)
    }

    /// Persist a local client resume secret for `id` in an owner-only file
    /// (`0600` on Unix / protected owner-only DACL on Windows).
    pub fn put_resume_secret(
        &self,
        id: &SessionId,
        secret: &[u8; 32],
    ) -> Result<String, CatalogError> {
        let _guard = self.acquire_lock()?;
        ensure_private_dir(&self.secrets_dir)?;
        let secret_ref = format!("{}.secret", id.to_hex());
        let path = self.secrets_dir.join(&secret_ref);
        let hex_encoded = hex::encode(secret);
        write_private_atomic(&path, hex_encoded.as_bytes())?;

        let (mut snap, wal_records) = self.load_locked()?;
        if let Some(existing) = snap.entries.get(id) {
            let mut updated = existing.clone();
            updated.local_secret_ref = Some(secret_ref.clone());
            let op = WalOp::Upsert(Box::new(updated));
            apply_wal_op(&mut snap, op.clone());
            if wal_records + 1 >= AUTO_COMPACT_WAL_RECORDS {
                self.write_snapshot_and_reset_wal_locked(&snap)?;
            } else {
                self.append_wal_ops_locked(&[op])?;
            }
        }
        Ok(secret_ref)
    }

    /// Read the local client resume secret for `id`, if stored.
    pub fn get_resume_secret(&self, id: &SessionId) -> Result<Option<[u8; 32]>, CatalogError> {
        let _guard = self.acquire_lock()?;
        let path = self.secret_path(id);
        let raw = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CatalogError::Io(e)),
        };
        let s = std::str::from_utf8(&raw)
            .map_err(|e| CatalogError::CorruptSnapshot(format!("invalid secret utf8: {e}")))?
            .trim();
        let decoded = hex::decode(s)
            .map_err(|e| CatalogError::CorruptSnapshot(format!("invalid secret hex: {e}")))?;
        if decoded.len() != 32 {
            return Err(CatalogError::CorruptSnapshot(format!(
                "invalid secret length {}",
                decoded.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        Ok(Some(out))
    }

    fn secret_path(&self, id: &SessionId) -> PathBuf {
        self.secrets_dir.join(format!("{}.secret", id.to_hex()))
    }
}

fn split_host_ref(input: &str) -> Option<(&str, &str)> {
    let sep = input.find('/').or_else(|| input.find('#'))?;
    let host = input[..sep].trim();
    let rest = input[sep + 1..].trim();
    if host.is_empty() || rest.is_empty() {
        return None;
    }
    Some((host, rest))
}

fn resolve_within(
    original_query: &str,
    ref_part: &str,
    entries: &[&CatalogEntry],
) -> Result<CatalogEntry, CatalogError> {
    // 1. Exact full session_id inside scoped slice.
    if let Ok(sid) = SessionId::from_hex(ref_part) {
        if let Some(found) = entries.iter().find(|e| e.meta.session_id == sid) {
            return Ok((*found).clone());
        }
        return Err(CatalogError::NotFound {
            query: original_query.to_string(),
        });
    }

    // 2. Exact name match.
    let name_matches: Vec<&CatalogEntry> = entries
        .iter()
        .copied()
        .filter(|e| e.meta.name.as_deref() == Some(ref_part))
        .collect();
    if name_matches.len() == 1 {
        return Ok(name_matches[0].clone());
    }
    if name_matches.len() > 1 {
        return Err(CatalogError::AmbiguousRef {
            query: original_query.to_string(),
            candidates: to_candidates(&name_matches),
        });
    }

    // 3. Unique hex prefix (minimum 4 hex characters).
    let lower = ref_part.to_ascii_lowercase();
    if lower.len() >= 4 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        let prefix_matches: Vec<&CatalogEntry> = entries
            .iter()
            .copied()
            .filter(|e| e.meta.session_id.to_hex().starts_with(&lower))
            .collect();
        if prefix_matches.len() == 1 {
            return Ok(prefix_matches[0].clone());
        }
        if prefix_matches.len() > 1 {
            return Err(CatalogError::AmbiguousRef {
                query: original_query.to_string(),
                candidates: to_candidates(&prefix_matches),
            });
        }
    }

    Err(CatalogError::NotFound {
        query: original_query.to_string(),
    })
}

fn to_candidates(entries: &[&CatalogEntry]) -> Vec<RefCandidate> {
    entries
        .iter()
        .map(|e| RefCandidate {
            session_id: e.meta.session_id,
            name: e.meta.name.clone(),
            host_name: e.meta.host_name.clone(),
            state: e.meta.state,
        })
        .collect()
}

fn apply_wal_op(snap: &mut CatalogSnapshot, op: WalOp) {
    match op {
        WalOp::Upsert(entry) => {
            snap.entries.insert(entry.meta.session_id, *entry);
        }
        WalOp::Remove { session_id } => {
            snap.entries.remove(&session_id);
        }
    }
}

fn encode_wal_record(op: &WalOp) -> Result<Vec<u8>, CatalogError> {
    let payload = serde_json::to_vec(op)?;
    let hash = blake3::hash(&payload);
    let mut out = Vec::with_capacity(4 + 4 + 32 + payload.len());
    out.extend_from_slice(WAL_MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_valid_wal_prefix(raw: &[u8]) -> Vec<WalOp> {
    let mut ops = Vec::new();
    let mut offset = 0usize;
    while offset + 40 <= raw.len() {
        if &raw[offset..offset + 4] != WAL_MAGIC {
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
        let expected_hash = &raw[offset + 8..offset + 40];
        let payload = &raw[payload_start..payload_end];
        let actual_hash = blake3::hash(payload);
        if actual_hash.as_bytes() != expected_hash {
            break;
        }
        let Ok(op) = serde_json::from_slice::<WalOp>(payload) else {
            break;
        };
        ops.push(op);
        offset = payload_end;
    }
    ops
}

fn scan_valid_wal_end(raw: &[u8]) -> usize {
    let mut offset = 0usize;
    while offset + 40 <= raw.len() {
        if &raw[offset..offset + 4] != WAL_MAGIC {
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
        let expected_hash = &raw[offset + 8..offset + 40];
        let payload = &raw[payload_start..payload_end];
        if blake3::hash(payload).as_bytes() != expected_hash {
            break;
        }
        if serde_json::from_slice::<WalOp>(payload).is_err() {
            break;
        }
        offset = payload_end;
    }
    offset
}

fn sync_parent_dir(dir: &Path) -> Result<(), CatalogError> {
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty_resume::v2::types::{CarrierKind, PersistenceClass, SessionTtl};

    fn make_session(
        id: SessionId,
        name: Option<&str>,
        host: &str,
        state: SessionStateV2,
        revision: u64,
        ts: u64,
    ) -> SessionMetadataV2 {
        SessionMetadataV2 {
            session_id: id,
            name: name.map(str::to_string),
            tags: vec!["prod".into()],
            host_agent_id: format!("agent-{host}"),
            host_name: host.into(),
            org_id: "org-test".into(),
            principal: "alice".into(),
            run_as_user: "alice".into(),
            cwd: Some("/workspace".into()),
            fg_process: Some("claude".into()),
            fg_cmdline: None,
            shell_or_cmd: Some("/bin/zsh".into()),
            title: Some("work".into()),
            state,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: Some(CarrierKind::QuicV2),
            created_ms: ts,
            last_attached_ms: ts,
            last_detached_ms: if state.is_detached_like() {
                Some(ts)
            } else {
                None
            },
            last_output_ms: ts,
            ttl: SessionTtl::default(),
            expires_at_ms: Some(ts + 7 * 86_400 * 1_000),
            attached_clients: u32::from(state == SessionStateV2::Active),
            watcher_clients: 0,
            s2c_head: 2048,
            c2s_acked: 128,
            ring_bytes: 1024 * 1024,
            exit_status: None,
            revision,
            host_key_fp: "SHA256:hostkey".into(),
            open_request_id: None,
        }
    }

    #[test]
    fn catalog_crash_recovery_from_partial_and_corrupt_wal_tail() {
        let dir = tempfile::tempdir().unwrap();
        let cat = SessionCatalog::open(dir.path()).unwrap();

        let s1 = make_session(
            SessionId::generate(),
            Some("train"),
            "siat63",
            SessionStateV2::Detached,
            1,
            1_000,
        );
        let s2 = make_session(
            SessionId::generate(),
            Some("eval"),
            "siat63",
            SessionStateV2::Active,
            1,
            2_000,
        );
        cat.upsert(s1.clone(), 1_000).unwrap();
        cat.upsert(s2.clone(), 2_000).unwrap();

        // Simulate crash mid-append: write partial/corrupt garbage at tail of catalog.wal.
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(dir.path().join("catalog.wal"))
                .unwrap();
            f.write_all(b"MHCL\x00\x00\x00\x20corrupted-partial-record")
                .unwrap();
            f.sync_all().unwrap();
        }

        // Reopen catalog: committed records s1 and s2 survive intact!
        let cat2 = SessionCatalog::open(dir.path()).unwrap();
        assert_eq!(cat2.get_by_id(&s1.session_id).unwrap().unwrap().meta, s1);
        assert_eq!(cat2.get_by_id(&s2.session_id).unwrap().unwrap().meta, s2);

        // Next write heals corrupt tail and commits cleanly, followed by atomic compaction.
        let s3 = make_session(
            SessionId::generate(),
            Some("post-crash"),
            "houston",
            SessionStateV2::Detached,
            1,
            3_000,
        );
        cat2.upsert(s3.clone(), 3_000).unwrap();
        cat2.compact().unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join("catalog.wal"))
                .unwrap()
                .len(),
            0
        );

        let cat3 = SessionCatalog::open(dir.path()).unwrap();
        assert_eq!(cat3.get_by_id(&s1.session_id).unwrap().unwrap().meta, s1);
        assert_eq!(cat3.get_by_id(&s2.session_id).unwrap().unwrap().meta, s2);
        assert_eq!(cat3.get_by_id(&s3.session_id).unwrap().unwrap().meta, s3);
    }

    #[test]
    fn catalog_ref_resolution_and_host_disambiguation() {
        let dir = tempfile::tempdir().unwrap();
        let cat = SessionCatalog::open(dir.path()).unwrap();

        let id1 = SessionId([
            0xaa, 0xbb, 0xcc, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        let id2 = SessionId([
            0xaa, 0xbb, 0xcc, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]);
        cat.upsert(
            make_session(id1, Some("agent"), "siat63", SessionStateV2::Detached, 1, 100),
            100,
        )
        .unwrap();
        cat.upsert(
            make_session(id2, Some("agent"), "houston", SessionStateV2::Detached, 1, 200),
            200,
        )
        .unwrap();

        // Exact ID works.
        assert_eq!(cat.resolve_ref(&id1.to_hex()).unwrap().meta.session_id, id1);

        // Ambiguous name returns structured candidates.
        let err = cat.resolve_ref("agent").unwrap_err();
        assert!(matches!(err, CatalogError::AmbiguousRef { ref candidates, .. } if candidates.len() == 2));

        // Ambiguous shared hex prefix `aabbcc` returns structured candidates.
        let err2 = cat.resolve_ref("aabbcc").unwrap_err();
        assert!(matches!(err2, CatalogError::AmbiguousRef { ref candidates, .. } if candidates.len() == 2));

        // Unique prefix `aabbcc01` resolves cleanly.
        assert_eq!(cat.resolve_ref("aabbcc01").unwrap().meta.session_id, id1);

        // Host-qualified `houston/agent` and `siat63#agent` disambiguate cleanly!
        assert_eq!(
            cat.resolve_ref("houston/agent").unwrap().meta.session_id,
            id2
        );
        assert_eq!(
            cat.resolve_ref("siat63#agent").unwrap().meta.session_id,
            id1
        );
    }

    #[test]
    fn catalog_monotonic_reconciliation_unreachable_and_private_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let cat = SessionCatalog::open(dir.path()).unwrap();

        let id = SessionId::generate();
        let v2 = make_session(id, Some("dev"), "siat63", SessionStateV2::Active, 2, 2_000);
        cat.upsert(v2.clone(), 2_000).unwrap();

        // Store and load local 0600 resume secret.
        let secret = [0x42u8; 32];
        cat.put_resume_secret(&id, &secret).unwrap();
        assert_eq!(cat.get_resume_secret(&id).unwrap(), Some(secret));

        // Stale remote (revision 1) is rejected; local revision 2 stays intact.
        let v1_stale = make_session(id, Some("old"), "siat63", SessionStateV2::Detached, 1, 1_000);
        let rep1 = cat.reconcile_remote(&[v1_stale], 3_000).unwrap();
        assert_eq!(rep1.skipped_stale, 1);
        assert_eq!(cat.get_by_id(&id).unwrap().unwrap().meta.revision, 2);

        // Mark host unreachable without deleting record or losing secret.
        assert_eq!(cat.mark_unreachable("agent-siat63", 4_000).unwrap(), 1);
        assert_eq!(
            cat.get_by_id(&id).unwrap().unwrap().meta.state,
            SessionStateV2::Unreachable
        );

        // Host returns online with same revision 2 -> reconciles back to Active seamlessly!
        let rep2 = cat.reconcile_remote(&[v2], 5_000).unwrap();
        assert_eq!(rep2.updated, 1);
        assert_eq!(
            cat.get_by_id(&id).unwrap().unwrap().meta.state,
            SessionStateV2::Active
        );

        // Newer revision 3 updates metadata and preserves local_secret_ref.
        let v3 = make_session(id, Some("renamed"), "siat63", SessionStateV2::Detached, 3, 6_000);
        let rep3 = cat.reconcile_remote(&[v3], 6_000).unwrap();
        assert_eq!(rep3.updated, 1);
        let got = cat.get_by_id(&id).unwrap().unwrap();
        assert_eq!(got.meta.name.as_deref(), Some("renamed"));
        assert!(got.local_secret_ref.is_some());
        assert_eq!(cat.get_resume_secret(&id).unwrap(), Some(secret));

        // Remove cleans up both catalog entry and secret file.
        assert!(cat.remove(&id).unwrap());
        assert!(cat.get_resume_secret(&id).unwrap().is_none());
    }

    #[test]
    fn catalog_concurrent_file_lock_safety() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let _ = SessionCatalog::open(&root).unwrap();

        let mut handles = Vec::new();
        for t in 0..4u8 {
            let p = root.clone();
            handles.push(std::thread::spawn(move || {
                let cat = SessionCatalog::open(&p).unwrap();
                for i in 0..10u64 {
                    let s = make_session(
                        SessionId::generate(),
                        Some(&format!("t{t}-s{i}")),
                        "box",
                        SessionStateV2::Detached,
                        1,
                        1000 + i,
                    );
                    cat.upsert(s, 1000 + i).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let cat = SessionCatalog::open(&root).unwrap();
        let all = cat.list_filtered(&CatalogFilter::default()).unwrap();
        assert_eq!(all.len(), 40);
    }

    #[test]
    fn catalog_equal_revision_metadata_updates_merge_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let cat = SessionCatalog::open(dir.path()).unwrap();

        let id = SessionId::generate();
        let mut initial = make_session(id, Some("worker"), "siat63", SessionStateV2::Detached, 2, 2_000);
        initial.cwd = None;
        initial.fg_process = None;
        initial.fg_cmdline = None;
        initial.title = None;
        cat.upsert(initial.clone(), 2_000).unwrap();

        // Equal-revision metadata-only refresh carrying live CWD/foreground/title/state MUST merge.
        let mut fresh = initial.clone();
        fresh.cwd = Some("/tmp".into());
        fresh.fg_process = Some("sleep".into());
        fresh.fg_cmdline = Some("sleep 60".into());
        fresh.title = Some("running sleep".into());
        fresh.state = SessionStateV2::Active;
        fresh.attached_clients = 1;

        let rep = cat.reconcile_remote(&[fresh.clone()], 3_000).unwrap();
        assert_eq!(rep.updated, 1);
        assert_eq!(rep.skipped_stale, 0);

        let stored = cat.get_by_id(&id).unwrap().unwrap().meta;
        assert_eq!(stored.cwd.as_deref(), Some("/tmp"));
        assert_eq!(stored.fg_process.as_deref(), Some("sleep"));
        assert_eq!(stored.fg_cmdline.as_deref(), Some("sleep 60"));
        assert_eq!(stored.title.as_deref(), Some("running sleep"));
        assert_eq!(stored.state, SessionStateV2::Active);
        assert_eq!(stored.attached_clients, 1);

        // Equal-revision refresh with missing optional fields preserves existing CWD/foreground
        // while still accepting a live state transition (Active -> Detached).
        let mut partial = fresh.clone();
        partial.cwd = None;
        partial.fg_process = None;
        partial.state = SessionStateV2::Detached;
        partial.attached_clients = 0;

        let rep2 = cat.reconcile_remote(&[partial], 4_000).unwrap();
        assert_eq!(rep2.updated, 1);
        let stored2 = cat.get_by_id(&id).unwrap().unwrap().meta;
        assert_eq!(stored2.cwd.as_deref(), Some("/tmp"));
        assert_eq!(stored2.fg_process.as_deref(), Some("sleep"));
        assert_eq!(stored2.state, SessionStateV2::Detached);

        // Terminal state must never regress back to live at equal revision.
        let mut exited = stored2.clone();
        exited.state = SessionStateV2::Exited;
        assert_eq!(cat.reconcile_remote(&[exited], 5_000).unwrap().updated, 1);

        let mut live_stale = stored2;
        live_stale.state = SessionStateV2::Active;
        let rep3 = cat.reconcile_remote(&[live_stale], 6_000).unwrap();
        assert_eq!(rep3.skipped_stale, 1);
        assert_eq!(
            cat.get_by_id(&id).unwrap().unwrap().meta.state,
            SessionStateV2::Exited
        );
    }
}
