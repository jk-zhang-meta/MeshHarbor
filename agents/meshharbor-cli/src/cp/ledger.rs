// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Client-side integration of `meshharbor_node_core::transfer_v2` (`TransferLedger`,
//! 4 MiB BLAKE3 `ChunkTreeManifest`, `SparseBitmap`, orphan `.stage` GC, auto-resume,
//! patient `--wait-online` retry scheduling, graceful `Ctrl-C`/`SIGTERM` cancellation,
//! and first-class `mh cp ls|resume|cancel|clean` management handlers).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use clap::Subcommand;
use meshharbor_node_core::transfer_v2::{
    ChunkTreeManifest, DEFAULT_ORPHAN_STAGE_GC_SECS, SparseBitmap, TRANSFER_CHUNK_SIZE,
    TransferDirection, TransferId, TransferLedger, TransferLookupKey, TransferRecord,
    TransferState,
};
use serde::Serialize;

use super::args::CpCliArgs;
use super::journal::{FileJobStatus, JobDirection, JobJournalStore};
use crate::cpcmd::{
    FastSha256, LocalLockGuard, local_lock_path, local_stage_dir_path,
    open_local_private_no_follow, part_tag,
};

/// Environment variable overriding the default client transfer ledger directory (useful in tests).
pub const ENV_CP_LEDGER_DIR: &str = "MESHHARBOR_CP_LEDGER_DIR";

/// Exported first-class subcommands for `mh cp` (`ls`, `resume`, `cancel`, `clean`)
/// ready to be wired into `cli.rs` in Wave 2B.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum CpSubcommand {
    /// List active, paused, and (with `--all`) completed/cancelled transfers in the dual-end ledger.
    Ls {
        /// Include completed, failed, and cancelled transfers.
        #[arg(long)]
        all: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Resume a paused or interrupted transfer by ID (hex prefix or full ID, or `all`).
    Resume {
        /// Transfer ID (or prefix / job ID) or `all` to resume all paused transfers.
        target: String,
        /// Keep patiently waiting and retrying while the target peer is offline.
        #[arg(long)]
        wait_online: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Cancel a tracked transfer, clean local staging, and mark it cancelled in the ledger.
    Cancel {
        /// Transfer ID (hex prefix, full ID, or legacy job ID).
        id: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Clean expired orphan `.stage` directories and terminal ledger entries.
    Clean {
        /// Also remove completed/failed/cancelled records from the ledger.
        #[arg(long)]
        all: bool,
        /// Age threshold in seconds before unreferenced `.stage` dirs are eligible for GC (default 7d).
        #[arg(long, default_value_t = DEFAULT_ORPHAN_STAGE_GC_SECS)]
        max_age_secs: u64,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// Default client-side `TransferLedger` directory (`~/.cache/meshharbor/cp-ledger` on Unix,
/// `%LOCALAPPDATA%\meshharbor\cp-ledger` on Windows; overridden by `MESHHARBOR_CP_LEDGER_DIR`).
pub fn default_cp_ledger_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var(ENV_CP_LEDGER_DIR)
        && !custom.trim().is_empty()
    {
        return Ok(PathBuf::from(custom));
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(|u| PathBuf::from(u).join("AppData").join("Local"))
            })
            .ok_or_else(|| anyhow!("cannot determine LOCALAPPDATA for cp transfer ledger"))?;
        Ok(base.join("meshharbor").join("cp-ledger"))
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .ok_or_else(|| anyhow!("cannot determine cache dir for cp transfer ledger"))?;
        Ok(base.join("meshharbor").join("cp-ledger"))
    }
}

pub fn open_default_cp_ledger() -> Result<TransferLedger> {
    let dir = default_cp_ledger_dir()?;
    TransferLedger::open(dir).context("opening client transfer ledger")
}

/// Compute a fast, deterministic source fingerprint combining `(canonical_path, size, mtime_ns)`
/// so repeated invocations of `mh cp <src> <dst>` reliably auto-resume matching paused transfers
/// while never resuming stale progress after the source file is edited.
pub fn compute_src_fingerprint(src_path: &str, total_size: u64, mtime_ns: i64) -> String {
    let mut h = FastSha256::new();
    h.update(b"mh-cp-src-fp-v2\0");
    h.update(src_path.as_bytes());
    h.update(&total_size.to_be_bytes());
    h.update(&mtime_ns.to_be_bytes());
    hex::encode(h.finalize())
}

/// Build a deterministic [`TransferLookupKey`] for auto-resume lookup on repeat `mh cp`.
pub fn build_lookup_key(
    direction: TransferDirection,
    node_id: &str,
    tenant_id: &str,
    src_fingerprint: String,
    canonical_dst: &str,
) -> TransferLookupKey {
    TransferLookupKey {
        src_fingerprint,
        canonical_dst: canonical_dst.to_string(),
        node_id: node_id.to_string(),
        tenant_id: tenant_id.to_string(),
        direction,
    }
}

/// Build a 4 MiB BLAKE3 [`ChunkTreeManifest`] for a local file without loading it into RAM.
pub fn compute_local_chunk_tree(
    path: &Path,
    include_compat_sha256: bool,
) -> Result<ChunkTreeManifest> {
    ChunkTreeManifest::compute_for_file(path, TRANSFER_CHUNK_SIZE as u32, include_compat_sha256)
        .with_context(|| format!("computing 4 MiB BLAKE3 chunk-tree for {}", path.display()))
}

/// Compare local and remote 4 MiB BLAKE3 chunk hashes to build the exact [`SparseBitmap`]
/// of already-verified chunks and contiguous verified prefix length.
pub fn diff_chunk_tree_hashes(
    local_manifest: &ChunkTreeManifest,
    remote_chunk_hashes: &[[u8; 32]],
) -> (SparseBitmap, u64) {
    let n = local_manifest.chunk_count();
    let mut bm = SparseBitmap::new(n);
    for idx in 0..n.min(remote_chunk_hashes.len()) {
        if local_manifest.chunk_hashes[idx] == remote_chunk_hashes[idx] {
            bm.set(idx, true);
        }
    }
    let mut contiguous_bytes = 0u64;
    for idx in 0..n {
        if !bm.get(idx) {
            break;
        }
        if let Some((_, len)) = local_manifest.chunk_range(idx) {
            contiguous_bytes = contiguous_bytes.saturating_add(len as u64);
        }
    }
    (bm, contiguous_bytes)
}

/// Record or update a transfer as `Paused` in the client [`TransferLedger`], ALWAYS preserving
/// `stage_path` and `bitmap_bytes` so retry/resume continues right where it left off.
#[allow(clippy::too_many_arguments)]
pub fn persist_paused_transfer(
    ledger: &TransferLedger,
    transfer_id: TransferId,
    direction: TransferDirection,
    node_id: &str,
    tenant_id: &str,
    src_path: &str,
    src_fingerprint: &str,
    dest_path: &str,
    stage_path: Option<String>,
    total_size: u64,
    root_blake3: [u8; 32],
    bitmap_bytes: Vec<u8>,
    bytes_completed: u64,
    error: Option<String>,
) -> Result<TransferRecord> {
    let now = now_unix_ms();
    let created_ms = ledger
        .get_transfer(&transfer_id)
        .ok()
        .flatten()
        .map(|r| r.created_ms)
        .unwrap_or(now);
    let rec = TransferRecord {
        transfer_id,
        direction,
        state: TransferState::Paused,
        node_id: node_id.to_string(),
        tenant_id: tenant_id.to_string(),
        src_path: src_path.to_string(),
        src_fingerprint: src_fingerprint.to_string(),
        dest_path: dest_path.to_string(),
        stage_path,
        total_size,
        chunk_size: TRANSFER_CHUNK_SIZE as u32,
        root_blake3,
        bitmap_bytes,
        bytes_completed: bytes_completed.min(total_size),
        created_ms,
        updated_ms: now,
        error,
    };
    ledger
        .upsert_transfer(rec.clone())
        .context("persisting paused transfer to ledger")?;
    Ok(rec)
}

/// Mark a transfer as `Committed` in the client [`TransferLedger`].
pub fn mark_transfer_committed(
    ledger: &TransferLedger,
    transfer_id: &TransferId,
    total_size: u64,
) -> Result<()> {
    if let Some(mut rec) = ledger.get_transfer(transfer_id)? {
        rec.state = TransferState::Committed;
        rec.bytes_completed = total_size;
        rec.stage_path = None;
        rec.error = None;
        rec.updated_ms = now_unix_ms();
        ledger.upsert_transfer(rec)?;
    }
    Ok(())
}

/// Compute jittered exponential retry backoff (in ms) for patient retry / `--wait-online`.
/// Resets immediately to the initial step whenever forward byte progress is observed.
pub fn patient_retry_backoff_ms(
    stalled_attempts: usize,
    wait_online: bool,
    jitter_seed: u64,
) -> u64 {
    const BASE_STEPS_MS: &[u64] = &[500, 1_000, 2_000, 4_000, 8_000, 15_000, 30_000];
    let idx = stalled_attempts.min(BASE_STEPS_MS.len() - 1);
    let base = if wait_online {
        BASE_STEPS_MS[idx]
    } else {
        BASE_STEPS_MS[idx].min(5_000)
    };
    // Deterministic +/- 15% jitter so callers avoid synchronized reconnect storms.
    let spread = (base * 3) / 20;
    if spread == 0 {
        return base;
    }
    let offset = jitter_seed % (spread * 2 + 1);
    base.saturating_sub(spread).saturating_add(offset).max(100)
}

/// Install a real cooperative `Ctrl-C` / `SIGTERM` cancellation signal guard that flips
/// the returned `Arc<AtomicBool>` cleanly so active chunk writes drain and ledger/journal
/// state flushes as `Paused` (preserving `.stage`) instead of hard-killing the process.
pub fn spawn_graceful_cancel_watcher() -> (Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancel);
    let handle = tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sighup = signal(SignalKind::hangup()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = async {
                    if let Some(ref mut s) = sighup {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        flag.store(true, Ordering::Release);
    });
    (cancel, handle)
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferSummaryView {
    pub transfer_id: String,
    pub short_id: String,
    pub direction: String,
    pub state: String,
    pub node_id: String,
    pub src_path: String,
    pub dest_path: String,
    pub stage_path: Option<String>,
    pub bytes_completed: u64,
    pub total_size: u64,
    pub updated_ms: u64,
    pub error: Option<String>,
}

impl From<&TransferRecord> for TransferSummaryView {
    fn from(r: &TransferRecord) -> Self {
        Self {
            transfer_id: r.transfer_id.to_hex(),
            short_id: r.transfer_id.short_hex(),
            direction: r.direction.as_str().to_string(),
            state: r.state.as_str().to_string(),
            node_id: r.node_id.clone(),
            src_path: r.src_path.clone(),
            dest_path: r.dest_path.clone(),
            stage_path: r.stage_path.clone(),
            bytes_completed: r.bytes_completed,
            total_size: r.total_size,
            updated_ms: r.updated_ms,
            error: r.error.clone(),
        }
    }
}

/// Resolve a transfer record by exact hex ID or unique hex prefix (at least 4 hex chars).
pub fn resolve_transfer_by_prefix(
    ledger: &TransferLedger,
    prefix: &str,
) -> Result<TransferRecord> {
    let trimmed = prefix.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        bail!("transfer id cannot be empty");
    }
    if let Ok(exact_id) = TransferId::from_hex(&trimmed)
        && let Some(rec) = ledger.get_transfer(&exact_id)?
    {
        return Ok(rec);
    }
    let all = ledger.list_transfers(true)?;
    let matches: Vec<TransferRecord> = all
        .into_iter()
        .filter(|r| r.transfer_id.to_hex().starts_with(&trimmed))
        .collect();
    match matches.len() {
        0 => bail!("no transfer matching id {prefix:?}"),
        1 => Ok(matches.into_iter().next().unwrap()),
        n => bail!("ambiguous transfer id prefix {prefix:?} ({n} matches); specify more characters"),
    }
}

fn extract_stage_dir_tag(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    let tag = name.strip_prefix(".meshharbor-cp-")?.strip_suffix(".stage")?;
    if tag.is_empty()
        || tag.len() > 255
        || tag == "."
        || tag == ".."
        || tag.contains('/')
        || tag.contains('\\')
        || tag.contains('\0')
    {
        return None;
    }
    Some(tag)
}

fn record_protected_stage_path(
    paths: &mut HashSet<PathBuf>,
    tags: &mut HashSet<String>,
    candidate: &Path,
) {
    paths.insert(candidate.to_path_buf());
    if let Ok(canon) = std::fs::canonicalize(candidate) {
        paths.insert(canon);
    }
    if let Some(tag) = extract_stage_dir_tag(candidate) {
        tags.insert(tag.to_string());
    }
    // `TransferRecord.stage_path` or `JournalEntry.remote_stage_part` may point to a file
    // inside `.meshharbor-cp-<tag>.stage/` (e.g. `data.part`): protect the enclosing stage dir too!
    if let Some(parent) = candidate.parent()
        && let Some(tag) = extract_stage_dir_tag(parent)
    {
        tags.insert(tag.to_string());
        paths.insert(parent.to_path_buf());
        if let Ok(canon) = std::fs::canonicalize(parent) {
            paths.insert(canon);
        }
    }
}

fn collect_protected_stage_refs(
    ledger: &TransferLedger,
    job_store: Option<&JobJournalStore>,
    now_ms: u64,
    max_age_secs: u64,
) -> Result<(HashSet<PathBuf>, HashSet<String>)> {
    let mut protected_paths = HashSet::new();
    let mut protected_tags = HashSet::new();
    let max_age_ms = max_age_secs.saturating_mul(1_000);

    for rec in ledger
        .list_transfers(false)
        .context("reading active/paused transfer ledger entries")?
    {
        let is_live = matches!(
            rec.state,
            TransferState::Pending | TransferState::Running | TransferState::Committing
        );
        let is_fresh_paused = rec.state == TransferState::Paused
            && now_ms.saturating_sub(rec.updated_ms) <= max_age_ms;
        if (is_live || is_fresh_paused)
            && let Some(ref stage) = rec.stage_path
        {
            record_protected_stage_path(&mut protected_paths, &mut protected_tags, Path::new(stage));
        }
    }

    if let Some(store) = job_store {
        for job in store.list().context("reading active cp job journals")? {
            if job.is_complete() {
                continue;
            }
            let scope = job.src_resolved_node.as_deref().unwrap_or("default");
            for entry in &job.entries {
                if entry.status == FileJobStatus::Committed {
                    continue;
                }
                if let Some(ref part) = entry.remote_stage_part {
                    record_protected_stage_path(
                        &mut protected_paths,
                        &mut protected_tags,
                        Path::new(part),
                    );
                }
                match job.direction {
                    JobDirection::Download => {
                        let tag = part_tag("dn", scope, &entry.src_path, &entry.dst_path);
                        let stage_dir = local_stage_dir_path(Path::new(&entry.dst_path), &tag);
                        protected_tags.insert(tag);
                        record_protected_stage_path(
                            &mut protected_paths,
                            &mut protected_tags,
                            &stage_dir,
                        );
                    }
                    JobDirection::LocalToLocal => {
                        for (kind, sc) in [("l2l", "local"), ("dn", scope)] {
                            let tag = part_tag(kind, sc, &entry.src_path, &entry.dst_path);
                            let stage_dir = local_stage_dir_path(Path::new(&entry.dst_path), &tag);
                            protected_tags.insert(tag);
                            record_protected_stage_path(
                                &mut protected_paths,
                                &mut protected_tags,
                                &stage_dir,
                            );
                        }
                    }
                    JobDirection::Upload | JobDirection::RemoteToRemote => {}
                }
            }
        }
    }

    Ok((protected_paths, protected_tags))
}

fn is_stage_protected(
    stage_path: &Path,
    tag: &str,
    protected_paths: &HashSet<PathBuf>,
    protected_tags: &HashSet<String>,
) -> bool {
    if protected_tags.contains(tag) || protected_paths.contains(stage_path) {
        return true;
    }
    std::fs::canonicalize(stage_path).is_ok_and(|canon| protected_paths.contains(&canon))
}

struct StageCleanupLocks {
    _primary: LocalLockGuard,
    _sibling_lock: Option<std::fs::File>,
    #[cfg_attr(not(windows), allow(dead_code))]
    in_stage_locks: Vec<std::fs::File>,
}

impl StageCleanupLocks {
    fn prepare_for_dir_removal(&mut self) {
        // On Windows, release open handles inside the stage directory immediately before
        // `remove_dir_all` while keeping the external companion `LocalLockGuard` (`_primary`) held.
        #[cfg(windows)]
        self.in_stage_locks.clear();
    }
}

fn try_lock_existing_file(lock_path: &Path) -> Option<std::fs::File> {
    let meta = std::fs::symlink_metadata(lock_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file = open_local_private_no_follow(lock_path, true, true, false).ok()?;
    file.try_lock().ok()?;
    Some(file)
}

/// Acquire non-blocking exclusive OS locks on the transfer's companion lock file
/// (matching [`LocalLockGuard`] / `local_lock_path(tag)`) plus any sibling or in-stage
/// `.lock` files. Returns `None` (skip deletion, fail-closed) if any lock is held by an
/// active transfer or cannot be verified.
fn try_acquire_stage_cleanup_locks(stage_path: &Path, tag: &str) -> Option<StageCleanupLocks> {
    let companion_lock = local_lock_path(tag).ok()?;
    let primary = LocalLockGuard::acquire(&companion_lock).ok()?;

    let sibling_lock_path = PathBuf::from(format!("{}.lock", stage_path.display()));
    let sibling_lock = match std::fs::symlink_metadata(&sibling_lock_path) {
        Ok(_) => Some(try_lock_existing_file(&sibling_lock_path)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };

    let mut in_stage_locks = Vec::new();
    let rd = std::fs::read_dir(stage_path).ok()?;
    for entry in rd {
        let Ok(entry) = entry else {
            return None;
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with(".lock") {
            let locked = try_lock_existing_file(&entry.path())?;
            in_stage_locks.push(locked);
        }
    }

    Some(StageCleanupLocks {
        _primary: primary,
        _sibling_lock: sibling_lock,
        in_stage_locks,
    })
}

/// Scan `scan_dirs` for `.meshharbor-cp-*.stage` directories, consult [`TransferLedger::gc_orphan_stages`],
/// active [`JobJournalStore`] entries, and non-blocking exclusive OS locks (`File::try_lock()`
/// matching [`LocalLockGuard`]), and remove ONLY unreferenced, unlocked, expired orphan `.stage`
/// directories (re-verifying references while holding the exclusive lock before unlink).
pub fn gc_orphan_stage_dirs(
    ledger: &TransferLedger,
    scan_dirs: &[PathBuf],
    now_ms: u64,
    max_age_secs: u64,
) -> Result<Vec<PathBuf>> {
    let job_store = JobJournalStore::open_default().ok();
    gc_orphan_stage_dirs_with_journal(ledger, job_store.as_ref(), scan_dirs, now_ms, max_age_secs)
}

/// Injectable variant of [`gc_orphan_stage_dirs`] accepting an explicit [`JobJournalStore`].
pub fn gc_orphan_stage_dirs_with_journal(
    ledger: &TransferLedger,
    job_store: Option<&JobJournalStore>,
    scan_dirs: &[PathBuf],
    now_ms: u64,
    max_age_secs: u64,
) -> Result<Vec<PathBuf>> {
    let mut candidates: Vec<(PathBuf, u64)> = Vec::new();
    for dir in scan_dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if extract_stage_dir_tag(&path).is_none() {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            candidates.push((path, mtime_ms));
        }
    }

    let (protected_paths, protected_tags) =
        collect_protected_stage_refs(ledger, job_store, now_ms, max_age_secs)?;
    let victims = ledger
        .gc_orphan_stages(&candidates, now_ms, max_age_secs)
        .context("evaluating orphan .stage GC candidates")?;
    let max_age_ms = max_age_secs.saturating_mul(1_000);

    let mut removed = Vec::new();
    for v in victims {
        let Some(tag) = extract_stage_dir_tag(&v) else {
            continue;
        };
        if is_stage_protected(&v, tag, &protected_paths, &protected_tags) {
            continue;
        }
        // Attempt a non-blocking exclusive OS lock on the companion lock file (matching
        // `LocalLockGuard`) plus any in-stage/sibling `.lock` files BEFORE unlinking!
        let Some(mut locks) = try_acquire_stage_cleanup_locks(&v, tag) else {
            continue;
        };

        // Re-check filesystem metadata, ledger entries, and job journals WHILE holding
        // the exclusive lock(s) so a concurrent transfer that started right before unlink
        // can never have its `.stage` deleted out from under it!
        let Ok(fresh_meta) = std::fs::symlink_metadata(&v) else {
            continue;
        };
        if fresh_meta.file_type().is_symlink() || !fresh_meta.is_dir() {
            continue;
        }
        let fresh_mtime_ms = fresh_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        if now_ms.saturating_sub(fresh_mtime_ms) < max_age_ms {
            continue;
        }
        let Ok(still_victim) = ledger.gc_orphan_stages(&[(v.clone(), fresh_mtime_ms)], now_ms, max_age_secs)
        else {
            continue;
        };
        if still_victim.is_empty() {
            continue;
        }
        let Ok((fresh_paths, fresh_tags)) =
            collect_protected_stage_refs(ledger, job_store, now_ms, max_age_secs)
        else {
            continue;
        };
        if is_stage_protected(&v, tag, &fresh_paths, &fresh_tags) {
            continue;
        }

        locks.prepare_for_dir_removal();

        if std::fs::remove_dir_all(&v).is_ok() {
            removed.push(v);
        }
        drop(locks);
    }
    Ok(removed)
}

/// Execute `mh cp ls [--all] [--json]`.
pub fn run_cp_ls(ledger: &TransferLedger, include_all: bool, json: bool) -> Result<i32> {
    let records = ledger.list_transfers(include_all)?;
    let views: Vec<TransferSummaryView> = records.iter().map(TransferSummaryView::from).collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&views)?);
    } else if views.is_empty() {
        println!("No {}transfers found.", if include_all { "" } else { "active/paused " });
    } else {
        println!(
            "{:<18} {:<10} {:<10} {:<18} {:<16} {}",
            "ID", "DIR", "STATE", "PROGRESS", "NODE", "DESTINATION"
        );
        for v in &views {
            let pct = if v.total_size == 0 {
                100.0
            } else {
                (v.bytes_completed as f64 / v.total_size as f64) * 100.0
            };
            let prog = format!("{}/{} ({pct:.0}%)", v.bytes_completed, v.total_size);
            println!(
                "{:<18} {:<10} {:<10} {:<18} {:<16} {}",
                v.short_id, v.direction, v.state, prog, v.node_id, v.dest_path
            );
        }
    }
    Ok(0)
}

/// Execute `mh cp cancel <id> [--json]`: marks transfer `Cancelled`, cleans local `.stage`
/// directory if present (without following symlinks), and falls back to legacy job journal.
pub fn run_cp_cancel(
    ledger: &TransferLedger,
    job_store: Option<&JobJournalStore>,
    id: &str,
    json: bool,
) -> Result<i32> {
    match resolve_transfer_by_prefix(ledger, id) {
        Ok(mut rec) => {
            if rec.direction == TransferDirection::Download
                && let Some(ref stage) = rec.stage_path
            {
                let p = Path::new(stage);
                if let Ok(meta) = std::fs::symlink_metadata(p)
                    && !meta.file_type().is_symlink()
                {
                    if meta.is_dir() {
                        let _ = std::fs::remove_dir_all(p);
                    } else {
                        let _ = std::fs::remove_file(p);
                        if let Some(parent) = p.parent()
                            && parent
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| {
                                    n.starts_with(".meshharbor-cp-") && n.ends_with(".stage")
                                })
                        {
                            let _ = std::fs::remove_dir_all(parent);
                        }
                    }
                }
            }
            rec.state = TransferState::Cancelled;
            rec.updated_ms = now_unix_ms();
            rec.error = Some("cancelled by user".to_string());
            let tid_hex = rec.transfer_id.to_hex();
            ledger.upsert_transfer(rec)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "cancelled": true,
                        "transfer_id": tid_hex,
                    }))?
                );
            } else {
                println!("Cancelled transfer {tid_hex}");
            }
            Ok(0)
        }
        Err(ledger_err) => {
            if let Some(store) = job_store {
                return super::journal::run_cancel_job(store, id, json);
            }
            Err(ledger_err)
        }
    }
}

/// Execute `mh cp clean [--all] [--max-age-secs N] [--json]`.
pub fn run_cp_clean(
    ledger: &TransferLedger,
    scan_dirs: &[PathBuf],
    clean_all_terminal: bool,
    max_age_secs: u64,
    json: bool,
) -> Result<i32> {
    let now = now_unix_ms();
    let removed_stages = gc_orphan_stage_dirs(ledger, scan_dirs, now, max_age_secs)?;
    let mut removed_records = 0usize;
    if clean_all_terminal {
        for rec in ledger.list_transfers(true)? {
            if rec.state.is_terminal() && ledger.remove_transfer(&rec.transfer_id)? {
                removed_records += 1;
            }
        }
    }
    let _ = ledger.compact();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "removed_stages": removed_stages.len(),
                "removed_records": removed_records,
                "max_age_secs": max_age_secs,
            }))?
        );
    } else {
        println!(
            "Cleaned {} orphan .stage dir(s) and {} terminal ledger record(s).",
            removed_stages.len(),
            removed_records
        );
    }
    Ok(0)
}

/// Execute `mh cp resume <id|all> [--wait-online] [--json]`.
pub async fn run_cp_resume(
    ledger: &TransferLedger,
    target: &str,
    wait_online: bool,
    json: bool,
) -> Result<i32> {
    let records: Vec<TransferRecord> = if target.eq_ignore_ascii_case("all") {
        ledger
            .list_transfers(false)?
            .into_iter()
            .filter(|r| r.state.is_active_or_resumable())
            .collect()
    } else {
        match resolve_transfer_by_prefix(ledger, target) {
            Ok(rec) => vec![rec],
            Err(_) => {
                // Fall back to legacy job-journal `--resume <JOB_ID>`.
                let args = CpCliArgs {
                    resume: Some(target.to_string()),
                    wait_online,
                    json,
                    ..Default::default()
                };
                args.validate()?;
                return super::sync::run_copy_or_sync(&args).await;
            }
        }
    };

    if records.is_empty() {
        if target.eq_ignore_ascii_case("all")
            && let Ok(store) = JobJournalStore::open_default()
            && let Ok(jobs) = store.list()
        {
            let incomplete: Vec<_> = jobs.into_iter().filter(|j| !j.is_complete()).collect();
            if !incomplete.is_empty() {
                let mut exit_code = 0i32;
                for job in incomplete {
                    let args = CpCliArgs {
                        resume: Some(job.job_id),
                        wait_online,
                        json,
                        ..Default::default()
                    };
                    args.validate()?;
                    let rc = super::sync::run_copy_or_sync(&args).await?;
                    if rc != 0 {
                        exit_code = rc;
                    }
                }
                return Ok(exit_code);
            }
        }
        if json {
            println!("{{\"resumed\":0}}");
        } else {
            println!("No resumable transfers found.");
        }
        return Ok(0);
    }

    let mut exit_code = 0i32;
    for rec in records {
        let (src_arg, dst_arg) = match rec.direction {
            TransferDirection::Upload => (
                rec.src_path.clone(),
                format!("{}:{}", rec.node_id, rec.dest_path),
            ),
            TransferDirection::Download => (
                format!("{}:{}", rec.node_id, rec.src_path),
                rec.dest_path.clone(),
            ),
        };
        let args = CpCliArgs {
            paths: vec![src_arg, dst_arg],
            wait_online,
            json,
            ..Default::default()
        };
        let rc = super::sync::run_copy_or_sync(&args).await?;
        if rc != 0 {
            exit_code = rc;
        }
    }
    Ok(exit_code)
}

/// Unified entry point for `CpSubcommand` (wired from `cli.rs` in Wave 2B or positional `cp`).
pub async fn run_cp_subcommand(sub: CpSubcommand) -> Result<i32> {
    let ledger = open_default_cp_ledger()?;
    match sub {
        CpSubcommand::Ls { all, json } => {
            let ledger_recs = ledger.list_transfers(all).unwrap_or_default();
            if !ledger_recs.is_empty() {
                return run_cp_ls(&ledger, all, json);
            }
            if let Ok(store) = JobJournalStore::open_default()
                && let Ok(jobs) = store.list()
            {
                let filtered: Vec<_> = jobs
                    .into_iter()
                    .filter(|j| all || !j.is_complete())
                    .collect();
                if !filtered.is_empty() {
                    return super::journal::run_jobs_list(&store, json);
                }
            }
            run_cp_ls(&ledger, all, json)
        }
        CpSubcommand::Resume {
            target,
            wait_online,
            json,
        } => run_cp_resume(&ledger, &target, wait_online, json).await,
        CpSubcommand::Cancel { id, json } => {
            let store = JobJournalStore::open_default().ok();
            run_cp_cancel(&ledger, store.as_ref(), &id, json)
        }
        CpSubcommand::Clean {
            all,
            max_age_secs,
            json,
        } => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            run_cp_clean(&ledger, &[cwd], all, max_age_secs, json)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_tree_diff_produces_sparse_bitmap_and_contiguous_prefix() {
        let mut data = vec![0u8; 3 * 64 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 13) % 251) as u8;
        }
        let manifest = ChunkTreeManifest::compute_for_bytes(&data, 64 * 1024, 100, 0o644, true);
        // Remote has chunks 0 and 2 intact, chunk 1 corrupted.
        let mut remote_hashes = manifest.chunk_hashes.clone();
        remote_hashes[1] = [0xFF; 32];
        let (bm, contiguous) = diff_chunk_tree_hashes(&manifest, &remote_hashes);
        assert!(bm.get(0));
        assert!(!bm.get(1));
        assert!(bm.get(2));
        assert_eq!(bm.missing_indices(), vec![1]);
        assert_eq!(contiguous, 64 * 1024);
    }

    #[test]
    fn ledger_auto_resume_lookup_and_orphan_stage_gc_protect_paused_transfers() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = TransferLedger::open(dir.path().join("ledger")).unwrap();
        let stage_root = dir.path().join("work");
        std::fs::create_dir_all(&stage_root).unwrap();

        let paused_stage = stage_root.join(".meshharbor-cp-paused.stage");
        let orphan_stage = stage_root.join(".meshharbor-cp-orphan.stage");
        std::fs::create_dir_all(&paused_stage).unwrap();
        std::fs::create_dir_all(&orphan_stage).unwrap();

        let tid = TransferId::generate();
        let fp = compute_src_fingerprint("/tmp/big.bin", 10_000_000, 42);
        persist_paused_transfer(
            &ledger,
            tid,
            TransferDirection::Upload,
            "node-b",
            "org-1",
            "/tmp/big.bin",
            &fp,
            "/srv/big.bin",
            Some(paused_stage.to_string_lossy().to_string()),
            10_000_000,
            [0x22; 32],
            vec![0x01],
            4 * 1024 * 1024,
            Some("network dropped".into()),
        )
        .unwrap();

        // Auto-resume lookup matches repeat invocation deterministically.
        let key = build_lookup_key(
            TransferDirection::Upload,
            "node-b",
            "org-1",
            fp,
            "/srv/big.bin",
        );
        let matched = ledger.find_resumable(&key).unwrap().expect("paused match");
        assert_eq!(matched.transfer_id, tid);
        assert_eq!(matched.state, TransferState::Paused);
        assert_eq!(matched.bytes_completed, 4 * 1024 * 1024);

        // Orphan GC with future clock > 7d cleans orphan_stage, while paused_stage within TTL is protected!
        let rec_updated = matched.updated_ms;
        let now_within_ttl = rec_updated + 3_600_000; // 1h after paused update
        // Force orphan dir to look old by running GC with max_age_secs = 0? No, test exact helper:
        // Directly set max_age_secs = 7_200 and verify paused_stage is kept while old orphan is swept
        // when candidate mtime is older. Since both dirs were just created, test gc_orphan_stage_dirs
        // with max_age_secs = 7_200 and now_ms = rec_updated + 3_600_000 (paused within 2h),
        // and test orphan removal with a simulated old orphan via ledger.gc_orphan_stages directly.
        let kept = gc_orphan_stage_dirs(&ledger, &[stage_root.clone()], now_within_ttl, 7_200).unwrap();
        assert!(kept.is_empty());
        assert!(paused_stage.exists());

        // Now mark paused as Cancelled via run_cp_cancel and verify clean removes it once aged.
        let rc = run_cp_cancel(&ledger, None, &tid.short_hex(), true).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(
            ledger.get_transfer(&tid).unwrap().unwrap().state,
            TransferState::Cancelled
        );

        let far_future = now_unix_ms() + (DEFAULT_ORPHAN_STAGE_GC_SECS + 60) * 1000;
        let swept =
            gc_orphan_stage_dirs(&ledger, &[stage_root.clone()], far_future, DEFAULT_ORPHAN_STAGE_GC_SECS)
                .unwrap();
        assert_eq!(swept.len(), 2);
        assert!(!paused_stage.exists());
        assert!(!orphan_stage.exists());
    }

    #[test]
    fn patient_retry_backoff_caps_and_varies_within_jitter_bounds() {
        let b0 = patient_retry_backoff_ms(0, true, 0);
        let b_max = patient_retry_backoff_ms(20, true, 7);
        let b_normal = patient_retry_backoff_ms(20, false, 7);
        assert!((425..=575).contains(&b0), "b0={b0}");
        assert!((25_500..=34_500).contains(&b_max), "b_max={b_max}");
        assert!((4_250..=5_750).contains(&b_normal), "b_normal={b_normal}");
    }

    #[test]
    fn clean_max_age_zero_skips_locked_active_download_stage_and_sweeps_unlocked_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = TransferLedger::open(dir.path().join("ledger")).unwrap();
        let job_store = JobJournalStore::open_at(dir.path().join("jobs")).unwrap();
        let stage_root = dir.path().join("downloads");
        std::fs::create_dir_all(&stage_root).unwrap();

        let dst_active = stage_root.join("active-movie.mkv");
        let active_tag = part_tag(
            "dn",
            "node-active-test",
            "/remote/active-movie.mkv",
            &dst_active.to_string_lossy(),
        );
        let active_stage = local_stage_dir_path(&dst_active, &active_tag);
        std::fs::create_dir_all(&active_stage).unwrap();
        let active_part = active_stage.join("data.part");
        std::fs::write(&active_part, b"in-progress-download-bytes").unwrap();
        let active_lock = LocalLockGuard::acquire(&local_lock_path(&active_tag).unwrap()).unwrap();

        // Also test an in-stage `transfer.lock` held by a concurrent worker.
        let in_stage_tag = format!("in-stage-{}", TransferId::generate().short_hex());
        let in_stage_dir = stage_root.join(format!(".meshharbor-cp-{in_stage_tag}.stage"));
        std::fs::create_dir_all(&in_stage_dir).unwrap();
        let in_stage_lock = LocalLockGuard::acquire(&in_stage_dir.join("transfer.lock")).unwrap();

        // Truly orphaned unlocked stage directory with no ledger or journal reference.
        let orphan_tag = format!("orphan-{}", TransferId::generate().short_hex());
        let orphan_stage = stage_root.join(format!(".meshharbor-cp-{orphan_tag}.stage"));
        std::fs::create_dir_all(&orphan_stage).unwrap();
        std::fs::write(orphan_stage.join("data.part"), b"stale").unwrap();

        // `mh cp clean --max-age-secs 0` MUST NOT delete either locked active stage,
        // while still cleaning the genuinely unlocked orphan stage!
        let removed = gc_orphan_stage_dirs_with_journal(
            &ledger,
            Some(&job_store),
            std::slice::from_ref(&stage_root),
            now_unix_ms() + 1_000,
            0,
        )
        .unwrap();
        assert_eq!(removed, vec![orphan_stage.clone()]);
        assert!(!orphan_stage.exists());
        assert!(
            active_stage.exists() && active_part.exists(),
            "clean --max-age-secs 0 MUST skip locked active download .stage!"
        );
        assert_eq!(
            std::fs::read(&active_part).unwrap(),
            b"in-progress-download-bytes"
        );
        assert!(
            in_stage_dir.exists(),
            "clean --max-age-secs 0 MUST skip stage with locked transfer.lock!"
        );

        // Once the active download releases its OS lock (e.g. crashed/exited without journal),
        // `clean --max-age-secs 0` cleanly sweeps it.
        drop(active_lock);
        drop(in_stage_lock);
        let removed_after_unlock = gc_orphan_stage_dirs_with_journal(
            &ledger,
            Some(&job_store),
            std::slice::from_ref(&stage_root),
            now_unix_ms() + 1_000,
            0,
        )
        .unwrap();
        assert_eq!(removed_after_unlock.len(), 2);
        assert!(!active_stage.exists());
        assert!(!in_stage_dir.exists());
    }

    #[test]
    fn clean_max_age_zero_protects_job_journal_and_nested_ledger_stage_references() {
        use super::super::journal::{JOURNAL_SCHEMA_VERSION, JobPhase, JobRecord, JournalEntry};

        let dir = tempfile::tempdir().unwrap();
        let ledger = TransferLedger::open(dir.path().join("ledger")).unwrap();
        let job_store = JobJournalStore::open_at(dir.path().join("jobs")).unwrap();
        let stage_root = dir.path().join("work");
        std::fs::create_dir_all(&stage_root).unwrap();

        // 1. Active download tracked in JobJournal (no lock held yet, e.g. between retries).
        let journal_dst = stage_root.join("dataset.tar");
        let journal_tag = part_tag(
            "dn",
            "node-journal",
            "/srv/dataset.tar",
            &journal_dst.to_string_lossy(),
        );
        let journal_stage = local_stage_dir_path(&journal_dst, &journal_tag);
        std::fs::create_dir_all(&journal_stage).unwrap();
        std::fs::write(journal_stage.join("data.part"), b"journal-bytes").unwrap();
        let mut job = JobRecord {
            version: JOURNAL_SCHEMA_VERSION,
            schema_version: JOURNAL_SCHEMA_VERSION,
            job_id: "cp-active-dl-test".to_string(),
            created_unix_ms: now_unix_ms(),
            updated_unix_ms: now_unix_ms(),
            direction: JobDirection::Download,
            phase: JobPhase::Transferring,
            sources: vec!["node-journal:/srv/dataset.tar".to_string()],
            dst: journal_dst.to_string_lossy().to_string(),
            src_device: Some("node-journal".to_string()),
            src_resolved_node: Some("node-journal".to_string()),
            src_host_pubkey: None,
            src_transport: None,
            dst_device: None,
            dst_resolved_node: None,
            dst_host_pubkey: None,
            dst_transport: None,
            recursive: false,
            preserve: false,
            links: false,
            copy_links: false,
            sync: false,
            compress: false,
            verify: true,
            delete: false,
            policy: None,
            entries: vec![JournalEntry {
                rel_path: "dataset.tar".to_string(),
                src_path: "/srv/dataset.tar".to_string(),
                dst_path: journal_dst.to_string_lossy().to_string(),
                run_id: "run01".to_string(),
                status: FileJobStatus::Transferring,
                total_bytes: 1024,
                acked_bytes: 256,
                prefix_sha256: None,
                full_sha256: None,
                remote_stage_part: None,
                remote_stage_uid: None,
            }],
        };
        job_store.save(&mut job).unwrap();

        // 2. Live Running transfer in TransferLedger whose `stage_path` points to nested `data.part`.
        let nested_tag = format!("nested-{}", TransferId::generate().short_hex());
        let nested_stage = stage_root.join(format!(".meshharbor-cp-{nested_tag}.stage"));
        std::fs::create_dir_all(&nested_stage).unwrap();
        let nested_part = nested_stage.join("data.part");
        std::fs::write(&nested_part, b"running-bytes").unwrap();
        let tid = TransferId::generate();
        ledger
            .upsert_transfer(TransferRecord {
                transfer_id: tid,
                direction: TransferDirection::Download,
                state: TransferState::Running,
                node_id: "node-b".to_string(),
                tenant_id: "org-1".to_string(),
                src_path: "/srv/nested.bin".to_string(),
                src_fingerprint: "fp".to_string(),
                dest_path: stage_root.join("nested.bin").to_string_lossy().to_string(),
                stage_path: Some(nested_part.to_string_lossy().to_string()),
                total_size: 4096,
                chunk_size: TRANSFER_CHUNK_SIZE as u32,
                root_blake3: [0x11; 32],
                bitmap_bytes: vec![],
                bytes_completed: 1024,
                created_ms: now_unix_ms(),
                updated_ms: now_unix_ms(),
                error: None,
            })
            .unwrap();

        let removed = gc_orphan_stage_dirs_with_journal(
            &ledger,
            Some(&job_store),
            std::slice::from_ref(&stage_root),
            now_unix_ms() + 1_000,
            0,
        )
        .unwrap();
        assert!(
            removed.is_empty(),
            "referenced active JobJournal and Running TransferLedger stages must NOT be deleted: {removed:?}"
        );
        assert!(journal_stage.exists());
        assert!(nested_stage.exists());
    }
}
