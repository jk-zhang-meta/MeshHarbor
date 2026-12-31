// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Private owner-only tree-level job journal for `--resume <JOB_ID>`,
//! `--jobs-list`, and `--cancel <JOB_ID>`.

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use super::args::CpCliArgs;
use crate::cpcmd::{generate_run_id, open_local_private_no_follow};

const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;
pub const JOURNAL_SCHEMA_VERSION: u32 = 2;
/// Minimum interval between debounced per-file journal flushes (250 ms).
pub const JOURNAL_DEBOUNCE_INTERVAL: Duration = Duration::from_millis(250);
/// Maximum completed-file updates buffered before forcing a journal flush.
pub const JOURNAL_DEBOUNCE_BATCH_FILES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JobPhase {
    #[default]
    Planned,
    Transferring,
    Pruning,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobPolicy {
    pub recursive: bool,
    pub preserve: bool,
    pub links: bool,
    pub copy_links: bool,
    pub unsafe_links: bool,
    pub sync: bool,
    pub update: bool,
    pub checksum: bool,
    pub modify_window: f64,
    pub delete: bool,
    pub max_delete: Option<usize>,
    pub ignore_existing: bool,
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub literal: bool,
    pub depth: Option<usize>,
    pub compress: bool,
    pub verify: bool,
    pub bwlimit: Option<String>,
}

impl JobPolicy {
    pub fn from_args(args: &CpCliArgs) -> Self {
        Self {
            recursive: args.effective_recursive(),
            preserve: args.effective_preserve(),
            links: args.effective_links(),
            copy_links: args.copy_links,
            unsafe_links: args.unsafe_links,
            sync: args.sync,
            update: args.update,
            checksum: args.checksum,
            modify_window: args.modify_window,
            delete: args.delete,
            max_delete: args.max_delete,
            ignore_existing: args.ignore_existing,
            exclude: args.exclude.clone(),
            include: args.include.clone(),
            literal: args.literal,
            depth: args.depth,
            compress: args.compress,
            verify: args.verify,
            bwlimit: args.bwlimit.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobDirection {
    Upload,
    Download,
    LocalToLocal,
    RemoteToRemote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileJobStatus {
    Planned,
    Transferring,
    Verified,
    Committing,
    Committed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub rel_path: String,
    pub src_path: String,
    pub dst_path: String,
    pub run_id: String,
    pub status: FileJobStatus,
    pub total_bytes: u64,
    #[serde(default)]
    pub acked_bytes: u64,
    #[serde(default)]
    pub prefix_sha256: Option<String>,
    #[serde(default)]
    pub full_sha256: Option<String>,
    #[serde(default)]
    pub remote_stage_part: Option<String>,
    #[serde(default)]
    pub remote_stage_uid: Option<u32>,
}

impl JournalEntry {
    pub fn transfer_key(&self) -> &str {
        &self.dst_path
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub version: u32,
    #[serde(default)]
    pub schema_version: u32,
    pub job_id: String,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
    pub direction: JobDirection,
    #[serde(default)]
    pub phase: JobPhase,
    pub sources: Vec<String>,
    pub dst: String,
    #[serde(default)]
    pub src_device: Option<String>,
    #[serde(default)]
    pub src_resolved_node: Option<String>,
    #[serde(default)]
    pub src_host_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_transport: Option<String>,
    #[serde(default)]
    pub dst_device: Option<String>,
    #[serde(default)]
    pub dst_resolved_node: Option<String>,
    #[serde(default)]
    pub dst_host_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_transport: Option<String>,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub preserve: bool,
    #[serde(default)]
    pub links: bool,
    #[serde(default)]
    pub copy_links: bool,
    #[serde(default)]
    pub sync: bool,
    #[serde(default)]
    pub compress: bool,
    #[serde(default)]
    pub verify: bool,
    #[serde(default)]
    pub delete: bool,
    #[serde(default)]
    pub policy: Option<JobPolicy>,
    pub entries: Vec<JournalEntry>,
}

impl JobRecord {
    pub fn effective_schema_version(&self) -> u32 {
        if self.schema_version > 0 {
            self.schema_version
        } else {
            self.version
        }
    }

    pub fn entry_mut_by_key(&mut self, transfer_key: &str) -> Option<&mut JournalEntry> {
        self.entries
            .iter_mut()
            .find(|e| e.transfer_key() == transfer_key)
    }

    pub fn committed_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status == FileJobStatus::Committed)
            .count()
    }

    pub fn is_complete(&self) -> bool {
        self.phase == JobPhase::Completed
    }

    pub fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.total_bytes).sum()
    }

    pub fn done_bytes(&self) -> u64 {
        self.entries
            .iter()
            .map(|e| {
                if e.status == FileJobStatus::Committed {
                    e.total_bytes
                } else {
                    e.acked_bytes.min(e.total_bytes)
                }
            })
            .sum()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct JobSummaryView {
    pub job_id: String,
    pub status: &'static str,
    pub direction: JobDirection,
    pub done_files: usize,
    pub total_files: usize,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub sources: Vec<String>,
    pub dst: String,
    pub updated_unix_ms: u64,
}

impl From<&JobRecord> for JobSummaryView {
    fn from(r: &JobRecord) -> Self {
        let done_files = r.committed_count();
        let total_files = r.entries.len();
        let status = match r.phase {
            JobPhase::Completed => "completed",
            JobPhase::Transferring | JobPhase::Pruning => "interrupted",
            JobPhase::Planned => {
                if r.entries.iter().any(|e| e.status != FileJobStatus::Planned) {
                    "interrupted"
                } else {
                    "planned"
                }
            }
        };
        Self {
            job_id: r.job_id.clone(),
            status,
            direction: r.direction,
            done_files,
            total_files,
            done_bytes: r.done_bytes(),
            total_bytes: r.total_bytes(),
            sources: r.sources.clone(),
            dst: r.dst.clone(),
            updated_unix_ms: r.updated_unix_ms,
        }
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn generate_job_id() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let rnd = &generate_run_id()[..8];
    format!("cp-{ts}-{rnd}")
}

pub fn validate_job_id(job_id: &str) -> Result<()> {
    if job_id.is_empty()
        || job_id.len() > 64
        || !job_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid job id {job_id:?} (must match [A-Za-z0-9_-]{{1,64}})");
    }
    Ok(())
}

/// Default private journal directory (`~/.cache/meshharbor/cp-jobs` on Unix,
/// `%LOCALAPPDATA%\meshharbor\cp-jobs` on Windows).
pub fn default_journal_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("USERPROFILE").map(|u| PathBuf::from(u).join("AppData").join("Local")))
            .ok_or_else(|| anyhow!("cannot determine LOCALAPPDATA for cp job journal"))?;
        Ok(base.join("meshharbor").join("cp-jobs"))
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .ok_or_else(|| anyhow!("cannot determine cache directory for cp job journal"))?;
        Ok(base.join("meshharbor").join("cp-jobs"))
    }
}

/// Owner-only private job journal store.
#[derive(Debug, Clone)]
pub struct JobJournalStore {
    root: PathBuf,
}

impl JobJournalStore {
    pub fn open_default() -> Result<Self> {
        Self::open_at(default_journal_dir()?)
    }

    pub fn open_at(root: PathBuf) -> Result<Self> {
        ensure_private_dir_chain(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn job_path(&self, job_id: &str) -> Result<PathBuf> {
        validate_job_id(job_id)?;
        Ok(self.root.join(format!("{job_id}.json")))
    }

    pub fn save(&self, record: &mut JobRecord) -> Result<()> {
        validate_job_id(&record.job_id)?;
        ensure_private_dir_chain(&self.root)?;
        record.updated_unix_ms = now_unix_ms();

        let target = self.job_path(&record.job_id)?;
        let tmp_name = format!(".{}.{}.tmp", record.job_id, generate_run_id());
        let tmp_path = self.root.join(tmp_name);
        let bytes = serde_json::to_vec_pretty(record).context("serializing cp job record")?;

        let mut f = open_local_private_no_follow(&tmp_path, true, true, true)?;
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, &target)
            .with_context(|| format!("committing cp job journal {}", target.display()))?;
        Ok(())
    }

    pub fn load(&self, job_id: &str) -> Result<JobRecord> {
        let path = self.job_path(job_id)?;
        if !path.exists() {
            bail!("cp job {job_id:?} not found in {}", self.root.display());
        }
        let f = open_local_private_no_follow(&path, true, false, false)?;
        let mut buf = Vec::new();
        f.take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut buf)
            .with_context(|| format!("reading cp job journal {}", path.display()))?;
        if buf.len() as u64 > MAX_JOURNAL_BYTES {
            bail!("cp job journal {} exceeds max size", path.display());
        }
        serde_json::from_slice(&buf)
            .with_context(|| format!("parsing cp job journal {}", path.display()))
    }

    pub fn list(&self) -> Result<Vec<JobRecord>> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.ends_with(".json") || name_str.starts_with('.') {
                continue;
            }
            let job_id = &name_str[..name_str.len() - 5];
            if validate_job_id(job_id).is_ok()
                && let Ok(rec) = self.load(job_id)
            {
                out.push(rec);
            }
        }
        out.sort_by(|a, b| b.updated_unix_ms.cmp(&a.updated_unix_ms));
        Ok(out)
    }

    pub fn remove(&self, job_id: &str) -> Result<JobRecord> {
        let rec = self.load(job_id)?;
        let path = self.job_path(job_id)?;
        std::fs::remove_file(&path)
            .with_context(|| format!("removing cp job journal {}", path.display()))?;
        Ok(rec)
    }
}

struct FlushInner {
    flushed_gen: u64,
    pending_snapshot: Option<(u64, JobRecord)>,
    last_flush: Instant,
    flush_count: usize,
    active_timer_id: Option<u64>,
    next_timer_id: u64,
}

struct SharedFlushState {
    store: JobJournalStore,
    /// Serializes all disk writes to this job file (sync, async, debounce timer,
    /// and Drop) so an older snapshot can never overwrite a newer one.
    /// Lock order when acquiring both: ALWAYS `disk_lock` before `state_lock`.
    disk_lock: std::sync::Mutex<()>,
    state_lock: std::sync::Mutex<FlushInner>,
}

struct TimerCleanupGuard {
    shared: Arc<SharedFlushState>,
    timer_id: u64,
}

impl Drop for TimerCleanupGuard {
    fn drop(&mut self) {
        let mut inner = self
            .shared
            .state_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if inner.active_timer_id == Some(self.timer_id) {
            inner.active_timer_id = None;
        }
    }
}

/// Debounced writer around [`JobJournalStore`] that batches per-file progress
/// updates so disk `sync_all()` + atomic rename happens at most every `250 ms`
/// or `32` updates (whichever comes first), automatically flushing idle dirty
/// mutations via a real Tokio background timer while guaranteeing immediate
/// durable flushes on phase transitions, completion, cancellation, and errors.
pub struct DebouncedJournal {
    store: JobJournalStore,
    record: JobRecord,
    current_gen: u64,
    last_dirty_gen: u64,
    dirty_updates: usize,
    min_interval: Duration,
    max_batch: usize,
    shared: Arc<SharedFlushState>,
    pending_timer: Option<tokio::task::JoinHandle<()>>,
}

impl DebouncedJournal {
    pub fn new(store: JobJournalStore, record: JobRecord) -> Self {
        Self::with_thresholds(
            store,
            record,
            JOURNAL_DEBOUNCE_INTERVAL,
            JOURNAL_DEBOUNCE_BATCH_FILES,
        )
    }

    pub fn with_thresholds(
        store: JobJournalStore,
        record: JobRecord,
        min_interval: Duration,
        max_batch: usize,
    ) -> Self {
        let shared = Arc::new(SharedFlushState {
            store: store.clone(),
            disk_lock: std::sync::Mutex::new(()),
            state_lock: std::sync::Mutex::new(FlushInner {
                flushed_gen: 0,
                pending_snapshot: None,
                last_flush: Instant::now(),
                flush_count: 0,
                active_timer_id: None,
                next_timer_id: 1,
            }),
        });
        Self {
            store,
            record,
            current_gen: 1,
            last_dirty_gen: 0,
            dirty_updates: 0,
            min_interval,
            max_batch: max_batch.max(1),
            shared,
            pending_timer: None,
        }
    }

    pub fn record(&self) -> &JobRecord {
        &self.record
    }

    pub fn record_mut(&mut self) -> &mut JobRecord {
        self.current_gen = self.current_gen.saturating_add(1);
        &mut self.record
    }

    pub fn job_id(&self) -> &str {
        &self.record.job_id
    }

    pub fn has_pending(&self) -> bool {
        let inner = self
            .shared
            .state_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.current_gen > inner.flushed_gen
    }

    pub fn flush_count(&self) -> usize {
        self.shared
            .state_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush_count
    }

    /// Record one per-file journal mutation and flush immediately only if at
    /// least `max_batch` updates accumulated OR `min_interval` has elapsed.
    pub fn save(&mut self) -> Result<bool> {
        self.save_at(Instant::now())
    }

    pub fn save_at(&mut self, now: Instant) -> Result<bool> {
        let (last_flush, flushed_gen) = {
            let inner = self
                .shared
                .state_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (inner.last_flush, inner.flushed_gen)
        };
        if flushed_gen >= self.last_dirty_gen {
            self.dirty_updates = 0;
        }
        self.current_gen = self.current_gen.saturating_add(1);
        self.last_dirty_gen = self.current_gen;
        self.dirty_updates = self.dirty_updates.saturating_add(1);
        if self.dirty_updates >= self.max_batch
            || now.saturating_duration_since(last_flush) >= self.min_interval
        {
            self.flush_at(now)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Immediately persist the current [`JobRecord`] atomically to disk.
    pub fn flush(&mut self) -> Result<()> {
        self.flush_at(Instant::now())
    }

    pub fn flush_at(&mut self, now: Instant) -> Result<()> {
        if let Some(h) = self.pending_timer.take() {
            h.abort();
        }
        let _disk = self
            .shared
            .disk_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        {
            let mut inner = self
                .shared
                .state_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            inner.active_timer_id = None;
            inner.pending_snapshot = None;
        }
        self.store.save(&mut self.record)?;
        {
            let mut inner = self
                .shared
                .state_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            inner.flushed_gen = inner.flushed_gen.max(self.current_gen);
            inner.last_flush = now;
            inner.flush_count = inner.flush_count.saturating_add(1);
        }
        self.dirty_updates = 0;
        Ok(())
    }

    pub fn flush_if_dirty(&mut self) -> Result<bool> {
        if self.has_pending() {
            self.flush()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Async debounced save offloading JSON serialization + `sync_all()` +
    /// atomic rename to `tokio::task::spawn_blocking`.
    ///
    /// When a mutation is batched rather than flushed immediately, arms a real
    /// Tokio background timer (`min_interval`, default `250 ms`) so an idle
    /// mutation (e.g. a small file completing before a long multi-GB file) is
    /// automatically persisted without waiting for a second mutation.
    pub async fn save_async(&mut self) -> Result<bool> {
        let mut flush_now = false;
        let mut spawn_timer: Option<(u64, Duration)> = None;

        self.current_gen = self.current_gen.saturating_add(1);
        let save_gen = self.current_gen;
        self.record.updated_unix_ms = now_unix_ms();

        {
            let mut inner = self
                .shared
                .state_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if inner.flushed_gen >= self.last_dirty_gen {
                self.dirty_updates = 0;
            }
            self.last_dirty_gen = save_gen;
            self.dirty_updates = self.dirty_updates.saturating_add(1);

            let elapsed = inner.last_flush.elapsed();
            if self.dirty_updates >= self.max_batch || elapsed >= self.min_interval {
                flush_now = true;
            } else {
                inner.pending_snapshot = Some((save_gen, self.record.clone()));
                if inner.active_timer_id.is_none() {
                    let timer_id = inner.next_timer_id;
                    inner.next_timer_id = inner.next_timer_id.saturating_add(1);
                    inner.active_timer_id = Some(timer_id);
                    let delay = self.min_interval.saturating_sub(elapsed);
                    spawn_timer = Some((timer_id, delay));
                }
            }
        }

        if flush_now {
            self.flush_async().await?;
            return Ok(true);
        }

        if let Some((timer_id, delay)) = spawn_timer {
            let shared = self.shared.clone();
            let min_interval = self.min_interval;
            let handle = tokio::spawn(async move {
                let _cleanup = TimerCleanupGuard {
                    shared: shared.clone(),
                    timer_id,
                };
                let mut sleep_for = delay;
                loop {
                    if !sleep_for.is_zero() {
                        tokio::time::sleep(sleep_for).await;
                    }
                    let shared_b = shared.clone();
                    let next = tokio::task::spawn_blocking(move || {
                        let _disk = shared_b
                            .disk_lock
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let (snap_gen, mut snap) = {
                            let mut inner = shared_b
                                .state_lock
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if inner.active_timer_id != Some(timer_id) {
                                return None;
                            }
                            match inner.pending_snapshot.take() {
                                Some((g, s)) if g > inner.flushed_gen => (g, s),
                                _ => {
                                    inner.active_timer_id = None;
                                    return None;
                                }
                            }
                        };
                        let save_ok = shared_b.store.save(&mut snap).is_ok();
                        let mut inner = shared_b
                            .state_lock
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if save_ok {
                            inner.flushed_gen = inner.flushed_gen.max(snap_gen);
                            inner.last_flush = Instant::now();
                            inner.flush_count = inner.flush_count.saturating_add(1);
                        }
                        if inner.active_timer_id == Some(timer_id)
                            && inner
                                .pending_snapshot
                                .as_ref()
                                .is_some_and(|(next_gen, _)| *next_gen > inner.flushed_gen)
                        {
                            Some(min_interval)
                        } else {
                            if inner.active_timer_id == Some(timer_id) {
                                inner.active_timer_id = None;
                            }
                            None
                        }
                    })
                    .await
                    .ok()
                    .flatten();
                    match next {
                        Some(d) => sleep_for = d,
                        None => break,
                    }
                }
            });
            self.pending_timer = Some(handle);
        }

        Ok(false)
    }

    /// Async mandatory durable flush (for phase transitions, completion,
    /// cancellation, and terminal errors).
    pub async fn flush_async(&mut self) -> Result<()> {
        if let Some(h) = self.pending_timer.take() {
            h.abort();
        }
        let shared = self.shared.clone();
        let target_gen = self.current_gen;
        self.record.updated_unix_ms = now_unix_ms();
        let mut snapshot = self.record.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _disk = shared.disk_lock.lock().unwrap_or_else(|e| e.into_inner());
            {
                let mut inner = shared.state_lock.lock().unwrap_or_else(|e| e.into_inner());
                inner.active_timer_id = None;
                inner.pending_snapshot = None;
            }
            shared.store.save(&mut snapshot)?;
            let mut inner = shared.state_lock.lock().unwrap_or_else(|e| e.into_inner());
            inner.flushed_gen = inner.flushed_gen.max(target_gen);
            inner.last_flush = Instant::now();
            inner.flush_count = inner.flush_count.saturating_add(1);
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("join cp journal flush task: {e}"))??;
        self.dirty_updates = 0;
        Ok(())
    }

    pub async fn flush_if_dirty_async(&mut self) -> Result<bool> {
        if self.has_pending() {
            self.flush_async().await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

impl Drop for DebouncedJournal {
    fn drop(&mut self) {
        if let Some(h) = self.pending_timer.take() {
            h.abort();
        }
        let _disk = self
            .shared
            .disk_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let needs_save = {
            let mut inner = self
                .shared
                .state_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            inner.active_timer_id = None;
            inner.pending_snapshot = None;
            self.current_gen > inner.flushed_gen
        };
        if needs_save && self.store.save(&mut self.record).is_ok() {
            let mut inner = self
                .shared
                .state_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            inner.flushed_gen = inner.flushed_gen.max(self.current_gen);
            inner.last_flush = Instant::now();
            inner.flush_count = inner.flush_count.saturating_add(1);
        }
    }
}

fn ensure_private_dir_chain(dir: &Path) -> Result<()> {
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
                && !parent.exists()
            {
                std::fs::create_dir_all(parent)?;
                let _ = std::fs::set_permissions(parent, std::os::unix::fs::PermissionsExt::from_mode(0o700));
            }
            let mut b = std::fs::DirBuilder::new();
            b.mode(0o700);
            if let Err(e) = b.create(dir)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(anyhow!(e).context(format!("creating journal dir {}", dir.display())));
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(dir)?;
        }
    }

    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("stat journal dir {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("refusing non-directory cp journal path {}", dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            bail!(
                "refusing cp journal dir {} owned by uid {} (expected {})",
                dir.display(),
                meta.uid(),
                uid
            );
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .with_context(|| format!("tightening journal dir permissions {}", dir.display()))?;
        }
    }
    Ok(())
}

/// Run `--jobs-list` on `store` and print to stdout.
pub fn run_jobs_list(store: &JobJournalStore, json: bool) -> Result<i32> {
    let jobs = store.list()?;
    let views: Vec<JobSummaryView> = jobs.iter().map(JobSummaryView::from).collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&views)?);
        return Ok(0);
    }
    if views.is_empty() {
        println!("No cp jobs recorded.");
        return Ok(0);
    }
    println!(
        "{:<24} {:<12} {:<15} {:<10} {}",
        "JOB ID", "STATUS", "FILES", "PROGRESS", "TARGET"
    );
    for v in views {
        let pct = if v.total_bytes == 0 {
            100.0
        } else {
            (v.done_bytes as f64 / v.total_bytes as f64) * 100.0
        };
        println!(
            "{:<24} {:<12} {}/{:<13} {:>6.1}%    {} -> {}",
            v.job_id,
            v.status,
            v.done_files,
            v.total_files,
            pct,
            v.sources.join(","),
            v.dst
        );
    }
    Ok(0)
}

/// Run `--cancel <JOB_ID>` on `store`, removing the journal record (and cleaning local staging if present).
pub fn run_cancel_job(store: &JobJournalStore, job_id: &str, json: bool) -> Result<i32> {
    let rec = store.remove(job_id)?;
    // Clean any local staging directories belonging to interrupted local downloads.
    if rec.direction == JobDirection::Download || rec.direction == JobDirection::LocalToLocal {
        let scope = rec.src_resolved_node.as_deref().unwrap_or("default");
        for e in &rec.entries {
            if e.status != FileJobStatus::Committed {
                let tag = crate::cpcmd::part_tag("dn", scope, &e.src_path, &e.dst_path);
                let stage_dir = crate::cpcmd::local_stage_dir_path(Path::new(&e.dst_path), &tag);
                if stage_dir.is_dir() {
                    let _ = std::fs::remove_dir_all(&stage_dir);
                }
            }
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "cancelled": job_id,
                "entries": rec.entries.len(),
            }))?
        );
    } else {
        println!("cancelled cp job {job_id}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_journal_round_trip_and_crash_recovery_state() {
        let tmp = tempfile::tempdir().unwrap();
        let store = JobJournalStore::open_at(tmp.path().join("cp-jobs")).unwrap();

        let job_id = generate_job_id();
        let mut rec = JobRecord {
            version: JOURNAL_SCHEMA_VERSION,
            schema_version: JOURNAL_SCHEMA_VERSION,
            job_id: job_id.clone(),
            created_unix_ms: now_unix_ms(),
            updated_unix_ms: now_unix_ms(),
            direction: JobDirection::Upload,
            phase: JobPhase::Transferring,
            sources: vec!["/abs/dataset".into()],
            dst: "gpu-box:/data/dataset".into(),
            src_device: None,
            src_resolved_node: None,
            src_host_pubkey: None,
            src_transport: None,
            dst_device: Some("gpu-box".into()),
            dst_resolved_node: Some("node-123".into()),
            dst_host_pubkey: Some("ssh-ed25519 AAAA...".into()),
            dst_transport: None,
            recursive: true,
            preserve: true,
            links: false,
            copy_links: false,
            sync: true,
            compress: false,
            verify: true,
            delete: false,
            policy: Some(JobPolicy::from_args(&CpCliArgs {
                recursive: true,
                preserve: true,
                sync: true,
                verify: true,
                ..Default::default()
            })),
            entries: vec![
                JournalEntry {
                    rel_path: "a.bin".into(),
                    src_path: "/abs/dataset/a.bin".into(),
                    dst_path: "/data/dataset/a.bin".into(),
                    run_id: "run0001".into(),
                    status: FileJobStatus::Committed,
                    total_bytes: 1024,
                    acked_bytes: 1024,
                    prefix_sha256: None,
                    full_sha256: Some("abc".into()),
                    remote_stage_part: None,
                    remote_stage_uid: None,
                },
                JournalEntry {
                    rel_path: "b.bin".into(),
                    src_path: "/abs/dataset/b.bin".into(),
                    dst_path: "/data/dataset/b.bin".into(),
                    run_id: "run0002".into(),
                    status: FileJobStatus::Transferring,
                    total_bytes: 4096,
                    acked_bytes: 2048,
                    prefix_sha256: Some("def".into()),
                    full_sha256: None,
                    remote_stage_part: Some("/data/dataset/.meshharbor-cp-xxx-run0002.stage/data.part".into()),
                    remote_stage_uid: Some(1000),
                },
            ],
        };

        store.save(&mut rec).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(store.root().join(format!("{job_id}.json"))).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let mut loaded = store.load(&job_id).unwrap();
        assert_eq!(loaded.effective_schema_version(), JOURNAL_SCHEMA_VERSION);
        assert_eq!(loaded.committed_count(), 1);
        assert!(!loaded.is_complete());
        assert_eq!(loaded.dst_resolved_node.as_deref(), Some("node-123"));
        assert_eq!(loaded.entries[1].acked_bytes, 2048);

        // Even when all entries are Committed, Pruning phase is NOT complete!
        loaded.entry_mut_by_key("/data/dataset/b.bin").unwrap().status = FileJobStatus::Committed;
        loaded.phase = JobPhase::Pruning;
        assert!(!loaded.is_complete());
        loaded.phase = JobPhase::Completed;
        assert!(loaded.is_complete());

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].job_id, job_id);

        assert!(validate_job_id("../etc/passwd").is_err());
        run_cancel_job(&store, &job_id, false).unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn legacy_v1_journal_deserializes_with_missing_policy_and_schema_version_1() {
        let legacy_json = r#"{
            "version": 1,
            "job_id": "cp-123-abc",
            "created_unix_ms": 100,
            "updated_unix_ms": 200,
            "direction": "upload",
            "sources": ["./src"],
            "dst": "box:/dst",
            "delete": true,
            "sync": true,
            "entries": []
        }"#;
        let rec: JobRecord = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(rec.effective_schema_version(), 1);
        assert!(rec.policy.is_none());
        assert_eq!(rec.phase, JobPhase::Planned);
        assert!(!rec.is_complete());
    }

    #[test]
    fn debounced_journal_batches_by_count_and_interval_and_flushes_on_terminal_call() {
        let tmp = tempfile::tempdir().unwrap();
        let store = JobJournalStore::open_at(tmp.path().join("cp-jobs")).unwrap();
        let job_id = generate_job_id();
        let entries: Vec<JournalEntry> = (0..40)
            .map(|i| JournalEntry {
                rel_path: format!("f{i}.bin"),
                src_path: format!("/src/f{i}.bin"),
                dst_path: format!("/dst/f{i}.bin"),
                run_id: format!("r{i}"),
                status: FileJobStatus::Planned,
                total_bytes: 100,
                acked_bytes: 0,
                prefix_sha256: None,
                full_sha256: None,
                remote_stage_part: None,
                remote_stage_uid: None,
            })
            .collect();
        let rec = JobRecord {
            version: JOURNAL_SCHEMA_VERSION,
            schema_version: JOURNAL_SCHEMA_VERSION,
            job_id: job_id.clone(),
            created_unix_ms: now_unix_ms(),
            updated_unix_ms: now_unix_ms(),
            direction: JobDirection::Upload,
            phase: JobPhase::Transferring,
            sources: vec!["/src".into()],
            dst: "box:/dst".into(),
            src_device: None,
            src_resolved_node: None,
            src_host_pubkey: None,
            src_transport: None,
            dst_device: Some("box".into()),
            dst_resolved_node: None,
            dst_host_pubkey: None,
            dst_transport: None,
            recursive: true,
            preserve: false,
            links: false,
            copy_links: false,
            sync: false,
            compress: false,
            verify: false,
            delete: false,
            policy: None,
            entries,
        };

        let mut dj = DebouncedJournal::new(store.clone(), rec);
        let t0 = Instant::now();
        dj.flush_at(t0).unwrap();
        assert_eq!(dj.flush_count(), 1);
        assert!(!dj.has_pending());

        // First 31 rapid per-file commits within <250ms MUST NOT flush to disk yet!
        for i in 0..31 {
            dj.record_mut().entries[i].status = FileJobStatus::Committed;
            assert!(
                !dj.save_at(t0 + Duration::from_millis(5 * (i as u64 + 1))).unwrap(),
                "update {} should be batched",
                i + 1
            );
        }
        assert_eq!(dj.flush_count(), 1);
        assert!(dj.has_pending());
        assert_eq!(store.load(&job_id).unwrap().committed_count(), 0);

        // The 32nd update crosses JOURNAL_DEBOUNCE_BATCH_FILES and triggers a flush!
        dj.record_mut().entries[31].status = FileJobStatus::Committed;
        assert!(dj.save_at(t0 + Duration::from_millis(165)).unwrap());
        assert_eq!(dj.flush_count(), 2);
        assert!(!dj.has_pending());
        assert_eq!(store.load(&job_id).unwrap().committed_count(), 32);

        // Next update within <250ms is batched, then an update >=250ms later flushes!
        let t1 = t0 + Duration::from_millis(165);
        dj.record_mut().entries[32].status = FileJobStatus::Committed;
        assert!(!dj.save_at(t1 + Duration::from_millis(50)).unwrap());
        assert_eq!(dj.flush_count(), 2);

        dj.record_mut().entries[33].status = FileJobStatus::Committed;
        assert!(dj.save_at(t1 + JOURNAL_DEBOUNCE_INTERVAL).unwrap());
        assert_eq!(dj.flush_count(), 3);
        assert_eq!(store.load(&job_id).unwrap().committed_count(), 34);

        // Pending dirty updates flush immediately on explicit terminal flush!
        dj.record_mut().entries[34].status = FileJobStatus::Committed;
        assert!(!dj.save_at(t1 + JOURNAL_DEBOUNCE_INTERVAL + Duration::from_millis(10)).unwrap());
        assert!(dj.has_pending());
        dj.record_mut().phase = JobPhase::Completed;
        dj.flush().unwrap();
        assert_eq!(dj.flush_count(), 4);
        assert!(!dj.has_pending());

        let persisted = store.load(&job_id).unwrap();
        assert_eq!(persisted.committed_count(), 35);
        assert!(persisted.is_complete());
    }

    #[tokio::test]
    async fn debounced_journal_auto_flushes_idle_mutation_within_300ms_without_second_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let store = JobJournalStore::open_at(tmp.path().join("cp-jobs")).unwrap();
        let job_id = generate_job_id();
        let entries: Vec<JournalEntry> = (0..4)
            .map(|i| JournalEntry {
                rel_path: format!("small{i}.bin"),
                src_path: format!("/src/small{i}.bin"),
                dst_path: format!("/dst/small{i}.bin"),
                run_id: format!("r{i}"),
                status: FileJobStatus::Planned,
                total_bytes: 100,
                acked_bytes: 0,
                prefix_sha256: None,
                full_sha256: None,
                remote_stage_part: None,
                remote_stage_uid: None,
            })
            .collect();
        let rec = JobRecord {
            version: JOURNAL_SCHEMA_VERSION,
            schema_version: JOURNAL_SCHEMA_VERSION,
            job_id: job_id.clone(),
            created_unix_ms: now_unix_ms(),
            updated_unix_ms: now_unix_ms(),
            direction: JobDirection::Download,
            phase: JobPhase::Transferring,
            sources: vec!["box:/src".into()],
            dst: "/dst".into(),
            src_device: Some("box".into()),
            src_resolved_node: None,
            src_host_pubkey: None,
            src_transport: None,
            dst_device: None,
            dst_resolved_node: None,
            dst_host_pubkey: None,
            dst_transport: None,
            recursive: true,
            preserve: false,
            links: false,
            copy_links: false,
            sync: false,
            compress: false,
            verify: false,
            delete: false,
            policy: None,
            entries,
        };

        let mut dj = DebouncedJournal::new(store.clone(), rec);
        dj.flush_async().await.unwrap();
        assert_eq!(dj.flush_count(), 1);
        assert_eq!(store.load(&job_id).unwrap().committed_count(), 0);

        // Single small-file completion followed by idle period (no second mutation!).
        let mutated_at = Instant::now();
        dj.record_mut().entries[0].status = FileJobStatus::Committed;
        let flushed_immediately = dj.save_async().await.unwrap();
        assert!(!flushed_immediately, "first mutation within 250ms should be debounced");
        assert!(dj.has_pending());
        assert_eq!(store.load(&job_id).unwrap().committed_count(), 0);

        // Wait up to 350ms (expecting automatic background flush around ~250ms, well under ~300ms).
        let deadline = mutated_at + Duration::from_millis(350);
        while Instant::now() < deadline {
            if !dj.has_pending() && store.load(&job_id).unwrap().committed_count() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let elapsed = mutated_at.elapsed();
        assert!(
            !dj.has_pending(),
            "idle dirty mutation must auto-flush via background timer (elapsed={elapsed:?})"
        );
        assert_eq!(dj.flush_count(), 2);
        assert_eq!(store.load(&job_id).unwrap().committed_count(), 1);
        assert!(
            elapsed < Duration::from_millis(350),
            "expected idle mutation to auto-flush within ~300ms, took {elapsed:?}"
        );

        // Verify a rapid burst of 2 mutations coalesces into 1 background flush containing both.
        dj.record_mut().entries[1].status = FileJobStatus::Committed;
        assert!(!dj.save_async().await.unwrap());
        dj.record_mut().entries[2].status = FileJobStatus::Committed;
        assert!(!dj.save_async().await.unwrap());

        let burst_deadline = Instant::now() + Duration::from_millis(400);
        while Instant::now() < burst_deadline {
            if !dj.has_pending() && store.load(&job_id).unwrap().committed_count() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(!dj.has_pending());
        assert_eq!(dj.flush_count(), 3, "coalesced burst should flush once");
        assert_eq!(store.load(&job_id).unwrap().committed_count(), 3);
    }
}
