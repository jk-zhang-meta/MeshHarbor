// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Private owner-only tree-level job journal for `--resume <JOB_ID>`,
//! `--jobs-list`, and `--cancel <JOB_ID>`.

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use super::args::CpCliArgs;
use crate::cpcmd::{generate_run_id, open_local_private_no_follow};

const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;
pub const JOURNAL_SCHEMA_VERSION: u32 = 2;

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
    #[serde(default)]
    pub dst_device: Option<String>,
    #[serde(default)]
    pub dst_resolved_node: Option<String>,
    #[serde(default)]
    pub dst_host_pubkey: Option<String>,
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
            dst_device: Some("gpu-box".into()),
            dst_resolved_node: Some("node-123".into()),
            dst_host_pubkey: Some("ssh-ed25519 AAAA...".into()),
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
}
